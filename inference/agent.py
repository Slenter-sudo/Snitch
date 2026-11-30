import json
import os
import re
import time
from typing import Any

from openai import OpenAI

from extractor.parser import names_a_person, pick_ownership_field

ROLES = ("owner", "other", "admin", "anon")
VALID_INTENDED = {"ALLOW", "DENY"}
VALID_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
REQUIRED_CELL_KEYS = {
    "object",
    "action",
    "route",
    "method",
    "role",
    "intended",
    "reason",
    "confidence",
}
DEFAULT_MODEL = "gpt-4o-mini"
LOW_CONFIDENCE_THRESHOLD = 0.7
VERIFY_TAG = "[verify]"
# Marks the rules' guess "no owner field is known, so any logged-in user may do it". Only
# such a guess may be tightened by the engine's company check, never an LLM decision.
NO_OWNER_TAG = "[no owner field]"
AUTHOR_OWNERSHIP_FIELDS = ("author_id", "creator_id", "created_by")
DIRECT_OWNERSHIP_CANDIDATES = (
    "owner_id",
    "user_id",
    *AUTHOR_OWNERSHIP_FIELDS,
)
# customer_id, client_id, tenant_id, ...: an owner only when it names a person
# (extractor.parser).

_ENV_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    ".env",
)


class InferenceError(RuntimeError):
    """Raised when intended-matrix inference fails or produces invalid contract JSON."""


def _read_dotenv(env_path: str = _ENV_PATH) -> dict[str, str]:
    """Read simple KEY=VALUE pairs from .env if present."""
    if os.environ.get("SNITCH_IGNORE_DOTENV") or not os.path.isfile(env_path):
        return {}  # SNITCH_IGNORE_DOTENV=1: the tests never use your real API key
    values: dict[str, str] = {}
    with open(env_path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                values[key] = val
    return values


def _lookup_setting(*names: str, dotenv: dict[str, str]) -> str | None:
    """The first of `names` that is set: in the environment first, then in .env.

    A variable set in the environment to an empty value, "off" or "none"
    (SNITCH_LLM_API_KEY=off) means "none, on purpose": it is not looked up in .env. That
    is how a run uses only the built-in rules although .env holds a key. ("off" is for
    Windows, where PowerShell cannot set a variable to an empty value.)
    """
    for name in names:
        if name in os.environ:
            env_val = os.environ[name].strip()
            return None if env_val.lower() in ("", "off", "none") else env_val
        file_val = dotenv.get(name)
        if file_val:
            return file_val
    return None


def _load_facts(facts_or_path: dict[str, Any] | str | os.PathLike[str]) -> dict[str, Any]:
    if isinstance(facts_or_path, (str, os.PathLike)):
        try:
            with open(facts_or_path, "r", encoding="utf-8") as f:
                facts = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            raise InferenceError(f"Could not read facts.json from {facts_or_path}: {exc}") from exc
    else:
        facts = facts_or_path

    if not isinstance(facts, dict) or not isinstance(facts.get("routes"), list):
        raise InferenceError("facts.json must be a JSON object containing a 'routes' list.")
    return facts


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def derive_action_name(route_entry: dict[str, Any]) -> str:
    """Derive a stable action name distinguishing sub-resources after path parameters."""
    method = str(route_entry.get("method", "")).upper()
    route_path = str(route_entry.get("route", ""))
    path_params = route_entry.get("path_params") or []

    segments = [seg for seg in route_path.strip("/").split("/") if seg]
    param_indices = [
        idx for idx, seg in enumerate(segments) if seg.startswith("{") and seg.endswith("}")
    ]
    tail_parts = [
        _slugify(seg)
        for seg in (segments[param_indices[-1] + 1 :] if param_indices else [])
        if _slugify(seg)
    ]
    tail_slug = "_".join(tail_parts)

    if method == "GET":
        base = "read" if (path_params or param_indices) else "list"
    elif method == "POST":
        if param_indices:
            # POST on an existing object is an action on it, not a create:
            # POST /refunds/{id}/approve -> "approve".
            return tail_slug or "post"
        base = "create"
    elif method == "DELETE":
        base = "delete"
    elif method in ("PUT", "PATCH"):
        base = "update"
    else:
        base = method.lower()

    return f"{base}_{tail_slug}" if tail_slug else base


def _route_qualifier(route_path: str, object_name: str) -> str:
    """Pick the most informative static path segment not matching the object name."""
    obj_slug = _slugify(object_name)
    obj_variants = {obj_slug, f"{obj_slug}s", f"{obj_slug}es"}
    segments = [
        _slugify(seg)
        for seg in route_path.strip("/").split("/")
        if seg and not (seg.startswith("{") and seg.endswith("}"))
    ]
    distinct = [seg for seg in segments if seg and seg not in obj_variants]
    return "_".join(distinct)


def _disambiguate_actions(rows: list[dict[str, Any]]) -> None:
    """Ensure every (object, action) pair across routes is unique."""
    groups: dict[tuple[str, str], list[int]] = {}
    for idx, row in enumerate(rows):
        groups.setdefault((row["object"], row["action"]), []).append(idx)

    used_keys: set[tuple[str, str]] = {
        key for key, idxs in groups.items() if len(idxs) == 1
    }

    for (obj_name, base_action), idxs in groups.items():
        if len(idxs) <= 1:
            continue

        # Prefer routes without extra static qualifiers, then canonical HTTP verb order.
        method_rank = {"GET": 0, "POST": 1, "PUT": 2, "PATCH": 3, "DELETE": 4}
        ordered = sorted(
            idxs,
            key=lambda i: (
                0 if not _route_qualifier(rows[i]["route"], obj_name) else 1,
                method_rank.get(rows[i]["method"], 99),
                i,
            ),
        )

        seen_paths: set[str] = set()
        for pos, row_idx in enumerate(ordered):
            row = rows[row_idx]
            path = row["route"]
            method_suffix = row["method"].lower()
            qualifier = _route_qualifier(path, obj_name)

            if pos == 0:
                candidate = base_action
            elif path in seen_paths or any(
                rows[other]["route"] == path for other in ordered if other != row_idx
            ):
                candidate = f"{base_action}_{method_suffix}"
            elif qualifier:
                candidate = f"{base_action}_{qualifier}"
            else:
                candidate = f"{base_action}_{method_suffix}"

            # Guarantee uniqueness even if two routes still collide.
            if (obj_name, candidate) in used_keys:
                if qualifier and f"_{qualifier}" not in candidate:
                    candidate = f"{base_action}_{qualifier}_{method_suffix}"
                counter = 2
                stem = candidate
                while (obj_name, candidate) in used_keys:
                    candidate = f"{stem}_{counter}"
                    counter += 1

            seen_paths.add(path)
            used_keys.add((obj_name, candidate))
            row["action"] = candidate


def _format_ownership_parent(
    parent_name: str,
    parent_owner_field: str | None,
    existing_parent: str | None,
    link_field: str,
) -> str:
    """Format parent-ownership provenance cleanly without repeated 'via' phrases."""
    if existing_parent and existing_parent.endswith(")"):
        return f"{existing_parent[:-1]} -> {link_field})"
    if existing_parent:
        return f"{existing_parent} ({link_field})"
    return f"{parent_name}.{parent_owner_field} ({link_field})"


def _resolve_model_ownership(
    facts: dict[str, Any],
) -> tuple[dict[str, str | None], dict[str, str], dict[str, str]]:
    """Resolve direct ownership fields and transitive ownership-through-parent (e.g. Report via Project)."""
    raw_models = [
        m for m in facts.get("models", []) if isinstance(m, dict) and m.get("name")
    ]
    ownership_fields: dict[str, str | None] = {}
    ownership_parents: dict[str, str] = {}
    slug_to_model: dict[str, str] = {}
    models_fields = {str(m["name"]): list(m.get("fields") or []) for m in raw_models}

    for m in raw_models:
        name = str(m["name"])
        slug = _slugify(name)
        slug_to_model[slug] = name
        if slug.endswith("s") and len(slug) > 1:
            slug_to_model.setdefault(slug[:-1], name)
        else:
            slug_to_model.setdefault(f"{slug}s", name)

        direct = m.get("ownership_field")
        if not direct:
            fields = m.get("fields") or []
            for candidate in DIRECT_OWNERSHIP_CANDIDATES:
                if candidate in fields:
                    direct = candidate
                    break
            else:
                direct = pick_ownership_field(list(fields), models_fields)
        ownership_fields[name] = direct

    # Propagate ownership through parent foreign keys (e.g. project_id -> Project.owner_id).
    for _ in range(len(raw_models)):
        changed = False
        for m in raw_models:
            name = str(m["name"])
            if ownership_fields.get(name):
                continue
            for field_name in m.get("fields") or []:
                field_str = str(field_name)
                if not field_str.endswith("_id") or len(field_str) <= 3:
                    continue
                target_slug = _slugify(field_str[:-3])
                parent_name = slug_to_model.get(target_slug)
                if parent_name and parent_name != name and ownership_fields.get(parent_name):
                    ownership_fields[name] = field_str
                    ownership_parents[name] = _format_ownership_parent(
                        parent_name,
                        ownership_fields[parent_name],
                        ownership_parents.get(parent_name),
                        field_str,
                    )
                    changed = True
                    break
        if not changed:
            break

    return ownership_fields, ownership_parents, slug_to_model


def _expected_object_routes(facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Build normalized metadata rows for every facts.json route attached to an object."""
    ownership_fields, ownership_parents, slug_to_model = _resolve_model_ownership(facts)
    rows: list[dict[str, Any]] = []
    for route_entry in facts.get("routes", []):
        if not isinstance(route_entry, dict):
            continue
        obj_name = route_entry.get("object")
        if not obj_name:
            continue
        method = str(route_entry.get("method", "")).upper()
        route_path = str(route_entry.get("route", ""))
        action = derive_action_name(route_entry)
        path_params = list(route_entry.get("path_params") or [])

        ownership_field = route_entry.get("ownership_field") or ownership_fields.get(obj_name)
        ownership_parent = ownership_parents.get(obj_name)

        # Also infer parent ownership from route path params (e.g. /projects/{project_id}/notes/{id}).
        if not ownership_field:
            for param in path_params:
                param_str = str(param)
                if param_str.endswith("_id") and len(param_str) > 3:
                    parent_name = slug_to_model.get(_slugify(param_str[:-3]))
                    if parent_name and ownership_fields.get(parent_name):
                        ownership_field = param_str
                        ownership_parent = _format_ownership_parent(
                            parent_name,
                            ownership_fields[parent_name],
                            ownership_parents.get(parent_name),
                            param_str,
                        )
                        break

        row_data: dict[str, Any] = {
            "object": obj_name,
            "action": action,
            "route": route_path,
            "method": method,
            "path_params": path_params,
            "request_model": route_entry.get("request_model"),
            "requires_auth": bool(route_entry.get("requires_auth", True)),
            "guards": list(route_entry.get("guards") or []),
            "ownership_field": ownership_field,
        }
        if ownership_parent:
            row_data["ownership_parent"] = ownership_parent
        rows.append(row_data)
    _disambiguate_actions(rows)
    return rows


def is_low_confidence(
    cell: dict[str, Any],
    threshold: float = LOW_CONFIDENCE_THRESHOLD,
) -> bool:
    """Return True if a matrix cell's confidence is below the verification threshold (< 0.7)."""
    conf = cell.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)):
        return True
    return float(conf) < threshold


def get_low_confidence_cells(
    cells: list[dict[str, Any]],
    threshold: float = LOW_CONFIDENCE_THRESHOLD,
) -> list[dict[str, Any]]:
    """Return all cells with confidence < threshold (tagged for human verification)."""
    return [cell for cell in cells if is_low_confidence(cell, threshold=threshold)]


def validate_intended_matrix(
    cells: Any,
    facts: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Validate and normalize intended_matrix.json cells against the Snitch data contract."""
    if not isinstance(cells, list) or not cells:
        raise InferenceError("Intended matrix must be a non-empty JSON list.")

    normalized: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for idx, raw in enumerate(cells):
        if not isinstance(raw, dict):
            raise InferenceError(f"Cell at index {idx} must be a JSON object.")

        missing = REQUIRED_CELL_KEYS - set(raw.keys())
        if missing:
            raise InferenceError(f"Cell at index {idx} is missing keys: {sorted(missing)}")

        for str_key in ("object", "action", "route", "reason"):
            val = raw.get(str_key)
            if not isinstance(val, str) or not val.strip():
                raise InferenceError(f"Cell {idx} field '{str_key}' must be a non-empty string.")

        raw_method = raw.get("method")
        if not isinstance(raw_method, str) or raw_method.strip().upper() not in VALID_METHODS:
            raise InferenceError(f"Cell {idx} has invalid HTTP method: {raw_method!r}")
        method = raw_method.strip().upper()

        raw_role = raw.get("role")
        if not isinstance(raw_role, str) or raw_role.strip().lower() not in ROLES:
            raise InferenceError(f"Cell {idx} has invalid role: {raw_role!r}")
        role = raw_role.strip().lower()

        raw_intended = raw.get("intended")
        if not isinstance(raw_intended, str) or raw_intended.strip().upper() not in VALID_INTENDED:
            raise InferenceError(f"Cell {idx} has invalid intended value: {raw_intended!r}")
        intended = raw_intended.strip().upper()

        conf = raw.get("confidence")
        if isinstance(conf, bool) or not isinstance(conf, (int, float)):
            raise InferenceError(f"Cell {idx} field 'confidence' must be numeric.")
        conf_float = float(conf)
        if not (0.0 <= conf_float <= 1.0):
            raise InferenceError(f"Cell {idx} field 'confidence' must be within [0, 1].")

        reason_text = raw["reason"].strip()
        if conf_float < LOW_CONFIDENCE_THRESHOLD and "verify" not in reason_text.lower():
            reason_text = f"{VERIFY_TAG} {reason_text}"

        cell = {
            "object": raw["object"].strip(),
            "action": raw["action"].strip(),
            "route": raw["route"].strip(),
            "method": method,
            "role": role,
            "intended": intended,
            "reason": reason_text,
            "confidence": round(conf_float, 4),
        }
        cell_key = (cell["object"], cell["action"], cell["role"])
        if cell_key in seen_keys:
            raise InferenceError(f"Duplicate cell for {cell_key}.")
        seen_keys.add(cell_key)
        normalized.append(cell)

    if facts is not None:
        expected_rows = _expected_object_routes(facts)
        role_rank = {role: pos for pos, role in enumerate(ROLES)}
        row_order: dict[tuple[str, str], int] = {}
        for pos, row in enumerate(expected_rows):
            row_key = (row["object"], row["action"])
            row_order[row_key] = pos
            for role in ROLES:
                if (row["object"], row["action"], role) not in seen_keys:
                    raise InferenceError(
                        f"Intended matrix is missing cell for object={row['object']}, "
                        f"action={row['action']}, role={role}."
                    )
        unexpected = {
            (cell["object"], cell["action"])
            for cell in normalized
            if (cell["object"], cell["action"]) not in row_order
        }
        if unexpected:
            raise InferenceError(f"Intended matrix contains unexpected rows: {sorted(unexpected)}")
        row_by_key = {(row["object"], row["action"]): row for row in expected_rows}
        for cell in normalized:
            row = row_by_key.get((cell["object"], cell["action"]))
            if row is None:
                continue
            # The engine sends requests to the cell's route, so it must be the real one.
            # (object, action) points to exactly one route in the code: if the LLM copied
            # the route or method wrong, take them from the code and keep its decision.
            cell["route"] = row["route"]
            cell["method"] = row["method"]
            cap: float | None = None
            if row.get("ownership_parent") and cell["role"] in ("owner", "other"):
                cap = 0.65 if cell["role"] == "owner" else 0.60
            elif (
                row.get("ownership_field") in AUTHOR_OWNERSHIP_FIELDS
                and row.get("method") == "GET"
                and cell["role"] == "other"
            ):
                cap = 0.60
            if cap is not None:
                cell["confidence"] = round(min(cell["confidence"], cap), 4)
                if (
                    cell["confidence"] < LOW_CONFIDENCE_THRESHOLD
                    and "verify" not in cell["reason"].lower()
                ):
                    cell["reason"] = f"{VERIFY_TAG} {cell['reason']}"

        # On a route without an object id (e.g. POST /refunds, GET /orders) "owner" and
        # "other" are the same kind of caller: a normal logged-in user, and no object of
        # anyone's is named. So they must get the same answer. An LLM sometimes says DENY for
        # "other" there, which only adds grey cells; follow the "owner" decision.
        by_key = {(c["object"], c["action"], c["role"]): c for c in normalized}
        for row in expected_rows:
            owner_cell = by_key.get((row["object"], row["action"], "owner"))
            if (
                row["method"] == "GET"
                and "{" in row["route"]
                and (row.get("ownership_field") or _has_person_reference(facts, row["object"]))
                and not row.get("ownership_parent")
                and not _is_admin_only_row(row)
                and owner_cell is not None
                and owner_cell["intended"] == "DENY"
            ):
                # An owner reading their own object is the whole point of owning it. A DENY
                # here would turn the normal 200 into a false red cell.
                owner_cell["intended"] = "ALLOW"
                owner_cell["reason"] = f"The owner can read their own {row['object']}."
            anon_cell = by_key.get((row["object"], row["action"], "anon"))
            if anon_cell is not None and anon_cell["intended"] == "ALLOW":
                # Whatever someone who is not logged in may do, a logged-in user may do too.
                # A DENY there would make the same harmless answer red for one and green
                # for the other.
                for role in ("owner", "other"):
                    user_cell = by_key.get((row["object"], row["action"], role))
                    if user_cell is not None and user_cell["intended"] == "DENY":
                        user_cell["intended"] = "ALLOW"
                        user_cell["reason"] = (
                            f"Anyone may {row['action']} without logging in, so a logged-in "
                            f"user ({role}) may too."
                        )
                        user_cell["confidence"] = anon_cell["confidence"]
            if "{" in row["route"]:
                continue
            owner_cell = by_key.get((row["object"], row["action"], "owner"))
            other_cell = by_key.get((row["object"], row["action"], "other"))
            if owner_cell and other_cell and other_cell["intended"] != owner_cell["intended"]:
                other_cell["intended"] = owner_cell["intended"]
                other_cell["reason"] = (
                    f"Same as owner: on {row['method']} {row['route']} no one's object is "
                    f"involved, so any normal user is treated alike."
                )
                other_cell["confidence"] = owner_cell["confidence"]

        normalized.sort(
            key=lambda c: (
                row_order[(c["object"], c["action"])],
                role_rank[c["role"]],
            )
        )

    return normalized


def _has_person_reference(facts: dict[str, Any], object_name: str) -> bool:
    """True if the model has an `<x>_id` field that is not another object of the app.

    customer_id, patient_id, member_id...: the object belongs to a person, even though the
    field is not one of the owner names Snitch knows. project_id (a Project model) does not count.
    """
    models = [m for m in facts.get("models", []) if isinstance(m, dict) and m.get("name")]
    models_fields = {str(m["name"]): list(m.get("fields") or []) for m in models}
    for model in models:
        if model["name"] != object_name:
            continue
        for field_name in model.get("fields") or []:
            text = str(field_name)
            if not text.endswith("_id") or len(text) <= 3:
                continue
            # No model of that name (customer_id in a shop), or a user-like one: a person.
            # client_id -> Client(name, vat), a company, is not.
            if names_a_person(text, models_fields):
                return True
    return False


def is_admin_path(route_path: Any) -> bool:
    """True if a path has an "admin" segment: /admin/users, but also /api/v1/admin/users."""
    return "admin" in [seg.lower() for seg in str(route_path or "").strip("/").split("/")]


def _is_admin_only_row(row: dict[str, Any]) -> bool:
    """Admin-scoped by its guards, path, action or request body (same test as the rules)."""
    guards = [str(g).lower() for g in row.get("guards") or []]
    return (
        any("admin" in g for g in guards)
        or is_admin_path(row.get("route"))
        or row.get("action") == "update_role"
        or "role" in str(row.get("request_model") or "").lower()
    )


def _decide_cell_policy(row: dict[str, Any], role: str) -> tuple[str, str, float]:
    """Deterministic fallback policy matching least-privilege API expectations."""
    obj_name = row["object"]
    action = row["action"]
    route_path = row["route"]
    method = row["method"]
    ownership_field = row["ownership_field"]
    ownership_parent = row.get("ownership_parent")
    path_params = row["path_params"]
    requires_auth = row["requires_auth"]
    guards = [str(g).lower() for g in row["guards"]]
    request_model = str(row.get("request_model") or "").lower()

    is_admin_only = (
        any("admin" in g for g in guards)
        or is_admin_path(route_path)
        or action == "update_role"
        or "role" in request_model
    )

    # Owned by a person (owner_id / user_id / customer_id ...), named by its id: private data,
    # even when the code forgot to ask for a login. Authored content (author_id) is not.
    privately_owned = bool(
        ownership_field
        and path_params
        and not ownership_parent
        and ownership_field not in AUTHOR_OWNERSHIP_FIELDS
    )
    # Owned through a parent (a Note through its Project's owner_id), named by its id: also
    # private, even on a route that forgot the login. Otherwise "no login, so public" would
    # make a leak of someone's note green.
    owned_via_parent = bool(ownership_field and path_params and ownership_parent)

    if role == "anon":
        if requires_auth or is_admin_only:
            return ("DENY", f"Route {route_path} requires an authenticated user.", 0.98)
        if privately_owned or owned_via_parent:
            whose = f"is owned via {ownership_parent}" if owned_via_parent else f"has {ownership_field}"
            return (
                "DENY",
                f"{VERIFY_TAG} {obj_name} {whose}, so it belongs to a user, but "
                f"{route_path} asks for no login; someone who is not logged in should not {action} it.",
                0.65 if privately_owned else 0.60,
            )
        return ("ALLOW", f"Route {route_path} does not require authentication.", 0.9)

    if not requires_auth and not is_admin_only and not privately_owned and not owned_via_parent:
        # Anyone may call it without logging in, so the code treats it as public: a
        # logged-in user may too (otherwise a public page would turn into a red cell).
        return (
            "ALLOW",
            f"Route {route_path} needs no login, so it is public and {role} may {action} {obj_name} too.",
            0.85,
        )

    if is_admin_only:
        if role == "admin":
            return ("ALLOW", f"Administrators are authorized to {action} on {obj_name}.", 0.97)
        return (
            "DENY",
            f"Action {action} on {obj_name} is an administrative operation restricted to admin.",
            0.96,
        )

    if ownership_field and path_params:
        if role == "owner":
            if ownership_parent:
                return (
                    "ALLOW",
                    f"{VERIFY_TAG} {obj_name} appears owned via {ownership_parent}, so the parent owner can likely {action} this resource.",
                    0.65,
                )
            return (
                "ALLOW",
                f"The owner of the {obj_name} can {action} their own resource.",
                0.98,
            )
        if role == "other":
            if ownership_parent:
                return (
                    "DENY",
                    f"{VERIFY_TAG} {obj_name} appears owned via {ownership_parent}, so another user likely should not {action} someone else's {obj_name}.",
                    0.60,
                )
            if method == "GET" and ownership_field in AUTHOR_OWNERSHIP_FIELDS:
                return (
                    "DENY",
                    f"{VERIFY_TAG} {obj_name} has {ownership_field}, so reading another user's {obj_name} may be restricted or public.",
                    0.60,
                )
            return (
                "DENY",
                f"{obj_name} has {ownership_field}, so another user must not {action} someone else's {obj_name}.",
                0.96,
            )
        if role == "admin":
            if not is_admin_only and method in ("DELETE", "PUT", "PATCH"):
                return (
                    "ALLOW",
                    f"{VERIFY_TAG} Admin can probably {action} {obj_name}, but route guards do not explicitly confirm admin override.",
                    0.55,
                )
            return ("ALLOW", f"An administrator may {action} any {obj_name} for moderation.", 0.9)

    # A guess: no owner field is known. The engine may still find, at scan time, that the
    # object belongs to a company (engine/core.py _company_scope), so the guess is tagged.
    return ("ALLOW", f"{NO_OWNER_TAG} Any logged-in user ({role}) can {action} {obj_name}.", 0.92)


def infer_intended_matrix_heuristic(facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Build intended_matrix.json deterministically without calling an LLM."""
    expected_rows = _expected_object_routes(facts)
    if not expected_rows:
        raise InferenceError("No object-scoped routes found in facts.json.")

    cells: list[dict[str, Any]] = []
    for row in expected_rows:
        for role in ROLES:
            intended, reason, confidence = _decide_cell_policy(row, role)
            cells.append(
                {
                    "object": row["object"],
                    "action": row["action"],
                    "route": row["route"],
                    "method": row["method"],
                    "role": role,
                    "intended": intended,
                    "reason": reason,
                    "confidence": confidence,
                }
            )
    return validate_intended_matrix(cells, facts=facts)


def _backfill_missing_cells(
    raw_cells: Any,
    *,
    facts: dict[str, Any],
    expected_rows: list[dict[str, Any]],
) -> list[dict[str, Any]] | None:
    """Validate partial LLM cells and fill any omitted (object, action, role) entries heuristically."""
    partial = validate_intended_matrix(raw_cells, facts=None)
    row_by_key = {(row["object"], row["action"]): row for row in expected_rows}
    known: dict[tuple[str, str, str], dict[str, Any]] = {
        (c["object"], c["action"], c["role"]): c
        for c in partial
        if (c["object"], c["action"]) in row_by_key
    }
    if not known:
        return None

    filled: list[dict[str, Any]] = []
    for row in expected_rows:
        for role in ROLES:
            cell_key = (row["object"], row["action"], role)
            if cell_key not in known:
                intended, reason, confidence = _decide_cell_policy(row, role)
                filled.append(
                    {
                        "object": row["object"],
                        "action": row["action"],
                        "route": row["route"],
                        "method": row["method"],
                        "role": role,
                        "intended": intended,
                        "reason": f"{reason} [heuristic fallback]",
                        "confidence": confidence,
                    }
                )
    return validate_intended_matrix(list(known.values()) + filled, facts=facts)


RATE_LIMIT_RETRIES = 3  # how many times to wait and try again after "429 too many requests"
MAX_RATE_LIMIT_WAIT = 60.0
GIVE_UP_AFTER_WAIT = 120.0  # the provider asks for a longer wait: stop instead
_sleep = time.sleep  # tests replace it, so they never really wait
_TRY_AGAIN = re.compile(r"try again in\s+(?:(\d+)m)?\s*([\d.]+)\s*(ms|s)?", re.IGNORECASE)


def rate_limit_wait(exc: Exception) -> float | None:
    """Seconds to wait if exc is a 429 rate-limit error (as the provider asks), else None.

    Groq writes e.g. "Please try again in 3.6s" or "in 1m2.5s"; otherwise wait 10 s.
    """
    status = getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)
    if status != 429 and "429" not in str(exc)[:20]:
        return None
    match = _TRY_AGAIN.search(str(exc))
    if not match:
        return 10.0
    minutes, amount, unit = match.groups()
    seconds = float(amount) / (1000 if unit == "ms" else 1) + 60 * int(minutes or 0)
    if seconds > GIVE_UP_AFTER_WAIT:
        # e.g. a daily token limit ("try again in 12m14s"): a few 60 s waits cannot help,
        # so fail now with the provider's message instead of waiting for minutes.
        return None
    return min(seconds + 0.5, MAX_RATE_LIMIT_WAIT)


def _request_llm_raw_cells(
    *,
    client: Any,
    model: str,
    system_prompt: str,
    user_payload: dict[str, Any],
) -> Any:
    """Send a single strict-JSON request to the LLM client and extract raw cell objects."""
    for waits_left in range(RATE_LIMIT_RETRIES, -1, -1):
        try:
            response = client.chat.completions.create(
                model=model,
                temperature=0,
                store=False,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
                ],
            )
            break
        except Exception as exc:
            wait = rate_limit_wait(exc)
            if wait is None or waits_left == 0:
                raise InferenceError(f"LLM request failed: {exc}") from exc
            print(f"LLM rate limit: waiting {wait:.1f}s, as the provider asks.")
            _sleep(wait)

    choices = getattr(response, "choices", None) or []
    if not choices or not getattr(choices[0], "message", None):
        raise InferenceError("LLM returned an empty response.")

    content = choices[0].message.content
    if not isinstance(content, str) or not content.strip():
        raise InferenceError("LLM returned empty message content.")

    try:
        parsed = json.loads(content)
    except json.JSONDecodeError as exc:
        raise InferenceError(f"LLM did not return valid strict JSON: {exc}") from exc

    if isinstance(parsed, dict):
        return parsed.get("cells") or parsed.get("intended_matrix") or parsed.get("matrix")
    if isinstance(parsed, list):
        return parsed
    return None


def _call_llm_for_matrix(
    facts: dict[str, Any],
    *,
    client: Any,
    model: str,
    require_llm: bool = False,
    max_attempts: int = 3,
) -> tuple[list[dict[str, Any]], str]:
    """Ask the LLM for the intended matrix, one small request per object.

    One request for the whole app means one long JSON answer, and on bigger apps the
    model tends to drop a cell, which fails the whole answer. Per object, each answer is
    short; if one object fails, only that object is asked again (up to max_attempts).

    require_llm=True: any object the LLM cannot answer raises InferenceError.
    Otherwise missing cells are filled with the built-in rules, and an object the LLM
    cannot answer at all gets the rules, both marked "[heuristic fallback]".
    """
    expected_rows = _expected_object_routes(facts)
    if not expected_rows:
        raise InferenceError("No object-scoped routes found in facts.json.")

    system_prompt = (
        "You are an API authorization policy analyzer. "
        "Given static route and model facts, decide the INTENDED authorization policy "
        "(what SHOULD be allowed or denied in a secure application, not whether guards currently look weak). "
        "Return STRICT JSON ONLY as {\"cells\": [...]}. "
        "Generate exactly one cell for every (object, action) row and every role in [\"owner\", \"other\", \"admin\", \"anon\"]. "
        "Each cell must have exact keys: object, action, route, method, role, intended (ALLOW or DENY), "
        "reason (one short sentence), confidence (number between 0 and 1). "
        "Apply standard least-privilege RBAC and object-ownership principles: "
        "1) Unauthenticated (anon) requests should be DENY when authentication is required. "
        "2) Routes operating on an instance of a user-owned resource (models with a direct ownership_field OR "
        "transitive ownership through a parent model via ownership_parent / <parent>_id foreign keys or parent path parameters) "
        "should ALLOW owner and admin, and DENY other users. "
        "Routes WITHOUT an object id in the path (creating a new object, or listing) involve no one's existing object, "
        "so owner and other are both just normal logged-in users there and must get the SAME answer "
        "(e.g. any logged-in user may create their own order or refund request). "
        "Decision or workflow actions on an object (approve, reject, verify, publish, refund, assign, close, and similar) "
        "mean someone judges the object, so its owner judging their own request is a conflict of interest: "
        "these are staff-only (ALLOW admin, DENY owner, other and anon) even when the route has no admin guard. "
        "3) Administrative, privilege-management, or moderation operations and admin-scoped endpoints "
        "should ALLOW admin only and DENY owner, other, and anon. "
        "4) Calibrate confidence: use >= 0.90 when guards or direct ownership_field are explicit; "
        "use < 0.70 (e.g. 0.55-0.65) and prefix reason with \"[verify]\" whenever ownership is inferred indirectly through a parent model (ownership_parent), "
        "for GET as other on authored content models (author_id/creator_id/created_by) where reading might be public, "
        "or when static facts do not confirm whether admin may mutate or delete a user-owned resource without an explicit admin guard, while still setting intended to ALLOW or DENY so the cell is tested."
    )
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in expected_rows:
        groups.setdefault(str(row["object"]), []).append(row)

    all_cells: list[dict[str, Any]] = []
    filled_by_rules: list[str] = []  # objects whose cells came (partly) from the rules
    for obj_name, rows in groups.items():
        group_facts = {
            **facts,
            "routes": [r for r in facts.get("routes", []) if isinstance(r, dict) and r.get("object") == obj_name],
        }
        user_payload = {"roles": list(ROLES), "models": facts.get("models", []), "rows": rows}
        cells, used_rules = _ask_llm_for_group(
            group_facts,
            obj_name=obj_name,
            rows=rows,
            client=client,
            model=model,
            system_prompt=system_prompt,
            user_payload=user_payload,
            require_llm=require_llm,
            max_attempts=max_attempts,
        )
        all_cells += cells
        if used_rules:
            filled_by_rules.append(obj_name)

    validated = validate_intended_matrix(all_cells, facts=facts)
    if len(filled_by_rules) == len(groups):
        return validated, "Inference: heuristic fallback"
    if filled_by_rules:
        return validated, f"Inference: LLM ({model}) with heuristic fallback for missing cells"
    return validated, f"Inference: LLM ({model})"


def _ask_llm_for_group(
    group_facts: dict[str, Any],
    *,
    obj_name: str,
    rows: list[dict[str, Any]],
    client: Any,
    model: str,
    system_prompt: str,
    user_payload: dict[str, Any],
    require_llm: bool,
    max_attempts: int,
) -> tuple[list[dict[str, Any]], bool]:
    """Cells for one object: (cells, True if the built-in rules had to fill anything in)."""
    wanted = {(str(r["object"]), str(r["action"])) for r in rows}
    last_error: InferenceError | None = None
    raw_cells: Any = None
    for _ in range(max_attempts):
        try:
            raw_cells = _request_llm_raw_cells(
                client=client, model=model, system_prompt=system_prompt, user_payload=user_payload,
            )
            if isinstance(raw_cells, list):  # keep only this object's cells
                raw_cells = [
                    c for c in raw_cells
                    if isinstance(c, dict) and (str(c.get("object")), str(c.get("action"))) in wanted
                ]
            return validate_intended_matrix(raw_cells, facts=group_facts), False
        except InferenceError as exc:
            last_error = exc

    assert last_error is not None
    if require_llm:
        raise InferenceError(f"{obj_name}: {last_error}") from last_error
    if "missing cell" in str(last_error) and isinstance(raw_cells, list) and raw_cells:
        backfilled = _backfill_missing_cells(raw_cells, facts=group_facts, expected_rows=rows)
        if backfilled is not None:
            print(f"Warning: {obj_name}: {last_error} Filling missing cells with heuristic fallback.")
            return backfilled, True
    print(f"Warning: {obj_name}: {last_error}; falling back to heuristic rules for it.")
    rules = infer_intended_matrix_heuristic(group_facts)
    for cell in rules:
        cell["reason"] = f"{cell['reason']} [heuristic fallback]"
    return rules, True


def infer_intended_matrix(
    facts_or_path: dict[str, Any] | str | os.PathLike[str] = "output/facts.json",
    output_file: str | None = "output/intended_matrix.json",
    *,
    client: Any = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    require_llm: bool = False,
) -> list[dict[str, Any]]:
    """Infer intended_matrix.json from facts.json using an LLM client (with heuristic fallback if no key is configured)."""
    facts = _load_facts(facts_or_path)
    dotenv = _read_dotenv()

    resolved_api_key = api_key or _lookup_setting("SNITCH_LLM_API_KEY", "OPENAI_API_KEY", dotenv=dotenv)
    resolved_model = model or _lookup_setting("SNITCH_LLM_MODEL", "OPENAI_MODEL", dotenv=dotenv) or DEFAULT_MODEL
    resolved_base_url = base_url or _lookup_setting("SNITCH_LLM_BASE_URL", "OPENAI_BASE_URL", dotenv=dotenv)

    if client is not None:
        cells, source_label = _call_llm_for_matrix(
            facts,
            client=client,
            model=resolved_model,
            require_llm=require_llm,
        )
    elif resolved_api_key:
        sdk_kwargs: dict[str, Any] = {
            "api_key": resolved_api_key,
            "timeout": 20,
            "max_retries": 0,
        }
        if resolved_base_url:
            sdk_kwargs["base_url"] = resolved_base_url
        llm_client = OpenAI(**sdk_kwargs)
        cells, source_label = _call_llm_for_matrix(
            facts,
            client=llm_client,
            model=resolved_model,
            require_llm=require_llm,
        )
    else:
        if require_llm:
            raise InferenceError(
                "No LLM API key configured (set OPENAI_API_KEY or SNITCH_LLM_API_KEY, or pass client=...)."
            )
        cells = infer_intended_matrix_heuristic(facts)
        source_label = "Inference: heuristic fallback"

    print(source_label)
    low_conf = get_low_confidence_cells(cells)
    if low_conf:
        print(
            f"Flagged {len(low_conf)} low-confidence cell(s) "
            f"(< {LOW_CONFIDENCE_THRESHOLD}) as 'verify'"
        )

    if output_file:
        output_dir = os.path.dirname(output_file)
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(cells, f, indent=4, ensure_ascii=False)

    return cells
