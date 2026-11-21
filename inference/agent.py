import json
import os
from typing import Any

from openai import OpenAI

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

_ENV_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    ".env",
)


class InferenceError(RuntimeError):
    """Raised when intended-matrix inference fails or produces invalid contract JSON."""


def _read_dotenv(env_path: str = _ENV_PATH) -> dict[str, str]:
    """Read simple KEY=VALUE pairs from .env if present."""
    if not os.path.isfile(env_path):
        return {}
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
    for name in names:
        env_val = os.environ.get(name)
        if env_val and env_val.strip():
            return env_val.strip()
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


def derive_action_name(route_entry: dict[str, Any]) -> str:
    """Derive a stable action name (read, list, create, delete, update, update_role) for a route."""
    method = str(route_entry.get("method", "")).upper()
    route_path = str(route_entry.get("route", ""))
    path_params = route_entry.get("path_params") or []

    if method == "GET":
        return "read" if path_params else "list"
    if method == "POST":
        return "create"
    if method == "DELETE":
        return "delete"
    if method in ("PUT", "PATCH"):
        segments = [seg for seg in route_path.strip("/").split("/") if seg]
        if (
            len(segments) >= 2
            and not (segments[-1].startswith("{") and segments[-1].endswith("}"))
            and any(seg.startswith("{") and seg.endswith("}") for seg in segments[:-1])
        ):
            return f"update_{segments[-1].lower()}"
        return "update"
    return method.lower()


def _expected_object_routes(facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Build normalized metadata rows for every facts.json route attached to an object."""
    models = {
        m["name"]: m
        for m in facts.get("models", [])
        if isinstance(m, dict) and m.get("name")
    }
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
        ownership_field = route_entry.get("ownership_field") or (
            models.get(obj_name, {}).get("ownership_field")
        )
        rows.append(
            {
                "object": obj_name,
                "action": action,
                "route": route_path,
                "method": method,
                "path_params": list(route_entry.get("path_params") or []),
                "request_model": route_entry.get("request_model"),
                "requires_auth": bool(route_entry.get("requires_auth", True)),
                "guards": list(route_entry.get("guards") or []),
                "ownership_field": ownership_field,
            }
        )
    return rows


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

        cell = {
            "object": raw["object"].strip(),
            "action": raw["action"].strip(),
            "route": raw["route"].strip(),
            "method": method,
            "role": role,
            "intended": intended,
            "reason": raw["reason"].strip(),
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
        normalized.sort(
            key=lambda c: (
                row_order[(c["object"], c["action"])],
                role_rank[c["role"]],
            )
        )

    return normalized


def _decide_cell_policy(row: dict[str, Any], role: str) -> tuple[str, str, float]:
    """Deterministic fallback policy matching least-privilege API expectations."""
    obj_name = row["object"]
    action = row["action"]
    route_path = row["route"]
    method = row["method"]
    ownership_field = row["ownership_field"]
    path_params = row["path_params"]
    requires_auth = row["requires_auth"]
    guards = [str(g).lower() for g in row["guards"]]
    request_model = str(row.get("request_model") or "").lower()

    is_admin_only = (
        any("admin" in g for g in guards)
        or route_path.startswith("/admin")
        or action == "update_role"
        or "role" in request_model
    )

    if role == "anon":
        if requires_auth or is_admin_only:
            return ("DENY", f"Route {route_path} requires an authenticated user.", 0.98)
        return ("ALLOW", f"Route {route_path} does not require authentication.", 0.9)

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
            return ("ALLOW", f"The owner of the {obj_name} can {action} their own resource.", 0.98)
        if role == "other":
            return (
                "DENY",
                f"{obj_name} has {ownership_field}, so another user must not {action} someone else's {obj_name}.",
                0.96,
            )
        if role == "admin":
            if method == "DELETE":
                return (
                    "ALLOW",
                    f"An administrator can usually {action} any {obj_name}, though ownership guards should still be verified.",
                    0.75,
                )
            return ("ALLOW", f"An administrator may {action} any {obj_name} for moderation.", 0.9)

    return ("ALLOW", f"Any logged-in user ({role}) can {action} {obj_name}.", 0.92)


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


def _call_llm_for_matrix(
    facts: dict[str, Any],
    *,
    client: Any,
    model: str,
) -> list[dict[str, Any]]:
    """Send facts.json to a low-cost LLM and parse strict intended_matrix JSON."""
    expected_rows = _expected_object_routes(facts)
    if not expected_rows:
        raise InferenceError("No object-scoped routes found in facts.json.")

    system_prompt = (
        "You are an API authorization policy analyzer for Snitch. "
        "Given static route and model facts, decide the INTENDED authorization policy "
        "(what SHOULD be allowed or denied in a secure application, not whether guards currently look weak). "
        "Return STRICT JSON ONLY as {\"cells\": [...]}. "
        "Generate exactly one cell for every (object, action) row and every role in [\"owner\", \"other\", \"admin\", \"anon\"]. "
        "Each cell must have exact keys: object, action, route, method, role, intended (ALLOW or DENY), "
        "reason (one short sentence), confidence (number between 0 and 1). "
        "Rules: "
        "1) Unauthenticated (anon) must be DENY when requires_auth is true. "
        "2) Resource routes on models with an ownership_field (e.g. reading/updating/deleting another user's Invoice) must be ALLOW for owner and admin, and DENY for other. "
        "3) Role-changing routes (e.g. update_role) and /admin routes must be ALLOW only for admin and DENY for owner, other, and anon."
    )
    user_payload = {
        "roles": list(ROLES),
        "models": facts.get("models", []),
        "rows": expected_rows,
    }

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
    except Exception as exc:
        raise InferenceError(f"LLM request failed: {exc}") from exc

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
        raw_cells = parsed.get("cells") or parsed.get("intended_matrix") or parsed.get("matrix")
    elif isinstance(parsed, list):
        raw_cells = parsed
    else:
        raw_cells = None

    return validate_intended_matrix(raw_cells, facts=facts)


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
        cells = _call_llm_for_matrix(facts, client=client, model=resolved_model)
    elif resolved_api_key:
        sdk_kwargs: dict[str, Any] = {"api_key": resolved_api_key}
        if resolved_base_url:
            sdk_kwargs["base_url"] = resolved_base_url
        llm_client = OpenAI(**sdk_kwargs)
        cells = _call_llm_for_matrix(facts, client=llm_client, model=resolved_model)
    else:
        if require_llm:
            raise InferenceError(
                "No LLM API key configured (set OPENAI_API_KEY or SNITCH_LLM_API_KEY, or pass client=...)."
            )
        cells = infer_intended_matrix_heuristic(facts)

    if output_file:
        output_dir = os.path.dirname(output_file)
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(cells, f, indent=4, ensure_ascii=False)

    return cells
