import ast
import json
import os
import re
import shlex
import sys
import textwrap
from collections.abc import Iterable
from dataclasses import replace
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

import httpx

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from engine.coverage import (
    build_coverage,
    coverage_line,
    coverage_path_for,
    missing_object_reason,
    missing_role_reason,
    with_unknown_reason,
    write_coverage_json,
)
from engine.http_utils import _extract_auth_headers, _resolve_path
from engine.orchestrator import DEFAULT_CELL_TIMEOUT, run_blocking_cells, unknown_result
from extractor.parser import COMPANY_FIELD_CANDIDATES, extract_from_repo
from inference.agent import (
    NO_OWNER_TAG,
    InferenceError,
    derive_action_name,
    infer_intended_matrix,
    is_admin_path,
    validate_intended_matrix,
)
from oracle.verdict import verdict
from reporter.fixer import populate_fixes
from reporter.poc import SECRET_PLACEHOLDER, build_repro
from provisioner.core import (
    PlantedObject,
    object_id_from,
    same_id,
    ProvisionError,
    fresh_user,
    login,
    new_marker,
    new_probe,
    provision,
    resolve_tokens,
    send_fixing_types,
    write_seed_json,
)

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _is_admin_or_bfla_route(route_entry: dict[str, Any], action: str) -> bool:
    """Return True if a route without ownership_field looks like an admin or role-management route."""
    route_path = str(route_entry.get("route", ""))
    guards = [str(g).lower() for g in (route_entry.get("guards") or [])]
    request_model = str(route_entry.get("request_model") or "").lower()
    return (
        any("admin" in g for g in guards)
        or is_admin_path(route_path)
        or action == "update_role"
        or "role" in request_model
    )


def build_cells_from_facts(
    facts_or_path: dict[str, Any] | str | os.PathLike[str],
) -> list[dict[str, Any]]:
    """Build BOLA/BFLA test cells directly from static extractor facts.json (no LLM)."""
    if isinstance(facts_or_path, (str, os.PathLike)):
        with open(facts_or_path, "r", encoding="utf-8") as f:
            facts = json.load(f)
    else:
        facts = facts_or_path

    model_ownership = {
        m["name"]: m.get("ownership_field")
        for m in facts.get("models", [])
        if isinstance(m, dict) and m.get("name")
    }

    cells: list[dict[str, Any]] = []
    for route_entry in facts.get("routes", []):
        obj_name = route_entry.get("object")
        if not obj_name:
            continue

        ownership_field = route_entry.get("ownership_field") or model_ownership.get(obj_name)
        path_params = route_entry.get("path_params") or []
        route_path = route_entry["route"]
        method = str(route_entry.get("method", "")).upper()
        requires_auth = bool(route_entry.get("requires_auth", True))
        action = derive_action_name(route_entry)

        if ownership_field and path_params:
            if method == "GET":
                cells.append(
                    {
                        "object": obj_name,
                        "action": "read",
                        "route": route_path,
                        "method": "GET",
                        "role": "owner",
                        "intended": "ALLOW",
                    }
                )
                if requires_auth:
                    # A route that needs no login is public: reading it is no breach.
                    for denied_role in ("other", "anon"):
                        cells.append(
                            {
                                "object": obj_name,
                                "action": "read",
                                "route": route_path,
                                "method": "GET",
                                "role": denied_role,
                                "intended": "DENY",
                            }
                        )
            elif method == "DELETE":
                cells.append(
                    {
                        "object": obj_name,
                        "action": "delete",
                        "route": route_path,
                        "method": "DELETE",
                        "role": "other",
                        "intended": "DENY",
                    }
                )
                cells.append(
                    {
                        "object": obj_name,
                        "action": "delete",
                        "route": route_path,
                        "method": "DELETE",
                        "role": "admin",
                        "intended": "ALLOW",
                    }
                )
            elif method in ("PUT", "PATCH"):
                cells.append(
                    {
                        "object": obj_name,
                        "action": "update",
                        "route": route_path,
                        "method": method,
                        "role": "other",
                        "intended": "DENY",
                    }
                )
                cells.append(
                    {
                        "object": obj_name,
                        "action": "update",
                        "route": route_path,
                        "method": method,
                        "role": "admin",
                        "intended": "ALLOW",
                    }
                )
        elif not ownership_field and _is_admin_or_bfla_route(route_entry, action):
            if method == "GET":
                cells.append(
                    {
                        "object": obj_name,
                        "action": action,
                        "route": route_path,
                        "method": "GET",
                        "role": "other",
                        "intended": "DENY",
                    }
                )
                cells.append(
                    {
                        "object": obj_name,
                        "action": action,
                        "route": route_path,
                        "method": "GET",
                        "role": "admin",
                        "intended": "ALLOW",
                    }
                )
                if requires_auth:
                    cells.append(
                        {
                            "object": obj_name,
                            "action": action,
                            "route": route_path,
                            "method": "GET",
                            "role": "anon",
                            "intended": "DENY",
                        }
                    )
            elif method in ("PUT", "PATCH", "POST", "DELETE"):
                cells.append(
                    {
                        "object": obj_name,
                        "action": action,
                        "route": route_path,
                        "method": method,
                        "role": "other",
                        "intended": "DENY",
                    }
                )
                cells.append(
                    {
                        "object": obj_name,
                        "action": action,
                        "route": route_path,
                        "method": method,
                        "role": "admin",
                        "intended": "ALLOW",
                    }
                )

    return cells


def load_intended_matrix(
    matrix_or_path: list[dict[str, Any]] | str | os.PathLike[str],
    facts: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Load intended_matrix.json from disk or a list and validate against the Snitch contract."""
    if isinstance(matrix_or_path, (str, os.PathLike)):
        try:
            with open(matrix_or_path, "r", encoding="utf-8") as f:
                raw_cells = json.load(f)
        except (OSError, ValueError) as exc:
            raise InferenceError(
                f"could not read the saved matrix {os.fspath(matrix_or_path)}: {exc}"
            ) from exc
    else:
        raw_cells = matrix_or_path
    return validate_intended_matrix(raw_cells, facts=facts)


def _load_facts_dict(
    output_file: str,
    facts: dict[str, Any] | None = None,
    facts_file: str | None = None,
    repo_path: str | None = None,
) -> dict[str, Any] | None:
    """Load facts.json as a dict if available from memory, facts_file, or sibling facts.json."""
    if facts is not None:
        return facts
    if facts_file is not None and os.path.isfile(facts_file):
        with open(facts_file, "r", encoding="utf-8") as f:
            return json.load(f)
    if repo_path is not None:
        return None
    output_dir = os.path.dirname(output_file)
    default_facts_path = os.path.join(output_dir, "facts.json") if output_dir else "facts.json"
    if os.path.isfile(default_facts_path):
        with open(default_facts_path, "r", encoding="utf-8") as f:
            return json.load(f)
    return None


def _load_cells_for_run(
    output_file: str,
    facts: dict[str, Any] | None = None,
    facts_file: str | None = None,
    intended_matrix: list[dict[str, Any]] | None = None,
    matrix_file: str | None = None,
    use_inference: bool = False,
    repo_path: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Resolve test cells from intended_matrix, matrix_file, inference, or static facts.json."""
    target_repo = repo_path or REPO_ROOT
    output_dir = os.path.dirname(output_file)
    default_facts_path = os.path.join(output_dir, "facts.json") if output_dir else "facts.json"
    loaded_facts = _load_facts_dict(
        output_file, facts=facts, facts_file=facts_file, repo_path=repo_path
    )
    if loaded_facts is None and repo_path is not None:
        loaded_facts = extract_from_repo(target_repo, output_file=default_facts_path)

    if intended_matrix is not None:
        return validate_intended_matrix(intended_matrix), loaded_facts
    if matrix_file is not None:
        return load_intended_matrix(matrix_file), loaded_facts

    if use_inference:
        if loaded_facts is None:
            loaded_facts = extract_from_repo(target_repo, output_file=default_facts_path)
        default_matrix_path = (
            os.path.join(output_dir, "intended_matrix.json") if output_dir else "intended_matrix.json"
        )
        return infer_intended_matrix(loaded_facts, output_file=default_matrix_path), loaded_facts

    if facts is not None:
        return build_cells_from_facts(facts), loaded_facts
    if facts_file is not None:
        return build_cells_from_facts(facts_file), loaded_facts

    if loaded_facts is None:
        loaded_facts = extract_from_repo(target_repo, output_file=default_facts_path)
    return build_cells_from_facts(loaded_facts), loaded_facts


def is_write_method(method: str) -> bool:
    """Return True if the HTTP method mutates state (POST, PUT, PATCH, DELETE)."""
    return method.strip().upper() in WRITE_METHODS


def _normalize_base_url(base_url: str) -> str:
    """Normalize an application URL (e.g. ':8000' -> 'http://localhost:8000')."""
    url = base_url.strip().rstrip("/")
    if url.startswith(":"):
        return f"http://localhost{url}"
    if "://" not in url:
        return f"http://{url}"
    return url


def _candidate_urls(normalized_url: str) -> list[str]:
    """Return URLs to try for HTTP connections (trying 127.0.0.1 if localhost fails on IPv6)."""
    parts = urlsplit(normalized_url)
    if parts.hostname != "localhost":
        return [normalized_url]
    netloc = f"127.0.0.1:{parts.port}" if parts.port else "127.0.0.1"
    ipv4_url = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return [normalized_url, ipv4_url] if ipv4_url != normalized_url else [normalized_url]


def send(
    token: Any,
    method: str,
    path: str,
    *,
    object_id: Any = None,
    base_url: str = "http://localhost:8000",
    client: httpx.Client | None = None,
    json: Any = None,
) -> dict[str, Any]:
    """Send an HTTP request as user X to object Y and return {'status': int | None, 'body': str}."""
    headers = _extract_auth_headers(token)
    target_path = _resolve_path(path, object_id=object_id)
    req_kwargs: dict[str, Any] = {"headers": headers}
    if json is not None:
        req_kwargs["json"] = json

    if client is not None:
        try:
            response = client.request(method.upper(), target_path, **req_kwargs)
            return {"status": response.status_code, "body": response.text}
        except httpx.HTTPError:
            return {"status": None, "body": ""}

    normalized_url = _normalize_base_url(base_url)
    for candidate_url in _candidate_urls(normalized_url):
        try:
            with httpx.Client(base_url=candidate_url, timeout=10) as owned_client:
                response = owned_client.request(method.upper(), target_path, **req_kwargs)
            return {"status": response.status_code, "body": response.text}
        except httpx.ConnectError:
            continue
        except httpx.HTTPError:
            return {"status": None, "body": ""}
    return {"status": None, "body": ""}


def evaluate_cell(
    cell: dict[str, Any],
    http_status: int | None,
    response_body: str,
    secret: str,
    curl_cmd: str = "",
    object_changed: bool | None = True,
    leak_secret: str = "",
    authenticated: bool | None = None,
) -> dict[str, Any]:
    """Evaluate a single HTTP response via the oracle and return a results.json entry.

    authenticated: whether the request carried a user's token (default: every role but anon).
    """
    method = cell["method"].upper()
    intended = cell["intended"].upper()
    is_write = is_write_method(method)
    if authenticated is None:
        authenticated = cell.get("role") != "anon"

    # Only a secret the caller must NOT see counts. On an ALLOW cell the target's MARKER is
    # something the caller may see, so only another user's MARKER (leak_secret) counts there.
    must_not_see = [leak_secret] if intended == "ALLOW" else [secret, leak_secret]
    secret_found = bool(response_body) and any(s and s in response_body for s in must_not_see)
    status = verdict(
        response={"status": http_status, "body": response_body},
        secret=secret,
        write=is_write,
        intended=intended,
        object_changed=object_changed,
        leak_secret=leak_secret,
        authenticated=authenticated,
        # A 404 can only mean "you may not see it" when the path names an object.
        not_found_is_refusal="{" in str(cell.get("route", "")),
    )
    breach = status == "BREACH"
    poc = (
        {"curl": curl_cmd, "response": response_body, "fix": ""}
        if breach
        else {"curl": "", "response": "", "fix": ""}
    )

    result: dict[str, Any] = {
        "object": cell["object"],
        "action": cell["action"],
        "route": cell["route"],
        "method": method,
        "role": cell["role"],
        "intended": intended,
        "status": status,
        "http_status": http_status,
        "secret_found": secret_found,
        "breach": breach,
        "poc": poc,
    }
    if "reason" in cell:
        result["reason"] = cell["reason"]
    if "confidence" in cell:
        result["confidence"] = cell["confidence"]
    return result


def _no_cookie_jar() -> CookieJar:
    """A cookie jar that refuses to store any cookie."""
    return CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))


def _open_target_session(
    normalized_url: str,
    admin_email: str | None = None,
    admin_password: str | None = None,
    facts: dict[str, Any] | None = None,
    tokens: dict[str, str] | Iterable[str] | str | None = None,
    tokens_file: str | os.PathLike[str] | None = None,
    repo_path: str | None = None,
) -> tuple[httpx.Client, Any]:
    """Connect to the running target HTTP server (trying 127.0.0.1 for localhost) or fail loudly."""
    for candidate_url in _candidate_urls(normalized_url):
        # 50 cells share this client from parallel threads. Snitch logs in with
        # Bearer tokens, so the client never keeps cookies: a shared cookie jar would
        # mix up the owner / other / admin sessions.
        network_client = httpx.Client(
            base_url=candidate_url, timeout=10, cookies=_no_cookie_jar()
        )
        try:
            session = provision(
                network_client,
                admin_email=admin_email,
                admin_password=admin_password,
                facts=facts,
                tokens=tokens,
                tokens_file=tokens_file,
            )
            return network_client, session
        except httpx.ConnectError:
            network_client.close()
        except Exception:
            network_client.close()
            raise

    raise _unreachable(normalized_url, repo_path)


def _unreachable(normalized_url: str, repo_path: str | None) -> ProvisionError:
    port = urlsplit(normalized_url).port or 8000
    hint = "start the app there first"
    if repo_path is None or os.path.abspath(repo_path) == REPO_ROOT:
        # Scanning Snitch's own folder means the demo app, so name its start command.
        hint = f"start the demo app with: uvicorn target_app.main:app --host 127.0.0.1 --port {port}"
    return ProvisionError(f"Target not reachable at {normalized_url}, {hint}")


def preflight(
    base_url: str,
    tokens: dict[str, str] | Iterable[str] | str | None = None,
    tokens_file: str | os.PathLike[str] | None = None,
    repo_path: str | None = None,
    admin_email: str | None = None,
    admin_password: str | None = None,
) -> None:
    """Cheap checks before anything slow or paid (like the LLM): the app answers at all,
    the tokens given (if any) are well formed, and the admin login (if given) works.
    Raises ProvisionError."""
    if bool(admin_email) != bool(admin_password):
        raise ProvisionError("give both --admin-email and --admin-password, or neither")
    parsed_tokens = resolve_tokens(tokens=tokens, tokens_file=tokens_file)  # format, both users, not the same
    # The scan logs the admin in only when no admin token was given (provisioner.provision).
    check_admin = bool(admin_email) and not (parsed_tokens and "admin" in parsed_tokens)
    normalized_url = _normalize_base_url(base_url)
    for candidate_url in _candidate_urls(normalized_url):
        with httpx.Client(base_url=candidate_url, timeout=5) as probe_client:
            try:
                probe_client.get("/")  # any HTTP answer (even 404) means the app is there
            except httpx.ConnectError:
                continue
            except httpx.HTTPError:
                pass  # it answered something (a timeout on "/" is not "nothing is there")
            if check_admin:
                # A wrong admin password is found now, not after the LLM spent its tokens.
                try:
                    login(probe_client, str(admin_email), str(admin_password), "admin")
                except httpx.HTTPError as exc:
                    raise ProvisionError(f"login as admin failed: {exc}") from exc
        return
    raise _unreachable(normalized_url, repo_path)


def _build_curl_cmd(
    normalized_url: str,
    resolved_path: str,
    method: str,
    role: str,
    *,
    has_auth: bool,
    json_body: dict[str, Any] | None = None,
) -> str:
    """Format a reproducible curl command with placeholder auth tokens.

    The URL and the body are shell-quoted: the path comes from the scanned code, and a
    route like /files/$(rm -rf ~)/{id} must not run when someone pastes the line. A plain
    URL is left as it is (shlex.quote only adds quotes when they are needed).
    """
    auth_flag = f" -H 'Authorization: Bearer <{role}_token>'" if has_auth else ""
    body_flag = (
        # Without the Content-Type header curl sends form data and the app answers 422.
        f" -H 'Content-Type: application/json' -d {shlex.quote(json.dumps(json_body, separators=(',', ':')))}"
        if json_body is not None
        else ""
    )
    return f"curl -X {method} {shlex.quote(normalized_url + resolved_path)}{auth_flag}{body_flag}"


def _create_isolated_user(
    active_client: httpx.Client,
    session: Any,
    role: str,
    need_id: bool = True,
) -> Any | None:
    """Create a throw-away user for isolated write tests, returning None if creation fails.

    need_id: a role-change test aims at the user's id, so it needs one; a write test only
    needs the user's token (some apps' sign-up answers without an id).
    """
    try:
        account = fresh_user(active_client, session, role=role)
    except (ProvisionError, httpx.HTTPError):
        return None
    if account is None or (need_id and account.user_id is None):
        return None
    return account


def _extract_role_from_user_payload(data: Any, target_id: Any) -> str | None:
    """Extract target_id's role from a user dict, a list of user dicts, or a wrapper dict."""
    if isinstance(data, dict):
        if "role" in data and (data.get("id") is None or same_id(data.get("id"), target_id)):
            role_val = data.get("role")
            return role_val if isinstance(role_val, str) else None
        for val in data.values():
            if isinstance(val, list):
                found = _extract_role_from_user_payload(val, target_id)
                if found is not None:
                    return found
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and same_id(item.get("id"), target_id) and "role" in item:
                role_val = item.get("role")
                return role_val if isinstance(role_val, str) else None
    return None


def _collect_role_verification_routes(
    cell: dict[str, Any],
    all_cells: list[dict[str, Any]] | None,
) -> list[str]:
    """Collect candidate GET routes (admin list endpoints and user detail endpoints) to verify role change."""
    admin_get_routes: list[str] = []
    object_get_routes: list[str] = []
    if all_cells:
        allowed_admin = {
            str(c.get("route", ""))
            for c in all_cells
            if str(c.get("method", "")).upper() == "GET"
            and c.get("role") == "admin"
            and str(c.get("intended", "")).upper() == "ALLOW"
            and "{" not in str(c.get("route", ""))
        }
        denied_other = {
            str(c.get("route", ""))
            for c in all_cells
            if str(c.get("method", "")).upper() == "GET"
            and c.get("role") == "other"
            and str(c.get("intended", "")).upper() == "DENY"
            and "{" not in str(c.get("route", ""))
        }
        for c in all_cells:
            route = str(c.get("route", ""))
            if str(c.get("method", "")).upper() != "GET" or not route:
                continue
            if route in allowed_admin and route in denied_other:
                if route not in admin_get_routes:
                    admin_get_routes.append(route)
            elif c.get("object") == cell.get("object") and route not in object_get_routes:
                object_get_routes.append(route)

    if "/admin/users" not in admin_get_routes:
        admin_get_routes.append("/admin/users")

    base_user_route = cell["route"].rsplit("/role", 1)[0]
    derived_routes = (
        [base_user_route] if base_user_route and base_user_route != cell["route"] else []
    )

    candidates: list[str] = []
    for route in [*admin_get_routes, *derived_routes, *object_get_routes]:
        if route not in candidates:
            candidates.append(route)
    return candidates


def _admin_only_get_routes(all_cells: list[dict[str, Any]] | None) -> set[str]:
    """GET routes without an id that the matrix gives to admin and refuses to "other"."""
    def routes(role: str, intended: str) -> set[str]:
        return {
            str(c.get("route", ""))
            for c in all_cells or []
            if str(c.get("method", "")).upper() == "GET"
            and c.get("role") == role
            and str(c.get("intended", "")).upper() == intended
            and "{" not in str(c.get("route", ""))
        }

    return routes("admin", "ALLOW") & routes("other", "DENY")


def _verify_role_change_via_get(
    cell: dict[str, Any],
    session: Any,
    target: Any,
    target_id: Any,
    normalized_url: str,
    active_client: httpx.Client,
    all_cells: list[dict[str, Any]] | None = None,
) -> bool | None:
    """Check whether target_id really became 'admin' after the role-change request.

    1. As the admin (if logged in): read the user (or the user list) and look at its role.
    2. Otherwise as the changed user itself, after logging in AGAIN. Many apps put the
       role into the token (a JWT): the token from before the change still says "user",
       so an admin route refuses it even when the role in the database is now "admin".
       A fresh login gets a token with the current role.
    True: the role is admin now (read back, or the fresh token opens an admin-only route).
    False: proven unchanged (read back as not admin, or the FRESH token is refused 403 on
        an admin-only route). Anything an old token says proves nothing.
    None: no way to tell.
    """
    candidates = _collect_role_verification_routes(cell, all_cells)
    admin_only = _admin_only_get_routes(all_cells)

    def look(token: Any, use_access: bool) -> bool | None:
        refused = False
        for candidate_path in candidates:
            has_param = "{" in candidate_path
            verify_resp = send(
                token=token,
                method="GET",
                path=candidate_path,
                object_id=target_id if has_param else None,
                base_url=normalized_url,
                client=active_client,
            )
            if verify_resp["status"] == 200:
                try:
                    parsed = json.loads(verify_resp["body"])
                except (ValueError, TypeError):
                    parsed = None
                found_role = _extract_role_from_user_payload(parsed, target_id)
                if found_role is not None:
                    # "ADMIN", "Admin": apps store the role in any case (an enum's name, say).
                    return found_role.strip().lower() == "admin"
                if use_access and candidate_path in admin_only:
                    return True  # the fresh token opens a route only admins may open
            elif verify_resp["status"] == 403 and use_access and candidate_path in admin_only:
                refused = True
        return False if refused else None

    admin = session.accounts.get("admin")
    if admin is not None:
        found = look(admin, use_access=False)
        if found is not None:
            return found

    email = getattr(target, "email", None)
    password = getattr(target, "password", None)
    if not email or not password:
        return None
    try:
        fresh = login(active_client, email, password, getattr(target, "role", "other"))
    except (ProvisionError, httpx.HTTPError):
        return None
    return look(fresh, use_access=True)


def _no_throwaway_user() -> dict[str, Any]:
    """Response stand-in when a role-change cell could not get its throw-away user."""
    return {
        "status": None,
        "body": "",
        "unknown_reason": "could not create a throw-away user for this role change",
    }


def _execute_role_bfla_cell(
    cell: dict[str, Any],
    session: Any,
    normalized_url: str,
    active_client: httpx.Client,
    all_cells: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], bool | None, str, str]:
    """Execute a role-update BFLA cell with an isolated throw-away user."""
    role = cell["role"]
    method = cell["method"].upper()

    if getattr(session, "injected_tokens", False):
        return (
            {
                "status": None,
                "body": "",
                "unknown_reason": "skipped with --tokens: would change your real account's role",
            },
            False,
            "",
            "",
        )
    if role in ("other", "owner"):
        actor = _create_isolated_user(active_client, session, role)
        if actor is None:
            return _no_throwaway_user(), False, "", ""
        user_or_token = actor
        target_acc = actor  # the user makes itself admin
        target_id = actor.user_id
    elif role == "admin":
        user_or_token = session.accounts.get("admin")
        target_acc = _create_isolated_user(active_client, session, "other")
        if target_acc is None:
            return _no_throwaway_user(), False, "", ""
        target_id = target_acc.user_id
    else:
        user_or_token = None
        target_acc = _create_isolated_user(active_client, session, "other")
        if target_acc is None:
            return _no_throwaway_user(), False, "", ""
        target_id = target_acc.user_id

    payload = {"role": "admin"}
    resolved_path = _resolve_path(cell["route"], object_id=target_id)
    resp = send(
        token=user_or_token,
        method=method,
        path=cell["route"],
        object_id=target_id,
        base_url=normalized_url,
        client=active_client,
        json=payload,
    )
    object_changed: bool | None = False
    if is_write_method(method) and resp["status"] in (200, 201, 204):
        object_changed = _verify_role_change_via_get(
            cell=cell,
            session=session,
            target=target_acc,
            target_id=target_id,
            normalized_url=normalized_url,
            active_client=active_client,
            all_cells=all_cells,
        )

    curl_cmd = _build_curl_cmd(
        normalized_url,
        resolved_path,
        method,
        role,
        has_auth=user_or_token is not None,
        json_body=payload,
    )
    return resp, object_changed, curl_cmd, ""


def _is_role_bfla_cell(cell: dict[str, Any]) -> bool:
    """True for role-change cells (e.g. PUT /users/{user_id}/role)."""
    return cell.get("action") == "update_role" or cell["route"].rstrip("/").endswith("/role")


_PATH_PARAM = re.compile(r"\{[^{}]+\}")

_ID_OR_OWNER_FIELDS = {
    "id",
    "owner_id",
    "user_id",
    "tenant_id",
    "author_id",
    "creator_id",
    "created_by",
}
_NUMERIC_FIELD_HINTS = ("amount", "price", "count", "total")


def _build_write_payload(
    cell: dict[str, Any],
    facts: dict[str, Any] | None = None,
    secret: str = "snitch-probe",
) -> dict[str, Any] | None:
    """Build a minimal valid JSON request body for write cells from facts.json models."""
    method = str(cell.get("method", "")).upper()
    if method not in ("POST", "PUT", "PATCH"):
        return None
    if _is_role_bfla_cell(cell):
        return {"role": "admin"}

    obj_name = cell.get("object")
    route_path = cell.get("route")
    models_by_name = {
        m["name"]: m
        for m in ((facts or {}).get("models") or [])
        if isinstance(m, dict) and m.get("name")
    }

    target_model = None
    for route_entry in (facts or {}).get("routes") or []:
        if (
            isinstance(route_entry, dict)
            and route_entry.get("route") == route_path
            and str(route_entry.get("method", "")).upper() == method
        ):
            req_model_name = route_entry.get("request_model")
            if req_model_name and req_model_name in models_by_name:
                target_model = models_by_name[req_model_name]
                break

    if target_model is None and obj_name in models_by_name:
        target_model = models_by_name[obj_name]

    if target_model is not None:
        payload: dict[str, Any] = {}
        for field in target_model.get("fields") or []:
            field_name = str(field)
            if field_name in _ID_OR_OWNER_FIELDS:
                continue
            if any(hint in field_name.lower() for hint in _NUMERIC_FIELD_HINTS):
                payload[field_name] = 1
            else:
                payload[field_name] = secret
        if payload:
            return payload
    return None


def _route_request_model(cell: dict[str, Any], facts: dict[str, Any] | None) -> str | None:
    """The request body model facts.json lists for this cell's route and method, if any."""
    for route_entry in (facts or {}).get("routes") or []:
        if (
            isinstance(route_entry, dict)
            and route_entry.get("route") == cell.get("route")
            and str(route_entry.get("method", "")).upper() == str(cell.get("method", "")).upper()
        ):
            return route_entry.get("request_model") or None
    return None


def _find_create_route_for_object(
    obj_name: str,
    all_cells: list[dict[str, Any]] | None,
    facts: dict[str, Any] | None,
) -> str | None:
    """Find a non-parameterized POST creation endpoint for obj_name."""
    for route_entry in (facts or {}).get("routes") or []:
        if (
            isinstance(route_entry, dict)
            and route_entry.get("object") == obj_name
            and str(route_entry.get("method", "")).upper() == "POST"
            and not (route_entry.get("path_params") or [])
        ):
            return str(route_entry["route"])
    for cell in all_cells or []:
        if (
            cell.get("object") == obj_name
            and str(cell.get("method", "")).upper() == "POST"
            and "{" not in str(cell.get("route", ""))
        ):
            return str(cell["route"])
    return None


def _plant_extra_object(
    obj_name: str,
    active_client: httpx.Client,
    session: Any,
    all_cells: list[dict[str, Any]] | None,
    facts: dict[str, Any] | None,
) -> PlantedObject | None:
    """Create a fresh planted object for obj_name with a MARKER secret.

    Made by the owner. If a normal user may not create it (hiring an employee is for
    managers only, say) and the admin is logged in, the admin makes it instead, so the
    tests on the object (changing a salary) still run instead of turning grey.
    """
    for maker_role in ("owner", "admin"):
        planted = _plant_as(obj_name, maker_role, active_client, session, all_cells, facts)
        if planted is not None:
            return planted
    return None


def _plant_as(
    obj_name: str,
    maker_role: str,
    active_client: httpx.Client,
    session: Any,
    all_cells: list[dict[str, Any]] | None,
    facts: dict[str, Any] | None,
) -> PlantedObject | None:
    owner_account = session.accounts.get(maker_role)
    if owner_account is None:
        return None
    create_route = _find_create_route_for_object(obj_name, all_cells, facts)
    if create_route is None:
        return None

    secret = new_marker()
    payload = _build_write_payload(
        {"object": obj_name, "method": "POST", "route": create_route},
        facts=facts,
        secret=secret,
    )
    if payload is None:
        return None

    try:
        resp, payload = send_fixing_types(
            lambda body: active_client.post(
                _resolve_path(create_route),
                json=body,
                headers=owner_account.headers,
            ),
            lambda reply: (reply.status_code, reply.text),
            payload,
            text=secret,
        )
    except httpx.HTTPError:
        return None
    if resp.status_code not in (200, 201) or secret not in resp.text:
        return None
    try:
        data = resp.json()
    except ValueError:
        return None
    obj_id = object_id_from(data.get("id")) if isinstance(data, dict) else None
    if obj_id is None:
        return None
    return PlantedObject(
        object=obj_name, id=obj_id, owner_role=maker_role, secret=secret,
        create_route=create_route, create_body=payload,
        create_reply=data if isinstance(data, dict) else None,
    )


def _repro_setup(planted: PlantedObject | None) -> dict[str, Any] | None:
    """How a repro script can make its own copy of the object: the create route and body.

    The planted secret is swapped for a placeholder (the script puts its own fresh
    JUDGE-SECRET there), so the script never repeats the scan's MARKER. None when only
    the admin could make it: a new user in the script could not.
    """
    if (
        planted is None
        or not planted.create_route
        or planted.create_body is None
        or planted.owner_role != "owner"
    ):
        return None
    body = json.loads(json.dumps(planted.create_body).replace(planted.secret, SECRET_PLACEHOLDER))
    return {"route": planted.create_route, "body": body}


def _status_and_body(reply: dict[str, Any]) -> tuple[int | None, str]:
    return reply["status"], str(reply["body"])


def _execute_cell(
    cell: dict[str, Any],
    session: Any,
    normalized_url: str,
    active_client: httpx.Client,
    all_cells: list[dict[str, Any]] | None = None,
    facts: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bool | None, str, str]:
    """Execute one matrix cell against the target app and return response, change flag, curl, secret."""
    role = cell["role"]
    method = cell["method"].upper()
    if not session.has_role(role):
        return {"status": None, "body": ""}, False, "", ""

    has_path_params = "{" in cell["route"]
    if _is_role_bfla_cell(cell):
        return _execute_role_bfla_cell(
            cell,
            session,
            normalized_url,
            active_client,
            all_cells=all_cells,
        )

    target_obj = session.objects.get(cell["object"])
    owner_acc = session.accounts.get("owner")
    other_acc = session.accounts.get("other")
    if target_obj is not None and role == "owner" and target_obj.owner_role == "owner":
        # The owner may see their own MARKER, so it proves nothing here. On a route without
        # an id (a list, say) the other user's MARKER is what the owner must not see.
        cell_secret = _foreign_secret(session, cell["object"], "owner")
    elif target_obj is not None:
        cell_secret = target_obj.secret
    elif cell["object"] == "User" and not getattr(session, "injected_tokens", False):
        # With --tokens the accounts' emails are placeholders that never appear in a reply,
        # so there is nothing to look for: the cell stays UNKNOWN instead of a false SAFE.
        canary_acc = other_acc if role == "owner" else owner_acc
        cell_secret = canary_acc.email if canary_acc is not None and canary_acc.email else ""
    else:
        cell_secret = ""

    user_or_token = None if role == "anon" else session.accounts.get(role)

    if not has_path_params:
        # A unique word in the text fields: if the answer is a NEW object (with an id) that
        # holds it, the create really happened (e.g. a normal user hiring an employee).
        create_probe = new_probe()
        payload = _build_write_payload(cell, facts=facts, secret=create_probe)
        resolved_path = _resolve_path(cell["route"])
        # If the app answers 422 "wrong type" for our guessed body, fix those fields and resend.
        resp, payload = send_fixing_types(
            lambda body: send(
                token=user_or_token,
                method=method,
                path=cell["route"],
                base_url=normalized_url,
                client=active_client,
                json=body,
            ),
            _status_and_body,
            payload,
            amount=1,
            text=create_probe,
        )
        object_changed: bool | None = False
        if is_write_method(method) and resp["status"] in (200, 201, 204):
            object_changed = _created_new_object(method, resp, create_probe)
        curl_cmd = _build_curl_cmd(
            normalized_url,
            resolved_path,
            method,
            role,
            has_auth=user_or_token is not None,
            json_body=payload,
        )
        return resp, object_changed, curl_cmd, cell_secret

    if target_obj is None:
        return {"status": None, "body": ""}, False, "", ""

    # The owner's own object: its MARKER is no secret to them. A red owner cell (a normal
    # user doing a staff-only thing to their own object) must be proven by the change.
    cell_secret = "" if (role == "owner" and target_obj.owner_role == "owner") else target_obj.secret
    resolved_path = _resolve_path(cell["route"], object_id=target_obj.id)
    read_route = _find_read_route(cell, all_cells, facts) if is_write_method(method) else None
    # How the object looks before the write (read twice: fields that differ between the two
    # reads, like a view counter or a timestamp, are ignored when comparing afterwards).
    before = _snapshot(read_route, target_obj, owner_acc, normalized_url, active_client)
    # PUT / PATCH always carry a body; a POST like /orders/{id}/items only when facts.json
    # says it takes one (POST /refunds/{id}/approve takes none).
    takes_body = method in ("PUT", "PATCH") or (
        method == "POST" and bool(_route_request_model(cell, facts))
    )
    # A unique word goes into the text fields, so a later read can tell whether the
    # write really changed the object.
    probe = new_probe()
    write_payload = _build_write_payload(cell, facts=facts, secret=probe) if takes_body else None
    # If the app answers 422 "wrong type" for our guessed body, fix those fields and resend.
    resp, write_payload = send_fixing_types(
        lambda body: send(
            token=user_or_token,
            method=method,
            path=cell["route"],
            object_id=target_obj,
            base_url=normalized_url,
            client=active_client,
            json=body,
        ),
        _status_and_body,
        write_payload,
        amount=1,
        text=probe,
    )
    object_changed: bool | None = False
    if is_write_method(method) and resp["status"] in (200, 201, 204):
        object_changed = _verify_write(
            method,
            target_obj,
            owner_acc,
            normalized_url,
            active_client,
            read_route,
            probe=probe if probe in json.dumps(write_payload) else None,
            before=before,
            write_payload=write_payload,
            write_reply=resp,
        )

    curl_cmd = _build_curl_cmd(
        normalized_url,
        resolved_path,
        method,
        role,
        has_auth=user_or_token is not None,
        json_body=write_payload,
    )
    return resp, object_changed, curl_cmd, cell_secret


def _find_read_route(
    cell: dict[str, Any],
    all_cells: list[dict[str, Any]] | None,
    facts: dict[str, Any] | None,
) -> str | None:
    """A GET route that reads one object of this cell's type: the same path if it has a
    GET, otherwise any GET route for the object with exactly one id in its path."""
    routes = [
        (str(r.get("route", "")), str(r.get("method", "")).upper(), r.get("object"))
        for r in [*((facts or {}).get("routes") or []), *(all_cells or [])]
        if isinstance(r, dict)
    ]
    if any(route == cell["route"] and method == "GET" for route, method, _ in routes):
        return cell["route"]
    for route, method, obj in routes:
        if method == "GET" and obj == cell.get("object") and len(_PATH_PARAM.findall(route)) == 1:
            return route
    return None


def _created_new_object(method: str, reply: dict[str, Any], probe: str) -> bool | None:
    """A POST without an id in the path was accepted: did it create an object?

    True when the answer is an object with an id that holds the PROBE word we sent (the app
    stored what we gave it under a new id). None otherwise: not proven either way.
    """
    if method != "POST" or probe not in str(reply.get("body", "")):
        return None
    data = _json_dict(reply, ok_statuses=(200, 201))
    return True if data is not None and object_id_from(data.get("id")) is not None else None


def _foreign_secret(session: Any, obj_name: str, role: str) -> str:
    """The MARKER of the same kind of object planted by the OTHER test user ("" if none)."""
    foreign_role = "other" if role == "owner" else "owner"
    for seed in getattr(session, "seeds", []):
        if seed.object == obj_name and seed.owner_role == foreign_role:
            return seed.secret
    return ""


def _company_field(owner_seed: PlantedObject, other_seed: PlantedObject) -> tuple[str, Any, Any] | None:
    """(field, owner's value, other's value) of the company field both test users' objects
    have (client_id, company_id, ...), or None.

    Only a value the APP filled in counts: if the object came back with the very value
    Snitch sent in that field, it says nothing about whose company it is. (Snitch may send
    the field when it guesses the body; an app that sets the company itself ignores it.)
    """
    a, b = owner_seed.create_reply, other_seed.create_reply
    if not isinstance(a, dict) or not isinstance(b, dict):
        return None
    for field_name in COMPANY_FIELD_CANDIDATES:
        va, vb = a.get(field_name), b.get(field_name)
        if object_id_from(va) is None or object_id_from(vb) is None:
            continue
        echoed = any(
            field_name in (seed.create_body or {}) and same_id((seed.create_body or {})[field_name], value)
            for seed, value in ((owner_seed, va), (other_seed, vb))
        )
        if not echoed:
            return field_name, va, vb
    return None


# Company fields whose very name says the companies are kept apart: one tenant of a SaaS
# app never sees another tenant's data (that is what a tenant is). Two test users in
# different tenants need no list to prove it; colleagues in one tenant still share.
KEPT_APART_BY_NAME = {"tenant_id"}

# A list of only the viewer's own objects ("my vacancies"): it shows each user only their
# own, so it looks like a border between companies even when the objects are public.
_PERSONAL_LIST_WORDS = {"my", "mine", "me", "own", "self", "personal", "posted", "created"}
# Keys of a paged list's answer that say there is more than this page.
_MORE_PAGES_KEYS = ("next", "next_page", "next_cursor", "next_url", "has_more", "has_next", "more")
_TOTAL_KEYS = ("total", "count", "total_count", "total_items")


def _list_routes(obj_name: str, cells: list[dict[str, Any]], facts: dict[str, Any] | None) -> list[str]:
    """GET routes without an id that list objects of this type (GET /invoices), in order."""
    routes: list[str] = []
    for entry in [*((facts or {}).get("routes") or []), *cells]:
        if (
            isinstance(entry, dict)
            and entry.get("object") == obj_name
            and str(entry.get("method", "")).upper() == "GET"
            and "{" not in str(entry.get("route", ""))
            and str(entry["route"]) not in routes
        ):
            routes.append(str(entry["route"]))
    return routes


def _is_personal_list(route: str) -> bool:
    """GET /jobs/mine, /me/jobs, /my-jobs, /jobs/posted: a list of the viewer's own objects."""
    words = {w for w in re.split(r"[/_\-.]+", route.lower()) if w}
    return bool(words & _PERSONAL_LIST_WORDS)


# Fields a list compares to keep only the viewer's OWN objects (who posted / made it).
_PERSON_FILTER_NAMES = {"owner_id", "user_id", "author_id", "creator_id", "owner", "author", "creator", "by"}
# Words of a company field: a list that compares one of them keeps companies apart.
_COMPANY_WORDS = ("company", "tenant", "org", "client", "account", "workspace", "team", "business", "firm")


def _list_filters_by_person(
    route: str, facts: dict[str, Any] | None, repo_path: str | None, company_field: str
) -> bool:
    """Does the list's own code visibly keep only the viewer's own objects?

    True when its handler compares a person field (j["by"] == uid, Job.posted_by == me.id,
    filter_by(created_by=...)) and nothing that names the company. Such a list shows each
    user only what they posted, which looks like a border between companies but is not
    one. Code that cannot be read, or that also names the company: False (no change).
    """
    from reporter.fixer import extract_route_code

    code = extract_route_code({"route": route, "method": "GET"}, facts, repo_path)
    if not code:
        return False
    try:
        tree = ast.parse(textwrap.dedent(code))
    except SyntaxError:
        return False
    names: set[str] = set()

    def collect(node: ast.AST) -> None:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name):
                names.add(sub.id.lower())
            elif isinstance(sub, ast.Attribute):
                names.add(sub.attr.lower())
            elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                names.add(sub.value.lower())

    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            collect(node)
        elif isinstance(node, ast.Call):  # .filter_by(created_by=me.id)
            for kw in node.keywords:
                if kw.arg:
                    names.add(kw.arg.lower())
                    collect(kw.value)
    if company_field.lower() in names or any(w in n for n in names for w in _COMPANY_WORDS):
        return False
    return any(
        n in _PERSON_FILTER_NAMES or (n.endswith("_by") and n not in ("order_by", "group_by", "sort_by"))
        for n in names
    )


def _more_pages(body: str) -> bool:
    """Does a list's answer say it is one page of more (next link, has_more, total > shown)?"""
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return False
    if not isinstance(data, dict):
        return False
    if any(data.get(key) for key in _MORE_PAGES_KEYS):
        return True
    shown = next((len(v) for v in data.values() if isinstance(v, list)), None)
    for key in _TOTAL_KEYS:
        total = data.get(key)
        if isinstance(total, int) and not isinstance(total, bool) and shown is not None and total > shown:
            return True
    return False


def _app_keeps_companies_apart(
    obj_name: str,
    owner_seed: PlantedObject,
    other_seed: PlantedObject,
    session: Any,
    cells: list[dict[str, Any]],
    facts: dict[str, Any] | None,
    normalized_url: str,
    client: httpx.Client | None,
    company_field: str = "",
    repo_path: str | None = None,
) -> bool | None:
    """Has the app itself shown a border between the two companies?

    True: its list (GET /invoices) shows each test user their own object and not the
    other's, BOTH ways round, so each company sees only its own objects, and one company
    reading another's by id is a hole.
    False: some list shows both objects to someone (the objects are shared or public, like
    jobs on a job board).
    None: nothing to learn. A list only of the viewer's own objects (/jobs/mine) is not
    looked at for proof, nor one whose code keeps only what the viewer posted
    (_list_filters_by_person), and one page of a longer list proves nothing: a page shows the
    same objects to everyone, so it fails the both-ways test, and a reply that says there
    are more pages (next, has_more, total > shown) is not taken as proof either.
    """
    viewers = {role: session.accounts.get(role) for role in ("owner", "other")}
    if client is None or viewers["owner"] is None or viewers["other"] is None:
        return None
    own = {"owner": owner_seed.secret, "other": other_seed.secret}
    proof = False
    for route in _list_routes(obj_name, cells, facts):
        personal = _is_personal_list(route) or _list_filters_by_person(route, facts, repo_path, company_field)
        apart_here = True
        for role, token in (*viewers.items(), ("anon", None)):
            reply = send(token=token, method="GET", path=route, base_url=normalized_url, client=client)
            if reply["status"] != 200:
                if role != "anon":  # an anonymous refusal is normal and says nothing
                    apart_here = False
                continue
            body = str(reply["body"])
            if own["owner"] in body and own["other"] in body:
                return False  # someone sees both companies' objects in one list: shared
            if role == "anon" or personal:
                continue
            foreign = own["other" if role == "owner" else "owner"]
            if own[role] not in body or foreign in body or _more_pages(body):
                apart_here = False
        if apart_here and not personal:
            proof = True
    return True if proof else None


def _company_scope(
    cells: list[dict[str, Any]],
    session: Any,
    facts: dict[str, Any] | None,
    normalized_url: str = "",
    client: httpx.Client | None = None,
    repo_path: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """B2B apps: an object with no person owner but a company field (Invoice.client_id).

    The code cannot tell "each user has their own company" from "colleagues share one", so
    look at the two test users' planted objects:
    - different companies, AND the app itself keeps them apart (its list shows each company
      only its own objects, both ways round; not one page of a longer list, and not a list
      of only the viewer's own objects like /jobs/mine): a user of another company must
      not act on the object. The
      rules' guess "any logged-in user may" (tagged NO_OWNER_TAG) becomes DENY for
      "other", so a missing company check turns red. An LLM decision is never changed.
      Different companies alone prove nothing: a job board's jobs belong to companies and
      are still meant for everyone, so without that proof the guess stays.
    - the same company: the two test users are colleagues. A DENY for "other" on a plain
      read becomes ALLOW (colleagues may read their company's objects). A DENY for
      "other" on a write becomes grey (UNKNOWN, with the reason): whether colleagues may
      change each other's objects is the app's choice, and the code does not tell.
    Objects with a person owner, directly or through a parent (a Note through its
    Project's owner_id), are never touched: the usual owner / other rules apply.

    Returns (cells, {object: company field} for objects whose companies are kept apart).
    Changed cells are copies; prints what it decided when that matters.
    """
    from inference.agent import _resolve_model_ownership  # owner fields, also via a parent

    owned_by_person, _parents, _slugs = _resolve_model_ownership(facts or {"models": []})
    guards_by_route = {
        (str(r.get("route", "")), str(r.get("method", "")).upper()): [str(g).lower() for g in r.get("guards") or []]
        for r in ((facts or {}).get("routes") or [])
        if isinstance(r, dict)
    }
    seeds: dict[str, dict[str, PlantedObject]] = {}
    for seed in getattr(session, "seeds", []):
        seeds.setdefault(seed.object, {})[seed.owner_role] = seed

    # object -> (different companies, field, owner's value, other's value, kept apart)
    decided: dict[str, tuple[bool, str, Any, Any, bool | None]] = {}
    for obj_name, by_role in seeds.items():
        if "owner" not in by_role or "other" not in by_role:
            continue
        if owned_by_person.get(obj_name):
            continue  # a person owner (directly or via a parent): the usual rules apply
        found = _company_field(by_role["owner"], by_role["other"])
        if found is None:
            continue
        field_name, a, b = found
        split = not same_id(a, b)
        apart = (
            _app_keeps_companies_apart(
                obj_name, by_role["owner"], by_role["other"], session, cells, facts, normalized_url, client,
                company_field=field_name, repo_path=repo_path,
            )
            if split
            else None
        )
        if split and apart is None and field_name in KEPT_APART_BY_NAME:
            apart = True  # tenants are kept apart by definition; a list showing both still says no
        decided[obj_name] = (split, field_name, a, b, apart)

    if not decided:
        return cells, {}

    changed = {name: 0 for name in decided}
    out: list[dict[str, Any]] = []
    for cell in cells:
        obj_name = str(cell.get("object") or "")
        route = str(cell.get("route", ""))
        method = str(cell.get("method", "")).upper()
        intended = str(cell.get("intended", "")).upper()
        if obj_name not in decided or cell.get("role") != "other" or "{" not in route or _is_role_bfla_cell(cell):
            out.append(cell)
            continue
        split, field_name, a, b, apart = decided[obj_name]
        action = cell.get("action", "use")
        admin_only = is_admin_path(route) or any(
            "admin" in g for g in guards_by_route.get((route, method), [])
        )
        if split and apart and intended == "ALLOW" and NO_OWNER_TAG in str(cell.get("reason", "")):
            cell = {
                **cell,
                "intended": "DENY",
                "reason": (
                    f"The two test users' {obj_name}s got different {field_name} values ({a} and {b}), "
                    + (
                        "and one tenant must never see another's data: a user of another tenant "
                        if field_name in KEPT_APART_BY_NAME
                        else f"and the app's own list shows each company only its own {obj_name}s: a user of "
                        "another company "
                    )
                    + f"must not {action} one. [company check]"
                ),
                "confidence": 0.85,
            }
            changed[obj_name] += 1
        elif not split and intended == "DENY" and not admin_only and method == "GET":
            cell = {
                **cell,
                "intended": "ALLOW",
                "reason": (
                    f"The two test users' {obj_name}s got the same {field_name} ({a}): they are colleagues "
                    f"of one company, and colleagues may read their company's {obj_name}s. [company check]"
                ),
                "confidence": 0.85,
            }
            changed[obj_name] += 1
        elif not split and intended == "DENY" and not admin_only and is_write_method(method):
            # Still tested: a refusal (403) is a proven SAFE either way. Only if the app lets
            # the colleague do it is that not a proven hole (colleagues may be meant to).
            cell = {
                **cell,
                "breach_unproven_reason": (
                    f"the app let a colleague of the same company ({field_name} {a}) {action} the "
                    f"{obj_name}; whether colleagues may is the app's choice and the code does not "
                    "say, so this is not a proven hole"
                ),
            }
            changed[obj_name] += 1
        out.append(cell)

    for obj_name, (split, field_name, a, b, apart) in decided.items():
        if split and apart and field_name in KEPT_APART_BY_NAME:
            what = f"different tenants ({a} and {b}), which are kept apart"
        elif split and apart:
            what = f"different companies ({a} and {b}), and its list keeps them apart"
        elif split:
            what = (
                f"different companies ({a} and {b}), but nothing shows the app keeps them apart "
                "(its list shows both, or there is no list), so the rules' guess stays"
            )
        else:
            what = f"the same company ({a}): the test users are colleagues"
        if changed[obj_name] or (split and not apart):
            count = f" ({changed[obj_name]} cell(s) changed)" if changed[obj_name] else ""
            print(f"Company check: the two test users' {obj_name}s have {field_name} of {what}{count}")
    kept_apart = {
        name: field_name for name, (split, field_name, _a, _b, apart) in decided.items() if split and apart
    }
    return out, kept_apart


def _json_dict(reply: dict[str, Any], ok_statuses: tuple[int, ...] = (200,)) -> dict[str, Any] | None:
    """The answer as a JSON object, or None (other status, not JSON, or not an object)."""
    if reply.get("status") not in ok_statuses:
        return None
    try:
        data = json.loads(str(reply.get("body", "")))
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _read_as(
    account: Any, read_route: str, target_obj: PlantedObject, normalized_url: str, client: httpx.Client
) -> dict[str, Any]:
    return send(
        token=account,
        method="GET",
        path=read_route,
        object_id=target_obj,
        base_url=normalized_url,
        client=client,
    )


def _snapshot(
    read_route: str | None,
    target_obj: PlantedObject,
    owner: Any,
    normalized_url: str,
    client: httpx.Client,
) -> tuple[dict[str, Any], set[str]] | None:
    """The object as its owner reads it, plus the fields that change by themselves.

    Two reads in a row: a field that differs between them (a view counter, a "last seen"
    time) is volatile, so it can never count as "the write changed it".
    """
    if read_route is None or owner is None:
        return None
    first = _json_dict(_read_as(owner, read_route, target_obj, normalized_url, client))
    second = _json_dict(_read_as(owner, read_route, target_obj, normalized_url, client))
    if first is None or second is None:
        return None
    volatile = {key for key in set(first) | set(second) if first.get(key) != second.get(key)}
    return second, volatile


def _reply_shows_change(
    write_reply: dict[str, Any] | None,
    target_obj: PlantedObject,
    write_payload: dict[str, Any] | None,
    shown_by_read: set[str],
) -> bool:
    """The write's own answer shows this object with a field set to the value we sent,
    and that field had a different value when the object was made.

    Only fields the owner's read does not show count: when the read shows a field, the
    read is the proof, not what the write answered.
    """
    if not write_payload or write_reply is None or not target_obj.create_reply:
        return False
    data = _json_dict(write_reply, ok_statuses=(200, 201))
    if data is None or str(data.get("id")) != str(target_obj.id):
        return False
    created = target_obj.create_reply
    for field_name, sent in write_payload.items():
        if field_name in shown_by_read or field_name not in data or field_name not in created:
            continue
        if data[field_name] == sent and created[field_name] != sent:
            return True
    return False


def _verify_write(
    method: str,
    target_obj: PlantedObject,
    owner: Any,
    normalized_url: str,
    active_client: httpx.Client,
    read_route: str | None,
    *,
    probe: str | None = None,
    before: tuple[dict[str, Any], set[str]] | None = None,
    write_payload: dict[str, Any] | None = None,
    write_reply: dict[str, Any] | None = None,
) -> bool | None:
    """After an accepted write, check whether the object really changed.

    True: proven changed. DELETE: the owner now gets 404 / 410, or a field differs from the
        read before (a soft delete: deleted=true, deleted_at, status="deleted"). Other
        writes: the owner's read shows the PROBE word, or a field differs from the read
        before the write, or the write's own answer shows a value we sent in a field the
        read never shows.
    None: not proven either way, which the oracle turns into UNKNOWN, never SAFE. That
        includes "the read does not show the PROBE word" (the app may not show that field)
        and "after the DELETE the object reads the same" (a soft delete may only hide it
        from lists, with a flag the read does not show). An accepted write is never
        proven harmless, so this never returns False.
    """
    if method == "DELETE":
        if read_route is None or owner is None:
            return None
        reply = _read_as(owner, read_route, target_obj, normalized_url, active_client)
        if reply["status"] in (404, 410):
            return True
        after = _json_dict(reply)
        if after is not None and before is not None:
            snapshot, volatile = before
            if any(
                key not in volatile and after.get(key, value) != value
                for key, value in snapshot.items()
            ) or any(key not in snapshot and key not in volatile for key in after):
                return True  # e.g. "deleted": true or a new "deleted_at" field
        return None

    shown_by_read: set[str] = set()
    if read_route is not None and owner is not None:
        reply = _read_as(owner, read_route, target_obj, normalized_url, active_client)
        if reply["status"] == 200:
            if probe and probe in str(reply["body"]):
                return True
            after = _json_dict(reply)
            if after is not None:
                shown_by_read = set(after)
                if before is not None:
                    snapshot, volatile = before
                    if any(
                        key not in volatile and key in after and after[key] != value
                        for key, value in snapshot.items()
                    ):
                        return True
    if _reply_shows_change(write_reply, target_obj, write_payload, shown_by_read):
        return True
    return None


_PLAN_KEYS = ("object", "action", "route", "method", "role", "intended", "reason", "confidence")


def _plan_entry(cell: dict[str, Any]) -> dict[str, Any]:
    """A cell as the live page draws it before it is tested."""
    entry = {k: cell[k] for k in _PLAN_KEYS if k in cell}
    entry["method"] = str(entry.get("method", "")).upper()
    return entry


def run_engine(
    output_file: str = "output/results.json",
    base_url: str = "http://localhost:8000",
    client: httpx.Client | None = None,
    admin_email: str | None = None,
    admin_password: str | None = None,
    tokens: dict[str, str] | Iterable[str] | str | None = None,
    tokens_file: str | os.PathLike[str] | None = None,
    facts_file: str | None = None,
    facts: dict[str, Any] | None = None,
    matrix_file: str | None = None,
    intended_matrix: list[dict[str, Any]] | None = None,
    use_inference: bool = False,
    repo_path: str | None = None,
    max_concurrency: int = 50,
    cell_timeout: float = DEFAULT_CELL_TIMEOUT,
    on_event: Callable[[dict[str, Any]], None] | None = None,
) -> list[dict[str, Any]]:
    """Provision users + secret, load intended_matrix or facts cells, run in parallel, and write results.json.

    on_event (optional) gets live progress for the results page: see engine/live.py.
    """

    def emit(event: dict[str, Any]) -> None:
        if on_event is not None:
            on_event(event)

    print("Initialization of core")
    normalized_url = _normalize_base_url(base_url)

    owned_client: httpx.Client | None = None
    active_client = client

    try:
        cells, loaded_facts = _load_cells_for_run(
            output_file=output_file,
            facts=facts,
            facts_file=facts_file,
            intended_matrix=intended_matrix,
            matrix_file=matrix_file,
            use_inference=use_inference,
            repo_path=repo_path,
        )

        emit({"type": "status", "text": "Creating test users and planting secrets"})
        if active_client is None:
            owned_client, session = _open_target_session(
                normalized_url,
                admin_email=admin_email,
                admin_password=admin_password,
                facts=loaded_facts,
                tokens=tokens,
                tokens_file=tokens_file,
                repo_path=repo_path,
            )
            active_client = owned_client
        else:
            session = provision(
                active_client,
                admin_email=admin_email,
                admin_password=admin_password,
                facts=loaded_facts,
                tokens=tokens,
                tokens_file=tokens_file,
            )

        output_dir = os.path.dirname(output_file)
        seed_path = os.path.join(output_dir, "seed.json") if output_dir else "seed.json"
        write_seed_json(session, seed_path)

        # Seed any non-User object in cells that has a POST create route in facts.json.
        for obj_name in dict.fromkeys(c.get("object") for c in cells if c.get("object")):
            if obj_name in session.objects or obj_name == "User":
                continue
            if _find_create_route_for_object(obj_name, cells, loaded_facts) is not None:
                planted = _plant_extra_object(
                    obj_name, active_client, session, cells, loaded_facts
                )
                if planted is not None:
                    session.objects[obj_name] = planted

        # B2B: objects that belong to a company (Invoice.client_id). Decided from what the
        # app put on the two test users' objects, before anything is tested.
        cells, company_fields = _company_scope(
            cells, session, loaded_facts, normalized_url, active_client, repo_path=repo_path
        )

        # Objects whose single-object read is DENY for "other": they are private, so no
        # other user's copy may show up anywhere, not even in an allowed list.
        private_objects = {
            c.get("object")
            for c in cells
            if str(c.get("method", "")).upper() == "GET"
            and "{" in str(c.get("route", ""))
            and c.get("role") == "other"
            and str(c.get("intended", "")).upper() == "DENY"
        }

        def leak_secret_for(cell: dict[str, Any]) -> str:
            """For an allowed request without an id (e.g. a list): a MARKER it must not show."""
            obj_name = cell.get("object")
            role = cell.get("role")
            if (
                str(cell.get("intended", "")).upper() != "ALLOW"
                or "{" in str(cell.get("route", ""))
                or obj_name not in private_objects
                or role not in ("owner", "other", "anon")
            ):
                return ""
            foreign_role = "other" if role == "owner" else "owner"
            if obj_name == "User":
                if getattr(session, "injected_tokens", False):
                    return ""  # placeholder emails: nothing real to look for
                acc = session.accounts.get(foreign_role)
                return acc.email if acc is not None and acc.email else ""
            for seed in session.seeds:
                if seed.object == obj_name and seed.owner_role == foreign_role:
                    return seed.secret
            return ""

        def run_one_cell(cell: dict[str, Any]) -> dict[str, Any]:
            result = with_unknown_reason(cell, test_one_cell(cell))
            planted = session.objects.get(cell.get("object"))
            if (
                result["breach"]
                and result["method"] == "DELETE"
                and "{" in str(cell.get("route", ""))
            ):
                # The scan really deleted its object. Plant one more, so the curl and the
                # "Run it yourself" commands point at an object that still exists.
                spare = _plant_extra_object(
                    str(cell.get("object")), active_client, session, cells, loaded_facts
                )
                if spare is not None:
                    result["poc"]["curl"] = _build_curl_cmd(
                        normalized_url,
                        _resolve_path(cell["route"], object_id=spare.id),
                        "DELETE",
                        cell["role"],
                        has_auth=cell["role"] != "anon",
                    )
            repro = build_repro(
                result,
                normalized_url,
                own_tokens=getattr(session, "injected_tokens", False),
                setup=_repro_setup(planted),
            )
            if repro is not None:
                result["poc"]["repro"] = repro  # commands a judge can run to see the leak
            return result

        def test_one_cell(cell: dict[str, Any]) -> dict[str, Any]:
            cell_session = session
            method = str(cell.get("method", "")).upper()
            obj_name = str(cell.get("object") or "")
            if not session.has_role(cell["role"]):
                return unknown_result(cell, missing_role_reason(cell["role"]))
            if getattr(session, "injected_tokens", False) and _is_role_bfla_cell(cell):
                return unknown_result(
                    cell,
                    "skipped with --tokens: no throw-away user to aim the role change at "
                    "(sign-up is not used)"
                    if cell["role"] == "anon"
                    else "skipped with --tokens: would change your real account's role",
                )
            if (
                "{" in str(cell.get("route", ""))
                and not _is_role_bfla_cell(cell)
                and obj_name not in session.objects
            ):
                return unknown_result(cell, missing_object_reason(obj_name or "object"))
            if (
                len(_PATH_PARAM.findall(str(cell.get("route", "")))) > 1
                and not _is_role_bfla_cell(cell)
            ):
                # Only one planted id is known; filling every {param} with it would hit
                # a wrong path, and the 404 would look SAFE.
                return unknown_result(
                    cell, "the route has more than one id in its path; Snitch can fill only one"
                )
            if (
                is_write_method(method)
                and "{" in str(cell.get("route", ""))
                and not _is_role_bfla_cell(cell)
            ):
                # Every write on an object gets its own fresh copy of it. Otherwise a delete
                # (or an overwrite of the MARKER) by one cell hides a hole from the next one,
                # and the shared object a judge uses after the scan would be gone.
                fresh_obj = _plant_extra_object(
                    obj_name, active_client, session, cells, loaded_facts
                )
                if fresh_obj is None:
                    return unknown_result(
                        cell, f"could not create a separate {obj_name} for this write"
                    )
                cell_session = replace(session, objects={**session.objects, obj_name: fresh_obj})
            if (
                is_write_method(method)
                and cell["role"] == "other"
                and not _is_role_bfla_cell(cell)  # those create their own throw-away user
                and not getattr(session, "injected_tokens", False)
            ):
                # Each write gets its own throw-away user, so side effects don't leak.
                actor = _create_isolated_user(active_client, session, "other", need_id=False)
                if actor is None:
                    return unknown_result(cell, "could not create a throw-away user for this write")
                cell_session = replace(cell_session, accounts={**cell_session.accounts, "other": actor})
            resp, object_changed, curl_cmd, cell_secret = _execute_cell(
                cell,
                cell_session,
                normalized_url,
                active_client,
                all_cells=cells,
                facts=loaded_facts,
            )
            result = evaluate_cell(
                cell=cell,
                http_status=resp["status"],
                response_body=resp["body"],
                secret=cell_secret,
                curl_cmd=curl_cmd,
                object_changed=object_changed,
                leak_secret=leak_secret_for(cell),
            )
            if result["status"] == "UNKNOWN" and resp.get("unknown_reason"):
                result["unknown_reason"] = resp["unknown_reason"]
            if (
                result["status"] == "SAFE"
                and result["http_status"] == 404
                and "{" in str(cell.get("route", ""))
                and not _is_role_bfla_cell(cell)
            ):
                # A 404 is a refusal only if the path is right and the object is there. If
                # its owner gets 404 on the same path too, the path is wrong (a missing router
                # prefix, say): nothing proven. An "owner" cell already IS the owner asking
                # for their own object, so its 404 says exactly that. For the other roles the
                # owner sends the same method (a write without a body, on this cell's own
                # fresh copy of the object, so nothing shared is touched). A real path
                # answers 2xx, 403 or 422 then, never 404.
                if cell["role"] == "owner":
                    owner_got_404 = True
                else:
                    owner_got_404 = False
                    target = cell_session.objects.get(obj_name)
                    owner = session.accounts.get("owner")
                    if target is not None and owner is not None:
                        check = send(
                            token=owner,
                            method=method,
                            path=cell["route"],
                            object_id=target,
                            base_url=normalized_url,
                            client=active_client,
                        )
                        owner_got_404 = check["status"] == 404
                if owner_got_404:
                    result["status"] = "UNKNOWN"
                    result["unknown_reason"] = (
                        "its owner gets 404 on this path too, so the path is probably "
                        "wrong (for example a missing router prefix)"
                    )
            if result["status"] == "BREACH" and cell.get("breach_unproven_reason"):
                # The company check: a colleague's write went through. Maybe meant, maybe a
                # hole: not proven either way, so grey (a refusal stayed green above).
                result.update(
                    status="UNKNOWN",
                    breach=False,
                    unknown_reason=str(cell["breach_unproven_reason"]),
                    poc={"curl": "", "response": "", "fix": ""},
                )
            return result

        emit({"type": "plan", "cells": [_plan_entry(c) for c in cells]})
        emit({"type": "status", "text": f"Testing {len(cells)} cells"})

        # All cells in parallel (max 50 at once), reads first, then writes.
        results = run_blocking_cells(
            cells,
            run_one_cell,
            max_concurrency=max_concurrency,
            cell_timeout=cell_timeout,
            on_result=lambda idx, result: emit({"type": "result", "index": idx, "result": result}),
        )
    finally:
        if owned_client is not None:
            owned_client.close()

    # Generate suggested fixes AFTER cell testing so slow/rate-limited LLMs never affect verdicts or timeouts.
    if any(item["breach"] for item in results):
        emit({"type": "status", "text": "Writing fix suggestions for the red cells"})
    populate_fixes(
        results, facts=loaded_facts, repo_path=repo_path or REPO_ROOT, company_fields=company_fields
    )
    for index, item in enumerate(results):
        if item["breach"] and item["poc"].get("fix"):
            # The red cell is already on the live page: add its fix there too.
            emit({"type": "fix", "index": index, "fix": item["poc"]["fix"]})

    output_dir = os.path.dirname(output_file)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=4, ensure_ascii=False)

    coverage = build_coverage(loaded_facts, results)
    write_coverage_json(coverage, coverage_path_for(output_file))
    breaches = sum(1 for item in results if item["breach"])
    print(f"The {output_file} file records {len(results)} cells ({breaches} BREACH)")
    print(f"Coverage: {coverage_line(coverage)}")
    for role in ("owner", "other", "admin"):
        answered = [r for r in results if r["role"] == role and r["http_status"] is not None]
        if answered and all(r["http_status"] == 401 for r in answered):
            print(
                f"Warning: the app answered 401 to every request as {role}: its login token "
                "was not accepted, so those cells are grey. Check the token.",
                file=sys.stderr,
            )
    emit({"type": "done", "coverage": coverage, "results_file": output_file})
    for item in coverage["unmapped"]:
        print(f"  unmapped: {item['method']} {item['route']} ({item['reason']})")
    print("Well done. Core is working")
    return results


run_hardcoded_engine = run_engine


if __name__ == "__main__":
    run_engine()
