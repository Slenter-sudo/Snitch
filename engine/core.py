import json
import os
import re
import sys
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from extractor.parser import extract_from_repo
from inference.agent import derive_action_name
from oracle.verdict import verdict
from provisioner.core import ProvisionError, fresh_user, provision, write_seed_json

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _is_admin_or_bfla_route(route_entry: dict[str, Any], action: str) -> bool:
    """Return True if a route without ownership_field looks like an admin or role-management route."""
    route_path = str(route_entry.get("route", ""))
    guards = [str(g).lower() for g in (route_entry.get("guards") or [])]
    request_model = str(route_entry.get("request_model") or "").lower()
    return (
        any("admin" in g for g in guards)
        or route_path.startswith("/admin")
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
                cells.append(
                    {
                        "object": obj_name,
                        "action": "read",
                        "route": route_path,
                        "method": "GET",
                        "role": "other",
                        "intended": "DENY",
                    }
                )
                if requires_auth:
                    cells.append(
                        {
                            "object": obj_name,
                            "action": "read",
                            "route": route_path,
                            "method": "GET",
                            "role": "anon",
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


def _load_cells_for_run(
    output_file: str,
    facts: dict[str, Any] | None = None,
    facts_file: str | None = None,
) -> list[dict[str, Any]]:
    """Resolve cells from explicit facts, facts_file, sibling facts.json, or static extraction."""
    if facts is not None:
        return build_cells_from_facts(facts)
    if facts_file is not None:
        return build_cells_from_facts(facts_file)

    output_dir = os.path.dirname(output_file)
    default_facts_path = os.path.join(output_dir, "facts.json") if output_dir else "facts.json"
    if not os.path.isfile(default_facts_path):
        extract_from_repo(".", output_file=default_facts_path)
    return build_cells_from_facts(default_facts_path)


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


def _extract_auth_headers(token_or_user: Any) -> dict[str, str]:
    """Build Authorization header from a raw token, 'Bearer ...' string, Account, or None."""
    if token_or_user is None:
        return {}
    raw = getattr(token_or_user, "token", token_or_user)
    if not isinstance(raw, str):
        return {}
    cleaned = raw.strip()
    if not cleaned:
        return {}
    if cleaned.lower().startswith("bearer "):
        return {"Authorization": cleaned}
    return {"Authorization": f"Bearer {cleaned}"}


def _resolve_path(path: str, object_id: Any = None) -> str:
    """Substitute route template placeholders like '{id}' using object_id or PlantedObject.id."""
    resolved = path
    if object_id is not None:
        raw_id = getattr(object_id, "id", object_id)
        resolved = re.sub(r"\{[^{}]+\}", str(raw_id), resolved)
    return resolved if resolved.startswith("/") else f"/{resolved}"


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
) -> dict[str, Any]:
    """Evaluate a single HTTP response via the oracle and return a results.json entry."""
    method = cell["method"].upper()
    intended = cell["intended"].upper()
    is_write = is_write_method(method)

    secret_found = bool(secret and response_body and secret in response_body)
    status = verdict(
        response={"status": http_status, "body": response_body},
        secret=secret,
        write=is_write,
        intended=intended,
        object_changed=object_changed,
    )
    breach = status == "BREACH"
    poc = (
        {"curl": curl_cmd, "response": response_body, "fix": ""}
        if breach
        else {"curl": "", "response": "", "fix": ""}
    )

    return {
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


def _open_target_session(
    normalized_url: str,
    admin_email: str | None = None,
    admin_password: str | None = None,
) -> tuple[httpx.Client, Any]:
    """Connect to the running target HTTP server (trying 127.0.0.1 for localhost) or fail loudly."""
    for candidate_url in _candidate_urls(normalized_url):
        network_client = httpx.Client(base_url=candidate_url, timeout=10)
        try:
            session = provision(
                network_client,
                admin_email=admin_email,
                admin_password=admin_password,
            )
            return network_client, session
        except httpx.ConnectError:
            network_client.close()
        except Exception:
            network_client.close()
            raise

    port = urlsplit(normalized_url).port or 8000
    raise ProvisionError(
        f"Target not reachable at {normalized_url}, start it with: "
        f"uvicorn target_app.main:app --host 127.0.0.1 --port {port}"
    )


def _build_curl_cmd(
    normalized_url: str,
    resolved_path: str,
    method: str,
    role: str,
    *,
    has_auth: bool,
    json_body: dict[str, Any] | None = None,
) -> str:
    """Format a reproducible curl command with placeholder auth tokens."""
    auth_flag = f" -H 'Authorization: Bearer <{role}_token>'" if has_auth else ""
    body_flag = (
        f" -d '{json.dumps(json_body, separators=(',', ':'))}'"
        if json_body is not None
        else ""
    )
    return f"curl -X {method} {normalized_url}{resolved_path}{auth_flag}{body_flag}"


def _create_isolated_user(
    active_client: httpx.Client,
    session: Any,
    role: str,
) -> Any | None:
    """Create a throw-away user for isolated write tests, returning None if creation fails."""
    try:
        account = fresh_user(active_client, session, role=role)
    except (ProvisionError, httpx.HTTPError):
        return None
    if account is None or account.user_id is None:
        return None
    return account


def _extract_role_from_user_payload(data: Any, target_id: int) -> str | None:
    """Extract target_id's role from a user dict, a list of user dicts, or a wrapper dict."""
    if isinstance(data, dict):
        if "role" in data and data.get("id") in (None, target_id):
            role_val = data.get("role")
            return role_val if isinstance(role_val, str) else None
        for val in data.values():
            if isinstance(val, list):
                found = _extract_role_from_user_payload(val, target_id)
                if found is not None:
                    return found
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item.get("id") == target_id and "role" in item:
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


def _verify_role_change_via_get(
    cell: dict[str, Any],
    session: Any,
    user_or_token: Any,
    target_id: int,
    normalized_url: str,
    active_client: httpx.Client,
    all_cells: list[dict[str, Any]] | None = None,
) -> bool | None:
    """Verify with a separate GET request whether target_id actually has role 'admin'."""
    verifier = session.accounts.get("admin") or user_or_token
    candidates = _collect_role_verification_routes(cell, all_cells)
    saw_admin_forbidden = False

    for candidate_path in candidates:
        has_param = "{" in candidate_path
        verify_resp = send(
            token=verifier,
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
                return found_role == "admin"
        elif (
            verify_resp["status"] == 403
            and not has_param
            and verifier is user_or_token
            and user_or_token is not None
        ):
            saw_admin_forbidden = True

    if saw_admin_forbidden:
        return False
    return None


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

    if role in ("other", "owner"):
        actor = _create_isolated_user(active_client, session, role)
        if actor is None:
            return {"status": None, "body": ""}, False, "", ""
        user_or_token = actor
        target_id = actor.user_id
    elif role == "admin":
        user_or_token = session.accounts.get("admin")
        target_acc = _create_isolated_user(active_client, session, "other")
        if target_acc is None:
            return {"status": None, "body": ""}, False, "", ""
        target_id = target_acc.user_id
    else:
        user_or_token = None
        target_acc = _create_isolated_user(active_client, session, "other")
        if target_acc is None:
            return {"status": None, "body": ""}, False, "", ""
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
            user_or_token=user_or_token,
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


def _execute_cell(
    cell: dict[str, Any],
    session: Any,
    normalized_url: str,
    active_client: httpx.Client,
    all_cells: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], bool | None, str, str]:
    """Execute one matrix cell against the target app and return response, change flag, curl, secret."""
    role = cell["role"]
    method = cell["method"].upper()
    if not session.has_role(role):
        return {"status": None, "body": ""}, False, "", ""

    has_path_params = "{" in cell["route"]
    is_role_bfla = (
        cell.get("action") == "update_role"
        or cell["route"].rstrip("/").endswith("/role")
    )
    if is_role_bfla:
        return _execute_role_bfla_cell(
            cell,
            session,
            normalized_url,
            active_client,
            all_cells=all_cells,
        )

    target_obj = session.objects.get(cell["object"])
    owner_acc = session.accounts.get("owner")
    if target_obj is not None:
        cell_secret = target_obj.secret
    elif cell["object"] == "User" and owner_acc is not None and owner_acc.email:
        cell_secret = owner_acc.email
    else:
        cell_secret = ""

    user_or_token = None if role == "anon" else session.accounts.get(role)

    if not has_path_params:
        resolved_path = _resolve_path(cell["route"])
        resp = send(
            token=user_or_token,
            method=method,
            path=cell["route"],
            base_url=normalized_url,
            client=active_client,
        )
        object_changed: bool | None = (
            None if (is_write_method(method) and resp["status"] in (200, 201, 204)) else False
        )
        curl_cmd = _build_curl_cmd(
            normalized_url,
            resolved_path,
            method,
            role,
            has_auth=user_or_token is not None,
        )
        return resp, object_changed, curl_cmd, cell_secret

    if target_obj is None:
        return {"status": None, "body": ""}, False, "", ""

    cell_secret = target_obj.secret
    resolved_path = _resolve_path(cell["route"], object_id=target_obj.id)
    resp = send(
        token=user_or_token,
        method=method,
        path=cell["route"],
        object_id=target_obj,
        base_url=normalized_url,
        client=active_client,
    )
    object_changed = False
    if is_write_method(method) and resp["status"] in (200, 201, 204):
        if method == "DELETE":
            verify_resp = send(
                token=session.accounts.get("owner"),
                method="GET",
                path=cell["route"],
                object_id=target_obj,
                base_url=normalized_url,
                client=active_client,
            )
            object_changed = verify_resp["status"] == 404
        else:
            object_changed = None

    curl_cmd = _build_curl_cmd(
        normalized_url,
        resolved_path,
        method,
        role,
        has_auth=user_or_token is not None,
    )
    return resp, object_changed, curl_cmd, cell_secret


def run_engine(
    output_file: str = "output/results.json",
    base_url: str = "http://localhost:8000",
    client: httpx.Client | None = None,
    admin_email: str | None = None,
    admin_password: str | None = None,
    facts_file: str | None = None,
    facts: dict[str, Any] | None = None,
    max_concurrency: int = 50,
) -> list[dict[str, Any]]:
    """Provision users + secret, build cells from facts.json, send live HTTP requests, and write results.json."""
    print("Initialization of core")
    normalized_url = _normalize_base_url(base_url)

    owned_client: httpx.Client | None = None
    active_client = client

    try:
        if active_client is None:
            owned_client, session = _open_target_session(
                normalized_url,
                admin_email=admin_email,
                admin_password=admin_password,
            )
            active_client = owned_client
        else:
            session = provision(
                active_client,
                admin_email=admin_email,
                admin_password=admin_password,
            )

        output_dir = os.path.dirname(output_file)
        seed_path = os.path.join(output_dir, "seed.json") if output_dir else "seed.json"
        write_seed_json(session, seed_path)

        cells = _load_cells_for_run(
            output_file=output_file,
            facts=facts,
            facts_file=facts_file,
        )
        # Imported here because engine.orchestrator imports helpers from this module.
        from engine.orchestrator import run_blocking_cells, unknown_result

        def run_one_cell(cell: dict[str, Any]) -> dict[str, Any]:
            cell_session = session
            if is_write_method(cell["method"]) and cell["role"] == "other":
                # Each write gets its own throw-away user, so side effects don't leak.
                actor = _create_isolated_user(active_client, session, "other")
                if actor is None:
                    return unknown_result(cell)
                cell_session = replace(session, accounts={**session.accounts, "other": actor})
            resp, object_changed, curl_cmd, cell_secret = _execute_cell(
                cell, cell_session, normalized_url, active_client, all_cells=cells
            )
            return evaluate_cell(
                cell=cell,
                http_status=resp["status"],
                response_body=resp["body"],
                secret=cell_secret,
                curl_cmd=curl_cmd,
                object_changed=object_changed,
            )

        # All cells in parallel (max 50 at once), reads first, then writes.
        results = run_blocking_cells(cells, run_one_cell, max_concurrency=max_concurrency)
    finally:
        if owned_client is not None:
            owned_client.close()

    output_dir = os.path.dirname(output_file)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=4, ensure_ascii=False)

    breaches = sum(1 for item in results if item["breach"])
    print(f"The {output_file} file records {len(results)} cells ({breaches} BREACH)")
    print("Well done. Core is working")
    return results


run_hardcoded_engine = run_engine
run_herdcoded_engine = run_engine


if __name__ == "__main__":
    run_engine()
