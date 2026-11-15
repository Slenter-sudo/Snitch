import json
import os
import re
import sys
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from fastapi import HTTPException
from pydantic import ValidationError

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle.verdict import verdict
from provisioner.core import provision, write_cells_last

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

HARDCODED_INVOICE_CELLS = [
    {
        "object": "Invoice",
        "action": "read",
        "route": "/invoices/{id}",
        "method": "GET",
        "role": "owner",
        "intended": "ALLOW",
    },
    {
        "object": "Invoice",
        "action": "read",
        "route": "/invoices/{id}",
        "method": "GET",
        "role": "other",
        "intended": "DENY",
    },
    {
        "object": "Invoice",
        "action": "read",
        "route": "/invoices/{id}",
        "method": "GET",
        "role": "anon",
        "intended": "DENY",
    },
    {
        "object": "Invoice",
        "action": "delete",
        "route": "/invoices/{id}",
        "method": "DELETE",
        "role": "other",
        "intended": "DENY",
    },
    {
        "object": "Invoice",
        "action": "delete",
        "route": "/invoices/{id}",
        "method": "DELETE",
        "role": "admin",
        "intended": "ALLOW",
    },
]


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
    json_body: Any = None,
) -> dict[str, Any]:
    """Send an HTTP request as user X to object Y and return {'status': int | None, 'body': str}."""
    headers = _extract_auth_headers(token)
    target_path = _resolve_path(path, object_id=object_id)
    payload = json_body if json_body is not None else json
    req_kwargs: dict[str, Any] = {"headers": headers}
    if payload is not None:
        req_kwargs["json"] = payload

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


def _to_jsonable(value: Any) -> Any:
    """Convert Pydantic models or collections to JSON-serializable structures."""
    if hasattr(value, "model_dump"):
        return value.model_dump()
    if isinstance(value, list):
        return [_to_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {k: _to_jsonable(v) for k, v in value.items()}
    return value


def _build_inprocess_target_client(base_url: str) -> httpx.Client:
    """Build an in-process httpx.Client backed by target_app.main when no server is listening."""
    from target_app import main as target_app_main

    def handler(request: httpx.Request) -> httpx.Response:
        method = request.method.upper()
        path = request.url.path
        auth_header = request.headers.get("authorization")
        payload = json.loads(request.content.decode("utf-8")) if request.content else {}

        try:
            if method == "POST" and path == "/signup":
                body = target_app_main.SignupBody.model_validate(payload)
                result = target_app_main.signup(body)
                return httpx.Response(200, json=_to_jsonable(result))

            if method == "POST" and path == "/login":
                body = target_app_main.LoginBody.model_validate(payload)
                result = target_app_main.login(body)
                return httpx.Response(200, json=_to_jsonable(result))

            if method == "POST" and path == "/invoices":
                user = target_app_main.get_current_user(auth_header)
                body = target_app_main.InvoiceBody.model_validate(payload)
                result = target_app_main.create_invoice(body, user)
                return httpx.Response(200, json=_to_jsonable(result))

            if path.startswith("/invoices/") and method in ("GET", "DELETE"):
                user = target_app_main.get_current_user(auth_header)
                invoice_id = int(path.removeprefix("/invoices/"))
                if method == "GET":
                    result = target_app_main.read_invoice(invoice_id, user)
                else:
                    result = target_app_main.delete_invoice(invoice_id, user)
                return httpx.Response(200, json=_to_jsonable(result))

            if method == "PUT" and path.startswith("/users/") and path.endswith("/role"):
                user = target_app_main.get_current_user(auth_header)
                raw_id = path.removeprefix("/users/").removesuffix("/role")
                user_id = int(raw_id)
                body = target_app_main.RoleBody.model_validate(payload)
                result = target_app_main.update_role(user_id, body, user)
                return httpx.Response(200, json=_to_jsonable(result))

            if method == "GET" and path == "/admin/users":
                current = target_app_main.get_current_user(auth_header)
                admin = target_app_main.require_admin(current)
                result = target_app_main.list_users(admin)
                return httpx.Response(200, json=_to_jsonable(result))

            return httpx.Response(404, json={"detail": "Not Found"})
        except HTTPException as exc:
            return httpx.Response(exc.status_code, json={"detail": exc.detail})
        except (ValidationError, ValueError, TypeError) as exc:
            return httpx.Response(422, json={"detail": str(exc)})

    return httpx.Client(base_url=base_url, transport=httpx.MockTransport(handler))


def evaluate_cell(
    cell: dict[str, Any],
    http_status: int | None,
    response_body: str,
    secret: str,
    curl_cmd: str = "",
    object_changed: bool = True,
) -> dict[str, Any]:
    """Evaluate a single HTTP response via the oracle and return a results.json entry."""
    method = cell["method"].upper()
    intended = cell["intended"].upper()
    is_write = is_write_method(method)

    status = verdict(
        response={"status": http_status, "body": response_body},
        secret=secret,
        write=is_write,
        intended=intended,
        object_changed=object_changed,
    )
    secret_found = bool(secret and response_body and secret in response_body)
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


def _save_seed_json(session: Any, output_file: str) -> None:
    """Write owner <-> planted invoice id <-> secret map alongside output_file (no tokens)."""
    output_dir = os.path.dirname(output_file)
    seed_path = os.path.join(output_dir, "seed.json") if output_dir else "seed.json"
    seeds = getattr(session, "seeds", None) or list(session.objects.values())
    seed_data = [
        {"invoice_id": item.id, "owner": item.owner_role, "secret": item.secret}
        for item in seeds
    ]
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
    with open(seed_path, "w", encoding="utf-8") as f:
        json.dump(seed_data, f, indent=4, ensure_ascii=False)


def _open_target_session(
    normalized_url: str,
    admin_email: str | None = None,
    admin_password: str | None = None,
) -> tuple[httpx.Client, Any]:
    """Try live HTTP endpoints (including 127.0.0.1 for localhost) before in-process fallback."""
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

    print(
        f"Warning: {normalized_url} is not reachable, using in-process target_app fallback"
    )
    inprocess_client = _build_inprocess_target_client(normalized_url)
    try:
        session = provision(
            inprocess_client,
            admin_email=admin_email,
            admin_password=admin_password,
        )
        return inprocess_client, session
    except Exception:
        inprocess_client.close()
        raise


def run_hardcoded_engine(
    output_file: str = "output/results.json",
    base_url: str = "http://localhost:8000",
    client: httpx.Client | None = None,
    admin_email: str | None = None,
    admin_password: str | None = None,
) -> list[dict[str, Any]]:
    """Provision users + secret, send live HTTP requests via send(), evaluate via oracle, and write results.json."""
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

        _save_seed_json(session, output_file)
        invoice = session.objects["Invoice"]

        indexed_cells = [
            {"_index": idx, **cell} for idx, cell in enumerate(HARDCODED_INVOICE_CELLS)
        ]
        ordered_cells = write_cells_last(indexed_cells)

        ordered_results: list[tuple[int, dict[str, Any]]] = []
        for entry in ordered_cells:
            idx = entry["_index"]
            cell = {k: v for k, v in entry.items() if k != "_index"}
            role = cell["role"]
            method = cell["method"].upper()
            resolved_path = _resolve_path(cell["route"], object_id=invoice.id)

            if not session.has_role(role):
                resp = {"status": None, "body": ""}
                object_changed = False
                curl_cmd = ""
            else:
                user_or_token = None if role == "anon" else session.accounts.get(role)
                resp = send(
                    token=user_or_token,
                    method=method,
                    path=cell["route"],
                    object_id=invoice,
                    base_url=normalized_url,
                    client=active_client,
                )
                object_changed = False
                if is_write_method(method) and resp["status"] in (200, 201, 204):
                    verify_resp = send(
                        token=session.accounts.get("owner"),
                        method="GET",
                        path=cell["route"],
                        object_id=invoice,
                        base_url=normalized_url,
                        client=active_client,
                    )
                    object_changed = verify_resp["status"] == 404 or (
                        invoice.secret not in (verify_resp.get("body") or "")
                    )
                auth_flag = (
                    f" -H 'Authorization: Bearer <{role}_token>'"
                    if user_or_token is not None
                    else ""
                )
                curl_cmd = f"curl -X {method} {normalized_url}{resolved_path}{auth_flag}"

            result = evaluate_cell(
                cell=cell,
                http_status=resp["status"],
                response_body=resp["body"],
                secret=invoice.secret,
                curl_cmd=curl_cmd,
                object_changed=object_changed,
            )
            ordered_results.append((idx, result))

        ordered_results.sort(key=lambda item: item[0])
        results = [item[1] for item in ordered_results]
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


run_herdcoded_engine = run_hardcoded_engine


if __name__ == "__main__":
    run_hardcoded_engine()
