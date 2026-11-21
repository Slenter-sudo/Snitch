import json
import os
import re
import sys
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from extractor.parser import extract_from_repo
from oracle.verdict import verdict
from provisioner.core import ProvisionError, provision, write_cells_last, write_seed_json

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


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
        ownership_field = route_entry.get("ownership_field") or (
            model_ownership.get(obj_name) if obj_name else None
        )
        path_params = route_entry.get("path_params") or []
        if not obj_name or not ownership_field or not path_params:
            continue

        route_path = route_entry["route"]
        method = str(route_entry.get("method", "")).upper()
        requires_auth = bool(route_entry.get("requires_auth", True))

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


def run_engine(
    output_file: str = "output/results.json",
    base_url: str = "http://localhost:8000",
    client: httpx.Client | None = None,
    admin_email: str | None = None,
    admin_password: str | None = None,
    facts_file: str | None = None,
    facts: dict[str, Any] | None = None,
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
        indexed_cells = [
            {"_index": idx, **cell} for idx, cell in enumerate(cells)
        ]
        ordered_cells = write_cells_last(indexed_cells)

        ordered_results: list[tuple[int, dict[str, Any]]] = []
        for entry in ordered_cells:
            idx = entry["_index"]
            cell = {k: v for k, v in entry.items() if k != "_index"}
            role = cell["role"]
            method = cell["method"].upper()
            target_obj = session.objects.get(cell["object"])

            if target_obj is None or not session.has_role(role):
                resp = {"status": None, "body": ""}
                object_changed: bool | None = False
                curl_cmd = ""
                cell_secret = ""
            else:
                cell_secret = target_obj.secret
                resolved_path = _resolve_path(cell["route"], object_id=target_obj.id)
                user_or_token = None if role == "anon" else session.accounts.get(role)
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
                secret=cell_secret,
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


run_hardcoded_engine = run_engine
run_herdcoded_engine = run_engine


if __name__ == "__main__":
    run_engine()
