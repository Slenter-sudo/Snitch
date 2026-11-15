import json
import os
import sys
from typing import Any

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle.verdict import get_verdict

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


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


def evaluate_cell(
    cell: dict[str, Any],
    http_status: int | None,
    response_body: str,
    secret: str,
    curl_cmd: str = "",
) -> dict[str, Any]:
    """Evaluate a single matrix cell via the oracle and return a results.json entry."""
    method = cell["method"].upper()
    intended = cell["intended"].upper()
    is_write = is_write_method(method)

    status = get_verdict(
        status_code=http_status,
        response_body=response_body,
        secret=secret,
        is_write=is_write,
        intended=intended,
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


def run_hardcoded_engine(
    output_file: str = "output/results.json",
    base_url: str = "http://localhost:8000",
) -> list[dict[str, Any]]:
    """Run the hardcoded demo cases through the oracle and write results.json."""
    print("Initialization of core")
    normalized_url = _normalize_base_url(base_url)
    planted_secret = "MARKER-a1b2"
    secret_payload = f'{{"id":1,"owner_id":1,"note":"{planted_secret}"}}'

    cases = [
        {
            "cell": {
                "object": "Invoice",
                "action": "read",
                "route": "/invoices/{id}",
                "method": "GET",
                "role": "owner",
                "intended": "ALLOW",
            },
            "http_status": 200,
            "response_body": secret_payload,
            "curl_cmd": "",
        },
        {
            "cell": {
                "object": "Invoice",
                "action": "read",
                "route": "/invoices/{id}",
                "method": "GET",
                "role": "other",
                "intended": "DENY",
            },
            "http_status": 200,
            "response_body": secret_payload,
            "curl_cmd": (
                f"curl -X GET {normalized_url}/invoices/1 "
                "-H 'Authorization: Bearer <other_token>'"
            ),
        },
        {
            "cell": {
                "object": "Invoice",
                "action": "read",
                "route": "/invoices/{id}",
                "method": "GET",
                "role": "anon",
                "intended": "DENY",
            },
            "http_status": 401,
            "response_body": '{"detail":"Not authenticated"}',
            "curl_cmd": "",
        },
        {
            "cell": {
                "object": "Invoice",
                "action": "delete",
                "route": "/invoices/{id}",
                "method": "DELETE",
                "role": "admin",
                "intended": "ALLOW",
            },
            "http_status": None,
            "response_body": "",
            "curl_cmd": "",
        },
        {
            "cell": {
                "object": "User",
                "action": "update_role",
                "route": "/users/{user_id}/role",
                "method": "PUT",
                "role": "other",
                "intended": "DENY",
            },
            "http_status": 200,
            "response_body": '{"id":2,"role":"admin"}',
            "curl_cmd": (
                f"curl -X PUT {normalized_url}/users/2/role "
                "-H 'Authorization: Bearer <other_token>' "
                '-d \'{"role":"admin"}\''
            ),
        },
    ]

    results = [
        evaluate_cell(
            cell=case["cell"],
            http_status=case["http_status"],
            response_body=case["response_body"],
            secret=planted_secret,
            curl_cmd=case["curl_cmd"],
        )
        for case in cases
    ]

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
