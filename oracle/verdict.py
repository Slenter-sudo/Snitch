from typing import Any


def get_verdict(
    status_code: int | None,
    response_body: str,
    secret: str,
    is_write: bool = False,
    intended: str = "DENY",
    object_changed: bool | None = True,
) -> str:
    """Evaluate a single HTTP response and return BREACH, SAFE, or UNKNOWN."""
    if status_code is None:
        return "UNKNOWN"

    normalized_intended = intended.upper() if intended else ""
    if normalized_intended not in ("ALLOW", "DENY"):
        return "UNKNOWN"

    if normalized_intended == "ALLOW":
        return "SAFE" if 200 <= status_code < 300 else "UNKNOWN"

    body = response_body or ""
    if secret and secret in body:
        return "BREACH"

    if status_code < 100 or 500 <= status_code < 600:
        return "UNKNOWN"

    if is_write and status_code in (200, 201, 204):
        if object_changed is None:
            return "UNKNOWN"
        if object_changed:
            return "BREACH"

    if not is_write and 200 <= status_code < 300 and not secret:
        return "UNKNOWN"

    return "SAFE"


def verdict(
    response: dict[str, Any] | None,
    secret: str,
    write: bool = False,
    intended: str = "DENY",
    object_changed: bool | None = True,
) -> str:
    """Adapter for execution-helper response dicts ({'status': ..., 'body': ...})."""
    if response is None:
        return "UNKNOWN"

    status_code = response.get("status")
    if status_code is None and "http_status" in response:
        status_code = response.get("http_status")

    raw_body = response.get("body", "")
    response_body = "" if raw_body is None else str(raw_body)
    return get_verdict(
        status_code=status_code,
        response_body=response_body,
        secret=secret,
        is_write=write,
        intended=intended,
        object_changed=object_changed,
    )
