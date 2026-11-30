from typing import Any

# The only answers that prove access was refused (agreed in the data contract).
# Anything else, like 400, 405, 409, 422 or 429, says nothing about authorization.
DENIED_STATUSES = (401, 403, 404)


def get_verdict(
    status_code: int | None,
    response_body: str,
    secret: str,
    is_write: bool = False,
    intended: str = "DENY",
    object_changed: bool | None = True,
    leak_secret: str = "",
) -> str:
    """Evaluate a single HTTP response and return BREACH, SAFE, or UNKNOWN.

    secret: the planted MARKER the caller must not see (DENY cells).
    leak_secret: for ALLOW cells, a MARKER of another user's object that must never show
    up in the answer (for example in a list), even though the request itself is allowed.
    """
    if status_code is None:
        return "UNKNOWN"

    normalized_intended = intended.upper() if intended else ""
    if normalized_intended not in ("ALLOW", "DENY"):
        return "UNKNOWN"

    body = response_body or ""

    if normalized_intended == "ALLOW":
        if leak_secret and leak_secret in body:
            return "BREACH"
        return "SAFE" if 200 <= status_code < 300 else "UNKNOWN"

    if secret and secret in body:
        return "BREACH"

    if status_code in DENIED_STATUSES:
        return "SAFE"

    if not 200 <= status_code < 300:
        return "UNKNOWN"  # 3xx, other 4xx (400, 422, 429, ...), 5xx: not a proof either way

    if is_write and status_code in (200, 201, 204):
        if object_changed is None:
            return "UNKNOWN"
        if object_changed:
            return "BREACH"

    if not is_write and not secret:
        return "UNKNOWN"

    return "SAFE"


def verdict(
    response: dict[str, Any] | None,
    secret: str,
    write: bool = False,
    intended: str = "DENY",
    object_changed: bool | None = True,
    leak_secret: str = "",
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
        leak_secret=leak_secret,
    )
