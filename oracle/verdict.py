from typing import Any

# The only answers that can prove access was refused (agreed in the data contract).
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
    authenticated: bool = False,
    not_found_is_refusal: bool = True,
) -> str:
    """Evaluate a single HTTP response and return BREACH, SAFE, or UNKNOWN.

    The rule: only a proof gives red or green. Anything we cannot prove is UNKNOWN.

    secret: the planted MARKER the caller must not see (DENY cells). Empty when there is
        no secret the caller must not see (for example the owner's own object).
    leak_secret: for ALLOW cells, a MARKER of another user's object that must never show
        up in the answer (for example in a list), even though the request itself is allowed.
    object_changed: for writes, True = the change was proven, None = it could not be
        checked, False = proven unchanged (only role changes can prove that: a fresh login
        of the user is still refused on an admin-only route).
    authenticated: the request carried a user's token. A 401 then means "your token was
        not accepted" (wrong or expired), not "this user may not do it", so it is UNKNOWN.
    not_found_is_refusal: False when a 404 cannot mean "you may not see this object",
        for example on a route without an object id (a 404 there means the path is wrong).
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
        if status_code == 401 and authenticated:
            return "UNKNOWN"  # the token was rejected: nothing was learned about the rule
        if status_code == 404 and not not_found_is_refusal:
            return "UNKNOWN"  # the path itself was not found
        return "SAFE"

    if not 200 <= status_code < 300:
        return "UNKNOWN"  # 3xx, other 4xx (400, 422, 429, ...), 5xx: not a proof either way

    if is_write:
        if object_changed is None:
            return "UNKNOWN"
        return "BREACH" if object_changed else "SAFE"

    # A read that was answered with 2xx, but without the planted secret: maybe the app
    # gave the object away in a shape we cannot see, maybe it answered with something
    # harmless. Neither is proven, so it stays grey.
    return "UNKNOWN"


def verdict(
    response: dict[str, Any] | None,
    secret: str,
    write: bool = False,
    intended: str = "DENY",
    object_changed: bool | None = True,
    leak_secret: str = "",
    authenticated: bool = False,
    not_found_is_refusal: bool = True,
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
        authenticated=authenticated,
        not_found_is_refusal=not_found_is_refusal,
    )
