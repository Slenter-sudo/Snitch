from typing import Any


def get_verdict(
    status_code: int | None,
    response_body: str,
    secret: str,
    is_write: bool = False,
    intended: str = "DENY",
) -> str:
    """Evaluate a single HTTP response and return BREACH, SAFE, or UNKNOWN."""
    if status_code is None:
        return "UNKNOWN"

    normalized_intended = intended.upper() if intended else "DENY"
    if normalized_intended == "ALLOW":
        return "SAFE"

    body = response_body or ""
    if secret and secret in body:
        return "BREACH"

    if is_write and status_code in (200, 201, 204):
        return "BREACH"

    return "SAFE"


def verdict(
    response: dict[str, Any] | None,
    secret: str,
    write: bool = False,
    intended: str = "DENY",
) -> str:
    """Adapter for execution-helper response dicts ({'status': ..., 'body': ...})."""
    if response is None:
        return "UNKNOWN"

    status_code = response.get("status")
    raw_body = response.get("body", "")
    response_body = "" if raw_body is None else str(raw_body)
    return get_verdict(
        status_code=status_code,
        response_body=response_body,
        secret=secret,
        is_write=write,
        intended=intended,
    )


def test_oracle() -> None:
    """Run basic unit assertions for the oracle module."""
    secret_marker = "SECRET_MARKER"

    assert get_verdict(
        status_code=200,
        response_body='{"id": 1, "note": "SECRET_MARKER"}',
        secret=secret_marker,
    ) == "BREACH", "Error: it must be BREACH (secret found)"

    assert get_verdict(
        status_code=403,
        response_body='{"detail": "Not authenticated"}',
        secret=secret_marker,
    ) == "SAFE", "Error: it must be SAFE (access denied)"

    assert get_verdict(
        status_code=200,
        response_body="[]",
        secret=secret_marker,
    ) == "SAFE", "Error: it must be SAFE (secret not found)"

    assert get_verdict(
        status_code=204,
        response_body="",
        secret=secret_marker,
        is_write=True,
    ) == "BREACH", "Error: it must be BREACH (successful deletion/writing)"

    assert get_verdict(
        status_code=None,
        response_body="",
        secret=secret_marker,
    ) == "UNKNOWN", "Error: it must be UNKNOWN (no HTTP response)"

    assert get_verdict(
        status_code=200,
        response_body='{"id": 1, "note": "SECRET_MARKER"}',
        secret=secret_marker,
        intended="ALLOW",
    ) == "SAFE", "Error: it must be SAFE (access is intended as ALLOW)"

    assert verdict(
        response={"status": 200, "body": '{"id": 1, "note": "SECRET_MARKER"}'},
        secret=secret_marker,
    ) == "BREACH", "Error: verdict wrapper must return BREACH"

    assert verdict(
        response={"status": None, "body": ""},
        secret=secret_marker,
    ) == "UNKNOWN", "Error: verdict wrapper must return UNKNOWN"

    print("The end of testing")


if __name__ == "__main__":
    test_oracle()
