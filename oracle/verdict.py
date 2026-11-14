def get_verdict(status_code: int, response_body: str, secret: str, is_write: bool = False) -> str:
    if secret and secret in response_body:
        return "BREACH"

    if is_write and status_code in (200, 201, 204):
        return "BREACH"

    return "SAFE"

def test_oracle():
    secret_marker = "SECRET_MARKER"

    assert get_verdict(
        status_code=200,
        response_body='{"id": 1, "note": "SECRET_MARKER"}',
        secret=secret_marker
    ) == "BREACH", "Error: it must be BREACH (secret found)"

    assert get_verdict(
            status_code=403,
            response_body='{"detail": "Not authenticated"}',
            secret=secret_marker
        ) == "SAFE", "Error: it must be SAFE (access denied)"

    assert get_verdict(
        status_code=200,
        response_body='[]',
        secret=secret_marker
    ) == "SAFE", "Error: it must be SAFE (secret didn'find)"

    assert get_verdict(
        status_code=204, 
        response_body='', 
        secret=secret_marker,
        is_write=True
    ) == "BREACH", "Error: it must be BREACH (successful deletion/writing)"
    
    print("The end of testing")
if __name__ == "__main__":
    test_oracle()