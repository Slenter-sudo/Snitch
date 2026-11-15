import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.core import evaluate_cell, is_write_method
from oracle.verdict import get_verdict, verdict

SECRET_MARKER = "SECRET_MARKER"


def test_deny_body_with_secret_is_breach() -> None:
    assert (
        get_verdict(
            status_code=200,
            response_body='{"id": 1, "note": "SECRET_MARKER"}',
            secret=SECRET_MARKER,
        )
        == "BREACH"
    )


def test_deny_403_without_secret_is_safe() -> None:
    assert (
        get_verdict(
            status_code=403,
            response_body='{"detail": "Not authenticated"}',
            secret=SECRET_MARKER,
        )
        == "SAFE"
    )


def test_deny_200_without_secret_is_safe() -> None:
    assert (
        get_verdict(
            status_code=200,
            response_body="[]",
            secret=SECRET_MARKER,
        )
        == "SAFE"
    )


def test_deny_write_204_is_breach() -> None:
    assert (
        get_verdict(
            status_code=204,
            response_body="",
            secret=SECRET_MARKER,
            is_write=True,
        )
        == "BREACH"
    )


def test_deny_write_put_200_without_secret_is_breach() -> None:
    assert (
        get_verdict(
            status_code=200,
            response_body='{"id": 2, "role": "admin"}',
            secret=SECRET_MARKER,
            is_write=True,
            intended="DENY",
        )
        == "BREACH"
    )


def test_deny_write_403_is_safe() -> None:
    assert (
        get_verdict(
            status_code=403,
            response_body='{"detail": "Forbidden"}',
            secret=SECRET_MARKER,
            is_write=True,
        )
        == "SAFE"
    )


def test_deny_500_is_unknown() -> None:
    assert (
        get_verdict(
            status_code=500,
            response_body='{"detail": "Internal Server Error"}',
            secret=SECRET_MARKER,
        )
        == "UNKNOWN"
    )


def test_no_response_is_unknown() -> None:
    assert (
        get_verdict(
            status_code=None,
            response_body="",
            secret=SECRET_MARKER,
        )
        == "UNKNOWN"
    )


def test_allow_2xx_is_safe() -> None:
    assert (
        get_verdict(
            status_code=200,
            response_body='{"id": 1, "note": "SECRET_MARKER"}',
            secret=SECRET_MARKER,
            intended="ALLOW",
        )
        == "SAFE"
    )


def test_allow_403_is_unknown() -> None:
    assert (
        get_verdict(
            status_code=403,
            response_body='{"detail": "Forbidden"}',
            secret=SECRET_MARKER,
            intended="ALLOW",
        )
        == "UNKNOWN"
    )


def test_allow_404_is_unknown() -> None:
    assert (
        get_verdict(
            status_code=404,
            response_body='{"detail": "Not Found"}',
            secret=SECRET_MARKER,
            intended="ALLOW",
        )
        == "UNKNOWN"
    )


def test_verdict_wrapper_dict_cases() -> None:
    assert (
        verdict(
            response={"status": 200, "body": '{"id": 1, "note": "SECRET_MARKER"}'},
            secret=SECRET_MARKER,
        )
        == "BREACH"
    )
    assert (
        verdict(
            response={"http_status": 200, "body": '{"id": 2, "role": "admin"}'},
            secret=SECRET_MARKER,
            write=True,
        )
        == "BREACH"
    )
    assert (
        verdict(
            response={"status": None, "body": ""},
            secret=SECRET_MARKER,
        )
        == "UNKNOWN"
    )
    assert verdict(response=None, secret=SECRET_MARKER) == "UNKNOWN"


def test_is_write_method() -> None:
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert is_write_method(method) is True
    assert is_write_method("GET") is False


def test_evaluate_cell_bola_and_bfla() -> None:
    bola_result = evaluate_cell(
        cell={
            "object": "Invoice",
            "action": "read",
            "route": "/invoices/{id}",
            "method": "GET",
            "role": "other",
            "intended": "DENY",
        },
        http_status=200,
        response_body='{"id":1,"owner_id":1,"note":"MARKER-a1b2"}',
        secret="MARKER-a1b2",
        curl_cmd="curl -X GET http://localhost:8000/invoices/1 -H 'Authorization: Bearer <other_token>'",
    )
    assert bola_result["status"] == "BREACH"
    assert bola_result["secret_found"] is True
    assert bola_result["breach"] is True
    assert bola_result["poc"]["curl"] != ""

    bfla_result = evaluate_cell(
        cell={
            "object": "User",
            "action": "update_role",
            "route": "/users/{user_id}/role",
            "method": "PUT",
            "role": "other",
            "intended": "DENY",
        },
        http_status=200,
        response_body='{"id":2,"role":"admin"}',
        secret="MARKER-a1b2",
        curl_cmd="curl -X PUT http://localhost:8000/users/2/role -H 'Authorization: Bearer <other_token>' -d '{\"role\":\"admin\"}'",
    )
    assert bfla_result["status"] == "BREACH"
    assert bfla_result["secret_found"] is False
    assert bfla_result["breach"] is True
    assert bfla_result["poc"]["response"] == '{"id":2,"role":"admin"}'


def test_deny_write_200_without_object_change_is_safe() -> None:
    assert (
        get_verdict(
            status_code=200,
            response_body='{"status": "ignored"}',
            secret=SECRET_MARKER,
            is_write=True,
            intended="DENY",
            object_changed=False,
        )
        == "SAFE"
    )
    assert (
        verdict(
            response={"status": 200, "body": '{"status": "ignored"}'},
            secret=SECRET_MARKER,
            write=True,
            intended="DENY",
            object_changed=False,
        )
        == "SAFE"
    )


if __name__ == "__main__":
    test_functions = [
        name
        for name, obj in list(globals().items())
        if name.startswith("test_") and callable(obj)
    ]
    for fn_name in sorted(test_functions):
        globals()[fn_name]()
        print(f"PASS: {fn_name}")
    print(f"All {len(test_functions)} tests passed.")
