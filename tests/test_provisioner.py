"""Provisioner tests against the real demo app (in-process, no server needed).

Starlette's TestClient is an httpx.Client, so the provisioner code runs unchanged.
"""

import pytest
from fastapi.testclient import TestClient

from provisioner import (
    ProvisionError,
    fresh_user,
    provision,
    write_cells_last,
)
from target_app.main import ADMIN_EMAIL, ADMIN_PASSWORD, app, reset_state


@pytest.fixture()
def client():
    reset_state()
    with TestClient(app) as c:
        yield c
    reset_state()


def test_creates_two_users_with_working_tokens(client):
    """Card acceptance: userA + userB via real /signup + /login, two valid tokens, no manual accounts."""
    session = provision(client)

    assert set(session.tokens) == {"owner", "other"}
    owner, other = session.accounts["owner"], session.accounts["other"]
    assert owner.token != other.token
    assert owner.user_id != other.user_id
    # The tokens really work: a guarded route answers 200 instead of 401.
    for role in ("owner", "other"):
        reply = client.post("/invoices", json={"amount": 1, "note": "x"}, headers=session.headers(role))
        assert reply.status_code == 200
    assert client.post("/invoices", json={"amount": 1, "note": "x"}).status_code == 401


def test_plants_secret_only_owner_should_see(client):
    session = provision(client)
    invoice = session.objects["Invoice"]
    assert invoice.secret.startswith("MARKER-")
    assert invoice.owner_role == "owner"

    reply = client.get(f"/invoices/{invoice.id}", headers=session.headers("owner"))
    assert invoice.secret in reply.text


def test_engine_can_prove_the_bola_with_these_tokens(client):
    """End to end: with provisioned users the planted BOLA is visible (other reads owner's secret)."""
    session = provision(client)
    invoice = session.objects["Invoice"]
    reply = client.get(f"/invoices/{invoice.id}", headers=session.headers("other"))
    assert reply.status_code == 200
    assert invoice.secret in reply.text


def test_admin_login_is_optional(client):
    session = provision(client, admin_email=ADMIN_EMAIL, admin_password=ADMIN_PASSWORD)
    assert set(session.tokens) == {"owner", "other", "admin"}
    assert client.get("/admin/users", headers=session.headers("admin")).status_code == 200
    assert session.headers("anon") == {}


def test_two_runs_do_not_clash(client):
    """Scanning the same app twice must not fail with 'email already registered'."""
    first = provision(client)
    second = provision(client)
    assert first.accounts["owner"].email != second.accounts["owner"].email
    assert first.objects["Invoice"].secret != second.objects["Invoice"].secret


def test_fresh_user_keeps_bfla_side_effect_isolated(client):
    """A BFLA write made with a throw-away user must not turn the shared "other" into an admin."""
    session = provision(client)
    attacker = fresh_user(client, session)
    assert attacker.token not in session.tokens.values()

    escalate = client.put(
        f"/users/{attacker.user_id}/role", json={"role": "admin"}, headers=attacker.headers
    )
    assert escalate.status_code == 200  # the planted BFLA

    # The shared "other" is still a normal user, so later cells stay honest.
    assert client.get("/admin/users", headers=session.headers("other")).status_code == 403


def test_write_cells_run_last():
    cells = [
        {"method": "PUT", "route": "/users/{user_id}/role"},
        {"method": "GET", "route": "/invoices/{id}"},
        {"method": "DELETE", "route": "/invoices/{id}"},
        {"method": "GET", "route": "/admin/users"},
    ]
    ordered = [(c["method"], c["route"]) for c in write_cells_last(cells)]
    assert ordered == [
        ("GET", "/invoices/{id}"),
        ("GET", "/admin/users"),
        ("PUT", "/users/{user_id}/role"),
        ("DELETE", "/invoices/{id}"),
    ]


def test_wrong_admin_password_gives_clear_error(client):
    with pytest.raises(ProvisionError, match="login as admin failed: HTTP 401"):
        provision(client, admin_email=ADMIN_EMAIL, admin_password="wrong")
