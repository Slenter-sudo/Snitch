"""Checks that the demo app really has the planted holes, and the protections it should have."""

import pytest
from fastapi.testclient import TestClient

from target_app.main import (
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    ANNA_EMAIL,
    BOB_EMAIL,
    DEMO_PASSWORD,
    MODELS,
    app,
    reset_state,
)


@pytest.fixture()
def client():
    reset_state()
    return TestClient(app)


def make_user(client, email):
    """Sign up and log in. Returns (user_id, auth_headers)."""
    user = client.post("/signup", json={"email": email, "password": "pw"}).json()
    token = client.post("/login", json={"email": email, "password": "pw"}).json()["token"]
    return user["id"], {"Authorization": f"Bearer {token}"}


def admin_headers(client):
    token = client.post(
        "/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}
    ).json()["token"]
    return {"Authorization": f"Bearer {token}"}


def test_signup_login_and_wrong_password(client):
    make_user(client, "a@test.local")
    bad = client.post("/login", json={"email": "a@test.local", "password": "nope"})
    assert bad.status_code == 401
    dup = client.post("/signup", json={"email": "a@test.local", "password": "pw"})
    assert dup.status_code == 409


def test_new_users_are_not_admin(client):
    user_id, _ = make_user(client, "a@test.local")
    # Role is visible through the admin-protected-by-nothing route below; check via signup reply.
    reply = client.post("/signup", json={"email": "b@test.local", "password": "pw"})
    assert reply.json()["role"] == "user"
    assert user_id != reply.json()["id"]


def test_anonymous_gets_401(client):
    _, headers_a = make_user(client, "a@test.local")
    invoice = client.post("/invoices", json={"amount": 10, "note": "x"}, headers=headers_a).json()
    assert client.get(f"/invoices/{invoice['id']}").status_code == 401
    assert client.delete(f"/invoices/{invoice['id']}").status_code == 401
    assert client.put("/users/1/role", json={"role": "admin"}).status_code == 401


def test_owner_can_read_own_invoice(client):
    _, headers_a = make_user(client, "a@test.local")
    invoice = client.post(
        "/invoices", json={"amount": 10, "note": "MARKER-owner"}, headers=headers_a
    ).json()
    reply = client.get(f"/invoices/{invoice['id']}", headers=headers_a)
    assert reply.status_code == 200
    assert "MARKER-owner" in reply.text


def test_bola_other_user_can_read_invoice(client):
    """The planted BOLA: user B reads user A's invoice and sees the secret."""
    _, headers_a = make_user(client, "a@test.local")
    _, headers_b = make_user(client, "b@test.local")
    invoice = client.post(
        "/invoices", json={"amount": 10, "note": "MARKER-secret"}, headers=headers_a
    ).json()
    reply = client.get(f"/invoices/{invoice['id']}", headers=headers_b)
    assert reply.status_code == 200
    assert "MARKER-secret" in reply.text


def test_delete_is_protected(client):
    """DELETE is done right: other users get 403, the owner and an admin may delete."""
    _, headers_a = make_user(client, "a@test.local")
    _, headers_b = make_user(client, "b@test.local")
    first = client.post("/invoices", json={"amount": 1, "note": "one"}, headers=headers_a).json()
    second = client.post("/invoices", json={"amount": 2, "note": "two"}, headers=headers_a).json()

    assert client.delete(f"/invoices/{first['id']}", headers=headers_b).status_code == 403
    assert client.delete(f"/invoices/{first['id']}", headers=headers_a).status_code == 200
    assert client.delete(f"/invoices/{second['id']}", headers=admin_headers(client)).status_code == 200
    assert client.delete("/invoices/999", headers=headers_a).status_code == 404


def test_bfla_normal_user_can_make_themselves_admin(client):
    """The planted BFLA: a normal user changes a role that only an admin should change."""
    user_id, headers_b = make_user(client, "b@test.local")
    reply = client.put(f"/users/{user_id}/role", json={"role": "admin"}, headers=headers_b)
    assert reply.status_code == 200
    assert reply.json()["role"] == "admin"


def test_role_validation_and_missing_user(client):
    user_id, headers = make_user(client, "a@test.local")
    assert client.put(f"/users/{user_id}/role", json={"role": "god"}, headers=headers).status_code == 422
    assert client.put("/users/999/role", json={"role": "user"}, headers=headers).status_code == 404


def test_admin_route_is_protected(client):
    """GET /admin/users is done right: anon 401, normal user 403, admin 200."""
    _, headers = make_user(client, "a@test.local")
    assert client.get("/admin/users").status_code == 401
    assert client.get("/admin/users", headers=headers).status_code == 403
    reply = client.get("/admin/users", headers=admin_headers(client))
    assert reply.status_code == 200
    assert ADMIN_EMAIL in reply.text
    assert "password" not in reply.text


def test_fixed_closes_both_holes(client, monkeypatch):
    """With FIXED=1 the BOLA and the BFLA are gone, and the right people still get in."""
    monkeypatch.setenv("FIXED", "1")
    user_a, headers_a = make_user(client, "a@test.local")
    user_b, headers_b = make_user(client, "b@test.local")
    invoice = client.post(
        "/invoices", json={"amount": 10, "note": "MARKER-secret"}, headers=headers_a
    ).json()

    stolen = client.get(f"/invoices/{invoice['id']}", headers=headers_b)
    assert stolen.status_code == 403
    assert "MARKER-secret" not in stolen.text
    assert client.get(f"/invoices/{invoice['id']}", headers=headers_a).status_code == 200
    assert client.get(f"/invoices/{invoice['id']}", headers=admin_headers(client)).status_code == 200

    escalate = client.put(f"/users/{user_b}/role", json={"role": "admin"}, headers=headers_b)
    assert escalate.status_code == 403
    assert client.get("/admin/users", headers=headers_b).status_code == 403
    granted = client.put(
        f"/users/{user_a}/role", json={"role": "admin"}, headers=admin_headers(client)
    )
    assert granted.status_code == 200


def test_clean_start_has_only_admin(client):
    reply = client.get("/admin/users", headers=admin_headers(client))
    assert [u["email"] for u in reply.json()] == [ADMIN_EMAIL]


def test_seed_demo_adds_anna_and_bob(monkeypatch):
    monkeypatch.setenv("SEED_DEMO", "1")
    reset_state()
    client = TestClient(app)
    try:
        def login(email):
            token = client.post("/login", json={"email": email, "password": DEMO_PASSWORD}).json()["token"]
            return {"Authorization": f"Bearer {token}"}

        anna = login(ANNA_EMAIL)
        bob = login(BOB_EMAIL)
        own = client.get("/invoices/1", headers=anna).json()
        assert own["amount"] == 4200
        bobs = client.get("/invoices/2", headers=bob).json()
        assert bobs["amount"] == 150
        # The story: Bob changes /invoices/2 to /invoices/1 and sees Anna's invoice.
        stolen = client.get("/invoices/1", headers=bob)
        assert stolen.status_code == 200
        assert stolen.json()["amount"] == 4200
    finally:
        monkeypatch.delenv("SEED_DEMO")
        reset_state()


def test_extractor_sees_models_and_guards():
    """The partner's static extractor finds both models and the admin guard."""
    import os
    import tempfile

    from extractor.parser import extract_routes_to_facts

    with tempfile.TemporaryDirectory() as tmp:
        facts = extract_routes_to_facts(app, os.path.join(tmp, "facts.json"), models=MODELS)

    models = {m["name"]: m for m in facts["models"]}
    assert models["Invoice"]["fields"] == ["id", "owner_id", "amount", "note"]
    assert models["Invoice"]["ownership_field"] == "owner_id"
    assert models["User"]["ownership_field"] is None
    routes = {(r["method"], r["route"]): r for r in facts["routes"]}
    assert routes[("GET", "/invoices/{id}")]["object"] == "Invoice"
    # Newer extractor versions also list nested guards (get_current_user), so only require this one.
    assert "require_admin" in routes[("GET", "/admin/users")]["guards"]
    assert routes[("POST", "/signup")]["requires_auth"] is False
