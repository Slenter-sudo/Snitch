import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import httpx
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from engine.core import (
    build_cells_from_facts,
    evaluate_cell,
    is_write_method,
    run_engine,
    run_hardcoded_engine,
    send,
)
from extractor.parser import extract_from_repo, extract_routes_to_facts
from oracle.verdict import get_verdict, verdict
from provisioner.core import ProvisionError, provision
from target_app.main import ADMIN_EMAIL, ADMIN_PASSWORD, app, reset_state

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


def test_deny_200_without_secret_is_unknown() -> None:
    # 200 without the planted secret proves nothing: the app may have handed the object
    # over in a shape we cannot see. It stays grey, never green.
    assert (
        get_verdict(
            status_code=200,
            response_body="[]",
            secret=SECRET_MARKER,
        )
        == "UNKNOWN"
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


def test_extractor_ignores_depends_in_request_model() -> None:
    class User(BaseModel):
        id: int
        email: str
        role: str

    class Invoice(BaseModel):
        id: int
        owner_id: int
        note: str

    class RoleBody(BaseModel):
        role: str

    def get_current_user() -> User:
        return User(id=1, email="a@test.com", role="user")

    app = FastAPI()

    @app.get("/invoices/{id}")
    def get_invoice(id: int, user: User = Depends(get_current_user)):
        return {}

    @app.put("/users/{user_id}/role")
    def update_role(user_id: int, body: RoleBody, user: User = Depends(get_current_user)):
        return {}

    with tempfile.TemporaryDirectory() as tmp_dir:
        facts_file = os.path.join(tmp_dir, "facts.json")
        facts = extract_routes_to_facts(app, output_file=facts_file, models=[Invoice, User])

    routes_by_key = {(r["method"], r["route"]): r for r in facts["routes"]}
    assert routes_by_key[("GET", "/invoices/{id}")]["request_model"] is None
    assert routes_by_key[("PUT", "/users/{user_id}/role")]["request_model"] == "RoleBody"
    assert routes_by_key[("PUT", "/users/{user_id}/role")]["object"] == "User"


def test_extractor_loads_target_app_from_repo() -> None:
    target_code = '''from fastapi import Depends, FastAPI
from pydantic import BaseModel


class User(BaseModel):
    id: int
    email: str
    role: str


class Invoice(BaseModel):
    id: int
    owner_id: int
    note: str


class SignupBody(BaseModel):
    email: str
    password: str


class LoginBody(BaseModel):
    email: str
    password: str


class InvoiceBody(BaseModel):
    note: str


class RoleBody(BaseModel):
    role: str


def get_current_user() -> User:
    return User(id=1, email="a@test.com", role="user")


def require_admin(user: User = Depends(get_current_user)) -> User:
    return user


app = FastAPI()


@app.post("/signup")
def signup(body: SignupBody):
    return {}


@app.post("/login")
def login(body: LoginBody):
    return {}


@app.post("/invoices")
def create_invoice(body: InvoiceBody, user: User = Depends(get_current_user)):
    return {}


@app.get("/invoices/{id}")
def get_invoice(id: int, user: User = Depends(get_current_user)):
    return {}


@app.delete("/invoices/{id}")
def delete_invoice(id: int, user: User = Depends(get_current_user)):
    return {}


@app.put("/users/{user_id}/role")
def update_role(user_id: int, body: RoleBody, user: User = Depends(get_current_user)):
    return {}


@app.get("/admin/users")
def list_users(admin: User = Depends(require_admin)):
    return []
'''
    with tempfile.TemporaryDirectory() as tmp_dir:
        target_dir = os.path.join(tmp_dir, "target_app")
        os.makedirs(target_dir, exist_ok=True)
        with open(os.path.join(target_dir, "main.py"), "w", encoding="utf-8") as f:
            f.write(target_code)

        facts_file = os.path.join(tmp_dir, "output", "facts.json")
        facts = extract_from_repo(tmp_dir, output_file=facts_file)

    assert facts["app"]["entry"] == "target_app/main.py"
    model_names = {m["name"] for m in facts["models"]}
    assert {"User", "Invoice"}.issubset(model_names)
    assert len(facts["routes"]) == 7

    routes_by_key = {(r["method"], r["route"]): r for r in facts["routes"]}
    assert routes_by_key[("GET", "/invoices/{id}")]["request_model"] is None
    assert routes_by_key[("DELETE", "/invoices/{id}")]["request_model"] is None
    assert routes_by_key[("PUT", "/users/{user_id}/role")]["object"] == "User"
    assert routes_by_key[("PUT", "/users/{user_id}/role")]["request_model"] == "RoleBody"
    admin_route = routes_by_key[("GET", "/admin/users")]
    assert admin_route["request_model"] is None
    assert "require_admin" in admin_route["guards"]
    assert "get_current_user" in admin_route["guards"]

    from target_app.main import MODELS, app as real_app

    assert len(MODELS) == 2
    assert real_app.title == "Snitch demo target (intentionally vulnerable)"


def test_extractor_loads_package_target_app_with_relative_imports() -> None:
    models_code = '''from pydantic import BaseModel


class User(BaseModel):
    id: int
    email: str
    role: str


class Invoice(BaseModel):
    id: int
    owner_id: int
    note: str
'''
    main_code = '''from fastapi import Depends, FastAPI
from pydantic import BaseModel
from .models import Invoice, User


class RoleBody(BaseModel):
    role: str


def get_current_user() -> User:
    return User(id=1, email="a@test.com", role="user")


app = FastAPI()


@app.get("/invoices/{id}")
def get_invoice(id: int, user: User = Depends(get_current_user)):
    return {}


@app.put("/users/{user_id}/role")
def update_role(user_id: int, body: RoleBody, user: User = Depends(get_current_user)):
    return {}
'''
    with tempfile.TemporaryDirectory() as tmp_dir:
        target_dir = os.path.join(tmp_dir, "target_app")
        os.makedirs(target_dir, exist_ok=True)
        with open(os.path.join(target_dir, "__init__.py"), "w", encoding="utf-8") as f:
            f.write("")
        with open(os.path.join(target_dir, "models.py"), "w", encoding="utf-8") as f:
            f.write(models_code)
        with open(os.path.join(target_dir, "main.py"), "w", encoding="utf-8") as f:
            f.write(main_code)

        facts_file = os.path.join(tmp_dir, "output", "facts.json")
        facts = extract_from_repo(tmp_dir, output_file=facts_file)

    assert facts["app"]["entry"] == "target_app/main.py"
    model_names = {m["name"] for m in facts["models"]}
    assert {"User", "Invoice"}.issubset(model_names)
    routes_by_key = {(r["method"], r["route"]): r for r in facts["routes"]}
    assert routes_by_key[("GET", "/invoices/{id}")]["request_model"] is None
    assert routes_by_key[("PUT", "/users/{user_id}/role")]["object"] == "User"

    from target_app.main import MODELS, app as real_app

    assert len(MODELS) == 2
    assert real_app.title == "Snitch demo target (intentionally vulnerable)"


def test_extractor_does_not_execute_repo_code_on_scan() -> None:
    target_code = '''from fastapi import Depends, FastAPI
from pydantic import BaseModel

raise RuntimeError("Top-level code must not be executed during static scan")


class User(BaseModel):
    id: int
    email: str
    role: str


class Invoice(BaseModel):
    id: int
    owner_id: int
    note: str


class RoleBody(BaseModel):
    role: str


def get_current_user() -> User:
    return User(id=1, email="a@test.com", role="user")


def require_admin(user: User = Depends(get_current_user)) -> User:
    return user


app = FastAPI()


@app.get("/invoices/{id}")
def get_invoice(id: int, user: User = Depends(get_current_user)):
    return {}


@app.put("/users/{user_id}/role")
def update_role(user_id: int, body: RoleBody, user: User = Depends(get_current_user)):
    return {}


@app.get("/admin/users")
def list_users(admin: User = Depends(require_admin)):
    return []
'''
    with tempfile.TemporaryDirectory() as tmp_dir:
        target_dir = os.path.join(tmp_dir, "target_app")
        os.makedirs(target_dir, exist_ok=True)
        with open(os.path.join(target_dir, "main.py"), "w", encoding="utf-8") as f:
            f.write(target_code)

        facts_file = os.path.join(tmp_dir, "output", "facts.json")
        facts = extract_from_repo(tmp_dir, output_file=facts_file)

    assert facts["app"]["entry"] == "target_app/main.py"
    model_names = {m["name"] for m in facts["models"]}
    assert model_names == {"User", "Invoice"}
    routes_by_key = {(r["method"], r["route"]): r for r in facts["routes"]}
    assert routes_by_key[("GET", "/invoices/{id}")]["object"] == "Invoice"
    assert routes_by_key[("PUT", "/users/{user_id}/role")]["request_model"] == "RoleBody"
    assert routes_by_key[("GET", "/admin/users")]["guards"] == [
        "require_admin",
        "get_current_user",
    ]


def test_execution_helper_send_reads_invoice_as_other_user() -> None:
    reset_state()
    with TestClient(app) as client:
        session = provision(client)
        invoice = session.objects["Invoice"]
        resp = send(
            session.tokens["other"],
            "GET",
            f"/invoices/{invoice.id}",
            client=client,
        )
    assert resp["status"] == 200
    assert invoice.secret in resp["body"]
    assert verdict(resp, invoice.secret, write=False, intended="DENY") == "BREACH"


def test_run_hardcoded_engine_end_to_end_records_one_proven_breach() -> None:
    reset_state()
    with tempfile.TemporaryDirectory() as tmp_dir:
        results_file = os.path.join(tmp_dir, "results.json")
        with TestClient(app) as client:
            results = run_hardcoded_engine(
                output_file=results_file,
                base_url="http://127.0.0.1:8000",
                client=client,
            )

        with open(results_file, "r", encoding="utf-8") as f:
            saved_results = json.load(f)
        with open(os.path.join(tmp_dir, "seed.json"), "r", encoding="utf-8") as f:
            seed_data = json.load(f)

    assert len(saved_results) == 10
    assert results == saved_results
    assert [entry["owner"] for entry in seed_data] == ["owner", "other"]
    breaches = [r for r in saved_results if r["breach"]]
    assert len(breaches) == 2

    bola_breach = next(r for r in breaches if r["route"] == "/invoices/{id}")
    assert bola_breach["status"] == "BREACH"
    assert bola_breach["role"] == "other"
    assert bola_breach["secret_found"] is True
    assert seed_data[0]["secret"] in bola_breach["poc"]["response"]

    bfla_breach = next(r for r in breaches if r["route"] == "/users/{user_id}/role")
    assert bfla_breach["action"] == "update_role"
    assert bfla_breach["role"] == "other"
    assert bfla_breach["status"] == "BREACH"
    assert bfla_breach["secret_found"] is False
    assert "admin" in bfla_breach["poc"]["response"]
    assert "-d '{\"role\":\"admin\"}'" in bfla_breach["poc"]["curl"]

    admin_list_other = next(
        r for r in saved_results if r["route"] == "/admin/users" and r["role"] == "other"
    )
    assert admin_list_other["status"] == "SAFE"
    assert admin_list_other["http_status"] == 403


def test_run_hardcoded_engine_with_fixed_target_records_zero_breaches() -> None:
    prev_fixed = os.environ.get("FIXED")
    os.environ["FIXED"] = "1"
    reset_state()
    try:
        with tempfile.TemporaryDirectory() as tmp_dir:
            results_file = os.path.join(tmp_dir, "results.json")
            with TestClient(app) as client:
                results = run_hardcoded_engine(
                    output_file=results_file,
                    base_url="http://127.0.0.1:8000",
                    client=client,
                )
    finally:
        if prev_fixed is None:
            os.environ.pop("FIXED", None)
        else:
            os.environ["FIXED"] = prev_fixed
        reset_state()

    assert sum(1 for r in results if r["breach"]) == 0
    other_read = next(
        r for r in results if r["role"] == "other" and r["method"] == "GET" and r["route"] == "/invoices/{id}"
    )
    assert other_read["status"] == "SAFE"
    assert other_read["http_status"] == 403
    other_role_update = next(
        r for r in results if r["role"] == "other" and r["route"] == "/users/{user_id}/role"
    )
    assert other_role_update["status"] == "SAFE"
    assert other_role_update["http_status"] == 403


def test_execution_helper_send_supports_account_object_template_and_anon() -> None:
    reset_state()
    with TestClient(app) as client:
        session = provision(client)
        invoice = session.objects["Invoice"]

        # Account + PlantedObject template substitution
        other_resp = send(
            session.accounts["other"],
            "GET",
            "/invoices/{id}",
            object_id=invoice,
            client=client,
        )
        assert other_resp["status"] == 200
        assert invoice.secret in other_resp["body"]

        # Pre-prefixed Bearer token + integer object_id
        bearer_resp = send(
            f"Bearer {session.tokens['owner']}",
            "GET",
            "/invoices/{id}",
            object_id=invoice.id,
            client=client,
        )
        assert bearer_resp["status"] == 200
        assert invoice.secret in bearer_resp["body"]

        # Anonymous request (token=None)
        anon_resp = send(
            None,
            "GET",
            "/invoices/{id}",
            object_id=invoice.id,
            client=client,
        )
        assert anon_resp["status"] == 401

        # JSON payload forwarding via json=...
        role_resp = send(
            session.accounts["other"],
            "PUT",
            "/users/{user_id}/role",
            object_id=session.accounts["other"].user_id,
            json={"role": "admin"},
            client=client,
        )
        assert role_resp["status"] == 200
        assert '"role": "admin"' in role_resp["body"] or '"role":"admin"' in role_resp["body"]


def test_run_hardcoded_engine_with_admin_credentials() -> None:
    reset_state()
    with tempfile.TemporaryDirectory() as tmp_dir:
        results_file = os.path.join(tmp_dir, "results.json")
        with TestClient(app) as client:
            results = run_hardcoded_engine(
                output_file=results_file,
                base_url="http://127.0.0.1:8000",
                client=client,
                admin_email=ADMIN_EMAIL,
                admin_password=ADMIN_PASSWORD,
            )

    admin_delete = next(r for r in results if r["role"] == "admin" and r["method"] == "DELETE")
    assert admin_delete["status"] == "SAFE"
    assert admin_delete["http_status"] == 200

    admin_role_update = next(
        r for r in results if r["role"] == "admin" and r["route"] == "/users/{user_id}/role"
    )
    assert admin_role_update["status"] == "SAFE"
    assert admin_role_update["http_status"] == 200

    admin_list_users = next(
        r for r in results if r["role"] == "admin" and r["route"] == "/admin/users"
    )
    assert admin_list_users["status"] == "SAFE"
    assert admin_list_users["http_status"] == 200


def test_run_hardcoded_engine_unreachable_url_raises_error() -> None:
    with tempfile.TemporaryDirectory() as tmp_dir:
        results_file = os.path.join(tmp_dir, "results.json")
        raised = False
        try:
            run_hardcoded_engine(
                output_file=results_file,
                base_url="http://127.0.0.1:59999",
                client=None,
            )
        except ProvisionError as exc:
            raised = True
            assert "Target not reachable at http://127.0.0.1:59999" in str(exc)
            assert "--port 59999" in str(exc)
        assert raised is True


def test_build_cells_from_facts_builds_routes_from_facts_json() -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    example_facts = os.path.join(repo_root, "contracts", "facts.example.json")
    cells = build_cells_from_facts(example_facts)
    assert [(c["object"], c["method"], c["role"], c["intended"]) for c in cells] == [
        ("Invoice", "GET", "owner", "ALLOW"),
        ("Invoice", "GET", "other", "DENY"),
        ("Invoice", "GET", "anon", "DENY"),
        ("Invoice", "DELETE", "other", "DENY"),
        ("Invoice", "DELETE", "admin", "ALLOW"),
        ("User", "PUT", "other", "DENY"),
        ("User", "PUT", "admin", "ALLOW"),
        ("User", "GET", "other", "DENY"),  # GET /admin/users
        ("User", "GET", "admin", "ALLOW"),
        ("User", "GET", "anon", "DENY"),
    ]

    custom_facts = {
        "models": [
            {"name": "Document", "fields": ["id", "owner_id", "body"], "ownership_field": "owner_id"}
        ],
        "routes": [
            {
                "route": "/documents/{doc_id}",
                "method": "GET",
                "object": "Document",
                "path_params": ["doc_id"],
                "requires_auth": True,
                "ownership_field": None,
            },
            {
                "route": "/documents/{doc_id}",
                "method": "PUT",
                "object": "Document",
                "path_params": ["doc_id"],
                "requires_auth": True,
                "ownership_field": "owner_id",
            },
            {
                "route": "/documents/{doc_id}",
                "method": "DELETE",
                "object": "Document",
                "path_params": ["doc_id"],
                "requires_auth": True,
                "ownership_field": "owner_id",
            },
        ],
    }
    doc_cells = build_cells_from_facts(custom_facts)
    assert all(c["object"] == "Document" and c["route"] == "/documents/{doc_id}" for c in doc_cells)
    assert [(c["method"], c["role"], c["intended"]) for c in doc_cells] == [
        ("GET", "owner", "ALLOW"),
        ("GET", "other", "DENY"),
        ("GET", "anon", "DENY"),
        ("PUT", "other", "DENY"),
        ("PUT", "admin", "ALLOW"),
        ("DELETE", "other", "DENY"),
        ("DELETE", "admin", "ALLOW"),
    ]


def test_run_engine_marks_put_200_and_unprovisioned_objects_as_unknown() -> None:
    user_seq = 0
    inv_seq = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal user_seq, inv_seq
        path = request.url.path
        method = request.method.upper()
        if path.startswith("/posts/"):
            raise AssertionError(f"Unprovisioned object route should not be requested: {path}")
        if method == "POST" and path == "/signup":
            user_seq += 1
            return httpx.Response(200, json={"id": user_seq})
        if method == "POST" and path == "/login":
            return httpx.Response(200, json={"token": "tok"})
        if method == "POST" and path == "/invoices":
            inv_seq += 1
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"id": inv_seq, "note": body.get("note", "")})
        if method == "PUT" and path.startswith("/invoices/"):  # each write gets a fresh invoice
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404, json={"detail": "Not Found"})

    custom_facts = {
        "models": [
            {"name": "Invoice", "fields": ["id", "owner_id", "note"], "ownership_field": "owner_id"},
            {"name": "Post", "fields": ["id", "owner_id", "title"], "ownership_field": "owner_id"},
        ],
        "routes": [
            {
                "route": "/invoices",
                "method": "POST",
                "object": "Invoice",
                "path_params": [],
                "requires_auth": True,
                "ownership_field": "owner_id",
            },
            {
                "route": "/invoices/{id}",
                "method": "PUT",
                "object": "Invoice",
                "path_params": ["id"],
                "requires_auth": True,
                "ownership_field": "owner_id",
            },
            {
                "route": "/posts/{id}",
                "method": "GET",
                "object": "Post",
                "path_params": ["id"],
                "requires_auth": True,
                "ownership_field": "owner_id",
            },
        ],
    }

    with tempfile.TemporaryDirectory() as tmp_dir:
        results_file = os.path.join(tmp_dir, "results.json")
        with httpx.Client(base_url="http://127.0.0.1:8000", transport=httpx.MockTransport(handler)) as client:
            results = run_engine(
                output_file=results_file,
                base_url="http://127.0.0.1:8000",
                client=client,
                facts=custom_facts,
            )

    put_other = next(
        r for r in results if r["object"] == "Invoice" and r["method"] == "PUT" and r["role"] == "other"
    )
    assert put_other["status"] == "UNKNOWN"
    assert put_other["http_status"] == 200
    assert put_other["breach"] is False

    post_cells = [r for r in results if r["object"] == "Post"]
    assert len(post_cells) == 3
    for cell in post_cells:
        assert cell["status"] == "UNKNOWN"
        assert cell["http_status"] is None
        assert cell["secret_found"] is False
        assert cell["breach"] is False


def test_deny_admin_route_200_requires_secret_for_breach() -> None:
    assert (
        get_verdict(
            status_code=200,
            response_body='[{"id": 1, "email": "admin@demo.local"}]',
            secret="",
            intended="DENY",
        )
        == "UNKNOWN"
    )
    assert (
        get_verdict(
            status_code=200,
            response_body="<html>login</html>",
            secret="",
            intended="DENY",
        )
        == "UNKNOWN"
    )

    admin_cell = {
        "object": "User",
        "action": "list",
        "route": "/admin/users",
        "method": "GET",
        "role": "other",
        "intended": "DENY",
    }
    canary_email = "snitch-test-userA@snitch.test"
    leaked = evaluate_cell(
        cell=admin_cell,
        http_status=200,
        response_body=f'[{{"id": 1, "email": "{canary_email}"}}]',
        secret=canary_email,
        curl_cmd="curl -X GET http://127.0.0.1:8000/admin/users -H 'Authorization: Bearer <other_token>'",
    )
    assert leaked["status"] == "BREACH"
    assert leaked["secret_found"] is True
    assert leaked["breach"] is True

    login_html = evaluate_cell(
        cell=admin_cell,
        http_status=200,
        response_body="<html>login</html>",
        secret=canary_email,
        curl_cmd="curl -X GET http://127.0.0.1:8000/admin/users -H 'Authorization: Bearer <other_token>'",
    )
    assert login_html["status"] != "BREACH"
    assert login_html["secret_found"] is False
    assert login_html["breach"] is False

    # End-to-end engine check: leaking provisioned owner's canary email on /admin/users is BREACH.
    users: list[dict[str, object]] = []
    inv_seq = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal inv_seq
        path = request.url.path
        method = request.method.upper()
        if method == "POST" and path == "/signup":
            body = json.loads(request.content.decode("utf-8"))
            user_id = len(users) + 1
            users.append({"id": user_id, "email": body["email"], "role": "user"})
            return httpx.Response(200, json={"id": user_id})
        if method == "POST" and path == "/login":
            return httpx.Response(200, json={"token": "tok"})
        if method == "POST" and path == "/invoices":
            inv_seq += 1
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"id": inv_seq, "note": body.get("note", "")})
        if method == "GET" and path == "/admin/users":
            return httpx.Response(200, json=users)
        return httpx.Response(404, json={"detail": "Not Found"})

    custom_facts = {
        "models": [
            {"name": "User", "fields": ["id", "email", "role"], "ownership_field": None},
        ],
        "routes": [
            {
                "route": "/admin/users",
                "method": "GET",
                "object": "User",
                "path_params": [],
                "requires_auth": True,
                "guards": ["require_admin"],
                "ownership_field": None,
            },
        ],
    }

    with tempfile.TemporaryDirectory() as tmp_dir:
        results_file = os.path.join(tmp_dir, "results.json")
        with httpx.Client(base_url="http://127.0.0.1:8000", transport=httpx.MockTransport(handler)) as client:
            results = run_engine(
                output_file=results_file,
                base_url="http://127.0.0.1:8000",
                client=client,
                facts=custom_facts,
            )

    admin_other = next(
        r for r in results if r["route"] == "/admin/users" and r["role"] == "other"
    )
    assert admin_other["status"] == "BREACH"
    assert admin_other["secret_found"] is True
    assert admin_other["breach"] is True


def test_role_bfla_echo_without_state_change_is_not_breach() -> None:
    user_seq = 0
    inv_seq = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal user_seq, inv_seq
        path = request.url.path
        method = request.method.upper()
        if method == "POST" and path == "/signup":
            user_seq += 1
            return httpx.Response(200, json={"id": user_seq})
        if method == "POST" and path == "/login":
            return httpx.Response(200, json={"token": "tok"})
        if method == "POST" and path == "/invoices":
            inv_seq += 1
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"id": inv_seq, "note": body.get("note", "")})
        if method == "PUT" and path.startswith("/users/") and path.endswith("/role"):
            target_id = int(path.split("/")[2])
            return httpx.Response(200, json={"id": target_id, "role": "admin"})
        if method == "GET" and path == "/admin/users":
            return httpx.Response(403, json={"detail": "Admins only"})
        return httpx.Response(404, json={"detail": "Not Found"})

    custom_facts = {
        "models": [
            {"name": "User", "fields": ["id", "email", "role"], "ownership_field": None},
        ],
        "routes": [
            {
                "route": "/users/{user_id}/role",
                "method": "PUT",
                "object": "User",
                "path_params": ["user_id"],
                "request_model": "RoleBody",
                "requires_auth": True,
                "ownership_field": None,
            },
        ],
    }

    with tempfile.TemporaryDirectory() as tmp_dir:
        results_file = os.path.join(tmp_dir, "results.json")
        with httpx.Client(base_url="http://127.0.0.1:8000", transport=httpx.MockTransport(handler)) as client:
            results = run_engine(
                output_file=results_file,
                base_url="http://127.0.0.1:8000",
                client=client,
                facts=custom_facts,
            )

    put_other = next(
        r for r in results if r["route"] == "/users/{user_id}/role" and r["role"] == "other"
    )
    # The echo alone is no breach. Nor is it proven safe: facts.json names no admin-only
    # route, and a 403 from a guessed /admin/users proves nothing (with a JWT the old token
    # keeps the old role). So: grey. The proven case is in test_review_fixes_3.
    assert put_other["status"] == "UNKNOWN"
    assert put_other["breach"] is False


def test_role_bfla_marks_unknown_when_fresh_user_fails() -> None:
    user_seq = 0
    inv_seq = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal user_seq, inv_seq
        path = request.url.path
        method = request.method.upper()
        if method == "POST" and path == "/signup":
            user_seq += 1
            if user_seq <= 2:
                return httpx.Response(200, json={"id": user_seq})
            return httpx.Response(500, json={"detail": "Signup failed"})
        if method == "POST" and path == "/login":
            return httpx.Response(200, json={"token": "tok"})
        if method == "POST" and path == "/invoices":
            inv_seq += 1
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"id": inv_seq, "note": body.get("note", "")})
        if method == "PUT" and path.startswith("/users/") and path.endswith("/role"):
            raise AssertionError("Must not fall back to shared account when fresh_user fails")
        return httpx.Response(404, json={"detail": "Not Found"})

    custom_facts = {
        "models": [
            {"name": "User", "fields": ["id", "email", "role"], "ownership_field": None},
        ],
        "routes": [
            {
                "route": "/users/{user_id}/role",
                "method": "PUT",
                "object": "User",
                "path_params": ["user_id"],
                "request_model": "RoleBody",
                "requires_auth": True,
                "ownership_field": None,
            },
        ],
    }

    with tempfile.TemporaryDirectory() as tmp_dir:
        results_file = os.path.join(tmp_dir, "results.json")
        with httpx.Client(base_url="http://127.0.0.1:8000", transport=httpx.MockTransport(handler)) as client:
            results = run_engine(
                output_file=results_file,
                base_url="http://127.0.0.1:8000",
                client=client,
                facts=custom_facts,
            )

    put_other = next(
        r for r in results if r["route"] == "/users/{user_id}/role" and r["role"] == "other"
    )
    assert put_other["status"] == "UNKNOWN"
    assert put_other["http_status"] is None
    assert put_other["breach"] is False


def test_role_bfla_verifies_via_non_demo_user_get_route() -> None:
    user_seq = 0
    inv_seq = 0
    roles_by_id: dict[int, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal user_seq, inv_seq
        path = request.url.path
        method = request.method.upper()
        if method == "POST" and path == "/signup":
            user_seq += 1
            roles_by_id[user_seq] = "user"
            return httpx.Response(200, json={"id": user_seq})
        if method == "POST" and path == "/login":
            return httpx.Response(200, json={"token": "tok"})
        if method == "POST" and path == "/invoices":
            inv_seq += 1
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"id": inv_seq, "note": body.get("note", "")})
        if method == "PUT" and path.startswith("/api/accounts/") and path.endswith("/role"):
            target_id = int(path.split("/")[3])
            body = json.loads(request.content.decode("utf-8"))
            roles_by_id[target_id] = body["role"]
            return httpx.Response(200, json={"id": target_id, "role": roles_by_id[target_id]})
        if method == "GET" and path.startswith("/api/accounts/"):
            target_id = int(path.split("/")[3])
            return httpx.Response(200, json={"id": target_id, "role": roles_by_id.get(target_id, "user")})
        return httpx.Response(404, json={"detail": "Not Found"})

    custom_facts = {
        "models": [
            {"name": "Account", "fields": ["id", "email", "role"], "ownership_field": None},
        ],
        "routes": [
            {
                "route": "/api/accounts/{account_id}/role",
                "method": "PUT",
                "object": "Account",
                "path_params": ["account_id"],
                "request_model": "RoleBody",
                "requires_auth": True,
                "ownership_field": None,
            },
            {
                "route": "/api/accounts/{account_id}",
                "method": "GET",
                "object": "Account",
                "path_params": ["account_id"],
                "requires_auth": True,
                "ownership_field": None,
            },
        ],
    }

    with tempfile.TemporaryDirectory() as tmp_dir:
        results_file = os.path.join(tmp_dir, "results.json")
        with httpx.Client(base_url="http://127.0.0.1:8000", transport=httpx.MockTransport(handler)) as client:
            results = run_engine(
                output_file=results_file,
                base_url="http://127.0.0.1:8000",
                client=client,
                facts=custom_facts,
            )

    put_other = next(
        r for r in results if r["route"] == "/api/accounts/{account_id}/role" and r["role"] == "other"
    )
    assert put_other["object"] == "Account"
    assert put_other["status"] == "BREACH"
    assert put_other["breach"] is True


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
