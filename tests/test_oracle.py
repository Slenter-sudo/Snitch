import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import Depends, FastAPI
from pydantic import BaseModel

from engine.core import evaluate_cell, is_write_method
from extractor.parser import extract_from_repo, extract_routes_to_facts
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
