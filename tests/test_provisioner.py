"""Provisioner tests against the real demo app (in-process, no server needed).

Starlette's TestClient is an httpx.Client, so the provisioner code runs unchanged.
"""

import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from provisioner import (
    ProvisionError,
    fresh_user,
    provision,
    seed_map,
    write_cells_last,
    write_seed_json,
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


# --- seed: one planted invoice per user ---------------------------------------------
def test_each_user_owns_one_invoice_with_its_own_secret(client):
    """Card acceptance: 2 invoices exist, each secret recorded against its owner."""
    session = provision(client)
    seeds = seed_map(session)

    assert [s["owner"] for s in seeds] == ["owner", "other"]
    assert all(s["object"] == "Invoice" for s in seeds)
    assert len({s["id"] for s in seeds}) == 2
    assert len({s["secret"] for s in seeds}) == 2
    for s in seeds:
        assert re.fullmatch(r"MARKER-[0-9a-f]{6}", s["secret"])
        # The invoice really exists in the app and its own owner sees the secret.
        reply = client.get(f"/invoices/{s['id']}", headers=session.headers(s["owner"]))
        assert reply.status_code == 200
        assert s["secret"] in reply.text
    # The matrix's "owner" object is still the owner's invoice.
    assert session.objects["Invoice"].owner_role == "owner"


def test_seed_json_is_saved_without_tokens(client, tmp_path):
    session = provision(client, admin_email=ADMIN_EMAIL, admin_password=ADMIN_PASSWORD)
    path = tmp_path / "out" / "seed.json"
    write_seed_json(session, str(path))

    data = json.loads(path.read_text(encoding="utf-8"))
    assert data == seed_map(session)
    assert all(set(item) == {"object", "id", "owner", "secret"} for item in data)
    text = path.read_text(encoding="utf-8")
    for token in session.tokens.values():
        assert token not in text
    assert ADMIN_PASSWORD not in text


# --- edge cases from the review -------------------------------------------------


def _fake_server(invoice_reply):
    """A fake app: signup/login work, POST /invoices answers with `invoice_reply(request)`."""
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/signup":
            return httpx.Response(200, json={"id": 7})
        if request.url.path == "/login":
            return httpx.Response(200, json={"token": "t"})
        return invoice_reply(request)

    return httpx.Client(base_url="http://fake", transport=httpx.MockTransport(handler))


def test_non_json_reply_gives_provision_error():
    client = _fake_server(lambda r: httpx.Response(200, text="<html>MARKER oops</html>"))
    with pytest.raises(ProvisionError, match="not JSON"):
        provision(client)


def test_reply_without_id_gives_provision_error():
    def no_id(request):
        note = request.read().decode()  # echo the secret back, but no "id"
        return httpx.Response(200, json={"echo": note})

    with pytest.raises(ProvisionError, match="no usable 'id'"):
        provision(_fake_server(no_id))


def test_non_json_login_gives_provision_error():
    def handler(request):
        if request.url.path == "/signup":
            return httpx.Response(200, json={"id": 1})
        return httpx.Response(200, text="ok")

    client = httpx.Client(base_url="http://fake", transport=httpx.MockTransport(handler))
    with pytest.raises(ProvisionError, match="login as owner: reply is not JSON"):
        provision(client)


@pytest.mark.parametrize("email,password", [(ADMIN_EMAIL, None), (None, ADMIN_PASSWORD)])
def test_half_admin_credentials_are_rejected(client, email, password):
    with pytest.raises(ProvisionError, match="both admin_email and admin_password"):
        provision(client, admin_email=email, admin_password=password)


def test_missing_admin_role_is_clear_for_the_engine(client):
    session = provision(client)  # no admin credentials
    assert session.has_role("owner") and session.has_role("other") and session.has_role("anon")
    assert not session.has_role("admin")
    with pytest.raises(ProvisionError, match="no 'admin' account"):
        session.headers("admin")


def test_provision_uses_post_routes_from_facts_when_no_invoices_route_exists():
    user_seq = 0
    note_seq = 0
    notes: dict[int, dict[str, object]] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal user_seq, note_seq
        path = request.url.path
        method = request.method.upper()
        if path.startswith("/invoices"):
            return httpx.Response(404, json={"detail": "Not Found"})
        if method == "POST" and path == "/signup":
            user_seq += 1
            return httpx.Response(200, json={"id": user_seq})
        if method == "POST" and path == "/login":
            return httpx.Response(200, json={"token": f"tok-{user_seq}"})
        if method == "POST" and path == "/notes":
            body = json.loads(request.content.decode("utf-8"))
            note_seq += 1
            notes[note_seq] = {"id": note_seq, "owner_id": user_seq, "body": body["body"]}
            return httpx.Response(201, json=notes[note_seq])
        return httpx.Response(404, json={"detail": "Not Found"})

    notes_facts = {
        "models": [
            {"name": "Note", "fields": ["id", "owner_id", "body"], "ownership_field": "owner_id"},
            {"name": "User", "fields": ["id", "email", "role"], "ownership_field": None},
        ],
        "routes": [
            {
                "route": "/notes",
                "method": "POST",
                "object": "Note",
                "path_params": [],
                "request_model": None,
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": "owner_id",
            },
            {
                "route": "/notes/{id}",
                "method": "GET",
                "object": "Note",
                "path_params": ["id"],
                "request_model": None,
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": "owner_id",
            },
        ],
    }

    with httpx.Client(base_url="http://notes.test", transport=httpx.MockTransport(handler)) as c:
        session = provision(c, facts=notes_facts)

    assert "Note" in session.objects
    assert "Invoice" not in session.objects
    assert len(session.seeds) == 2
    assert [s.object for s in session.seeds] == ["Note", "Note"]
    assert [s.owner_role for s in session.seeds] == ["owner", "other"]
    assert all(s.secret.startswith("MARKER-") for s in session.seeds)
    assert session.objects["Note"].secret == session.seeds[0].secret
    seeds = seed_map(session)
    assert all(set(item) == {"object", "id", "owner", "secret"} for item in seeds)
    assert all(item["object"] == "Note" for item in seeds)


def test_failing_object_in_facts_is_skipped_without_aborting_scan(tmp_path):
    from engine.core import run_engine

    user_seq = 0
    note_seq = 0
    notes: dict[int, dict[str, object]] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal user_seq, note_seq
        path = request.url.path
        method = request.method.upper()
        if method == "POST" and path == "/signup":
            user_seq += 1
            return httpx.Response(200, json={"id": user_seq})
        if method == "POST" and path == "/login":
            return httpx.Response(200, json={"token": f"tok-{user_seq}"})
        if method == "POST" and path == "/comments":
            return httpx.Response(422, json={"detail": "Enum field required"})
        if method == "POST" and path == "/notes":
            body = json.loads(request.content.decode("utf-8"))
            note_seq += 1
            notes[note_seq] = {"id": note_seq, "owner_id": user_seq, "body": body["body"]}
            return httpx.Response(201, json=notes[note_seq])
        if method == "GET" and path.startswith("/notes/"):
            note_id = int(path.split("/")[2])
            note = notes.get(note_id)
            if not note:
                return httpx.Response(404, json={"detail": "Not Found"})
            return httpx.Response(200, json=note)
        return httpx.Response(404, json={"detail": "Not Found"})

    mixed_facts = {
        "models": [
            {"name": "Comment", "fields": ["id", "owner_id", "kind"], "ownership_field": "owner_id"},
            {"name": "Note", "fields": ["id", "owner_id", "body"], "ownership_field": "owner_id"},
        ],
        "routes": [
            {
                "route": "/comments",
                "method": "POST",
                "object": "Comment",
                "path_params": [],
                "request_model": None,
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": "owner_id",
            },
            {
                "route": "/comments/{id}",
                "method": "GET",
                "object": "Comment",
                "path_params": ["id"],
                "request_model": None,
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": "owner_id",
            },
            {
                "route": "/notes",
                "method": "POST",
                "object": "Note",
                "path_params": [],
                "request_model": None,
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": "owner_id",
            },
            {
                "route": "/notes/{id}",
                "method": "GET",
                "object": "Note",
                "path_params": ["id"],
                "request_model": None,
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": "owner_id",
            },
        ],
    }

    results_path = tmp_path / "results.json"
    with httpx.Client(base_url="http://mixed.test", transport=httpx.MockTransport(handler)) as c:
        results = run_engine(output_file=str(results_path), client=c, facts=mixed_facts)

    comment_cells = [r for r in results if r["object"] == "Comment"]
    assert len(comment_cells) == 3
    assert all(r["status"] == "UNKNOWN" for r in comment_cells)

    note_other = next(r for r in results if r["object"] == "Note" and r["role"] == "other")
    assert note_other["status"] == "BREACH"
    assert note_other["secret_found"] is True

    seed_data = json.loads((tmp_path / "seed.json").read_text(encoding="utf-8"))
    assert len(seed_data) == 2
    assert all(item["object"] == "Note" and "id" in item for item in seed_data)


def test_parse_tokens_supports_aliases_and_validates_input():
    from provisioner import parse_tokens

    assert parse_tokens(["userA=tok-a", "userB=Bearer tok-b"]) == {
        "owner": "tok-a",
        "other": "tok-b",
    }
    assert parse_tokens("owner=t1, other=t2=pad=, admin=t3") == {
        "owner": "t1",
        "other": "t2=pad=",
        "admin": "t3",
    }
    with pytest.raises(ProvisionError, match="userA"):
        parse_tokens(["userA=only-one"])
    with pytest.raises(ProvisionError, match="ROLE=TOKEN"):
        parse_tokens(["badentry"])
    with pytest.raises(ProvisionError, match="unknown token role"):
        parse_tokens(["guest=tok"])


def test_provision_with_tokens_skips_signup_and_login_and_still_plants_objects():
    inv_seq = 0
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal inv_seq
        path = request.url.path
        method = request.method.upper()
        calls.append((method, path))
        if path in ("/signup", "/login"):
            raise AssertionError(f"{path} must not be called when --tokens is provided")
        if method == "POST" and path == "/invoices":
            auth = request.headers.get("Authorization")
            uid = 10 if auth == "Bearer tok-a" else 20
            body = json.loads(request.content.decode("utf-8"))
            inv_seq += 1
            return httpx.Response(
                201,
                json={"id": inv_seq, "owner_id": uid, "amount": body["amount"], "note": body["note"]},
            )
        return httpx.Response(404, json={"detail": "Not Found"})

    with httpx.Client(base_url="http://no-signup.test", transport=httpx.MockTransport(handler)) as c:
        session = provision(c, tokens=["userA=tok-a", "userB=tok-b", "admin=tok-admin"])

    assert session.injected_tokens is True
    assert session.tokens == {"owner": "tok-a", "other": "tok-b", "admin": "tok-admin"}
    assert session.accounts["owner"].user_id == 10
    assert session.accounts["other"].user_id == 20
    assert "Invoice" in session.objects
    assert len(session.seeds) == 2
    assert calls == [("POST", "/invoices"), ("POST", "/invoices")]


def test_run_engine_and_cli_with_tokens_work_when_signup_is_disabled(tmp_path, monkeypatch):
    import cli
    from engine.core import run_engine
    from extractor.parser import extract_from_repo
    from inference.agent import infer_intended_matrix_heuristic
    from target_app.main import ADMIN_EMAIL, ADMIN_PASSWORD, USERS, _create_user, app, reset_state

    parser = cli.build_parser()
    parsed = parser.parse_args(
        ["run", "--repo", ".", "--url", ":8000", "--tokens", "userA=t1", "userB=t2", "--no-live"]
    )
    assert parsed.tokens == ["userA=t1", "userB=t2"]

    monkeypatch.delenv("FIXED", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SNITCH_LLM_API_KEY", raising=False)
    reset_state()

    root = str(tmp_path)
    repo_root = str(__import__("pathlib").Path(__file__).resolve().parent.parent)
    facts = extract_from_repo(repo_root, output_file=f"{root}/facts.json")
    matrix = infer_intended_matrix_heuristic(facts)

    # Create pre-existing users & log them in once BEFORE wrapping client to forbid /signup and /login.
    with TestClient(app) as tc:
        u_a = _create_user("alice@corp.local", "pw")
        u_b = _create_user("bob@corp.local", "pw")
        tok_a = tc.post("/login", json={"email": u_a.email, "password": "pw"}).json()["token"]
        tok_b = tc.post("/login", json={"email": u_b.email, "password": "pw"}).json()["token"]
        tok_admin = tc.post(
            "/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}
        ).json()["token"]

        class _NoAuthClient:
            def __init__(self, inner):
                self._inner = inner

            def post(self, path, *args, **kwargs):
                if path in ("/signup", "/login"):
                    raise AssertionError(f"{path} must not be called with --tokens")
                return self._inner.post(path, *args, **kwargs)

            def request(self, method, path, *args, **kwargs):
                if path in ("/signup", "/login"):
                    raise AssertionError(f"{path} must not be called with --tokens")
                return self._inner.request(method, path, *args, **kwargs)

        results = run_engine(
            output_file=f"{root}/results.json",
            client=_NoAuthClient(tc),
            facts=facts,
            intended_matrix=matrix,
            tokens=[f"userA={tok_a}", f"userB={tok_b}", f"admin={tok_admin}"],
        )

    assert len(results) == 20
    breaches = {(r["method"], r["route"], r["role"]) for r in results if r["breach"]}
    assert breaches == {("GET", "/invoices/{id}", "other")}

    # Role-escalation cells must be skipped in --tokens mode so real accounts never become admin.
    role_cells = [r for r in results if r["route"] == "/users/{user_id}/role"]
    assert len(role_cells) == 4
    for rc in role_cells:
        assert rc["status"] == "UNKNOWN"
        assert rc["unknown_reason"].startswith("skipped with --tokens")
        if rc["role"] in ("owner", "other"):
            assert "would change your real account's role" in rc["unknown_reason"]

    delete_other = next(
        r for r in results if (r["method"], r["route"], r["role"]) == ("DELETE", "/invoices/{id}", "other")
    )
    assert delete_other["status"] == "SAFE"
    assert USERS[u_a.id].role == "user"
    assert USERS[u_b.id].role == "user"


def test_tokens_can_be_loaded_from_snitch_tokens_env_and_tokens_file(tmp_path, monkeypatch):
    import cli
    from provisioner import load_tokens_file, resolve_tokens

    kv_file = tmp_path / "tokens.env"
    kv_file.write_text("# staging tokens\nuserA=tok-env-a\nuserB='tok-env-b'\n", encoding="utf-8")
    assert load_tokens_file(kv_file) == {"owner": "tok-env-a", "other": "tok-env-b"}

    json_file = tmp_path / "tokens.json"
    json_file.write_text('{"owner": "tok-json-a", "other": "tok-json-b", "admin": "tok-adm"}', encoding="utf-8")
    assert load_tokens_file(json_file) == {
        "owner": "tok-json-a",
        "other": "tok-json-b",
        "admin": "tok-adm",
    }
    assert resolve_tokens(tokens_file=json_file) == {
        "owner": "tok-json-a",
        "other": "tok-json-b",
        "admin": "tok-adm",
    }

    monkeypatch.setenv("SNITCH_TOKENS", "userA=env-a userB=env-b")
    assert resolve_tokens() == {"owner": "env-a", "other": "env-b"}

    parsed = cli.build_parser().parse_args(
        ["run", "--repo", ".", "--url", ":8000", "--tokens-file", str(kv_file), "--no-live"]
    )
    assert parsed.tokens_file == str(kv_file)


def test_planting_fixes_number_fields_from_the_422_answer():
    """`salary` is not a name Snitch knows is a number; the app's 422 answer tells it."""
    from fastapi import Depends, FastAPI, Header
    from fastapi.testclient import TestClient
    from pydantic import BaseModel

    from provisioner.core import Account, plant_object

    app = FastAPI()

    class EmployeeIn(BaseModel):
        name: str
        salary: int

    def me(authorization: str = Header()) -> str:
        return authorization

    @app.post("/employees")
    def hire(body: EmployeeIn, _: str = Depends(me)) -> dict:
        return {"id": 1, "name": body.name, "salary": body.salary}

    facts = {"models": [{"name": "Employee", "fields": ["id", "name", "salary"]}],
             "routes": [{"route": "/employees", "method": "POST", "object": "Employee"}]}
    owner = Account(role="owner", email="a@x.test", password="", token="t")
    with TestClient(app) as client:
        planted = plant_object(client, owner, object_name="Employee", route="/employees", facts=facts)
    assert planted.id == 1 and planted.secret.startswith("MARKER-")


# --- 422 answers name the fields with the wrong type: fill them with the right kind ------


def _detail(*errors):
    return json.dumps({"detail": list(errors)})


@pytest.mark.parametrize("error,expected", [
    ({"loc": ["body", "f"], "type": "int_parsing"}, 7),
    ({"loc": ["body", "f"], "type": "float_parsing"}, 7.0),
    ({"loc": ["body", "f"], "type": "enum", "ctx": {"expected": "'bug' or 'idea'"}}, "bug"),
    ({"loc": ["body", "f"], "type": "literal_error", "ctx": {"expected": "'low' or 'high'"}}, "low"),
    ({"loc": ["body", "f"], "type": "literal_error", "ctx": {"expected": "1 or 2"}}, 1),
    ({"loc": ["body", "f"], "type": "list_type"}, []),
    ({"loc": ["body", "f"], "type": "dict_type"}, {}),
    ({"loc": ["body", "f"], "type": "type_error.integer"}, 7),  # Pydantic v1
    ({"loc": ["body", "f"], "type": "type_error.enum", "ctx": {"enum_values": ["a", "b"]}}, "a"),
])
def test_fix_types_from_422_puts_the_right_kind_of_value(error, expected):
    from provisioner.core import fix_types_from_422

    fixed = fix_types_from_422({"f": "MARKER-x", "note": "MARKER-x"}, _detail(error), amount=7)
    assert fixed == {"f": expected, "note": "MARKER-x"}


def test_fix_types_from_422_handles_nested_and_missing_fields():
    from provisioner.core import fix_types_from_422

    body = {"address": "MARKER-x"}
    step1 = fix_types_from_422(body, _detail({"loc": ["body", "address"], "type": "model_type"}))
    assert step1 == {"address": {}}
    step2 = fix_types_from_422(step1, _detail({"loc": ["body", "address", "zip"], "type": "missing"},
                                              {"loc": ["body", "address", "n"], "type": "int_parsing"}))
    assert step2 == {"address": {"zip": "snitch-probe", "n": 100}}
    assert body == {"address": "MARKER-x"}  # the original is left as it was
    assert fix_types_from_422(step2, _detail({"loc": ["query", "q"], "type": "missing"})) is None


def test_engine_plants_and_tests_writes_with_typed_fields(tmp_path):
    """A full scan on an app whose fields are int / enum / Literal / list / dict / nested.

    Snitch only knows the field names. It must still plant the object (the leak needs it)
    and send valid writes, so the PUT hole is found instead of staying UNKNOWN or SAFE.
    """
    import enum
    import secrets as _secrets
    from typing import Literal

    from fastapi import Depends, FastAPI, Header, HTTPException
    from fastapi.testclient import TestClient
    from pydantic import BaseModel

    from engine.core import run_engine
    from inference.agent import infer_intended_matrix_heuristic

    app = FastAPI()
    users: dict[int, dict] = {}
    tokens: dict[str, int] = {}
    tickets: dict[int, dict] = {}

    class Kind(str, enum.Enum):
        bug = "bug"
        idea = "idea"

    class Address(BaseModel):
        zip: str

    class Ticket(BaseModel):
        id: int
        owner_id: int
        title: str
        kind: Kind
        priority: Literal["low", "high"]
        tags: list[str]
        meta: dict
        hours: int
        address: Address

    class TicketIn(BaseModel):
        title: str
        kind: Kind
        priority: Literal["low", "high"]
        tags: list[str]
        meta: dict
        hours: int
        address: Address

    class Login(BaseModel):
        email: str
        password: str

    def me(authorization: str = Header(default="")) -> dict:
        uid = tokens.get(authorization.removeprefix("Bearer "))
        if uid is None:
            raise HTTPException(401)
        return users[uid]

    @app.post("/signup")
    def signup(body: Login) -> dict:
        uid = len(users) + 1
        users[uid] = {"id": uid, "email": body.email, "role": "user"}
        return users[uid]

    @app.post("/login")
    def login(body: Login) -> dict:
        uid = next(u["id"] for u in users.values() if u["email"] == body.email)
        token = _secrets.token_hex(8)
        tokens[token] = uid
        return {"token": token}

    @app.post("/tickets")
    def create(body: TicketIn, user: dict = Depends(me)) -> Ticket:
        ticket = Ticket(id=len(tickets) + 1, owner_id=user["id"], **body.model_dump())
        tickets[ticket.id] = ticket.model_dump()
        return ticket

    @app.get("/tickets/{id}")
    def read(id: int, user: dict = Depends(me)) -> dict:
        if tickets[id]["owner_id"] != user["id"]:
            raise HTTPException(403)
        return tickets[id]

    @app.put("/tickets/{id}")
    def update(id: int, body: TicketIn, user: dict = Depends(me)) -> dict:
        tickets[id].update(body.model_dump())  # hole: no owner check
        return tickets[id]

    fields = ["id", "owner_id", "title", "kind", "priority", "tags", "meta", "hours", "address"]
    route = {"object": "Ticket", "requires_auth": True, "guards": ["me"], "ownership_field": "owner_id"}
    facts = {
        "models": [{"name": "Ticket", "fields": fields, "ownership_field": "owner_id"}],
        "routes": [
            {"route": "/signup", "method": "POST", "path_params": [], "requires_auth": False, "guards": []},
            {"route": "/login", "method": "POST", "path_params": [], "requires_auth": False, "guards": []},
            {**route, "route": "/tickets", "method": "POST", "path_params": []},
            {**route, "route": "/tickets/{id}", "method": "GET", "path_params": ["id"]},
            {**route, "route": "/tickets/{id}", "method": "PUT", "path_params": ["id"]},
        ],
    }
    with TestClient(app) as client:
        results = run_engine(output_file=str(tmp_path / "results.json"), client=client, facts=facts,
                             intended_matrix=infer_intended_matrix_heuristic(facts))
    by_cell = {(r["method"], r["route"], r["role"]): r for r in results}
    assert by_cell[("GET", "/tickets/{id}", "other")]["status"] == "SAFE"  # planted; the read check works
    assert by_cell[("POST", "/tickets", "owner")]["status"] == "SAFE"  # the create went through
    # The hole: the other user's PUT reaches the app (HTTP 200, not 422), and reading the
    # ticket back as its owner shows the PROBE word, so the change is proven: BREACH.
    put = by_cell[("PUT", "/tickets/{id}", "other")]
    assert put["status"] == "BREACH" and put["http_status"] == 200
    # It changed its own fresh copy, not the shared planted ticket.
    assert "MARKER-" in str(tickets[1])
    assert any(t["kind"] == "bug" and t["hours"] == 1 for t in tickets.values())


def test_secret_still_lands_when_the_only_text_field_is_nested():
    """{"meta": {"note": ...}}: after meta becomes {}, the missing note gets the secret."""
    from fastapi import Depends, FastAPI, Header
    from fastapi.testclient import TestClient
    from pydantic import BaseModel

    from provisioner.core import Account, fix_types_from_422, plant_object

    step = fix_types_from_422({"meta": "MARKER-x"},
                              _detail({"loc": ["body", "meta", "note"], "type": "missing"}), text="MARKER-x")
    assert step == {"meta": {"note": "MARKER-x"}}

    app = FastAPI()

    class Meta(BaseModel):
        note: str

    class ThingIn(BaseModel):
        meta: Meta

    def me(authorization: str = Header()) -> str:
        return authorization

    @app.post("/things")
    def make(body: ThingIn, _: str = Depends(me)) -> dict:
        return {"id": 1, "meta": body.meta.model_dump()}

    facts = {"models": [{"name": "Thing", "fields": ["id", "meta"]}],
             "routes": [{"route": "/things", "method": "POST", "object": "Thing"}]}
    owner = Account(role="owner", email="a@x.test", password="", token="t")
    with TestClient(app) as client:
        planted = plant_object(client, owner, object_name="Thing", route="/things", facts=facts)
    assert planted.create_route == "/things"
    assert planted.create_body == {"meta": {"note": planted.secret}}


def test_engine_sends_a_body_to_a_post_with_an_id_when_it_takes_one(tmp_path):
    """POST /orders/{id}/notes takes a body: without one the app answers 422 and the hole hides."""
    import secrets as _secrets

    from fastapi import Depends, FastAPI, Header, HTTPException
    from fastapi.testclient import TestClient
    from pydantic import BaseModel

    from engine.core import run_engine
    from inference.agent import infer_intended_matrix_heuristic

    app = FastAPI()
    users: dict[int, dict] = {}
    tokens: dict[str, int] = {}
    orders: dict[int, dict] = {}

    class Login(BaseModel):
        email: str
        password: str

    class OrderIn(BaseModel):
        items: str

    class NoteIn(BaseModel):
        text: str

    def me(authorization: str = Header(default="")) -> dict:
        uid = tokens.get(authorization.removeprefix("Bearer "))
        if uid is None:
            raise HTTPException(401)
        return users[uid]

    @app.post("/signup")
    def signup(body: Login) -> dict:
        uid = len(users) + 1
        users[uid] = {"id": uid, "email": body.email, "role": "user"}
        return users[uid]

    @app.post("/login")
    def login(body: Login) -> dict:
        uid = next(u["id"] for u in users.values() if u["email"] == body.email)
        token = _secrets.token_hex(8)
        tokens[token] = uid
        return {"token": token}

    @app.post("/orders")
    def create(body: OrderIn, user: dict = Depends(me)) -> dict:
        order = {"id": len(orders) + 1, "owner_id": user["id"], "items": body.items, "notes": []}
        orders[order["id"]] = order
        return order

    @app.post("/orders/{id}/notes")
    def add_note(id: int, body: NoteIn, user: dict = Depends(me)) -> dict:
        orders[id]["notes"].append(body.text)  # hole: no owner check
        return orders[id]

    route = {"object": "Order", "requires_auth": True, "guards": ["me"], "ownership_field": "owner_id"}
    facts = {
        "models": [{"name": "Order", "fields": ["id", "owner_id", "items"], "ownership_field": "owner_id"},
                   {"name": "NoteIn", "fields": ["text"]}],
        "routes": [
            {"route": "/signup", "method": "POST", "path_params": [], "requires_auth": False, "guards": []},
            {"route": "/login", "method": "POST", "path_params": [], "requires_auth": False, "guards": []},
            {**route, "route": "/orders", "method": "POST", "path_params": []},
            {**route, "route": "/orders/{id}/notes", "method": "POST", "path_params": ["id"],
             "request_model": "NoteIn"},
        ],
    }
    with TestClient(app) as client:
        results = run_engine(output_file=str(tmp_path / "results.json"), client=client, facts=facts,
                             intended_matrix=infer_intended_matrix_heuristic(facts))
    note = next(r for r in results if (r["method"], r["route"], r["role"]) == ("POST", "/orders/{id}/notes", "other"))
    assert "-d '{\"text\":" in note["poc"]["curl"]  # the body went out
    assert note["status"] == "BREACH"  # and the answer carries the owner's planted secret
