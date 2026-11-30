"""Fourth review round.

Covers: a role stored as "ADMIN" (the hole must stay red), router packages called
contracts/ or engine/ in the scanned app, a repo with more than one FastAPI app, an object
owned through a parent on a route that forgot the login, and a bad admin login found
before the LLM step.
"""

import os
import secrets
import textwrap

import httpx
import pytest
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

import engine.core as core
from engine.core import preflight, run_engine
from extractor.parser import extract_from_repo
from inference.agent import infer_intended_matrix_heuristic
from provisioner.core import ProvisionError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Creds(BaseModel):
    email: str
    password: str


class RoleIn(BaseModel):
    role: str


def _route(path, method, obj, request_model=None, auth=True, guards=("me",)):
    params = [p.strip("{}") for p in path.split("/") if p.startswith("{")]
    return {"route": path, "method": method, "object": obj, "path_params": params,
            "request_model": request_model, "requires_auth": auth,
            "guards": list(guards) if auth else [], "ownership_field": None, "source": "app.py:1"}


def _scan(app, facts, tmp_path, admin=None):
    with TestClient(app) as client:
        results = run_engine(
            output_file=str(tmp_path / "results.json"), client=client, facts=facts,
            intended_matrix=infer_intended_matrix_heuristic(facts),
            **({"admin_email": admin[0], "admin_password": admin[1]} if admin else {}),
        )
    return {(r["method"], r["route"], r["role"]): r for r in results}


# --- 1. a role the app stores as "ADMIN" ---------------------------------------------------
def _upper_case_roles_app():
    """Any user may make themself admin; the app stores roles in upper case."""
    app = FastAPI()
    users = {1: {"id": 1, "email": "boss@x.test", "password": "boss-pass", "role": "ADMIN"}}
    tokens = {}

    def me(authorization: str | None = Header(default=None)):
        uid = tokens.get((authorization or "").removeprefix("Bearer "))
        if uid is None:
            raise HTTPException(401)
        return users[uid]

    @app.post("/signup")
    def signup(body: Creds):
        uid = len(users) + 1
        users[uid] = {"id": uid, "email": body.email, "password": body.password, "role": "USER"}
        return {"id": uid}

    @app.post("/login")
    def login(body: Creds):
        for user in users.values():
            if user["email"] == body.email and user["password"] == body.password:
                token = secrets.token_hex(8)
                tokens[token] = user["id"]
                return {"token": token}
        raise HTTPException(401)

    @app.put("/users/{user_id}/role")
    def set_role(user_id: int, body: RoleIn, user=Depends(me)):
        users[user_id]["role"] = body.role.upper()  # hole: no admin check
        return {"id": user_id, "role": users[user_id]["role"]}

    @app.get("/admin/users")
    def all_users(user=Depends(me)):
        if user["role"] != "ADMIN":
            raise HTTPException(403)
        return [{"id": u["id"], "role": u["role"]} for u in users.values()]

    facts = {"app": {"framework": "fastapi", "entry": "app.py"},
             "models": [{"name": "User", "fields": ["id", "email", "password", "role"], "ownership_field": None}],
             "routes": [_route("/users/{user_id}/role", "PUT", "User", "RoleIn"),
                        _route("/admin/users", "GET", "User")]}
    return app, facts


@pytest.mark.parametrize("admin", [None, ("boss@x.test", "boss-pass")], ids=["fresh login", "admin reads"])
def test_role_stored_in_upper_case_is_still_a_hole(tmp_path, admin):
    app, facts = _upper_case_roles_app()
    cells = _scan(app, facts, tmp_path, admin)
    for role in ("owner", "other"):
        assert cells[("PUT", "/users/{user_id}/role", role)]["status"] == "BREACH"  # was SAFE


# --- 2. router packages with names Snitch uses for its own folders ------------------------
def _write(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")


ROUTER = """
    from fastapi import APIRouter
    router = APIRouter(prefix="/invoices")

    @router.get("/{invoice_id}")
    def read(invoice_id: int): ...
"""


@pytest.mark.parametrize("package", ["contracts", "engine", "reporter", "demo", "env"])
def test_router_package_named_like_a_snitch_folder_is_read(tmp_path, package):
    _write(tmp_path, {
        "app/__init__.py": "",
        "app/main.py": f"""
            from fastapi import FastAPI
            from .{package}.invoices import router
            app = FastAPI()
            app.include_router(router)
        """,
        f"app/{package}/__init__.py": "",
        f"app/{package}/invoices.py": ROUTER,
    })
    facts = extract_from_repo(str(tmp_path), output_file=str(tmp_path / "facts.json"))
    assert [(r["method"], r["route"]) for r in facts["routes"]] == [("GET", "/invoices/{invoice_id}")]


def test_app_in_a_demo_folder_is_found(tmp_path):
    _write(tmp_path, {"demo/main.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x(): ...\n"})
    facts = extract_from_repo(str(tmp_path), output_file=str(tmp_path / "facts.json"))
    assert facts["app"]["entry"] == "demo/main.py"


def test_a_virtualenv_is_skipped_whatever_its_name(tmp_path):
    _write(tmp_path, {
        "main.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/mine')\ndef mine(): ...\n",
        "pyenv312/pyvenv.cfg": "home = /usr/bin\n",
        "pyenv312/lib/site/main.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/theirs')\ndef t(): ...\n",
    })
    facts = extract_from_repo(str(tmp_path), output_file=str(tmp_path / "facts.json"))
    assert [r["route"] for r in facts["routes"]] == ["/mine"]


def test_snitchs_own_repo_still_scans_only_the_demo_app(tmp_path):
    facts = extract_from_repo(ROOT, output_file=str(tmp_path / "facts.json"))
    assert facts["app"]["entry"] == "target_app/main.py"
    assert not any(r["source"].startswith(("demo_apps/", "engine/", "viewer/")) for r in facts["routes"])


# --- 3. more than one FastAPI app in the repo --------------------------------------------
def test_an_app_with_routes_wins_and_the_others_are_named(tmp_path, capsys):
    _write(tmp_path, {
        "a_settings/main.py": "from fastapi import FastAPI\napp = FastAPI()\n",  # no routes
        "billing/main.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/bills/{bill_id}')\ndef b(bill_id: int): ...\n",
    })
    facts = extract_from_repo(str(tmp_path), output_file=str(tmp_path / "facts.json"))
    assert facts["app"]["entry"] == "billing/main.py"
    assert "Not scanned: a_settings/main.py" in capsys.readouterr().out


# --- 4. an object owned through a parent, on a route that forgot the login -----------------
def test_parent_owned_object_without_login_is_red_for_strangers(tmp_path):
    app = FastAPI()
    users, tokens, projects, notes = {}, {}, {}, {}

    def me(authorization: str | None = Header(default=None)):
        uid = tokens.get((authorization or "").removeprefix("Bearer "))
        if uid is None:
            raise HTTPException(401)
        return uid

    @app.post("/signup")
    def signup(body: Creds):
        users[body.email] = (len(users) + 1, body.password)
        return {"id": users[body.email][0]}

    @app.post("/login")
    def login(body: Creds):
        token = secrets.token_hex(8)
        tokens[token] = users[body.email][0]
        return {"token": token}

    class ProjectIn(BaseModel):
        name: str

    class NoteIn(BaseModel):
        project_id: int
        text: str

    @app.post("/projects")
    def new_project(body: ProjectIn, uid: int = Depends(me)):
        projects[len(projects) + 1] = {"id": len(projects) + 1, "owner_id": uid, "name": body.name}
        return projects[len(projects)]

    @app.post("/notes")
    def new_note(body: NoteIn, uid: int = Depends(me)):
        notes[len(notes) + 1] = {"id": len(notes) + 1, "project_id": body.project_id, "text": body.text}
        return notes[len(notes)]

    @app.get("/notes/{note_id}")
    def read_note(note_id: int):  # hole: no login, no check of the project's owner
        return notes[note_id]

    facts = {"app": {"framework": "fastapi", "entry": "app.py"},
             "models": [{"name": "Project", "fields": ["id", "owner_id", "name"], "ownership_field": "owner_id"},
                        {"name": "Note", "fields": ["id", "project_id", "text"], "ownership_field": None}],
             "routes": [_route("/projects", "POST", "Project", "ProjectIn"),
                        _route("/notes", "POST", "Note", "NoteIn"),
                        _route("/notes/{note_id}", "GET", "Note", auth=False)]}
    cells = _scan(app, facts, tmp_path)
    assert cells[("GET", "/notes/{note_id}", "anon")]["status"] == "BREACH"  # was green
    assert cells[("GET", "/notes/{note_id}", "other")]["status"] == "BREACH"
    assert cells[("GET", "/notes/{note_id}", "owner")]["status"] == "SAFE"


# --- 5. a bad admin login is found before the LLM step ----------------------------------------
@pytest.fixture()
def fake_app(monkeypatch):
    """preflight's HTTP goes to a small in-memory app; returns the list of paths it was asked."""
    asked = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        if request.url.path == "/login":
            ok = request.content == b'{"email":"admin@x.test","password":"right"}'
            return httpx.Response(200, json={"token": "t"}) if ok else httpx.Response(401, json={"detail": "no"})
        return httpx.Response(404)

    real_client = httpx.Client
    monkeypatch.setattr(core.httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))
    return asked


def test_admin_email_without_password_fails_before_any_request(fake_app):
    with pytest.raises(ProvisionError, match="both --admin-email and --admin-password"):
        preflight(":8000", admin_email="admin@x.test")
    assert fake_app == []


def test_wrong_admin_password_fails_in_preflight(fake_app):
    with pytest.raises(ProvisionError, match="login as admin failed"):
        preflight(":8000", admin_email="admin@x.test", admin_password="wrong")


def test_right_admin_password_passes_and_an_admin_token_skips_the_login(fake_app):
    preflight(":8000", admin_email="admin@x.test", admin_password="right")
    assert "/login" in fake_app
    fake_app.clear()
    preflight(":8000", tokens="userA=a userB=b admin=c", admin_email="admin@x.test", admin_password="wrong")
    assert "/login" not in fake_app


def _snitch_copy(folder):
    """The files that make a folder a copy of Snitch (see extractor.parser.SNITCH_SIGNATURE)."""
    for rel in ("extractor/parser.py", "inference/agent.py", "engine/core.py",
                "provisioner/core.py", "oracle/verdict.py"):
        (folder / rel).parent.mkdir(parents=True, exist_ok=True)
        (folder / rel).write_text("")
    (folder / "cli.py").write_text('description="Snitch - automatic BOLA/BFLA authorization testing"\n')


def test_copies_of_the_repo_in_hidden_or_nested_folders_are_skipped(tmp_path, capsys):
    # Claude Code keeps whole copies of the repo in .claude/worktrees/<name>/, and a copy of
    # Snitch may sit in any folder: their demo apps must never be picked as "the app".
    app = tmp_path / "service"
    app.mkdir()
    (app / "main.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/items/{item_id}')\n"
        "def read_item(item_id: int):\n    return {}\n"
    )
    for copy in (tmp_path / ".claude" / "worktrees" / "x", tmp_path / "old-snitch"):
        _snitch_copy(copy)
        (copy / "demo_apps" / "b2b").mkdir(parents=True)
        (copy / "demo_apps" / "b2b" / "app.py").write_text(
            "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/invoices/{invoice_id}')\n"
            "def read_invoice(invoice_id: int):\n    return {}\n"
        )
    facts = extract_from_repo(str(tmp_path), output_file=str(tmp_path / "facts.json"))
    assert facts["app"]["entry"] == "service/main.py"
    assert [r["route"] for r in facts["routes"]] == ["/items/{item_id}"]
    out = capsys.readouterr().out
    assert "skipped a copy of Snitch in old-snitch/" in out
    assert ".claude" not in out  # hidden folders are skipped without a word


def test_an_app_with_its_own_cli_and_extractor_is_not_taken_for_snitch(tmp_path):
    # A data service may well have a cli.py and an extractor/parser.py of its own: the
    # app must be found, and its routers under extractor/ read.
    _write(tmp_path, {
        "backend/__init__.py": "",
        "backend/main.py": """
            from fastapi import FastAPI
            from .extractor.routes import router
            app = FastAPI()
            app.include_router(router)
        """,
        "backend/cli.py": "import argparse\n",
        "backend/extractor/__init__.py": "",
        "backend/extractor/parser.py": "def parse(text): ...\n",
        "backend/extractor/routes.py": ROUTER,
    })
    facts = extract_from_repo(str(tmp_path), output_file=str(tmp_path / "facts.json"))
    assert facts["app"]["entry"] == "backend/main.py"  # was "no FastAPI app found"
    assert [(r["method"], r["route"]) for r in facts["routes"]] == [("GET", "/invoices/{invoice_id}")]


def test_all_of_snitchs_files_but_a_cli_of_its_own_is_not_a_copy(tmp_path):
    _snitch_copy(tmp_path / "svc")
    (tmp_path / "svc" / "cli.py").write_text("import argparse\n")  # same files, not Snitch
    _write(tmp_path, {"svc/main.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x(): ...\n"})
    facts = extract_from_repo(str(tmp_path), output_file=str(tmp_path / "facts.json"))
    assert facts["app"]["entry"] == "svc/main.py"
