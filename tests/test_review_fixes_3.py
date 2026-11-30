"""Third review round: nothing unproven may turn green, and no harmless answer may turn red.

Covers: a write whose field the GET hides, a 200 without the planted secret, the owner's
own MARKER, APIRouter prefixes, Depends(get_db) is not a login, wrong --tokens, a wrong
path answering 404, one fix per role, and a clear --matrix read error.
"""

import json
import secrets
import textwrap
from pathlib import Path
from typing import Any, Callable

import pytest
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from engine.core import load_intended_matrix, run_engine
from extractor.parser import extract_from_repo
from inference.agent import (
    InferenceError,
    infer_intended_matrix_heuristic,
    validate_intended_matrix,
)
from oracle.verdict import get_verdict
from provisioner.core import ProvisionError
from reporter.fixer import populate_fixes


# --- the oracle ---------------------------------------------------------------------------
def test_deny_read_answered_200_without_the_secret_is_unknown() -> None:
    assert get_verdict(200, '{"id": 1, "title": "hello"}', secret="MARKER-1") == "UNKNOWN"
    assert get_verdict(200, '{"id": 1, "note": "MARKER-1"}', secret="MARKER-1") == "BREACH"


def test_401_for_a_logged_in_user_is_unknown_but_safe_for_anon() -> None:
    assert get_verdict(401, "", secret="MARKER-1", authenticated=True) == "UNKNOWN"
    assert get_verdict(401, "", secret="MARKER-1", authenticated=False) == "SAFE"
    assert get_verdict(403, "", secret="MARKER-1", authenticated=True) == "SAFE"


def test_404_counts_as_refusal_only_where_the_path_names_an_object() -> None:
    assert get_verdict(404, "", secret="", not_found_is_refusal=True) == "SAFE"
    assert get_verdict(404, "", secret="", not_found_is_refusal=False) == "UNKNOWN"


def test_write_not_proven_either_way_is_unknown_and_only_a_proof_is_safe() -> None:
    assert get_verdict(200, "{}", secret="", is_write=True, object_changed=None) == "UNKNOWN"
    assert get_verdict(200, "{}", secret="", is_write=True, object_changed=False) == "SAFE"
    assert get_verdict(200, "{}", secret="", is_write=True, object_changed=True) == "BREACH"


# --- a small app kit ------------------------------------------------------------------------
class Creds(BaseModel):
    email: str
    password: str


def base_app() -> tuple[FastAPI, Callable[..., int]]:
    """An app with /signup and /login (Bearer tokens); returns (app, current_user dependency)."""
    app = FastAPI()
    users: dict[int, str] = {}
    tokens: dict[str, int] = {}

    def current_user(authorization: str | None = Header(default=None)) -> int:
        uid = tokens.get((authorization or "").removeprefix("Bearer ").strip())
        if uid is None:
            raise HTTPException(status_code=401)
        return uid

    @app.post("/signup")
    def signup(body: Creds):
        uid = len(users) + 1
        users[uid] = body.email + ":" + body.password
        return {"id": uid}

    @app.post("/login")
    def login(body: Creds):
        for uid, cred in users.items():
            if cred == body.email + ":" + body.password:
                token = secrets.token_hex(8)
                tokens[token] = uid
                return {"token": token}
        raise HTTPException(status_code=401)

    return app, current_user


def route(path: str, method: str, obj: str, owner_field: str | None = "owner_id",
          request_model: str | None = None, guards: tuple[str, ...] = ("current_user",)) -> dict:
    params = [p.strip("{}") for p in path.split("/") if p.startswith("{")]
    return {
        "route": path, "method": method, "object": obj, "path_params": params,
        "request_model": request_model, "requires_auth": bool(guards), "guards": list(guards),
        "ownership_field": owner_field, "source": "app.py:1",
    }


def scan(app: FastAPI, facts: dict[str, Any], tmp_path: Path,
         matrix: list[dict[str, Any]] | None = None, **kwargs: Any) -> dict[tuple[str, str, str], dict]:
    with TestClient(app) as client:
        results = run_engine(
            output_file=str(tmp_path / "results.json"),
            client=client,
            facts=facts,
            intended_matrix=matrix if matrix is not None else infer_intended_matrix_heuristic(facts),
            **kwargs,
        )
    return {(r["method"], r["route"], r["role"]): r for r in results}


# --- 1. a write whose field the GET never shows ------------------------------------------------
class CardIn(BaseModel):
    title: str
    pin: str


class PinIn(BaseModel):
    pin: str


def cards_app(put_answers_with_card: bool) -> FastAPI:
    """PUT /cards/{id} has no owner check (a hole). GET /cards/{id} never shows `pin`."""
    app, current_user = base_app()
    cards: dict[int, dict] = {}

    @app.post("/cards")
    def create(body: CardIn, uid: int = Depends(current_user)):
        card = {"id": len(cards) + 1, "owner_id": uid, "title": body.title, "pin": body.pin}
        cards[card["id"]] = card
        return card

    @app.get("/cards/{card_id}")
    def read(card_id: int, uid: int = Depends(current_user)):
        card = cards.get(card_id)
        if card is None or card["owner_id"] != uid:
            raise HTTPException(status_code=404)
        return {"id": card["id"], "owner_id": card["owner_id"], "title": card["title"]}

    @app.put("/cards/{card_id}")
    def change_pin(card_id: int, body: PinIn, uid: int = Depends(current_user)):
        card = cards[card_id]
        card["pin"] = body.pin  # hole: no owner check
        return card if put_answers_with_card else {"ok": True}

    return app


CARD_FACTS = {
    "app": {"framework": "fastapi", "entry": "app.py"},
    "models": [{"name": "Card", "fields": ["id", "owner_id", "title", "pin"], "ownership_field": "owner_id"}],
    "routes": [
        route("/cards", "POST", "Card", request_model="CardIn"),
        route("/cards/{card_id}", "GET", "Card"),
        route("/cards/{card_id}", "PUT", "Card", request_model="PinIn"),
    ],
}


def test_write_on_a_field_the_get_hides_is_never_green(tmp_path) -> None:
    put_other = scan(cards_app(put_answers_with_card=False), CARD_FACTS, tmp_path)[
        ("PUT", "/cards/{card_id}", "other")
    ]
    assert put_other["http_status"] == 200
    assert put_other["status"] == "UNKNOWN"  # was SAFE: "the probe is not in the GET"
    assert "could not be verified" in put_other["unknown_reason"]


def test_write_answer_showing_the_new_value_of_a_hidden_field_is_a_breach(tmp_path) -> None:
    put_other = scan(cards_app(put_answers_with_card=True), CARD_FACTS, tmp_path)[
        ("PUT", "/cards/{card_id}", "other")
    ]
    assert put_other["status"] == "BREACH"


# --- 2. a 200 to "other" without the planted secret -----------------------------------------------
def posts_app() -> FastAPI:
    """GET /posts/{id} gives any logged-in user the post, but never shows the field with the secret."""
    app, current_user = base_app()
    posts: dict[int, dict] = {}

    class PostIn(BaseModel):
        title: str
        body: str

    @app.post("/posts")
    def create(body: PostIn, uid: int = Depends(current_user)):
        post = {"id": len(posts) + 1, "owner_id": uid, "title": "t", "body": body.body}
        posts[post["id"]] = post
        return post

    @app.get("/posts/{post_id}")
    def read(post_id: int, uid: int = Depends(current_user)):
        post = posts[post_id]
        return {"id": post["id"], "title": post["title"]}  # no owner check, secret not shown

    return app


def test_200_without_the_secret_is_grey_not_green(tmp_path) -> None:
    facts = {
        "app": {"framework": "fastapi", "entry": "app.py"},
        "models": [{"name": "Post", "fields": ["id", "owner_id", "title", "body"], "ownership_field": "owner_id"}],
        "routes": [route("/posts", "POST", "Post", request_model="PostIn"), route("/posts/{post_id}", "GET", "Post")],
    }
    cells = scan(posts_app(), facts, tmp_path)
    other = cells[("GET", "/posts/{post_id}", "other")]
    assert other["http_status"] == 200 and other["status"] == "UNKNOWN"
    assert "planted secret was not in the answer" in other["unknown_reason"]


# --- 3. the owner's own MARKER is no proof ----------------------------------------------------------
class RefundIn(BaseModel):
    reason: str


def refunds_app(approve_really_changes: bool) -> FastAPI:
    """The owner may call POST /refunds/{id}/approve (staff only by the matrix)."""
    app, current_user = base_app()
    refunds: dict[int, dict] = {}

    @app.post("/refunds")
    def ask(body: RefundIn, uid: int = Depends(current_user)):
        refund = {"id": len(refunds) + 1, "user_id": uid, "reason": body.reason, "status": "pending"}
        refunds[refund["id"]] = refund
        return refund

    @app.get("/refunds/{refund_id}")
    def read(refund_id: int, uid: int = Depends(current_user)):
        refund = refunds[refund_id]
        if refund["user_id"] != uid:
            raise HTTPException(status_code=403)
        return refund

    @app.post("/refunds/{refund_id}/approve")
    def approve(refund_id: int, uid: int = Depends(current_user)):
        refund = refunds[refund_id]
        if refund["user_id"] != uid:
            raise HTTPException(status_code=403)
        if approve_really_changes:
            refund["status"] = "approved"  # hole: the customer approves their own refund
        return refund

    return app


REFUND_FACTS = {
    "app": {"framework": "fastapi", "entry": "app.py"},
    "models": [{"name": "Refund", "fields": ["id", "user_id", "reason", "status"], "ownership_field": "user_id"}],
    "routes": [
        route("/refunds", "POST", "Refund", owner_field="user_id", request_model="RefundIn"),
        route("/refunds/{refund_id}", "GET", "Refund", owner_field="user_id"),
        route("/refunds/{refund_id}/approve", "POST", "Refund", owner_field="user_id"),
    ],
}


def staff_only_approve_matrix() -> list[dict[str, Any]]:
    cells = infer_intended_matrix_heuristic(REFUND_FACTS)
    for cell in cells:
        if cell["action"] == "approve":
            cell["intended"] = "ALLOW" if cell["role"] == "admin" else "DENY"
    return validate_intended_matrix(cells, facts=REFUND_FACTS)


def test_owner_cell_is_proven_by_the_change_not_by_their_own_marker(tmp_path) -> None:
    owner = scan(refunds_app(True), REFUND_FACTS, tmp_path, matrix=staff_only_approve_matrix())[
        ("POST", "/refunds/{refund_id}/approve", "owner")
    ]
    assert owner["status"] == "BREACH"  # "pending" -> "approved" in the owner's read-back
    assert owner["secret_found"] is False  # their own MARKER is not a leaked secret


def test_owner_cell_that_changes_nothing_is_not_red(tmp_path) -> None:
    owner = scan(refunds_app(False), REFUND_FACTS, tmp_path, matrix=staff_only_approve_matrix())[
        ("POST", "/refunds/{refund_id}/approve", "owner")
    ]
    assert owner["status"] == "UNKNOWN"  # was BREACH: the answer only echoed their own MARKER
    assert owner["secret_found"] is False


# --- 4. APIRouter prefixes and 5. Depends(get_db) is not a login ------------------------------------
def write_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    return tmp_path


def facts_by_route(facts: dict[str, Any]) -> dict[tuple[str, str], dict]:
    return {(r["method"], r["route"]): r for r in facts["routes"]}


def test_router_prefixes_are_followed_across_files_and_nested_routers(tmp_path) -> None:
    repo = write_repo(tmp_path / "repo", {
        "app/main.py": """
            from fastapi import FastAPI, APIRouter, Depends, Header, HTTPException
            from pydantic import BaseModel
            from .routers import notes
            from .routers.admin import router as admin_router

            app = FastAPI()
            api = APIRouter(prefix="/api")

            class Note(BaseModel):
                id: int
                owner_id: int
                text: str

            def get_current_user(authorization: str = Header(None)):
                if not authorization:
                    raise HTTPException(401)
                return 1

            @app.get("/health")
            def health():
                return {}

            @api.get("/ping")
            def ping(user=Depends(get_current_user)):
                return {}

            api.include_router(notes.router, prefix="/v1")
            app.include_router(api)
            app.include_router(admin_router, prefix="/admin")
        """,
        "app/routers/__init__.py": "",
        "app/routers/notes.py": """
            from fastapi import APIRouter, Depends
            from ..main import get_current_user

            router = APIRouter(prefix="/notes", dependencies=[Depends(get_current_user)])

            @router.get("/{note_id}")
            def read_note(note_id: int):
                return {}
        """,
        "app/routers/admin.py": """
            from fastapi import APIRouter, Depends

            router = APIRouter()

            def require_admin():
                return True

            @router.get("/notes")
            def all_notes(ok=Depends(require_admin)):
                return []
        """,
    })
    facts = extract_from_repo(str(repo), output_file=str(tmp_path / "facts.json"))
    routes = facts_by_route(facts)
    assert ("GET", "/health") in routes
    assert ("GET", "/api/ping") in routes
    note = routes[("GET", "/api/v1/notes/{note_id}")]  # app <- /api <- /v1 <- /notes
    assert note["object"] == "Note" and note["path_params"] == ["note_id"]
    assert note["requires_auth"] is True and "get_current_user" in note["guards"]  # router dependency
    assert ("GET", "/admin/notes") in routes
    assert not any(r["route"] in ("/ping", "/notes/{note_id}", "/{note_id}") for r in facts["routes"])


def test_only_a_check_of_the_caller_means_login_required(tmp_path) -> None:
    repo = write_repo(tmp_path / "repo", {
        "main.py": """
            from fastapi import FastAPI, Depends, Header, HTTPException
            from pydantic import BaseModel

            app = FastAPI()

            class Post(BaseModel):
                id: int
                author_id: int
                text: str

            def get_db():
                return None

            def whoami(x_session: str = Header(None)):
                if x_session is None:
                    raise HTTPException(status_code=401)
                return 1

            def get_current_user():
                return 1

            @app.get("/posts/{post_id}")
            def public_post(post_id: int, db=Depends(get_db)):
                return {}

            @app.delete("/posts/{post_id}")
            def delete_post(post_id: int, me=Depends(whoami), db=Depends(get_db)):
                return {}

            @app.post("/posts")
            def create_post(user=Depends(get_current_user)):
                return {}
        """,
    })
    routes = facts_by_route(extract_from_repo(str(repo), output_file=str(tmp_path / "facts.json")))
    assert routes[("GET", "/posts/{post_id}")]["requires_auth"] is False  # only a DB session
    assert routes[("GET", "/posts/{post_id}")]["guards"] == ["get_db"]  # still listed as a fact
    assert routes[("DELETE", "/posts/{post_id}")]["requires_auth"] is True  # answers 401 itself
    assert routes[("POST", "/posts")]["requires_auth"] is True  # by its name


def test_public_route_is_allowed_for_everyone_unless_the_object_is_owned() -> None:
    facts = {
        "models": [
            {"name": "Post", "fields": ["id", "author_id", "text"], "ownership_field": "author_id"},
            {"name": "Receipt", "fields": ["id", "user_id", "total"], "ownership_field": "user_id"},
        ],
        "routes": [
            route("/posts/{post_id}", "GET", "Post", owner_field="author_id", guards=("get_db",)) | {"requires_auth": False},
            route("/receipts/{receipt_id}", "GET", "Receipt", owner_field="user_id", guards=()),
        ],
    }
    cells = {(c["object"], c["role"]): c for c in infer_intended_matrix_heuristic(facts)}
    for role in ("owner", "other", "anon"):
        assert cells[("Post", role)]["intended"] == "ALLOW"  # a public blog post: no red cell
    assert cells[("Receipt", "other")]["intended"] == "DENY"  # owned by a user: still private
    assert cells[("Receipt", "anon")]["intended"] == "DENY"
    assert cells[("Receipt", "anon")]["reason"].startswith("[verify]")


def test_admin_path_under_a_router_prefix_is_still_admin_only() -> None:
    facts = {
        "models": [{"name": "Note", "fields": ["id", "owner_id"], "ownership_field": "owner_id"}],
        "routes": [route("/api/v1/admin/notes", "GET", "Note")],
    }
    cells = {c["role"]: c["intended"] for c in infer_intended_matrix_heuristic(facts)}
    assert cells == {"owner": "DENY", "other": "DENY", "admin": "ALLOW", "anon": "DENY"}


def test_matrix_check_never_denies_a_user_what_anon_may_do() -> None:
    facts = {
        "models": [{"name": "Post", "fields": ["id", "author_id"], "ownership_field": "author_id"}],
        "routes": [route("/posts/{post_id}", "GET", "Post", owner_field="author_id", guards=()) | {"requires_auth": False}],
    }
    cells = infer_intended_matrix_heuristic(facts)
    for cell in cells:
        cell["intended"] = "DENY" if cell["role"] == "other" else "ALLOW"  # what an LLM might say
    checked = {c["role"]: c for c in validate_intended_matrix(cells, facts=facts)}
    assert checked["other"]["intended"] == "ALLOW"


# --- 6. a wrong path answering 404 ------------------------------------------------------------------
def test_404_on_a_wrong_path_is_unknown_not_safe(tmp_path) -> None:
    """facts.json names /notes..., the app serves the reads under /api (a missed prefix)."""
    app, current_user = base_app()
    notes: dict[int, dict] = {}

    class NoteIn(BaseModel):
        text: str

    @app.post("/notes")
    def create(body: NoteIn, uid: int = Depends(current_user)):
        note = {"id": len(notes) + 1, "owner_id": uid, "text": body.text}
        notes[note["id"]] = note
        return note

    @app.get("/api/notes/{note_id}")
    def read(note_id: int, uid: int = Depends(current_user)):
        return notes[note_id]  # hole, but Snitch calls the wrong path

    @app.get("/api/admin/notes")
    def everything(uid: int = Depends(current_user)):
        return list(notes.values())  # hole

    facts = {
        "app": {"framework": "fastapi", "entry": "app.py"},
        "models": [{"name": "Note", "fields": ["id", "owner_id", "text"], "ownership_field": "owner_id"}],
        "routes": [
            route("/notes", "POST", "Note", request_model="NoteIn"),
            route("/notes/{note_id}", "GET", "Note"),
            route("/admin/notes", "GET", "Note"),
        ],
    }
    cells = scan(app, facts, tmp_path)
    for role in ("other", "anon"):
        by_id = cells[("GET", "/notes/{note_id}", role)]
        assert by_id["http_status"] == 404 and by_id["status"] == "UNKNOWN", role
        assert "path is probably wrong" in by_id["unknown_reason"]
    for role in ("owner", "other", "anon"):
        listing = cells[("GET", "/admin/notes", role)]
        assert listing["http_status"] == 404 and listing["status"] == "UNKNOWN", role


# --- 7. wrong --tokens ------------------------------------------------------------------------------
def test_wrong_tokens_stop_the_scan_with_a_clear_message(tmp_path) -> None:
    with pytest.raises(ProvisionError, match="userA token was not accepted"):
        scan(refunds_app(True), REFUND_FACTS, tmp_path, tokens=["userA=wrong-a", "userB=wrong-b"])


def test_expired_token_gives_grey_cells_not_green(tmp_path) -> None:
    """A token that stops working after planting (expired): 401 says nothing about the rule."""
    app, current_user = base_app()

    @app.get("/admin/stats")
    def stats(authorization: str | None = Header(default=None)):
        raise HTTPException(status_code=401)  # every token is refused here

    facts = {
        "app": {"framework": "fastapi", "entry": "app.py"},
        "models": [{"name": "Stat", "fields": ["id", "total"], "ownership_field": None}],
        "routes": [route("/admin/stats", "GET", "Stat", owner_field=None)],
    }
    cells = scan(app, facts, tmp_path)
    for role in ("owner", "other"):
        assert cells[("GET", "/admin/stats", role)]["status"] == "UNKNOWN"
        assert "login token" in cells[("GET", "/admin/stats", role)]["unknown_reason"]
    assert cells[("GET", "/admin/stats", "anon")]["status"] == "SAFE"


# --- 8. one fix per role and 9. a clear --matrix error -------------------------------------------
def test_owner_and_other_on_the_same_route_get_their_own_fix() -> None:
    facts = {
        "routes": [{"route": "/notes/{id}/publish", "method": "POST", "object": "Note",
                    "ownership_field": "owner_id", "guards": ["current_user"]}],
        "models": [{"name": "Note", "fields": ["id", "owner_id"], "ownership_field": "owner_id"}],
    }
    base = {"object": "Note", "action": "publish", "route": "/notes/{id}/publish", "method": "POST",
            "intended": "DENY", "status": "BREACH", "breach": True}
    other = {**base, "role": "other", "poc": {"curl": "", "response": "", "fix": ""}}
    owner = {**base, "role": "owner", "poc": {"curl": "", "response": "", "fix": ""}}
    populate_fixes([other, owner], facts=facts)
    assert other["poc"]["fix"].startswith("Add an owner check")
    assert owner["poc"]["fix"].startswith("Require admin role")


def test_unreadable_saved_matrix_names_the_file(tmp_path) -> None:
    bad = tmp_path / "matrix.json"
    bad.write_text("not json", encoding="utf-8")
    with pytest.raises(InferenceError, match="matrix.json"):
        load_intended_matrix(str(bad))
    with pytest.raises(InferenceError, match="missing.json"):
        load_intended_matrix(str(tmp_path / "missing.json"))


def test_results_json_and_live_done_event_name_the_real_output_file(tmp_path) -> None:
    events: list[dict] = []
    out = tmp_path / "elsewhere" / "results.json"
    with TestClient(refunds_app(True)) as client:
        run_engine(output_file=str(out), client=client, facts=REFUND_FACTS,
                   intended_matrix=infer_intended_matrix_heuristic(REFUND_FACTS), on_event=events.append)
    done = [e for e in events if e["type"] == "done"][0]
    assert done["results_file"] == str(out)
    assert json.loads(out.read_text(encoding="utf-8"))


# --- review round 3b: unused routers, 404 on writes, login words -----------------------------
def test_a_router_nobody_includes_is_not_scanned(tmp_path) -> None:
    repo = write_repo(tmp_path / "repo", {
        "main.py": """
            from fastapi import FastAPI, APIRouter
            from routers import notes

            app = FastAPI()
            local_unused = APIRouter(prefix="/legacy")
            orphan_parent = APIRouter(prefix="/orphan")
            orphan_child = APIRouter(prefix="/child")
            orphan_parent.include_router(orphan_child)  # but orphan_parent is never included

            @app.get("/health")
            def health():
                return {}

            @local_unused.get("/thing")
            def thing():
                return {}

            @orphan_child.get("/x")
            def x():
                return {}

            app.include_router(notes.router)
        """,
        "routers/__init__.py": "",
        "routers/notes.py": """
            from fastapi import APIRouter
            router = APIRouter(prefix="/notes")

            @router.get("/{note_id}")
            def read_note(note_id: int):
                return {}
        """,
        "routers/unused.py": """
            from fastapi import APIRouter
            router = APIRouter(prefix="/old")

            @router.delete("/everything")
            def wipe():
                return {}
        """,
    })
    routes = facts_by_route(extract_from_repo(str(repo), output_file=str(tmp_path / "facts.json")))
    assert set(routes) == {("GET", "/health"), ("GET", "/notes/{note_id}")}


def test_routers_included_in_a_loop_all_count(tmp_path) -> None:
    """include_router(r) with r from a loop: we cannot tell which are used, so none is dropped."""
    repo = write_repo(tmp_path / "repo", {
        "main.py": """
            from fastapi import FastAPI, APIRouter

            app = FastAPI()
            a = APIRouter(prefix="/a")
            b = APIRouter(prefix="/b")

            @a.get("/one")
            def one():
                return {}

            @b.get("/two")
            def two():
                return {}

            for r in (a, b):
                app.include_router(r)
        """,
    })
    routes = facts_by_route(extract_from_repo(str(repo), output_file=str(tmp_path / "facts.json")))
    assert ("GET", "/a/one") in routes and ("GET", "/b/two") in routes


def test_404_on_a_wrong_path_for_writes_is_unknown_too(tmp_path) -> None:
    """facts.json names /notes/{id} for PUT and DELETE; the app serves them under /api."""
    app, current_user = base_app()
    notes: dict[int, dict] = {}

    class NoteIn(BaseModel):
        text: str

    @app.post("/notes")
    def create(body: NoteIn, uid: int = Depends(current_user)):
        note = {"id": len(notes) + 1, "owner_id": uid, "text": body.text}
        notes[note["id"]] = note
        return note

    @app.get("/api/notes/{note_id}")
    def read(note_id: int, uid: int = Depends(current_user)):
        if notes[note_id]["owner_id"] != uid:
            raise HTTPException(status_code=403)
        return notes[note_id]

    @app.put("/api/notes/{note_id}")
    def change(note_id: int, body: NoteIn, uid: int = Depends(current_user)):
        notes[note_id]["text"] = body.text  # hole, but Snitch calls the wrong path
        return notes[note_id]

    @app.delete("/api/notes/{note_id}")
    def remove(note_id: int, uid: int = Depends(current_user)):
        return notes.pop(note_id)  # hole, but Snitch calls the wrong path

    facts = {
        "app": {"framework": "fastapi", "entry": "app.py"},
        "models": [{"name": "Note", "fields": ["id", "owner_id", "text"], "ownership_field": "owner_id"}],
        "routes": [
            route("/notes", "POST", "Note", request_model="NoteIn"),
            route("/notes/{note_id}", "GET", "Note"),
            route("/notes/{note_id}", "PUT", "Note", request_model="NoteIn"),
            route("/notes/{note_id}", "DELETE", "Note"),
        ],
    }
    cells = scan(app, facts, tmp_path)
    for method in ("PUT", "DELETE"):  # (a path that exists for another method gives 405: grey anyway)
        cell = cells[(method, "/notes/{note_id}", "other")]
        assert cell["http_status"] == 404 and cell["status"] == "UNKNOWN", method
        assert "path is probably wrong" in cell["unknown_reason"]


def test_404_that_hides_someone_elses_object_on_a_write_stays_safe(tmp_path) -> None:
    """Right path, the app answers 404 to anyone but the owner: a real refusal."""
    app, current_user = base_app()
    notes: dict[int, dict] = {}

    class NoteIn(BaseModel):
        text: str

    def mine(note_id: int, uid: int) -> dict:
        note = notes.get(note_id)
        if note is None or note["owner_id"] != uid:
            raise HTTPException(status_code=404)
        return note

    @app.post("/notes")
    def create(body: NoteIn, uid: int = Depends(current_user)):
        note = {"id": len(notes) + 1, "owner_id": uid, "text": body.text}
        notes[note["id"]] = note
        return note

    @app.get("/notes/{note_id}")
    def read(note_id: int, uid: int = Depends(current_user)):
        return mine(note_id, uid)

    @app.put("/notes/{note_id}")
    def change(note_id: int, body: NoteIn, uid: int = Depends(current_user)):
        mine(note_id, uid)["text"] = body.text
        return notes[note_id]

    @app.delete("/notes/{note_id}")
    def remove(note_id: int, uid: int = Depends(current_user)):
        mine(note_id, uid)
        return notes.pop(note_id)

    facts = {
        "app": {"framework": "fastapi", "entry": "app.py"},
        "models": [{"name": "Note", "fields": ["id", "owner_id", "text"], "ownership_field": "owner_id"}],
        "routes": [
            route("/notes", "POST", "Note", request_model="NoteIn"),
            route("/notes/{note_id}", "GET", "Note"),
            route("/notes/{note_id}", "PUT", "Note", request_model="NoteIn"),
            route("/notes/{note_id}", "DELETE", "Note"),
        ],
    }
    cells = scan(app, facts, tmp_path)
    for method in ("GET", "PUT", "DELETE"):
        cell = cells[(method, "/notes/{note_id}", "other")]
        assert cell["http_status"] == 404 and cell["status"] == "SAFE", method


@pytest.mark.parametrize("name,is_login", [
    ("get_current_user", True), ("require_admin", True), ("require_role('admin')", True),
    ("CurrentUser", True), ("current_patient", True), ("get_api_key", True), ("verify_jwt", True),
    ("get_db", False), ("get_user_db", False), ("get_session", False), ("get_account_repo", False),
    ("author_stats", False), ("get_settings", False),
])
def test_login_check_is_recognised_by_whole_words(name, is_login) -> None:
    from extractor.parser import is_auth_guard_name

    assert is_auth_guard_name(name) is is_login


def test_get_user_db_alone_does_not_make_a_route_need_login(tmp_path) -> None:
    repo = write_repo(tmp_path / "repo", {
        "main.py": """
            from fastapi import FastAPI, Depends

            app = FastAPI()

            def get_user_db():
                return None

            @app.get("/stats")
            def stats(db=Depends(get_user_db)):
                return {}
        """,
    })
    routes = facts_by_route(extract_from_repo(str(repo), output_file=str(tmp_path / "facts.json")))
    assert routes[("GET", "/stats")]["requires_auth"] is False


# --- review round 4: soft delete, role in the token, owner 404, one account twice ------------
class ItemIn(BaseModel):
    text: str


def items_app(delete_shows_flag: bool) -> FastAPI:
    """DELETE /items/{id} has no owner check and only marks the item as deleted (soft delete)."""
    app, current_user = base_app()
    items: dict[int, dict] = {}

    def shown(item: dict) -> dict:
        return {k: v for k, v in item.items() if delete_shows_flag or k != "deleted"}

    @app.post("/items")
    def create(body: ItemIn, uid: int = Depends(current_user)):
        item = {"id": len(items) + 1, "owner_id": uid, "text": body.text, "deleted": False}
        items[item["id"]] = item
        return shown(item)

    @app.get("/items/{item_id}")
    def read(item_id: int, uid: int = Depends(current_user)):
        item = items[item_id]
        if item["owner_id"] != uid:
            raise HTTPException(status_code=403)
        return shown(item)

    @app.delete("/items/{item_id}")
    def remove(item_id: int, uid: int = Depends(current_user)):
        items[item_id]["deleted"] = True  # hole: anyone may soft-delete any item
        return {"ok": True}

    return app


ITEM_FACTS = {
    "app": {"framework": "fastapi", "entry": "app.py"},
    "models": [{"name": "Item", "fields": ["id", "owner_id", "text"], "ownership_field": "owner_id"}],
    "routes": [
        route("/items", "POST", "Item", request_model="ItemIn"),
        route("/items/{item_id}", "GET", "Item"),
        route("/items/{item_id}", "DELETE", "Item"),
    ],
}


def test_soft_delete_by_another_user_is_red_when_the_flag_shows(tmp_path) -> None:
    cell = scan(items_app(delete_shows_flag=True), ITEM_FACTS, tmp_path)[
        ("DELETE", "/items/{item_id}", "other")
    ]
    assert cell["status"] == "BREACH"  # was SAFE: "the owner can still read it"


def test_soft_delete_whose_flag_is_hidden_is_grey_not_green(tmp_path) -> None:
    cell = scan(items_app(delete_shows_flag=False), ITEM_FACTS, tmp_path)[
        ("DELETE", "/items/{item_id}", "other")
    ]
    assert cell["http_status"] == 200 and cell["status"] == "UNKNOWN"


class RoleIn(BaseModel):
    role: str


def jwt_role_app(put_changes_role: bool = True, put_checks_admin: bool = False) -> FastAPI:
    """Like a JWT: the role is copied into the token at login and never looked up again."""
    app = FastAPI()
    users: dict[int, dict] = {}
    tokens: dict[str, tuple[int, str]] = {}  # token -> (user id, role AT LOGIN TIME)

    def caller(authorization: str | None = Header(default=None)) -> tuple[int, str]:
        claims = tokens.get((authorization or "").removeprefix("Bearer ").strip())
        if claims is None:
            raise HTTPException(status_code=401)
        return claims

    @app.post("/signup")
    def signup(body: Creds):
        uid = len(users) + 1
        users[uid] = {"id": uid, "email": body.email, "password": body.password, "role": "user"}
        return {"id": uid, "email": body.email}

    @app.post("/login")
    def login(body: Creds):
        for user in users.values():
            if user["email"] == body.email and user["password"] == body.password:
                token = secrets.token_hex(8)
                tokens[token] = (user["id"], user["role"])
                return {"access_token": token}
        raise HTTPException(status_code=401)

    @app.put("/users/{user_id}/role")
    def set_role(user_id: int, body: RoleIn, me: tuple[int, str] = Depends(caller)):
        if put_checks_admin and me[1] != "admin":
            raise HTTPException(status_code=403)
        if put_changes_role:
            users[user_id]["role"] = body.role  # BFLA: no admin check
        return {"ok": True}  # the answer does not show the role

    @app.get("/admin/users")
    def all_users(me: tuple[int, str] = Depends(caller)):
        if me[1] != "admin":  # the role comes from the token
            raise HTTPException(status_code=403)
        return [{"id": u["id"], "email": u["email"]} for u in users.values()]

    return app


USER_FACTS = {
    "app": {"framework": "fastapi", "entry": "app.py"},
    "models": [{"name": "User", "fields": ["id", "email", "role"], "ownership_field": None}],
    "routes": [
        route("/users/{user_id}/role", "PUT", "User", owner_field=None, request_model="RoleIn",
              guards=("caller",)),
        route("/admin/users", "GET", "User", owner_field=None, guards=("caller",)),
    ],
}


def test_user_making_itself_admin_is_red_when_the_role_lives_in_the_token(tmp_path) -> None:
    cells = scan(jwt_role_app(), USER_FACTS, tmp_path)
    for role in ("owner", "other"):
        assert cells[("PUT", "/users/{user_id}/role", role)]["status"] == "BREACH", role  # was SAFE


def test_role_request_that_changes_nothing_is_green_with_a_fresh_token(tmp_path) -> None:
    cells = scan(jwt_role_app(put_changes_role=False), USER_FACTS, tmp_path)
    assert cells[("PUT", "/users/{user_id}/role", "other")]["status"] == "SAFE"
    cells = scan(jwt_role_app(put_checks_admin=True), USER_FACTS, tmp_path)
    assert cells[("PUT", "/users/{user_id}/role", "other")]["status"] == "SAFE"


def test_owner_404_on_a_wrong_path_is_grey(tmp_path) -> None:
    """facts.json names POST /refunds/{id}/close, which the app does not have."""
    facts = {**REFUND_FACTS, "routes": [
        *REFUND_FACTS["routes"],
        route("/refunds/{refund_id}/close", "POST", "Refund", owner_field="user_id"),
    ]}
    cells = infer_intended_matrix_heuristic(facts)
    for cell in cells:
        if cell["action"] == "close":
            cell["intended"] = "ALLOW" if cell["role"] == "admin" else "DENY"
    results = scan(refunds_app(True), facts, tmp_path, matrix=validate_intended_matrix(cells, facts=facts))
    for role in ("owner", "other"):
        cell = results[("POST", "/refunds/{refund_id}/close", role)]
        assert cell["http_status"] == 404 and cell["status"] == "UNKNOWN", role  # owner was SAFE


def _tokens_for(client: TestClient, email: str, logins: int) -> list[str]:
    client.post("/signup", json={"email": email, "password": "pw"})
    return [
        client.post("/login", json={"email": email, "password": "pw"}).json()["token"]
        for _ in range(logins)
    ]


def _scan_with_tokens(client: TestClient, tmp_path: Path, owner_token: str, other_token: str) -> list[dict]:
    return run_engine(
        output_file=str(tmp_path / "results.json"),
        client=client,
        facts=REFUND_FACTS,
        intended_matrix=infer_intended_matrix_heuristic(REFUND_FACTS),
        tokens=[f"userA={owner_token}", f"userB={other_token}"],
    )


def test_the_same_token_twice_is_refused(tmp_path) -> None:
    with TestClient(refunds_app(True)) as client:
        (token,) = _tokens_for(client, "a@x.test", 1)
        with pytest.raises(ProvisionError, match="same token"):
            _scan_with_tokens(client, tmp_path, token, token)


def test_two_tokens_of_one_account_are_refused(tmp_path) -> None:
    with TestClient(refunds_app(True)) as client:
        first, second = _tokens_for(client, "a@x.test", 2)
        with pytest.raises(ProvisionError, match="same account"):
            _scan_with_tokens(client, tmp_path, first, second)
        (third,) = _tokens_for(client, "b@x.test", 1)
        results = _scan_with_tokens(client, tmp_path, first, third)
        assert not any(r["breach"] for r in results)  # two real users: no false red


# --- review round 5: UUIDs, routers outside the app folder, app-wide deps, pre-checks ------------
def uuid_notes_app() -> FastAPI:
    """Notes with UUID ids; GET /notes/{id} has no owner check."""
    import uuid

    app, current_user = base_app()
    notes: dict[str, dict] = {}

    class NoteIn(BaseModel):
        text: str

    @app.post("/notes")
    def create(body: NoteIn, uid: int = Depends(current_user)):
        note = {"id": str(uuid.uuid4()), "owner_id": uid, "text": body.text}
        notes[note["id"]] = note
        return note

    @app.get("/notes/{note_id}")
    def read(note_id: str, uid: int = Depends(current_user)):
        if note_id not in notes:
            raise HTTPException(status_code=404)
        return notes[note_id]  # hole

    return app


def test_uuid_ids_are_tested_not_grey(tmp_path) -> None:
    facts = {
        "app": {"framework": "fastapi", "entry": "app.py"},
        "models": [{"name": "Note", "fields": ["id", "owner_id", "text"], "ownership_field": "owner_id"}],
        "routes": [route("/notes", "POST", "Note", request_model="NoteIn"), route("/notes/{note_id}", "GET", "Note")],
    }
    cells = scan(uuid_notes_app(), facts, tmp_path)
    assert cells[("GET", "/notes/{note_id}", "other")]["status"] == "BREACH"  # was grey
    assert cells[("GET", "/notes/{note_id}", "owner")]["status"] == "SAFE"
    seed = json.loads((tmp_path / "seed.json").read_text(encoding="utf-8"))
    assert all(isinstance(s["id"], str) and len(s["id"]) == 36 for s in seed)


def test_routers_next_to_the_app_folder_and_app_wide_deps(tmp_path, capsys) -> None:
    repo = write_repo(tmp_path / "repo", {
        "app/main.py": """
            from fastapi import FastAPI, Depends, Header, HTTPException
            from routers import orders

            def get_current_user(authorization: str = Header(None)):
                if not authorization:
                    raise HTTPException(401)
                return 1

            app = FastAPI(dependencies=[Depends(get_current_user)])

            @app.get("/health")
            def health():
                return {}

            app.include_router(orders.router)
        """,
        "routers/__init__.py": "",
        "routers/orders.py": """
            from fastapi import APIRouter
            router = APIRouter(prefix="/orders")

            @router.get("/{order_id}")
            def read_order(order_id: int):
                return {}
        """,
        "routers/old.py": """
            from fastapi import APIRouter
            router = APIRouter(prefix="/old")

            @router.delete("/everything")
            def wipe():
                return {}
        """,
    })
    facts = extract_from_repo(str(repo), output_file=str(tmp_path / "facts.json"))
    routes = facts_by_route(facts)
    assert ("GET", "/orders/{order_id}") in routes  # routers/ sits next to app/, not inside it
    for key in (("GET", "/orders/{order_id}"), ("GET", "/health")):
        assert routes[key]["requires_auth"] is True and "get_current_user" in routes[key]["guards"]
    assert ("DELETE", "/old/everything") not in routes
    out = capsys.readouterr().out
    assert "routers/old.py" in out and "never included" in out and "DELETE /old/everything" in out


def test_unknown_include_is_reported(tmp_path, capsys) -> None:
    repo = write_repo(tmp_path / "repo", {
        "main.py": """
            from fastapi import FastAPI, APIRouter
            app = FastAPI()
            a = APIRouter(prefix="/a")

            @a.get("/one")
            def one():
                return {}

            for r in [a]:
                app.include_router(r)
        """,
    })
    extract_from_repo(str(repo), output_file=str(tmp_path / "facts.json"))
    out = capsys.readouterr().out
    assert "Warning: main.py:" in out and "include_router(r)" in out


def test_customer_id_is_an_owner_field() -> None:
    from extractor.parser import extract_models

    class Order(BaseModel):
        id: int
        customer_id: int

    assert extract_models([Order])[0]["ownership_field"] == "customer_id"


def test_green_allow_cell_never_says_secret_found(tmp_path) -> None:
    cells = scan(refunds_app(True), REFUND_FACTS, tmp_path)
    owner_read = cells[("GET", "/refunds/{refund_id}", "owner")]
    assert owner_read["status"] == "SAFE" and owner_read["secret_found"] is False


def staff_create_app(fixed: bool) -> FastAPI:
    """POST /employees: only managers should hire (no id in the path)."""
    app, current_user = base_app()
    staff: dict[int, dict] = {}

    class EmployeeIn(BaseModel):
        name: str

    @app.post("/employees")
    def hire(body: EmployeeIn, uid: int = Depends(current_user)):
        if fixed:
            raise HTTPException(status_code=403)
        employee = {"id": len(staff) + 1, "name": body.name}
        staff[employee["id"]] = employee
        return employee

    return app


def test_staff_only_create_is_red_when_a_new_object_comes_back(tmp_path) -> None:
    facts = {
        "app": {"framework": "fastapi", "entry": "app.py"},
        "models": [{"name": "Employee", "fields": ["id", "name"], "ownership_field": None}],
        "routes": [route("/employees", "POST", "Employee", owner_field=None, request_model="EmployeeIn")],
    }
    matrix = infer_intended_matrix_heuristic(facts)
    for cell in matrix:
        cell["intended"] = "ALLOW" if cell["role"] == "admin" else "DENY"
    matrix = validate_intended_matrix(matrix, facts=facts)
    cells = scan(staff_create_app(fixed=False), facts, tmp_path, matrix=matrix)
    assert cells[("POST", "/employees", "other")]["status"] == "BREACH"  # was always grey
    cells = scan(staff_create_app(fixed=True), facts, tmp_path, matrix=matrix)
    assert cells[("POST", "/employees", "other")]["status"] == "SAFE"


def test_cli_checks_the_app_before_asking_the_llm(tmp_path, monkeypatch) -> None:
    """A wrong --url fails before inference, so it costs no LLM tokens."""
    import subprocess
    import sys

    root = Path(__file__).resolve().parent.parent
    proc = subprocess.run(
        [sys.executable, "cli.py", "run", "--repo", ".", "--url", "http://127.0.0.1:59995",
         "--no-live", "--output", str(tmp_path / "out")],
        cwd=root, capture_output=True, text=True, timeout=60,
        env={**__import__("os").environ, "SNITCH_LLM_API_KEY": "would-be-used", "SNITCH_IGNORE_DOTENV": "1"},
    )
    assert proc.returncode == 1 and "Target not reachable" in proc.stderr
    assert "Inference" not in proc.stdout  # never reached the LLM step
    assert not (tmp_path / "out" / "intended_matrix.json").exists()


# --- review round 6: client_id of a company, sign-up without an id, monorepo -----------------
def test_client_id_of_a_company_is_not_an_owner_but_of_a_person_it_is() -> None:
    from extractor.parser import extract_models

    class Client(BaseModel):  # a company
        id: int
        name: str
        vat: str

    class Invoice(BaseModel):
        id: int
        client_id: int
        amount: float

    assert {m["name"]: m["ownership_field"] for m in extract_models([Client, Invoice])}["Invoice"] is None

    class Member(BaseModel):  # looks like a user: has an email
        id: int
        email: str

    class Booking(BaseModel):
        id: int
        member_id: int

    assert {m["name"]: m["ownership_field"] for m in extract_models([Member, Booking])}["Booking"] == "member_id"


def test_static_extractor_and_rules_treat_company_client_id_as_shared(tmp_path) -> None:
    repo = write_repo(tmp_path / "repo", {
        "main.py": """
            from fastapi import FastAPI, Depends, Header
            from pydantic import BaseModel

            app = FastAPI()

            class Client(BaseModel):
                id: int
                name: str
                vat: str

            class Invoice(BaseModel):
                id: int
                client_id: int
                amount: float

            class Order(BaseModel):
                id: int
                customer_id: int
                items: str

            def get_current_user(authorization: str = Header(None)):
                return 1

            @app.get("/invoices/{invoice_id}")
            def read_invoice(invoice_id: int, user=Depends(get_current_user)):
                return {}

            @app.get("/orders/{order_id}")
            def read_order(order_id: int, user=Depends(get_current_user)):
                return {}
        """,
    })
    facts = extract_from_repo(str(repo), output_file=str(tmp_path / "facts.json"))
    owners = {m["name"]: m["ownership_field"] for m in facts["models"]}
    assert owners["Invoice"] is None  # client_id names a company (Client has no email)
    assert owners["Order"] == "customer_id"  # no Customer model: the user under another name
    cells = {(c["object"], c["role"]): c["intended"] for c in infer_intended_matrix_heuristic(facts)}
    assert cells[("Invoice", "other")] == "ALLOW"  # no false red for a colleague
    assert cells[("Order", "other")] == "DENY"


class B2BCreds(BaseModel):
    email: str
    password: str


class InvoiceIn(BaseModel):
    amount: float
    note: str = ""


def b2b_app() -> FastAPI:
    """Everyone who signs up joins company 1. Colleagues share the company's invoices.
    Sign-up answers without an id, like many real apps."""
    app = FastAPI()
    users: dict[str, int] = {}
    tokens: dict[str, str] = {}
    invoices: dict[int, dict] = {}

    def me(authorization: str | None = Header(default=None)) -> str:
        email = tokens.get((authorization or "").removeprefix("Bearer ").strip())
        if email is None:
            raise HTTPException(status_code=401)
        return email

    @app.post("/signup")
    def signup(body: B2BCreds):
        users[body.email + ":" + body.password] = 1  # company 1
        return {"ok": True}  # no id

    @app.post("/login")
    def login(body: B2BCreds):
        if body.email + ":" + body.password not in users:
            raise HTTPException(status_code=401)
        token = secrets.token_hex(8)
        tokens[token] = body.email
        return {"token": token}

    @app.post("/invoices")
    def create(body: InvoiceIn, email: str = Depends(me)):
        invoice = {"id": len(invoices) + 1, "client_id": 1, "amount": body.amount, "note": body.note}
        invoices[invoice["id"]] = invoice
        return invoice

    @app.get("/invoices/{invoice_id}")
    def read(invoice_id: int, email: str = Depends(me)):
        return invoices[invoice_id]  # same company: allowed on purpose

    @app.delete("/invoices/{invoice_id}")
    def remove(invoice_id: int, email: str = Depends(me)):
        raise HTTPException(status_code=403)  # only the finance team may delete

    return app


B2B_FACTS = {
    "app": {"framework": "fastapi", "entry": "app.py"},
    "models": [
        {"name": "Client", "fields": ["id", "name", "vat"], "ownership_field": None},
        {"name": "Invoice", "fields": ["id", "client_id", "amount", "note"], "ownership_field": None},
    ],
    "routes": [
        route("/invoices", "POST", "Invoice", owner_field=None, request_model="InvoiceIn"),
        route("/invoices/{invoice_id}", "GET", "Invoice", owner_field=None),
        route("/invoices/{invoice_id}", "DELETE", "Invoice", owner_field=None),
    ],
}


def test_colleagues_of_one_company_are_not_the_same_account_and_not_red(tmp_path) -> None:
    cells = scan(b2b_app(), B2B_FACTS, tmp_path)  # was: "userA and userB are the same account"
    assert not any(c["breach"] for c in cells.values())
    assert cells[("GET", "/invoices/{invoice_id}", "other")]["status"] == "SAFE"


def test_write_cells_work_when_sign_up_gives_no_id(tmp_path) -> None:
    matrix = infer_intended_matrix_heuristic(B2B_FACTS)
    for cell in matrix:
        if cell["method"] == "DELETE":
            cell["intended"] = "ALLOW" if cell["role"] == "admin" else "DENY"  # finance team only
    cells = scan(b2b_app(), B2B_FACTS, tmp_path, matrix=validate_intended_matrix(matrix, facts=B2B_FACTS))
    delete_other = cells[("DELETE", "/invoices/{invoice_id}", "other")]
    # Was grey: "could not create a throw-away user" (the sign-up answer had no id).
    assert delete_other["status"] == "SAFE" and delete_other["http_status"] == 403


def test_another_service_in_a_monorepo_is_not_scanned(tmp_path, capsys) -> None:
    repo = write_repo(tmp_path / "repo", {
        "app/main.py": """
            from fastapi import FastAPI
            from routers import orders

            app = FastAPI()

            @app.get("/health")
            def health():
                return {}

            app.include_router(orders.router)
        """,
        "routers/__init__.py": "",
        "routers/orders.py": """
            from fastapi import APIRouter
            router = APIRouter(prefix="/orders")

            @router.get("/{order_id}")
            def read_order(order_id: int):
                return {}
        """,
        "billing_service/__init__.py": "",
        "billing_service/main.py": """
            from fastapi import FastAPI
            from billing_service.routers import invoices

            billing = FastAPI()
            billing.include_router(invoices.router)
            for extra in []:
                billing.include_router(extra)  # an include we cannot follow: still not ours
        """,
        "billing_service/routers/__init__.py": "",
        "billing_service/routers/invoices.py": """
            from fastapi import APIRouter
            router = APIRouter(prefix="/invoices")

            @router.get("/{invoice_id}")
            def read_invoice(invoice_id: int):
                return {}
        """,
    })
    facts = extract_from_repo(str(repo), output_file=str(tmp_path / "facts.json"))
    assert set(facts_by_route(facts)) == {("GET", "/health"), ("GET", "/orders/{order_id}")}
    out = capsys.readouterr().out
    assert "belongs to another app (billing_service/main.py)" in out
    assert "include_router(extra)" not in out  # the other app's include is not our warning


@pytest.mark.parametrize("fields,models,owner", [
    (["id", "client_id"], {}, None),  # no Client model: maybe a company, so not an owner
    (["id", "account_id"], {}, None),
    (["id", "client_id"], {"Client": ["id", "email"]}, "client_id"),  # a user-like Client
    (["id", "customer_id"], {}, "customer_id"),  # a shop's customer: the user
    (["id", "patient_id"], {}, "patient_id"),
    (["id", "customer_id"], {"Customer": ["id", "company_name"]}, None),  # a B2B customer company
])
def test_ambiguous_person_fields_without_a_model(fields, models, owner) -> None:
    from extractor.parser import pick_ownership_field

    assert pick_ownership_field(fields, {"Thing": fields, **models}) == owner


# --- review round 7: an empty key turns the LLM off ------------------------------------------
def test_empty_key_in_the_environment_turns_the_llm_off(monkeypatch) -> None:
    import inference.agent as agent
    import reporter.fixer as fixer

    dotenv = {"SNITCH_LLM_API_KEY": "key-from-dotenv", "SNITCH_LLM_MODEL": "m"}
    monkeypatch.setattr(agent, "_read_dotenv", lambda *_a, **_k: dict(dotenv))
    monkeypatch.setattr(fixer, "_read_dotenv", lambda *_a, **_k: dict(dotenv))
    made: list[dict] = []
    monkeypatch.setattr(agent, "OpenAI", lambda **kw: made.append(kw))
    monkeypatch.setattr(fixer, "OpenAI", lambda **kw: made.append(kw))

    # Not set at all: the key from .env is used (that is what .env is for).
    monkeypatch.delenv("SNITCH_LLM_API_KEY", raising=False)
    assert agent._lookup_setting("SNITCH_LLM_API_KEY", "OPENAI_API_KEY", dotenv=dotenv) == "key-from-dotenv"

    # Set to empty: "no LLM", although .env has a key.
    monkeypatch.setenv("SNITCH_LLM_API_KEY", "")
    assert agent._lookup_setting("SNITCH_LLM_API_KEY", "OPENAI_API_KEY", dotenv=dotenv) is None
    cells = agent.infer_intended_matrix(REFUND_FACTS, output_file=None)
    assert cells and made == []  # the rules decided; no LLM client was made
    assert fixer.FixSession(facts=REFUND_FACTS).source_label is None and made == []
    assert fixer._resolve_llm_config()[2] is False  # the fix agent has no LLM either

    # "off" does the same (PowerShell cannot set an empty variable).
    monkeypatch.setenv("SNITCH_LLM_API_KEY", "off")
    assert agent._lookup_setting("SNITCH_LLM_API_KEY", "OPENAI_API_KEY", dotenv=dotenv) is None
    assert fixer._resolve_llm_config()[2] is False
