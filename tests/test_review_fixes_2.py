"""Second review round: writes on shared objects, oracle statuses, list leaks, live page origin,
action names, owner/other on create routes, fix hints, --matrix."""

import json
import secrets
import subprocess
import sys
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from engine.core import run_engine
from engine.live import _is_local_page
from inference.agent import derive_action_name, validate_intended_matrix
from oracle.verdict import get_verdict
from reporter.fixer import _request_llm_fix, suggest_fix_heuristic

ROOT = Path(__file__).resolve().parent.parent


class Creds(BaseModel):
    email: str
    password: str


class NoteIn(BaseModel):
    note: str


def build_app() -> FastAPI:
    """Notes: GET is owner-only (done right); DELETE and PUT have no owner check; the list
    GET /notes shows everyone's notes."""
    app = FastAPI()
    users: dict[int, str] = {}
    tokens: dict[str, int] = {}
    notes: dict[int, dict] = {}

    def me(authorization: str | None) -> int:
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

    @app.post("/notes")
    def create(body: NoteIn, authorization: str | None = Header(default=None)):
        nid = len(notes) + 1
        notes[nid] = {"id": nid, "owner_id": me(authorization), "note": body.note}
        return notes[nid]

    @app.get("/notes")
    def list_all(authorization: str | None = Header(default=None)):
        me(authorization)
        return list(notes.values())  # leak: everyone's notes

    @app.get("/notes/{id}")
    def read(id: int, authorization: str | None = Header(default=None)):
        uid = me(authorization)
        if id not in notes:
            raise HTTPException(status_code=404)
        if notes[id]["owner_id"] != uid:
            raise HTTPException(status_code=403)
        return notes[id]

    @app.put("/notes/{id}")
    def update(id: int, body: NoteIn, authorization: str | None = Header(default=None)):
        me(authorization)
        if id not in notes:
            raise HTTPException(status_code=404)
        notes[id]["note"] = body.note  # hole: no owner check
        return {"ok": True}

    @app.delete("/notes/{id}")
    def delete(id: int, authorization: str | None = Header(default=None)):
        me(authorization)
        if notes.pop(id, None) is None:
            raise HTTPException(status_code=404)
        return {"deleted": id}  # hole: no owner check

    app.state.notes = notes
    return app


FACTS = {
    "app": {"framework": "fastapi"},
    "models": [{"name": "Note", "fields": ["id", "owner_id", "note"], "ownership_field": "owner_id"}],
    "routes": [
        {"route": "/notes", "method": "POST", "object": "Note", "path_params": [],
         "request_model": "NoteIn", "requires_auth": True, "guards": [], "ownership_field": "owner_id"},
    ],
}


def cell(action, route, method, role, intended):
    return {"object": "Note", "action": action, "route": route, "method": method, "role": role,
            "intended": intended, "reason": "test", "confidence": 0.9}


# The owner writes first, then the delete, then the other user's PUT: before the fix the owner's
# PUT overwrote the MARKER and the delete removed the shared note, so the PUT hole looked fine.
MATRIX = [
    cell("list", "/notes", "GET", "other", "ALLOW"),
    cell("read", "/notes/{id}", "GET", "other", "DENY"),
    cell("update", "/notes/{id}", "PUT", "owner", "ALLOW"),
    cell("delete", "/notes/{id}", "DELETE", "other", "DENY"),
    cell("update", "/notes/{id}", "PUT", "other", "DENY"),
]


def scan(tmp_path):
    app = build_app()
    with TestClient(app) as client:
        results = run_engine(output_file=str(tmp_path / "results.json"), client=client,
                             facts=FACTS, intended_matrix=MATRIX)
        return {(r["method"], r["route"], r["role"]): r for r in results}, app.state.notes


def test_delete_and_overwrite_do_not_hide_the_put_hole(tmp_path):
    by_cell, _ = scan(tmp_path)
    assert by_cell[("DELETE", "/notes/{id}", "other")]["status"] == "BREACH"
    assert by_cell[("PUT", "/notes/{id}", "other")]["status"] == "BREACH"
    assert by_cell[("GET", "/notes/{id}", "other")]["status"] == "SAFE"


def test_delete_repro_points_at_an_object_that_still_exists(tmp_path):
    by_cell, notes = scan(tmp_path)
    curl = by_cell[("DELETE", "/notes/{id}", "other")]["poc"]["curl"]
    note_id = int(curl.split("/notes/")[1].split()[0])
    assert note_id in notes and "MARKER-" in notes[note_id]["note"]


def test_shared_planted_note_survives_the_scan(tmp_path):
    _, notes = scan(tmp_path)
    assert "MARKER-" in notes[1]["note"]  # the owner's first planted note, used by read cells


def test_list_that_shows_another_users_private_object_is_a_breach(tmp_path):
    by_cell, _ = scan(tmp_path)
    listed = by_cell[("GET", "/notes", "other")]
    assert listed["status"] == "BREACH" and listed["secret_found"]


def test_oracle_counts_only_401_403_404_as_refused():
    for code in (401, 403, 404):
        assert get_verdict(code, "", "MARKER-1") == "SAFE"
    for code in (400, 405, 409, 422, 429, 302, 500):
        assert get_verdict(code, "", "MARKER-1") == "UNKNOWN"
    assert get_verdict(429, "MARKER-1", "MARKER-1") == "BREACH"  # a leak is a leak


def test_oracle_allow_cell_with_foreign_secret_is_a_breach():
    assert get_verdict(200, "[MARKER-2]", "", intended="ALLOW", leak_secret="MARKER-2") == "BREACH"
    assert get_verdict(200, "[MARKER-1]", "", intended="ALLOW", leak_secret="MARKER-2") == "SAFE"


def test_live_page_only_accepts_its_own_origin():
    assert _is_local_page("127.0.0.1:8765", "http://127.0.0.1:8765")
    assert _is_local_page("127.0.0.1:8765", None)  # a script, not a browser
    assert not _is_local_page("127.0.0.1:8765", "https://evil.example")
    assert not _is_local_page("127.0.0.1:8765", "http://localhost:8765")  # different origin
    assert not _is_local_page("evil.example:8765", None)  # DNS rebinding
    assert not _is_local_page(None, None)


def test_post_on_an_object_is_named_after_its_action():
    assert derive_action_name({"method": "POST", "route": "/refunds/{refund_id}/approve",
                               "path_params": ["refund_id"]}) == "approve"
    assert derive_action_name({"method": "POST", "route": "/refunds", "path_params": []}) == "create"


def test_owner_and_other_get_the_same_answer_on_create_routes():
    facts = {
        "models": [{"name": "Refund", "fields": ["id", "user_id", "reason"], "ownership_field": "user_id"}],
        "routes": [{"route": "/refunds", "method": "POST", "object": "Refund", "path_params": [],
                    "request_model": "RefundIn", "requires_auth": True, "guards": ["current_account"],
                    "ownership_field": "user_id"}],
    }
    cells = [
        {"object": "Refund", "action": "create", "route": "/refunds", "method": "POST", "role": role,
         "intended": intended, "reason": "llm", "confidence": 0.9}
        for role, intended in (("owner", "ALLOW"), ("other", "DENY"), ("admin", "ALLOW"), ("anon", "DENY"))
    ]
    other = next(c for c in validate_intended_matrix(cells, facts=facts) if c["role"] == "other")
    assert other["intended"] == "ALLOW"


def test_heuristic_fix_for_owner_cell_asks_for_a_staff_role():
    result = {"object": "Refund", "action": "approve", "route": "/refunds/{refund_id}/approve",
              "method": "POST", "role": "owner", "intended": "DENY", "status": "BREACH", "breach": True}
    facts = {"models": [{"name": "Refund", "fields": ["id", "user_id"], "ownership_field": "user_id"}],
             "routes": []}
    fix = suggest_fix_heuristic(result, facts=facts)
    assert "role" in fix and "admin" in fix.lower()
    assert "user_id !=" not in fix


def test_fix_llm_is_told_the_app_is_python():
    seen = {}

    class Fake:
        class chat:
            class completions:
                @staticmethod
                def create(**kwargs):
                    seen["system"] = kwargs["messages"][0]["content"]
                    msg = type("M", (), {"content": json.dumps({"fix": "check owner"})})
                    return type("R", (), {"choices": [type("C", (), {"message": msg})]})

    _request_llm_fix(client=Fake, model="m", result={"route": "/x", "breach": True},
                     route_code="", facts={"app": {"framework": "fastapi"}})
    assert "Python (FastAPI)" in seen["system"]


def test_unreachable_hint_does_not_name_the_demo_for_other_repos(tmp_path):
    from engine.core import _open_target_session
    from provisioner.core import ProvisionError

    try:
        _open_target_session("http://127.0.0.1:59998", repo_path=str(tmp_path))
    except ProvisionError as exc:
        assert "target_app" not in str(exc) and "start the app there first" in str(exc)
    else:
        raise AssertionError("expected ProvisionError")


def test_cli_matrix_flag_uses_the_saved_matrix(tmp_path):
    out = tmp_path / "out"
    proc = subprocess.run(
        [sys.executable, "cli.py", "run", "--repo", ".", "--url", "http://127.0.0.1:59997",
         "--no-live", "--output", str(out), "--matrix", str(tmp_path / "missing.json")],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 1 and "missing.json" in proc.stderr  # a clean error, no traceback
    assert "Traceback" not in proc.stderr


def test_owner_reading_their_own_object_is_never_deny():
    facts = {
        "models": [{"name": "Order", "fields": ["id", "customer_id"], "ownership_field": "customer_id"}],
        "routes": [{"route": "/orders/{order_id}", "method": "GET", "object": "Order",
                    "path_params": ["order_id"], "request_model": None, "requires_auth": True,
                    "guards": ["current_account"], "ownership_field": "customer_id"}],
    }
    cells = [
        {"object": "Order", "action": "read", "route": "/orders/{order_id}", "method": "GET", "role": role,
         "intended": intended, "reason": "llm", "confidence": 0.9}
        for role, intended in (("owner", "DENY"), ("other", "DENY"), ("admin", "ALLOW"), ("anon", "DENY"))
    ]
    owner = next(c for c in validate_intended_matrix(cells, facts=facts) if c["role"] == "owner")
    assert owner["intended"] == "ALLOW"


def test_owner_read_rule_also_covers_unknown_person_fields_like_customer_id():
    facts = {
        "models": [{"name": "Order", "fields": ["id", "customer_id", "items"], "ownership_field": None}],
        "routes": [{"route": "/orders/{order_id}", "method": "GET", "object": "Order",
                    "path_params": ["order_id"], "request_model": None, "requires_auth": True,
                    "guards": ["current_account"], "ownership_field": None}],
    }
    cells = [
        {"object": "Order", "action": "read", "route": "/orders/{order_id}", "method": "GET", "role": role,
         "intended": intended, "reason": "llm", "confidence": 0.9}
        for role, intended in (("owner", "DENY"), ("other", "DENY"), ("admin", "ALLOW"), ("anon", "DENY"))
    ]
    owner = next(c for c in validate_intended_matrix(cells, facts=facts) if c["role"] == "owner")
    assert owner["intended"] == "ALLOW"
