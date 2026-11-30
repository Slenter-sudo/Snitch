"""The B2B demo (demo_apps/b2b) and the company check (engine/core.py _company_scope).

Invoices belong to a company (client_id), not to one person. The code cannot tell "each
user has their own company" from "colleagues share one", so the engine looks at the two
test users' invoices while it scans. These tests pin down when that may change a cell:
  - tighten "any logged-in user may" to DENY only when the app itself keeps companies
    apart (its list shows each company only its own objects, both ways round), never for
    public objects, one page of a longer list, or a list of only the viewer's own objects;
  - for colleagues of one company, a read becomes ALLOW, and a write the app lets through
    is grey (maybe meant, maybe a hole), never red;
  - never for objects with a person owner, even one through a parent (Note via Project).
Uses the built-in rules (no LLM).
"""

import importlib.util
import os
import secrets

import pytest
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from engine.core import run_engine
from extractor.parser import extract_from_repo
from inference.agent import infer_intended_matrix_heuristic, validate_intended_matrix
from reporter.fixer import _compares_company_with_user_id, populate_fixes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
B2B_DIR = os.path.join(ROOT, "demo_apps", "b2b")
HOLES = {("GET", "/invoices/{invoice_id}", "other"), ("DELETE", "/invoices/{invoice_id}", "other")}


@pytest.fixture()
def b2b(monkeypatch):
    for name in ("FIXED", "ONE_COMPANY"):
        monkeypatch.delenv(name, raising=False)
    spec = importlib.util.spec_from_file_location("b2b_demo_app", os.path.join(B2B_DIR, "app.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _scan(app, facts, tmp_path, matrix=None, admin=None):
    with TestClient(app) as client:
        results = run_engine(
            output_file=str(tmp_path / "results.json"), client=client, facts=facts,
            intended_matrix=matrix if matrix is not None else infer_intended_matrix_heuristic(facts),
            **({"admin_email": admin[0], "admin_password": admin[1]} if admin else {}),
        )
    return {(r["method"], r["route"], r["role"]): r for r in results}


def _scan_demo(b2b, tmp_path, matrix_from=infer_intended_matrix_heuristic):
    facts = extract_from_repo(B2B_DIR, output_file=str(tmp_path / "facts.json"))
    b2b.reset_state()
    return _scan(b2b.app, facts, tmp_path, matrix_from(facts), (b2b.SUPPORT_EMAIL, b2b.SUPPORT_PASSWORD))


def _red(cells):
    return {key for key, r in cells.items() if r["breach"]}


# --- the demo app ---------------------------------------------------------------------------
def test_two_companies_both_holes_are_red(b2b, tmp_path, capsys):
    cells = _scan_demo(b2b, tmp_path)
    assert _red(cells) == HOLES
    assert cells[("PUT", "/invoices/{invoice_id}", "other")]["status"] == "SAFE"  # done right
    assert "its list keeps them apart" in capsys.readouterr().out


def test_fixed_app_has_no_red(b2b, tmp_path, monkeypatch):
    monkeypatch.setenv("FIXED", "1")
    cells = _scan_demo(b2b, tmp_path)
    assert _red(cells) == set()
    for key in HOLES:
        assert cells[key]["status"] == "SAFE", key


def test_colleagues_of_one_company_are_never_red(b2b, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ONE_COMPANY", "1")
    assert _red(_scan_demo(b2b, tmp_path)) == set()
    assert "Company check" not in capsys.readouterr().out  # nothing changed: nothing said


def _llm_like(facts):
    """What an LLM may say for B2B: another user must not read, change or delete an invoice."""
    cells = infer_intended_matrix_heuristic(facts)
    for cell in cells:
        if cell["object"] == "Invoice" and "{" in cell["route"] and cell["role"] == "other":
            cell["intended"], cell["reason"] = "DENY", "Another client's user must not touch this invoice."
    return validate_intended_matrix(cells, facts=facts)


def test_colleagues_writes_the_app_allows_are_grey_not_red(b2b, tmp_path, monkeypatch):
    monkeypatch.setenv("ONE_COMPANY", "1")
    cells = _scan_demo(b2b, tmp_path, _llm_like)
    assert _red(cells) == set()
    assert cells[("GET", "/invoices/{invoice_id}", "other")]["status"] == "SAFE"  # colleagues may read
    for method in ("PUT", "DELETE"):
        cell = cells[(method, "/invoices/{invoice_id}", "other")]
        assert cell["status"] == "UNKNOWN" and cell["http_status"] == 200, method
        assert "colleague" in cell["unknown_reason"]


def test_with_the_llm_matrix_two_companies_still_show_both_holes(b2b, tmp_path):
    assert _red(_scan_demo(b2b, tmp_path, _llm_like)) == HOLES


def test_fix_hint_compares_companies_not_the_user_id(b2b, tmp_path):
    cells = _scan_demo(b2b, tmp_path)
    for key in HOLES:
        fix = cells[key]["poc"]["fix"]
        assert "invoice.client_id != user.client_id" in fix or "invoice.client_id != me.client_id" in fix, fix
        assert not _compares_company_with_user_id(fix, "client_id")


def test_llm_fix_that_compares_the_company_with_the_user_id_is_refused():
    assert _compares_company_with_user_id("if invoice.client_id != me.id: raise HTTPException(403)", "client_id")
    assert _compares_company_with_user_id("if me.id != invoice.client_id: raise", "client_id")
    assert not _compares_company_with_user_id("if invoice.client_id != me.client_id: raise", "client_id")


class _FakeLLM:
    """Answers the fix request with a wrong B2B fix first, then a right one."""

    def __init__(self):
        self.answers = ['{"fix": "if invoice.client_id != me.id: raise HTTPException(403)"}',
                        '{"fix": "if invoice.client_id != me.client_id: raise HTTPException(403)"}']
        self.prompts = []
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        self.prompts.append(kwargs["messages"])
        content = self.answers.pop(0)

        class _Msg:
            message = type("M", (), {"content": content})()

        return type("R", (), {"choices": [_Msg()]})()


def test_llm_fix_agent_is_told_the_company_field_and_a_wrong_answer_is_retried():
    result = {"object": "Invoice", "action": "read", "route": "/invoices/{invoice_id}", "method": "GET",
              "role": "other", "intended": "DENY", "status": "BREACH", "breach": True,
              "poc": {"curl": "", "response": "", "fix": ""}}
    llm = _FakeLLM()
    populate_fixes([result], facts=None, client=llm, company_fields={"Invoice": "client_id"})
    assert result["poc"]["fix"] == "if invoice.client_id != me.client_id: raise HTTPException(403)"
    assert "client_id" in llm.prompts[0][0]["content"] and len(llm.prompts) == 2


# --- the company check on other apps --------------------------------------------------------
class Creds(BaseModel):
    email: str
    password: str


def _base_app():
    app = FastAPI()
    users, tokens, company_of = {}, {}, {}

    def me(authorization: str | None = Header(default=None)):
        uid = tokens.get((authorization or "").removeprefix("Bearer ").strip())
        if uid is None:
            raise HTTPException(401)
        return uid

    @app.post("/signup")
    def signup(body: Creds):
        uid = len(users) + 1
        users[body.email + ":" + body.password] = uid
        company_of[uid] = uid + 100  # every user gets their own company
        return {"id": uid}

    @app.post("/login")
    def login(body: Creds):
        uid = users.get(body.email + ":" + body.password)
        if uid is None:
            raise HTTPException(401)
        token = secrets.token_hex(8)
        tokens[token] = uid
        return {"token": token}

    return app, me, company_of


def _route(path, method, obj, request_model=None, owner=None):
    params = [p.strip("{}") for p in path.split("/") if p.startswith("{")]
    return {"route": path, "method": method, "object": obj, "path_params": params,
            "request_model": request_model, "requires_auth": True, "guards": ["me"],
            "ownership_field": owner, "source": "app.py:1"}


class JobIn(BaseModel):
    title: str


def test_public_objects_of_different_companies_are_not_red(tmp_path, capsys):
    """A job board: each user's company posts jobs, and every logged-in user may read them."""
    app, me, company_of = _base_app()
    jobs = {}

    @app.post("/jobs")
    def post_job(body: JobIn, uid: int = Depends(me)):
        job = {"id": len(jobs) + 1, "company_id": company_of[uid], "title": body.title}
        jobs[job["id"]] = job
        return job

    @app.get("/jobs")
    def all_jobs(uid: int = Depends(me)):
        return list(jobs.values())

    @app.get("/jobs/{job_id}")
    def read_job(job_id: int, uid: int = Depends(me)):
        return jobs[job_id]

    facts = {"app": {"framework": "fastapi", "entry": "app.py"},
             "models": [{"name": "Job", "fields": ["id", "company_id", "title"], "ownership_field": None}],
             "routes": [_route("/jobs", "POST", "Job", "JobIn"), _route("/jobs", "GET", "Job"),
                        _route("/jobs/{job_id}", "GET", "Job")]}
    cells = _scan(app, facts, tmp_path)
    assert _red(cells) == set()  # was red: different companies alone proved nothing
    assert cells[("GET", "/jobs/{job_id}", "other")]["status"] == "SAFE"
    assert "nothing shows the app keeps them apart" in capsys.readouterr().out


def _job_board(list_routes):
    """A job board: every user's company posts jobs, and any logged-in user may read any job
    by id. `list_routes` adds the app's lists: {path: function(jobs, uid) -> reply}, where
    each job carries "by" (who posted it; the app never shows it)."""
    app, me, company_of = _base_app()
    jobs = {}

    @app.post("/jobs")
    def post_job(body: JobIn, uid: int = Depends(me)):
        jobs[len(jobs) + 1] = {"id": len(jobs) + 1, "company_id": company_of[uid], "title": body.title, "by": uid}
        return _shown(jobs[len(jobs)])

    for path, make_reply in list_routes.items():
        def handler(uid: int = Depends(me), make_reply=make_reply):
            return make_reply(list(jobs.values()), uid)
        app.add_api_route(path, handler, methods=["GET"])

    @app.get("/jobs/{job_id}")
    def read_job(job_id: int, uid: int = Depends(me)):
        return _shown(jobs[job_id])

    routes = [_route("/jobs", "POST", "Job", "JobIn"), _route("/jobs/{job_id}", "GET", "Job")]
    routes += [_route(path, "GET", "Job") for path in list_routes]
    facts = {"app": {"framework": "fastapi", "entry": "app.py"},
             "models": [{"name": "Job", "fields": ["id", "company_id", "title"], "ownership_field": None}],
             "routes": routes}
    return app, facts


def _shown(job):
    return {k: v for k, v in job.items() if k != "by"}


def _all(jobs, _uid):
    return [_shown(j) for j in jobs]


def _mine(jobs, uid):
    return [_shown(j) for j in jobs if j["by"] == uid]


def test_one_page_of_a_public_list_is_not_a_border_between_companies(tmp_path, capsys):
    """GET /jobs shows one job per page, oldest first: userA sees only the first job, but
    so does userB. The same page for everyone is not "each company sees its own"."""
    app, facts = _job_board({"/jobs": lambda jobs, uid: _all(jobs, uid)[:1]})
    cells = _scan(app, facts, tmp_path)
    assert _red(cells) == set()
    assert cells[("GET", "/jobs/{job_id}", "other")]["status"] == "SAFE"
    assert "nothing shows the app keeps them apart" in capsys.readouterr().out


def test_a_page_that_says_there_are_more_pages_is_not_proof(tmp_path):
    """Each user's own jobs first, one per page, with a total: it looks like a border both
    ways round, but the reply itself says the list goes on."""
    def own_first(jobs, uid):
        page = sorted(jobs, key=lambda j: j["by"] != uid)[:1]
        return {"items": _all(page, uid), "total": len(jobs), "next": "/jobs?page=2"}

    app, facts = _job_board({"/jobs": own_first})
    assert _red(_scan(app, facts, tmp_path)) == set()


def test_only_my_jobs_list_next_to_a_public_one_is_not_a_border(tmp_path):
    """GET /jobs/mine shows each user only their own jobs, GET /jobs shows them all."""
    app, facts = _job_board({"/jobs/mine": _mine, "/jobs": _all})
    assert _red(_scan(app, facts, tmp_path)) == set()


def test_only_my_jobs_list_alone_proves_nothing(tmp_path):
    """Only GET /my/jobs: each user sees only their own jobs, but that is a list of the
    viewer's own objects, not a border between companies, so the rules' guess stays."""
    app, facts = _job_board({"/my/jobs": _mine})
    assert _red(_scan(app, facts, tmp_path)) == set()


def test_personal_lists_and_more_pages_are_recognised():
    from engine.core import _is_personal_list, _more_pages

    assert all(map(_is_personal_list, ["/jobs/mine", "/me/jobs", "/my-jobs", "/users/me/invoices", "/jobs/posted"]))
    assert not any(map(_is_personal_list, ["/jobs", "/invoices", "/company/invoices", "/memos"]))
    assert _more_pages('{"items": [1], "has_more": true}')
    assert _more_pages('{"results": [1], "count": 2}')
    assert not _more_pages('{"items": [1, 2], "total": 2, "next": null}')
    assert not _more_pages('[1, 2]')


class ProjectIn(BaseModel):
    name: str


class NoteIn(BaseModel):
    project_id: int
    text: str


def test_object_owned_through_a_parent_is_not_treated_as_a_company_object(tmp_path):
    """A Note belongs to its Project's owner; team_id is 1 for everyone; GET has a hole."""
    app, me, _ = _base_app()
    projects, notes = {}, {}

    @app.post("/projects")
    def new_project(body: ProjectIn, uid: int = Depends(me)):
        project = {"id": len(projects) + 1, "owner_id": uid, "name": body.name}
        projects[project["id"]] = project
        return project

    @app.post("/notes")
    def new_note(body: NoteIn, uid: int = Depends(me)):
        note = {"id": len(notes) + 1, "project_id": body.project_id, "team_id": 1, "text": body.text}
        notes[note["id"]] = note
        return note

    @app.get("/notes/{note_id}")
    def read_note(note_id: int, uid: int = Depends(me)):
        return notes[note_id]  # hole: no check of the project's owner

    facts = {"app": {"framework": "fastapi", "entry": "app.py"},
             "models": [{"name": "Project", "fields": ["id", "owner_id", "name"], "ownership_field": "owner_id"},
                        {"name": "Note", "fields": ["id", "project_id", "team_id", "text"], "ownership_field": None}],
             "routes": [_route("/projects", "POST", "Project", "ProjectIn", owner="owner_id"),
                        _route("/notes", "POST", "Note", "NoteIn"), _route("/notes/{note_id}", "GET", "Note")]}
    note_read = _scan(app, facts, tmp_path)[("GET", "/notes/{note_id}", "other")]
    assert note_read["status"] == "BREACH"  # was green: "colleagues of team 1"
    assert "parent resource" in note_read["poc"]["fix"]  # not "note.project_id != user.id"
