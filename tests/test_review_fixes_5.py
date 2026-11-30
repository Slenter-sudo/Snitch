"""Fifth review round.

Covers: tenant_id (a SaaS app's company, shared by colleagues) going through the company
check instead of counting as a person owner, route text from the scanned code that must not
run as shell code in the repro scripts, and "only mine" lists that must not pass for a
border between companies.
"""

import os
import secrets
import shutil
import subprocess

import pytest
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from engine.core import run_engine
from extractor.parser import pick_ownership_field
from inference.agent import infer_intended_matrix_heuristic
from reporter.poc import build_repro


class Creds(BaseModel):
    email: str
    password: str


class InvoiceIn(BaseModel):
    amount: float
    note: str


# --- 1. tenant_id ---------------------------------------------------------------------------
def _saas_app(one_tenant: bool, checks_tenant: bool, has_list: bool = True, list_shows_all: bool = False):
    """Invoices carry the caller's tenant_id. one_tenant: every sign-up joins tenant 1
    (the test users are colleagues); else each sign-up gets a tenant of its own."""
    app = FastAPI()
    users, tokens, invoices = {}, {}, {}

    def me(authorization: str | None = Header(default=None)):
        uid = tokens.get((authorization or "").removeprefix("Bearer "))
        if uid is None:
            raise HTTPException(401)
        return users[uid]

    @app.post("/signup")
    def signup(body: Creds):
        uid = len(users) + 1
        users[uid] = {"id": uid, "email": body.email, "tenant_id": 1 if one_tenant else 100 + uid}
        return {"id": uid}

    @app.post("/login")
    def login(body: Creds):
        for user in users.values():
            if user["email"] == body.email:
                token = secrets.token_hex(8)
                tokens[token] = user["id"]
                return {"token": token}
        raise HTTPException(401)

    @app.post("/invoices")
    def create(body: InvoiceIn, user=Depends(me)):
        iid = len(invoices) + 1
        invoices[iid] = {"id": iid, "tenant_id": user["tenant_id"], "amount": body.amount, "note": body.note}
        return invoices[iid]

    if has_list:
        @app.get("/invoices")
        def all_mine(user=Depends(me)):
            return [i for i in invoices.values() if list_shows_all or i["tenant_id"] == user["tenant_id"]]

    @app.get("/invoices/{invoice_id}")
    def read(invoice_id: int, user=Depends(me)):
        invoice = invoices.get(invoice_id)
        if invoice is None or (checks_tenant and invoice["tenant_id"] != user["tenant_id"]):
            raise HTTPException(404)
        return invoice

    models = {"Tenant": ["id", "name"], "User": ["id", "email", "password", "tenant_id"],
              "Invoice": ["id", "tenant_id", "amount", "note"]}

    def route(path, method, request_model=None):
        params = [p.strip("{}") for p in path.split("/") if p.startswith("{")]
        return {"route": path, "method": method, "object": "Invoice", "path_params": params,
                "request_model": request_model, "requires_auth": True, "guards": ["me"],
                "ownership_field": pick_ownership_field(models["Invoice"], models), "source": "app.py:1"}

    routes = [route("/invoices", "POST", "InvoiceIn"), route("/invoices/{invoice_id}", "GET")]
    if has_list:
        routes.insert(1, route("/invoices", "GET"))
    facts = {"app": {"framework": "fastapi", "entry": "app.py"},
             "models": [{"name": n, "fields": f, "ownership_field": pick_ownership_field(f, models)}
                        for n, f in models.items()],
             "routes": routes}
    return app, facts


def _scan(app, facts, tmp_path):
    with TestClient(app) as client:
        results = run_engine(output_file=str(tmp_path / "results.json"), client=client, facts=facts,
                             intended_matrix=infer_intended_matrix_heuristic(facts))
    return {(r["method"], r["route"], r["role"]): r for r in results}


def test_tenant_id_of_a_company_model_is_not_a_person_owner():
    models = {"Tenant": ["id", "name"], "Invoice": ["id", "tenant_id", "note"]}
    assert pick_ownership_field(models["Invoice"], models) is None
    assert pick_ownership_field(["id", "tenant_id"], {}) is None  # no model: maybe a company
    user_like = {"Tenant": ["id", "email", "password"], "Invoice": ["id", "tenant_id"]}
    assert pick_ownership_field(user_like["Invoice"], user_like) == "tenant_id"  # a tenant is a user here


def test_colleagues_of_one_tenant_reading_each_others_invoices_is_not_red(tmp_path):
    cells = _scan(*_saas_app(one_tenant=True, checks_tenant=True), tmp_path)
    assert not [k for k, r in cells.items() if r["status"] == "BREACH"]  # was 3 red cells
    assert cells[("GET", "/invoices/{invoice_id}", "other")]["status"] == "SAFE"


@pytest.mark.parametrize("checks_tenant", [False, True], ids=["hole", "fixed"])
def test_a_missing_tenant_check_between_tenants_is_red(tmp_path, checks_tenant):
    cells = _scan(*_saas_app(one_tenant=False, checks_tenant=checks_tenant), tmp_path)
    other = cells[("GET", "/invoices/{invoice_id}", "other")]
    assert other["status"] == ("SAFE" if checks_tenant else "BREACH")
    assert other["intended"] == "DENY" and "[company check]" in other["reason"]
    assert not [k for k, r in cells.items() if r["status"] == "BREACH" and k != ("GET", "/invoices/{invoice_id}", "other")]


@pytest.mark.parametrize("checks_tenant", [False, True], ids=["hole", "fixed"])
def test_between_tenants_no_list_is_needed(tmp_path, checks_tenant):
    # Tenants are kept apart by definition, so the hole stays red without a list (as it was
    # when tenant_id counted as a person owner).
    cells = _scan(*_saas_app(one_tenant=False, checks_tenant=checks_tenant, has_list=False), tmp_path)
    assert cells[("GET", "/invoices/{invoice_id}", "other")]["status"] == ("SAFE" if checks_tenant else "BREACH")


def test_tenants_whose_list_shows_both_are_shared(tmp_path):
    # The app's own list shows every tenant's invoices to everyone: they are shared on
    # purpose, so reading one by id is not red either.
    cells = _scan(*_saas_app(one_tenant=False, checks_tenant=False, list_shows_all=True), tmp_path)
    assert not [k for k, r in cells.items() if r["status"] == "BREACH"]


# --- 2. route text from the scanned code in the repro scripts --------------------------------
EVIL = "/files/$(touch PWNED)`touch PWNED2`/{file_id}"


def _evil_result():
    url = "http://127.0.0.1:8000/files/$(touch PWNED)`touch PWNED2`/1"
    return {"breach": True, "role": "other", "route": EVIL, "method": "GET", "object": "File", "action": "read",
            "poc": {"curl": f"curl -X GET '{url}' -H 'Authorization: Bearer <other_token>'"}}


def test_route_text_is_quoted_in_the_engines_curl_line():
    from engine.core import _build_curl_cmd
    from reporter.poc import parse_curl

    line = _build_curl_cmd("http://127.0.0.1:8000", "/files/$(touch PWNED)/1", "GET", "other", has_auth=True)
    assert "'http://127.0.0.1:8000/files/$(touch PWNED)/1'" in line
    assert parse_curl(line, "http://127.0.0.1:8000") == ("GET", "/files/$(touch PWNED)/1", None)
    # a plain path still reads back the same
    plain = _build_curl_cmd("http://127.0.0.1:8000", "/invoices/1", "GET", "other", has_auth=True)
    assert parse_curl(plain, "http://127.0.0.1:8000") == ("GET", "/invoices/1", None)


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_route_text_does_not_run_in_the_bash_script(tmp_path):
    repro = build_repro(_evil_result(), "http://127.0.0.1:8000",
                        setup={"route": "/files", "body": {"note": "__JUDGE_SECRET__"}})
    url_line = next(line for line in repro["bash"].splitlines() if "-X GET" in line)
    # Run only the URL part, with curl swapped for echo: nothing in it may execute.
    script = "BASE=http://127.0.0.1:8000; VICTIM_ID=7; TOKEN=t\n" + url_line.replace("curl -s", "echo", 1)
    out = subprocess.run(["bash", "-c", script], cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert not (tmp_path / "PWNED").exists() and not (tmp_path / "PWNED2").exists()
    assert "/files/$(touch PWNED)`touch PWNED2`/7" in out.stdout


@pytest.mark.skipif(shutil.which("powershell") is None and shutil.which("pwsh") is None, reason="needs PowerShell")
def test_route_text_does_not_run_in_the_powershell_script(tmp_path):
    result = _evil_result()
    result["route"] = result["route"].replace("touch PWNED2", "New-Item PWNED2").replace("touch PWNED", "New-Item PWNED")
    url = "http://127.0.0.1:8000" + result["route"].replace("{file_id}", "1")
    result["poc"]["curl"] = f"curl -X GET '{url}' -H 'Authorization: Bearer <other_token>'"
    repro = build_repro(result, "http://127.0.0.1:8000", setup={"route": "/files", "body": {"note": "x"}})
    url_line = next(line for line in repro["powershell"].splitlines() if "-Method Get" in line)
    uri = url_line.split("-Uri ", 1)[1].split(" -Headers", 1)[0]
    script = "$Base = 'http://127.0.0.1:8000'; $Victim = @{ id = 7 }; Write-Output " + uri
    shell = shutil.which("powershell") or shutil.which("pwsh")
    out = subprocess.run([shell, "-NoProfile", "-Command", script], cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert not (tmp_path / "PWNED").exists() and not (tmp_path / "PWNED2").exists()
    assert "/files/$(New-Item PWNED)`New-Item PWNED2`/7" in out.stdout


def test_normal_repro_scripts_are_unchanged_in_shape():
    url = "http://127.0.0.1:8000/invoices/1"
    result = {"breach": True, "role": "other", "route": "/invoices/{id}", "method": "GET", "object": "Invoice",
              "action": "read", "poc": {"curl": f"curl -X GET {url} -H 'Authorization: Bearer <other_token>'"}}
    repro = build_repro(result, "http://127.0.0.1:8000", setup={"route": "/invoices", "body": {"note": "x"}})
    assert 'curl -s -X GET "$BASE/invoices/$VICTIM_ID"' in repro["bash"]
    assert '-Uri "$Base/invoices/$($Victim.id)"' in repro["powershell"]


# --- 3. an "only mine" list next to a read that needs no login -------------------------------
class JobIn(BaseModel):
    title: str


def _public_job_board(read_needs_login: bool):
    """Each user has their own company. GET /jobs (a plain path) lists only the jobs the
    viewer posted; GET /jobs/{job_id} reads any job, without a login unless read_needs_login."""
    app = FastAPI()
    users, tokens, jobs = {}, {}, {}

    def me(authorization: str | None = Header(default=None)):
        uid = tokens.get((authorization or "").removeprefix("Bearer "))
        if uid is None:
            raise HTTPException(401)
        return uid

    @app.post("/signup")
    def signup(body: Creds):
        users[body.email] = len(users) + 1
        return {"id": users[body.email]}

    @app.post("/login")
    def login(body: Creds):
        token = secrets.token_hex(8)
        tokens[token] = users[body.email]
        return {"token": token}

    @app.post("/jobs")
    def post_job(body: JobIn, uid: int = Depends(me)):
        jid = len(jobs) + 1
        jobs[jid] = {"id": jid, "company_id": 100 + uid, "title": body.title, "by": uid}
        return {k: v for k, v in jobs[jid].items() if k != "by"}

    @app.get("/jobs")
    def my_jobs(uid: int = Depends(me)):
        return [{k: v for k, v in j.items() if k != "by"} for j in jobs.values() if j["by"] == uid]

    def read(job_id: int):
        return {k: v for k, v in jobs[job_id].items() if k != "by"}

    if read_needs_login:
        @app.get("/jobs/{job_id}")
        def read_logged_in(job_id: int, uid: int = Depends(me)):
            return read(job_id)
    else:
        app.add_api_route("/jobs/{job_id}", read, methods=["GET"])

    def route(path, method, request_model=None, auth=True):
        params = [p.strip("{}") for p in path.split("/") if p.startswith("{")]
        return {"route": path, "method": method, "object": "Job", "path_params": params,
                "request_model": request_model, "requires_auth": auth, "guards": ["me"] if auth else [],
                "ownership_field": None, "source": "app.py:1"}

    facts = {"app": {"framework": "fastapi", "entry": "app.py"},
             "models": [{"name": "Job", "fields": ["id", "company_id", "title"], "ownership_field": None}],
             "routes": [route("/jobs", "POST", "JobIn"), route("/jobs", "GET"),
                        route("/jobs/{job_id}", "GET", auth=read_needs_login)]}
    return app, facts


def test_a_read_open_to_strangers_without_login_is_not_closed_to_logged_in_ones(tmp_path):
    # Anyone may read a job without logging in, so a logged-in user of another company may
    # too: the company check must not make that red, whatever the "only mine" list shows.
    cells = _scan(*_public_job_board(read_needs_login=False), tmp_path)
    assert cells[("GET", "/jobs/{job_id}", "anon")]["intended"] == "ALLOW"
    assert cells[("GET", "/jobs/{job_id}", "other")]["intended"] == "ALLOW"
    assert not [k for k, r in cells.items() if r["status"] == "BREACH"]


JOB_BOARD_SOURCE = '''
@app.get("/jobs")
def my_jobs(uid: int = Depends(me)):
    return [shown(j) for j in JOBS.values() if j["by"] == uid]
'''
COMPANY_LIST_SOURCE = '''
@app.get("/jobs")
def company_jobs(uid: int = Depends(me)):
    return [shown(j) for j in JOBS.values() if j["company_id"] == company_of(uid)]
'''


def _scan_with_source(app, facts, tmp_path, source):
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    for r in facts["routes"]:
        if r["route"] == "/jobs" and r["method"] == "GET":
            r["source"] = "app.py:3"
    with TestClient(app) as client:
        results = run_engine(output_file=str(tmp_path / "results.json"), client=client, facts=facts,
                             intended_matrix=infer_intended_matrix_heuristic(facts), repo_path=str(tmp_path))
    return {(r["method"], r["route"], r["role"]): r for r in results}


def test_a_plain_list_whose_code_keeps_only_my_posts_is_not_a_border(tmp_path, capsys):
    # GET /jobs (no "my" in the path) shows each user only the jobs they posted; any
    # logged-in user may read any job by id. Without reading the list's code this was red.
    cells = _scan_with_source(*_public_job_board(read_needs_login=True), tmp_path, JOB_BOARD_SOURCE)
    assert not [k for k, r in cells.items() if r["status"] == "BREACH"]
    assert "nothing shows the app keeps them apart" in capsys.readouterr().out


def test_a_plain_list_whose_code_compares_companies_is_still_proof(tmp_path):
    # Same app, but the list's code compares the company: the read by id stays red.
    cells = _scan_with_source(*_public_job_board(read_needs_login=True), tmp_path, COMPANY_LIST_SOURCE)
    assert cells[("GET", "/jobs/{job_id}", "other")]["status"] == "BREACH"


def test_list_code_is_read_word_by_word():
    from engine.core import _list_filters_by_person

    def kind(body):
        facts = {"routes": [{"route": "/x", "method": "GET", "source": "app.py:2"}]}
        import tempfile
        folder = tempfile.mkdtemp()
        with open(os.path.join(folder, "app.py"), "w", encoding="utf-8") as f:
            f.write(f'@app.get("/x")\ndef x(me=Depends(me)):\n    {body}\n')
        return _list_filters_by_person("/x", facts, folder, "client_id")

    assert kind("return db.query(Job).filter(Job.posted_by == me.id).all()")
    assert kind("return db.query(Job).filter_by(created_by=me.id).all()")
    assert not kind("return [i for i in ITEMS if i.client_id == me.client_id]")
    assert not kind("return [i for i in ITEMS if same_company(i, me)]")  # a helper: unknown
    assert not kind("return db.query(Job).order_by(Job.id).all()")
    assert not kind("return [i for i in ITEMS if i.by == me.id and i.org_id == me.org_id]")
