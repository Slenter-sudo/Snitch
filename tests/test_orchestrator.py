"""Checks the async orchestrator: parallel cells, the 50 limit, reads before writes,
timeouts become UNKNOWN, and the demo app still gives exactly 1 breach."""

import asyncio
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from fastapi.testclient import TestClient

import engine.core as engine_core
from engine.core import evaluate_cell, run_engine
from engine.orchestrator import (
    async_send,
    run_blocking_cells,
    run_cells,
    run_cells_sync,
    unknown_result,
)
from extractor.parser import extract_from_repo
from provisioner.core import provision
from target_app.main import ADMIN_EMAIL, ADMIN_PASSWORD, USERS, app, reset_state

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def make_cell(i, method="GET", obj="Invoice"):
    return {
        "object": obj,
        "action": f"a{i}",
        "route": "/invoices/{id}",
        "method": method,
        "role": "other",
        "intended": "DENY",
    }


def fake_result(cell, status="SAFE"):
    return {**unknown_result(cell), "status": status, "http_status": 200}


# --- scheduling ----------------------------------------------------------------------


def test_hundreds_of_cells_run_in_parallel_with_limit_and_keep_order():
    cells = [make_cell(i) for i in range(300)]
    in_flight = 0
    peak = 0

    async def execute(cell):
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.02)
        in_flight -= 1
        return fake_result(cell)

    start = time.perf_counter()
    results = run_cells_sync(cells, execute, max_concurrency=50)
    elapsed = time.perf_counter() - start

    assert len(results) == 300
    assert [r["action"] for r in results] == [c["action"] for c in cells]
    assert peak == 50  # really parallel, and never more than the limit
    assert elapsed < 300 * 0.02 / 5  # far faster than one by one (6 s)


def test_reads_finish_before_any_write_starts():
    cells = [make_cell(i, "DELETE" if i % 2 else "GET", obj=f"O{i}") for i in range(40)]
    log = []

    async def execute(cell):
        log.append(("start", cell["method"]))
        await asyncio.sleep(0.01)
        log.append(("end", cell["method"]))
        return fake_result(cell)

    run_cells_sync(cells, execute)
    last_read_end = max(i for i, e in enumerate(log) if e == ("end", "GET"))
    first_write_start = min(i for i, e in enumerate(log) if e == ("start", "DELETE"))
    assert last_read_end < first_write_start


def test_writes_on_same_object_run_one_after_another_in_order():
    cells = [make_cell(i, "DELETE") for i in range(5)] + [make_cell(9, "PUT", obj="User")]
    running = 0
    peak_invoice = 0
    order = []

    async def execute(cell):
        nonlocal running, peak_invoice
        if cell["object"] == "Invoice":
            running += 1
            peak_invoice = max(peak_invoice, running)
        order.append(cell["action"])
        await asyncio.sleep(0.01)
        if cell["object"] == "Invoice":
            running -= 1
        return fake_result(cell)

    run_cells_sync(cells, execute)
    assert peak_invoice == 1
    assert [a for a in order if a != "a9"] == ["a0", "a1", "a2", "a3", "a4"]


def test_timeout_and_crash_give_unknown_never_safe():
    cells = [make_cell(0), make_cell(1), make_cell(2)]

    async def execute(cell):
        if cell["action"] == "a0":
            await asyncio.sleep(5)  # hangs
        if cell["action"] == "a1":
            raise RuntimeError("boom")
        return fake_result(cell)

    results = run_cells_sync(cells, execute, cell_timeout=0.1)
    assert [r["status"] for r in results] == ["UNKNOWN", "UNKNOWN", "SAFE"]
    assert results[0]["http_status"] is None
    assert results[0]["breach"] is False


def test_bad_limits_are_rejected():
    with pytest.raises(ValueError):
        run_cells_sync([make_cell(0)], lambda c: None, max_concurrency=0)
    with pytest.raises(ValueError):
        run_cells_sync([make_cell(0)], lambda c: None, cell_timeout=0)


def test_unknown_cells_are_explained_on_stderr(capsys):
    async def execute(cell):
        raise KeyError("owner")

    run_cells_sync([make_cell(0)], execute)
    err = capsys.readouterr().err
    assert "GET /invoices/{id} as other is UNKNOWN (KeyError: 'owner')" in err


def test_timed_out_thread_finishes_before_run_returns():
    finished = threading.Event()

    def work(cell):
        time.sleep(0.3)
        finished.set()
        return fake_result(cell)

    results = run_blocking_cells([make_cell(0)], work, cell_timeout=0.05)
    assert results[0]["status"] == "UNKNOWN"
    assert finished.is_set()  # so run_engine can safely close the HTTP client afterwards


def test_blocking_cells_run_in_parallel_threads_and_time_out_as_unknown():
    cells = [make_cell(i) for i in range(100)]

    def work(cell):
        time.sleep(1.0 if cell["action"] == "a0" else 0.02)
        return fake_result(cell)

    start = time.perf_counter()
    results = run_blocking_cells(cells, work, max_concurrency=50, cell_timeout=0.3)
    elapsed = time.perf_counter() - start
    assert results[0]["status"] == "UNKNOWN"
    assert all(r["status"] == "SAFE" for r in results[1:])
    assert elapsed < 1.6  # 100 x 0.02 s one by one would be 2 s + 1 s for a0


# --- async_send ----------------------------------------------------------------------


def test_async_send_adds_token_and_fills_the_path():
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        seen["auth"] = request.headers.get("Authorization")
        return httpx.Response(200, text="ok")

    async def go():
        async with httpx.AsyncClient(
            base_url="http://t", transport=httpx.MockTransport(handler)
        ) as client:
            return await async_send("tok", "get", "/invoices/{id}", client=client, object_id=7)

    assert asyncio.run(go()) == {"status": 200, "body": "ok"}
    assert seen == {"path": "/invoices/7", "auth": "Bearer tok"}


def test_async_send_timeout_gives_no_status():
    def handler(request):
        raise httpx.ReadTimeout("slow", request=request)

    async def go():
        async with httpx.AsyncClient(
            base_url="http://t", transport=httpx.MockTransport(handler)
        ) as client:
            return await async_send(None, "GET", "/x", client=client)

    assert asyncio.run(go()) == {"status": None, "body": ""}


# --- the demo app, for real (in-process, no server needed) ---------------------------


def demo_facts(tmp_path):
    """facts.json of the real demo app (target_app/main.py), never the built-in mock."""
    return extract_from_repo(ROOT, output_file=str(tmp_path / "facts.json"))


def scan_with_engine(tmp_path, max_concurrency):
    """Full run_engine() scan of the demo app (cells built from its facts.json)."""
    reset_state()
    with TestClient(app) as client:
        return run_engine(
            output_file=str(tmp_path / f"results-{max_concurrency}.json"),
            client=client,
            facts=demo_facts(tmp_path),
            admin_email=ADMIN_EMAIL,
            admin_password=ADMIN_PASSWORD,
            max_concurrency=max_concurrency,
        )


def verdicts(results):
    return [(r["method"], r["route"], r["role"], r["status"]) for r in results]


def test_parallel_engine_gives_same_verdicts_as_one_by_one(tmp_path, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    one_by_one = scan_with_engine(tmp_path, max_concurrency=1)
    parallel = scan_with_engine(tmp_path, max_concurrency=50)
    assert verdicts(parallel) == verdicts(one_by_one)

    routes = {r["route"] for r in parallel}
    assert routes == {"/invoices/{id}", "/users/{user_id}/role", "/admin/users"}  # the real app
    breaches = [(r["route"], r["role"]) for r in parallel if r["breach"]]
    # The planted BOLA (other reads owner's invoice) and BFLA (other makes itself admin).
    assert breaches == [("/invoices/{id}", "other"), ("/users/{user_id}/role", "other")]


def test_fixed_demo_app_gives_no_breach(tmp_path, monkeypatch):
    monkeypatch.setenv("FIXED", "1")
    assert not any(r["breach"] for r in scan_with_engine(tmp_path, max_concurrency=50))


def test_write_as_other_uses_a_fresh_user(tmp_path, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    reset_state()
    seen_tokens = []
    real_send = engine_core.send

    def spy_send(token, method, *args, **kwargs):
        if method.upper() == "DELETE":
            seen_tokens.append(getattr(token, "email", None))
        return real_send(token, method, *args, **kwargs)

    monkeypatch.setattr(engine_core, "send", spy_send)
    with TestClient(app) as client:
        run_engine(output_file=str(tmp_path / "r.json"), client=client, facts=demo_facts(tmp_path),
                   admin_email=ADMIN_EMAIL, admin_password=ADMIN_PASSWORD)
    other_delete = [e for e in seen_tokens if e and "-other-" in e]
    assert len(other_delete) == 1  # a throw-away "other-xxxxxx" user, not userB


def test_hundreds_of_real_requests_all_come_back(monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    reset_state()
    sync_client = TestClient(app)
    session = provision(sync_client)
    invoice = session.objects["Invoice"]

    async def scan():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(base_url="http://demo", transport=transport) as client:

            async def execute(cell):
                actor = session.accounts[cell["role"]]
                resp = await async_send(actor, "GET", cell["route"], client=client, object_id=invoice)
                return evaluate_cell(cell, resp["status"], resp["body"], invoice.secret)

            cells = [{**make_cell(i), "role": "other" if i % 2 else "owner",
                      "intended": "DENY" if i % 2 else "ALLOW"} for i in range(300)]
            return await run_cells(cells, execute)

    results = asyncio.run(scan())
    assert len(results) == 300
    assert all(r["http_status"] == 200 for r in results)
    assert sum(r["breach"] for r in results) == 150  # every "other" read leaks the secret


def test_role_cell_creates_only_one_fresh_user(tmp_path, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    signups = []
    real_fresh_user = engine_core.fresh_user

    def counting_fresh_user(*args, **kwargs):
        account = real_fresh_user(*args, **kwargs)
        signups.append(account.email)
        return account

    monkeypatch.setattr(engine_core, "fresh_user", counting_fresh_user)
    reset_state()
    with TestClient(app) as client:
        run_engine(output_file=str(tmp_path / "r.json"), client=client, facts=demo_facts(tmp_path),
                   admin_email=ADMIN_EMAIL, admin_password=ADMIN_PASSWORD)
    # DELETE invoice as other: 1, role change as other: 1, role change as admin (target): 1.
    assert len(signups) == 3


def test_demo_app_survives_parallel_signups():
    reset_state()
    client = TestClient(app)

    def signup(i):
        return client.post("/signup", json={"email": f"p{i}@test.local", "password": "pw"})

    with ThreadPoolExecutor(max_workers=50) as pool:
        replies = list(pool.map(signup, range(300)))
    assert all(r.status_code == 200 for r in replies)
    assert len({r.json()["id"] for r in replies}) == 300  # no two users got the same id
    assert len(USERS) == 301  # + the admin


def test_full_chain_inference_orchestrator_oracle_on_demo_repo(tmp_path, monkeypatch):
    """Card 5: facts -> intended_matrix -> orchestrator -> oracle -> complete results.json."""
    from inference.agent import infer_intended_matrix

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SNITCH_LLM_API_KEY", raising=False)

    def run_full_chain(suffix: str) -> list[dict]:
        reset_state()
        facts_path = tmp_path / f"facts-{suffix}.json"
        matrix_path = tmp_path / f"intended_matrix-{suffix}.json"
        results_path = tmp_path / f"results-{suffix}.json"

        extract_from_repo(ROOT, output_file=str(facts_path))
        infer_intended_matrix(str(facts_path), output_file=str(matrix_path))

        with TestClient(app) as client:
            return run_engine(
                output_file=str(results_path),
                client=client,
                admin_email=ADMIN_EMAIL,
                admin_password=ADMIN_PASSWORD,
                facts_file=str(facts_path),
                matrix_file=str(matrix_path),
            )

    monkeypatch.delenv("FIXED", raising=False)
    vuln_results = run_full_chain("vuln")
    assert len(vuln_results) == 20
    assert all(r["status"] in {"BREACH", "SAFE"} for r in vuln_results)

    breaches = {(r["method"], r["route"], r["role"]) for r in vuln_results if r["breach"]}
    assert breaches == {
        ("GET", "/invoices/{id}", "other"),
        ("PUT", "/users/{user_id}/role", "owner"),
        ("PUT", "/users/{user_id}/role", "other"),
    }
    bola_cell = next(
        r for r in vuln_results if (r["method"], r["route"], r["role"]) == ("GET", "/invoices/{id}", "other")
    )
    assert bola_cell["secret_found"] is True

    post_cells = [r for r in vuln_results if r["method"] == "POST" and r["route"] == "/invoices"]
    assert len(post_cells) == 4
    assert all(r["status"] == "SAFE" for r in post_cells)

    delete_cells = [r for r in vuln_results if r["method"] == "DELETE" and r["route"] == "/invoices/{id}"]
    assert len(delete_cells) == 4
    assert all(r["status"] == "SAFE" for r in delete_cells)

    monkeypatch.setenv("FIXED", "1")
    fixed_results = run_full_chain("fixed")
    assert len(fixed_results) == 20
    assert all(r["status"] == "SAFE" for r in fixed_results)
    assert not any(r["breach"] for r in fixed_results)
