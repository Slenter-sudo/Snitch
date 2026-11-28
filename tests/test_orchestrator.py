"""Checks the async orchestrator: parallel cells, the 50 limit, reads before writes,
timeouts become UNKNOWN, and the demo app still gives exactly 1 breach."""

import asyncio
import time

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
from provisioner.core import provision
from target_app.main import ADMIN_EMAIL, ADMIN_PASSWORD, app, reset_state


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


def test_bad_limit_is_rejected():
    with pytest.raises(ValueError):
        run_cells_sync([make_cell(0)], lambda c: None, max_concurrency=0)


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
    assert elapsed < 0.9  # 100 x 0.02 s one by one would be 2 s; did not wait for a0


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


def scan_with_engine(tmp_path, max_concurrency):
    """Full run_engine() scan of the demo app (cells built from its facts.json)."""
    reset_state()
    with TestClient(app) as client:
        return run_engine(
            output_file=str(tmp_path / f"results-{max_concurrency}.json"),
            client=client,
            admin_email=ADMIN_EMAIL,
            admin_password=ADMIN_PASSWORD,
            max_concurrency=max_concurrency,
        )


def verdicts(results):
    return [(r["method"], r["route"], r["role"], r["status"]) for r in results]


def test_parallel_engine_gives_same_verdicts_as_one_by_one(tmp_path, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    monkeypatch.chdir(tmp_path)
    one_by_one = scan_with_engine(tmp_path, max_concurrency=1)
    parallel = scan_with_engine(tmp_path, max_concurrency=50)
    assert verdicts(parallel) == verdicts(one_by_one)

    breaches = [(r["route"], r["role"]) for r in parallel if r["breach"]]
    # The planted BOLA (other reads owner's invoice) and BFLA (other makes itself admin).
    assert breaches == [("/invoices/{id}", "other"), ("/users/{user_id}/role", "other")]


def test_fixed_demo_app_gives_no_breach(tmp_path, monkeypatch):
    monkeypatch.setenv("FIXED", "1")
    monkeypatch.chdir(tmp_path)
    assert not any(r["breach"] for r in scan_with_engine(tmp_path, max_concurrency=50))


def test_write_as_other_uses_a_fresh_user(tmp_path, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    monkeypatch.chdir(tmp_path)
    reset_state()
    seen_tokens = []
    real_send = engine_core.send

    def spy_send(token, method, *args, **kwargs):
        if method.upper() == "DELETE":
            seen_tokens.append(getattr(token, "email", None))
        return real_send(token, method, *args, **kwargs)

    monkeypatch.setattr(engine_core, "send", spy_send)
    with TestClient(app) as client:
        run_engine(output_file=str(tmp_path / "r.json"), client=client,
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
