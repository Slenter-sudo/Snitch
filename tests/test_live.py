"""Live matrix: the engine streams every result, and the live server sends them over /ws."""

import json
import os
import socket
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from websockets.sync.client import connect

from engine.core import run_engine
from engine.live import LiveFeed, LiveServer
from engine.orchestrator import run_cells_sync
from extractor.parser import extract_from_repo
from inference.agent import infer_intended_matrix_heuristic
from target_app.main import ADMIN_EMAIL, ADMIN_PASSWORD, app, reset_state

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def receive(ws, count, timeout=5.0):
    return [json.loads(ws.recv(timeout=timeout)) for _ in range(count)]


# --- the engine sends live events -------------------------------------------------------


def test_engine_streams_plan_every_result_and_done(tmp_path, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    facts = extract_from_repo(ROOT, output_file=str(tmp_path / "facts.json"))
    events = []
    reset_state()
    with TestClient(app) as client:
        results = run_engine(
            output_file=str(tmp_path / "results.json"),
            client=client,
            facts=facts,
            intended_matrix=infer_intended_matrix_heuristic(facts),
            admin_email=ADMIN_EMAIL,
            admin_password=ADMIN_PASSWORD,
            on_event=events.append,
        )

    types = [e["type"] for e in events]
    plan = next(e for e in events if e["type"] == "plan")
    streamed = [e for e in events if e["type"] == "result"]
    assert types.index("plan") < types.index("result") and types[-1] == "done"
    assert len(plan["cells"]) == len(results) == len(streamed)
    assert sorted(e["index"] for e in streamed) == list(range(len(results)))  # each cell once
    for e in streamed:
        assert e["result"] == results[e["index"]]  # the same entry that lands in results.json
        assert plan["cells"][e["index"]]["route"] == e["result"]["route"]
    assert events[-1]["coverage"]["breaches"] == sum(r["breach"] for r in results)


def test_broken_live_listener_never_breaks_the_scan():
    def boom(index, result):
        raise RuntimeError("page gone")

    async def execute(cell):
        return {"status": "SAFE", **cell}

    results = run_cells_sync([{"method": "GET", "route": "/x"}], execute, on_result=boom)
    assert results[0]["status"] == "SAFE"


# --- the feed --------------------------------------------------------------------------


def test_feed_releases_results_at_the_demo_pace_and_tags_the_plan():
    feed = LiveFeed(pace=0.05)
    feed.publish({"type": "plan", "cells": []})
    start = time.perf_counter()
    for i in range(4):
        feed.publish({"type": "result", "index": i, "result": {}})
    feed.wait_until_shown()
    assert time.perf_counter() - start >= 0.15  # 4 results, 0.05 s apart
    events = feed.events_since(0)
    assert events[0] == {"type": "plan", "cells": [], "pace": 0.05}
    assert [e["index"] for e in events[1:]] == [0, 1, 2, 3]


def test_feed_rejects_negative_pace():
    with pytest.raises(ValueError):
        LiveFeed(pace=-1)


# --- the live server -------------------------------------------------------------------


@pytest.fixture()
def live(tmp_path):
    (tmp_path / "results.json").write_text("[]", encoding="utf-8")
    (tmp_path / "facts.json").write_text("{}", encoding="utf-8")
    feed = LiveFeed(pace=0)
    server = LiveServer(feed, output_dir=str(tmp_path), port=free_port())
    server.start()
    yield feed, server
    server.stop()


def test_page_gets_events_live_and_a_late_page_gets_the_history(live):
    feed, server = live
    ws_url = f"ws://127.0.0.1:{server.port}/ws"
    with connect(ws_url) as first:
        assert feed.wait_for_page(timeout=2)
        feed.publish({"type": "plan", "cells": [{"role": "other"}]})
        feed.publish({"type": "result", "index": 0, "result": {"status": "BREACH"}})
        got = receive(first, 2)
        assert [e["type"] for e in got] == ["plan", "result"]

        with connect(ws_url) as late:  # opened after the events: replays them
            assert [e["type"] for e in receive(late, 2)] == ["plan", "result"]
            feed.publish({"type": "done", "coverage": {}})
            assert receive(first, 1)[0]["type"] == "done"
            assert receive(late, 1)[0]["type"] == "done"


def test_server_serves_the_page_and_only_the_result_files(live):
    _, server = live
    base = f"http://127.0.0.1:{server.port}"
    page = httpx.get(f"{base}/viewer/")
    assert "Snitch authorization matrix" in page.text
    assert page.headers["cache-control"] == "no-cache"  # never an old copy of the page
    assert httpx.get(f"{base}/output/results.json").status_code == 200
    assert httpx.get(f"{base}/output/facts.json").status_code == 404  # not on the allow list
    assert httpx.get(f"{base}/output/..%2F.env").status_code == 404
    assert httpx.get(f"{base}/", follow_redirects=False).headers["location"] == "/viewer/?live=1"


def test_busy_port_gives_a_clear_error(live):
    _, server = live
    other = LiveServer(LiveFeed(), output_dir=".", port=server.port)
    with pytest.raises(RuntimeError, match="--live-port"):
        other.start(timeout=3)


def test_fixes_reach_the_live_page_after_the_cells(tmp_path, monkeypatch):
    """Fixes are written after all cells are tested, then sent for the red cells on the page."""
    monkeypatch.delenv("FIXED", raising=False)
    facts = extract_from_repo(ROOT, output_file=str(tmp_path / "facts.json"))
    events = []
    reset_state()
    with TestClient(app) as client:
        results = run_engine(
            output_file=str(tmp_path / "results.json"),
            client=client,
            facts=facts,
            intended_matrix=infer_intended_matrix_heuristic(facts),
            admin_email=ADMIN_EMAIL,
            admin_password=ADMIN_PASSWORD,
            on_event=events.append,
        )

    types = [e["type"] for e in events]
    fixes = [e for e in events if e["type"] == "fix"]
    last_result = max(i for i, t in enumerate(types) if t == "result")
    assert fixes and all(types.index("fix") > last_result for _ in fixes)  # after every cell
    assert types[-1] == "done"
    red = {i for i, r in enumerate(results) if r["breach"]}
    assert {e["index"] for e in fixes} == red  # one fix per red cell, nothing else
    for e in fixes:
        assert e["fix"] == results[e["index"]]["poc"]["fix"]  # same text as in results.json
    assert "Writing fix suggestions for the red cells" in [e.get("text") for e in events]
