"""Honest coverage: every grey cell says why, and every facts.json route is either in the
grid or in the unmapped list (coverage.json)."""

import copy
import json
import os

import pytest
from fastapi.testclient import TestClient

from engine.core import run_engine
from engine.coverage import build_coverage, coverage_line, unknown_reason
from extractor.parser import extract_from_repo
from inference.agent import infer_intended_matrix_heuristic
from target_app.main import ADMIN_EMAIL, ADMIN_PASSWORD, app, reset_state

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def route_keys(facts):
    return {(r["method"].upper(), r["route"]) for r in facts["routes"]}


def scan(tmp_path, facts, admin=True):
    """Like `cli.py run`: facts.json -> intended matrix (no LLM in tests) -> engine."""
    reset_state()
    kwargs = {"admin_email": ADMIN_EMAIL, "admin_password": ADMIN_PASSWORD} if admin else {}
    with TestClient(app) as client:
        results = run_engine(
            output_file=str(tmp_path / "results.json"),
            client=client,
            facts=facts,
            intended_matrix=infer_intended_matrix_heuristic(facts),
            **kwargs,
        )
    coverage = json.loads((tmp_path / "coverage.json").read_text(encoding="utf-8"))
    return results, coverage


@pytest.fixture()
def demo_facts(tmp_path):
    return extract_from_repo(ROOT, output_file=str(tmp_path / "facts.json"))


# --- the "done when" rule ----------------------------------------------------------------


def test_every_facts_route_is_in_grid_or_unmapped(tmp_path, demo_facts, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    results, coverage = scan(tmp_path, demo_facts)

    in_grid = {(r["method"], r["route"]) for r in results}
    unmapped = {(u["method"], u["route"]) for u in coverage["unmapped"]}
    assert in_grid | unmapped == route_keys(demo_facts)
    assert not in_grid & unmapped  # never both
    assert unmapped == {("POST", "/signup"), ("POST", "/login")}
    assert all(u["reason"] for u in coverage["unmapped"])


def test_coverage_counts_match_results(tmp_path, demo_facts, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    results, coverage = scan(tmp_path, demo_facts)
    assert coverage["tested"] == sum(r["status"] in ("SAFE", "BREACH") for r in results)
    assert coverage["breaches"] == sum(r["breach"] for r in results) > 0
    assert coverage["unknown"] == sum(r["status"] == "UNKNOWN" for r in results)
    assert coverage["unmapped_count"] == len(coverage["unmapped"])


# --- every grey cell says why -----------------------------------------------------------


def test_missing_admin_gives_grey_cells_with_reason(tmp_path, demo_facts, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    results, coverage = scan(tmp_path, demo_facts, admin=False)
    grey = [r for r in results if r["status"] == "UNKNOWN"]
    assert grey and {r["role"] for r in grey} == {"admin"}
    assert all("--admin-email" in r["unknown_reason"] for r in grey)
    assert coverage["unknown"] == len(grey)


def test_object_that_cannot_be_created_is_grey_with_reason(tmp_path, demo_facts, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    facts = copy.deepcopy(demo_facts)
    facts["models"].append({"name": "Post", "fields": ["id", "owner_id", "title"],
                            "ownership_field": "owner_id"})
    facts["routes"].append({"route": "/posts/{id}", "method": "GET", "object": "Post",
                            "path_params": ["id"], "requires_auth": True,
                            "ownership_field": "owner_id"})
    results, coverage = scan(tmp_path, facts)
    post_cells = [r for r in results if r["object"] == "Post"]
    assert post_cells
    for cell in post_cells:
        assert cell["status"] == "UNKNOWN"
        assert "no test Post could be created" in cell["unknown_reason"]
    assert ("GET", "/posts/{id}") not in {(u["method"], u["route"]) for u in coverage["unmapped"]}


def test_no_grey_cell_is_left_without_a_reason(tmp_path, demo_facts, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    results, _ = scan(tmp_path, demo_facts, admin=False)
    for r in results:
        assert ("unknown_reason" in r) == (r["status"] == "UNKNOWN")


# --- small pieces -------------------------------------------------------------------------


def test_unknown_reason_wording():
    deny = {"method": "GET", "intended": "DENY"}
    assert unknown_reason(deny, {"http_status": None}) == "no answer from the app"
    assert "crashed (HTTP 500)" in unknown_reason(deny, {"http_status": 500})
    assert "expected access" in unknown_reason({**deny, "intended": "ALLOW"}, {"http_status": 403})
    put = {"method": "PUT", "intended": "DENY"}
    assert "could not be verified" in unknown_reason(put, {"http_status": 200})
    assert "planted secret was not in the answer" in unknown_reason(deny, {"http_status": 200})


def test_build_coverage_lists_each_unmapped_route_once():
    facts = {"routes": [
        {"route": "/login", "method": "POST", "object": None},
        {"route": "/health", "method": "GET", "object": None},
        {"route": "/health", "method": "GET", "object": None},
        {"route": "/items/{id}", "method": "GET", "object": "Item"},
        {"route": "/items/{id}", "method": "PATCH", "object": "Item"},
    ]}
    results = [{"method": "GET", "route": "/items/{id}", "status": "BREACH"}]
    cov = build_coverage(facts, results)
    assert [(u["method"], u["route"]) for u in cov["unmapped"]] == [
        ("POST", "/login"), ("GET", "/health"), ("PATCH", "/items/{id}")
    ]
    reasons = [u["reason"] for u in cov["unmapped"]]
    assert "login" in reasons[0] and "not linked" in reasons[1] and "no cells" in reasons[2]
    assert coverage_line(cov) == "1 tested · 3 unmapped · 1 breaches"


def test_coverage_without_facts_has_empty_unmapped_list():
    cov = build_coverage(None, [{"method": "GET", "route": "/x", "status": "UNKNOWN"}])
    assert cov["unmapped"] == [] and cov["unknown"] == 1
    assert coverage_line(cov) == "0 tested · 0 unmapped · 0 breaches · 1 unknown"


def test_route_with_no_planned_cells_is_listed_as_unmapped(tmp_path, demo_facts, monkeypatch):
    """Without the intended matrix, POST /invoices gets no cells: it must not vanish."""
    monkeypatch.delenv("FIXED", raising=False)
    reset_state()
    with TestClient(app) as client:
        results = run_engine(output_file=str(tmp_path / "results.json"), client=client,
                             facts=demo_facts, admin_email=ADMIN_EMAIL, admin_password=ADMIN_PASSWORD)
    coverage = json.loads((tmp_path / "coverage.json").read_text(encoding="utf-8"))
    unmapped = {(u["method"], u["route"]): u["reason"] for u in coverage["unmapped"]}
    assert unmapped[("POST", "/invoices")] == "no cells were planned for this route"
    in_grid = {(r["method"], r["route"]) for r in results}
    assert in_grid | set(unmapped) == route_keys(demo_facts)


def test_failed_throwaway_user_is_explained(tmp_path, demo_facts, monkeypatch):
    """If the app stops creating users mid-scan, the grey cells say so (not "no answer")."""
    import engine.core as engine_core

    monkeypatch.delenv("FIXED", raising=False)
    monkeypatch.setattr(engine_core, "_create_isolated_user", lambda *a, **k: None)
    results, _ = scan(tmp_path, demo_facts)
    by_key = {(r["method"], r["route"], r["role"]): r for r in results}

    for role in ("owner", "other", "admin"):
        cell = by_key[("PUT", "/users/{user_id}/role", role)]
        assert cell["status"] == "UNKNOWN"
        assert cell["unknown_reason"] == "could not create a throw-away user for this role change"
    delete_other = by_key[("DELETE", "/invoices/{id}", "other")]
    assert delete_other["unknown_reason"] == "could not create a throw-away user for this write"
