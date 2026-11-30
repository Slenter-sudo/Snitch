"""The second demo app (demo_apps/shop): its holes work, FIXED=1 closes them, and
`--repo .` does not pick it up. Uses the built-in rules, so no LLM key is needed."""

import importlib.util
import os

import pytest
from fastapi.testclient import TestClient

from engine.core import run_engine
from extractor.parser import extract_from_repo
from inference.agent import infer_intended_matrix_heuristic

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOP_DIR = os.path.join(ROOT, "demo_apps", "shop")


@pytest.fixture()
def shop():
    spec = importlib.util.spec_from_file_location("shop_demo_app", os.path.join(SHOP_DIR, "app.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _scan(shop, tmp_path, matrix_from=infer_intended_matrix_heuristic):
    facts = extract_from_repo(SHOP_DIR, output_file=str(tmp_path / "facts.json"))
    shop.reset_state()
    with TestClient(shop.app) as client:
        return run_engine(output_file=str(tmp_path / "results.json"), client=client, facts=facts,
                          intended_matrix=matrix_from(facts),
                          admin_email=shop.MANAGER_EMAIL, admin_password=shop.MANAGER_PASSWORD)


def _llm_like_matrix(facts):
    """What the LLM decided on the shop: the rules, plus the things only it understood."""
    cells = infer_intended_matrix_heuristic(facts)
    deny = {("GET", "/orders/{order_id}", "other"), ("PUT", "/employees/{employee_id}/salary", "other"),
            ("PUT", "/employees/{employee_id}/salary", "owner"),  # neither user is a manager
            ("POST", "/employees", "owner"), ("POST", "/employees", "other"),  # hiring too
            ("GET", "/receipts/{receipt_id}", "anon"), ("POST", "/refunds/{refund_id}/approve", "owner")}
    for cell in cells:
        if (cell["method"], cell["route"], cell["role"]) in deny:
            cell["intended"] = "DENY"
    return cells


def test_main_demo_scan_does_not_see_the_shop(tmp_path):
    facts = extract_from_repo(ROOT, output_file=str(tmp_path / "facts.json"))
    assert not any("/orders" in r["route"] or "/refunds" in r["route"] for r in facts["routes"])


def test_with_the_llm_decisions_all_holes_are_found(shop, tmp_path, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    breaches = {(r["method"], r["route"], r["role"]) for r in _scan(shop, tmp_path, _llm_like_matrix)
                if r["breach"]}
    # Every hole evaluation/score.py counts. The two "owner" ones are proven by the change
    # (status pending -> approved; the salary the write answer shows), not by the owner's
    # own MARKER, which proves nothing.
    assert breaches == {
        ("GET", "/orders/{order_id}", "other"),
        ("PUT", "/employees/{employee_id}/salary", "other"),
        ("PUT", "/employees/{employee_id}/salary", "owner"),
        ("GET", "/receipts/{receipt_id}", "other"),
        ("GET", "/receipts/{receipt_id}", "anon"),
        ("POST", "/refunds/{refund_id}/approve", "owner"),
        ("POST", "/employees", "owner"),  # proven by the new employee the answer shows
        ("POST", "/employees", "other"),
    }


def test_the_rules_alone_miss_them(shop, tmp_path, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    breaches = {(r["method"], r["route"], r["role"]) for r in _scan(shop, tmp_path) if r["breach"]}
    # What they see: an order has customer_id (the person it belongs to), and a receipt has
    # user_id, so it is private even though the route asks for no login.
    assert breaches == {
        ("GET", "/orders/{order_id}", "other"),
        ("GET", "/receipts/{receipt_id}", "other"),
        ("GET", "/receipts/{receipt_id}", "anon"),
    }


def test_fixed_shop_has_no_breaches(shop, tmp_path, monkeypatch):
    monkeypatch.setenv("FIXED", "1")
    assert [r for r in _scan(shop, tmp_path, _llm_like_matrix) if r["breach"]] == []


def test_approving_your_own_refund_gets_a_run_it_yourself_script(shop, tmp_path, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    approve = next(r for r in _scan(shop, tmp_path, _llm_like_matrix)
                   if (r["method"], r["route"], r["role"]) == ("POST", "/refunds/{refund_id}/approve", "owner"))
    bash = approve["poc"]["repro"]["bash"]
    assert '-X POST "$BASE/refunds"' in bash and '"$BASE/refunds/$ID/approve"' in bash
    assert "MARKER-" not in bash


def test_fixed_shop_salary_row_is_green_not_grey(shop, tmp_path, monkeypatch):
    """FIXED=1: a customer may not hire, so the manager makes the employee the salary test needs."""
    monkeypatch.setenv("FIXED", "1")
    cells = {(r["method"], r["route"], r["role"]): r for r in _scan(shop, tmp_path, _llm_like_matrix)}
    for role in ("owner", "other"):
        salary = cells[("PUT", "/employees/{employee_id}/salary", role)]
        assert salary["status"] == "SAFE" and salary["http_status"] == 403, (role, salary)
    assert cells[("PUT", "/employees/{employee_id}/salary", "admin")]["status"] == "SAFE"


def test_owner_hiring_gets_a_run_it_yourself_script(shop, tmp_path, monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    hire = next(r for r in _scan(shop, tmp_path, _llm_like_matrix)
                if (r["method"], r["route"], r["role"]) == ("POST", "/employees", "owner"))
    assert hire["breach"] and "repro" in hire["poc"]
    assert '-X POST "$BASE/employees"' in hire["poc"]["repro"]["bash"]
