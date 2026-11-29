"""Tests for Card 10: Fix agent (strong LLM, red cells only)."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from engine.core import run_engine
from extractor.parser import extract_from_repo
from inference.agent import infer_intended_matrix_heuristic
from reporter import fixer as fixer_mod
from reporter.fixer import (
    DEFAULT_FIX_MODEL,
    FixError,
    extract_route_code,
    populate_fixes,
    suggest_fix,
    suggest_fix_heuristic,
)
from target_app.main import ADMIN_EMAIL, ADMIN_PASSWORD, app, reset_state

ROOT = Path(__file__).resolve().parent.parent


class _FakeCompletions:
    def __init__(self, responses: str | list[str]) -> None:
        self._responses = [responses] if isinstance(responses, str) else list(responses)
        self.calls: list[dict] = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        idx = min(len(self.calls) - 1, len(self._responses) - 1)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=self._responses[idx]))]
        )


class _FakeLLMClient:
    def __init__(self, responses: str | list[str]) -> None:
        self.completions = _FakeCompletions(responses)
        self.chat = SimpleNamespace(completions=self.completions)


class _FailingCompletions:
    def __init__(self) -> None:
        self.calls = 0

    def create(self, **kwargs):
        self.calls += 1
        raise RuntimeError("API unavailable")


class _FailingLLMClient:
    def __init__(self) -> None:
        self.completions = _FailingCompletions()
        self.chat = SimpleNamespace(completions=self.completions)


def _clear_llm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "OPENAI_API_KEY",
        "SNITCH_LLM_API_KEY",
        "SNITCH_FIX_API_KEY",
        "SNITCH_FIX_MODEL",
        "OPENAI_FIX_MODEL",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(fixer_mod, "_read_dotenv", lambda *a, **k: {})


def _demo_bola_breach() -> dict:
    return {
        "object": "Invoice",
        "action": "read",
        "route": "/invoices/{id}",
        "method": "GET",
        "role": "other",
        "intended": "DENY",
        "status": "BREACH",
        "http_status": 200,
        "secret_found": True,
        "breach": True,
        "poc": {
            "curl": "curl -X GET http://127.0.0.1:8000/invoices/1 -H 'Authorization: Bearer <other_token>'",
            "response": '{"id":1,"owner_id":2,"amount":100.0,"note":"MARKER-abc123"}',
            "fix": "",
        },
    }


def _demo_bfla_breach() -> dict:
    return {
        "object": "User",
        "action": "update_role",
        "route": "/users/{user_id}/role",
        "method": "PUT",
        "role": "other",
        "intended": "DENY",
        "status": "BREACH",
        "http_status": 200,
        "secret_found": False,
        "breach": True,
        "poc": {
            "curl": "curl -X PUT http://127.0.0.1:8000/users/3/role -H 'Authorization: Bearer <other_token>' -d '{\"role\":\"admin\"}'",
            "response": '{"id":3,"email":"other@snitch.test","role":"admin"}',
            "fix": "",
        },
    }


def test_extract_route_code_loads_handler_for_demo_routes(tmp_path: Path) -> None:
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))

    bola_code = extract_route_code(_demo_bola_breach(), facts=facts, repo_path=ROOT)
    assert '@app.get("/invoices/{id}")' in bola_code
    assert "def read_invoice(" in bola_code
    assert "invoice.owner_id != user.id" in bola_code

    bfla_code = extract_route_code(_demo_bfla_breach(), facts=facts, repo_path=ROOT)
    assert '@app.put("/users/{user_id}/role")' in bfla_code
    assert "def update_role(" in bfla_code


def test_fix_only_runs_for_red_cells_and_uses_strong_model_with_route_and_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_llm_env(monkeypatch)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    fake_client = _FakeLLMClient(
        json.dumps(
            {
                "fix": "Add Depends(verify_owner) or check invoice.owner_id != user.id and user.role != 'admin' -> HTTP 403\n"
            }
        )
    )

    safe_cell = {
        **_demo_bola_breach(),
        "role": "owner",
        "intended": "ALLOW",
        "status": "SAFE",
        "breach": False,
        "poc": {"curl": "", "response": "", "fix": ""},
    }
    unknown_cell = {
        **_demo_bola_breach(),
        "role": "admin",
        "intended": "ALLOW",
        "status": "UNKNOWN",
        "http_status": None,
        "breach": False,
        "unknown_reason": "no admin account",
        "poc": {"curl": "", "response": "", "fix": ""},
    }
    red_bola = _demo_bola_breach()

    results = [safe_cell, unknown_cell, red_bola]
    populate_fixes(results, facts=facts, repo_path=ROOT, client=fake_client)

    assert len(fake_client.completions.calls) == 1
    call = fake_client.completions.calls[0]
    assert call["model"] == DEFAULT_FIX_MODEL == "gpt-4o"
    assert call["store"] is False
    assert call["temperature"] == 0
    assert call["response_format"] == {"type": "json_object"}

    payload = json.loads(call["messages"][1]["content"])
    assert "def read_invoice(" in payload["route_code"]
    assert payload["proof"]["curl"] == red_bola["poc"]["curl"]
    assert "MARKER-abc123" in payload["proof"]["response"]

    assert safe_cell["poc"]["fix"] == ""
    assert unknown_cell["poc"]["fix"] == ""
    assert red_bola["poc"]["fix"] != ""
    assert "\n" not in red_bola["poc"]["fix"]
    assert "Depends(verify_owner)" in red_bola["poc"]["fix"]
    assert f"Fix agent: LLM ({DEFAULT_FIX_MODEL})" in capsys.readouterr().out


def test_heuristic_fix_is_accurate_and_single_line_for_demo_bola_and_bfla(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_llm_env(monkeypatch)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))

    bola_fix = suggest_fix_heuristic(_demo_bola_breach(), facts=facts, repo_path=ROOT)
    assert "\n" not in bola_fix
    assert "verify_owner" in bola_fix
    assert "invoice.owner_id != user.id" in bola_fix
    assert "403" in bola_fix

    bfla_fix = suggest_fix_heuristic(_demo_bfla_breach(), facts=facts, repo_path=ROOT)
    assert "\n" not in bfla_fix
    assert "require_admin" in bfla_fix
    assert 'user.role != "admin"' in bfla_fix
    assert "403" in bfla_fix

    safe_fix = suggest_fix({**_demo_bola_breach(), "status": "SAFE", "breach": False})
    assert safe_fix == ""


def test_fix_agent_falls_back_or_raises_on_llm_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_llm_env(monkeypatch)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))

    failing = _FailingLLMClient()
    fallback_fix = suggest_fix(
        _demo_bola_breach(), facts=facts, repo_path=ROOT, client=failing, require_llm=False
    )
    assert failing.completions.calls == 2
    assert "invoice.owner_id != user.id" in fallback_fix
    assert "falling back to heuristic fix" in capsys.readouterr().err

    with pytest.raises(FixError):
        suggest_fix(
            _demo_bola_breach(),
            facts=facts,
            repo_path=ROOT,
            client=_FailingLLMClient(),
            require_llm=True,
        )


def test_run_engine_populates_poc_fix_for_red_cells_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_llm_env(monkeypatch)
    monkeypatch.delenv("FIXED", raising=False)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    matrix = infer_intended_matrix_heuristic(facts)
    results_file = tmp_path / "results.json"

    reset_state()
    with TestClient(app) as client:
        results = run_engine(
            output_file=str(results_file),
            client=client,
            facts=facts,
            intended_matrix=matrix,
            admin_email=ADMIN_EMAIL,
            admin_password=ADMIN_PASSWORD,
        )

    red_cells = [r for r in results if r["breach"]]
    non_red_cells = [r for r in results if not r["breach"]]
    assert len(red_cells) == 3
    assert all(isinstance(r["poc"]["fix"], str) and r["poc"]["fix"].strip() for r in red_cells)
    assert all("\n" not in r["poc"]["fix"] for r in red_cells)
    assert all(r["poc"]["fix"] == "" for r in non_red_cells)

    bola_red = next(r for r in red_cells if r["route"] == "/invoices/{id}")
    assert "invoice.owner_id != user.id" in bola_red["poc"]["fix"]
    assert "verify_owner" in bola_red["poc"]["fix"]

    bfla_red = next(r for r in red_cells if r["route"] == "/users/{user_id}/role")
    assert "require_admin" in bfla_red["poc"]["fix"]

    saved = json.loads(results_file.read_text(encoding="utf-8"))
    assert saved == results
