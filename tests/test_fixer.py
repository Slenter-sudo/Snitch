"""Tests for Card 10: Fix agent (strong LLM, red cells only)."""

import json
import subprocess
import sys
import time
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
        "OPENAI_MODEL",
        "OPENAI_BASE_URL",
        "SNITCH_LLM_API_KEY",
        "SNITCH_LLM_MODEL",
        "SNITCH_LLM_BASE_URL",
        "SNITCH_FIX_API_KEY",
        "SNITCH_FIX_MODEL",
        "OPENAI_FIX_MODEL",
        "SNITCH_FIX_BASE_URL",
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


def test_import_reporter_alone_has_no_circular_import() -> None:
    proc = subprocess.run(
        [sys.executable, "-c", "import reporter; print(reporter.populate_fixes.__name__)"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "populate_fixes"


def test_extract_route_code_loads_handler_for_demo_routes(tmp_path: Path) -> None:
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))

    bola_code = extract_route_code(_demo_bola_breach(), facts=facts, repo_path=ROOT)
    assert '@app.get("/invoices/{id}")' in bola_code
    assert "def read_invoice(" in bola_code
    assert "invoice.owner_id != user.id" in bola_code

    bfla_code = extract_route_code(_demo_bfla_breach(), facts=facts, repo_path=ROOT)
    assert '@app.put("/users/{user_id}/role")' in bfla_code
    assert "def update_role(" in bfla_code


def test_fix_only_runs_for_red_cells_and_uses_configured_model_with_route_and_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_llm_env(monkeypatch)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    fake_client = _FakeLLMClient(
        json.dumps(
            {
                "fix": "e.g. check invoice.owner_id != user.id and user.role != 'admin' -> HTTP 403\n"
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
    assert "invoice.owner_id != user.id" in red_bola["poc"]["fix"]
    assert f"Fix agent: LLM ({DEFAULT_FIX_MODEL})" in capsys.readouterr().out


def test_fix_uses_snitch_llm_model_from_env_when_snitch_fix_model_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("SNITCH_LLM_MODEL", "openai/gpt-oss-120b")
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    fake_client = _FakeLLMClient(
        '```json\n{"fix": "Check if invoice.owner_id != user.id and return HTTP 403"}\n```'
    )

    results = [_demo_bola_breach()]
    populate_fixes(results, facts=facts, repo_path=ROOT, client=fake_client)

    assert fake_client.completions.calls[0]["model"] == "openai/gpt-oss-120b"
    assert results[0]["poc"]["fix"] == "Check if invoice.owner_id != user.id and return HTTP 403"
    assert "Fix agent: LLM (openai/gpt-oss-120b)" in capsys.readouterr().out


def test_heuristic_fix_is_accurate_and_single_line_for_demo_bola_and_bfla(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_llm_env(monkeypatch)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))

    bola_fix = suggest_fix_heuristic(_demo_bola_breach(), facts=facts, repo_path=ROOT)
    assert "\n" not in bola_fix
    assert "verify_owner" not in bola_fix
    assert "e.g." in bola_fix
    assert "invoice.owner_id != user.id" in bola_fix
    assert "403" in bola_fix

    bfla_fix = suggest_fix_heuristic(_demo_bfla_breach(), facts=facts, repo_path=ROOT)
    assert "\n" not in bfla_fix
    assert "require_admin" in bfla_fix
    assert 'user.role != "admin"' in bfla_fix
    assert "403" in bfla_fix

    safe_fix = suggest_fix({**_demo_bola_breach(), "status": "SAFE", "breach": False})
    assert safe_fix == ""


def test_fix_agent_falls_back_honestly_and_stops_retrying_after_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_llm_env(monkeypatch)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))

    failing = _FailingLLMClient()
    results = [_demo_bola_breach(), _demo_bfla_breach()]
    populate_fixes(results, facts=facts, repo_path=ROOT, client=failing, require_llm=False)

    # Failed on the first red route after 2 attempts, then skipped LLM on the second route.
    assert failing.completions.calls == 2
    assert "invoice.owner_id != user.id" in results[0]["poc"]["fix"]
    assert "require_admin" in results[1]["poc"]["fix"]

    captured = capsys.readouterr()
    assert "falling back to heuristic fix" in captured.err
    assert "Fix agent: heuristic fallback" in captured.out
    assert "Fix agent: LLM (" not in captured.out

    with pytest.raises(FixError):
        suggest_fix(
            _demo_bola_breach(),
            facts=facts,
            repo_path=ROOT,
            client=_FailingLLMClient(),
            require_llm=True,
        )


def test_slow_fix_llm_never_causes_cell_timeout_or_false_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_llm_env(monkeypatch)
    monkeypatch.delenv("FIXED", raising=False)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    matrix = infer_intended_matrix_heuristic(facts)
    results_file = tmp_path / "results.json"

    def slow_populate(results, **kwargs):
        time.sleep(0.3)
        for item in results:
            if item.get("breach"):
                item["poc"]["fix"] = 'e.g. check invoice.owner_id != user.id -> 403'
        return results

    monkeypatch.setattr("engine.core.populate_fixes", slow_populate)

    reset_state()
    with TestClient(app) as client:
        results = run_engine(
            output_file=str(results_file),
            client=client,
            facts=facts,
            intended_matrix=matrix,
            admin_email=ADMIN_EMAIL,
            admin_password=ADMIN_PASSWORD,
            cell_timeout=0.1,
        )

    red_cells = [r for r in results if r["breach"]]
    assert len(red_cells) == 3
    assert all(r["status"] == "BREACH" for r in red_cells)
    assert all(r["poc"]["fix"] for r in red_cells)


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
    assert "verify_owner" not in bola_red["poc"]["fix"]

    bfla_red = next(r for r in red_cells if r["route"] == "/users/{user_id}/role")
    assert "require_admin" in bfla_red["poc"]["fix"]

    saved = json.loads(results_file.read_text(encoding="utf-8"))
    assert saved == results


def test_openai_clients_are_configured_with_timeout_20_and_zero_max_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from inference import agent as inference_agent

    _clear_llm_env(monkeypatch)
    monkeypatch.setattr(inference_agent, "_read_dotenv", lambda *a, **k: {})
    monkeypatch.setenv("SNITCH_LLM_API_KEY", "test-key")
    monkeypatch.setenv("SNITCH_LLM_BASE_URL", "https://api.groq.com/openai/v1")
    monkeypatch.setenv("SNITCH_LLM_MODEL", "openai/gpt-oss-120b")

    recorded_kwargs: list[dict] = []

    class _StubOpenAI:
        def __init__(self, **kwargs):
            recorded_kwargs.append(kwargs)
            self.chat = SimpleNamespace(
                completions=_FakeCompletions(
                    json.dumps({"fix": "Check invoice.owner_id != user.id -> 403"})
                )
            )

    monkeypatch.setattr(fixer_mod, "OpenAI", _StubOpenAI)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    fix = suggest_fix(_demo_bola_breach(), facts=facts, repo_path=ROOT)
    assert fix == "Check invoice.owner_id != user.id -> 403"
    assert len(recorded_kwargs) == 1
    assert recorded_kwargs[0]["timeout"] == 20
    assert recorded_kwargs[0]["max_retries"] == 0
    assert recorded_kwargs[0]["base_url"] == "https://api.groq.com/openai/v1"

    recorded_kwargs.clear()
    baseline_cells = infer_intended_matrix_heuristic(facts)

    class _InferenceStubOpenAI:
        def __init__(self, **kwargs):
            recorded_kwargs.append(kwargs)
            self.chat = SimpleNamespace(
                completions=_FakeCompletions(json.dumps({"cells": baseline_cells}))
            )

    monkeypatch.setattr(inference_agent, "OpenAI", _InferenceStubOpenAI)
    cells = inference_agent.infer_intended_matrix(facts, output_file=None)
    assert len(cells) == 20
    assert len(recorded_kwargs) == 1
    assert recorded_kwargs[0]["timeout"] == 20
    assert recorded_kwargs[0]["max_retries"] == 0
    assert recorded_kwargs[0]["base_url"] == "https://api.groq.com/openai/v1"


class _RateLimitedOnce:
    """Answers 429 "try again in 150ms" first, then a real fix (like Groq on the free plan)."""

    def __init__(self) -> None:
        self.calls = 0
        self.chat = SimpleNamespace(completions=self)

    def create(self, **kwargs):
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("Error code: 429 - Rate limit reached ... Please try again in 150ms.")
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(
            content=json.dumps({"fix": "Check invoice.owner_id != user.id -> 403"})))])


def test_fix_agent_waits_on_429_instead_of_falling_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import inference.agent as agent

    _clear_llm_env(monkeypatch)
    waits: list[float] = []
    monkeypatch.setattr(agent, "_sleep", waits.append)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    llm = _RateLimitedOnce()
    fix = suggest_fix(_demo_bola_breach(), facts=facts, repo_path=ROOT, client=llm, require_llm=True)
    assert fix == "Check invoice.owner_id != user.id -> 403"  # the LLM's fix, not the fallback
    assert llm.calls == 2 and waits == [pytest.approx(0.65)]  # 150 ms + a little margin
