import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from extractor.parser import extract_from_repo
from inference import (
    DEFAULT_MODEL,
    ROLES,
    InferenceError,
    infer_intended_matrix,
    infer_intended_matrix_heuristic,
)

ROOT = Path(__file__).resolve().parent.parent
CONTRACT_EXAMPLE = ROOT / "contracts" / "intended_matrix.example.json"


class _FakeCompletions:
    def __init__(self, content: str) -> None:
        self._content = content
        self.last_kwargs: dict | None = None

    def create(self, **kwargs):
        self.last_kwargs = kwargs
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=self._content))]
        )


class _FakeLLMClient:
    def __init__(self, content: str) -> None:
        self.completions = _FakeCompletions(content)
        self.chat = SimpleNamespace(completions=self.completions)


def test_inference_output_matches_contract_and_marks_bola_and_bfla_as_deny(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SNITCH_LLM_API_KEY", raising=False)

    facts_path = tmp_path / "facts.json"
    matrix_path = tmp_path / "intended_matrix.json"
    extract_from_repo(str(ROOT), output_file=str(facts_path))

    cells = infer_intended_matrix(str(facts_path), output_file=str(matrix_path))
    assert matrix_path.is_file()
    written = json.loads(matrix_path.read_text(encoding="utf-8"))
    assert written == cells

    contract_keys = set(json.loads(CONTRACT_EXAMPLE.read_text(encoding="utf-8"))[0].keys())
    for cell in written:
        assert set(cell.keys()) == contract_keys
        assert cell["role"] in ROLES
        assert cell["intended"] in {"ALLOW", "DENY"}
        assert isinstance(cell["reason"], str) and cell["reason"].strip()
        assert 0.0 <= cell["confidence"] <= 1.0

    # 5 object routes in demo app x 4 roles = 20 cells, full grid with no gaps.
    rows = {(c["object"], c["action"]) for c in written}
    assert len(rows) == 5
    assert len(written) == 5 * len(ROLES)

    by_key = {(c["object"], c["action"], c["role"]): c for c in written}

    # Demo BOLA expectation: reading another user's invoice is DENY (owner is ALLOW).
    assert by_key[("Invoice", "read", "owner")]["intended"] == "ALLOW"
    assert by_key[("Invoice", "read", "other")]["intended"] == "DENY"
    assert by_key[("Invoice", "read", "anon")]["intended"] == "DENY"

    # Demo BFLA expectation: changing roles is DENY for everyone except admin.
    assert by_key[("User", "update_role", "owner")]["intended"] == "DENY"
    assert by_key[("User", "update_role", "other")]["intended"] == "DENY"
    assert by_key[("User", "update_role", "anon")]["intended"] == "DENY"
    assert by_key[("User", "update_role", "admin")]["intended"] == "ALLOW"

    # Admin listing route: admin ALLOW, everyone else DENY.
    assert by_key[("User", "list", "owner")]["intended"] == "DENY"
    assert by_key[("User", "list", "other")]["intended"] == "DENY"
    assert by_key[("User", "list", "anon")]["intended"] == "DENY"
    assert by_key[("User", "list", "admin")]["intended"] == "ALLOW"


def test_inference_llm_client_sends_strict_json_and_validates_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SNITCH_LLM_API_KEY", raising=False)

    facts_path = tmp_path / "facts.json"
    matrix_path = tmp_path / "intended_matrix.json"
    facts = extract_from_repo(str(ROOT), output_file=str(facts_path))

    # Build a valid strict-JSON LLM reply matching the facts object routes.
    baseline_cells = infer_intended_matrix_heuristic(facts)
    fake_client = _FakeLLMClient(json.dumps({"cells": baseline_cells}))

    cells = infer_intended_matrix(
        str(facts_path),
        output_file=str(matrix_path),
        client=fake_client,
    )

    assert len(cells) == 20
    assert json.loads(matrix_path.read_text(encoding="utf-8")) == cells
    kwargs = fake_client.completions.last_kwargs
    assert kwargs is not None
    assert kwargs["model"] == DEFAULT_MODEL
    assert kwargs["temperature"] == 0
    assert kwargs["store"] is False
    assert kwargs["response_format"] == {"type": "json_object"}


def test_inference_rejects_non_json_or_invalid_contract_from_llm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))

    # 1. Non-JSON text (e.g. prose / markdown) must be rejected.
    bad_text_client = _FakeLLMClient("Here is your JSON:\n```json\n[]\n```")
    with pytest.raises(InferenceError, match="strict JSON"):
        infer_intended_matrix(facts, output_file=None, client=bad_text_client)

    # 2. Invalid intended value or incomplete role coverage must be rejected.
    incomplete_client = _FakeLLMClient(
        json.dumps(
            {
                "cells": [
                    {
                        "object": "Invoice",
                        "action": "read",
                        "route": "/invoices/{id}",
                        "method": "GET",
                        "role": "other",
                        "intended": "MAYBE",
                        "reason": "Unsure",
                        "confidence": 0.5,
                    }
                ]
            }
        )
    )
    with pytest.raises(InferenceError, match="invalid intended value"):
        infer_intended_matrix(facts, output_file=None, client=incomplete_client)

    # 3. Missing admin/anon role for an object route must be rejected.
    missing_role_client = _FakeLLMClient(
        json.dumps(
            {
                "cells": [
                    {
                        "object": "Invoice",
                        "action": "read",
                        "route": "/invoices/{id}",
                        "method": "GET",
                        "role": "other",
                        "intended": "DENY",
                        "reason": "Blocked for others.",
                        "confidence": 0.9,
                    }
                ]
            }
        )
    )
    with pytest.raises(InferenceError, match="missing cell"):
        infer_intended_matrix(facts, output_file=None, client=missing_role_client)

    # 4. require_llm=True without API key fails explicitly.
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SNITCH_LLM_API_KEY", raising=False)
    with pytest.raises(InferenceError, match="No LLM API key configured"):
        infer_intended_matrix(facts, output_file=None, require_llm=True)
