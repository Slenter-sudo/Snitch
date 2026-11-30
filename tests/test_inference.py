import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from extractor.parser import extract_from_repo, extract_models
from inference import (
    DEFAULT_MODEL,
    LOW_CONFIDENCE_THRESHOLD,
    ROLES,
    VERIFY_TAG,
    InferenceError,
    derive_action_name,
    get_low_confidence_cells,
    infer_intended_matrix,
    infer_intended_matrix_heuristic,
    is_low_confidence,
    validate_intended_matrix,
)
from inference.agent import _expected_object_routes

ROOT = Path(__file__).resolve().parent.parent
CONTRACT_EXAMPLE = ROOT / "contracts" / "intended_matrix.example.json"


class _FakeCompletions:
    def __init__(self, responses: str | list[str]) -> None:
        self._responses = [responses] if isinstance(responses, str) else list(responses)
        self.calls: list[dict] = []

    @property
    def last_kwargs(self) -> dict | None:
        return self.calls[-1] if self.calls else None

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


def test_inference_output_matches_contract_and_marks_bola_and_bfla_as_deny(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SNITCH_LLM_API_KEY", raising=False)

    facts_path = tmp_path / "facts.json"
    matrix_path = tmp_path / "intended_matrix.json"
    extract_from_repo(str(ROOT), output_file=str(facts_path))

    cells = infer_intended_matrix(str(facts_path), output_file=str(matrix_path))
    captured = capsys.readouterr().out
    assert "Inference: heuristic fallback" in captured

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


def test_inference_disambiguates_duplicate_actions_and_sub_resources() -> None:
    assert derive_action_name({"method": "GET", "route": "/invoices/{id}", "path_params": ["id"]}) == "read"
    assert (
        derive_action_name({"method": "GET", "route": "/invoices/{id}/pdf", "path_params": ["id"]})
        == "read_pdf"
    )

    facts = {
        "models": [
            {"name": "Invoice", "fields": ["id", "owner_id", "note"], "ownership_field": "owner_id"},
            {"name": "User", "fields": ["id", "email", "role"], "ownership_field": None},
        ],
        "routes": [
            {"route": "/invoices/{id}", "method": "GET", "object": "Invoice", "path_params": ["id"], "requires_auth": True, "guards": ["get_current_user"], "ownership_field": "owner_id"},
            {"route": "/invoices/{id}/pdf", "method": "GET", "object": "Invoice", "path_params": ["id"], "requires_auth": True, "guards": ["get_current_user"], "ownership_field": "owner_id"},
            {"route": "/invoices/{id}", "method": "PUT", "object": "Invoice", "path_params": ["id"], "requires_auth": True, "guards": ["get_current_user"], "ownership_field": "owner_id"},
            {"route": "/invoices/{id}", "method": "PATCH", "object": "Invoice", "path_params": ["id"], "requires_auth": True, "guards": ["get_current_user"], "ownership_field": "owner_id"},
            {"route": "/admin/users", "method": "GET", "object": "User", "path_params": [], "requires_auth": True, "guards": ["require_admin"], "ownership_field": None},
            {"route": "/users", "method": "GET", "object": "User", "path_params": [], "requires_auth": True, "guards": ["get_current_user"], "ownership_field": None},
        ],
    }
    cells = infer_intended_matrix_heuristic(facts)
    assert len(cells) == 6 * len(ROLES)

    invoice_actions = {c["action"] for c in cells if c["object"] == "Invoice"}
    assert invoice_actions == {"read", "read_pdf", "update", "update_patch"}

    user_actions = {c["action"] for c in cells if c["object"] == "User"}
    assert user_actions == {"list", "list_admin"}


def test_inference_llm_client_sends_generic_strict_json_and_prints_source(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SNITCH_LLM_API_KEY", raising=False)

    facts_path = tmp_path / "facts.json"
    matrix_path = tmp_path / "intended_matrix.json"
    facts = extract_from_repo(str(ROOT), output_file=str(facts_path))

    baseline_cells = infer_intended_matrix_heuristic(facts)
    fake_client = _FakeLLMClient(json.dumps({"cells": baseline_cells}))

    cells = infer_intended_matrix(
        str(facts_path),
        output_file=str(matrix_path),
        client=fake_client,
    )
    captured = capsys.readouterr().out
    assert f"Inference: LLM ({DEFAULT_MODEL})" in captured

    assert len(cells) == 20
    assert json.loads(matrix_path.read_text(encoding="utf-8")) == cells
    kwargs = fake_client.completions.last_kwargs
    assert kwargs is not None
    assert kwargs["model"] == DEFAULT_MODEL
    assert kwargs["temperature"] == 0
    assert kwargs["store"] is False
    assert kwargs["response_format"] == {"type": "json_object"}

    # System prompt must stay demo-agnostic (no hardcoded demo model/action names).
    system_prompt = kwargs["messages"][0]["content"]
    assert "invoice" not in system_prompt.lower()
    assert "update_role" not in system_prompt.lower()


def test_inference_retries_backfills_and_falls_back_gracefully(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    full_cells = infer_intended_matrix_heuristic(facts)
    partial_cells = full_cells[:-1]  # omit 1 cell (User list anon)

    # The demo has 2 objects (Invoice, User): one request per object, up to 3 tries each.
    # 1. Invoice is complete in the 1st answer; User misses a cell there, the 2nd answer has it.
    retry_client = _FakeLLMClient([
        json.dumps({"cells": partial_cells}),
        json.dumps({"cells": full_cells}),
    ])
    cells = infer_intended_matrix(facts, output_file=None, client=retry_client)
    out = capsys.readouterr().out
    assert len(retry_client.completions.calls) == 2
    assert len(cells) == 20
    assert f"Inference: LLM ({DEFAULT_MODEL})" in out

    # 2. If LLM still omits a cell on retry (require_llm=False), backfill missing cell.
    still_partial_client = _FakeLLMClient(json.dumps({"cells": partial_cells}))
    backfilled = infer_intended_matrix(facts, output_file=None, client=still_partial_client)
    out = capsys.readouterr().out
    assert len(still_partial_client.completions.calls) == 4  # Invoice once, User 3 tries
    assert len(backfilled) == 20
    assert "with heuristic fallback for missing cells" in out
    backfilled_cell = next(
        c for c in backfilled if (c["object"], c["action"], c["role"]) == ("User", "list", "anon")
    )
    assert "[heuristic fallback]" in backfilled_cell["reason"]
    assert all(
        "[heuristic fallback]" not in c["reason"]
        for c in backfilled
        if (c["object"], c["action"], c["role"]) != ("User", "list", "anon")
    )

    # 3. If LLM emits garbage JSON when require_llm=False, fall back to heuristic rules cleanly.
    broken_client = _FakeLLMClient("not-json")
    fallback_cells = infer_intended_matrix(facts, output_file=None, client=broken_client)
    out = capsys.readouterr().out
    assert len(broken_client.completions.calls) == 6  # 2 objects x 3 tries
    assert len(fallback_cells) == 20
    assert "Inference: heuristic fallback" in out


def test_inference_rejects_non_json_or_invalid_contract_when_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))

    # 1. Non-JSON text must raise InferenceError when require_llm=True.
    bad_text_client = _FakeLLMClient("Here is your JSON:\n```json\n[]\n```")
    with pytest.raises(InferenceError, match="strict JSON"):
        infer_intended_matrix(facts, output_file=None, client=bad_text_client, require_llm=True)

    # 2. Invalid intended value must raise InferenceError when require_llm=True.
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
        infer_intended_matrix(facts, output_file=None, client=incomplete_client, require_llm=True)

    # 3. Missing roles must raise InferenceError when require_llm=True.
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
        infer_intended_matrix(facts, output_file=None, client=missing_role_client, require_llm=True)

    # 4. require_llm=True without API key fails explicitly.
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SNITCH_LLM_API_KEY", raising=False)
    with pytest.raises(InferenceError, match="No LLM API key configured"):
        infer_intended_matrix(facts, output_file=None, require_llm=True)


def test_inference_handles_ownership_through_parent() -> None:
    facts = {
        "models": [
            {"name": "Project", "fields": ["id", "owner_id", "title"], "ownership_field": "owner_id"},
            {"name": "Report", "fields": ["id", "project_id", "summary"], "ownership_field": None},
            {"name": "Note", "fields": ["id", "body"], "ownership_field": None},
            {"name": "Post", "fields": ["id", "owner_id", "title"], "ownership_field": "owner_id"},
            {"name": "Comment", "fields": ["id", "post_id", "author_id", "body"], "ownership_field": None},
        ],
        "routes": [
            {
                "route": "/reports/{id}",
                "method": "GET",
                "object": "Report",
                "path_params": ["id"],
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": None,
            },
            {
                "route": "/reports/{id}",
                "method": "DELETE",
                "object": "Report",
                "path_params": ["id"],
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": None,
            },
            {
                "route": "/projects/{project_id}/notes/{id}",
                "method": "GET",
                "object": "Note",
                "path_params": ["project_id", "id"],
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": None,
            },
            {
                "route": "/comments/{id}",
                "method": "GET",
                "object": "Comment",
                "path_params": ["id"],
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": None,
            },
            {
                "route": "/comments/{id}",
                "method": "DELETE",
                "object": "Comment",
                "path_params": ["id"],
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": None,
            },
        ],
    }

    expected_rows = _expected_object_routes(facts)
    by_obj_route = {(r["object"], r["method"]): r for r in expected_rows}
    for key in (("Report", "GET"), ("Report", "DELETE"), ("Note", "GET")):
        row = by_obj_route[key]
        assert row["ownership_field"] == "project_id"
        assert row["ownership_parent"] == "Project.owner_id (project_id)"

    comment_row = by_obj_route[("Comment", "GET")]
    assert comment_row["ownership_field"] == "author_id"
    assert "ownership_parent" not in comment_row

    cells = infer_intended_matrix_heuristic(facts)
    by_key = {(c["object"], c["action"], c["role"]): c for c in cells}

    for obj, action in (("Report", "read"), ("Report", "delete"), ("Note", "read")):
        assert by_key[(obj, action, "owner")]["intended"] == "ALLOW"
        assert by_key[(obj, action, "owner")]["confidence"] == 0.65
        assert by_key[(obj, action, "owner")]["confidence"] < LOW_CONFIDENCE_THRESHOLD
        assert VERIFY_TAG in by_key[(obj, action, "owner")]["reason"]
        assert by_key[(obj, action, "owner")]["reason"].count("via ") <= 1

        assert by_key[(obj, action, "other")]["intended"] == "DENY"
        assert by_key[(obj, action, "other")]["confidence"] == 0.60
        assert by_key[(obj, action, "other")]["confidence"] < LOW_CONFIDENCE_THRESHOLD
        assert VERIFY_TAG in by_key[(obj, action, "other")]["reason"]
        assert by_key[(obj, action, "other")]["reason"].count("via ") <= 1
        assert "Project.owner_id (project_id)" in by_key[(obj, action, "other")]["reason"]

        assert by_key[(obj, action, "anon")]["intended"] == "DENY"
        assert by_key[(obj, action, "admin")]["intended"] == "ALLOW"

    assert by_key[("Comment", "read", "other")]["intended"] == "DENY"
    assert by_key[("Comment", "read", "other")]["confidence"] == 0.60
    assert by_key[("Comment", "read", "other")]["confidence"] < LOW_CONFIDENCE_THRESHOLD
    assert VERIFY_TAG in by_key[("Comment", "read", "other")]["reason"]
    assert "author_id" in by_key[("Comment", "read", "other")]["reason"]

    assert by_key[("Comment", "delete", "other")]["intended"] == "DENY"
    assert by_key[("Comment", "delete", "other")]["confidence"] == 0.96
    assert "author_id" in by_key[("Comment", "delete", "other")]["reason"]


def test_inference_flags_low_confidence_cells_with_verify_tag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("SNITCH_LLM_API_KEY", raising=False)

    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    cells = infer_intended_matrix(facts, output_file=None)
    out = capsys.readouterr().out

    low_conf = get_low_confidence_cells(cells)
    assert len(low_conf) == 1
    assert low_conf[0]["object"] == "Invoice"
    assert low_conf[0]["action"] == "delete"
    assert low_conf[0]["role"] == "admin"
    assert low_conf[0]["intended"] == "ALLOW"
    assert low_conf[0]["confidence"] < LOW_CONFIDENCE_THRESHOLD
    assert VERIFY_TAG in low_conf[0]["reason"]
    assert "Flagged 1 low-confidence cell(s)" in out

    # LLM response with confidence < 0.7 also keeps intended value and gets tagged with [verify].
    llm_cells = json.loads(json.dumps(cells))
    for c in llm_cells:
        if (c["object"], c["action"], c["role"]) == ("Invoice", "read", "admin"):
            c["confidence"] = 0.6
            c["reason"] = "Uncertain whether admin may view user invoices."
    fake_client = _FakeLLMClient(json.dumps({"cells": llm_cells}))

    parsed = infer_intended_matrix(facts, output_file=None, client=fake_client)
    sys_msg = fake_client.completions.last_kwargs["messages"][0]["content"]
    assert "0.7" in sys_msg and "verify" in sys_msg.lower()
    assert "ownership_parent" in sys_msg

    admin_read = next(
        c for c in parsed if (c["object"], c["action"], c["role"]) == ("Invoice", "read", "admin")
    )
    assert admin_read["intended"] == "ALLOW"
    assert is_low_confidence(admin_read)
    assert admin_read["reason"] == f"{VERIFY_TAG} Uncertain whether admin may view user invoices."
    assert len(get_low_confidence_cells(parsed)) == 2


def test_extractor_recognizes_author_id_and_validation_caps_llm_confidence() -> None:
    class Comment:
        id: int
        author_id: int
        body: str

    extracted = extract_models([Comment])
    assert extracted == [
        {
            "name": "Comment",
            "fields": ["id", "author_id", "body"],
            "ownership_field": "author_id",
        }
    ]

    facts = {
        "models": extracted,
        "routes": [
            {
                "route": "/comments/{id}",
                "method": "GET",
                "object": "Comment",
                "path_params": ["id"],
                "requires_auth": True,
                "guards": ["get_current_user"],
                "ownership_field": "author_id",
            }
        ],
    }

    overconfident_llm_cells = [
        {
            "object": "Comment",
            "action": "read",
            "route": "/comments/{id}",
            "method": "GET",
            "role": role,
            "intended": "DENY" if role in ("other", "anon") else "ALLOW",
            "reason": "Comment has author_id.",
            "confidence": 0.96,
        }
        for role in ROLES
    ]
    validated = validate_intended_matrix(overconfident_llm_cells, facts=facts)
    other_read = next(c for c in validated if c["role"] == "other")
    assert other_read["confidence"] == 0.60
    assert other_read["confidence"] < LOW_CONFIDENCE_THRESHOLD
    assert other_read["reason"].startswith(VERIFY_TAG)


# --- one request per object, retries per object, waiting on 429 --------------------------


class _Groupwise:
    """A fake LLM that answers for the object it is asked about (and can fail on purpose)."""

    def __init__(self, facts, fail=None):
        self.cells = infer_intended_matrix_heuristic(facts)
        self.fail = dict(fail or {})  # object -> list of ways to fail, used up one by one
        self.asked: list[str] = []
        self.chat = SimpleNamespace(completions=self)

    def create(self, **kwargs):
        rows = json.loads(kwargs["messages"][1]["content"])["rows"]
        obj = rows[0]["object"]
        assert all(r["object"] == obj for r in rows)  # one object per request
        self.asked.append(obj)
        mine = [c for c in self.cells if c["object"] == obj]
        how = self.fail.get(obj, []).pop(0) if self.fail.get(obj) else None
        if how == "429":
            raise RuntimeError("Error code: 429 - Rate limit reached. Please try again in 3.6s.")
        if how == "drop":
            mine = mine[:-1]
        content = "not-json" if how == "garbage" else json.dumps({"cells": mine})
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))])


def test_one_request_per_object_and_only_the_failed_object_is_asked_again(tmp_path, monkeypatch):
    import inference.agent as agent

    waits: list[float] = []
    monkeypatch.setattr(agent, "_sleep", waits.append)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    llm = _Groupwise(facts, fail={"User": ["drop", "429", "garbage"]})

    cells = infer_intended_matrix(facts, output_file=None, client=llm, require_llm=True)

    assert llm.asked.count("Invoice") == 1  # never asked again: its answer was fine
    assert llm.asked.count("User") == 4  # dropped a cell, 429 (waited), garbage, then fine
    assert waits == [pytest.approx(4.1)]  # "try again in 3.6s" + a little margin
    assert len(cells) == 20 and all("heuristic" not in c["reason"] for c in cells)


def test_require_llm_names_the_object_that_failed(tmp_path, monkeypatch):
    import inference.agent as agent

    monkeypatch.setattr(agent, "_sleep", lambda _s: None)
    facts = extract_from_repo(str(ROOT), output_file=str(tmp_path / "facts.json"))
    llm = _Groupwise(facts, fail={"User": ["drop"] * 3})
    with pytest.raises(InferenceError, match="User: .*missing cell"):
        infer_intended_matrix(facts, output_file=None, client=llm, require_llm=True)


@pytest.mark.parametrize("text,wait", [
    ("Error code: 429 - ... Please try again in 3.6s.", 4.1),
    ("Error code: 429 - ... Please try again in 1m2.5s.", 60.0),
    ("Error code: 429 - ... Please try again in 250ms.", 0.75),
    ("Error code: 429 - rate limited", 10.0),
    ("Error code: 429 - tokens per day (TPD) ... Please try again in 12m14.832s.", None),
    ("Error code: 401 - bad key", None),
])
def test_rate_limit_wait_reads_what_the_provider_asks(text, wait):
    from inference.agent import rate_limit_wait

    assert rate_limit_wait(RuntimeError(text)) == (pytest.approx(wait) if wait else None)
