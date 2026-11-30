"""Card 14: the scoring script runs without an LLM key and its hand-written holes still match the apps.

If someone changes a demo app and forgets evaluation/score.py, these tests fail.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "evaluation"))

import score  # noqa: E402


def test_rules_mode_scores_every_app_and_never_calls_the_llm(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["score.py", "--rules-only", "--out", str(tmp_path)])
    assert score.main() == 0
    report = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    rows = {r["app"].split(" (")[0]: r for r in report["apps"]}

    # The holes the built-in rules can see are all found, with no false alarm anywhere
    # (also none on the FIXED=1 versions).
    assert rows["main demo"]["found"] == 3 and rows["clinic"]["found"] == 2
    assert rows["shop"]["found"] == 3  # orders + both receipt holes; the staff-only ones need the LLM
    assert rows["b2b"]["found"] == 2  # both company holes; and no red with ONE_COMPANY=1 (false_alarms 0)
    assert report["totals"]["rules"]["false_alarms"] == 0
    assert report["totals"]["rules"]["tokens"] == 0
    assert (tmp_path / "results.md").read_text(encoding="utf-8").startswith("# Snitch: precision")


def test_llm_limit_does_not_crash_the_scoring(tmp_path, monkeypatch):
    """Groq's daily limit: the rules numbers are still written, with a note for the llm run."""
    def limit_reached(*_args, **_kwargs):
        raise score.agent.InferenceError(
            "Invoice: LLM request failed: Error code: 429 - Rate limit reached ... tokens per day "
            "(TPD): Limit 200000, Used 199728. Need more tokens? Upgrade ..."
        )

    monkeypatch.setattr(score.agent, "infer_intended_matrix", limit_reached)
    monkeypatch.setattr(sys, "argv", ["score.py", "--runs", "1", "--out", str(tmp_path)])
    assert score.main() == 0
    report = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert list(report["totals"]) == ["rules"]
    assert "tokens per day" in report["not_run"]["llm"]
    text = (tmp_path / "results.md").read_text(encoding="utf-8")
    assert "llm was not measured" in text and "Need more tokens" not in text


def test_provider_error_in_the_report_has_no_account_details():
    text = ("Prescription: LLM request failed: Error code: 429 - Rate limit reached for model `m` in "
            "organization `org_01abc` service tier `on_demand` on tokens per day (TPD): Limit 200000. "
            "Need more tokens? Upgrade at https://example")
    short = score._short_reason(text)
    assert "org_" not in short and "organization" not in short and "Upgrade" not in short
    assert "tokens per day (TPD): Limit 200000" in short
