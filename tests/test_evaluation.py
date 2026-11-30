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
    assert rows["shop"]["found"] == 2  # both receipt holes; the shop's other holes need the LLM
    assert report["totals"]["rules"]["false_alarms"] == 0
    assert report["totals"]["rules"]["tokens"] == 0
    assert (tmp_path / "results.md").read_text(encoding="utf-8").startswith("# Snitch: precision")
