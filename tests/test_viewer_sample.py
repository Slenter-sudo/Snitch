"""The viewer's fake results.json must follow the results.json contract (contracts/README.md)."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "viewer" / "results.sample.json"
SAMPLE_COVERAGE = ROOT / "viewer" / "coverage.sample.json"
CONTRACT_EXAMPLE = ROOT / "contracts" / "results.example.json"

FIELDS = {
    "object", "action", "route", "method", "role", "intended",
    "status", "http_status", "secret_found", "breach", "poc",
}
OPTIONAL_FIELDS = {"unknown_reason", "reason", "confidence"}


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_sample_has_same_fields_as_contract():
    contract_fields = set(load(CONTRACT_EXAMPLE)[0])
    assert contract_fields == FIELDS
    for cell in load(SAMPLE):
        assert FIELDS <= set(cell) <= FIELDS | OPTIONAL_FIELDS
        assert {"curl", "response", "fix"} <= set(cell["poc"]) <= {"curl", "response", "fix", "repro"}


def test_every_grey_sample_cell_says_why():
    for cell in load(SAMPLE):
        if cell["status"] == "UNKNOWN":
            assert cell["unknown_reason"].strip()


def test_sample_coverage_matches_sample_results():
    cells = load(SAMPLE)
    cov = load(SAMPLE_COVERAGE)
    assert cov["tested"] == sum(c["status"] in ("SAFE", "BREACH") for c in cells)
    assert cov["breaches"] == sum(c["status"] == "BREACH" for c in cells)
    assert cov["unknown"] == sum(c["status"] == "UNKNOWN" for c in cells)
    assert cov["unmapped_count"] == len(cov["unmapped"])
    for item in cov["unmapped"]:
        assert set(item) == {"method", "route", "reason"}


def test_sample_values_are_valid():
    for cell in load(SAMPLE):
        assert cell["role"] in {"owner", "other", "admin", "anon"}
        assert cell["intended"] in {"ALLOW", "DENY"}
        assert cell["status"] in {"BREACH", "SAFE", "UNKNOWN"}
        assert cell["breach"] == (cell["status"] == "BREACH")
        assert cell["http_status"] is None or isinstance(cell["http_status"], int)


def test_sample_shows_all_three_colours_and_full_grid():
    cells = load(SAMPLE)
    assert {c["status"] for c in cells} == {"BREACH", "SAFE", "UNKNOWN"}
    rows = {(c["object"], c["action"]) for c in cells}
    roles = {c["role"] for c in cells}
    assert len(cells) == len(rows) * len(roles)  # no gaps


def test_every_red_sample_cell_can_be_run_by_a_judge():
    for cell in load(SAMPLE):
        if cell["breach"]:
            assert set(cell["poc"]["repro"]) == {"bash", "powershell"}
            assert "<" not in cell["poc"]["repro"]["bash"].split("# Expected")[0]  # no placeholder token


def test_sample_never_contains_real_tokens():
    """Contract rule: curl uses <token> placeholders, never a real token."""
    for cell in load(SAMPLE):
        curl = cell["poc"]["curl"]
        if "Authorization" in curl:
            assert "Bearer <" in curl
