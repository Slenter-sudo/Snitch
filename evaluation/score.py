"""Card 14: precision, recall and cost of Snitch on apps where we know every hole.

For each app we wrote down, by hand, every cell that is a real breach. Snitch scans the app
twice per mode: as written (the holes are there) and with FIXED=1 (no holes, so any red cell
is a false alarm). Two modes:
  - rules: the built-in rules decide who may do what (no LLM at all)
  - llm:   the LLM decides (require_llm: if it fails, the run stops; no rules fill-in)

  precision = real breaches found / all red cells      (how often a red cell is real)
  recall    = real breaches found / all real breaches  (how many holes Snitch finds)
  cost      = LLM tokens (and $ at the price below), and seconds per scan

Run from the Snitch folder (needs the LLM key in .env for the llm mode):
  .venv/bin/python evaluation/score.py              # both modes, llm mode 3 times
  .venv/bin/python evaluation/score.py --runs 6     # llm mode 6 times
  .venv/bin/python evaluation/score.py --rules-only # no key needed
Writes evaluation/results.json and evaluation/results.md.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import os
import sys
import tempfile
import time
from contextlib import contextmanager
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient  # noqa: E402

import inference.agent as agent  # noqa: E402
import reporter.fixer as fixer  # noqa: E402
from engine.core import run_engine  # noqa: E402
from extractor.parser import extract_from_repo  # noqa: E402

# Groq price for openai/gpt-oss-120b in US$ per 1M tokens (input, output).
# Checked on groq.com/pricing on 2026-11-29: $0.15 input, $0.60 output; tokens are exact.
PRICE_PER_M = (0.15, 0.60)

# Every real breach, as (method, route, role). Written by hand from each app's code.
APPS: list[dict[str, Any]] = [
    {
        "name": "main demo (target_app)",
        "repo": ROOT,
        "module": os.path.join(ROOT, "target_app", "main.py"),
        "admin": ("ADMIN_EMAIL", "ADMIN_PASSWORD"),
        "holes": {
            ("GET", "/invoices/{id}", "other"),  # read someone else's invoice
            ("PUT", "/users/{user_id}/role", "owner"),  # a user makes themself admin
            ("PUT", "/users/{user_id}/role", "other"),
        },
    },
    {
        "name": "clinic (demo_apps/clinic)",
        "repo": os.path.join(ROOT, "demo_apps", "clinic"),
        "module": os.path.join(ROOT, "demo_apps", "clinic", "app.py"),
        "admin": ("STAFF_EMAIL", "STAFF_PASSWORD"),
        "holes": {
            ("GET", "/appointments/{appointment_id}", "other"),
            ("DELETE", "/prescriptions/{prescription_id}", "other"),
        },
    },
    {
        "name": "shop (demo_apps/shop)",
        "repo": os.path.join(ROOT, "demo_apps", "shop"),
        "module": os.path.join(ROOT, "demo_apps", "shop", "app.py"),
        "admin": ("MANAGER_EMAIL", "MANAGER_PASSWORD"),
        "holes": {
            ("GET", "/orders/{order_id}", "other"),
            ("PUT", "/employees/{employee_id}/salary", "owner"),  # neither user is a manager
            ("PUT", "/employees/{employee_id}/salary", "other"),
            ("GET", "/receipts/{receipt_id}", "other"),
            ("GET", "/receipts/{receipt_id}", "anon"),
            ("POST", "/refunds/{refund_id}/approve", "owner"),
            ("POST", "/employees", "owner"),  # hiring is for managers only
            ("POST", "/employees", "other"),
        },
    },
    {
        "name": "b2b (demo_apps/b2b)",
        "repo": os.path.join(ROOT, "demo_apps", "b2b"),
        "module": os.path.join(ROOT, "demo_apps", "b2b", "app.py"),
        "admin": ("SUPPORT_EMAIL", "SUPPORT_PASSWORD"),
        "holes": {
            ("GET", "/invoices/{invoice_id}", "other"),  # another company reads your invoice
            ("DELETE", "/invoices/{invoice_id}", "other"),  # ... or deletes it
        },
        # Also scanned with no holes in it: every sign-up joins ONE company, so the two
        # test users are colleagues, who may use each other's invoices. Any red is false.
        "clean_variants": {"ONE_COMPANY=1": {"ONE_COMPANY": "1"}},
    },
]


# --- counting LLM tokens ------------------------------------------------------------------
class TokenMeter:
    def __init__(self) -> None:
        self.calls = 0
        self.prompt = 0
        self.completion = 0

    def add(self, response: Any) -> None:
        usage = getattr(response, "usage", None)
        self.calls += 1
        self.prompt += int(getattr(usage, "prompt_tokens", 0) or 0)
        self.completion += int(getattr(usage, "completion_tokens", 0) or 0)

    def as_dict(self) -> dict[str, Any]:
        cost = (self.prompt * PRICE_PER_M[0] + self.completion * PRICE_PER_M[1]) / 1_000_000
        return {"calls": self.calls, "prompt_tokens": self.prompt,
                "completion_tokens": self.completion, "usd": round(cost, 6)}


def _counting_openai(meter: TokenMeter, real_openai: Any) -> Any:
    """An OpenAI() look-alike whose chat.completions.create also counts tokens."""

    def make(**kwargs: Any) -> Any:
        client = real_openai(**kwargs)
        create = client.chat.completions.create

        def counted(**call_kwargs: Any) -> Any:
            response = create(**call_kwargs)
            meter.add(response)
            return response

        client.chat.completions.create = counted
        return client

    return make


@contextmanager
def _patched(obj: Any, name: str, value: Any):
    old = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, old)


@contextmanager
def _fixed(on: bool, extra: dict[str, str] | None = None):
    """FIXED=1 (or not), plus extra switches like ONE_COMPANY=1, for the app under test."""
    names = {"FIXED", *(extra or {})}
    old = {name: os.environ.pop(name, None) for name in names}
    if on:
        os.environ["FIXED"] = "1"
    os.environ.update(extra or {})
    try:
        yield
    finally:
        for name in names:
            os.environ.pop(name, None)
            if old[name] is not None:
                os.environ[name] = old[name]


# --- one app ------------------------------------------------------------------------------
def _load(path: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"eval_{abs(hash(path))}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _scan(app_info: dict[str, Any], module: Any, facts: dict[str, Any],
          matrix: list[dict[str, Any]], fixed: bool, workdir: str,
          extra_env: dict[str, str] | None = None) -> tuple[set, float]:
    email, password = (getattr(module, n) for n in app_info["admin"])
    with _fixed(fixed, extra_env):
        module.reset_state()
        start = time.monotonic()
        with TestClient(module.app) as client:
            results = run_engine(output_file=os.path.join(workdir, "results.json"), client=client,
                                 facts=facts, intended_matrix=matrix,
                                 admin_email=email, admin_password=password)
        seconds = time.monotonic() - start
    red = {(r["method"], r["route"], r["role"]) for r in results if r["breach"]}
    return red, seconds


def score_app(app_info: dict[str, Any], mode: str, workdir: str) -> dict[str, Any]:
    module = _load(app_info["module"])
    facts = extract_from_repo(app_info["repo"], output_file=os.path.join(workdir, "facts.json"))
    infer_meter, fix_meter = TokenMeter(), TokenMeter()

    start = time.monotonic()
    if mode == "rules":
        matrix = agent.infer_intended_matrix_heuristic(facts)
    else:
        with _patched(agent, "OpenAI", _counting_openai(infer_meter, agent.OpenAI)):
            matrix = agent.infer_intended_matrix(facts, output_file=None, require_llm=True)
    infer_seconds = time.monotonic() - start

    def scans() -> tuple[set, float, set, float, list[str]]:
        found, scan_s = _scan(app_info, module, facts, matrix, False, workdir)
        false_on_fixed, fixed_s = _scan(app_info, module, facts, matrix, True, workdir)
        clean_alarms: list[str] = []  # red cells on a variant that has no holes at all
        for label, env in (app_info.get("clean_variants") or {}).items():
            red, _seconds = _scan(app_info, module, facts, matrix, False, workdir, env)
            clean_alarms += sorted(f"{' '.join(c)} ({label})" for c in red)
        return found, scan_s, false_on_fixed, fixed_s, clean_alarms

    if mode == "rules":  # no LLM anywhere: the fix agent uses its built-in hints too
        no_llm = lambda **_kw: (None, fixer.DEFAULT_FIX_MODEL, False)  # noqa: E731
        with _patched(fixer, "_resolve_llm_config", no_llm):
            found, scan_s, false_on_fixed, fixed_s, clean_alarms = scans()
    else:
        with _patched(fixer, "OpenAI", _counting_openai(fix_meter, fixer.OpenAI)):
            found, scan_s, false_on_fixed, fixed_s, clean_alarms = scans()

    holes = app_info["holes"]
    return {
        "app": app_info["name"],
        "mode": mode,
        "real_breaches": len(holes),
        "found": len(found & holes),
        "false_alarms": len(found - holes) + len(false_on_fixed) + len(clean_alarms),
        "missed": sorted(" ".join(c) for c in holes - found),
        "false_alarm_cells": sorted(" ".join(c) for c in (found - holes)) +
                             sorted(f"{' '.join(c)} (FIXED=1)" for c in false_on_fixed) + clean_alarms,
        "seconds": {"inference": round(infer_seconds, 1), "scan": round(scan_s, 1),
                    "scan_fixed": round(fixed_s, 1)},
        "llm_inference": infer_meter.as_dict(),
        "llm_fixes": fix_meter.as_dict(),
    }


# --- totals and report --------------------------------------------------------------------
def totals(rows: list[dict[str, Any]]) -> dict[str, Any]:
    found = sum(r["found"] for r in rows)
    false = sum(r["false_alarms"] for r in rows)
    real = sum(r["real_breaches"] for r in rows)
    return {
        "found": found, "false_alarms": false, "real_breaches": real,
        "precision": round(found / (found + false), 3) if found + false else None,
        "recall": round(found / real, 3) if real else None,
        "tokens": sum(r["llm_inference"]["prompt_tokens"] + r["llm_inference"]["completion_tokens"]
                      + r["llm_fixes"]["prompt_tokens"] + r["llm_fixes"]["completion_tokens"] for r in rows),
        "usd": round(sum(r["llm_inference"]["usd"] + r["llm_fixes"]["usd"] for r in rows), 6),
    }


def _short_reason(text: str) -> str:
    """The provider's error, short and without account details (this text goes into a
    committed file): no organization id, no service tier, no upgrade advert."""
    text = text.split("Need more tokens?")[0]
    text = re.sub(r"\s*in organization `[^`]*`", "", text)
    text = re.sub(r"\s*service tier `[^`]*`", "", text)
    text = re.sub(r"\borg_[A-Za-z0-9]+", "<org>", text)
    return re.sub(r"\s+", " ", text).strip()


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.0f}%"


def write_report(report: dict[str, Any], path: str) -> None:
    lines = [
        "# Snitch: precision, recall, cost",
        "",
        f"Generated by `evaluation/score.py` on {report['date']}, LLM `{report['model']}`.",
        "Each app is scanned as written and again with FIXED=1 (any red cell there is a false alarm); "
        "the B2B app also with ONE_COMPANY=1 (all users colleagues: any red cell is a false alarm too).",
        "",
        "| Mode | Real breaches found (recall) | False alarms | Precision | LLM tokens | Cost |",
        "|---|---|---|---|---|---|",
    ]
    for mode, t in report["totals"].items():
        lines.append(f"| {mode} | {t['found']} / {t['real_breaches']} ({_pct(t['recall'])}) | "
                     f"{t['false_alarms']} | {_pct(t['precision'])} | {t['tokens']:,} | ${t['usd']:.4f} |")
    lines += ["", "## Per app", "",
              "| App | Mode | Found | False alarms | Missed | Inference s | Scan s | Tokens |",
              "|---|---|---|---|---|---|---|---|"]
    for r in report["apps"]:
        tokens = sum(r[k]["prompt_tokens"] + r[k]["completion_tokens"] for k in ("llm_inference", "llm_fixes"))
        lines.append(f"| {r['app']} | {r['mode']} | {r['found']} / {r['real_breaches']} | {r['false_alarms']} | "
                     f"{', '.join(r['missed']) or '-'} | {r['seconds']['inference']} | {r['seconds']['scan']} | "
                     f"{tokens:,} |")
    lines += ["", f"Cost uses US${PRICE_PER_M[0]} / US${PRICE_PER_M[1]} per 1M input / output tokens "
              "(Groq price, checked 2026-11-29); the token counts are exact.",
              "These are apps we wrote ourselves, so we know every hole; they are not a third-party benchmark.",
              "The LLM's answers vary between runs, so each llm run is listed on its own row; "
              "quote the worst run, not the best one.", ""]
    if report.get("rules_only"):
        lines += ["**The llm mode was not run** (`--rules-only`): run `python evaluation/score.py` "
                  "with the LLM key in .env for its numbers.", ""]
    for mode, reason in (report.get("not_run") or {}).items():
        lines += [f"**{mode} was not measured**: the LLM could not be reached ({reason[:300]}). "
                  "Run `python evaluation/score.py` again later for its numbers.", ""]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rules-only", action="store_true", help="skip the LLM mode (no key needed)")
    parser.add_argument("--runs", type=int, default=3,
                        help="how many times to run the llm mode (its answers vary between runs)")
    parser.add_argument("--out", default=HERE, help="where to write results.json and results.md")
    args = parser.parse_args()

    if args.runs < 1:
        parser.error("--runs must be at least 1")
    # The LLM does not give the same answer every time, so one llm run proves little:
    # each run gets its own row ("llm run 1", "llm run 2", ...).
    llm_modes = ["llm"] if args.runs == 1 else [f"llm run {i}" for i in range(1, args.runs + 1)]
    modes = ["rules"] if args.rules_only else ["rules", *llm_modes]
    rows: list[dict[str, Any]] = []
    failed: dict[str, str] = {}  # llm mode -> why it could not run (e.g. the daily limit)
    with tempfile.TemporaryDirectory() as workdir:
        for mode in modes:
            for app_info in APPS:
                if mode in failed:
                    break
                print(f"== {app_info['name']} [{mode}]", flush=True)
                try:
                    rows.append(score_app(app_info, mode, workdir))
                except agent.InferenceError as exc:
                    # Most often the provider's limit ("tokens per day"). Keep what was
                    # measured, say why the rest is missing, and do not crash.
                    reason = _short_reason(str(exc))
                    failed[mode] = reason
                    rows[:] = [r for r in rows if r["mode"] != mode]  # no half-measured mode
                    print(f"LLM mode '{mode}' stopped: {reason[:300]}", file=sys.stderr)
        modes = [m for m in modes if m not in failed]
    dotenv = agent._read_dotenv()
    report = {
        "date": time.strftime("%Y-%m-%d"),
        "model": agent._lookup_setting("SNITCH_LLM_MODEL", "OPENAI_MODEL", dotenv=dotenv) or agent.DEFAULT_MODEL,
        "totals": {mode: totals([r for r in rows if r["mode"] == mode]) for mode in modes},
        "apps": rows,
        "not_run": failed,  # llm modes that could not run, and why
        "rules_only": args.rules_only,
    }
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "results.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    write_report(report, os.path.join(args.out, "results.md"))
    print(open(os.path.join(args.out, "results.md"), encoding="utf-8").read())
    return 0


if __name__ == "__main__":
    sys.exit(main())
