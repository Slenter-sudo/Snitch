"""Reporter: every red cell comes with commands a judge can run to see the leak.

The end-to-end test does exactly what a judge does: scans the real demo app, takes the
bash commands from results.json, runs them in a shell, and looks for the leaked MARKER.
"""

import json
import os
import shutil
import socket
import subprocess
import threading
import time

import pytest
import uvicorn

from engine.core import _build_curl_cmd, run_engine
from extractor.parser import extract_from_repo
from inference.agent import infer_intended_matrix_heuristic
from reporter.poc import build_repro, parse_curl
from target_app.main import ADMIN_EMAIL, ADMIN_PASSWORD, app, reset_state

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "http://localhost:8000"


def red(method="GET", route="/invoices/{id}", role="other", curl=None, response="", action="read"):
    return {
        "object": "Invoice", "action": action, "route": route, "method": method, "role": role,
        "intended": "DENY", "status": "BREACH", "breach": True,
        "poc": {"curl": curl or f"curl -X {method} {BASE}/invoices/5 -H 'Authorization: Bearer <{role}_token>'",
                "response": response, "fix": ""},
    }


# --- small pieces ------------------------------------------------------------------------


def test_curl_with_a_body_says_it_is_json():
    curl = _build_curl_cmd(BASE, "/users/3/role", "PUT", "other", has_auth=True, json_body={"role": "admin"})
    assert "-H 'Content-Type: application/json' -d '{\"role\":\"admin\"}'" in curl


@pytest.mark.parametrize("has_auth,body", [(True, None), (False, None), (True, {"role": "admin"})])
def test_parse_curl_reads_back_what_the_engine_wrote(has_auth, body):
    curl = _build_curl_cmd(BASE, "/users/3/role", "PUT", "other", has_auth=has_auth, json_body=body)
    assert parse_curl(curl, BASE) == ("PUT", "/users/3/role", body)


def test_only_red_cells_that_a_new_user_can_repeat_get_commands():
    assert build_repro({**red(), "breach": False, "status": "SAFE"}, BASE) is None
    assert build_repro(red(role="admin"), BASE) is None  # needs the admin login
    assert build_repro(red(role="owner"), BASE) is None
    assert build_repro(red(role="other"), BASE) is not None
    role_change = red("PUT", "/users/{user_id}/role", "owner", action="update_role",
                      curl=_build_curl_cmd(BASE, "/users/9/role", "PUT", "owner", has_auth=True,
                                           json_body={"role": "admin"}))
    assert build_repro(role_change, BASE) is not None


def test_commands_never_contain_a_snitch_token_and_use_ipv4():
    repro = build_repro(red(response='{"note":"MARKER-abc123"}'), BASE)
    for script in repro.values():
        assert "<other_token>" not in script and "localhost" not in script
        assert "http://127.0.0.1:8000" in script
        assert "MARKER-abc123" in script  # says what to look for
    assert "elseif" in repro["powershell"] and "else if" not in repro["powershell"]


def test_anon_leak_needs_no_login():
    curl = f"curl -X GET {BASE}/invoices/5"
    repro = build_repro(red(role="anon", curl=curl), BASE)
    assert "signup" not in repro["bash"] and "TOKEN" not in repro["bash"]
    assert 'curl -s -X GET "$BASE/invoices/5"' in repro["bash"]


# --- the "done when": a judge runs the commands and sees the leak ------------------------


@pytest.fixture()
def demo_app(monkeypatch):
    monkeypatch.delenv("FIXED", raising=False)
    reset_state()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline
        time.sleep(0.02)
    yield port
    server.should_exit = True
    thread.join(timeout=5)


@pytest.mark.skipif(not (shutil.which("bash") and shutil.which("curl")) or os.name == "nt",
                    reason="needs bash and curl (macOS / Linux)")
def test_judge_runs_the_commands_and_sees_the_leak(demo_app, tmp_path):
    facts = extract_from_repo(ROOT, output_file=str(tmp_path / "facts.json"))
    results = run_engine(
        output_file=str(tmp_path / "results.json"),
        base_url=f"http://127.0.0.1:{demo_app}",
        facts=facts,
        intended_matrix=infer_intended_matrix_heuristic(facts),
        admin_email=ADMIN_EMAIL,
        admin_password=ADMIN_PASSWORD,
    )
    saved = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    reds = [r for r in saved if r["breach"]]
    assert reds and all("repro" in r["poc"] for r in reds) and saved == results

    reset_state()  # like restarting the app: nothing the scan made is left
    for r in reds:
        out = subprocess.run(["bash", "-c", r["poc"]["repro"]["bash"]],
                             capture_output=True, text=True, timeout=30).stdout
        if r["secret_found"]:
            # The script made its own victim with its own secret, so it needs no scan data.
            secret = next(w.strip(",.") for w in out.split() if w.startswith("JUDGE-SECRET-"))
            assert out.count(secret) >= 2, out  # in the leaked answer and in "Expected: ..."
        else:
            assert '"role":"admin"' in out, out  # the judge made themselves admin


@pytest.mark.parametrize("use_matrix", [True, False])
def test_planted_object_survives_the_scan(tmp_path, monkeypatch, use_matrix):
    """Allowed deletes use their own copy, so the leaked object is still there for a judge.

    Without the intended matrix, admin's DELETE is the last delete cell: before the fix
    it deleted the planted invoice and "Run it yourself" then got 404.
    """
    from fastapi.testclient import TestClient

    from target_app.main import INVOICES

    monkeypatch.delenv("FIXED", raising=False)
    facts = extract_from_repo(ROOT, output_file=str(tmp_path / "facts.json"))
    reset_state()
    with TestClient(app) as client:
        results = run_engine(
            output_file=str(tmp_path / "results.json"),
            client=client,
            facts=facts,
            intended_matrix=infer_intended_matrix_heuristic(facts) if use_matrix else None,
            admin_email=ADMIN_EMAIL,
            admin_password=ADMIN_PASSWORD,
        )
    admin_delete = next(r for r in results if r["method"] == "DELETE" and r["role"] == "admin")
    assert admin_delete["status"] == "SAFE"  # the delete was still really tested
    leak = next(r for r in results if r["breach"] and r["route"] == "/invoices/{id}")
    _, path, _ = parse_curl(leak["poc"]["curl"], BASE)
    assert int(path.rsplit("/", 1)[1]) in INVOICES  # the planted invoice is still there


# --- --tokens mode: the app may have no /signup, so use the person's own userB token ------


def test_own_tokens_mode_never_signs_up_and_skips_role_changes():
    repro = build_repro(red(response='{"note":"MARKER-abc123"}'), BASE, own_tokens=True)
    for script in repro.values():
        assert "signup" not in script and "login" not in script
        assert "<your userB token>" in script and "MARKER-abc123" in script
    role_change = red("PUT", "/users/{user_id}/role", "owner", action="update_role",
                      curl=_build_curl_cmd(BASE, "/users/9/role", "PUT", "owner", has_auth=True,
                                           json_body={"role": "admin"}))
    assert build_repro(role_change, BASE, own_tokens=True) is None


@pytest.mark.skipif(not (shutil.which("bash") and shutil.which("curl")) or os.name == "nt",
                    reason="needs bash and curl (macOS / Linux)")
def test_own_tokens_commands_show_the_leak_with_the_pasted_token(demo_app, tmp_path):
    import httpx

    base = f"http://127.0.0.1:{demo_app}"
    tokens = {}
    for name in ("alice", "bob"):
        login = {"email": f"{name}@real.test", "password": "pw-123456"}
        httpx.post(f"{base}/signup", json=login)
        reply = httpx.post(f"{base}/login", json=login).json()
        tokens[name] = reply.get("access_token") or reply.get("token")

    facts = extract_from_repo(ROOT, output_file=str(tmp_path / "facts.json"))
    results = run_engine(
        output_file=str(tmp_path / "results.json"),
        base_url=base,
        facts=facts,
        intended_matrix=infer_intended_matrix_heuristic(facts),
        tokens={"userA": tokens["alice"], "userB": tokens["bob"]},
    )
    reds = [r for r in results if r["breach"]]
    assert reds and all("repro" in r["poc"] for r in reds)
    for r in reds:
        script = r["poc"]["repro"]["bash"].replace("<your userB token>", tokens["bob"])
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30).stdout
        marker = next(w for w in r["poc"]["response"].replace('"', " ").split() if w.startswith("MARKER-"))
        assert marker in out, out


# --- "owner" cells: a normal user doing a staff-only action on their own object ----------


def _owner_approve():
    return red("POST", "/refunds/{refund_id}/approve", "owner", action="approve",
               curl=_build_curl_cmd(BASE, "/refunds/4/approve", "POST", "owner", has_auth=True),
               response='{"id":4,"reason":"MARKER-abc123","status":"approved"}')


def test_owner_cell_script_makes_its_own_object_first():
    setup = {"route": "/refunds", "body": {"reason": "judge-demo"}}
    repro = build_repro(_owner_approve(), BASE, setup=setup)
    bash, ps = repro["bash"], repro["powershell"]
    assert 'curl -s -X POST "$BASE/refunds" -H "Authorization: Bearer $TOKEN"' in bash
    assert '"$BASE/refunds/$ID/approve"' in bash and "/refunds/4/" not in bash
    assert '"$Base/refunds/$($Obj.id)/approve"' in ps
    for script in (bash, ps):
        assert "MARKER-" not in script and "staff" in script  # no planted secret; says what to look for


def test_owner_cell_gets_no_script_without_setup_or_with_own_tokens():
    setup = {"route": "/refunds", "body": {"reason": "judge-demo"}}
    assert build_repro(_owner_approve(), BASE) is None  # Snitch does not know how to make one
    assert build_repro(_owner_approve(), BASE, own_tokens=True, setup=setup) is None  # no data in a real account
    two_ids = red("POST", "/shops/{shop_id}/refunds/{refund_id}/approve", "owner",
                  curl=_build_curl_cmd(BASE, "/shops/1/refunds/4/approve", "POST", "owner", has_auth=True))
    assert build_repro(two_ids, BASE, setup=setup) is None


def _shell_for_this_os() -> tuple[str, list[str]] | None:
    """("bash" | "powershell", command prefix) that can run a repro script here, or None."""
    if os.name == "nt" and shutil.which("powershell"):
        return "powershell", ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command"]
    if os.name != "nt" and shutil.which("bash") and shutil.which("curl") and shutil.which("python3"):
        return "bash", ["bash", "-c"]
    return None


@pytest.mark.skipif(_shell_for_this_os() is None, reason="needs PowerShell (Windows) or bash, curl and python3")
def test_run_it_yourself_still_works_after_the_app_restarts(demo_app, tmp_path):
    """The judge runs the commands after the app was restarted: no scan data is left."""
    facts = extract_from_repo(ROOT, output_file=str(tmp_path / "facts.json"))
    results = run_engine(
        output_file=str(tmp_path / "results.json"),
        base_url=f"http://127.0.0.1:{demo_app}",
        facts=facts,
        intended_matrix=infer_intended_matrix_heuristic(facts),
    )
    leak = next(r for r in results if r["breach"] and r["method"] == "GET" and r["role"] == "other")
    reset_state()  # like a restart: the invoice the scan made is gone
    kind, prefix = _shell_for_this_os()
    out = subprocess.run([*prefix, leak["poc"]["repro"][kind]], capture_output=True, text=True, timeout=60).stdout
    secret = next(w.strip(",.\"") for w in out.split() if w.startswith("JUDGE-SECRET-"))
    assert out.count(secret) >= 2, out  # the leaked answer shows the victim's secret
    assert "not found" not in out.lower(), out
