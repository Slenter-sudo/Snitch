"""MILESTONE: one command, no config -> live matrix -> a real red cell.

The end-to-end test starts the real demo app and runs the real command in a separate
process, exactly as a person would (plus --no-open so no browser pops up in tests),
then watches the live page's WebSocket until the red cell arrives.
"""

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest
import uvicorn
from websockets.sync.client import connect

import cli
from target_app.main import app as target_app
from target_app.main import reset_state

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def parse(*argv):
    return cli.build_parser().parse_args(["run", "--repo", ".", "--url", ":8000", *argv])


# --- the defaults: one command, no config -------------------------------------------------


def test_plain_command_needs_no_options_and_defaults_to_live_and_open():
    args = parse()
    assert args.live is None  # decided at run time: live for a person at a terminal
    assert args.open is True
    assert args.output == "output"
    assert args.admin_email is None and args.admin_password is None


def test_live_is_on_in_a_terminal_and_off_in_scripts(monkeypatch):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli.wants_live(parse()) is True
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert cli.wants_live(parse()) is False  # piped / CI: no page to wait for
    assert cli.wants_live(parse("--live")) is True
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    assert cli.wants_live(parse("--no-live")) is False


# --- the milestone itself ---------------------------------------------------------------


@pytest.fixture()
def demo_app(monkeypatch):
    """The real demo app on a free port (vulnerable version)."""
    monkeypatch.delenv("FIXED", raising=False)
    reset_state()
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(target_app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline, "demo app did not start"
        time.sleep(0.02)
    yield port
    server.should_exit = True
    thread.join(timeout=5)


def test_one_command_shows_a_real_red_cell_live(demo_app, tmp_path):
    live_port = free_port()
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    env.pop("FIXED", None)
    for key in ("OPENAI_API_KEY", "SNITCH_LLM_API_KEY"):
        env.pop(key, None)  # the test must not call a paid LLM
    proc = subprocess.Popen(
        [sys.executable, "cli.py", "run", "--repo", ".", "--url", f":{demo_app}",
         "--output", str(tmp_path), "--live", "--no-open", "--pace", "0",
         "--live-port", str(live_port)],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        events = []
        deadline = time.monotonic() + 30
        ws = None
        while ws is None:  # the page server needs a moment to start
            assert proc.poll() is None, proc.stdout.read()
            assert time.monotonic() < deadline, "live page never came up"
            try:
                ws = connect(f"ws://127.0.0.1:{live_port}/ws", open_timeout=1)
            except OSError:
                time.sleep(0.1)
        with ws:
            while not events or events[-1]["type"] not in ("done", "error"):
                events.append(json.loads(ws.recv(timeout=30)))
    finally:
        if os.name == "nt":
            proc.terminate()  # Windows has no SIGINT for child processes
        else:
            proc.send_signal(signal.SIGINT)  # what Ctrl+C does
        try:
            output, _ = proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            output, _ = proc.communicate()

    assert events[-1]["type"] == "done", events[-1]
    plan = next(e for e in events if e["type"] == "plan")
    red = [e["result"] for e in events if e["type"] == "result" and e["result"]["breach"]]
    assert len(plan["cells"]) == 20
    assert {(r["method"], r["route"], r["role"]) for r in red} >= {("GET", "/invoices/{id}", "other")}

    bola = next(r for r in red if r["route"] == "/invoices/{id}")
    assert bola["secret_found"] is True and "MARKER-" in bola["poc"]["response"]  # real proof
    saved = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert sum(r["breach"] for r in saved) == len(red)  # the page showed what was saved
    assert "Live page: http://127.0.0.1:" in output
