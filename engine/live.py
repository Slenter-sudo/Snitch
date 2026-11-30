"""Live matrix: while a scan runs, every result goes to the results page over a WebSocket.

    python cli.py run --repo . --url http://127.0.0.1:8000 --live

starts a small local server (127.0.0.1:8765 by default) that serves the results page and
a WebSocket at /ws. The scan waits until the page is open, then each cell turns green,
red or grey as soon as its verdict is ready.

What goes over the WebSocket (one JSON object per message):
    {"type": "status", "text": "Creating test users"}
    {"type": "plan",   "cells": [...], "pace": 0.15}   every cell, before any is tested
    {"type": "result", "index": 3, "result": {...}}     one results.json entry
    {"type": "fix",    "index": 3, "fix": "..."}         suggested fix for a red cell (after all cells)
    {"type": "done",   "coverage": {...}, "results_file": "output/results.json"}
    {"type": "error",  "message": "..."}

A page that opens late (or reloads) first gets everything sent so far, so it never misses
a cell. Real scans of a small app finish in well under a second, so results can be shown
a little apart ("pace") to make the grid filling up visible. --pace 0 shows real speed.

Only the page, results.json and coverage.json are served: never the rest of the repo.
"""

from __future__ import annotations

import asyncio
import os
import queue
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VIEWER_DIR = os.path.join(REPO_ROOT, "viewer")
SERVED_OUTPUT_FILES = {"results.json", "coverage.json"}
DEFAULT_LIVE_PORT = 8765
DEFAULT_PACE = 0.15


class LiveFeed:
    """Thread-safe list of events. Results are released at most one per `pace` seconds."""

    def __init__(self, pace: float = 0.0) -> None:
        if pace < 0:
            raise ValueError("pace must be 0 or more seconds")
        self.pace = pace
        self._events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._incoming: queue.Queue[dict[str, Any]] = queue.Queue()
        self._clients = 0
        self._client_seen = threading.Event()
        threading.Thread(target=self._release, name="snitch-live-feed", daemon=True).start()

    # -- producer side (the scan) --
    def publish(self, event: dict[str, Any]) -> None:
        if event.get("type") == "plan":
            event = {**event, "pace": self.pace}
        self._incoming.put(event)

    def wait_until_shown(self) -> None:
        """Block until every published event is visible to pages."""
        self._incoming.join()

    def _release(self) -> None:
        while True:
            event = self._incoming.get()
            with self._lock:
                self._events.append(event)
            if event.get("type") == "result" and self.pace:
                time.sleep(self.pace)
            self._incoming.task_done()

    # -- consumer side (pages) --
    def events_since(self, cursor: int) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events[cursor:])

    def client_connected(self) -> None:
        with self._lock:
            self._clients += 1
        self._client_seen.set()

    def client_left(self) -> None:
        with self._lock:
            self._clients -= 1

    def wait_for_page(self, timeout: float | None = None) -> bool:
        """Block until at least one page is connected."""
        return self._client_seen.wait(timeout)


async def _page_closed(ws: WebSocket, wait: float) -> bool:
    """Wait up to `wait` seconds for a message from the page; True if the page went away."""
    try:
        message = await asyncio.wait_for(ws.receive(), timeout=wait)
    except asyncio.TimeoutError:
        return False
    return message.get("type") == "websocket.disconnect"


LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _is_local_page(host: str | None, origin: str | None) -> bool:
    """True if a WebSocket comes from the live page itself (or a non-browser client).

    Host must be a local name (blocks DNS rebinding). A browser always sends Origin: it
    must be http(s)://<the same host:port>. No Origin means a script, not a web page.
    """
    if not host:
        return False
    host_name = urlsplit(f"//{host}").hostname
    if host_name not in LOCAL_HOSTS:
        return False
    if origin is None:
        return True
    parts = urlsplit(origin)
    return parts.scheme in ("http", "https") and parts.netloc == host


def create_live_app(feed: LiveFeed, output_dir: str) -> FastAPI:
    app = FastAPI(title="Snitch live matrix", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def always_fresh(request, call_next):
        # A page on another site that points its own name at 127.0.0.1 (DNS rebinding)
        # would send its own Host: refuse it, so it cannot read the results.
        if not _is_local_page(request.headers.get("host"), None):
            return PlainTextResponse("Bad host", status_code=400)
        # Browsers otherwise keep an old copy of the page between runs (e.g. on demo day).
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-cache"
        return response

    @app.get("/")
    def root() -> RedirectResponse:
        return RedirectResponse("/viewer/?live=1")

    @app.get("/output/{name}")
    def output_file(name: str) -> FileResponse:
        path = os.path.join(output_dir, name)
        if name not in SERVED_OUTPUT_FILES or not os.path.isfile(path):
            raise HTTPException(status_code=404)
        return FileResponse(path, media_type="application/json")

    @app.websocket("/ws")
    async def live(ws: WebSocket) -> None:
        # Browsers let any website open a WebSocket to 127.0.0.1, so only the live page
        # itself may connect: the Host must be local and the Origin (if any) the same host.
        if not _is_local_page(ws.headers.get("host"), ws.headers.get("origin")):
            await ws.close(code=1008)  # policy violation
            return
        await ws.accept()
        feed.client_connected()
        cursor = 0
        try:
            while True:
                events = feed.events_since(cursor)
                for event in events:
                    await ws.send_json(event)
                cursor += len(events)
                if not events and await _page_closed(ws, wait=0.03):
                    break
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            feed.client_left()

    app.mount("/viewer", StaticFiles(directory=VIEWER_DIR, html=True), name="viewer")
    return app


class LiveServer:
    """Runs the live page server in a background thread (127.0.0.1 only)."""

    def __init__(self, feed: LiveFeed, output_dir: str, port: int = DEFAULT_LIVE_PORT) -> None:
        self.feed = feed
        self.port = port
        config = uvicorn.Config(
            create_live_app(feed, output_dir),
            host="127.0.0.1",
            port=port,
            log_level="warning",
            ws="websockets-sansio",  # needs uvicorn>=0.35 and websockets>=13 (requirements.txt)
            lifespan="off",
            timeout_graceful_shutdown=1,
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._run, name="snitch-live-server", daemon=True)

    def _run(self) -> None:
        try:
            self._server.run()
        except SystemExit:  # uvicorn exits like this when the port is busy; start() reports it
            pass

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/viewer/?live=1"

    def start(self, timeout: float = 10.0) -> None:
        self._thread.start()
        deadline = time.monotonic() + timeout
        while not self._server.started:
            if not self._thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError(
                    f"could not start the live page on port {self.port} "
                    "(is it already in use? try --live-port)"
                )
            time.sleep(0.02)

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5)
