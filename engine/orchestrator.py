"""Async orchestrator: runs every matrix cell as its own asyncio task.

How it runs:
  1. All read cells (GET) at the same time.
  2. Then the write cells (POST, PUT, PATCH, DELETE). Writes that touch the same
     object run one after another in their original order, so one write cannot
     change the object under another. Writes on different objects run in parallel.
  At most `max_concurrency` cells (default 50) are in flight at any moment.

A cell that times out or crashes becomes UNKNOWN. It is never SAFE.

The orchestrator does not know how to test a cell. The caller passes `execute`, an
async function that takes one cell and returns its results.json entry, or uses
run_blocking_cells() with a normal function (that is what run_engine() does).
The engine gives each write cell its own fresh user.
"""

import asyncio
import sys
from collections.abc import Awaitable, Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx

from engine.http_utils import _extract_auth_headers, _resolve_path
from provisioner.core import is_write_cell

DEFAULT_MAX_CONCURRENCY = 50
DEFAULT_CELL_TIMEOUT = 30.0

Cell = dict[str, Any]
Result = dict[str, Any]
Executor = Callable[[Cell], Awaitable[Result]]
OnResult = Callable[[int, Result], None]  # (index in the input list, results.json entry)


async def async_send(
    token: Any,
    method: str,
    path: str,
    *,
    client: httpx.AsyncClient,
    object_id: Any = None,
    json: Any = None,
) -> dict[str, Any]:
    """Async version of send(): one request as user X to object Y.

    Returns {'status': int | None, 'body': str}. A timeout or connection error gives
    status None, which the oracle turns into UNKNOWN.
    """
    req_kwargs: dict[str, Any] = {"headers": _extract_auth_headers(token)}
    if json is not None:
        req_kwargs["json"] = json
    try:
        response = await client.request(
            method.upper(), _resolve_path(path, object_id=object_id), **req_kwargs
        )
    except httpx.HTTPError:
        return {"status": None, "body": ""}
    return {"status": response.status_code, "body": response.text}


def unknown_result(cell: Cell, reason: str = "") -> Result:
    """A results.json entry for a cell we could not test, with the reason why."""
    result: Result = {
        "object": cell.get("object"),
        "action": cell.get("action"),
        "route": cell.get("route"),
        "method": str(cell.get("method", "")).upper(),
        "role": cell.get("role"),
        "intended": str(cell.get("intended", "")).upper(),
        "status": "UNKNOWN",
        "http_status": None,
        "secret_found": False,
        "breach": False,
        "poc": {"curl": "", "response": "", "fix": ""},
    }
    if reason:
        result["unknown_reason"] = reason
    if "reason" in cell:
        result["reason"] = cell["reason"]
    if "confidence" in cell:
        result["confidence"] = cell["confidence"]
    return result


def _check_limits(max_concurrency: int, cell_timeout: float) -> None:
    if max_concurrency < 1:
        raise ValueError("max_concurrency must be at least 1")
    if cell_timeout <= 0:
        raise ValueError("cell_timeout must be more than 0 seconds")


def _describe(cell: Cell) -> str:
    return f"{str(cell.get('method', '')).upper()} {cell.get('route')} as {cell.get('role')}"


def _write_group_key(cell: Cell) -> Any:
    """Writes with the same key run one after another (they hit the same object)."""
    return cell.get("object")


def _is_role_write(cell: Cell) -> bool:
    """True for role-escalation write cells that should run after normal object writes."""
    return cell.get("action") == "update_role" or str(cell.get("route", "")).rstrip("/").endswith("/role")


async def run_cells(
    cells: Iterable[Cell],
    execute: Executor,
    *,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    cell_timeout: float = DEFAULT_CELL_TIMEOUT,
    on_result: OnResult | None = None,
) -> list[Result]:
    """Run all cells (reads first, then writes) and return results in the input order.

    on_result(index, result) is called as soon as each cell is done (used by the live page).
    """
    _check_limits(max_concurrency, cell_timeout)
    cells = list(cells)
    results: list[Result | None] = [None] * len(cells)
    limit = asyncio.Semaphore(max_concurrency)

    async def run_one(idx: int) -> None:
        cell = cells[idx]
        async with limit:
            try:
                results[idx] = await asyncio.wait_for(execute(cell), timeout=cell_timeout)
            except Exception as exc:  # timeout, network error, bug in execute: never SAFE
                reason = (
                    f"timed out after {cell_timeout:g} s"
                    if isinstance(exc, asyncio.TimeoutError)
                    else f"{type(exc).__name__}: {exc}"
                )
                print(f"Warning: {_describe(cell)} is UNKNOWN ({reason})", file=sys.stderr)
                results[idx] = unknown_result(cell, reason)
            if on_result is not None:
                try:
                    on_result(idx, results[idx])
                except Exception as exc:  # a broken live page must never break the scan
                    print(f"Warning: live update failed: {exc}", file=sys.stderr)

    async def run_in_order(indexes: list[int]) -> None:
        for idx in indexes:
            await run_one(idx)

    read_idx = [i for i, c in enumerate(cells) if not is_write_cell(c)]
    await asyncio.gather(*(run_one(i) for i in read_idx))

    write_groups: dict[Any, list[int]] = {}
    role_write_groups: dict[Any, list[int]] = {}
    for i, c in enumerate(cells):
        if is_write_cell(c):
            target_groups = role_write_groups if _is_role_write(c) else write_groups
            target_groups.setdefault(_write_group_key(c), []).append(i)
    await asyncio.gather(*(run_in_order(group) for group in write_groups.values()))
    await asyncio.gather(*(run_in_order(group) for group in role_write_groups.values()))

    return [
        r if r is not None else unknown_result(cells[i], "the cell was never run")
        for i, r in enumerate(results)
    ]


def run_cells_sync(cells: Iterable[Cell], execute: Executor, **kwargs: Any) -> list[Result]:
    """run_cells() for normal (non-async) code."""
    return asyncio.run(run_cells(cells, execute, **kwargs))


def run_blocking_cells(
    cells: Iterable[Cell],
    work: Callable[[Cell], Result],
    *,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    cell_timeout: float = DEFAULT_CELL_TIMEOUT,
    on_result: OnResult | None = None,
) -> list[Result]:
    """Same scheduling as run_cells(), for a normal (blocking) per-cell function.

    The engine's cell code uses the blocking httpx.Client, so each cell task runs it
    in a worker thread. There are as many threads as the concurrency limit (50).
    """
    _check_limits(max_concurrency, cell_timeout)
    pool = ThreadPoolExecutor(max_workers=max_concurrency, thread_name_prefix="snitch-cell")

    async def execute(cell: Cell) -> Result:
        return await asyncio.get_running_loop().run_in_executor(pool, work, cell)

    try:
        return run_cells_sync(
            cells,
            execute,
            max_concurrency=max_concurrency,
            cell_timeout=cell_timeout,
            on_result=on_result,
        )
    finally:
        # A timed-out cell can still be waiting on the network in its thread. Wait for it
        # (the HTTP client's own timeout bounds this), so the caller never closes the
        # client while a thread is still using it.
        pool.shutdown(wait=True, cancel_futures=True)
