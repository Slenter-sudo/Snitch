"""Honest coverage: why a cell is grey, and which routes were not tested at all.

Two things live here:
  - unknown_reason(...): a short, plain reason for every UNKNOWN (grey) cell, saved in
    results.json as "unknown_reason".
  - build_coverage(...): the line under the matrix, "N tested · M unmapped · K breaches",
    plus the list of facts.json routes that got no cells, each with a reason.
    Saved as coverage.json next to results.json.

Rule: every route in facts.json is either in the grid or in the unmapped list.
"""

import json
import os
from typing import Any

from provisioner.core import is_write_cell

AUTH_ROUTES = {"/signup", "/login", "/register", "/token", "/auth/login", "/auth/signup"}


# --- why is this cell grey? ------------------------------------------------------------
def missing_role_reason(role: str) -> str:
    if role == "admin":
        return "no admin account: pass --admin-email and --admin-password"
    return f"no '{role}' test user could be created"


def missing_object_reason(object_name: str) -> str:
    return f"no test {object_name} could be created (no create route, or creating it failed)"


def unknown_reason(cell: dict[str, Any], result: dict[str, Any]) -> str:
    """Explain an UNKNOWN verdict from what the app answered."""
    http = result.get("http_status")
    intended = str(cell.get("intended", "")).upper()
    role = str(cell.get("role", ""))
    if http is None:
        return "no answer from the app"
    if http >= 500:
        return f"the app crashed (HTTP {http})"
    if http == 401 and role != "anon":
        return (
            f"the app did not accept the {role} user's login token (HTTP 401), "
            "so this says nothing about the rule; check the token"
        )
    if intended == "ALLOW":
        return f"expected access, but the app answered HTTP {http}"
    if http == 404:
        return (
            "the app answered 404 Not Found for this path, so Snitch may be calling "
            "a wrong path (for example a missing router prefix)"
        )
    if is_write_cell(cell) and 200 <= http < 300:
        return f"the write was accepted (HTTP {http}), but the change could not be verified"
    if 200 <= http < 300:
        return (
            f"the app answered HTTP {http}, but the planted secret was not in the answer, "
            "so it is not proven whether access was given or refused"
        )
    return f"the result could not be judged (HTTP {http})"


def with_unknown_reason(cell: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """Add "unknown_reason" to a grey result that does not have one yet."""
    if result.get("status") == "UNKNOWN" and not result.get("unknown_reason"):
        result["unknown_reason"] = unknown_reason(cell, result)
    return result


# --- which routes are not in the grid? -------------------------------------------------
def _route_key(method: Any, route: Any) -> tuple[str, str]:
    return str(method or "").upper(), str(route or "")


def _unmapped_reason(route_entry: dict[str, Any]) -> str:
    route = str(route_entry.get("route", "")).rstrip("/") or "/"
    if route in AUTH_ROUTES:
        return "sign-up / login route (Snitch uses it to create the test users)"
    if not route_entry.get("object"):
        return "not linked to any object, so there is nothing to own or protect"
    return "no cells were planned for this route"


def build_coverage(facts: dict[str, Any] | None, results: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts for the coverage line, and every facts.json route that is not in the grid."""
    in_grid = {_route_key(r.get("method"), r.get("route")) for r in results}
    unmapped: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for entry in (facts or {}).get("routes") or []:
        if not isinstance(entry, dict):
            continue
        key = _route_key(entry.get("method"), entry.get("route"))
        if key in in_grid or key in seen:
            continue
        seen.add(key)
        unmapped.append({"method": key[0], "route": key[1], "reason": _unmapped_reason(entry)})

    statuses = [r.get("status") for r in results]
    return {
        "tested": sum(s in ("SAFE", "BREACH") for s in statuses),
        "unknown": statuses.count("UNKNOWN"),
        "breaches": statuses.count("BREACH"),
        "unmapped_count": len(unmapped),
        "unmapped": unmapped,
    }


def coverage_line(coverage: dict[str, Any]) -> str:
    line = (
        f"{coverage['tested']} tested · {coverage['unmapped_count']} unmapped · "
        f"{coverage['breaches']} breaches"
    )
    if coverage.get("unknown"):
        line += f" · {coverage['unknown']} unknown"
    return line


def coverage_path_for(results_file: str) -> str:
    """output/results.json -> output/coverage.json"""
    return os.path.join(os.path.dirname(results_file), "coverage.json")


def write_coverage_json(coverage: dict[str, Any], path: str) -> None:
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(coverage, f, indent=4, ensure_ascii=False)
