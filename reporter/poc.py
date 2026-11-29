"""Turns a red cell into commands anyone can run to see the leak themselves.

The curl in results.json uses a placeholder token on purpose (real tokens are never
saved). So for each red cell we also write a short script that:
  1. signs up a brand-new user (a "judge"), with a random email, through the app,
  2. logs in and keeps that user's token,
  3. sends the same request Snitch flagged,
and says what to look for in the answer (the leaked MARKER, or the new role).

Two versions: bash (macOS / Linux) and PowerShell (Windows). Nothing secret is in them:
the judge account is new and only exists in the scanned app.

A red cell gets a script only when a brand-new user can repeat it, which is true for the
"other" and "anon" roles and for role changes (a user making itself admin). An "owner"
cell (a normal user doing a staff-only action on their own object, like approving their
own refund) gets one too when Snitch knows how the object was made: the script first makes
the new user's own object, then sends the request on it. For other roles (for example a
leak that needs the admin login) the script is left out.

With --tokens the app may have no sign-up route, so the script does not sign up anyone:
it asks you to paste the userB token you gave Snitch. Role changes and "owner" cells get
no script there, so it never changes your real account or adds data to it.
"""

from __future__ import annotations

import json
import re
import shlex
from typing import Any

from provisioner.core import TOKEN_KEYS

SIGNUP_ROUTE = "/signup"
LOGIN_ROUTE = "/login"
JUDGE_PASSWORD = "judge-demo-pass"  # only for the throw-away judge account in the scanned app

OWN_TOKEN_HINT = "<your userB token>"

_MARKER = re.compile(r"MARKER-[A-Za-z0-9]+")
_CURL = re.compile(
    r"^curl -X (?P<method>[A-Z]+) (?P<url>\S+)"
    r"(?: -H 'Authorization: Bearer <[^>]*>')?"
    r"(?: -H 'Content-Type: application/json')?"
    r"(?: -d '(?P<body>.*)')?$"
)
_PARAM = re.compile(r"\{[^{}]+\}")


def parse_curl(curl: str, base_url: str) -> tuple[str, str, dict[str, Any] | None] | None:
    """Read back (method, path, json body) from a curl line that the engine wrote."""
    match = _CURL.match(curl.strip())
    if not match or not match["url"].startswith(base_url):
        return None
    body = json.loads(match["body"]) if match["body"] else None
    return match["method"], match["url"][len(base_url):] or "/", body


def _object_path(route_template: str, placeholder: str) -> str | None:
    """/refunds/{refund_id}/approve -> /refunds/<placeholder>/approve; None if not one id."""
    return _PARAM.sub(placeholder, route_template) if len(_PARAM.findall(route_template)) == 1 else None


def is_role_change(result: dict[str, Any]) -> bool:
    return result.get("action") == "update_role" or str(result.get("route", "")).rstrip("/").endswith("/role")


def _self_path(route_template: str, placeholder: str) -> str:
    """/users/{user_id}/role -> /users/<placeholder>/role (the judge changes their own role)."""
    return _PARAM.sub(placeholder, route_template, count=1)


def expected_text(result: dict[str, Any], body: dict[str, Any] | None) -> str:
    if result.get("role") == "owner" and not is_role_change(result):
        return (
            "the app does it and answers with the object, not a 403 error, so a normal user "
            "just did something only staff should do"
        )
    marker = _MARKER.search(str(result.get("poc", {}).get("response", "")))
    if marker:
        return f"the answer contains {marker.group(0)}, the secret Snitch planted in another user's data"
    if is_role_change(result) and body and "role" in body:
        return f'the answer shows "role": "{body["role"]}", so a normal user just changed their own role'
    return "the app answers with HTTP 200 instead of 401 or 403"


def build_repro(
    result: dict[str, Any],
    base_url: str,
    own_tokens: bool = False,
    setup: dict[str, Any] | None = None,
) -> dict[str, str] | None:
    """{"bash": "...", "powershell": "..."} for a red cell, or None if it cannot be repeated.

    own_tokens: the scan ran with --tokens, so use the person's own userB token, no sign-up.
    setup: {"route": "/refunds", "body": {...}}, how to make the object, for "owner" cells.
    """
    if not result.get("breach"):
        return None
    parsed = parse_curl(str(result.get("poc", {}).get("curl", "")), base_url)
    if parsed is None:
        return None
    method, path, body = parsed
    role = result.get("role")
    role_change = is_role_change(result)
    make = None  # (create route, create body) when the new user first makes their own object
    if role == "anon":
        needs_user = False
    elif role == "other" or role_change:
        needs_user = True
    elif role == "owner" and setup and setup.get("route") and not own_tokens:
        if _object_path(result["route"], "X") is None:
            return None
        needs_user = True
        make = (str(setup["route"]), setup.get("body"))
    else:
        return None  # e.g. needs the admin login: a brand-new user cannot show it
    if own_tokens and role_change:
        return None  # never changes a real account's role

    expect = expected_text(result, body)
    # "localhost" can mean IPv6 (::1) on Windows, which an app bound to 127.0.0.1 never answers.
    shown_base = base_url.replace("://localhost", "://127.0.0.1", 1)
    return {
        "bash": _bash(
            shown_base, method, path, body, needs_user, role_change, result, expect, own_tokens, make
        ),
        "powershell": _powershell(
            shown_base, method, path, body, needs_user, role_change, result, expect, own_tokens, make
        ),
    }


# --- bash (macOS / Linux) ----------------------------------------------------------------
def _bash(
    base, method, path, body, needs_user, role_change, result, expect, own_tokens=False, make=None
) -> str:
    token_expr = " or ".join(f'd.get("{k}")' for k in TOKEN_KEYS)
    lines = [f"BASE={shlex.quote(base)}"]
    if needs_user and own_tokens:
        lines += [
            f"TOKEN={shlex.quote(OWN_TOKEN_HINT)}  # paste the userB token you gave Snitch",
            "",
            "# Send the request Snitch flagged, as userB",
        ]
    elif needs_user:
        lines += [
            'EMAIL="judge-$(date +%s)-$RANDOM@snitch.test"  # new every time, so you can run it again',
            f"LOGIN=\"{{\\\"email\\\":\\\"$EMAIL\\\",\\\"password\\\":\\\"{JUDGE_PASSWORD}\\\"}}\"",
            "",
            "# 1. Sign up a brand-new user",
            f'USER_ID=$(curl -s -X POST "$BASE{SIGNUP_ROUTE}" -H \'Content-Type: application/json\' -d "$LOGIN" '
            "| python3 -c 'import json,sys; print(json.load(sys.stdin).get(\"id\", \"\"))')",
            "",
            "# 2. Log in as that user and keep the token",
            f'TOKEN=$(curl -s -X POST "$BASE{LOGIN_ROUTE}" -H \'Content-Type: application/json\' -d "$LOGIN" '
            f"| python3 -c 'import json,sys; d=json.load(sys.stdin); print({token_expr})')",
            "",
        ]
        if make:
            route, make_body = make
            make_parts = [f'curl -s -X POST "$BASE{route}" -H "Authorization: Bearer $TOKEN"']
            if make_body is not None:
                make_parts.append("-H 'Content-Type: application/json'")
                make_parts.append(f"-d {shlex.quote(json.dumps(make_body, separators=(',', ':')))}")
            lines += [
                "# 3. As that user, make their own object and keep its id",
                "ID=$(" + " ".join(make_parts)
                + " | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"id\"])')",
                "",
                "# 4. Send the request Snitch flagged, on that object",
            ]
        else:
            lines += ["# 3. Send the request Snitch flagged"]
    else:
        lines += ["", "# Send the request Snitch flagged, without logging in"]

    if role_change:
        url_path = _self_path(result["route"], "$USER_ID")
    elif make:
        url_path = _object_path(result["route"], "$ID")
    else:
        url_path = path
    parts = [f'curl -s -X {method} "$BASE{url_path}"']
    if needs_user:
        parts.append('-H "Authorization: Bearer $TOKEN"')
    if body is not None:
        parts.append("-H 'Content-Type: application/json'")
        parts.append(f"-d {shlex.quote(json.dumps(body, separators=(',', ':')))}")
    lines += [" ".join(parts), "echo", "", f"# Expected: {expect}."]
    return "\n".join(lines) + "\n"


# --- PowerShell (Windows) ------------------------------------------------------------------
def _ps_quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _powershell(
    base, method, path, body, needs_user, role_change, result, expect, own_tokens=False, make=None
) -> str:
    verb = method.capitalize()
    lines = [f"$Base = {_ps_quote(base)}"]
    if needs_user and own_tokens:
        lines += [
            f"$Token = {_ps_quote(OWN_TOKEN_HINT)}  # paste the userB token you gave Snitch",
            "",
            "# Send the request Snitch flagged, as userB",
        ]
    elif needs_user:
        checks = [f"($Reply.{k}) {{ $Reply.{k} }}" for k in TOKEN_KEYS]
        token_expr = "if " + " elseif ".join(checks) + " else { '' }"
        lines += [
            f"$Login = @{{ email = \"judge-$(Get-Random)@snitch.test\"; password = '{JUDGE_PASSWORD}' }} | ConvertTo-Json",
            "",
            "# 1. Sign up a brand-new user",
            f'$User = Invoke-RestMethod -Method Post -Uri "$Base{SIGNUP_ROUTE}" -ContentType "application/json" -Body $Login',
            "",
            "# 2. Log in as that user and keep the token",
            f'$Reply = Invoke-RestMethod -Method Post -Uri "$Base{LOGIN_ROUTE}" -ContentType "application/json" -Body $Login',
            f"$Token = {token_expr}",
            "",
        ]
        if make:
            route, make_body = make
            make_cmd = (
                f'$Obj = Invoke-RestMethod -Method Post -Uri "$Base{route}" '
                '-Headers @{ Authorization = "Bearer $Token" }'
            )
            if make_body is not None:
                make_cmd += f" -ContentType \"application/json\" -Body {_ps_quote(json.dumps(make_body))}"
            lines += [
                "# 3. As that user, make their own object and keep its id",
                make_cmd,
                "",
                "# 4. Send the request Snitch flagged, on that object",
            ]
        else:
            lines += ["# 3. Send the request Snitch flagged"]
    else:
        lines += ["", "# Send the request Snitch flagged, without logging in"]

    if role_change:
        url_path = _self_path(result["route"], "$($User.id)")
    elif make:
        url_path = _object_path(result["route"], "$($Obj.id)")
    else:
        url_path = path
    parts = [f'Invoke-RestMethod -Method {verb} -Uri "$Base{url_path}"']
    if needs_user:
        parts.append('-Headers @{ Authorization = "Bearer $Token" }')
    if body is not None:
        parts.append(f"-ContentType \"application/json\" -Body {_ps_quote(json.dumps(body))}")
    lines += [" ".join(parts) + " | ConvertTo-Json -Depth 5", "", f"# Expected: {expect}."]
    return "\n".join(lines) + "\n"
