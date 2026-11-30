"""Turns a red cell into commands anyone can run to see the leak themselves.

The curl in results.json uses a placeholder token on purpose (real tokens are never
saved). So for each red cell we also write a short script, in bash (macOS / Linux) and
PowerShell (Windows), that repeats the hole from scratch:

  "other" / "anon" cells, when Snitch knows how the object is made:
    1. sign up a brand-new VICTIM user and log in,
    2. as the victim, create the object with a fresh JUDGE-SECRET-... in it,
    3. sign up a second brand-new user and log in (not for "anon"),
    4. send the request Snitch flagged, on the VICTIM's object,
  and say what to look for (the victim's JUDGE-SECRET, or that the write went through).
  The script needs nothing from the scan, so it still works after the app restarts and
  its data is gone (the scan's own objects are not used at all).

  Role changes: a new user makes itself admin.
  "Owner" cells (a normal user doing a staff-only action on their own object, like
  approving their own refund): a new user makes its own object, then acts on it.
  Without a known way to make the object, "other" / "anon" scripts fall back to the
  object the scan made (and only work while that object still exists).

For other roles (for example a leak that needs the admin login) the script is left out.
Nothing secret is in the scripts: the users they make are new and exist only in the app.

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
# Stands for the secret in a create body (engine/core.py _repro_setup puts it there): the
# victim script swaps in a fresh JUDGE-SECRET, the owner script a plain word.
SECRET_PLACEHOLDER = "__JUDGE_SECRET__"
OWNER_TEXT = "judge-demo"

OWN_TOKEN_HINT = "<your userB token>"

_MARKER = re.compile(r"MARKER-[A-Za-z0-9]+")
_PARAM = re.compile(r"\{[^{}]+\}")


def parse_curl(curl: str, base_url: str) -> tuple[str, str, dict[str, Any] | None] | None:
    """Read back (method, path, json body) from a curl line that the engine wrote.

    The line is split the way a shell would (the engine quotes the URL and the body), so a
    quoted URL or a body with a ' in it reads back exactly.
    """
    try:
        words = shlex.split(curl.strip())
    except ValueError:
        return None
    if len(words) < 4 or words[:2] != ["curl", "-X"] or not words[2].isalpha() or not words[2].isupper():
        return None
    method, url, rest = words[2], words[3], words[4:]
    body_text = None
    i = 0
    while i < len(rest):
        flag = rest[i]
        if flag not in ("-H", "-d") or i + 1 >= len(rest):
            return None
        value = rest[i + 1]
        if flag == "-H" and not (
            re.fullmatch(r"Authorization: Bearer <[^>]*>", value) or value == "Content-Type: application/json"
        ):
            return None
        if flag == "-d":
            body_text = value
        i += 2
    if not url.startswith(base_url):
        return None
    try:
        body = json.loads(body_text) if body_text else None
    except ValueError:
        return None
    return method, url[len(base_url):] or "/", body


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


def _victim_expectation(result: dict[str, Any], secret_in_body: bool) -> str:
    """What the judge should see when the request hits the victim's own object."""
    method = str(result.get("method", "")).upper()
    obj = str(result.get("object") or "object")
    who = "someone who is not logged in" if result.get("role") == "anon" else "another user"
    if method == "GET":
        if secret_in_body:
            return f"the answer above contains SECRET, the secret the victim put in their own {obj}"
        return f"the answer above shows the victim's {obj}, not a 401 / 403 / 404 error"
    if method == "DELETE":
        return (
            f"the app accepts it (no 401 / 403 / 404), and the victim's own read after it fails "
            f"or shows the {obj} as deleted: {who} just deleted the victim's {obj}"
        )
    return f"the app accepts it (no 401 / 403 / 404): {who} just changed the victim's {obj}"


def build_repro(
    result: dict[str, Any],
    base_url: str,
    own_tokens: bool = False,
    setup: dict[str, Any] | None = None,
) -> dict[str, str] | None:
    """{"bash": "...", "powershell": "..."} for a red cell, or None if it cannot be repeated.

    own_tokens: the scan ran with --tokens, so use the person's own userB token, no sign-up.
    setup: {"route": "/refunds", "body": {...}}, how to make the object (the secret replaced
        by SECRET_PLACEHOLDER), for "owner" cells and for self-contained "other" / "anon" ones.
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
    victim = None  # (create route, create body) when a victim user makes the object first
    has_setup = bool(setup and setup.get("route"))
    if role == "anon":
        needs_user = False
    elif role == "other" or role_change:
        needs_user = True
    elif role == "owner" and not own_tokens and not _PARAM.findall(str(result.get("route", ""))):
        # No object in the path (e.g. POST /employees): "owner" is just a normal logged-in
        # user there, so a brand-new user repeats it as it is.
        needs_user = True
    elif role == "owner" and has_setup and not own_tokens:
        if _object_path(result["route"], "X") is None:
            return None
        needs_user = True
        make = (str(setup["route"]), _fill(setup.get("body"), OWNER_TEXT))
    else:
        return None  # e.g. needs the admin login: a brand-new user cannot show it
    if own_tokens and role_change:
        return None  # never changes a real account's role
    if (
        role in ("other", "anon")
        and not role_change
        and has_setup
        and not own_tokens
        and len(_PARAM.findall(str(result.get("route", "")))) <= 1
    ):
        victim = (str(setup["route"]), setup.get("body"))

    expect = expected_text(result, body)
    # "localhost" can mean IPv6 (::1) on Windows, which an app bound to 127.0.0.1 never answers.
    shown_base = base_url.replace("://localhost", "://127.0.0.1", 1)
    args = (shown_base, method, path, body, needs_user, role_change, result, expect, own_tokens, make, victim)
    return {"bash": _bash(*args), "powershell": _powershell(*args)}


def _fill(body: Any, text: str) -> Any:
    """The create body with the secret placeholder replaced by `text`."""
    if body is None:
        return None
    return json.loads(json.dumps(body).replace(SECRET_PLACEHOLDER, text))


def _a(word: str) -> str:
    """"an Invoice", "a Refund"."""
    return f"{'an' if word[:1].lower() in 'aeiou' else 'a'} {word}"


def _victim_parts(victim: tuple[str, Any]) -> tuple[str, str | None, bool]:
    """(create route, create body as compact JSON or None, whether the body holds the secret)."""
    route, body = victim
    if body is None:
        return route, None, False
    text = json.dumps(body, separators=(",", ":"))
    return route, text, SECRET_PLACEHOLDER in text


# --- bash (macOS / Linux) ----------------------------------------------------------------
# Text from the scanned code (a route, an object name) goes into double-quoted strings next
# to variables ($BASE, $VICTIM_ID) that must expand. Escape it so that nothing in it runs:
# a route like /files/$(rm -rf ~)/{id} in someone else's repo must stay plain text.
def _bash_dq(text: str) -> str:
    """text, safe inside "..." in bash: backslash, ", $ and ` lose their meaning; one line."""
    text = " ".join(str(text).splitlines())
    return "".join("\\" + ch if ch in '\\"$`' else ch for ch in text)


def _ps_dq(text: str) -> str:
    """text, safe inside "..." in PowerShell: ` $ and every kind of double quote are escaped."""
    text = " ".join(str(text).splitlines())
    return "".join("`" + ch if ch in '`$"“”„' else ch for ch in text)


def _one_line(text: str) -> str:
    """A comment stays one line, whatever the code's names hold."""
    return " ".join(str(text).splitlines())


def _bash(
    base, method, path, body, needs_user, role_change, result, expect, own_tokens=False, make=None,
    victim=None,
) -> str:
    token_expr = " or ".join(f'd.get("{k}")' for k in TOKEN_KEYS)
    read_token = f"python3 -c 'import json,sys; d=json.load(sys.stdin); print({token_expr})'"
    read_id = "python3 -c 'import json,sys; print(json.load(sys.stdin)[\"id\"])'"
    lines = [f"BASE={shlex.quote(base)}"]
    step = 1

    def add_step(text: str) -> None:
        nonlocal step
        lines.append(f"# {step}. {_one_line(text)}")
        step += 1

    secret_in_body = False
    if victim:
        v_route, v_body, secret_in_body = _victim_parts(victim)
        lines += [
            'SECRET="JUDGE-SECRET-$RANDOM$RANDOM"  # new every time',
            f"VICTIM_LOGIN=\"{{\\\"email\\\":\\\"victim-$(date +%s)-$RANDOM@snitch.test\\\",\\\"password\\\":\\\"{JUDGE_PASSWORD}\\\"}}\"",
            "",
        ]
        add_step("Sign up a brand-new victim user and log in")
        lines += [
            f'curl -s -X POST "$BASE{SIGNUP_ROUTE}" -H \'Content-Type: application/json\' -d "$VICTIM_LOGIN" > /dev/null',
            f'VICTIM_TOKEN=$(curl -s -X POST "$BASE{LOGIN_ROUTE}" -H \'Content-Type: application/json\' -d "$VICTIM_LOGIN" | {read_token})',
            "",
        ]
        add_step(f"As the victim, make {_a(result.get('object') or 'object')}" + (" with the secret in it" if secret_in_body else ""))
        make_parts = [f'curl -s -X POST "$BASE{_bash_dq(v_route)}" -H "Authorization: Bearer $VICTIM_TOKEN"']
        if v_body is not None:
            lines.append(f"BODY={shlex.quote(v_body)}")
            if secret_in_body:
                lines.append(f'BODY="${{BODY//{SECRET_PLACEHOLDER}/$SECRET}}"')
            make_parts += ["-H 'Content-Type: application/json'", '-d "$BODY"']
        lines += ["VICTIM_ID=$(" + " ".join(make_parts) + f" | {read_id})", ""]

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
        ]
        add_step("Sign up a brand-new user" if not victim else "Sign up a second brand-new user (the attacker)")
        lines += [
            f'USER_ID=$(curl -s -X POST "$BASE{SIGNUP_ROUTE}" -H \'Content-Type: application/json\' -d "$LOGIN" '
            "| python3 -c 'import json,sys; print(json.load(sys.stdin).get(\"id\", \"\"))')",
            "",
        ]
        add_step("Log in as that user and keep the token")
        lines += [f'TOKEN=$(curl -s -X POST "$BASE{LOGIN_ROUTE}" -H \'Content-Type: application/json\' -d "$LOGIN" | {read_token})', ""]
        if make:
            route, make_body = make
            make_parts = [f'curl -s -X POST "$BASE{_bash_dq(route)}" -H "Authorization: Bearer $TOKEN"']
            if make_body is not None:
                make_parts.append("-H 'Content-Type: application/json'")
                make_parts.append(f"-d {shlex.quote(json.dumps(make_body, separators=(',', ':')))}")
            add_step("As that user, make their own object and keep its id")
            lines += ["ID=$(" + " ".join(make_parts) + f" | {read_id})", ""]
            add_step("Send the request Snitch flagged, on that object")
        else:
            add_step("Send the request Snitch flagged" + (", on the victim's object" if victim else ""))
    elif victim:
        add_step("Without logging in, send the request Snitch flagged, on the victim's object")
    else:
        lines += ["", "# Send the request Snitch flagged, without logging in"]

    route_text = _bash_dq(result["route"])  # escaped first, then the id variable goes in
    if role_change:
        url_path = _self_path(route_text, "$USER_ID")
    elif make:
        url_path = _object_path(route_text, "$ID")
    elif victim:
        url_path = _object_path(route_text, "$VICTIM_ID") or route_text
    else:
        url_path = _bash_dq(path)
    parts = [f'curl -s -X {method} "$BASE{url_path}"']
    if needs_user:
        parts.append('-H "Authorization: Bearer $TOKEN"')
    if body is not None:
        parts.append("-H 'Content-Type: application/json'")
        parts.append(f"-d {shlex.quote(json.dumps(body, separators=(',', ':')))}")
    lines += [" ".join(parts), "echo"]

    if victim:
        if method == "DELETE" and _object_path(result["route"], "X"):
            lines += [
                "",
                "# The victim reads their object again",
                f'curl -s -X GET "$BASE{url_path}" -H "Authorization: Bearer $VICTIM_TOKEN"',
                "echo",
            ]
        said = _bash_dq(_victim_expectation(result, secret_in_body)).replace("SECRET", "$SECRET")
        lines += ["", f'echo "Expected: {said}."']
    else:
        lines += ["", f"# Expected: {_one_line(expect)}."]
    return "\n".join(lines) + "\n"


# --- PowerShell (Windows) ------------------------------------------------------------------
def _ps_quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _powershell(
    base, method, path, body, needs_user, role_change, result, expect, own_tokens=False, make=None,
    victim=None,
) -> str:
    verb = method.capitalize()
    checks_for = lambda var: [f"(${var}.{k}) {{ ${var}.{k} }}" for k in TOKEN_KEYS]  # noqa: E731
    lines = [f"$Base = {_ps_quote(base)}"]
    step = 1

    def add_step(text: str) -> None:
        nonlocal step
        lines.append(f"# {step}. {_one_line(text)}")
        step += 1

    secret_in_body = False
    if victim:
        v_route, v_body, secret_in_body = _victim_parts(victim)
        lines += [
            '$Secret = "JUDGE-SECRET-$(Get-Random)"  # new every time',
            f"$VictimLogin = @{{ email = \"victim-$(Get-Random)@snitch.test\"; password = '{JUDGE_PASSWORD}' }} | ConvertTo-Json",
            "",
        ]
        add_step("Sign up a brand-new victim user and log in")
        lines += [
            f'$null = Invoke-RestMethod -Method Post -Uri "$Base{SIGNUP_ROUTE}" -ContentType "application/json" -Body $VictimLogin',
            f'$VictimReply = Invoke-RestMethod -Method Post -Uri "$Base{LOGIN_ROUTE}" -ContentType "application/json" -Body $VictimLogin',
            "$VictimToken = if " + " elseif ".join(checks_for("VictimReply")) + " else { '' }",
            "",
        ]
        add_step(f"As the victim, make {_a(result.get('object') or 'object')}" + (" with the secret in it" if secret_in_body else ""))
        make_cmd = (
            f'$Victim = Invoke-RestMethod -Method Post -Uri "$Base{_ps_dq(v_route)}" '
            '-Headers @{ Authorization = "Bearer $VictimToken" }'
        )
        if v_body is not None:
            replace = f".Replace({_ps_quote(SECRET_PLACEHOLDER)}, $Secret)" if secret_in_body else ""
            lines.append(f"$Body = {_ps_quote(v_body)}{replace}")
            make_cmd += ' -ContentType "application/json" -Body $Body'
        lines += [make_cmd, ""]

    if needs_user and own_tokens:
        lines += [
            f"$Token = {_ps_quote(OWN_TOKEN_HINT)}  # paste the userB token you gave Snitch",
            "",
            "# Send the request Snitch flagged, as userB",
        ]
    elif needs_user:
        token_expr = "if " + " elseif ".join(checks_for("Reply")) + " else { '' }"
        lines += [
            f"$Login = @{{ email = \"judge-$(Get-Random)@snitch.test\"; password = '{JUDGE_PASSWORD}' }} | ConvertTo-Json",
            "",
        ]
        add_step("Sign up a brand-new user" if not victim else "Sign up a second brand-new user (the attacker)")
        lines += [
            f'$User = Invoke-RestMethod -Method Post -Uri "$Base{SIGNUP_ROUTE}" -ContentType "application/json" -Body $Login',
            "",
        ]
        add_step("Log in as that user and keep the token")
        lines += [
            f'$Reply = Invoke-RestMethod -Method Post -Uri "$Base{LOGIN_ROUTE}" -ContentType "application/json" -Body $Login',
            f"$Token = {token_expr}",
            "",
        ]
        if make:
            route, make_body = make
            make_cmd = (
                f'$Obj = Invoke-RestMethod -Method Post -Uri "$Base{_ps_dq(route)}" '
                '-Headers @{ Authorization = "Bearer $Token" }'
            )
            if make_body is not None:
                make_cmd += f" -ContentType \"application/json\" -Body {_ps_quote(json.dumps(make_body))}"
            add_step("As that user, make their own object and keep its id")
            lines += [make_cmd, ""]
            add_step("Send the request Snitch flagged, on that object")
        else:
            add_step("Send the request Snitch flagged" + (", on the victim's object" if victim else ""))
    elif victim:
        add_step("Without logging in, send the request Snitch flagged, on the victim's object")
    else:
        lines += ["", "# Send the request Snitch flagged, without logging in"]

    route_text = _ps_dq(result["route"])  # escaped first, then the id variable goes in
    if role_change:
        url_path = _self_path(route_text, "$($User.id)")
    elif make:
        url_path = _object_path(route_text, "$($Obj.id)")
    elif victim:
        url_path = _object_path(route_text, "$($Victim.id)") or route_text
    else:
        url_path = _ps_dq(path)
    parts = [f'Invoke-RestMethod -Method {verb} -Uri "$Base{url_path}"']
    if needs_user:
        parts.append('-Headers @{ Authorization = "Bearer $Token" }')
    if body is not None:
        parts.append(f"-ContentType \"application/json\" -Body {_ps_quote(json.dumps(body))}")
    lines += [" ".join(parts) + " | ConvertTo-Json -Depth 5"]

    if victim:
        if method == "DELETE" and _object_path(result["route"], "X"):
            lines += [
                "",
                "# The victim reads their object again (an error here means it is gone)",
                f'try {{ Invoke-RestMethod -Method Get -Uri "$Base{url_path}" '
                '-Headers @{ Authorization = "Bearer $VictimToken" } | ConvertTo-Json -Depth 5 } '
                "catch { Write-Output $_.Exception.Message }",
            ]
        said = _ps_dq(_victim_expectation(result, secret_in_body)).replace("SECRET", "$Secret")
        lines += ["", f'Write-Output "Expected: {said}."']
    else:
        lines += ["", f"# Expected: {_one_line(expect)}."]
    return "\n".join(lines) + "\n"
