"""Fix agent: generates one-line code fixes for red (BREACH) cells using a strong LLM."""

from __future__ import annotations

import ast
import json
import os
import re
import sys
import textwrap
import threading
from typing import Any

from openai import OpenAI

import inference.agent as llm_agent  # shares the 429 waiting with inference
from extractor.parser import _name_words, is_auth_guard_name

DEFAULT_FIX_MODEL = "gpt-4o"
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ENV_PATH = os.path.join(_REPO_ROOT, ".env")


class FixError(RuntimeError):
    """Raised when fix generation fails under strict LLM mode."""


def _read_dotenv(env_path: str = _ENV_PATH) -> dict[str, str]:
    """Read simple KEY=VALUE pairs from .env if present."""
    if os.environ.get("SNITCH_IGNORE_DOTENV") or not os.path.isfile(env_path):
        return {}  # SNITCH_IGNORE_DOTENV=1: the tests never use your real API key
    values: dict[str, str] = {}
    with open(env_path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                values[key] = val
    return values


def _lookup_setting(*names: str, dotenv: dict[str, str]) -> str | None:
    """Same rule as inference: an empty environment variable means "none" (no .env lookup)."""
    return llm_agent._lookup_setting(*names, dotenv=dotenv)


def _is_red_cell(result: dict[str, Any]) -> bool:
    """Return True only for BREACH (red) cells."""
    return bool(result.get("breach")) or str(result.get("status", "")).upper() == "BREACH"


def _find_route_entry(
    result: dict[str, Any], facts: dict[str, Any] | None
) -> dict[str, Any] | None:
    """Find the matching facts.json route dictionary for a result cell."""
    method = str(result.get("method", "")).upper()
    route = str(result.get("route", ""))
    for entry in (facts or {}).get("routes") or []:
        if (
            isinstance(entry, dict)
            and str(entry.get("method", "")).upper() == method
            and str(entry.get("route", "")) == route
        ):
            return entry
    return None


def _parse_source_location(source_value: Any) -> tuple[str | None, int | None]:
    """Parse '<path>:<line>' from facts.json into (path, line_number)."""
    if not isinstance(source_value, str) or not source_value.strip():
        return None, None
    raw = source_value.strip()
    match = re.match(r"^(.*):(\d+)$", raw)
    if match:
        return match.group(1).strip(), int(match.group(2))
    return raw, None


def _resolve_source_file(
    candidate_path: str | None, repo_path: str | os.PathLike[str] | None
) -> str | None:
    """Resolve a relative or absolute source path inside repo_path (or REPO_ROOT)."""
    if not candidate_path:
        return None
    normalized = candidate_path.replace("\\", "/")
    candidates: list[str] = []
    if repo_path is not None:
        base = os.fspath(repo_path)
        candidates.append(os.path.join(base, *normalized.split("/")))
        candidates.append(os.path.join(base, candidate_path))
    if os.path.isabs(candidate_path):
        candidates.append(candidate_path)
    candidates.append(os.path.join(_REPO_ROOT, *normalized.split("/")))

    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def _decorator_matches_route(dec: ast.AST, method: str, route: str) -> bool:
    """Return True if an AST decorator looks like @app.<method>(<route>)."""
    if not isinstance(dec, ast.Call):
        return False
    func = dec.func
    attr = func.attr.lower() if isinstance(func, ast.Attribute) else None
    if attr != method.lower():
        return False
    if dec.args and isinstance(dec.args[0], ast.Constant) and dec.args[0].value == route:
        return True
    for kw in dec.keywords:
        if kw.arg == "path" and isinstance(kw.value, ast.Constant) and kw.value.value == route:
            return True
    return False


def _find_function_source(
    source_text: str,
    target_line: int | None,
    route: str,
    method: str,
) -> str:
    """Extract the route handler function (with decorators) from Python source text."""
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return ""

    functions = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    if not functions:
        return ""

    chosen: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    if target_line is not None:
        covering: list[tuple[int, ast.FunctionDef | ast.AsyncFunctionDef]] = []
        for fn in functions:
            start_line = min([dec.lineno for dec in fn.decorator_list] + [fn.lineno])
            end_line = fn.end_lineno or fn.lineno
            if start_line <= target_line <= end_line:
                covering.append((end_line - start_line, fn))
        if covering:
            covering.sort(key=lambda item: item[0])
            chosen = covering[0][1]

    if chosen is None and route and method:
        for fn in functions:
            if any(_decorator_matches_route(dec, method, route) for dec in fn.decorator_list):
                chosen = fn
                break

    if chosen is None:
        return ""

    lines = source_text.splitlines()
    start_line = min([dec.lineno for dec in chosen.decorator_list] + [chosen.lineno])
    end_line = chosen.end_lineno or chosen.lineno
    return "\n".join(lines[start_line - 1 : end_line]).strip()


def extract_route_code(
    result: dict[str, Any],
    facts: dict[str, Any] | None = None,
    repo_path: str | os.PathLike[str] | None = None,
) -> str:
    """Extract the target endpoint handler source code for a result cell from facts.json + repo_path."""
    route_entry = _find_route_entry(result, facts)
    file_rel, target_line = _parse_source_location(
        route_entry.get("source") if route_entry else None
    )
    if not file_rel and isinstance(facts, dict):
        app_info = facts.get("app")
        if isinstance(app_info, dict):
            entry_file = app_info.get("entry")
            if isinstance(entry_file, str) and entry_file.strip():
                file_rel = entry_file.strip()

    resolved_path = _resolve_source_file(file_rel, repo_path)
    if not resolved_path:
        return ""

    try:
        with open(resolved_path, "r", encoding="utf-8") as f:
            source_text = f.read()
    except OSError:
        return ""

    return _find_function_source(
        source_text,
        target_line=target_line,
        route=str(result.get("route", "")),
        method=str(result.get("method", "")),
    )


def _ast_call_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _inspect_route_ast(route_code: str, object_name: str) -> tuple[str, str]:
    """Infer (user_var, obj_var) from route handler AST, defaulting cleanly."""
    default_obj = (object_name or "resource").lower()
    default_user = "user"
    if not route_code.strip():
        return default_user, default_obj

    try:
        tree = ast.parse(textwrap.dedent(route_code))
    except SyntaxError:
        return default_user, default_obj

    fn = next(
        (n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))),
        None,
    )
    if fn is None:
        return default_user, default_obj

    pos_args = list(fn.args.posonlyargs) + list(fn.args.args)
    defaults = [None] * (len(pos_args) - len(fn.args.defaults)) + list(fn.args.defaults)
    user_var = default_user
    for arg, default in zip(pos_args, defaults):
        if isinstance(default, ast.Call) and _ast_call_name(default.func) in ("Depends", "Security"):
            dep_name = _ast_call_name(default.args[0]) if default.args else ""
            # me = Depends(current_account), user = Depends(get_current_user), ...
            if is_auth_guard_name(dep_name) or "user" in arg.arg.lower():
                user_var = arg.arg
                break
    if user_var == default_user:
        for arg in pos_args:
            if arg.arg in ("current_user", "user", "admin"):
                user_var = arg.arg
                break

    obj_var = ""
    for stmt in ast.walk(fn):
        if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Name):
            if stmt.value.id not in (user_var, "target"):
                obj_var = stmt.value.id
                break
    if not obj_var:
        for stmt in fn.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                name = stmt.targets[0].id
                if name != user_var and name.lower().startswith(default_obj[:3]):
                    obj_var = name
                    break

    return user_var, (obj_var or default_obj)


def _normalize_one_line_fix(text: Any) -> str:
    """Normalize LLM or heuristic fix output into a concise single-line string."""
    if not isinstance(text, str):
        return ""
    cleaned = re.sub(r"\s+", " ", text).strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("`", '"', "'"):
        cleaned = cleaned[1:-1].strip()
    return cleaned


def _lookup_ownership_metadata(
    result: dict[str, Any], facts: dict[str, Any] | None
) -> tuple[str | None, str | None, list[str]]:
    """Return (ownership_field, ownership_parent, guards) for result from facts.json."""
    route_entry = _find_route_entry(result, facts)
    guards = [str(g) for g in (route_entry.get("guards") or [])] if route_entry else []
    ownership_field = route_entry.get("ownership_field") if route_entry else None
    ownership_parent = route_entry.get("ownership_parent") if route_entry else None

    obj_name = result.get("object")
    for model in (facts or {}).get("models") or []:
        if isinstance(model, dict) and model.get("name") == obj_name:
            ownership_field = ownership_field or model.get("ownership_field")
            ownership_parent = ownership_parent or model.get("ownership_parent")
            break

    if not ownership_field and facts and isinstance(facts.get("models"), list):
        # facts.json only knows direct owners; inference also knows owners through a parent
        # (a Note owned through its Project's owner_id), so the fix checks the right thing.
        fields, parents, _slugs = llm_agent._resolve_model_ownership(facts)
        ownership_field = fields.get(str(obj_name)) or None
        ownership_parent = ownership_parent or parents.get(str(obj_name))

    return ownership_field, ownership_parent, guards


def _users_company_expr(user_var: str, company_field: str, facts: dict[str, Any] | None) -> str:
    """How the caller's company is written: user.client_id when the app's user model has
    that field (a user-like model: email or password), else a placeholder that says so."""
    for model in (facts or {}).get("models") or []:
        fields = {str(f).lower() for f in (model.get("fields") or [])} if isinstance(model, dict) else set()
        if company_field in fields and fields & {"email", "password", "password_hash", "hashed_password", "username"}:
            return f"{user_var}.{company_field}"
    return f"<{user_var}'s company id>"


def _compares_company_with_user_id(fix: str, company_field: str) -> bool:
    """invoice.client_id != me.id, me.id == invoice.client_id: the company is compared
    with the user's own id, which is wrong for a B2B object."""
    field = re.escape(company_field)
    return bool(
        re.search(rf"\.{field}\s*[!=]=\s*\w+\.id\b", fix)
        or re.search(rf"\b\w+\.id\s*[!=]=\s*\w+\.{field}\b", fix)
    )


_ADMIN_WORDS = {"admin", "admins", "superuser", "staff", "manager", "managers", "moderator"}


def _is_admin_guard(guard: str) -> bool:
    """require_admin, staff_only, require_role('admin'): a guard for staff, not just a login."""
    return bool(set(_name_words(guard.split("(", 1)[0])) & _ADMIN_WORDS) or "'admin'" in guard


def _app_guard(facts: dict[str, Any] | None, *, admin: bool) -> str | None:
    """The guard the app's routes use most: its staff check (admin=True) or its login check."""
    counts: dict[str, int] = {}
    for entry in (facts or {}).get("routes") or []:
        for guard in (entry.get("guards") or []) if isinstance(entry, dict) else []:
            guard = str(guard)
            if not is_auth_guard_name(guard) and not _is_admin_guard(guard):
                continue
            if _is_admin_guard(guard) == admin:
                counts[guard] = counts.get(guard, 0) + 1
    return max(counts, key=lambda g: (counts[g], -len(g))) if counts else None


def suggest_fix_heuristic(
    result: dict[str, Any],
    facts: dict[str, Any] | None = None,
    repo_path: str | os.PathLike[str] | None = None,
    route_code: str | None = None,
) -> str:
    """Build a deterministic one-line fix for a BREACH cell when no strong LLM is available."""
    if not _is_red_cell(result):
        return ""

    if route_code is None and (facts is not None or repo_path is not None):
        route_code = extract_route_code(result, facts=facts, repo_path=repo_path)

    obj_name = str(result.get("object") or "resource")
    action = str(result.get("action") or "")
    route = str(result.get("route") or "")
    role = str(result.get("role") or "")
    ownership_field, ownership_parent, guards = _lookup_ownership_metadata(result, facts)
    user_var, obj_var = _inspect_route_ast(route_code or "", obj_name)

    company_field = result.get("_company_field")
    if company_field and role != "anon":
        # B2B: the object belongs to a company. Compare it with the CALLER'S COMPANY, never
        # with the caller's own id (invoice.client_id != me.id would lock everyone out).
        mine = _users_company_expr(user_var, company_field, facts)
        return _normalize_one_line_fix(
            f'Add a company check, e.g. if {user_var}.role != "admin" and '
            f"{obj_var}.{company_field} != {mine}: "
            f'raise HTTPException(status_code=403, detail="Not your company\'s {obj_name}").'
        )

    if role == "anon":
        # The app's own login check: this route's, or the one the app's other routes use.
        auth_guard = next(
            (g for g in guards if is_auth_guard_name(g) and not _is_admin_guard(g)), None
        ) or _app_guard(facts, admin=False)
        if auth_guard:
            return _normalize_one_line_fix(
                f"Require a login, e.g. add a parameter {user_var}=Depends({auth_guard}) "
                "(the login check the app already uses) so requests without one get HTTP 401."
            )
        return _normalize_one_line_fix(
            "Require a login: add the app's login dependency to this route so requests "
            "without one get HTTP 401."
        )

    is_role_or_admin_bfla = (
        action == "update_role"
        or route.rstrip("/").endswith("/role")
        or llm_agent.is_admin_path(route)
        or any("admin" in g.lower() for g in guards)
        or (not ownership_field and not ownership_parent)
    )
    if is_role_or_admin_bfla or role == "owner":
        # An "owner" red cell means a normal user did a staff-only thing to their OWN object
        # (e.g. approving their own refund): an owner check would let it through, a role check won't.
        admin_guard = next((g for g in guards if _is_admin_guard(g)), None) or _app_guard(
            facts, admin=True
        )
        also = f" (or Depends({admin_guard}), which the app already has)" if admin_guard else ""
        return _normalize_one_line_fix(
            f'Require admin role, e.g. if {user_var}.role != "admin": '
            f'raise HTTPException(status_code=403, detail="Admins only"){also}.'
        )

    if ownership_field and not ownership_parent:
        return _normalize_one_line_fix(
            f'Add an owner check, e.g. if {user_var}.role != "admin" and '
            f'{obj_var}.{ownership_field} != {user_var}.id: '
            f'raise HTTPException(status_code=403, detail="Not allowed").'
        )

    # Owned through a parent (a Note through its Project): {ownership_field} is the PARENT's
    # id, so comparing it with the user's id would be wrong; check the parent's owner.
    return _normalize_one_line_fix(
        f"Add an owner check on the parent resource ({ownership_parent}), "
        f'e.g. verify it belongs to {user_var}.id (unless {user_var}.role == "admin") or raise HTTPException(status_code=403).'
    )


_FRAMEWORK_LANGUAGE = {"fastapi": "Python (FastAPI)"}


def _app_language(facts: dict[str, Any] | None) -> str:
    """'Python (FastAPI)' from facts.json's app.framework (the only framework Snitch reads)."""
    framework = str(((facts or {}).get("app") or {}).get("framework") or "fastapi").lower()
    return _FRAMEWORK_LANGUAGE.get(framework, framework)


def _strip_json_fences(content: str) -> str:
    """Strip optional ```json ... ``` markdown fences around JSON output."""
    text = content.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _request_llm_fix(
    *,
    client: Any,
    model: str,
    result: dict[str, Any],
    route_code: str,
    facts: dict[str, Any] | None,
) -> str:
    """Send route code and proof of breach to an LLM and return a one-line fix."""
    ownership_field, ownership_parent, guards = _lookup_ownership_metadata(result, facts)
    poc = result.get("poc") if isinstance(result.get("poc"), dict) else {}
    system_prompt = (
        "You are a senior application security engineer fixing broken access control (BOLA/BFLA). "
        "You are given the endpoint source code, route authorization metadata, and the verified exploit proof. "
        "Return STRICT JSON ONLY as {\"fix\": \"<one-line fix>\"}. "
        "The fix must be ONE concise single line with no newlines or markdown fences, tailored to the route code "
        "(for example: an inline ownership or role check matching the handler's variable names, or a real existing guard dependency). "
        f"The app is written in {_app_language(facts)}: the fix must be code in that language and framework, never another one."
    )
    company_field = result.get("_company_field")
    if company_field:
        system_prompt += (
            f" This object belongs to a COMPANY through its field {company_field}, not to one person: the fix "
            f"must compare the object's {company_field} with the CALLER'S company (the {company_field} of the "
            "logged-in user, or however the code gets the user's company), never with the user's own id."
        )
    user_payload = {
        "finding": {
            "object": result.get("object"),
            "action": result.get("action"),
            "route": result.get("route"),
            "method": result.get("method"),
            "role": result.get("role"),
            "intended": result.get("intended"),
            "reason": result.get("reason"),
            "ownership_field": ownership_field,
            "ownership_parent": ownership_parent,
            "company_field": result.get("_company_field"),
            "guards": guards,
        },
        "route_code": route_code or None,
        "proof": {
            "http_status": result.get("http_status"),
            "secret_found": result.get("secret_found"),
            "curl": poc.get("curl", ""),
            "response": poc.get("response", ""),
        },
    }

    for waits_left in range(llm_agent.RATE_LIMIT_RETRIES, -1, -1):
        try:
            response = client.chat.completions.create(
                model=model,
                temperature=0,
                store=False,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
                ],
            )
            break
        except Exception as exc:
            # "429 too many requests": wait as long as the provider asks, then try again.
            wait = llm_agent.rate_limit_wait(exc)
            if wait is None or waits_left == 0:
                raise FixError(f"Fix LLM request failed: {exc}") from exc
            print(f"Fix LLM rate limit: waiting {wait:.1f}s, as the provider asks.", file=sys.stderr)
            llm_agent._sleep(wait)

    choices = getattr(response, "choices", None) or []
    if not choices or not getattr(choices[0], "message", None):
        raise FixError("Fix LLM returned an empty response.")

    content = choices[0].message.content
    if not isinstance(content, str) or not content.strip():
        raise FixError("Fix LLM returned empty message content.")

    try:
        parsed = json.loads(_strip_json_fences(content))
    except json.JSONDecodeError as exc:
        raise FixError(f"Fix LLM did not return valid strict JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise FixError("Fix LLM JSON must be an object containing a 'fix' string.")

    raw_fix = parsed.get("fix") or parsed.get("suggested_fix")
    fix = _normalize_one_line_fix(raw_fix)
    if not fix:
        raise FixError("Fix LLM returned an empty 'fix' suggestion.")
    company_field = result.get("_company_field")
    if company_field and _compares_company_with_user_id(fix, company_field):
        raise FixError(
            f"Fix LLM compared {company_field} with the user's id; it must be the user's company."
        )
    return fix


def _call_llm_for_fix(
    *,
    client: Any,
    model: str,
    result: dict[str, Any],
    route_code: str,
    facts: dict[str, Any] | None,
    repo_path: str | os.PathLike[str] | None,
    require_llm: bool,
    max_attempts: int = 2,
) -> tuple[str, bool]:
    """Call the LLM with retries and heuristic fallback on failure; return (fix, used_llm)."""
    last_error: FixError | None = None
    for _ in range(max_attempts):
        try:
            fix = _request_llm_fix(
                client=client,
                model=model,
                result=result,
                route_code=route_code,
                facts=facts,
            )
            return fix, True
        except FixError as exc:
            last_error = exc

    assert last_error is not None
    if require_llm:
        raise last_error

    print(f"Warning: {last_error}; falling back to heuristic fix.", file=sys.stderr)
    fallback = suggest_fix_heuristic(
        result, facts=facts, repo_path=repo_path, route_code=route_code
    )
    return fallback, False


def _resolve_llm_config(
    *,
    client: Any = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> tuple[Any, str, bool]:
    """Resolve LLM client/config from args, environment, or .env."""
    dotenv = _read_dotenv()
    resolved_model = (
        model
        or _lookup_setting(
            "SNITCH_FIX_MODEL",
            "OPENAI_FIX_MODEL",
            "SNITCH_LLM_MODEL",
            "OPENAI_MODEL",
            dotenv=dotenv,
        )
        or DEFAULT_FIX_MODEL
    )
    if client is not None:
        return client, resolved_model, True

    resolved_key = api_key or _lookup_setting(
        "SNITCH_FIX_API_KEY", "SNITCH_LLM_API_KEY", "OPENAI_API_KEY", dotenv=dotenv
    )
    if not resolved_key:
        return None, resolved_model, False

    resolved_base_url = base_url or _lookup_setting(
        "SNITCH_FIX_BASE_URL", "SNITCH_LLM_BASE_URL", "OPENAI_BASE_URL", dotenv=dotenv
    )
    sdk_kwargs: dict[str, Any] = {
        "api_key": resolved_key,
        "timeout": 20,
        "max_retries": 0,
    }
    if resolved_base_url:
        sdk_kwargs["base_url"] = resolved_base_url
    return OpenAI(**sdk_kwargs), resolved_model, True


def suggest_fix(
    result: dict[str, Any],
    facts: dict[str, Any] | None = None,
    repo_path: str | os.PathLike[str] | None = None,
    *,
    client: Any = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    require_llm: bool = False,
) -> str:
    """Suggest a one-line fix for a single result cell (empty string for non-red cells)."""
    if not _is_red_cell(result):
        return ""

    route_code = extract_route_code(result, facts=facts, repo_path=repo_path)
    llm_client, resolved_model, has_llm = _resolve_llm_config(
        client=client, api_key=api_key, model=model, base_url=base_url
    )
    if has_llm:
        fix, _ = _call_llm_for_fix(
            client=llm_client,
            model=resolved_model,
            result=result,
            route_code=route_code,
            facts=facts,
            repo_path=repo_path,
            require_llm=require_llm,
        )
        return fix

    if require_llm:
        raise FixError(
            "No LLM API key configured for fix agent "
            "(set OPENAI_API_KEY, SNITCH_LLM_API_KEY, or SNITCH_FIX_API_KEY, or pass client=...)."
        )

    return suggest_fix_heuristic(
        result, facts=facts, repo_path=repo_path, route_code=route_code
    )


class FixSession:
    """Thread-safe per-scan fix generator with route-level caching for red cells."""

    def __init__(
        self,
        facts: dict[str, Any] | None = None,
        repo_path: str | os.PathLike[str] | None = None,
        *,
        client: Any = None,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        require_llm: bool = False,
        company_fields: dict[str, str] | None = None,
    ) -> None:
        self.facts = facts
        # B2B: {object: company field} for objects whose companies the app keeps apart
        # (engine/core.py _company_scope); their fixes compare companies, not users.
        self.company_fields = dict(company_fields or {})
        self.repo_path = repo_path
        self.require_llm = require_llm
        self._client, self.model, self._has_llm = _resolve_llm_config(
            client=client, api_key=api_key, model=model, base_url=base_url
        )
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, str, str], str] = {}
        self._used_llm = False
        self._used_fallback = False

    @property
    def source_label(self) -> str | None:
        if self._used_llm and self._used_fallback:
            return f"Fix agent: LLM ({self.model}) with heuristic fallback"
        if self._used_llm:
            return f"Fix agent: LLM ({self.model})"
        if self._used_fallback:
            return "Fix agent: heuristic fallback"
        return None

    def fix_for(self, result: dict[str, Any]) -> str:
        """Return a one-line fix if `result` is a BREACH cell, else empty string."""
        if not _is_red_cell(result):
            return ""
        company_field = self.company_fields.get(str(result.get("object")))
        if company_field and result.get("role") != "anon":
            result = {**result, "_company_field": company_field}  # a copy: results.json is unchanged

        method = str(result.get("method", "")).upper()
        route = str(result.get("route", ""))
        # One fix per role: a red "owner" cell needs a role check, a red "other" cell on the
        # same route an owner check, a red "anon" cell a login check.
        cache_key = (method, route, str(result.get("role", "")))

        with self._lock:
            if cache_key in self._cache:
                return self._cache[cache_key]

            route_code = extract_route_code(result, facts=self.facts, repo_path=self.repo_path)
            if self._has_llm:
                fix, used_llm = _call_llm_for_fix(
                    client=self._client,
                    model=self.model,
                    result=result,
                    route_code=route_code,
                    facts=self.facts,
                    repo_path=self.repo_path,
                    require_llm=self.require_llm,
                )
                if used_llm:
                    self._used_llm = True
                else:
                    self._used_fallback = True
                    # Avoid repeated failing requests / rate-limit retries on later routes.
                    self._has_llm = False
            elif self.require_llm:
                raise FixError(
                    "No LLM API key configured for fix agent "
                    "(set OPENAI_API_KEY, SNITCH_LLM_API_KEY, or SNITCH_FIX_API_KEY, or pass client=...)."
                )
            else:
                fix = suggest_fix_heuristic(
                    result, facts=self.facts, repo_path=self.repo_path, route_code=route_code
                )
                self._used_fallback = True

            self._cache[cache_key] = fix
            return fix

    def announce(self) -> None:
        """Print the actual fix source label once if at least one red cell was processed."""
        label = self.source_label
        if label:
            print(label)


def populate_fixes(
    results: list[dict[str, Any]],
    *,
    facts: dict[str, Any] | None = None,
    repo_path: str | os.PathLike[str] | None = None,
    client: Any = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    require_llm: bool = False,
    company_fields: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Populate `result['poc']['fix']` for every red (BREACH) cell in `results`.

    company_fields: {object: company field} for B2B objects (see FixSession).
    """
    session = FixSession(
        facts=facts,
        repo_path=repo_path,
        client=client,
        api_key=api_key,
        model=model,
        base_url=base_url,
        require_llm=require_llm,
        company_fields=company_fields,
    )
    for result in results:
        if not isinstance(result, dict):
            continue
        poc = result.setdefault("poc", {"curl": "", "response": "", "fix": ""})
        if _is_red_cell(result):
            poc["fix"] = session.fix_for(result)
        else:
            poc["fix"] = ""
    session.announce()
    return results
