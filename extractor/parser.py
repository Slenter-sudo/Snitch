import ast
import dataclasses
import functools
import inspect
import json
import os
import re
from collections.abc import Sequence
from typing import Annotated, Any, Union, get_args, get_origin

from fastapi import Depends, FastAPI
from fastapi.routing import APIRoute
from pydantic import BaseModel

OWNERSHIP_FIELD_CANDIDATES = (
    "owner_id",
    "user_id",
    "author_id",
    "creator_id",
    "created_by",
)
# The app's own word for the person an object belongs to. Only an owner when it really
# names a person: client_id -> a Client model that is a company is NOT an owner (colleagues
# of one company may share its invoices). See names_a_person().
PERSON_FIELD_CANDIDATES = (
    "customer_id",
    "patient_id",
    "member_id",
    "client_id",
    "account_id",
    "buyer_id",
    "person_id",
    "profile_id",
    "tenant_id",  # a tenant is usually a company (colleagues share it): see below
)
_USER_LIKE_FIELDS = {"email", "password", "password_hash", "hashed_password", "username", "login"}
# Words that name a company as often as a person (a B2B app's client, a bank account, a
# SaaS app's tenant). Without a model in the code to tell, they are NOT taken as a person:
# a missed hole is better than a red cell for colleagues who share their company's data on
# purpose. The engine's company check still turns such an object red when the app itself
# shows it keeps the companies apart.
_COMPANY_OR_PERSON_WORDS = {"client", "account", "tenant"}
# Fields that may name the COMPANY an object belongs to (B2B apps). The code alone cannot
# tell "each user has their own company" from "colleagues share one", so the engine decides
# at scan time: it compares the field on the two test users' objects (engine/core.py
# _company_scope). An object that already has a person owner (owner_id, ...) is not touched.
COMPANY_FIELD_CANDIDATES = (
    "company_id",
    "organization_id",
    "organisation_id",
    "org_id",
    "client_id",
    "account_id",
    "workspace_id",
    "team_id",
    "business_id",
    "firm_id",
    "tenant_id",
)


def names_a_person(field_name: str, models_fields: dict[str, list[str]]) -> bool:
    """True if `<x>_id` points to a person.

    - The app has a model called x: a person only if it looks like a user (an email /
      password / username field). client_id -> Client(name, vat) is a company: False.
    - No such model: the user under another name (customer_id in a shop): True, except
      for words that name a company as often as a person (client, account): False.
    """
    ref = field_name[:-3].replace("_", "").lower() if field_name.endswith("_id") else ""
    if not ref:
        return False
    for model_name, fields in models_fields.items():
        if model_name.replace("_", "").lower() == ref:
            return bool({str(f).lower() for f in fields} & _USER_LIKE_FIELDS)
    return ref not in _COMPANY_OR_PERSON_WORDS


def pick_ownership_field(fields: list[str], models_fields: dict[str, list[str]]) -> str | None:
    """The field that says whose object it is: a known owner name, or a person field that
    really names a person (see names_a_person)."""
    for candidate in OWNERSHIP_FIELD_CANDIDATES:
        if candidate in fields:
            return candidate
    for candidate in PERSON_FIELD_CANDIDATES:
        if candidate in fields and names_a_person(candidate, models_fields):
            return candidate
    return None
HTTP_METHOD_ORDER = {"GET": 0, "POST": 1, "PUT": 2, "PATCH": 3, "DELETE": 4}
IGNORED_HTTP_METHODS = {"HEAD", "OPTIONS"}
ROUTE_DECORATOR_METHODS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE"}
NON_BODY_PARAM_CALLS = {"Depends", "Security", "Header", "Query", "Path", "Cookie", "Form", "File"}
REQUEST_DTO_SUFFIXES = ("Body", "Request", "Response", "Schema", "Create", "Update", "Out")
PYDANTIC_BASE_NAMES = {"BaseModel", "SQLModel"}
ORM_BASE_NAMES = {"Base", "DeclarativeBase", "SQLModel"}
PATH_PARAM_PATTERN = re.compile(r"\{([^{}:]+)(?::[^{}]+)?\}")
# Never app code, at any depth (a folder with pyvenv.cfg is a virtualenv too, any name).
IGNORED_REPO_DIRS = {
    ".git",
    "__pycache__",
    "venv",
    ".venv",
    "tests",
    "node_modules",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "site-packages",
}
# Snitch's own folders: skipped only when Snitch scans its own repo (`--repo .`, the demo
# app). In any other repo a package may well be called contracts/, engine/ or demo/.
SNITCH_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNITCH_OWN_DIRS = {
    "extractor",
    "inference",
    "provisioner",
    "engine",
    "oracle",
    "reporter",
    "viewer",
    "contracts",
    "demo",
    "demo_apps",  # second demo apps: scan them with --repo demo_apps/<name>
    "evaluation",
    "output",
}


# Files every copy of Snitch has. An app may well have a cli.py or an extractor/parser.py
# of its own, so a folder counts as a copy of Snitch only with all of them, and a cli.py
# that names Snitch.
SNITCH_SIGNATURE = (
    "cli.py",
    os.path.join("extractor", "parser.py"),
    os.path.join("inference", "agent.py"),
    os.path.join("engine", "core.py"),
    os.path.join("provisioner", "core.py"),
    os.path.join("oracle", "verdict.py"),
)


def _is_snitch_copy(folder: str) -> bool:
    """True if folder is a copy of Snitch (its demo apps are not the scanned app)."""
    if not all(os.path.isfile(os.path.join(folder, rel)) for rel in SNITCH_SIGNATURE):
        return False
    try:
        with open(os.path.join(folder, "cli.py"), "r", encoding="utf-8", errors="replace") as f:
            return "Snitch" in f.read()
    except OSError:
        return False


def _skip_dir(parent: str, name: str) -> bool:
    """True for a folder that never holds the scanned app's code (see the sets above)."""
    if name in IGNORED_REPO_DIRS:
        return True
    if name.startswith("."):
        # Hidden folders hold tools' files, not the app: .git, .idea, and .claude/worktrees,
        # where Claude Code keeps whole copies of the repo (with their own demo apps).
        return True
    if os.path.isfile(os.path.join(parent, name, "pyvenv.cfg")):
        return True  # a virtualenv, whatever it is called (env/, .env-3.12/, ...)
    if _is_snitch_copy(os.path.join(parent, name)):
        return True  # another copy of Snitch inside the repo: its demo apps are not this app
    same_as_snitch = os.path.normcase(os.path.abspath(parent)) == os.path.normcase(SNITCH_ROOT)
    return same_as_snitch and name in SNITCH_OWN_DIRS


def _walk_repo(top: str, snitch_copies: list[str] | None = None):
    """os.walk over the folders that may hold the app's code, in a stable order.

    Copies of Snitch it skips (outside hidden folders) are added to snitch_copies, if given,
    so the console can say why their apps were not looked at.
    """
    for root, dirs, files in os.walk(top):
        kept = []
        for name in sorted(dirs):
            if not _skip_dir(root, name):
                kept.append(name)
            elif snitch_copies is not None and _is_snitch_copy(os.path.join(root, name)):
                snitch_copies.append(os.path.join(root, name))
        dirs[:] = kept
        yield root, dirs, files


class ExtractionError(RuntimeError):
    """No FastAPI app could be found or read in the given repository."""


def _extract_model_fields(model_cls: type) -> list[str]:
    """Extract field names from SQLAlchemy, Pydantic, dataclass, or plain Python classes."""
    table = getattr(model_cls, "__table__", None)
    if table is not None and hasattr(table, "columns"):
        return [col.name for col in table.columns]

    mapper = getattr(model_cls, "__mapper__", None)
    if mapper is not None and hasattr(mapper, "column_attrs"):
        return [attr.key for attr in mapper.column_attrs]

    model_fields = getattr(model_cls, "model_fields", None)
    if isinstance(model_fields, dict):
        return list(model_fields.keys())

    legacy_fields = getattr(model_cls, "__fields__", None)
    if isinstance(legacy_fields, dict):
        return list(legacy_fields.keys())

    if dataclasses.is_dataclass(model_cls):
        return [field.name for field in dataclasses.fields(model_cls)]

    fields: list[str] = []
    annotations = getattr(model_cls, "__annotations__", {})
    if isinstance(annotations, dict):
        fields.extend(name for name in annotations if not name.startswith("_"))

    for attr_name, attr_value in vars(model_cls).items():
        if attr_name.startswith("_") or attr_name in fields:
            continue
        if callable(attr_value) or isinstance(attr_value, (classmethod, staticmethod, property)):
            continue
        fields.append(attr_name)

    return fields


def extract_models(models: Sequence[type] | None) -> list[dict[str, Any]]:
    """Convert model classes into contract-compliant model metadata dicts."""
    if not models:
        return []

    extracted: list[dict[str, Any]] = []
    models_fields = {model_cls.__name__: _extract_model_fields(model_cls) for model_cls in models}
    for model_cls in models:
        fields = models_fields[model_cls.__name__]
        ownership_field = pick_ownership_field(fields, models_fields)
        extracted.append(
            {
                "name": model_cls.__name__,
                "fields": fields,
                "ownership_field": ownership_field,
            }
        )
    return extracted


def _unwrap_annotation(annotation: Any) -> Any:
    """Unwrap Annotated / Optional / Union wrappers to the underlying class when present."""
    origin = get_origin(annotation)
    if origin is Annotated:
        args = get_args(annotation)
        return _unwrap_annotation(args[0]) if args else annotation
    if origin is Union or str(origin) == "types.UnionType":
        non_none = [arg for arg in get_args(annotation) if arg is not type(None)]
        if len(non_none) == 1:
            return _unwrap_annotation(non_none[0])
    return annotation


def _is_depends_param(param: inspect.Parameter, dep_names: set[str]) -> bool:
    """Return True if a route parameter is a FastAPI Depends/Security dependency."""
    if param.name in dep_names:
        return True
    if hasattr(param.default, "dependency"):
        return True
    if get_origin(param.annotation) is Annotated:
        for meta in get_args(param.annotation)[1:]:
            if hasattr(meta, "dependency"):
                return True
    return False


def _extract_request_model(route: APIRoute) -> str | None:
    """Extract the request body Pydantic model name for an APIRoute, if any."""
    body_field = getattr(route, "body_field", None)
    if body_field is not None:
        annotation = getattr(body_field, "type_", None)
        if annotation is None and hasattr(body_field, "field_info"):
            annotation = body_field.field_info.annotation
        annotation = _unwrap_annotation(annotation)
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            return annotation.__name__

    try:
        signature = inspect.signature(route.endpoint)
    except (TypeError, ValueError):
        return None

    dep_names = {
        dep.name
        for dep in getattr(route.dependant, "dependencies", ())
        if getattr(dep, "name", None)
    }

    for param in signature.parameters.values():
        if _is_depends_param(param, dep_names):
            continue
        annotation = _unwrap_annotation(param.annotation)
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            return annotation.__name__

    return None


def _callable_name(func: Any) -> str:
    """Return a readable name for a guard callable, including factory args like require_role('admin')."""
    while isinstance(func, functools.partial):
        func = func.func

    qualname = getattr(func, "__qualname__", "") or ""
    closure = getattr(func, "__closure__", None)
    if ".<locals>." in qualname and closure:
        scalar_args = [
            repr(cell.cell_contents)
            for cell in closure
            if isinstance(cell.cell_contents, (str, int, float, bool))
        ]
        if scalar_args:
            outer_prefix = qualname.rsplit(".<locals>.", 1)[0]
            outer_name = outer_prefix.rsplit(".", 1)[-1]
            return f"{outer_name}({', '.join(scalar_args)})"

    name = getattr(func, "__name__", None)
    if name:
        return name
    return type(func).__name__


def _collect_guards_recursive(
    dependant: Any, guards: list[str], seen: set[str]
) -> None:
    """Recursively collect unique guard names from a FastAPI Dependant tree."""
    for dep in getattr(dependant, "dependencies", ()):
        if dep.call is not None:
            guard_name = _callable_name(dep.call)
            if guard_name not in seen:
                seen.add(guard_name)
                guards.append(guard_name)
        _collect_guards_recursive(dep, guards, seen)


def _extract_guards(route: APIRoute) -> list[str]:
    """Collect unique dependency guard names declared on the route and sub-dependencies."""
    guards: list[str] = []
    _collect_guards_recursive(route.dependant, guards, set())
    return guards


def _model_path_aliases(model_name: str) -> set[str]:
    """Generate lowercase path segment aliases (singular and simple plural) for a model name."""
    lower = model_name.lower()
    aliases = {lower, f"{lower}s", f"{lower}es"}
    if lower.endswith("y") and len(lower) > 1:
        aliases.add(f"{lower[:-1]}ies")
    return aliases


def _match_route_object(
    route_path: str, models_data: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """Match a route path to the most specific target model by path segments."""
    if not models_data:
        return None

    alias_to_model: dict[str, dict[str, Any]] = {}
    for model in models_data:
        for alias in _model_path_aliases(model["name"]):
            alias_to_model.setdefault(alias, model)

    segments = [
        segment.lower()
        for segment in route_path.strip("/").split("/")
        if segment and not (segment.startswith("{") and segment.endswith("}"))
    ]
    for segment in reversed(segments):
        if segment in alias_to_model:
            return alias_to_model[segment]

    return None


def _relative_path(file_path: str) -> str:
    """Normalize a file path to a forward-slash path relative to cwd when possible."""
    try:
        rel = os.path.relpath(file_path)
    except ValueError:
        rel = file_path
    return rel.replace("\\", "/")


def _safe_getsourcefile(obj: Any) -> str | None:
    """Safely return inspect.getsourcefile(obj) without raising TypeError."""
    try:
        return inspect.getsourcefile(obj)
    except TypeError:
        return None


def _resolve_entry_path(app: FastAPI, entry: str | None) -> str:
    """Determine the relative entry file path for the target FastAPI application."""
    if entry:
        return entry.replace("\\", "/")

    for route in app.routes:
        if isinstance(route, APIRoute):
            src_file = _safe_getsourcefile(route.endpoint)
            if src_file:
                return _relative_path(src_file)

    return _relative_path(__file__)


def _resolve_source(route: APIRoute, default_entry: str) -> str:
    """Resolve '<file>:<line>' source location for a route endpoint."""
    src_file = _safe_getsourcefile(route.endpoint)
    display_file = _relative_path(src_file) if src_file else default_entry
    try:
        _, lineno = inspect.getsourcelines(route.endpoint)
    except (OSError, TypeError):
        lineno = 1
    return f"{display_file}:{lineno}"


def _ordered_methods(route: APIRoute) -> list[str]:
    """Return deterministic HTTP methods for a route, excluding HEAD and OPTIONS."""
    raw_methods = set(route.methods or {"GET"})
    filtered = [m for m in raw_methods if m not in IGNORED_HTTP_METHODS]
    if not filtered:
        filtered = list(raw_methods)
    return sorted(filtered, key=lambda m: (HTTP_METHOD_ORDER.get(m, 99), m))


def _write_facts(facts: dict[str, Any], output_file: str) -> dict[str, Any]:
    """Write extracted facts to JSON and return the dictionary."""
    output_dir = os.path.dirname(output_file)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(facts, f, indent=4, ensure_ascii=False)

    routes_count = len(facts.get("routes", []))
    print(f"{routes_count} routes were found. The data has been saved to {output_file}")
    return facts


def extract_routes_to_facts(
    app: FastAPI,
    output_file: str = "output/facts.json",
    models: Sequence[type] | None = None,
    entry: str | None = None,
) -> dict[str, Any]:
    """Extract FastAPI app metadata, models, and routes into the facts.json contract."""
    print("Launching the static route extractor")
    models_data = extract_models(models)
    entry_path = _resolve_entry_path(app, entry)
    routes_data: list[dict[str, Any]] = []

    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue

        path_params = [param.name for param in route.dependant.path_params]
        request_model = _extract_request_model(route)
        guards = _extract_guards(route)
        matched_model = _match_route_object(route.path, models_data)
        source = _resolve_source(route, entry_path)

        for method in _ordered_methods(route):
            routes_data.append(
                {
                    "route": route.path,
                    "method": method,
                    "object": matched_model["name"] if matched_model else None,
                    "path_params": path_params,
                    "request_model": request_model,
                    "requires_auth": _guards_require_auth(guards),
                    "guards": guards,
                    "ownership_field": (
                        matched_model["ownership_field"] if matched_model else None
                    ),
                    "source": source,
                }
            )

    facts: dict[str, Any] = {
        "app": {"framework": "fastapi", "entry": entry_path},
        "models": models_data,
        "routes": routes_data,
    }

    return _write_facts(facts, output_file)


def build_mock_target() -> tuple[FastAPI, list[type], str]:
    """Build an in-memory FastAPI target matching the contracts/facts.example.json layout."""

    class Invoice:
        id: int
        owner_id: int
        amount: float
        note: str

    class User:
        id: int
        email: str
        role: str

    class SignupBody(BaseModel):
        email: str
        password: str

    class LoginBody(BaseModel):
        email: str
        password: str

    class InvoiceBody(BaseModel):
        amount: float
        note: str

    class RoleBody(BaseModel):
        role: str

    def get_current_user() -> dict[str, Any]:
        return {"id": 1, "role": "user"}

    mock_app = FastAPI()

    @mock_app.post("/signup")
    def signup(body: SignupBody):
        pass

    @mock_app.post("/login")
    def login(body: LoginBody):
        pass

    @mock_app.post("/invoices")
    def create_invoice(body: InvoiceBody, user=Depends(get_current_user)):
        pass

    @mock_app.get("/invoices/{id}")
    def get_invoice(id: int, user=Depends(get_current_user)):
        pass

    @mock_app.delete("/invoices/{id}")
    def delete_invoice(id: int, user=Depends(get_current_user)):
        pass

    @mock_app.put("/users/{user_id}/role")
    def update_role(user_id: int, body: RoleBody, user=Depends(get_current_user)):
        pass

    return mock_app, [Invoice, User], "target_app/main.py"


def _file_declares_fastapi_app(file_path: str) -> bool:
    """Return True if the Python file appears to instantiate FastAPI()."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            source = f.read()
    except OSError:
        return False

    if "FastAPI" not in source:
        return False

    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return False

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if (isinstance(func, ast.Name) and func.id == "FastAPI") or (
                isinstance(func, ast.Attribute) and func.attr == "FastAPI"
            ):
                return True
    return False


def _ast_node_name(node: ast.AST | None) -> str | None:
    """Return the unqualified identifier name for a Name or Attribute AST node."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _is_ast_none(node: ast.AST) -> bool:
    """Return True when an AST node represents None."""
    return (isinstance(node, ast.Constant) and node.value is None) or (
        isinstance(node, ast.Name) and node.id == "None"
    )


def _flatten_bitor(node: ast.AST) -> list[ast.AST]:
    """Flatten nested X | Y BitOr AST nodes into a list of operand nodes."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _flatten_bitor(node.left) + _flatten_bitor(node.right)
    return [node]


def _parse_repo_files(candidate_file: str, repo_abs: str) -> list[tuple[str, ast.Module]]:
    """Parse candidate_file first, then the other Python files (without importing any code).

    Order: the app file, its own folder, then the rest of the repo. Routers often live next
    to the app's folder (app/main.py beside routers/), so the whole repo is read; the app's
    own folder comes first, so its classes and functions win when names clash.
    """
    candidate_abs = os.path.abspath(candidate_file)
    try:
        with open(candidate_abs, "r", encoding="utf-8") as f:
            candidate_tree = ast.parse(f.read(), filename=candidate_abs)
    except (OSError, SyntaxError, UnicodeDecodeError) as exc:
        print(f"Warning: failed to parse target from {candidate_file}: {exc}")
        return []

    parsed: list[tuple[str, ast.Module]] = [(candidate_abs, candidate_tree)]
    seen = {candidate_abs}
    candidate_dir = os.path.dirname(candidate_abs)

    for top in dict.fromkeys([candidate_dir, os.path.abspath(repo_abs)]):
        if not os.path.isdir(top):
            continue
        for root, _dirs, files in _walk_repo(top):
            for filename in sorted(files):
                if not filename.endswith(".py"):
                    continue
                full_abs = os.path.abspath(os.path.join(root, filename))
                if full_abs in seen:
                    continue
                seen.add(full_abs)
                try:
                    with open(full_abs, "r", encoding="utf-8") as f:
                        tree = ast.parse(f.read(), filename=full_abs)
                except (OSError, SyntaxError, UnicodeDecodeError):
                    continue
                parsed.append((full_abs, tree))

    return parsed


def _ast_unwrap_type_name(node: ast.AST | None) -> str | None:
    """Unwrap Annotated / Optional / Union / BitOr type annotations to a class name."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            node = ast.parse(node.value, mode="eval").body
        except SyntaxError:
            return None
    if isinstance(node, ast.Subscript):
        base_name = _ast_node_name(node.value)
        if base_name == "Annotated":
            if isinstance(node.slice, ast.Tuple) and node.slice.elts:
                return _ast_unwrap_type_name(node.slice.elts[0])
            return _ast_unwrap_type_name(node.slice)
        if base_name == "Optional":
            return _ast_unwrap_type_name(node.slice)
        if base_name == "Union":
            elts = (
                list(node.slice.elts)
                if isinstance(node.slice, ast.Tuple)
                else [node.slice]
            )
            non_none = [elt for elt in elts if not _is_ast_none(elt)]
            if len(non_none) == 1:
                return _ast_unwrap_type_name(non_none[0])
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        non_none = [part for part in _flatten_bitor(node) if not _is_ast_none(part)]
        if len(non_none) == 1:
            return _ast_unwrap_type_name(non_none[0])
        return None
    return _ast_node_name(node)


def _ast_format_dependency_target(target: ast.AST | None) -> str | None:
    """Format a dependency callable or factory expression AST node as a guard string."""
    if target is None:
        return None
    if isinstance(target, (ast.Name, ast.Attribute)):
        return _ast_node_name(target)
    if isinstance(target, ast.Call):
        outer_name = _ast_node_name(target.func)
        if not outer_name:
            return None
        scalar_args = [
            repr(arg.value)
            for arg in target.args
            if isinstance(arg, ast.Constant) and isinstance(arg.value, (str, int, float, bool))
        ]
        for kw in target.keywords:
            if isinstance(kw.value, ast.Constant) and isinstance(
                kw.value.value, (str, int, float, bool)
            ):
                scalar_args.append(repr(kw.value.value))
        if scalar_args:
            return f"{outer_name}({', '.join(scalar_args)})"
        return outer_name
    return None


def _ast_extract_depends_call(node: ast.AST | None) -> str | None:
    """Detect Depends(...) or Security(...) in a default expression or Annotated annotation."""
    if node is None:
        return None
    if isinstance(node, ast.Call) and _ast_node_name(node.func) in ("Depends", "Security"):
        target = node.args[0] if node.args else next(
            (kw.value for kw in node.keywords if kw.arg == "dependency"), None
        )
        return _ast_format_dependency_target(target)
    if (
        isinstance(node, ast.Subscript)
        and _ast_node_name(node.value) == "Annotated"
        and isinstance(node.slice, ast.Tuple)
    ):
        for meta in node.slice.elts[1:]:
            dep = _ast_extract_depends_call(meta)
            if dep:
                return dep
    return None


def _ast_extract_param_depends_calls(
    default_node: ast.AST | None, annotation_node: ast.AST | None
) -> list[str]:
    """Collect all Depends/Security guard names attached to a function parameter."""
    deps: list[str] = []
    if dep := _ast_extract_depends_call(default_node):
        deps.append(dep)
    if (
        isinstance(annotation_node, ast.Subscript)
        and _ast_node_name(annotation_node.value) == "Annotated"
        and isinstance(annotation_node.slice, ast.Tuple)
    ):
        for meta in annotation_node.slice.elts[1:]:
            if dep := _ast_extract_depends_call(meta):
                deps.append(dep)
    return deps


def _ast_is_non_body_param(
    default_node: ast.AST | None, annotation_node: ast.AST | None
) -> bool:
    """Return True when a parameter uses Depends, Security, Header, Query, Path, Cookie, Form, or File."""
    if isinstance(default_node, ast.Call) and _ast_node_name(default_node.func) in NON_BODY_PARAM_CALLS:
        return True
    if (
        isinstance(annotation_node, ast.Subscript)
        and _ast_node_name(annotation_node.value) == "Annotated"
        and isinstance(annotation_node.slice, ast.Tuple)
    ):
        for meta in annotation_node.slice.elts[1:]:
            if isinstance(meta, ast.Call) and _ast_node_name(meta.func) in NON_BODY_PARAM_CALLS:
                return True
    return False


def _iter_ast_params(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[tuple[ast.arg, ast.AST | None]]:
    """Pair function positional and keyword-only arguments with their default AST nodes."""
    pos_args = list(fn_node.args.posonlyargs) + list(fn_node.args.args)
    defaults = list(fn_node.args.defaults)
    padded_defaults: list[ast.AST | None] = [None] * (len(pos_args) - len(defaults)) + defaults
    params = list(zip(pos_args, padded_defaults))
    params.extend(zip(fn_node.args.kwonlyargs, fn_node.args.kw_defaults))
    return params


def _ast_collect_function_guards(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    func_map: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    decorator_call: ast.Call | None = None,
) -> list[str]:
    """Collect guards recursively from decorator dependencies and parameter Depends calls."""
    guards: list[str] = []
    seen: set[str] = set()
    visiting: set[str] = set()

    def _add_guard(guard_name: str) -> None:
        if guard_name not in seen:
            seen.add(guard_name)
            guards.append(guard_name)
        base_name = guard_name.split("(", 1)[0]
        dep_fn = func_map.get(guard_name) or func_map.get(base_name)
        if dep_fn is not None and base_name not in visiting:
            visiting.add(base_name)
            _collect_from_fn(dep_fn)
            visiting.remove(base_name)

    def _collect_from_fn(node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for arg, default_node in _iter_ast_params(node):
            for dep_name in _ast_extract_param_depends_calls(default_node, arg.annotation):
                _add_guard(dep_name)

    if decorator_call is not None:
        for kw in decorator_call.keywords:
            if kw.arg == "dependencies" and isinstance(kw.value, (ast.List, ast.Tuple)):
                for elt in kw.value.elts:
                    if dep_name := _ast_extract_depends_call(elt):
                        _add_guard(dep_name)

    _collect_from_fn(fn_node)
    return guards


def _ast_extract_class_info(cls_node: ast.ClassDef) -> dict[str, Any]:
    """Extract fields, bases, ORM/Pydantic flags, and ownership metadata from a ClassDef."""
    base_names = [
        bname for base in cls_node.bases if (bname := _ast_node_name(base)) is not None
    ]
    is_dataclass = any(_ast_node_name(dec) == "dataclass" or (
        isinstance(dec, ast.Call) and _ast_node_name(dec.func) == "dataclass"
    ) for dec in cls_node.decorator_list)
    is_abstract = False
    has_orm_markers = False
    fields: list[str] = []

    for stmt in cls_node.body:
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            field_name = stmt.target.id
            if field_name.startswith("_"):
                continue
            ann_base = _ast_node_name(
                stmt.annotation.value if isinstance(stmt.annotation, ast.Subscript) else stmt.annotation
            )
            if ann_base == "ClassVar":
                continue
            if field_name not in fields:
                fields.append(field_name)
            if isinstance(stmt.value, ast.Call) and _ast_node_name(stmt.value.func) in (
                "mapped_column",
                "Column",
            ):
                has_orm_markers = True
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if not isinstance(target, ast.Name):
                    continue
                if target.id == "__abstract__" and isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                    is_abstract = True
                if target.id == "__tablename__":
                    has_orm_markers = True
                if target.id.startswith("_") or target.id == "model_config":
                    continue
                if isinstance(stmt.value, ast.Call):
                    call_name = _ast_node_name(stmt.value.func)
                    if call_name == "ConfigDict":
                        continue
                    if call_name in ("Column", "mapped_column"):
                        has_orm_markers = True
                if target.id not in fields:
                    fields.append(target.id)

    sqlmodel_table = "SQLModel" in base_names and any(
        kw.arg == "table" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in cls_node.keywords
    )
    is_pydantic = any(b in PYDANTIC_BASE_NAMES for b in base_names)
    is_orm = (
        has_orm_markers
        or sqlmodel_table
        or any(b in (ORM_BASE_NAMES - {"SQLModel"}) for b in base_names)
    )
    ownership_field = next(
        (candidate for candidate in OWNERSHIP_FIELD_CANDIDATES if candidate in fields),
        None,
    )
    return {
        "name": cls_node.name,
        "bases": base_names,
        "fields": fields,
        "ownership_field": ownership_field,
        "is_pydantic": is_pydantic,
        "is_orm": is_orm,
        "is_dataclass": is_dataclass,
        "is_abstract": is_abstract,
    }


def _ast_collect_class_infos(
    parsed_files: list[tuple[str, ast.Module]],
) -> dict[str, dict[str, Any]]:
    """Collect and resolve inheritance metadata for classes across parsed files."""
    class_infos: dict[str, dict[str, Any]] = {}
    for _, tree in parsed_files:
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name not in class_infos:
                class_infos[node.name] = _ast_extract_class_info(node)

    changed = True
    while changed:
        changed = False
        for info in class_infos.values():
            inherited_fields: list[str] = []
            for base_name in info["bases"]:
                parent = class_infos.get(base_name)
                if parent is None:
                    continue
                if parent["is_pydantic"] and not info["is_pydantic"]:
                    info["is_pydantic"] = True
                    changed = True
                if parent["is_orm"] and not info["is_orm"]:
                    info["is_orm"] = True
                    changed = True
                for f in parent["fields"]:
                    if f not in info["fields"] and f not in inherited_fields:
                        inherited_fields.append(f)
            if inherited_fields:
                info["fields"] = inherited_fields + info["fields"]
                info["ownership_field"] = next(
                    (c for c in OWNERSHIP_FIELD_CANDIDATES if c in info["fields"]),
                    None,
                )
                changed = True

    return class_infos


def _ast_extract_explicit_models(
    parsed_files: list[tuple[str, ast.Module]],
    class_infos: dict[str, dict[str, Any]],
) -> list[dict[str, Any]] | None:
    """Return explicit MODELS = [...] metadata when declared in parsed files."""
    for _, tree in parsed_files:
        for node in tree.body:
            target_name: str | None = None
            value_node: ast.AST | None = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                value_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                target_name = node.target.id
                value_node = node.value

            if target_name == "MODELS" and isinstance(value_node, (ast.List, ast.Tuple)):
                resolved: list[dict[str, Any]] = []
                for elt in value_node.elts:
                    if isinstance(elt, ast.Name) and elt.id in class_infos:
                        info = class_infos[elt.id]
                        resolved.append(
                            {
                                "name": info["name"],
                                "fields": list(info["fields"]),
                                "ownership_field": info["ownership_field"],
                            }
                        )
                if resolved and len(resolved) == len(value_node.elts):
                    return resolved
    return None


def _iter_ast_defs_in_order(node: ast.AST) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    """Collect FunctionDef/AsyncFunctionDef nodes in source order without descending into classes."""
    found: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found.append(child)
            found.extend(_iter_ast_defs_in_order(child))
        elif not isinstance(child, ast.ClassDef):
            found.extend(_iter_ast_defs_in_order(child))
    return found


def _ast_route_decorator_info(
    dec: ast.AST,
) -> tuple[str, list[str], ast.Call] | None:
    """Extract (route_path, ordered_methods, call_node) from a route decorator AST node."""
    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
        return None
    attr = dec.func.attr
    if attr not in ROUTE_DECORATOR_METHODS and attr != "api_route":
        return None

    path_node: ast.AST | None = dec.args[0] if dec.args else None
    if path_node is None:
        path_node = next((kw.value for kw in dec.keywords if kw.arg == "path"), None)
    if not (isinstance(path_node, ast.Constant) and isinstance(path_node.value, str)):
        return None

    if attr in ROUTE_DECORATOR_METHODS:
        raw_methods = {ROUTE_DECORATOR_METHODS[attr]}
    else:
        methods_kw = next((kw.value for kw in dec.keywords if kw.arg == "methods"), None)
        if isinstance(methods_kw, (ast.List, ast.Tuple)):
            raw_methods = {
                elt.value.upper()
                for elt in methods_kw.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            }
        else:
            raw_methods = {"GET"}

    filtered = [m for m in raw_methods if m not in IGNORED_HTTP_METHODS]
    if not filtered:
        filtered = list(raw_methods)
    ordered_methods = sorted(filtered, key=lambda m: (HTTP_METHOD_ORDER.get(m, 99), m))
    return path_node.value, ordered_methods, dec


# --- is a guard a login check? ------------------------------------------------------------
# A dependency is not automatically a login check: Depends(get_db) only opens a database
# session. "requires_auth" is true only when some guard really checks who is calling.
# Names are split into words (get_current_user -> get, current, user; CurrentUser -> current,
# user) and compared word by word, so "author_stats" is not "auth".
_AUTH_WORDS = {
    "auth", "authn", "authz", "authenticate", "authenticated", "authorize", "authorized",
    "authorization", "login", "logged", "signed", "token", "tokens", "jwt", "oauth", "oauth2",
    "bearer", "apikey", "principal", "credential", "credentials", "permission", "permissions",
    "perm", "perms", "scope", "scopes", "security", "secure", "guard", "protect", "protected",
    "verify", "require", "requires", "admin", "admins", "superuser", "staff", "role", "roles",
    "user", "current", "me", "whoami", "account", "member", "customer", "patient", "owner",
    "identity",
}
# A word that says the dependency hands out a resource, not the caller:
# get_user_db, get_account_repo, user_session_factory are not login checks.
_NON_AUTH_WORDS = {
    "db", "database", "session", "sessions", "repo", "repository", "dao", "store", "storage",
    "settings", "config", "configuration", "cache", "engine", "client", "conn", "connection",
    "pool", "redis", "queue", "logger", "log", "paginate", "pagination", "page", "uow",
    "transaction", "tx", "factory", "service", "mailer", "s3", "bucket",
}
_AUTH_SECURITY_CLASSES = {
    "OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "HTTPBearer", "HTTPBasic",
    "HTTPDigest", "APIKeyHeader", "APIKeyCookie", "APIKeyQuery", "HTTPAuthorizationCredentials",
    "HTTPBasicCredentials", "SecurityScopes",
}
_AUTH_STATUS_NAMES = {"HTTP_401_UNAUTHORIZED", "HTTP_403_FORBIDDEN"}


def _name_words(name: str) -> list[str]:
    """get_current_user -> [get, current, user]; CurrentUser -> [current, user]; api_key -> [apikey]."""
    words = [
        w.lower()
        for part in re.split(r"[^A-Za-z0-9]+", name)
        for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", part)
    ]
    joined: list[str] = []
    for word in words:  # api + key -> apikey, o + auth -> oauth
        if joined and (joined[-1], word) in (("api", "key"), ("o", "auth")):
            joined[-1] += word
        else:
            joined.append(word)
    return joined


def is_auth_guard_name(guard_name: str) -> bool:
    """True if a guard's name says it checks the caller (get_current_user, require_admin, ...).

    Not when a word says it hands out a resource (get_user_db, get_account_repo).
    """
    words = set(_name_words(guard_name.split("(", 1)[0]))
    if words & _NON_AUTH_WORDS:
        return False
    return bool(words & _AUTH_WORDS)


def _function_checks_caller(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """True if the function's code itself checks who calls: it reads the Authorization
    header, uses a FastAPI security scheme, or answers 401 / 403."""
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Name) and node.id in _AUTH_SECURITY_CLASSES:
            return True
        if isinstance(node, ast.Attribute) and (
            node.attr in _AUTH_SECURITY_CLASSES or node.attr in _AUTH_STATUS_NAMES
        ):
            return True
        if isinstance(node, ast.arg) and node.arg.lower() in ("authorization", "x_api_key", "api_key"):
            return True
        if isinstance(node, ast.Call):  # HTTPException(401, ...) / HTTPException(status_code=403)
            values = [*node.args, *(kw.value for kw in node.keywords if kw.arg == "status_code")]
            if any(isinstance(v, ast.Constant) and v.value in (401, 403) for v in values):
                return True
    return False


def _guards_require_auth(
    guards: list[str],
    func_map: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] | None = None,
) -> bool:
    """True if at least one guard is a login check (by its code, or else by its name)."""
    for guard in guards:
        base = guard.split("(", 1)[0]
        fn_node = (func_map or {}).get(base)
        if fn_node is not None and _function_checks_caller(fn_node):
            return True
        if is_auth_guard_name(guard):
            return True
    return False


# --- APIRouter prefixes ---------------------------------------------------------------------
# @router.get("/notes") on router = APIRouter(prefix="/api") is served at /api/notes, and
# app.include_router(router, prefix="/v1") adds another prefix in front. Routers can sit in
# other files and be included into other routers; all of that is followed here.
RouterKey = tuple[str, str]  # (file path, variable name)


def _const_str(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _call_kw(call: ast.Call, name: str) -> ast.AST | None:
    return next((kw.value for kw in call.keywords if kw.arg == name), None)


def _deps_from_list(node: ast.AST | None) -> list[str]:
    deps: list[str] = []
    if isinstance(node, (ast.List, ast.Tuple)):
        for elt in node.elts:
            if dep := _ast_extract_depends_call(elt):
                deps.append(dep)
    return deps


def _module_file(
    module: str | None, level: int, from_file: str, parsed_paths: list[str]
) -> str | None:
    """Find the parsed file for an imported module (absolute or relative import)."""
    parts = [p for p in (module or "").split(".") if p]
    if level:
        base = os.path.dirname(from_file)
        for _ in range(level - 1):
            base = os.path.dirname(base)
        stem = os.path.join(base, *parts) if parts else base
        wanted = [os.path.normcase(stem + ".py"), os.path.normcase(os.path.join(stem, "__init__.py"))]
        return next((p for p in parsed_paths if os.path.normcase(p) in wanted), None)
    if not parts:
        return None
    tail = "/".join(parts)
    for path in parsed_paths:
        norm = path.replace("\\", "/")
        if norm.endswith(f"/{tail}.py") or norm.endswith(f"/{tail}/__init__.py"):
            return path
    return None


class _RouterMap:
    """Every APIRouter in the parsed files, with the full prefix and guards it adds."""

    def __init__(self, parsed_files: list[tuple[str, ast.Module]]) -> None:
        self.parsed_paths = [path for path, _ in parsed_files]
        self._lines: dict[int, int] = {}
        self.own: dict[RouterKey, tuple[str, list[str]]] = {}  # own prefix, own dependencies
        self.app_vars: dict[str, set[str]] = {}  # file -> variables holding FastAPI()
        # file -> FastAPI(dependencies=[...]): guards that run before EVERY route of the app
        self.app_deps: dict[str, list[str]] = {}
        self.imports: dict[str, dict[str, tuple[str | None, str | None]]] = {}
        includes: list[tuple[str, ast.AST, ast.AST, str, list[str]]] = []

        for path, tree in parsed_files:
            self.imports[path] = self._collect_imports(path, tree)
            for node in tree.body:
                target, value = None, None
                if isinstance(node, ast.Assign) and len(node.targets) == 1:
                    target, value = node.targets[0], node.value
                elif isinstance(node, ast.AnnAssign):
                    target, value = node.target, node.value
                if not (isinstance(target, ast.Name) and isinstance(value, ast.Call)):
                    continue
                call_name = _ast_node_name(value.func)
                if call_name == "APIRouter":
                    prefix = _const_str(_call_kw(value, "prefix")) or ""
                    self.own[(path, target.id)] = (prefix, _deps_from_list(_call_kw(value, "dependencies")))
                elif call_name == "FastAPI":
                    self.app_vars.setdefault(path, set()).add(target.id)
                    self.app_deps.setdefault(path, []).extend(
                        _deps_from_list(_call_kw(value, "dependencies"))
                    )
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "include_router"
                    and node.args
                ):
                    includes.append((
                        path,
                        node.func.value,
                        node.args[0],
                        _const_str(_call_kw(node, "prefix")) or "",
                        _deps_from_list(_call_kw(node, "dependencies")),
                    ))
                    self._lines[id(node.args[0])] = node.lineno

        # child router -> (parent router or None for an app, include prefix, include deps)
        self.parent: dict[RouterKey, tuple[RouterKey | None, str, list[str]]] = {}
        # child router included straight into an app -> that app's file (None: an app we
        # cannot name). In a monorepo another service's FastAPI app is not ours.
        self.parent_app: dict[RouterKey, str | None] = {}
        # An include_router(...) whose router we cannot name (e.g. `for r in routers:
        # app.include_router(r)`): then we cannot tell which routers are unused, so all count.
        # (file, line, "include_router(r)", parent router, parent app file) of each such call
        self.unresolved_where: list[tuple[str, Any, str, RouterKey | None, str | None]] = []
        for path, parent_expr, child_expr, prefix, deps in includes:
            child = self.resolve(path, child_expr)
            parent_router = self.resolve(path, parent_expr)
            parent_app = None if parent_router is not None else self.resolve_app(path, parent_expr)
            if child is None:
                self.unresolved_where.append((
                    path, self._lines.get(id(child_expr), "?"),
                    f"include_router({ast.unparse(child_expr)})", parent_router, parent_app,
                ))
                continue
            if child in self.parent:
                continue
            self.parent[child] = (parent_router, prefix, deps)
            if parent_router is None:
                self.parent_app[child] = parent_app

    def _collect_imports(
        self, path: str, tree: ast.Module
    ) -> dict[str, tuple[str | None, str | None]]:
        """local name -> (file it comes from, name in that file; None = the module itself)."""
        names: dict[str, tuple[str | None, str | None]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                module_file = _module_file(node.module, node.level, path, self.parsed_paths)
                for alias in node.names:
                    local = alias.asname or alias.name
                    sub = node.module + "." + alias.name if node.module else alias.name
                    sub_file = _module_file(sub, node.level, path, self.parsed_paths)
                    if sub_file is not None:  # from pkg import users  -> the module users.py
                        names[local] = (sub_file, None)
                    else:  # from pkg.users import router  -> router in users.py
                        names[local] = (module_file, alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    if alias.asname:
                        names[local] = (_module_file(alias.name, 0, path, self.parsed_paths), None)
        return names

    def resolve(self, path: str, expr: ast.AST) -> RouterKey | None:
        """Which router an expression in `path` names (router, users.router, api_router)."""
        if isinstance(expr, ast.Name):
            if (path, expr.id) in self.own:
                return (path, expr.id)
            src_file, src_name = self.imports.get(path, {}).get(expr.id, (None, None))
            if src_file is not None and src_name is not None and (src_file, src_name) in self.own:
                return (src_file, src_name)
            return None
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            src_file, src_name = self.imports.get(path, {}).get(expr.value.id, (None, None))
            if src_file is not None and src_name is None and (src_file, expr.attr) in self.own:
                return (src_file, expr.attr)
        return None

    def resolve_app(self, path: str, expr: ast.AST) -> str | None:
        """The file of the FastAPI app an expression names (app, main.app, an imported app)."""
        if isinstance(expr, ast.Name):
            if expr.id in self.app_vars.get(path, set()):
                return path
            src_file, src_name = self.imports.get(path, {}).get(expr.id, (None, None))
            if src_file is not None and src_name is not None and src_name in self.app_vars.get(src_file, set()):
                return src_file
        elif isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            src_file, src_name = self.imports.get(path, {}).get(expr.value.id, (None, None))
            if src_file is not None and src_name is None and expr.attr in self.app_vars.get(src_file, set()):
                return src_file
        return None

    def top_app(self, key: RouterKey, _seen: frozenset[RouterKey] = frozenset()) -> tuple[bool, str | None]:
        """(included at all, file of the app the include chain ends at; None if unknown)."""
        if key in _seen or key not in self.parent:
            return False, None
        parent_key = self.parent[key][0]
        if parent_key is None:
            return True, self.parent_app.get(key)
        return self.top_app(parent_key, _seen | {key})

    def _reaches(self, app_file: str, parent_router: RouterKey | None, parent_app: str | None) -> bool:
        """Whether an include into (parent_router or parent_app) ends at app_file (or may)."""
        if parent_router is not None:
            included, top = self.top_app(parent_router)
            return included and top in (None, app_file)
        return parent_app in (None, app_file)

    def is_served(self, key: RouterKey, app_file: str | None = None) -> bool:
        """True if the router reaches THIS app (app_file): included into it, or into a router
        that is. A router nobody includes is dead code, and one included into another
        FastAPI app (a second service in a monorepo) is not this app's: both are skipped.
        An include Snitch cannot follow keeps every router (we cannot tell which it adds).
        """
        if any(
            app_file is None or self._reaches(app_file, parent_router, parent_app)
            for _, _, _, parent_router, parent_app in self.unresolved_where
        ):
            return True
        included, top = self.top_app(key)
        return included and (app_file is None or top in (None, app_file))

    def other_app(self, key: RouterKey, app_file: str) -> str | None:
        """The file of the OTHER FastAPI app this router is included into, if any."""
        included, top = self.top_app(key)
        return top if included and top not in (None, app_file) else None

    def full(self, key: RouterKey, _seen: frozenset[RouterKey] = frozenset()) -> tuple[str, list[str]]:
        """(full prefix, dependencies) that the router adds to each of its routes."""
        own_prefix, own_deps = self.own[key]
        if key in _seen or key not in self.parent:
            return own_prefix, list(own_deps)
        parent_key, include_prefix, include_deps = self.parent[key]
        parent_prefix, parent_deps = (
            self.full(parent_key, _seen | {key}) if parent_key is not None else ("", [])
        )
        return parent_prefix + include_prefix + own_prefix, parent_deps + include_deps + own_deps

    def for_decorator(self, path: str, dec_call: ast.Call) -> tuple[RouterKey | None, str, list[str]]:
        """The router a route decorator belongs to, and the prefix / guards it adds."""
        owner = dec_call.func.value if isinstance(dec_call.func, ast.Attribute) else None
        key = self.resolve(path, owner) if owner is not None else None
        if key is None:
            return None, "", []
        prefix, deps = self.full(key)
        return key, prefix, deps


def _ast_extract_from_candidate(candidate: str, repo_abs: str) -> dict[str, Any] | None:
    """Extract app metadata, models, and routes statically from a FastAPI file via AST
    (facts.json as a dict; extract_from_repo writes the one it picks)."""
    parsed_files = _parse_repo_files(candidate, repo_abs)
    if not parsed_files:
        return None

    func_map: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for _, tree in parsed_files:
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name not in func_map:
                func_map[node.name] = node

    class_infos = _ast_collect_class_infos(parsed_files)
    pydantic_names = {name for name, info in class_infos.items() if info["is_pydantic"]}
    routers = _RouterMap(parsed_files)

    raw_routes: list[dict[str, Any]] = []
    request_model_names: set[str] = set()
    skipped_routers: dict[RouterKey, list[str]] = {}  # not this app's: their routes, for a note
    app_file = os.path.abspath(candidate)  # the app being scanned (other FastAPI apps are not)

    def _expand_deps(deps: list[str]) -> list[str]:
        """The dependencies and, recursively, what they depend on themselves."""
        found: list[str] = []
        for dep in deps:
            found.append(dep)
            dep_fn = func_map.get(dep.split("(", 1)[0])
            if dep_fn is not None:
                found.extend(_ast_collect_function_guards(dep_fn, func_map))
        return found

    # FastAPI(dependencies=[Depends(get_current_user)]): runs before every route of the app.
    app_guards = _expand_deps(routers.app_deps.get(os.path.abspath(candidate), []))

    def _scan_file_routes(file_path: str, tree: ast.Module, routers_only: bool = False) -> None:
        rel_file = os.path.relpath(file_path, repo_abs).replace("\\", "/")
        for fn_node in _iter_ast_defs_in_order(tree):
            if not fn_node.decorator_list:
                continue
            decorator_lineno = fn_node.decorator_list[0].lineno
            for dec in fn_node.decorator_list:
                dec_info = _ast_route_decorator_info(dec)
                if dec_info is None:
                    continue
                route_path, methods, dec_call = dec_info
                router_key, router_prefix, router_deps = routers.for_decorator(file_path, dec_call)
                if routers_only and router_key is None:
                    continue
                if router_key is not None and not routers.is_served(router_key, app_file):
                    # Never included, or included into another app: not this app's route.
                    skipped_routers.setdefault(router_key, []).extend(
                        f"{m} {router_prefix + route_path}" for m in methods
                    )
                    continue
                route_path = router_prefix + route_path
                path_params = PATH_PARAM_PATTERN.findall(route_path)
                path_param_set = set(path_params)

                request_model: str | None = None
                for arg, default_node in _iter_ast_params(fn_node):
                    if arg.arg in path_param_set:
                        continue
                    if _ast_is_non_body_param(default_node, arg.annotation):
                        continue
                    type_name = _ast_unwrap_type_name(arg.annotation)
                    if type_name and type_name in pydantic_names:
                        request_model = type_name
                        request_model_names.add(type_name)
                        break

                # Guards of the app (FastAPI(dependencies=[...])) and of the router
                # (APIRouter(dependencies=[...]) / include_router(..., dependencies=[...]))
                # run before the route's own ones.
                guards = list(dict.fromkeys(
                    app_guards
                    + _expand_deps(router_deps)
                    + _ast_collect_function_guards(fn_node, func_map, decorator_call=dec_call)
                ))
                raw_routes.append(
                    {
                        "route": route_path,
                        "methods": methods,
                        "path_params": path_params,
                        "request_model": request_model,
                        "guards": guards,
                        "source": f"{rel_file}:{decorator_lineno}",
                    }
                )

    candidate_path, candidate_tree = parsed_files[0]
    _scan_file_routes(candidate_path, candidate_tree)
    candidate_has_routes = bool(raw_routes)
    candidate_dir = os.path.normcase(os.path.dirname(candidate_path)) + os.sep
    # Routes on APIRouters in other files (routers/users.py and so on, also outside the app's
    # folder) belong to the app too. If the app file itself has no routes, every route
    # decorator in its own folder counts (for example @app.get in a routes.py that imports
    # the app); outside its folder only routers count, so another app's routes never do.
    for extra_path, extra_tree in parsed_files[1:]:
        in_app_folder = os.path.normcase(extra_path).startswith(candidate_dir)
        _scan_file_routes(
            extra_path, extra_tree, routers_only=candidate_has_routes or not in_app_folder
        )

    # Say what was left out, so no route disappears without a word.
    for (router_file, router_var), skipped in skipped_routers.items():
        rel = os.path.relpath(router_file, repo_abs).replace("\\", "/")
        other = routers.other_app((router_file, router_var), app_file)
        why = (
            f"belongs to another app ({os.path.relpath(other, repo_abs).replace(chr(92), '/')})"
            if other
            else "is never included in the app"
        )
        print(
            f"Note: {rel}: router `{router_var}` {why}, so its "
            f"{len(skipped)} route(s) are not checked ({', '.join(skipped[:3])}"
            f"{', ...' if len(skipped) > 3 else ''})"
        )
    for where_file, where_line, call_text, parent_router, parent_app in routers.unresolved_where:
        if not routers._reaches(app_file, parent_router, parent_app):
            continue  # another app's include: none of our business
        rel = os.path.relpath(where_file, repo_abs).replace("\\", "/")
        print(
            f"Warning: {rel}:{where_line} {call_text}: Snitch cannot tell which router this "
            "adds, so every router in the code is kept (their prefixes may be missing)"
        )

    explicit_models = _ast_extract_explicit_models(parsed_files, class_infos)
    if explicit_models is not None:
        models_data = explicit_models
    else:
        candidates_info: list[dict[str, Any]] = []
        for name, info in class_infos.items():
            if name in ORM_BASE_NAMES or name == "BaseModel" or info["is_abstract"]:
                continue
            if not (info["is_pydantic"] or info["is_orm"] or info["is_dataclass"]):
                continue
            if name in request_model_names:
                continue
            if (
                info["is_pydantic"]
                and not info["is_orm"]
                and info["ownership_field"] is None
                and name.endswith(REQUEST_DTO_SUFFIXES)
            ):
                continue
            candidates_info.append(info)

        if any(info["is_orm"] for info in candidates_info):
            candidates_info = [info for info in candidates_info if info["is_orm"]]

        models_data = [
            {
                "name": info["name"],
                "fields": list(info["fields"]),
                "ownership_field": info["ownership_field"],
            }
            for info in candidates_info
        ]

    # Now that every class is known: customer_id / client_id / ... count as the owner only
    # when they name a person (no such model, or a user-like one), not a company.
    all_class_fields = {name: list(info["fields"]) for name, info in class_infos.items()}
    for model in models_data:
        model["ownership_field"] = pick_ownership_field(model["fields"], all_class_fields)

    routes_data: list[dict[str, Any]] = []
    for raw in raw_routes:
        matched_model = _match_route_object(raw["route"], models_data)
        guards = raw["guards"]
        for method in raw["methods"]:
            routes_data.append(
                {
                    "route": raw["route"],
                    "method": method,
                    "object": matched_model["name"] if matched_model else None,
                    "path_params": list(raw["path_params"]),
                    "request_model": raw["request_model"],
                    # Only a guard that checks the caller means "login needed":
                    # Depends(get_db) alone does not.
                    "requires_auth": _guards_require_auth(guards, func_map),
                    "guards": list(guards),
                    "ownership_field": (
                        matched_model["ownership_field"] if matched_model else None
                    ),
                    "source": raw["source"],
                }
            )

    entry = os.path.relpath(candidate, repo_abs).replace("\\", "/")
    facts: dict[str, Any] = {
        "app": {"framework": "fastapi", "entry": entry},
        "models": models_data,
        "routes": routes_data,
    }
    return facts


def extract_from_repo(
    repo_path: str, output_file: str = "output/facts.json"
) -> dict[str, Any]:
    """Discover a FastAPI app in repo_path statically via AST; raise ExtractionError if none."""
    print("Launching the static route extractor")
    repo_abs = os.path.abspath(repo_path)
    candidates: list[str] = []
    snitch_copies: list[str] = []

    if os.path.isdir(repo_abs):
        for root, _dirs, files in _walk_repo(repo_abs, snitch_copies):
            for filename in sorted(files):
                if not filename.endswith(".py"):
                    continue
                full_path = os.path.join(root, filename)
                if _file_declares_fastapi_app(full_path):
                    candidates.append(full_path)

    candidates.sort(
        key=lambda p: (
            0 if os.path.basename(p) in ("main.py", "app.py") else 1,
            p,
        )
    )
    if snitch_copies:
        print(
            "Note: skipped a copy of Snitch in "
            + ", ".join(os.path.relpath(p, repo_abs).replace("\\", "/") + "/" for p in snitch_copies)
            + " (its demo apps are not the app to scan; to scan one, pass its folder as --repo)"
        )

    # The first app (main.py / app.py first) that has routes; an app with none (a FastAPI()
    # in a settings file, say) is used only when no app has any.
    chosen: dict[str, Any] | None = None
    chosen_file: str | None = None
    for candidate in candidates:
        facts = _ast_extract_from_candidate(candidate, repo_abs)
        if facts is None:
            continue
        if chosen is None or (not chosen["routes"] and facts["routes"]):
            chosen, chosen_file = facts, candidate
        if chosen["routes"]:
            break

    if chosen is not None:
        others = [c for c in candidates if c != chosen_file]
        if others:
            rel = lambda p: os.path.relpath(p, repo_abs).replace("\\", "/")  # noqa: E731
            print(
                f"Note: {len(candidates)} FastAPI apps in {repo_path}; scanning {rel(chosen_file)}. "
                f"Not scanned: {', '.join(rel(p) for p in others)} "
                "(to scan one of them, pass its folder as --repo)"
            )
        return _write_facts(chosen, output_file)

    # Never fall back to a built-in sample app here: the scan would then report on routes
    # that do not exist in the scanned code. build_mock_target() stays for tests.
    raise ExtractionError(
        f"no FastAPI app found in {repo_abs} (looked for a .py file that calls FastAPI()); "
        "check the --repo path"
    )


if __name__ == "__main__":
    extract_from_repo(".")
