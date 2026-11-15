import ast
import dataclasses
import functools
import importlib.util
import inspect
import json
import os
import sys
from collections.abc import Sequence
from typing import Annotated, Any, Union, get_args, get_origin

from fastapi import Depends, FastAPI
from fastapi.routing import APIRoute
from pydantic import BaseModel

OWNERSHIP_FIELD_CANDIDATES = ("owner_id", "user_id", "tenant_id")
HTTP_METHOD_ORDER = {"GET": 0, "POST": 1, "PUT": 2, "PATCH": 3, "DELETE": 4}
IGNORED_HTTP_METHODS = {"HEAD", "OPTIONS"}
IGNORED_REPO_DIRS = {
    ".git",
    "__pycache__",
    "venv",
    ".venv",
    "env",
    "tests",
    "extractor",
    "inference",
    "provisioner",
    "engine",
    "oracle",
    "reporter",
    "viewer",
    "contracts",
    "demo",
    "output",
    "node_modules",
}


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
    for model_cls in models:
        fields = _extract_model_fields(model_cls)
        ownership_field = next(
            (candidate for candidate in OWNERSHIP_FIELD_CANDIDATES if candidate in fields),
            None,
        )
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
                    "requires_auth": bool(guards),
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

    output_dir = os.path.dirname(output_file)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(facts, f, indent=4, ensure_ascii=False)

    print(f"{len(routes_data)} routes were found. The data has been saved to {output_file}")
    return facts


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


def _collect_repo_models(module: Any, repo_abs: str) -> list[type]:
    """Collect ORM or domain model classes discovered in an imported target module."""
    explicit_models = getattr(module, "MODELS", None)
    if isinstance(explicit_models, (list, tuple)) and all(
        isinstance(m, type) for m in explicit_models
    ):
        return list(explicit_models)

    request_model_names: set[str] = set()
    app_obj: FastAPI | None = None
    for obj in vars(module).values():
        if isinstance(obj, FastAPI):
            app_obj = obj
            break

    if app_obj is not None:
        for route in app_obj.routes:
            if isinstance(route, APIRoute):
                req_name = _extract_request_model(route)
                if req_name:
                    request_model_names.add(req_name)

    modules_to_scan = [module]
    for obj in list(vars(module).values()):
        if inspect.ismodule(obj):
            mod_file = _safe_getsourcefile(obj)
            if mod_file and os.path.abspath(mod_file).startswith(repo_abs):
                modules_to_scan.append(obj)

    candidates: list[tuple[type, bool]] = []
    seen_names: set[str] = set()
    for mod in modules_to_scan:
        for obj in vars(mod).values():
            if not isinstance(obj, type) or obj is BaseModel or obj.__name__ in seen_names:
                continue
            if obj.__name__ in ("Base", "DeclarativeBase", "SQLModel") or getattr(
                obj, "__abstract__", False
            ):
                continue
            is_orm = hasattr(obj, "__table__") or hasattr(obj, "__mapper__")
            obj_file = _safe_getsourcefile(obj)
            in_repo = bool(
                obj_file and os.path.abspath(obj_file).startswith(repo_abs)
            )
            if not (is_orm or in_repo):
                continue
            if obj.__name__ in request_model_names:
                continue
            if issubclass(obj, BaseModel) and not is_orm:
                fields = _extract_model_fields(obj)
                if not any(f in fields for f in OWNERSHIP_FIELD_CANDIDATES) and obj.__name__.endswith(
                    ("Body", "Request", "Response", "Schema", "Create", "Update", "Out")
                ):
                    continue
            seen_names.add(obj.__name__)
            candidates.append((obj, is_orm))

    has_orm = any(is_orm for _, is_orm in candidates)
    if has_orm:
        return [obj for obj, is_orm in candidates if is_orm]
    return [obj for obj, _ in candidates]


def _resolve_import_target(candidate: str, repo_abs: str) -> tuple[str, list[str]]:
    """Determine module name (preserving package hierarchy if __init__.py exists) and sys.path roots."""
    candidate_dir = os.path.dirname(candidate)
    if not os.path.isfile(os.path.join(candidate_dir, "__init__.py")):
        return f"_snitch_target_app_{abs(hash(candidate))}", [candidate_dir, repo_abs]

    parts = [os.path.splitext(os.path.basename(candidate))[0]]
    cur = candidate_dir
    while os.path.isfile(os.path.join(cur, "__init__.py")):
        parts.append(os.path.basename(cur))
        parent = os.path.dirname(cur)
        if parent == cur or not os.path.abspath(parent).startswith(repo_abs):
            break
        cur = parent

    package_root_parent = os.path.dirname(cur) if os.path.isfile(os.path.join(cur, "__init__.py")) else cur
    module_name = ".".join(reversed(parts))
    return module_name, [package_root_parent, repo_abs]


def extract_from_repo(
    repo_path: str, output_file: str = "output/facts.json"
) -> dict[str, Any]:
    """Discover a FastAPI app in repo_path or fall back to the built-in mock target."""
    repo_abs = os.path.abspath(repo_path)
    candidates: list[str] = []

    if os.path.isdir(repo_abs):
        for root, dirs, files in os.walk(repo_abs):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_REPO_DIRS)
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

    for candidate in candidates:
        module_name, path_roots = _resolve_import_target(candidate, repo_abs)
        added_paths: list[str] = []
        for path_entry in path_roots:
            if path_entry and path_entry not in sys.path:
                sys.path.insert(0, path_entry)
                added_paths.append(path_entry)

        top_pkg = module_name.split(".", 1)[0]
        saved_modules = dict(sys.modules)
        saved_attrs = {
            key: dict(mod.__dict__)
            for key, mod in saved_modules.items()
            if mod is not None
            and hasattr(mod, "__dict__")
            and (key == top_pkg or key.startswith(f"{top_pkg}."))
        }
        for key in list(sys.modules.keys()):
            if key == top_pkg or key.startswith(f"{top_pkg}."):
                sys.modules.pop(key, None)

        importlib.invalidate_caches()
        try:
            spec = importlib.util.spec_from_file_location(module_name, candidate)
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module
            spec.loader.exec_module(module)
            app_obj = next(
                (obj for obj in vars(module).values() if isinstance(obj, FastAPI)),
                None,
            )
            if app_obj is not None:
                entry = os.path.relpath(candidate, repo_abs).replace("\\", "/")
                models = _collect_repo_models(module, repo_abs)
                return extract_routes_to_facts(
                    app_obj,
                    output_file=output_file,
                    models=models,
                    entry=entry,
                )
        except Exception as exc:
            print(f"Warning: failed to load target from {candidate}: {exc}")
            continue
        finally:
            for mod_key in list(sys.modules.keys()):
                if mod_key not in saved_modules:
                    mod_obj = sys.modules.get(mod_key)
                    mod_file = _safe_getsourcefile(mod_obj) if mod_obj is not None else None
                    if (
                        mod_key == module_name
                        or mod_key == top_pkg
                        or mod_key.startswith(f"{top_pkg}.")
                        or (mod_file and os.path.abspath(mod_file).startswith(repo_abs))
                    ):
                        sys.modules.pop(mod_key, None)
            for mod_key, old_mod in saved_modules.items():
                if sys.modules.get(mod_key) is not old_mod:
                    sys.modules[mod_key] = old_mod
            for mod_key, old_dict in saved_attrs.items():
                mod_obj = sys.modules.get(mod_key)
                if mod_obj is not None and hasattr(mod_obj, "__dict__"):
                    mod_obj.__dict__.clear()
                    mod_obj.__dict__.update(old_dict)
            for path_entry in added_paths:
                if path_entry in sys.path:
                    sys.path.remove(path_entry)

    print("Warning: no FastAPI target found in repository, falling back to built-in mock target")
    mock_app, mock_models, mock_entry = build_mock_target()
    return extract_routes_to_facts(
        mock_app,
        output_file=output_file,
        models=mock_models,
        entry=mock_entry,
    )


if __name__ == "__main__":
    extract_from_repo(".")
