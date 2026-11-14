import dataclasses
import functools
import inspect
import json
import os
from collections.abc import Sequence
from typing import Annotated, Any, Union, get_args, get_origin

from fastapi import Depends, FastAPI
from fastapi.routing import APIRoute
from pydantic import BaseModel

OWNERSHIP_FIELD_CANDIDATES = ("owner_id", "user_id", "tenant_id")
HTTP_METHOD_ORDER = {"GET": 0, "POST": 1, "PUT": 2, "PATCH": 3, "DELETE": 4}
IGNORED_HTTP_METHODS = {"HEAD", "OPTIONS"}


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

    for param in signature.parameters.values():
        annotation = _unwrap_annotation(param.annotation)
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            return annotation.__name__

    return None


def _callable_name(func: Any) -> str:
    """Return a stable, human-readable name for a dependency callable."""
    while isinstance(func, functools.partial):
        func = func.func
    name = getattr(func, "__name__", None)
    if name:
        return name
    return type(func).__name__


def _extract_guards(route: APIRoute) -> list[str]:
    """Collect unique dependency guard names declared on the route."""
    guards: list[str] = []
    seen: set[str] = set()
    for dep in route.dependant.dependencies:
        if dep.call is None:
            continue
        guard_name = _callable_name(dep.call)
        if guard_name not in seen:
            seen.add(guard_name)
            guards.append(guard_name)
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


def _resolve_entry_path(app: FastAPI, entry: str | None) -> str:
    """Determine the relative entry file path for the target FastAPI application."""
    if entry:
        return entry.replace("\\", "/")

    for route in app.routes:
        if isinstance(route, APIRoute):
            src_file = inspect.getsourcefile(route.endpoint)
            if src_file:
                return _relative_path(src_file)

    return _relative_path(__file__)


def _resolve_source(route: APIRoute, default_entry: str) -> str:
    """Resolve '<file>:<line>' source location for a route endpoint."""
    src_file = inspect.getsourcefile(route.endpoint)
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


if __name__ == "__main__":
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

    extract_routes_to_facts(mock_app, models=[Invoice, User])
