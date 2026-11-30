"""Provisioner: creates the test users and planted secrets that the engine needs.

Everything goes through the target app's own HTTP endpoints (signup, login, create),
so no account is made by hand and nothing touches the app's database directly.

    with httpx.Client(base_url="http://127.0.0.1:8000") as client:
        session = provision(client)
        session.tokens            # {"owner": "...", "other": "..."} (+ "admin" if given)
        session.headers("other")  # {"Authorization": "Bearer ..."}
        session.objects["Invoice"].secret   # "MARKER-1a2b3c", only the owner should see it
        session.seeds             # one planted object per user
        write_seed_json(session, "output/seed.json")  # [{object, id, owner, secret}, ...]

Write cells (PUT/PATCH/DELETE/POST) change state: a BFLA test can make "other" an admin,
and a DELETE removes the planted invoice. So each write cell gets its own throw-away
attacker and its own fresh object (fresh_user, plant_invoice), and write cells run last
(write_cells_last). Read cells keep using the shared owner/other users.

Tokens and passwords live only in memory. Never write them to facts/results/seed files.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

import httpx

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
TOKEN_KEYS = ("token", "access_token")
EMAIL_DOMAIN = "snitch.test"
# Fields that name the person an object belongs to (owner_id, customer_id, patient_id, ...).
PERSON_ID_FIELDS = (
    "owner_id", "user_id", "author_id", "creator_id", "created_by",
    "customer_id", "patient_id", "member_id", "client_id", "account_id",
    "buyer_id", "person_id", "profile_id",
)
_ID_OR_OWNER_FIELDS = {
    *PERSON_ID_FIELDS,
    "id",
    "owner_id",
    "user_id",
    "tenant_id",
    "author_id",
    "creator_id",
    "created_by",
}
_NUMERIC_FIELD_HINTS = ("amount", "price", "count", "total")
_AUTH_ROUTES = {"/signup", "/login"}
_TOKEN_ROLE_ALIASES = {
    "usera": "owner",
    "user_a": "owner",
    "owner": "owner",
    "userb": "other",
    "user_b": "other",
    "other": "other",
    "admin": "admin",
}


class ProvisionError(RuntimeError):
    """The target app did not let us create or log in a test user, or plant an object."""


class TokenRejected(ProvisionError):
    """The app answered 401 to a request made with a test user's token."""


@dataclass
class Account:
    role: str
    email: str
    password: str = field(repr=False)
    token: str = field(repr=False)
    user_id: ObjectId | None = None

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


@dataclass
class PlantedObject:
    object: str
    id: ObjectId  # a number or a string (UUID), exactly as the app gave it
    owner_role: str
    secret: str
    create_route: str | None = None  # how it was made, so a repro script can make its own
    create_body: dict[str, Any] | None = None
    # The app's answer when it was made: what the object looked like before any write
    # test touched it (used to prove that a write changed a field the GET never shows).
    create_reply: dict[str, Any] | None = field(default=None, repr=False)


@dataclass
class Session:
    run_id: str
    accounts: dict[str, Account] = field(default_factory=dict)
    objects: dict[str, PlantedObject] = field(default_factory=dict)  # the owner's object, per type
    seeds: list[PlantedObject] = field(default_factory=list)  # one planted object per user
    injected_tokens: bool = False

    @property
    def tokens(self) -> dict[str, str]:
        """{role: token} for every logged-in role. "anon" never has a token."""
        return {role: acc.token for role, acc in self.accounts.items()}

    def has_role(self, role: str) -> bool:
        """True if this run can act as `role`. "anon" always works; "admin" only if it was logged in.

        The engine should mark a cell UNKNOWN (not SAFE) when the role is missing.
        """
        return role == "anon" or role in self.accounts

    def headers(self, role: str) -> dict[str, str]:
        """Auth headers for a role; empty for "anon". Raises ProvisionError for a missing role."""
        if role == "anon":
            return {}
        if role not in self.accounts:
            raise ProvisionError(f"no '{role}' account in this run (for admin, pass admin credentials)")
        return self.accounts[role].headers


# --- small helpers ------------------------------------------------------------
def new_run_id() -> str:
    return secrets.token_hex(4)


def new_marker() -> str:
    """A unique secret we plant and later search for in responses: MARKER- + 6 hex chars."""
    return f"MARKER-{uuid.uuid4().hex[:6]}"


def new_probe() -> str:
    """A unique word a write test puts into an object, to check later that it changed."""
    return f"PROBE-{uuid.uuid4().hex[:6]}"


ObjectId = int | str
_ID_TEXT = re.compile(r"^[A-Za-z0-9_.:~-]{1,200}$")  # 42, a UUID, a slug, "inv_9f2c"; nothing path-breaking


def object_id_from(value: Any) -> ObjectId | None:
    """An object id as the app gave it: a number, or a string like a UUID. None if unusable.

    Kept in its own type, so it goes back into paths and comparisons exactly as the app sent it.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and _ID_TEXT.match(value.strip()):
        return value.strip()
    return None


def same_id(a: Any, b: Any) -> bool:
    """42 and "42" are the same id (apps are not always consistent about it)."""
    return a is not None and b is not None and str(a) == str(b)


def _fail(what: str, response: httpx.Response) -> ProvisionError:
    body = response.text[:200]
    return ProvisionError(f"{what} failed: HTTP {response.status_code} {body}")


def _json(response: httpx.Response, what: str) -> Any:
    """Parse a JSON reply, or raise ProvisionError (never a bare ValueError)."""
    try:
        return response.json()
    except ValueError as exc:
        raise ProvisionError(f"{what}: reply is not JSON ({response.text[:100]!r})") from exc


def _read_token(data: Any) -> str | None:
    if isinstance(data, dict):
        for key in TOKEN_KEYS:
            value = data.get(key)
            if isinstance(value, str) and value:
                return value
    return None


# --- accounts -----------------------------------------------------------------
def login(client: httpx.Client, email: str, password: str, role: str) -> Account:
    """Log in an existing account (for example the app's admin) and capture its token."""
    response = client.post("/login", json={"email": email, "password": password})
    if response.status_code != 200:
        raise _fail(f"login as {role}", response)
    token = _read_token(_json(response, f"login as {role}"))
    if token is None:
        raise ProvisionError(f"login as {role}: no token in reply")
    return Account(role=role, email=email, password=password, token=token)


def _strip_bearer_prefix(token: str) -> str:
    cleaned = token.strip()
    if cleaned.lower().startswith("bearer "):
        cleaned = cleaned[7:].strip()
    return cleaned


def parse_tokens(raw_tokens: dict[str, str] | Iterable[str] | str) -> dict[str, str]:
    """Parse injected role tokens from CLI pairs (e.g. userA=xxx userB=yyy) or a dict."""
    parsed: dict[str, str] = {}

    if isinstance(raw_tokens, dict):
        items = list(raw_tokens.items())
    else:
        raw_parts = (
            re.split(r"[\s,]+", raw_tokens.strip())
            if isinstance(raw_tokens, str)
            else [part for item in raw_tokens for part in str(item).split(",")]
        )
        items = []
        for entry in raw_parts:
            text = entry.strip()
            if not text:
                continue
            if "=" not in text:
                raise ProvisionError(
                    f"invalid token entry {text!r}: expected ROLE=TOKEN (e.g. userA=xxx userB=yyy)"
                )
            raw_role, raw_val = text.split("=", 1)
            items.append((raw_role, raw_val))

    for raw_role, raw_val in items:
        role_key = _TOKEN_ROLE_ALIASES.get(str(raw_role).strip().lower())
        if role_key is None:
            raise ProvisionError(
                f"unknown token role {raw_role!r}: expected userA/owner, userB/other, or admin"
            )
        token_val = _strip_bearer_prefix(str(raw_val))
        if not token_val:
            raise ProvisionError(f"empty token for role {raw_role!r}")
        parsed[role_key] = token_val

    if "owner" not in parsed or "other" not in parsed:
        raise ProvisionError(
            "provide both userA (owner) and userB (other) tokens, e.g. --tokens userA=xxx userB=yyy"
        )
    if parsed["owner"] == parsed["other"]:
        raise ProvisionError(
            "userA and userB have the same token: give two different users, "
            "or every 'other' cell would be the owner reading their own data"
        )
    return parsed


def load_tokens_file(path: str | os.PathLike[str]) -> dict[str, str]:
    """Load role tokens from a JSON object file or a KEY=VALUE text file (# comments allowed)."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
    except OSError as exc:
        raise ProvisionError(f"could not read tokens file {path}: {exc}") from exc

    stripped = content.strip()
    if not stripped:
        raise ProvisionError(f"tokens file is empty: {path}")

    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ProvisionError(f"invalid JSON in tokens file {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ProvisionError(f"tokens file {path} must contain a JSON object")
        return parse_tokens(data)

    entries: list[str] = []
    for raw_line in stripped.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            val = val.strip().strip('"').strip("'")
            entries.append(f"{key.strip()}={val}")
        else:
            entries.append(line)
    return parse_tokens(entries)


def resolve_tokens(
    tokens: dict[str, str] | Iterable[str] | str | None = None,
    tokens_file: str | os.PathLike[str] | None = None,
) -> dict[str, str] | None:
    """Resolve injected tokens from explicit args, --tokens-file, or SNITCH_TOKENS env var."""
    if tokens is not None:
        return parse_tokens(tokens)
    if tokens_file is not None:
        return load_tokens_file(tokens_file)
    env_tokens = os.environ.get("SNITCH_TOKENS", "").strip()
    if env_tokens:
        return parse_tokens(env_tokens)
    return None


def signup_and_login(client: httpx.Client, role: str, run_id: str, label: str | None = None) -> Account:
    """Create a brand-new user through POST /signup, then POST /login, and return it with its token."""
    email = f"snitch-{run_id}-{label or role}@{EMAIL_DOMAIN}"
    password = secrets.token_urlsafe(12)

    response = client.post("/signup", json={"email": email, "password": password})
    if response.status_code not in (200, 201):
        raise _fail(f"signup for {role}", response)
    # The user id is nice to have (BFLA cells target it), so a reply without it is not fatal.
    try:
        user_id = object_id_from(response.json().get("id"))
    except (ValueError, AttributeError):
        user_id = None

    account = login(client, email, password, role)
    account.user_id = user_id
    return account


def _coerce_facts(facts: dict[str, Any] | str | os.PathLike[str] | None) -> dict[str, Any] | None:
    """Load facts.json from a path or return an in-memory facts dict."""
    if facts is None:
        return None
    if isinstance(facts, (str, os.PathLike)):
        with open(facts, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    return facts if isinstance(facts, dict) else None


def _create_routes_from_facts(facts: dict[str, Any] | None) -> list[tuple[str, str]]:
    """Return [(object_name, post_route), ...] for creatable non-User objects in facts.json.

    Only routes that are really in facts.json: nothing is guessed. Without facts at all
    (`python -m provisioner` against the demo app) it plants the demo app's invoice.
    """
    if facts is None:
        return [("Invoice", "/invoices")]

    targets: list[tuple[str, str]] = []
    seen_targets: set[tuple[str, str]] = set()

    for route_entry in facts.get("routes") or []:
        if not isinstance(route_entry, dict):
            continue
        obj_name = route_entry.get("object")
        route_path = str(route_entry.get("route") or "")
        method = str(route_entry.get("method", "")).upper()
        path_params = route_entry.get("path_params") or []
        if (
            not obj_name
            or obj_name == "User"
            or method != "POST"
            or path_params
            or "{" in route_path
            or route_path.rstrip("/") in _AUTH_ROUTES
        ):
            continue
        key = (str(obj_name), route_path)
        if key not in seen_targets:
            seen_targets.add(key)
            targets.append(key)
    return targets


def _build_seed_payload(
    object_name: str,
    route: str,
    secret: str,
    facts: dict[str, Any] | None = None,
    amount: float = 100.0,
) -> dict[str, Any]:
    """Build a JSON creation body for planting `object_name` with `secret` from facts.json."""
    models_by_name = {
        m["name"]: m
        for m in ((facts or {}).get("models") or [])
        if isinstance(m, dict) and m.get("name")
    }

    target_model = None
    for route_entry in (facts or {}).get("routes") or []:
        if (
            isinstance(route_entry, dict)
            and route_entry.get("route") == route
            and str(route_entry.get("method", "")).upper() == "POST"
        ):
            req_model = route_entry.get("request_model")
            if req_model and req_model in models_by_name:
                target_model = models_by_name[req_model]
                break

    if target_model is None and object_name in models_by_name:
        target_model = models_by_name[object_name]

    if target_model is not None:
        payload: dict[str, Any] = {}
        for field_name in target_model.get("fields") or []:
            name = str(field_name)
            if name in _ID_OR_OWNER_FIELDS:
                continue
            if any(hint in name.lower() for hint in _NUMERIC_FIELD_HINTS):
                payload[name] = amount
            else:
                payload[name] = secret
        if payload:
            return payload

    if object_name == "Invoice":
        return {"amount": amount, "note": secret}
    return {"note": secret}


_TEXT = "snitch-probe"
# What to put in a field, by the error type FastAPI / Pydantic gives (v2 names, then v1 names).
_TYPE_FIXES: dict[str, Any] = {
    "int_parsing": int, "int_type": int, "int_from_float": int,
    "float_parsing": float, "float_type": float, "decimal_parsing": float, "decimal_type": float,
    "bool_parsing": True, "bool_type": True,
    "list_type": [], "set_type": [], "tuple_type": [], "dict_type": {}, "model_type": {}, "model_attributes_type": {},
    "string_type": _TEXT, "missing": _TEXT,
    "type_error.integer": int, "type_error.float": float, "type_error.decimal": float,
    "type_error.bool": True, "type_error.list": [], "type_error.set": [], "type_error.tuple": [],
    "type_error.dict": {}, "type_error.str": _TEXT, "value_error.missing": _TEXT,
    "value_error.number.not_a_float": float,
}
_CHOICE_TYPES = {"enum", "literal_error", "type_error.enum", "value_error.const"}
_MAX_FIX_ROUNDS = 3  # nested fields can need a few answers: {} first, then the field inside


def _allowed_choice(error: dict[str, Any]) -> Any:
    """First allowed value from an enum / Literal error, e.g. ctx.expected "'bug' or 'idea'" -> 'bug'."""
    ctx = error.get("ctx") or {}
    for key in ("enum_values", "permitted"):  # Pydantic v1 gives a list
        if isinstance(ctx.get(key), list) and ctx[key]:
            return ctx[key][0]
    quoted = re.findall(r"'([^']*)'", str(ctx.get("expected", "")))
    if quoted:
        return quoted[0]
    numbers = re.findall(r"-?\d+(?:\.\d+)?", str(ctx.get("expected", "")))
    return json.loads(numbers[0]) if numbers else None


def _value_for(error: dict[str, Any], amount: float, text: str = _TEXT) -> Any:
    kind = str(error.get("type"))
    if kind in _CHOICE_TYPES:
        return _allowed_choice(error)
    value = _TYPE_FIXES.get(kind)
    if value == _TEXT:
        return text
    if value is int:
        return int(amount)
    if value is float:
        return float(amount)
    if isinstance(value, (list, dict)):
        return type(value)()  # a fresh empty one
    return value


def fix_types_from_422(
    body: dict[str, Any] | None, reply: str, amount: float = 100.0, text: str = _TEXT
) -> dict[str, Any] | None:
    """Use FastAPI's 422 answer to put the right kind of value in the fields that need it.

    We only know field names, not types, so the planted secret first goes into every
    field. FastAPI then says what is wrong, e.g. {"loc": ["body", "salary"], "type": "int_parsing"}
    or {"loc": ["body", "kind"], "type": "enum", "ctx": {"expected": "'bug' or 'idea'"}}.
    Fields inside fields work too (loc ["body", "address", "zip"]), and missing ones are added.
    Text fields get `text`: pass the planted secret, so it still lands somewhere even when the
    only text field is inside a nested object.
    Returns the corrected body, or None if the answer gives nothing to fix.
    """
    if body is None:
        return None
    try:
        errors = json.loads(reply).get("detail")
    except (ValueError, AttributeError):
        return None
    if not isinstance(errors, list):
        return None
    fixed = json.loads(json.dumps(body))  # a deep copy
    changed = False
    for error in errors:
        if not isinstance(error, dict):
            continue
        loc = list(error.get("loc") or [])
        if len(loc) < 2 or loc[0] != "body" or not all(isinstance(part, str) for part in loc[1:]):
            continue
        value = _value_for(error, amount, text)
        if value is None:
            continue
        holder = fixed
        for part in loc[1:-1]:  # walk into nested objects, making them if needed
            if not isinstance(holder.get(part), dict):
                holder[part] = {}
            holder = holder[part]
        if holder.get(loc[-1]) != value:
            holder[loc[-1]] = value
            changed = True
    return fixed if changed else None


def send_fixing_types(
    send_body: Callable[[dict[str, Any] | None], Any],
    status_and_text: Callable[[Any], tuple[int | None, str]],
    body: dict[str, Any] | None,
    amount: float = 100.0,
    text: str = _TEXT,
) -> tuple[Any, dict[str, Any] | None]:
    """Send body; while the app answers 422 with fixable fields, fix them and send again.

    Returns (last reply, the body that was sent last). At most _MAX_FIX_ROUNDS resends.
    """
    reply = send_body(body)
    for _ in range(_MAX_FIX_ROUNDS):
        status, reply_text = status_and_text(reply)
        if status != 422:
            break
        fixed = fix_types_from_422(body, reply_text, amount, text)
        if fixed is None:
            break
        body = fixed
        reply = send_body(body)
    return reply, body


# --- planted objects -------------------------------------------------------------
def plant_object(
    client: httpx.Client,
    owner: Account,
    object_name: str = "Invoice",
    route: str = "/invoices",
    payload: dict[str, Any] | None = None,
    facts: dict[str, Any] | str | os.PathLike[str] | None = None,
    amount: float = 100.0,
) -> PlantedObject:
    """Create an object of `object_name` via `POST route` as `owner` with a unique MARKER."""
    facts_dict = _coerce_facts(facts)
    secret = new_marker()
    if payload is not None:
        body = dict(payload)
        for val in body.values():
            if isinstance(val, str) and "MARKER-" in val:
                secret = val
                break
    else:
        body = _build_seed_payload(object_name, route, secret, facts=facts_dict, amount=amount)

    label = f"creating the planted {object_name.lower()}"
    if payload is None:
        # We guessed the body: if the app says some fields have the wrong type, fix and resend.
        response, body = send_fixing_types(
            lambda b: client.post(route, json=b, headers=owner.headers),
            lambda r: (r.status_code, r.text),
            body,
            amount,
            text=secret,
        )
    else:
        response = client.post(route, json=body, headers=owner.headers)
    if response.status_code == 401:
        raise TokenRejected(f"{label} failed: HTTP 401 {response.text[:200]}")
    if response.status_code not in (200, 201):
        raise _fail(label, response)
    data = _json(response, label)
    if secret not in response.text:
        raise ProvisionError(
            f"the planted {object_name.lower()} does not echo its secret; cannot verify planting"
        )
    object_id = object_id_from(data.get("id")) if isinstance(data, dict) else None
    if object_id is None:
        raise ProvisionError(f"{label}: reply has no usable 'id' (a number or a string like a UUID)")
    if owner.user_id is None and isinstance(data, dict):
        for field_name in PERSON_ID_FIELDS:
            raw_uid = object_id_from(data.get(field_name))
            if raw_uid is not None:
                owner.user_id = raw_uid
                break
    return PlantedObject(
        object=object_name, id=object_id, owner_role=owner.role, secret=secret,
        create_route=route, create_body=body,
        create_reply=data if isinstance(data, dict) else None,
    )


def plant_invoice(client: httpx.Client, owner: Account, amount: float = 100.0) -> PlantedObject:
    """Create an invoice as `owner` with a unique MARKER in its note."""
    return plant_object(client, owner, object_name="Invoice", route="/invoices", amount=amount)


# --- main entry points ----------------------------------------------------------
def provision(
    client: httpx.Client,
    admin_email: str | None = None,
    admin_password: str | None = None,
    run_id: str | None = None,
    facts: dict[str, Any] | str | os.PathLike[str] | None = None,
    tokens: dict[str, str] | Iterable[str] | str | None = None,
    tokens_file: str | os.PathLike[str] | None = None,
) -> Session:
    """Create userA ("owner") and userB ("other") (or use injected tokens skipping signup/login),
    optionally log in the admin, and plant one object per user per creatable resource in `facts`.

    Every auto-provisioned run uses new e-mail addresses, so scanning the same app twice
    never hits "email already registered".
    """
    if bool(admin_email) != bool(admin_password):
        raise ProvisionError("give both admin_email and admin_password, or neither")

    parsed_tokens = resolve_tokens(tokens=tokens, tokens_file=tokens_file)
    if parsed_tokens is not None:
        session = Session(run_id=run_id or new_run_id(), injected_tokens=True)
        session.accounts["owner"] = Account(
            role="owner",
            email=f"injected-owner-{session.run_id}@{EMAIL_DOMAIN}",
            password="",
            token=parsed_tokens["owner"],
        )
        session.accounts["other"] = Account(
            role="other",
            email=f"injected-other-{session.run_id}@{EMAIL_DOMAIN}",
            password="",
            token=parsed_tokens["other"],
        )
        if "admin" in parsed_tokens:
            session.accounts["admin"] = Account(
                role="admin",
                email=f"injected-admin-{session.run_id}@{EMAIL_DOMAIN}",
                password="",
                token=parsed_tokens["admin"],
            )
        elif admin_email and admin_password:
            session.accounts["admin"] = login(client, admin_email, admin_password, "admin")
    else:
        session = Session(run_id=run_id or new_run_id())
        session.accounts["owner"] = signup_and_login(client, "owner", session.run_id, label="userA")
        session.accounts["other"] = signup_and_login(client, "other", session.run_id, label="userB")
        if admin_email and admin_password:
            session.accounts["admin"] = login(client, admin_email, admin_password, "admin")

    facts_dict = _coerce_facts(facts)
    for obj_name, create_route in _create_routes_from_facts(facts_dict):
        if obj_name in session.objects:
            continue
        planting_as = "userA"
        try:
            owner_seed = plant_object(
                client,
                session.accounts["owner"],
                object_name=obj_name,
                route=create_route,
                facts=facts_dict,
            )
            planting_as = "userB"
            other_seed = plant_object(
                client,
                session.accounts["other"],
                object_name=obj_name,
                route=create_route,
                facts=facts_dict,
            )
        except TokenRejected as exc:
            if session.injected_tokens:
                # A wrong or expired token would only give grey cells: stop and say so
                # instead of scanning with it. (Raised here, it is not caught below.)
                raise ProvisionError(
                    f"the {planting_as} token was not accepted: the app answered 401 when it "
                    f"was used to create a new {obj_name} (POST {create_route}). Check --tokens / "
                    "--tokens-file / SNITCH_TOKENS (wrong or expired token?)"
                ) from exc
            if facts_dict is None:
                raise
            print(
                f"Warning: skipping provisioning for {obj_name} ({create_route}): {exc}",
                file=sys.stderr,
            )
            continue
        except ProvisionError as exc:
            if facts_dict is None:
                raise
            print(
                f"Warning: skipping provisioning for {obj_name} ({create_route}): {exc}",
                file=sys.stderr,
            )
            continue
        session.seeds.extend((owner_seed, other_seed))
        # The matrix's "owner" object: what "other" must NOT be able to read or delete.
        session.objects[obj_name] = owner_seed

    if len({seed.secret for seed in session.seeds}) != len(session.seeds):
        raise ProvisionError("two planted secrets are equal; run again")

    owner_id = session.accounts["owner"].user_id
    other_id = session.accounts["other"].user_id
    if same_id(owner_id, other_id):
        # Two tokens of ONE account (e.g. two logins of the same user): "other" would read
        # "the owner's" object, which is its own, and every such cell would be a false red.
        raise ProvisionError(
            f"userA and userB are the same account: the app says both own their objects as "
            f"user id {owner_id}. Give tokens of two different users"
        )

    return session


def seed_map(session: Session) -> list[dict[str, Any]]:
    """[{object, id, owner, secret}, ...]: which user owns which planted object and secret.

    No tokens or passwords here, so it is safe to save.
    """
    return [
        {
            "object": seed.object,
            "id": seed.id,
            "owner": seed.owner_role,
            "secret": seed.secret,
        }
        for seed in session.seeds
    ]


def write_seed_json(session: Session, path: str = "output/seed.json") -> list[dict[str, Any]]:
    """Save seed_map(session) as JSON (output/ is git-ignored)."""
    data = seed_map(session)
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)
    return data


def fresh_user(client: httpx.Client, session: Session, role: str = "other") -> Account:
    """A throw-away user for ONE write cell, so its side effects (e.g. becoming admin) don't leak."""
    label = f"{role}-{secrets.token_hex(3)}"
    return signup_and_login(client, role, session.run_id, label=label)


def is_write_cell(cell: dict[str, Any]) -> bool:
    return str(cell.get("method", "")).upper() in WRITE_METHODS


def write_cells_last(cells: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reads first, writes last, keeping the original order inside each group."""
    cells = list(cells)
    return [c for c in cells if not is_write_cell(c)] + [c for c in cells if is_write_cell(c)]


def masked(token: str) -> str:
    """Show only the start of a token, for logs."""
    return f"{token[:4]}…" if token else ""
