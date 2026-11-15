"""Provisioner: creates the test users and planted secrets that the engine needs.

Everything goes through the target app's own HTTP endpoints (signup, login, create),
so no account is made by hand and nothing touches the app's database directly.

    with httpx.Client(base_url="http://127.0.0.1:8000") as client:
        session = provision(client)
        session.tokens            # {"owner": "...", "other": "..."} (+ "admin" if given)
        session.headers("other")  # {"Authorization": "Bearer ..."}
        session.objects["Invoice"].secret   # "MARKER-1a2b3c", only the owner should see it
        session.seeds             # one planted invoice per user (owner AND other)
        write_seed_json(session, "output/seed.json")  # [{invoice_id, owner, secret}, ...]

Write cells (PUT/PATCH/DELETE/POST) change state: a BFLA test can make "other" an admin,
and a DELETE removes the planted invoice. So each write cell gets its own throw-away
attacker and its own fresh object (fresh_user, plant_invoice), and write cells run last
(write_cells_last). Read cells keep using the shared owner/other users.

Tokens and passwords live only in memory. Never write them to facts/results/seed files.
"""

from __future__ import annotations

import json
import os
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable

import httpx

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
TOKEN_KEYS = ("token", "access_token")
EMAIL_DOMAIN = "snitch.test"


class ProvisionError(RuntimeError):
    """The target app did not let us create or log in a test user, or plant an object."""


@dataclass
class Account:
    role: str
    email: str
    password: str = field(repr=False)
    token: str = field(repr=False)
    user_id: int | None = None

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


@dataclass
class PlantedObject:
    object: str
    id: int
    owner_role: str
    secret: str


@dataclass
class Session:
    run_id: str
    accounts: dict[str, Account] = field(default_factory=dict)
    objects: dict[str, PlantedObject] = field(default_factory=dict)  # the owner's object, per type
    seeds: list[PlantedObject] = field(default_factory=list)  # one planted object per user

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


def signup_and_login(client: httpx.Client, role: str, run_id: str, label: str | None = None) -> Account:
    """Create a brand-new user through POST /signup, then POST /login, and return it with its token."""
    email = f"snitch-{run_id}-{label or role}@{EMAIL_DOMAIN}"
    password = secrets.token_urlsafe(12)

    response = client.post("/signup", json={"email": email, "password": password})
    if response.status_code not in (200, 201):
        raise _fail(f"signup for {role}", response)
    # The user id is nice to have (BFLA cells target it), so a reply without it is not fatal.
    try:
        user_id = int(response.json()["id"])
    except (ValueError, KeyError, TypeError):
        user_id = None

    account = login(client, email, password, role)
    account.user_id = user_id
    return account


# --- planted objects -------------------------------------------------------------
def plant_invoice(client: httpx.Client, owner: Account, amount: float = 100.0) -> PlantedObject:
    """Create an invoice as `owner` with a unique MARKER in its note."""
    secret = new_marker()
    response = client.post("/invoices", json={"amount": amount, "note": secret}, headers=owner.headers)
    if response.status_code not in (200, 201):
        raise _fail("creating the planted invoice", response)
    data = _json(response, "creating the planted invoice")
    if secret not in response.text:
        raise ProvisionError("the planted invoice does not echo its secret; cannot verify planting")
    try:
        invoice_id = int(data["id"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ProvisionError("creating the planted invoice: reply has no usable 'id'") from exc
    return PlantedObject(object="Invoice", id=invoice_id, owner_role=owner.role, secret=secret)


# --- main entry points ----------------------------------------------------------
def provision(
    client: httpx.Client,
    admin_email: str | None = None,
    admin_password: str | None = None,
    run_id: str | None = None,
) -> Session:
    """Create userA ("owner") and userB ("other"), optionally log in the admin,
    and plant one invoice per user, each with its own MARKER.

    Every run uses new e-mail addresses, so scanning the same app twice never hits
    "email already registered".
    """
    if bool(admin_email) != bool(admin_password):
        raise ProvisionError("give both admin_email and admin_password, or neither")

    session = Session(run_id=run_id or new_run_id())
    session.accounts["owner"] = signup_and_login(client, "owner", session.run_id, label="userA")
    session.accounts["other"] = signup_and_login(client, "other", session.run_id, label="userB")
    if admin_email and admin_password:
        session.accounts["admin"] = login(client, admin_email, admin_password, "admin")

    for role in ("owner", "other"):
        session.seeds.append(plant_invoice(client, session.accounts[role]))
    if len({seed.secret for seed in session.seeds}) != len(session.seeds):
        raise ProvisionError("two planted secrets are equal; run again")

    # The matrix's "owner" object: what "other" must NOT be able to read or delete.
    session.objects["Invoice"] = session.seeds[0]
    return session


def seed_map(session: Session) -> list[dict[str, Any]]:
    """[{invoice_id, owner, secret}, ...]: which user owns which planted object and secret.

    No tokens or passwords here, so it is safe to save.
    """
    return [
        {"invoice_id": seed.id, "owner": seed.owner_role, "secret": seed.secret}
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
