"""Deliberately vulnerable demo app for Snitch.

WARNING: this app is insecure ON PURPOSE. Never deploy it, and only run it on localhost:

    uvicorn target_app.main:app --host 127.0.0.1 --port 8000

Planted holes (what Snitch should find):
    BOLA: GET /invoices/{id} never checks who owns the invoice.
    BFLA: PUT /users/{user_id}/role lets any logged-in user change any role.

Correctly protected (so the matrix also has safe cells):
    DELETE /invoices/{id}: only the owner or an admin may delete.
    GET /admin/users: only admins, enforced by the require_admin guard.
    Every route except /signup and /login needs a logged-in user.

Switches (environment variables, read on every request / reset, so tests can flip them):
    FIXED=1      closes both planted holes (for the "scan, fix, rescan" demo).
    SEED_DEMO=1  adds the story users Anna and Bob, Anna's invoice 1 and Bob's invoice 2
                 (for the pitch demo: Bob changes /invoices/2 to /invoices/1).
                 Off by default, so Snitch starts from a clean app with only the admin.

Data lives in memory and is lost when the app stops.
"""

import hashlib
import os
import secrets
import threading

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Snitch demo target (intentionally vulnerable)")


# --- data models (what the static extractor reads) ----------------------------
# Invoice comes first so the extractor's auto-discovery keeps the same order as MODELS.
class Invoice(BaseModel):
    id: int
    owner_id: int
    amount: float
    note: str


class User(BaseModel):
    id: int
    email: str
    role: str


# Hand this list to the extractor: extract_routes_to_facts(app, models=MODELS).
MODELS = [Invoice, User]


# --- in-memory "database" ---------------------------------------------------
USERS: dict[int, User] = {}
PASSWORD_HASHES: dict[int, str] = {}
INVOICES: dict[int, Invoice] = {}
TOKENS: dict[str, int] = {}
_counters = {"user": 1, "invoice": 1}
# uvicorn runs these routes in several threads at once (Snitch scans in parallel),
# so every change to the dicts above, and every loop over them, takes this lock.
_LOCK = threading.RLock()

VALID_ROLES = ("user", "admin")

# Demo-only credentials. Never reuse these anywhere real.
ADMIN_EMAIL = "admin@demo.local"
ADMIN_PASSWORD = "admin-demo-pass"
DEMO_PASSWORD = "demo-pass"
ANNA_EMAIL = "anna@demo.local"
BOB_EMAIL = "bob@demo.local"


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def is_fixed() -> bool:
    """True when FIXED=1: the planted holes are closed."""
    return _flag("FIXED")


def _hash(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def _create_user(email: str, password: str, role: str = "user") -> User:
    with _LOCK:
        user = User(id=_counters["user"], email=email, role=role)
        USERS[user.id] = user
        PASSWORD_HASHES[user.id] = _hash(password)
        _counters["user"] += 1
        return user


def _create_invoice(owner_id: int, amount: float, note: str) -> Invoice:
    with _LOCK:
        invoice = Invoice(id=_counters["invoice"], owner_id=owner_id, amount=amount, note=note)
        INVOICES[invoice.id] = invoice
        _counters["invoice"] += 1
        return invoice


def reset_state() -> None:
    """Clear all data and re-create the demo admin (and the story users if SEED_DEMO=1)."""
    with _LOCK:
        _reset_state_locked()


def _reset_state_locked() -> None:
    USERS.clear()
    PASSWORD_HASHES.clear()
    INVOICES.clear()
    TOKENS.clear()
    _counters["user"] = 1
    _counters["invoice"] = 1
    _create_user(ADMIN_EMAIL, ADMIN_PASSWORD, role="admin")
    if _flag("SEED_DEMO"):
        anna = _create_user(ANNA_EMAIL, DEMO_PASSWORD)
        bob = _create_user(BOB_EMAIL, DEMO_PASSWORD)
        _create_invoice(anna.id, 4200.0, "Consulting for Q3, EUR 4200 (confidential)")  # invoice 1
        _create_invoice(bob.id, 150.0, "Website hosting, EUR 150")  # invoice 2


reset_state()


# --- request bodies ---------------------------------------------------------
class SignupBody(BaseModel):
    email: str
    password: str


class LoginBody(BaseModel):
    email: str
    password: str


class InvoiceBody(BaseModel):
    amount: float
    note: str = ""


class RoleBody(BaseModel):
    role: str


# --- guards -----------------------------------------------------------------
def get_current_user(authorization: str | None = Header(default=None)) -> User:
    """Return the logged-in user, or answer 401. Expects 'Authorization: Bearer <token>'."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    user_id = TOKENS.get(authorization.removeprefix("Bearer ").strip())
    if user_id is None or user_id not in USERS:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return USERS[user_id]


def require_admin(user: User = Depends(get_current_user)) -> User:
    """Logged-in admin only, otherwise 403."""
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admins only")
    return user


# --- routes -----------------------------------------------------------------
@app.post("/signup")
def signup(body: SignupBody) -> User:
    with _LOCK:
        if any(u.email == body.email for u in USERS.values()):
            raise HTTPException(status_code=409, detail="Email already registered")
        return _create_user(body.email, body.password)


@app.post("/login")
def login(body: LoginBody) -> dict[str, str]:
    with _LOCK:
        for user in USERS.values():
            if user.email == body.email and PASSWORD_HASHES[user.id] == _hash(body.password):
                token = secrets.token_hex(16)
                TOKENS[token] = user.id
                return {"token": token}
    raise HTTPException(status_code=401, detail="Wrong email or password")


@app.post("/invoices")
def create_invoice(body: InvoiceBody, user: User = Depends(get_current_user)) -> Invoice:
    return _create_invoice(user.id, body.amount, body.note)


@app.get("/invoices/{id}")
def read_invoice(id: int, user: User = Depends(get_current_user)) -> Invoice:
    invoice = INVOICES.get(id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Invoice not found")
    # BOLA (planted on purpose): without FIXED there is no owner check.
    if is_fixed() and user.role != "admin" and invoice.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Not allowed")
    return invoice


@app.delete("/invoices/{id}")
def delete_invoice(id: int, user: User = Depends(get_current_user)) -> dict[str, int]:
    invoice = INVOICES.get(id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="Invoice not found")
    # Correct check (kept on purpose, so this cell stays safe).
    if user.role != "admin" and invoice.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Not allowed")
    with _LOCK:
        INVOICES.pop(id, None)
    return {"deleted": id}


@app.put("/users/{user_id}/role")
def update_role(user_id: int, body: RoleBody, user: User = Depends(get_current_user)) -> User:
    # BFLA (planted on purpose): without FIXED there is no admin check.
    if is_fixed() and user.role != "admin":
        raise HTTPException(status_code=403, detail="Admins only")
    target = USERS.get(user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    if body.role not in VALID_ROLES:
        raise HTTPException(status_code=422, detail="Role must be 'user' or 'admin'")
    target.role = body.role
    return target


@app.get("/admin/users")
def list_users(admin: User = Depends(require_admin)) -> list[User]:
    """Done right: the require_admin guard blocks everyone except admins."""
    with _LOCK:
        return list(USERS.values())
