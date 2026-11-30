"""A B2B invoicing API: invoices belong to a COMPANY, not to one person.

Every sign-up creates its own company (a Client). Colleagues of one company may see and
manage its invoices; users of another company must not. The code alone cannot tell which
of the two an app wants (an invoice only has `client_id`), so Snitch looks at its two test
users' invoices while it scans: different companies -> another company is "other".

  1. GET    /invoices/{invoice_id}   forgets the company check: any company reads any
                                     company's invoice.
  2. DELETE /invoices/{invoice_id}   forgets it too: any company deletes any company's invoice.

Done right (controls): PUT /invoices/{invoice_id} checks the company, and GET /invoices
lists only your own company's invoices.

Run with FIXED=1 and both holes are closed: Snitch should then find 0 breaches.
Run with ONE_COMPANY=1 and every sign-up joins the same company: the two test users are
colleagues, who may read each other's invoices, so Snitch must not turn that red.
"""

import os
import secrets
import threading

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="B2B invoicing API")


class Client(BaseModel):
    """A customer company of the invoicing service (not a person: no email, no password)."""

    id: int
    name: str
    vat: str


class Invoice(BaseModel):
    id: int
    client_id: int
    number: str
    note: str


class Account(BaseModel):
    id: int
    email: str
    role: str
    client_id: int | None


CLIENTS: dict[int, Client] = {}
ACCOUNTS: dict[int, Account] = {}
PASSWORDS: dict[int, str] = {}
INVOICES: dict[int, Invoice] = {}
SESSIONS: dict[str, int] = {}
_next: dict[str, int] = {}
_lock = threading.RLock()

SUPPORT_EMAIL = "support@b2b.local"
SUPPORT_PASSWORD = "support-b2b-pass"  # demo only, never reuse anywhere real


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def is_fixed() -> bool:
    """True when FIXED=1: both holes are closed."""
    return _flag("FIXED")


def one_company() -> bool:
    """True when ONE_COMPANY=1: every sign-up joins the same company (colleagues)."""
    return _flag("ONE_COMPANY")


def reset_state() -> None:
    """Empty the service (tests use this); only the support account is kept."""
    with _lock:
        for table in (CLIENTS, ACCOUNTS, PASSWORDS, INVOICES, SESSIONS, _next):
            table.clear()
        _add_account(SUPPORT_EMAIL, SUPPORT_PASSWORD, role="admin", client_id=None)


def _new_id(kind: str) -> int:
    with _lock:
        _next[kind] = _next.get(kind, 0) + 1
        return _next[kind]


def _new_client(name: str) -> Client:
    client = Client(id=_new_id("client"), name=name, vat=f"EU{secrets.randbelow(10**9):09d}")
    CLIENTS[client.id] = client
    return client


def _add_account(email: str, password: str, role: str = "user", client_id: int | None = None) -> Account:
    account = Account(id=_new_id("account"), email=email, role=role, client_id=client_id)
    ACCOUNTS[account.id] = account
    PASSWORDS[account.id] = password
    return account


reset_state()


class Credentials(BaseModel):
    email: str
    password: str


class InvoiceIn(BaseModel):
    number: str
    note: str = ""


def current_account(authorization: str | None = Header(default=None)) -> Account:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Log in first")
    account_id = SESSIONS.get(authorization.removeprefix("Bearer ").strip())
    if account_id not in ACCOUNTS:
        raise HTTPException(status_code=401, detail="Log in first")
    return ACCOUNTS[account_id]


def _same_company(invoice: Invoice, me: Account) -> bool:
    return me.role == "admin" or invoice.client_id == me.client_id


@app.post("/signup")
def signup(body: Credentials) -> Account:
    with _lock:
        if any(a.email == body.email for a in ACCOUNTS.values()):
            raise HTTPException(status_code=409, detail="Email taken")
        if one_company():
            company = next(iter(CLIENTS.values()), None) or _new_client("Acme Ltd")
        else:
            company = _new_client(f"Company of {body.email}")
        return _add_account(body.email, body.password, client_id=company.id)


@app.post("/login")
def login(body: Credentials) -> dict[str, str]:
    for account in ACCOUNTS.values():
        if account.email == body.email and PASSWORDS[account.id] == body.password:
            token = secrets.token_urlsafe(16)
            SESSIONS[token] = account.id
            return {"access_token": token}
    raise HTTPException(status_code=401, detail="Wrong email or password")


@app.post("/invoices")
def create_invoice(body: InvoiceIn, me: Account = Depends(current_account)) -> Invoice:
    if me.client_id is None:
        raise HTTPException(status_code=400, detail="Support staff have no company")
    invoice = Invoice(id=_new_id("invoice"), client_id=me.client_id, number=body.number, note=body.note)
    INVOICES[invoice.id] = invoice
    return invoice


@app.get("/invoices")
def list_invoices(me: Account = Depends(current_account)) -> list[Invoice]:
    # done right: only your own company's invoices (support sees all)
    return [i for i in INVOICES.values() if _same_company(i, me)]


@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: int, me: Account = Depends(current_account)) -> Invoice:
    invoice = INVOICES.get(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="No such invoice")
    # hole 1: never compares invoice.client_id with the caller's company (unless FIXED)
    if is_fixed() and not _same_company(invoice, me):
        raise HTTPException(status_code=403, detail="Not your company's invoice")
    return invoice


@app.put("/invoices/{invoice_id}")
def update_invoice(invoice_id: int, body: InvoiceIn, me: Account = Depends(current_account)) -> Invoice:
    invoice = INVOICES.get(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="No such invoice")
    # done right: the company check is here
    if not _same_company(invoice, me):
        raise HTTPException(status_code=403, detail="Not your company's invoice")
    invoice.number, invoice.note = body.number, body.note
    return invoice


@app.delete("/invoices/{invoice_id}")
def delete_invoice(invoice_id: int, me: Account = Depends(current_account)) -> dict[str, int]:
    invoice = INVOICES.get(invoice_id)
    if invoice is None:
        raise HTTPException(status_code=404, detail="No such invoice")
    # hole 2: anyone may delete any company's invoice (unless FIXED)
    if is_fixed() and not _same_company(invoice, me):
        raise HTTPException(status_code=403, detail="Not your company's invoice")
    del INVOICES[invoice.id]
    return {"deleted": invoice.id}
