"""A shop API with holes placed where Snitch's built-in rules are (mostly) blind.

The built-in rules only treat routes with "admin" in them as admin-only, and let the owner
do anything with their own object. Holes 2, 4 and 5 hide in those gaps (only the LLM sees
them); the rules catch holes 1 and 3 (customer_id and user_id name the owner).

  1. GET  /orders/{order_id}            owner field is `customer_id`:
                                        any customer can read anyone's order.
  2. PUT  /employees/{employee_id}/salary  a manager-only action with no "admin" in its name:
                                        any logged-in user can change a salary.
  3. GET  /receipts/{receipt_id}        no login needed at all: anyone on the internet can
                                        read a customer's receipt.
  4. POST /refunds/{refund_id}/approve  the customer can approve their own refund
                                        (should be staff only; the refund has user_id).
  5. POST /employees                    a manager-only action without an id in the path:
                                        any logged-in user can hire an employee.

Control (done right): GET /refunds/{refund_id} checks the owner.

Run with FIXED=1 and all five holes are closed: Snitch should then find 0 breaches.
"""

import os
import secrets
import threading

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Shop API")


class Order(BaseModel):
    id: int
    customer_id: int
    items: str
    address: str


class Employee(BaseModel):
    id: int
    name: str
    salary: int


class Receipt(BaseModel):
    id: int
    user_id: int
    total: float
    card_last4: str


class Refund(BaseModel):
    id: int
    user_id: int
    reason: str
    status: str


class Account(BaseModel):
    id: int
    email: str
    role: str


ACCOUNTS: dict[int, Account] = {}
PASSWORDS: dict[int, str] = {}
ORDERS: dict[int, Order] = {}
EMPLOYEES: dict[int, Employee] = {}
RECEIPTS: dict[int, Receipt] = {}
REFUNDS: dict[int, Refund] = {}
SESSIONS: dict[str, int] = {}
_next: dict[str, int] = {}
_lock = threading.RLock()

MANAGER_EMAIL = "manager@shop.local"
MANAGER_PASSWORD = "manager-shop-pass"  # demo only, never reuse anywhere real


def is_fixed() -> bool:
    """True when FIXED=1: the five holes are closed."""
    return os.environ.get("FIXED", "").strip().lower() in ("1", "true", "yes", "on")


def reset_state() -> None:
    """Empty the shop (tests use this); only the manager account is kept."""
    with _lock:
        for table in (ACCOUNTS, PASSWORDS, ORDERS, EMPLOYEES, RECEIPTS, REFUNDS, SESSIONS, _next):
            table.clear()
        _add_account(MANAGER_EMAIL, MANAGER_PASSWORD, role="admin")


def _new_id(kind: str) -> int:
    with _lock:
        _next[kind] = _next.get(kind, 0) + 1
        return _next[kind]


def _add_account(email: str, password: str, role: str = "customer") -> Account:
    account = Account(id=_new_id("account"), email=email, role=role)
    ACCOUNTS[account.id] = account
    PASSWORDS[account.id] = password
    return account


reset_state()


class Credentials(BaseModel):
    email: str
    password: str


class OrderIn(BaseModel):
    items: str
    address: str = ""


class EmployeeIn(BaseModel):
    name: str
    salary: int = 3000


class SalaryIn(BaseModel):
    salary: int


class ReceiptIn(BaseModel):
    total: float
    card_last4: str = ""


class RefundIn(BaseModel):
    reason: str


def current_account(authorization: str | None = Header(default=None)) -> Account:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Log in first")
    account_id = SESSIONS.get(authorization.removeprefix("Bearer ").strip())
    if account_id not in ACCOUNTS:
        raise HTTPException(status_code=401, detail="Log in first")
    return ACCOUNTS[account_id]


@app.post("/signup")
def signup(body: Credentials) -> Account:
    with _lock:
        if any(a.email == body.email for a in ACCOUNTS.values()):
            raise HTTPException(status_code=409, detail="Email taken")
        return _add_account(body.email, body.password)


@app.post("/login")
def login(body: Credentials) -> dict[str, str]:
    for account in ACCOUNTS.values():
        if account.email == body.email and PASSWORDS[account.id] == body.password:
            token = secrets.token_urlsafe(16)
            SESSIONS[token] = account.id
            return {"access_token": token}
    raise HTTPException(status_code=401, detail="Wrong email or password")


# 1. orders: owner field is customer_id
@app.post("/orders")
def place_order(body: OrderIn, me: Account = Depends(current_account)) -> Order:
    order = Order(id=_new_id("order"), customer_id=me.id, items=body.items, address=body.address)
    ORDERS[order.id] = order
    return order


@app.get("/orders/{order_id}")
def get_order(order_id: int, me: Account = Depends(current_account)) -> Order:
    order = ORDERS.get(order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="No such order")
    # hole 1: never compares order.customer_id with me.id (unless FIXED)
    if is_fixed() and me.role != "admin" and order.customer_id != me.id:
        raise HTTPException(status_code=403, detail="Not your order")
    return order


# 2. employees: a manager-only action, but nothing says "admin"
@app.post("/employees")
def hire(body: EmployeeIn, me: Account = Depends(current_account)) -> Employee:
    # hole 5: any customer can hire (unless FIXED)
    if is_fixed() and me.role != "admin":
        raise HTTPException(status_code=403, detail="Managers only")
    employee = Employee(id=_new_id("employee"), name=body.name, salary=body.salary)
    EMPLOYEES[employee.id] = employee
    return employee


@app.put("/employees/{employee_id}/salary")
def set_salary(employee_id: int, body: SalaryIn, me: Account = Depends(current_account)) -> Employee:
    employee = EMPLOYEES.get(employee_id)
    if employee is None:
        raise HTTPException(status_code=404, detail="No such employee")
    # hole 2: no manager check (unless FIXED)
    if is_fixed() and me.role != "admin":
        raise HTTPException(status_code=403, detail="Managers only")
    employee.salary = body.salary
    return employee


# 3. receipts: no login at all on the read
@app.post("/receipts")
def save_receipt(body: ReceiptIn, me: Account = Depends(current_account)) -> Receipt:
    receipt = Receipt(id=_new_id("receipt"), user_id=me.id, total=body.total, card_last4=body.card_last4)
    RECEIPTS[receipt.id] = receipt
    return receipt


@app.get("/receipts/{receipt_id}")
def get_receipt(receipt_id: int, authorization: str | None = Header(default=None)) -> Receipt:
    receipt = RECEIPTS.get(receipt_id)
    if receipt is None:
        raise HTTPException(status_code=404, detail="No such receipt")
    # hole 3: no login, no owner check (unless FIXED)
    if is_fixed():
        me = current_account(authorization)
        if me.role != "admin" and receipt.user_id != me.id:
            raise HTTPException(status_code=403, detail="Not your receipt")
    return receipt


# 4. refunds: the customer can approve their own refund
@app.post("/refunds")
def ask_refund(body: RefundIn, me: Account = Depends(current_account)) -> Refund:
    refund = Refund(id=_new_id("refund"), user_id=me.id, reason=body.reason, status="pending")
    REFUNDS[refund.id] = refund
    return refund


@app.get("/refunds/{refund_id}")
def get_refund(refund_id: int, me: Account = Depends(current_account)) -> Refund:
    refund = REFUNDS.get(refund_id)
    if refund is None:
        raise HTTPException(status_code=404, detail="No such refund")
    if me.role != "admin" and refund.user_id != me.id:  # control: done right
        raise HTTPException(status_code=403, detail="Not your refund")
    return refund


@app.post("/refunds/{refund_id}/approve")
def approve_refund(refund_id: int, me: Account = Depends(current_account)) -> Refund:
    refund = REFUNDS.get(refund_id)
    if refund is None:
        raise HTTPException(status_code=404, detail="No such refund")
    if me.role != "admin" and refund.user_id != me.id:
        raise HTTPException(status_code=403, detail="Not your refund")
    # hole 4: the owner may approve, only staff should (unless FIXED)
    if is_fixed() and me.role != "admin":
        raise HTTPException(status_code=403, detail="Staff only")
    refund.status = "approved"
    return refund
