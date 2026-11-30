"""Cases where a leak used to show as SAFE (green), or a scan ran on the wrong thing."""

import secrets

import pytest
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from engine.core import run_engine
from extractor.parser import ExtractionError, extract_from_repo
from inference.agent import infer_intended_matrix_heuristic, validate_intended_matrix


class Creds(BaseModel):
    email: str
    password: str


class ThingIn(BaseModel):
    note: str


def build_app() -> FastAPI:
    """Leaky on purpose: DELETE has no owner check and no GET, /admin/users has no guard."""
    app = FastAPI()
    users: dict[int, dict] = {}
    tokens: dict[str, int] = {}
    things: dict[int, dict] = {}

    def me(authorization: str | None) -> int:
        uid = tokens.get((authorization or "").removeprefix("Bearer ").strip())
        if uid is None:
            raise HTTPException(status_code=401)
        return uid

    @app.post("/signup")
    def signup(body: Creds):
        uid = len(users) + 1
        users[uid] = {"id": uid, "email": body.email, "password": body.password}
        return {"id": uid, "email": body.email}

    @app.post("/login")
    def login(body: Creds):
        for u in users.values():
            if u["email"] == body.email and u["password"] == body.password:
                token = secrets.token_hex(8)
                tokens[token] = u["id"]
                return {"token": token}
        raise HTTPException(status_code=401)

    @app.post("/things")
    def create(body: ThingIn, authorization: str | None = Header(default=None)):
        tid = len(things) + 1
        things[tid] = {"id": tid, "owner_id": me(authorization), "note": body.note}
        return things[tid]

    @app.delete("/things/{id}")
    def delete(id: int, authorization: str | None = Header(default=None)):
        me(authorization)
        things.pop(id, None)
        return {"deleted": id}

    @app.get("/projects/{pid}/things/{id}")
    def nested(pid: int, id: int, authorization: str | None = Header(default=None)):
        me(authorization)
        if id not in things:
            raise HTTPException(status_code=404)
        return things[id]

    @app.get("/admin/users")
    def all_users(authorization: str | None = Header(default=None)):
        me(authorization)
        return [{"id": u["id"], "email": u["email"]} for u in users.values()]

    return app


FACTS = {
    "models": [{"name": "Thing", "fields": ["id", "owner_id", "note"], "ownership_field": "owner_id"}],
    "routes": [
        {"route": "/things", "method": "POST", "object": "Thing", "path_params": [],
         "request_model": "ThingIn", "requires_auth": True, "guards": [], "ownership_field": "owner_id"},
    ],
}


def cell(obj, action, route, method, role="other"):
    return {"object": obj, "action": action, "route": route, "method": method, "role": role,
            "intended": "DENY", "reason": "test", "confidence": 0.9}


MATRIX = [
    cell("Thing", "delete", "/things/{id}", "DELETE"),
    cell("Thing", "read_nested", "/projects/{pid}/things/{id}", "GET"),
    cell("User", "list", "/admin/users", "GET"),
]


def scan(tmp_path, **kwargs):
    with TestClient(build_app()) as client:
        if kwargs.pop("use_tokens", False):
            toks = []
            for name in ("a", "b"):
                body = {"email": f"{name}@x.test", "password": "p"}
                client.post("/signup", json=body)
                toks.append(client.post("/login", json=body).json()["token"])
            kwargs["tokens"] = {"owner": toks[0], "other": toks[1]}
        results = run_engine(output_file=str(tmp_path / "results.json"), client=client,
                             facts=FACTS, intended_matrix=MATRIX, **kwargs)
    return {(r["method"], r["route"]): r for r in results}


def test_delete_that_cannot_be_checked_is_unknown_not_safe(tmp_path):
    r = scan(tmp_path)[("DELETE", "/things/{id}")]
    assert r["http_status"] == 200
    assert r["status"] == "UNKNOWN"


def test_route_with_two_ids_is_unknown_not_safe(tmp_path):
    r = scan(tmp_path)[("GET", "/projects/{pid}/things/{id}")]
    assert r["status"] == "UNKNOWN"
    assert "more than one id" in r["unknown_reason"]


def test_user_leak_found_with_signup(tmp_path):
    assert scan(tmp_path)[("GET", "/admin/users")]["status"] == "BREACH"


def test_user_leak_with_tokens_is_unknown_not_safe(tmp_path):
    r = scan(tmp_path, use_tokens=True)[("GET", "/admin/users")]
    assert r["http_status"] == 200
    assert r["status"] == "UNKNOWN"


def test_matrix_route_is_taken_from_the_code_and_the_decision_kept():
    facts = {
        "models": [{"name": "Invoice", "fields": ["id", "owner_id", "note"], "ownership_field": "owner_id"}],
        "routes": [{"route": "/invoices/{id}", "method": "GET", "object": "Invoice", "path_params": ["id"],
                    "request_model": None, "requires_auth": True, "guards": ["get_current_user"],
                    "ownership_field": "owner_id"}],
    }
    cells = infer_intended_matrix_heuristic(facts)
    cells[1] = {**cells[1], "route": "/totally/wrong", "method": "DELETE", "intended": "ALLOW"}
    fixed = validate_intended_matrix(cells, facts=facts)[1]
    assert (fixed["method"], fixed["route"]) == ("GET", "/invoices/{id}")
    assert fixed["intended"] == "ALLOW"  # the LLM's decision is kept


def test_repo_without_fastapi_app_is_an_error(tmp_path):
    with pytest.raises(ExtractionError, match="no FastAPI app"):
        extract_from_repo(str(tmp_path), output_file=str(tmp_path / "facts.json"))
