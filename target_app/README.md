# Demo target app

A small FastAPI invoice app that is **insecure on purpose**. Snitch scans it to show what it finds.

> Never deploy it. Run it on localhost only.

## Run

```bash
uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

API docs: http://127.0.0.1:8000/docs

## Routes

| Route | Who may use it | What the app really does |
|---|---|---|
| `POST /signup` | anyone | creates a normal user |
| `POST /login` | anyone | returns a Bearer token |
| `POST /invoices` | logged-in user | creates an invoice owned by the caller |
| `GET /invoices/{id}` | owner or admin | **BOLA:** any logged-in user can read any invoice |
| `DELETE /invoices/{id}` | owner or admin | protected correctly (others get 403) |
| `PUT /users/{user_id}/role` | admin | **BFLA:** any logged-in user can change any role |
| `GET /admin/users` | admin | protected correctly by the `require_admin` guard |

Every route except `/signup` and `/login` answers 401 without a token.

## Switches

| Variable | Effect |
|---|---|
| `FIXED=1` | closes both holes, for the "scan, fix, rescan" demo |
| `SEED_DEMO=1` | adds Anna and Bob (password `demo-pass`), Anna's invoice 1 (EUR 4200) and Bob's invoice 2 (EUR 150), for the pitch story |

Both are off by default, so Snitch starts from a clean app that has only the admin.

```bash
SEED_DEMO=1 uvicorn target_app.main:app --host 127.0.0.1 --port 8000
FIXED=1 SEED_DEMO=1 uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

## Demo-only accounts

- Admin: `admin@demo.local` / `admin-demo-pass` (always created)
- Anna: `anna@demo.local` / `demo-pass` (only with `SEED_DEMO=1`)
- Bob: `bob@demo.local` / `demo-pass` (only with `SEED_DEMO=1`)

## For the other pipeline stages

- Models: `Invoice` (owner field `owner_id`) and `User`. Pass them to the extractor:
  `extract_routes_to_facts(app, models=MODELS)` with `from target_app.main import app, MODELS`.
- The invoice field that holds the secret is `note`.
- Data lives in memory. `reset_state()` wipes it and re-creates the admin.

## Tests

```bash
python -m pytest -q tests/test_target_app.py
```
