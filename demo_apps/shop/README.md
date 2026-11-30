# Shop: the second demo

A small shop API with five holes. Snitch's built-in rules see two of them; Snitch finds
all five when the LLM decides who should be allowed to do what.

| Hole | Built-in rules |
|---|---|
| `GET /orders/{order_id}`: any customer reads anyone's order | find it: `customer_id` names the person the order belongs to |
| `PUT /employees/{employee_id}/salary`: anyone changes a salary | miss it: a manager-only action with no "admin" in its name |
| `GET /receipts/{receipt_id}`: no login needed | find it: a receipt has `user_id`, so it stays private even though the route asks for no login |
| `POST /refunds/{refund_id}/approve`: customers approve their own refund | miss it: the rules let the owner do anything with their own object |
| `POST /employees`: anyone hires an employee | miss it: a manager-only action with no "admin" in its name |

`FIXED=1` closes all five, so Snitch should find 0 breaches.

## Run it

You need a LLM key in `.env` (see the main README). In one terminal start the shop:

```bash
.venv/bin/python -m uvicorn --app-dir demo_apps/shop app:app --port 8030
```

In a second terminal run Snitch on it:

```bash
.venv/bin/python cli.py run --repo demo_apps/shop --url :8030 --admin-email manager@shop.local --admin-password manager-shop-pass --output output/shop
```

To see it fixed, stop the shop (Ctrl+C), start it again with `FIXED=1` in front, and run Snitch again:

```bash
FIXED=1 .venv/bin/python -m uvicorn --app-dir demo_apps/shop app:app --port 8030
```

On Windows use `.venv\Scripts\python` and, for the fixed version, `$env:FIXED=1` before the command.

The shop's folder is skipped when Snitch scans `--repo .`, so the main demo stays the same.
