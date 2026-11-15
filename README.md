# Snitch

Snitch finds broken authorization (BOLA and BFLA) in APIs. It plants a secret in each user's data, then tries to read it as a different user. If the secret leaks, it reports a proven breach. Status: early development (concours MVP).

## Requirements

- Python 3.10+
- Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

1. Start the demo target app:

```bash
uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

2. Run the authorization check CLI:

```bash
python cli.py run --repo . --url http://127.0.0.1:8000 --output output
```

Optionally pass `--admin-email` and `--admin-password` to test admin-only cells (for example `--admin-email admin@demo.local --admin-password admin-demo-pass` on the demo target).

Snitch extracts routes statically into `output/facts.json`, provisions test users (`userA`/`userB`) with planted secrets (`output/seed.json`), sends live HTTP requests through the execution helper `engine.core.send`, evaluates responses via `oracle.verdict`, and saves verdicts to `output/results.json`.

Run tests:

```bash
python ./tests/test_oracle.py
```

Or with pytest:

```bash
pytest
```

## Contracts & Output

- Data contracts: see [contracts/README.md](contracts/README.md) for the JSON file formats (`facts.json`, `intended_matrix.json`, `results.json`).
- Demo target app (deliberately vulnerable, localhost only): see [target_app/README.md](target_app/README.md).
- Real scan outputs are written to `output/` (ignored by Git).
- Frozen demo output: [demo/results.frozen.json](demo/results.frozen.json).
