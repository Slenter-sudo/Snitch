# Snitch

Snitch finds broken authorization (BOLA and BFLA) in APIs. It plants a secret in each user's data, then tries to read it as a different user. If the secret leaks, it reports a proven breach. Status: early development (concours MVP).

## Requirements

- Python 3.10+
- Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the authorization check CLI:

```bash
python cli.py run --repo . --url http://localhost:8000 --output output
```

> Note: The `engine` currently runs on hardcoded demo data (`--url` is only used to format PoC curl commands and does not yet perform live HTTP requests against the target server).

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
