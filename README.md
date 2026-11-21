# Snitch

Snitch finds broken authorization (BOLA and BFLA) in APIs. It plants a unique secret in each test user's data, then tries to read or change that data as a different user. A breach is only reported when the secret really leaks or the change really happens, so every red cell comes with a proof you can replay.

Status: early development (concours MVP). See [Status and honest limits](#status-and-honest-limits).

## How it works

```
your API code ──► extractor ──► facts.json
                                    │
                       inference (LLM) ──► intended_matrix.json      (not built yet)
                                    │
running API ◄── provisioner: sign up userA + userB, plant MARKER secrets ──► seed.json
     │
     └──► engine: send each request as each role ──► oracle: BREACH / SAFE / UNKNOWN ──► results.json
                                                                                            │
                                                                     viewer: role × object matrix
```

| Stage | Folder | What it does |
|---|---|---|
| Extractor | [extractor/](extractor/) | Reads the FastAPI code with `ast` (never runs it) and lists routes, models, owner fields and guards in `facts.json`. |
| Inference | [inference/](inference/) | Will ask an LLM who *should* be allowed to do what. Not built yet. |
| Provisioner | [provisioner/](provisioner/) | Creates `userA` (owner) and `userB` (other) through the app's own `/signup` and `/login`, and plants an invoice with a unique `MARKER-xxxxxx` for each. |
| Engine | [engine/](engine/) | Sends real HTTP requests as each role (`send()`), reads first and writes last. |
| Oracle | [oracle/](oracle/) | Gives the verdict: secret in the response or a confirmed write means BREACH. |
| Viewer | [viewer/](viewer/) | Static page that draws `results.json` as a red / green / grey matrix with the proof for each cell. |
| Demo target | [target_app/](target_app/) | A small FastAPI app with one planted BOLA and one planted BFLA. Localhost only. |

## Quick start

Needs Python 3.10+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 1. Start the demo target (terminal 1)

```bash
uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

### 2. Scan it (terminal 2)

```bash
python cli.py run --repo . --url http://127.0.0.1:8000 --output output --admin-email admin@demo.local --admin-password admin-demo-pass
```

Expected last line:

```
Done: 5 cells checked, 1 breaches written to output/results.json
```

The admin flags are optional. Without them, admin cells are shown as UNKNOWN instead of being skipped silently. The demo admin account exists only in the demo target.

### 3. Look at the matrix (terminal 2)

```bash
python -m http.server 8080 --bind 127.0.0.1
```

Open http://127.0.0.1:8080/viewer/ and click the red cell. It shows the curl command, the server response with the leaked `MARKER-…` highlighted, and the verdict details. Stop the server with Ctrl+C.

### 4. Fix and rescan

Stop the target (Ctrl+C in terminal 1) and start the fixed version:

```bash
FIXED=1 uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

Run the same scan command again. Expected:

```
Done: 5 cells checked, 0 breaches written to output/results.json
```

Reload the viewer: the red cell is green now.

## Output files

All scan output goes to `output/` (ignored by Git). Formats are defined in [contracts/README.md](contracts/README.md).

| File | Contents |
|---|---|
| `facts.json` | Routes, models and guards found in the code. |
| `seed.json` | Which test user owns which planted invoice and secret. No tokens or passwords. |
| `results.json` | One verdict per tested cell, with the proof (`poc`) for breaches. |

A saved example lives in [demo/results.frozen.json](demo/results.frozen.json). Open it in the viewer with http://127.0.0.1:8080/viewer/?src=../demo/results.frozen.json

## Tests

```bash
python -m pytest
```

The tests run the demo target in-process, so no server is needed.

## Status and honest limits

Working today, checked live against the demo target:

- Static route extraction for FastAPI apps.
- Test users and planted secrets created through the app's own endpoints.
- Real HTTP requests, a verdict per cell, and exactly one proven BREACH on the demo target (0 after `FIXED=1`).
- The matrix viewer.

Not done yet:

- **Inference is not built.** The engine tests 5 fixed cells instead of a full matrix read from `intended_matrix.json`, so other cells show "not tested".
- **No fix agent.** The `fix` field in the proof is empty or hand-written.
- **FastAPI only**, and only routes declared on `app` itself. `APIRouter(prefix=...)` and `include_router(prefix=...)` are not resolved yet.
- **Write checks are basic.** A DELETE counts as a confirmed change when the object is gone (404). Other kinds of state change are not verified yet.

## Safety

- Run the demo target on `127.0.0.1` only. It is insecure on purpose.
- Scan only apps you own or are allowed to test.
- Tokens and passwords stay in memory. Output files use `<token>` placeholders.
- The viewer escapes everything that comes from the scanned app.
