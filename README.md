# Snitch

Snitch checks an API for broken access control (BOLA and BFLA).

It creates two test users, gives each of them an invoice with a secret string like `MARKER-3fe49b`, and then tries to open one user's invoice while logged in as the other. If the secret shows up in the response, that is a real leak, and Snitch saves the request so you can repeat it.

This is an early version made for a competition. The list of what does not work yet is at the end.

## Setup

You need Python 3.10 or newer.

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows (PowerShell):

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If PowerShell says running scripts is disabled, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first. It only applies to that window.

Activate the environment in every new terminal window before running the commands below. All other commands are the same on every system.

## Run the demo

You will need two terminal windows.

**1. Start the demo app** (terminal 1). It has two security holes on purpose, so only run it on your own computer.

```bash
uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

**2. Try the provisioner** (terminal 2). This step is optional, because the scan in step 3 runs it too. It is useful to see that test users can be created.

```bash
python -m provisioner --url http://127.0.0.1:8000 --admin-email admin@demo.local --admin-password admin-demo-pass
```

It prints the two new users, their invoices and secrets, and saves them to `output/seed.json`. Tokens are shortened in the printout and are never saved to a file.

**3. Run the scan** (terminal 2).

```bash
python cli.py run --repo . --url http://127.0.0.1:8000 --output output --admin-email admin@demo.local --admin-password admin-demo-pass
```

The last line should be:

```
Done: 5 cells checked, 1 breaches written to output/results.json
```

The admin email and password are only for the demo app. You can leave them out; the admin checks will then show as "unknown".

**4. Open the results page** (terminal 2).

```bash
python -m http.server 8080 --bind 127.0.0.1
```

Go to http://127.0.0.1:8080/viewer/. Red means a leak, green means safe, grey means unknown. Click the red square to see the request and the server's answer with the secret highlighted. Press Ctrl+C to stop the server.

**5. Fix the app and scan again.** Stop the demo app with Ctrl+C in terminal 1 and start the fixed version:

macOS / Linux:

```bash
FIXED=1 uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

Windows (PowerShell):

```powershell
$env:FIXED="1"; uvicorn target_app.main:app --host 127.0.0.1 --port 8000
```

On Windows this setting stays on in that window. To go back to the vulnerable version, run `Remove-Item Env:FIXED` before starting the app again.

Run the scan from step 3 again. Now it should say `0 breaches`, and after a page reload the red square is green.

**Live version (for the demo).** Add `--live` to the scan command from step 3:

```bash
python cli.py run --repo . --url http://127.0.0.1:8000 --output output --admin-email admin@demo.local --admin-password admin-demo-pass --live
```

It prints a link (http://127.0.0.1:8765/viewer/?live=1) and waits until you open it. Then every square starts as "testing…" and turns red, green or grey as soon as its result is ready. No separate `http.server` is needed. Results are shown 0.15 s apart so you can watch the grid fill up; `--pace 0` shows the real speed. Add `--open` to open the browser by itself, and `--live-port` if 8765 is taken. Press Ctrl+C to stop.

## What is in the repo

- `cli.py` runs the whole scan.
- `target_app/` is the demo app with the planted holes ([more](target_app/README.md)).
- `extractor/` reads the app's code (without running it) and lists its routes in `facts.json`.
- `provisioner/` creates the test users and plants the secrets.
- `engine/` sends the requests. `send()` makes one request as a given user to a given object.
- `oracle/` decides for each answer: leak, safe or unknown.
- `viewer/` is the results page ([more](viewer/README.md)).
- `contracts/` describes the JSON files that the parts pass to each other ([more](contracts/README.md)).
- `demo/` has a saved scan result, so the results page can be shown without running a scan.
- `tests/` has the tests. They do not need a running server.
- `inference/` and `reporter/` are empty for now (see below).
- `conftest.py` lets the tests import the project, and `requirements.txt` lists the packages.

The scan writes three files to `output/` (Git ignores this folder):

- `facts.json`: routes found in the code
- `seed.json`: which user owns which invoice and secret
- `results.json`: the result for each check, with the request to repeat it

To open the saved demo result instead: http://127.0.0.1:8080/viewer/?src=../demo/results.frozen.json

## Tests

```bash
python -m pytest
```

## What does not work yet

- The step that decides who should be allowed to do what (`inference/`) is not built. Because of that, the scan checks 5 fixed cases, and the rest of the table says "not tested".
- There is no automatic fix suggestion yet (`reporter/`).
- Only FastAPI apps are supported, and only routes added directly to `app`. Routes added through `APIRouter` with a prefix get the wrong path.
- For changes like DELETE, Snitch only checks that the object is gone. Other kinds of changes are not checked yet.

## Safety

- Run the demo app only on `127.0.0.1`.
- Only scan apps that you own or have permission to test.
- Real tokens and passwords are never written to files.
- The results page shows server answers as plain text, so a malicious answer cannot run code in your browser.
