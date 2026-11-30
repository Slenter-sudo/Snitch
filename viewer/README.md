# Matrix viewer

A static page (HTML + JS, no build step) that reads `results.json` and draws the
authorization matrix: rows are object × action, columns are roles. It can also follow
a running scan live over a WebSocket (see "Live" below).

- **Red (BREACH)**: access that should be blocked really happened.
- **Green (SAFE)**: the result matched the intention.
- **Grey (UNKNOWN)**: not tested, no answer, or result not trustworthy.

Click a cell to see the proof: the curl command, the server response with the
planted `MARKER-…` highlighted, and the suggested fix.

## Run

Browsers block `fetch` on `file://`, so serve the repo folder:

```bash
python -m http.server 8080 --bind 127.0.0.1
```

Then open http://127.0.0.1:8080/viewer/

The page loads, in order:

1. `?src=<url>` from the address bar, for example `?src=../demo/results.frozen.json` (only a file on the same server: a link to another site is refused, so nobody can slip you their own "Run it yourself" commands)
2. `../output/results.json` (what `python cli.py run` writes)
3. `results.sample.json` (fake data, shown with a "SAMPLE data" banner)

Next to the results it also loads `coverage.json` from the same folder
(`coverage.sample.json` for the sample). Under the matrix the page shows
**"N tested · M unmapped · K breaches"** and lists every route from the code that is
not in the grid, with the reason. Grey cells show why they are grey.

You can also click **Open results.json…** or drop files on the page. Pick
`results.json` and `coverage.json` together to get the unmapped list. That works
even when the page is opened straight from disk.

## Live

`python cli.py run ... --live` starts a small server on 127.0.0.1:8765 that serves this
page and a WebSocket at `/ws`, and prints http://127.0.0.1:8765/viewer/?live=1. With
`?live=1` the page draws every cell as "testing…" and flips each one to red, green or
grey as soon as its result arrives. Reloading the page replays the scan so far. When
the scan ends the coverage line appears and the result is saved to `output/results.json`
as usual, so opening a saved `results.json` still works the same way.

The live server serves only this page, `results.json` and `coverage.json`, never the
rest of the repo. The messages it sends are described at the top of `engine/live.py`.

## Security

Response bodies come from the app being scanned, so they are untrusted. The viewer
only puts data on the page with `textContent`, never `innerHTML`.
