# Matrix viewer

A static page (HTML + JS, no build step, no WebSocket yet) that reads `results.json`
and draws the authorization matrix: rows are object × action, columns are roles.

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

1. `?src=<url>` from the address bar, for example `?src=../demo/results.frozen.json`
2. `../output/results.json` (what `python cli.py run` writes)
3. `results.sample.json` (fake data, shown with a "SAMPLE data" banner)

Next to the results it also loads `coverage.json` from the same folder
(`coverage.sample.json` for the sample). Under the matrix the page shows
**"N tested · M unmapped · K breaches"** and lists every route from the code that is
not in the grid, with the reason. Grey cells show why they are grey.

You can also click **Open results.json…** or drop files on the page. Pick
`results.json` and `coverage.json` together to get the unmapped list. That works
even when the page is opened straight from disk.

## Security

Response bodies come from the app being scanned, so they are untrusted. The viewer
only puts data on the page with `textContent`, never `innerHTML`.
