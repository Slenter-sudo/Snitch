// Snitch matrix viewer: reads results.json and draws role x (object, action) grid.
//
// Where the data comes from, in order:
//   1. ?src=<url> in the address bar
//   2. ../output/results.json (what `python cli.py run` writes)
//   3. results.sample.json next to this page (fake data, shown with a banner)
// You can also pick or drop any results.json file.
//
// coverage.json (written next to results.json) gives the line under the matrix:
// "N tested · M unmapped · K breaches" and the routes that are not in the grid.
// It is loaded from the same folder as results.json, or picked / dropped with it.
//
// LIVE: with ?live=1 (what `python cli.py run --live` opens) the page connects to the
// WebSocket at /ws and fills the grid while the scan runs: every cell starts as
// "testing…" and flips to red, green or grey as soon as its result arrives.
//
// SECURITY: response bodies come from the app being scanned, so they are untrusted.
// Every value from results.json is put on the page with textContent / createTextNode,
// never innerHTML.

"use strict";

const ROLE_ORDER = ["owner", "other", "admin", "anon"];
const STATUSES = ["BREACH", "SAFE", "UNKNOWN"];
const DEFAULT_SRC = "../output/results.json";
const SAMPLE_SRC = "results.sample.json";
const SAMPLE_COVERAGE_SRC = "coverage.sample.json";

// --- data -----------------------------------------------------------------------
function normStatus(value) {
  const s = String(value || "").toUpperCase();
  return STATUSES.includes(s) || s === "PENDING" ? s : "UNKNOWN";
}

function cellId(c) {
  return `${rowKey(c)}\u0000${c.role}`;
}

function rowKey(c) {
  return `${c.object}\u0000${c.action}`;
}

/** Turn the flat results list into rows, roles and a lookup of cells. */
function buildMatrix(results) {
  if (!Array.isArray(results)) throw new Error("results.json must be a JSON list");

  const rows = new Map(); // key -> {object, action, routes:Set}
  const cells = new Map(); // rowKey + role -> cell
  const roles = new Set();

  for (const raw of results) {
    if (!raw || typeof raw !== "object") continue;
    const c = { ...raw, status: normStatus(raw.status) };
    const key = rowKey(c);
    if (!rows.has(key)) rows.set(key, { key, object: c.object, action: c.action, routes: new Set() });
    rows.get(key).routes.add(`${c.method || ""} ${c.route || ""}`.trim());
    roles.add(c.role);

    // If one cell appears twice, keep the worst verdict (BREACH > UNKNOWN > SAFE).
    const id = cellId(c);
    const prev = cells.get(id);
    const rank = { BREACH: 2, UNKNOWN: 1, SAFE: 0, PENDING: -1 };
    if (!prev || rank[c.status] > rank[prev.status]) cells.set(id, c);
  }

  const orderedRoles = [
    ...ROLE_ORDER.filter((r) => roles.has(r)),
    ...[...roles].filter((r) => !ROLE_ORDER.includes(r)).sort(),
  ];
  return { rows: [...rows.values()], roles: orderedRoles, cells };
}

function countStatuses(cells) {
  const counts = { BREACH: 0, SAFE: 0, UNKNOWN: 0, PENDING: 0 };
  for (const c of cells.values()) counts[c.status] += 1;
  return counts;
}

// --- DOM helpers (text only, never innerHTML) ----------------------------------------
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const child of children) {
    if (child == null) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

/** <pre> with the planted secret highlighted, built from text nodes only. */
function preWithSecret(text, secretPattern) {
  const pre = el("pre");
  const value = String(text);
  let last = 0;
  for (const m of value.matchAll(secretPattern)) {
    pre.append(document.createTextNode(value.slice(last, m.index)));
    pre.append(el("mark", { text: m[0] }));
    last = m.index + m[0].length;
  }
  pre.append(document.createTextNode(value.slice(last)));
  return pre;
}

// --- rendering --------------------------------------------------------------------------
const state = { matrix: null, selected: null, results: null, coverage: null, cellNodes: new Map(), live: null, detailsCell: null };

function render(results, sourceLabel, coverage = null) {
  const matrix = buildMatrix(results);
  state.matrix = matrix;
  state.selected = null;
  state.detailsCell = null;
  state.results = results;
  state.coverage = coverage;

  document.getElementById("source").textContent = `Source: ${sourceLabel}`;
  renderSummary(matrix);
  renderTable(matrix);
  renderCoverage();
  document.getElementById("details").hidden = true;
}

/** The honest line under the matrix, plus every route that is not in the grid. */
function renderCoverage() {
  const box = document.getElementById("coverage");
  const results = Array.isArray(state.results) ? state.results : [];
  if (state.live && !state.live.done) {
    const done = results.filter((r) => normStatus(r && r.status) !== "PENDING").length;
    const breaches = results.filter((r) => normStatus(r && r.status) === "BREACH").length;
    box.replaceChildren(el("p", { class: "line", text: `Scanning: ${done} of ${results.length} cells done · ${breaches} breaches so far` }));
    box.hidden = false;
    return;
  }
  const cov = state.coverage && typeof state.coverage === "object" ? state.coverage : null;
  const statuses = results.map((r) => normStatus(r && r.status));
  const count = (s) => statuses.filter((x) => x === s).length;

  const tested = cov && Number.isFinite(cov.tested) ? cov.tested : count("SAFE") + count("BREACH");
  const breaches = cov && Number.isFinite(cov.breaches) ? cov.breaches : count("BREACH");
  const unknown = cov && Number.isFinite(cov.unknown) ? cov.unknown : count("UNKNOWN");
  const unmapped = cov && Array.isArray(cov.unmapped) ? cov.unmapped : null;

  const parts = [`${tested} tested`, `${unmapped ? unmapped.length : "?"} unmapped`, `${breaches} breaches`];
  if (unknown) parts.push(`${unknown} unknown`);
  const children = [el("p", { class: "line", text: parts.join(" · ") })];

  if (!unmapped) {
    children.push(el("p", { class: "note", text: "Unmapped routes are not known: coverage.json was not found. Open it together with results.json." }));
  } else if (unmapped.length === 0) {
    children.push(el("p", { class: "note", text: "Every route found in the code is in the grid." }));
  } else {
    children.push(el("p", { class: "note", text: "Found in the code but not in the grid:" }));
    const list = el("ul");
    for (const item of unmapped) {
      if (!item || typeof item !== "object") continue;
      list.append(el("li", {},
        el("code", { text: `${item.method || ""} ${item.route || ""}`.trim() }),
        el("span", { class: "reason", text: item.reason ? ` — ${item.reason}` : "" })));
    }
    children.push(list);
  }
  box.replaceChildren(...children);
  box.hidden = false;
}

function renderSummary(matrix) {
  const counts = countStatuses(matrix.cells);
  const total = matrix.cells.size;
  const box = document.getElementById("summary");
  const pills = [
    el("span", { class: "pill" }, el("b", { text: String(total) }), " cells"),
    ...STATUSES.map((s) =>
      el("span", { class: "pill" }, el("span", { class: `dot ${s}`, "aria-hidden": "true" }),
        el("b", { text: String(counts[s]) }), ` ${s.toLowerCase()}`)
    ),
  ];
  if (counts.PENDING) {
    pills.push(el("span", { class: "pill" }, el("span", { class: "dot PENDING", "aria-hidden": "true" }),
      el("b", { text: String(counts.PENDING) }), " waiting"));
  }
  box.replaceChildren(...pills);
}

function renderTable(matrix) {
  const table = document.getElementById("matrix");
  const head = el("tr", {}, el("th", { scope: "col", text: "Object · action" }),
    ...matrix.roles.map((r) => el("th", { scope: "col", text: r })));
  table.tHead.replaceChildren(head);

  const body = table.tBodies[0];
  body.replaceChildren();
  state.cellNodes = new Map();
  if (matrix.rows.length === 0) {
    body.append(el("tr", {}, el("td", { colspan: String(matrix.roles.length + 1), class: "empty", text: "results.json is empty." })));
    return;
  }

  for (const row of matrix.rows) {
    const title = el("th", { scope: "row" },
      el("span", { class: "row-title", text: `${row.object ?? "—"} · ${row.action ?? "—"}` }),
      el("span", { class: "row-route", text: [...row.routes].join(", ") }));
    const tr = el("tr", {}, title);

    for (const role of matrix.roles) {
      const cell = matrix.cells.get(`${row.key}\u0000${role}`);
      const td = el("td", {}, cellNode(cell, row, role));
      if (cell) state.cellNodes.set(cellId(cell), { td, row });
      tr.append(td);
    }
    body.append(tr);
  }
}

function cellButton(cell, row, role) {
  const http = cell.http_status == null ? "no answer" : `HTTP ${cell.http_status}`;
  const why = cell.status === "UNKNOWN" && cell.unknown_reason ? String(cell.unknown_reason) : "";
  const label = `${row.object} ${row.action} as ${role}: ${cell.status}, intended ${cell.intended}, ${http}` +
    (why ? `, because ${why}` : "");
  const btn = el("button",
    { type: "button", class: `cell ${cell.status}`, "aria-pressed": "false", "aria-label": label },
    el("span", { class: "verdict", text: cell.status }),
    el("span", { class: "meta", text: `${cell.intended || "?"} · ${http}` }),
    why ? el("span", { class: "why", text: why, title: why }) : null);
  btn.addEventListener("click", () => select(btn, cell));
  return btn;
}

function cellNode(cell, row, role) {
  if (!cell) return missingCell(row, role);
  if (cell.status === "PENDING") return pendingCell(row, role);
  return cellButton(cell, row, role);
}

function pendingCell(row, role) {
  return el("div", { class: "cell PENDING", "aria-label": `${row.object} ${row.action} as ${role}: being tested` },
    el("span", { class: "verdict", text: "testing…" }));
}

function missingCell(row, role) {
  return el("div", { class: "cell missing", "aria-label": `${row.object} ${row.action} as ${role}: not tested`, text: "not tested" });
}

function select(btn, cell) {
  if (state.selected) state.selected.setAttribute("aria-pressed", "false");
  btn.setAttribute("aria-pressed", "true");
  state.selected = btn;
  renderDetails(cell);
}

function renderDetails(c) {
  state.detailsCell = c;
  const box = document.getElementById("details");
  const secretPattern = /MARKER-[A-Za-z0-9]+/g;
  const poc = c.poc && typeof c.poc === "object" ? c.poc : {};

  const facts = [
    ["Route", `${c.method || ""} ${c.route || ""}`],
    ["Role", c.role],
    ["Intended", c.intended],
    ["Verdict", c.status],
    ["HTTP status", c.http_status == null ? "no answer" : String(c.http_status)],
    ["Secret found", c.secret_found ? "yes" : "no"],
  ];
  if (c.status === "UNKNOWN") facts.push(["Why unknown", c.unknown_reason || "not given"]);
  if (c.reason) facts.push(["Why intended", c.reason]);
  if (c.confidence != null) facts.push(["Confidence", String(c.confidence)]);
  const dl = el("dl");
  for (const [k, v] of facts) dl.append(el("dt", { text: k }), el("dd", { text: v ?? "—" }));

  const section = (title, value, highlight) => [
    el("h3", { text: title }),
    value ? (highlight ? preWithSecret(value, secretPattern) : el("pre", { text: value }))
      : el("p", { class: "empty", text: "empty" }),
  ];

  const parts = [el("h2", { text: `${c.object} · ${c.action} as ${c.role}` }), dl];
  if (c.status === "BREACH") parts.push(...runItYourself(poc.repro));
  parts.push(...section("Server response", poc.response, true));
  if (poc.curl) {
    parts.push(
      el("h3", { text: "Request Snitch sent (curl)" }),
      codeBlock(poc.curl),
      el("p", { class: "hint", text: "<…_token> is a placeholder: real tokens are never saved. To run it with a real token, use “Run it yourself” above." })
    );
  }
  if (c.status === "BREACH") parts.push(...fixSection(poc.fix));
  box.replaceChildren(...parts);
  box.hidden = false;
}

function fixSection(fix) {
  const title = el("h3", { text: "Suggested fix" });
  if (fix) return [title, codeBlock(String(fix))];
  const writing = state.live && !state.live.done;
  return [title, el("p", { class: writing ? "hint waiting" : "empty", text: writing ? "Writing a fix suggestion…" : "No suggestion for this cell." })];
}

/** A fix arrived after the scan: put it into the red cell already on the page. */
function liveFix(index, fix) {
  if (!Array.isArray(state.results) || !Number.isInteger(index)) return;
  const cell = state.results[index];
  if (!cell || typeof cell !== "object" || typeof fix !== "string") return;
  cell.poc = { ...(cell.poc && typeof cell.poc === "object" ? cell.poc : {}), fix };
  if (state.detailsCell && cellId(state.detailsCell) === cellId(cell)) {
    renderDetails(cell);
  }
}

// --- "Run it yourself": commands a judge can paste to see the leak ---------------------------
const OS_KEY = "snitch.repro-os";

function preferredOs() {
  try {
    const saved = localStorage.getItem(OS_KEY);
    if (saved === "bash" || saved === "powershell") return saved;
  } catch { /* storage blocked: fall through */ }
  return /Win/i.test(navigator.userAgent) ? "powershell" : "bash";
}

// With --tokens the scripts use the person's own token instead of signing up a new user.
function usesOwnToken(repro) {
  return Object.values(repro).some((script) => String(script).includes("<your userB token>"));
}

function runItYourself(repro) {
  const title = el("h3", { text: "Run it yourself" });
  if (!repro || typeof repro !== "object" || !repro.bash) {
    return [title, el("p", { class: "hint", text: "No ready-made commands for this cell: it needs the admin login, or (with --tokens) it would change your real account or add data to it." })];
  }
  const os = { bash: "macOS / Linux (Terminal)", powershell: "Windows (PowerShell)" };
  const holder = el("div");
  const tabs = el("div", { class: "os-tabs", role: "tablist", "aria-label": "Your computer" });

  const show = (key) => {
    for (const btn of tabs.children) btn.setAttribute("aria-selected", String(btn.dataset.os === key));
    holder.replaceChildren(codeBlock(String(repro[key] || "")));
    try { localStorage.setItem(OS_KEY, key); } catch { /* not important */ }
  };
  for (const key of Object.keys(os)) {
    if (!repro[key]) continue;
    const btn = el("button", { type: "button", role: "tab", class: "os-tab", text: os[key] });
    btn.dataset.os = key;
    btn.addEventListener("click", () => show(key));
    tabs.append(btn);
  }
  show(repro[preferredOs()] ? preferredOs() : "bash");

  return [
    title,
    el("p", { class: "hint", text: usesOwnToken(repro)
      ? "Keep the scanned app running, open a new terminal, put the userB token you gave Snitch in place of <your userB token>, paste these lines and press Enter. They send the same request, so you see the leak yourself."
      : "Keep the scanned app running, open a new terminal, paste these lines and press Enter. They create a brand-new user and send the same request, so you see the hole yourself." }),
    tabs,
    holder,
  ];
}

/** A code box with a Copy button. The text goes on the page as text only. */
function codeBlock(text) {
  const button = el("button", { type: "button", class: "copy", text: "Copy" });
  button.addEventListener("click", async () => {
    const ok = await copyText(text);
    button.textContent = ok ? "Copied" : "Select and copy";
    setTimeout(() => { button.textContent = "Copy"; }, 1600);
  });
  return el("div", { class: "code" }, el("pre", { text }), button);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Older browsers, or a page opened from disk: copy through a hidden text box.
    const area = el("textarea", { "aria-hidden": "true" });
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.append(area);
    area.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch { ok = false; }
    area.remove();
    return ok;
  }
}

// --- loading ---------------------------------------------------------------------------------
function showBanner(text, isError = false) {
  const b = document.getElementById("banner");
  b.textContent = text;
  b.className = isError ? "banner error" : "banner";
  b.hidden = !text;
}

async function fetchJson(url) {
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

/** coverage.json lives next to results.json: output/results.json -> output/coverage.json */
function coverageUrlFor(resultsUrl) {
  const cut = resultsUrl.lastIndexOf("/") + 1;
  const folder = resultsUrl.slice(0, cut);
  const name = resultsUrl.slice(cut).split(/[?#]/)[0];
  return folder + (name.includes("results") ? name.replace("results", "coverage") : "coverage.json");
}

async function fetchCoverage(url) {
  try {
    const data = await fetchJson(url);
    return data && typeof data === "object" && !Array.isArray(data) ? data : null;
  } catch {
    return null;
  }
}

/** ?src= may only name a file on this same server (like ../demo/results.frozen.json).
 *  A link to another site could carry someone else's "Run it yourself" commands. */
function sameOriginSrc(src) {
  try {
    const url = new URL(src, location.href);
    return (url.protocol === "http:" || url.protocol === "https:") && url.origin === location.origin;
  } catch {
    return false;
  }
}

async function loadInitial() {
  const src = new URLSearchParams(location.search).get("src");
  if (src) {
    if (!sameOriginSrc(src)) {
      document.getElementById("source").textContent = "No data loaded";
      showBanner(`Not loading ${src}: ?src= may only point to a file on this server. To look at a file from elsewhere, download it and open it with "Open results.json…".`, true);
      return;
    }
    try {
      const results = await fetchJson(src);
      render(results, src, await fetchCoverage(coverageUrlFor(src)));
      showBanner("");
    } catch (err) {
      document.getElementById("source").textContent = "No data loaded";
      showBanner(`Could not load ${src}: ${err.message}`, true);
    }
    return;
  }
  try {
    const results = await fetchJson(DEFAULT_SRC);
    render(results, DEFAULT_SRC, await fetchCoverage(coverageUrlFor(DEFAULT_SRC)));
    showBanner("");
  } catch {
    try {
      const results = await fetchJson(SAMPLE_SRC);
      render(results, `${SAMPLE_SRC} (fake data)`, await fetchCoverage(SAMPLE_COVERAGE_SRC));
      showBanner("Showing SAMPLE data. Run a scan to create output/results.json, or open a results.json file.");
    } catch {
      document.getElementById("source").textContent = "No data loaded";
      showBanner("Could not load results. Serve the repo folder (python -m http.server) or open a results.json file.", true);
    }
  }
}

/** Picked or dropped files: a JSON list is results.json, an object with "unmapped" is coverage.json. */
async function loadFiles(fileList) {
  const files = [...(fileList || [])];
  if (files.length === 0) return;
  let results = null;
  let resultsName = "";
  let coverage = null;
  for (const file of files) {
    try {
      const data = JSON.parse(await file.text());
      if (Array.isArray(data)) {
        results = data;
        resultsName = file.name;
      } else if (data && typeof data === "object" && "unmapped" in data) {
        coverage = data;
      } else {
        throw new Error("not a results.json list or a coverage.json object");
      }
    } catch (err) {
      showBanner(`Could not read ${file.name}: ${err.message}`, true);
      return;
    }
  }
  if (results) {
    state.live = null; // an opened file replaces the live scan on this page
    render(results, resultsName, coverage);
  } else if (state.results) {
    state.coverage = coverage; // only coverage.json was given: keep the current matrix
    renderCoverage();
  } else {
    showBanner("Open results.json too: coverage.json alone has no matrix.", true);
    return;
  }
  showBanner("");
}

function wireInputs() {
  document.getElementById("file").addEventListener("change", (e) => {
    loadFiles(e.target.files);
    e.target.value = ""; // so picking the same file again (after a rescan) still fires "change"
  });
  document.addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("dragging"); });
  document.addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("dragging"); });
  document.addEventListener("drop", (e) => {
    e.preventDefault();
    document.body.classList.remove("dragging");
    loadFiles(e.dataTransfer.files);
  });
}

// --- live scan (WebSocket) ------------------------------------------------------------------
function setLiveSource(text, finished = false) {
  const src = document.getElementById("source");
  src.replaceChildren(el("span", { class: finished ? "live-dot done" : "live-dot", "aria-hidden": "true" }), text);
}

function liveUpdate(index, result) {
  const live = state.live;
  if (!live || !Array.isArray(state.results) || !result || typeof result !== "object") return;
  if (!Number.isInteger(index) || index < 0 || index >= state.results.length) return;
  const cell = { ...result, status: normStatus(result.status) };
  state.results[index] = cell;
  state.matrix.cells.set(cellId(cell), cell);
  const node = state.cellNodes.get(cellId(cell));
  if (node) {
    const fresh = cellNode(cell, node.row, cell.role);
    fresh.classList.add("flip");
    node.td.replaceChildren(fresh);
  }
  renderSummary(state.matrix);
  renderCoverage();
}

function handleLiveEvent(event) {
  const live = state.live;
  if (!live || !event || typeof event !== "object") return; // live mode was left (a file was opened)
  if (event.type === "status") {
    if (!live.done) {
      setLiveSource(`Live scan · ${String(event.text || "")}` +
        (live.pace ? ` · demo pace ${live.pace} s per cell` : ""));
    }
  } else if (event.type === "plan" && Array.isArray(event.cells)) {
    live.done = false;
    live.pace = Number(event.pace) || 0;
    render(event.cells.map((c) => ({ ...c, status: "PENDING" })), "Live scan");
    setLiveSource(`Live scan · testing ${event.cells.length} cells` +
      (live.pace ? ` · demo pace ${live.pace} s per cell` : ""));
    showBanner("");
  } else if (event.type === "result") {
    liveUpdate(event.index, event.result);
  } else if (event.type === "fix") {
    liveFix(event.index, event.fix);
  } else if (event.type === "done") {
    live.done = true;
    state.coverage = event.coverage && typeof event.coverage === "object" ? event.coverage : null;
    renderCoverage();
    if (state.detailsCell) renderDetails(state.detailsCell); // "writing…" becomes the final state
    const savedTo = typeof event.results_file === "string" && event.results_file ? event.results_file : "results.json";
    setLiveSource(`Live scan · finished (saved to ${savedTo})`, true);
  } else if (event.type === "error") {
    live.done = true;
    setLiveSource("Live scan · stopped", true);
    showBanner(`The scan stopped: ${String(event.message || "unknown error")}`, true);
  }
}

function startLive() {
  state.live = { done: false, pace: 0, retries: 0 };
  setLiveSource("Live scan · connecting…");
  const url = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`;
  const connect = () => {
    if (!state.live) return;
    const ws = new WebSocket(url);
    ws.addEventListener("open", () => {
      if (!state.live) { ws.close(); return; }
      state.live.retries = 0;
      showBanner("");
    });
    ws.addEventListener("message", (msg) => {
      let event;
      try { event = JSON.parse(msg.data); } catch { return; }
      handleLiveEvent(event);
    });
    ws.addEventListener("close", () => {
      if (!state.live || state.live.done) return;
      state.live.retries += 1;
      if (state.live.retries > 20) {
        showBanner("Lost the live scan. Is `python cli.py run --live` still running?", true);
        return;
      }
      showBanner("Live connection lost, reconnecting…");
      setTimeout(connect, Math.min(500 * state.live.retries, 3000));
    });
  };
  connect();
}

wireInputs();
if (new URLSearchParams(location.search).has("live")) startLive();
else loadInitial();
