// Snitch matrix viewer: reads results.json and draws role x (object, action) grid.
//
// Where the data comes from, in order:
//   1. ?src=<url> in the address bar
//   2. ../output/results.json (what `python cli.py run` writes)
//   3. results.sample.json next to this page (fake data, shown with a banner)
// You can also pick or drop any results.json file.
//
// SECURITY: response bodies come from the app being scanned, so they are untrusted.
// Every value from results.json is put on the page with textContent / createTextNode,
// never innerHTML.

"use strict";

const ROLE_ORDER = ["owner", "other", "admin", "anon"];
const STATUSES = ["BREACH", "SAFE", "UNKNOWN"];
const DEFAULT_SRC = "../output/results.json";
const SAMPLE_SRC = "results.sample.json";

// --- data -----------------------------------------------------------------------
function normStatus(value) {
  const s = String(value || "").toUpperCase();
  return STATUSES.includes(s) ? s : "UNKNOWN";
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
    const id = `${key}\u0000${c.role}`;
    const prev = cells.get(id);
    const rank = { BREACH: 2, UNKNOWN: 1, SAFE: 0 };
    if (!prev || rank[c.status] > rank[prev.status]) cells.set(id, c);
  }

  const orderedRoles = [
    ...ROLE_ORDER.filter((r) => roles.has(r)),
    ...[...roles].filter((r) => !ROLE_ORDER.includes(r)).sort(),
  ];
  return { rows: [...rows.values()], roles: orderedRoles, cells };
}

function countStatuses(cells) {
  const counts = { BREACH: 0, SAFE: 0, UNKNOWN: 0 };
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
const state = { matrix: null, selected: null };

function render(results, sourceLabel) {
  const matrix = buildMatrix(results);
  state.matrix = matrix;
  state.selected = null;

  document.getElementById("source").textContent = `Source: ${sourceLabel}`;
  renderSummary(matrix);
  renderTable(matrix);
  document.getElementById("details").hidden = true;
}

function renderSummary(matrix) {
  const counts = countStatuses(matrix.cells);
  const total = matrix.cells.size;
  const box = document.getElementById("summary");
  box.replaceChildren(
    el("span", { class: "pill" }, el("b", { text: String(total) }), " cells"),
    ...STATUSES.map((s) =>
      el("span", { class: "pill" }, el("span", { class: `dot ${s}`, "aria-hidden": "true" }),
        el("b", { text: String(counts[s]) }), ` ${s.toLowerCase()}`)
    )
  );
}

function renderTable(matrix) {
  const table = document.getElementById("matrix");
  const head = el("tr", {}, el("th", { scope: "col", text: "Object · action" }),
    ...matrix.roles.map((r) => el("th", { scope: "col", text: r })));
  table.tHead.replaceChildren(head);

  const body = table.tBodies[0];
  body.replaceChildren();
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
      tr.append(el("td", {}, cell ? cellButton(cell, row, role) : missingCell(row, role)));
    }
    body.append(tr);
  }
}

function cellButton(cell, row, role) {
  const http = cell.http_status == null ? "no answer" : `HTTP ${cell.http_status}`;
  const label = `${row.object} ${row.action} as ${role}: ${cell.status}, intended ${cell.intended}, ${http}`;
  const btn = el("button",
    { type: "button", class: `cell ${cell.status}`, "aria-pressed": "false", "aria-label": label },
    el("span", { class: "verdict", text: cell.status }),
    el("span", { class: "meta", text: `${cell.intended || "?"} · ${http}` }));
  btn.addEventListener("click", () => select(btn, cell));
  return btn;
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
  const dl = el("dl");
  for (const [k, v] of facts) dl.append(el("dt", { text: k }), el("dd", { text: v ?? "—" }));

  const section = (title, value, highlight) => [
    el("h3", { text: title }),
    value ? (highlight ? preWithSecret(value, secretPattern) : el("pre", { text: value }))
      : el("p", { class: "empty", text: "empty" }),
  ];

  box.replaceChildren(
    el("h2", { text: `${c.object} · ${c.action} as ${c.role}` }),
    dl,
    ...section("Reproduce (curl)", poc.curl),
    ...section("Server response", poc.response, true),
    ...section("Suggested fix", poc.fix)
  );
  box.hidden = false;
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

async function loadInitial() {
  const src = new URLSearchParams(location.search).get("src");
  if (src) {
    try {
      render(await fetchJson(src), src);
      showBanner("");
    } catch (err) {
      document.getElementById("source").textContent = "No data loaded";
      showBanner(`Could not load ${src}: ${err.message}`, true);
    }
    return;
  }
  try {
    render(await fetchJson(DEFAULT_SRC), DEFAULT_SRC);
    showBanner("");
  } catch {
    try {
      render(await fetchJson(SAMPLE_SRC), `${SAMPLE_SRC} (fake data)`);
      showBanner("Showing SAMPLE data. Run a scan to create output/results.json, or open a results.json file.");
    } catch {
      document.getElementById("source").textContent = "No data loaded";
      showBanner("Could not load results. Serve the repo folder (python -m http.server) or open a results.json file.", true);
    }
  }
}

function loadFile(file) {
  if (!file) return;
  file.text()
    .then((text) => {
      render(JSON.parse(text), file.name);
      showBanner("");
    })
    .catch((err) => showBanner(`Could not read ${file.name}: ${err.message}`, true));
}

function wireInputs() {
  document.getElementById("file").addEventListener("change", (e) => {
    loadFile(e.target.files[0]);
    e.target.value = ""; // so picking the same file again (after a rescan) still fires "change"
  });
  document.addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("dragging"); });
  document.addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("dragging"); });
  document.addEventListener("drop", (e) => {
    e.preventDefault();
    document.body.classList.remove("dragging");
    loadFile(e.dataTransfer.files[0]);
  });
}

wireInputs();
loadInitial();
