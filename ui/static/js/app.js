// ── State ──────────────────────────────────────────────────────────────────
let currentMode   = "url";
let activeScanId  = null;
let allFindings   = [];
let allPayloads   = [];
let sseSource     = null;
let activeAgents  = new Set();
let lastReport    = null;
let sseRetryCount = 0;
const SSE_MAX_RETRIES = 20; // ~ a few minutes of retrying before giving up

// ── Navigation ─────────────────────────────────────────────────────────────
document.querySelectorAll(".nav-link").forEach(link => {
  link.addEventListener("click", e => {
    e.preventDefault();
    const view = link.dataset.view;
    document.querySelectorAll(".nav-link").forEach(l => l.classList.remove("active"));
    document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
    link.classList.add("active");
    document.getElementById(`view-${view}`).classList.add("active");
    if (view === "history") loadHistory();
  });
});

// ── Mode toggle ────────────────────────────────────────────────────────────
function setMode(mode) {
  currentMode = mode;
  document.getElementById("btn-url").classList.toggle("active", mode === "url");
  document.getElementById("btn-src").classList.toggle("active", mode === "source_code");
  document.getElementById("group-url").classList.toggle("hidden", mode !== "url");
  document.getElementById("group-src").classList.toggle("hidden", mode !== "source_code");
}

// ── Advanced (custom payloads) toggle ──────────────────────────────────────
function toggleAdvanced() {
  const group = document.getElementById("group-advanced");
  const btn   = document.getElementById("advanced-toggle-btn");
  const nowHidden = group.classList.toggle("hidden");
  btn.textContent = nowHidden ? "▸ Advanced: add your own payloads" : "▾ Advanced: add your own payloads";
}

// ── Auth toggle ─────────────────────────────────────────────────────────────
function onAuthChange() {
  const val = document.getElementById("input-auth").value;
  document.getElementById("group-creds").classList.toggle("hidden", val !== "basic");
}

// ── Start scan ─────────────────────────────────────────────────────────────
async function startScan() {
  const btn = document.getElementById("btn-start");

  if (currentMode === "url" && !document.getElementById("input-url").value.trim()) {
    pushLog("system", "Enter a target URL first.", "error");
    return;
  }
  if (currentMode === "source_code" && !document.getElementById("input-code").value.trim()) {
    pushLog("system", "Paste some source code first.", "error");
    return;
  }

  btn.disabled = true;
  btn.textContent = "Starting…";

  // Reset log panel
  document.getElementById("log-body").innerHTML = "";
  document.getElementById("agent-pills").innerHTML = "";
  document.getElementById("log-panel").classList.remove("hidden");
  setStatusBadge("Running");
  activeAgents.clear();
  allFindings = [];
  allPayloads = [];

  const scanMode = document.querySelector('input[name="scan_mode"]:checked').value;
  const authType = document.getElementById("input-auth").value;
  const strategy = document.getElementById("input-strategy").value;

  const customPayloads = document.getElementById("input-payloads").value
    .split("\n")
    .map(s => s.trim())
    .filter(Boolean);

  const payload = {
    input_mode:      currentMode,
    raw_url:         currentMode === "url"         ? document.getElementById("input-url").value.trim()  : null,
    source_code:     currentMode === "source_code" ? document.getElementById("input-code").value        : null,
    language:        currentMode === "source_code" ? document.getElementById("input-lang").value        : null,
    container_port:  currentMode === "source_code" ? parseInt(document.getElementById("input-port").value || "0", 10) || null : null,
    scan_mode:       scanMode,
    strategy:        strategy,
    auth_type:       authType,
    username:        authType === "basic" ? document.getElementById("input-user").value : null,
    password:        authType === "basic" ? document.getElementById("input-pass").value : null,
    custom_payloads: customPayloads,
  };

  try {
    const res  = await fetch("/api/scan", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify(payload) });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || "request failed");
    }
    const data = await res.json();
    activeScanId = data.scan_id;

    pushLog("system", `Scan started — ID: ${activeScanId.slice(0,8)}…`, "info");
    startSSE(activeScanId);

    btn.disabled = false;
    btn.innerHTML = '<svg viewBox="0 0 20 20"><polygon points="5,3 19,10 5,17" fill="currentColor"/></svg> Start Scan';
  } catch (err) {
    pushLog("system", `Failed to start scan: ${err}`, "error");
    btn.disabled = false;
    btn.innerHTML = '<svg viewBox="0 0 20 20"><polygon points="5,3 19,10 5,17" fill="currentColor"/></svg> Start Scan';
  }
}

// ── SSE streaming ──────────────────────────────────────────────────────────
function startSSE(scanId) {
  if (sseSource) sseSource.close();
  sseRetryCount = 0;
  connectSSE(scanId);
}

function connectSSE(scanId) {
  sseSource = new EventSource(`/api/scan/${scanId}/stream`);

  sseSource.onopen = () => {
    sseRetryCount = 0; // reset once we're connected again
  };

  sseSource.onmessage = e => {
    const entry = JSON.parse(e.data);

    if (entry.message === "__done__") {
      sseSource.close();
      loadReport(scanId);
      return;
    }

    pushLog(entry.agent, entry.message, entry.level || "info");
    trackAgent(entry.agent);
  };

  sseSource.onerror = () => {
    sseSource.close();

    // Don't just die -- the scan itself is very likely still running
    // fine server-side (scans take 30-90+ min; transient network drops,
    // laptop sleep, and proxy idle timeouts are normal over that long).
    // Check status directly and reconnect instead of giving up.
    sseRetryCount++;
    if (sseRetryCount > SSE_MAX_RETRIES) {
      pushLog("system", "Lost connection to scan and gave up reconnecting. The scan may still be running — check History.", "error");
      return;
    }

    pushLog("system", `Connection interrupted, reconnecting… (attempt ${sseRetryCount})`, "info");

    setTimeout(async () => {
      // If the scan already finished while we were disconnected, load
      // the report directly instead of reopening a stream that will
      // immediately hit __done__ anyway.
      try {
        const res = await fetch(`/api/scan/${scanId}/report`);
        if (res.ok) {
          const data = await res.json();
          if (data.status === "done" || data.status === "error") {
            loadReport(scanId);
            return;
          }
        }
      } catch (_) {
        // report check failed too -- just try the stream again below
      }
      connectSSE(scanId);
    }, 2000);
  };
}

// ── Log rendering ─────────────────────────────────────────────────────────
function pushLog(agent, message, level) {
  const body = document.getElementById("log-body");
  const row  = document.createElement("div");
  row.className = `log-entry ${level}`;
  row.innerHTML = `<span class="log-agent">[${agent}]</span><span class="log-msg">${escHtml(message)}</span>`;
  body.appendChild(row);
  body.scrollTop = body.scrollHeight;
}

// ── Agent pill tracking ────────────────────────────────────────────────────
function trackAgent(agent) {
  if (agent === "system" || activeAgents.has(agent)) return;
  activeAgents.add(agent);
  const pills = document.getElementById("agent-pills");
  const pill  = document.createElement("span");
  pill.className = "pill";
  pill.id = `pill-${agent}`;
  pill.textContent = agent.replace("_agent", "");
  pills.appendChild(pill);
}

function markAgentDone(agent) {
  const pill = document.getElementById(`pill-${agent}`);
  if (pill) pill.classList.add("done");
}

// ── Status badge ──────────────────────────────────────────────────────────
function setStatusBadge(text, cls = "") {
  const badge = document.getElementById("status-badge");
  badge.textContent = text;
  badge.className = `status-badge ${cls}`;
}

// ── Load report & switch to results view ──────────────────────────────────
async function loadReport(scanId) {
  setStatusBadge("Done", "done");

  try {
    const res    = await fetch(`/api/scan/${scanId}/report`);
    const data   = await res.json();
    const report = data.report || {};

    allFindings = report.findings || [];
    allPayloads = report.payloads || [];
    lastReport  = report;
    resetSeverityFilter();

    // Summary counts
    const bySev = report.by_severity || {};
    document.getElementById("cnt-critical").textContent = bySev.critical || 0;
    document.getElementById("cnt-high").textContent     = bySev.high     || 0;
    document.getElementById("cnt-medium").textContent   = bySev.medium   || 0;
    document.getElementById("cnt-low").textContent      = bySev.low      || 0;
    document.getElementById("cnt-info").textContent     = bySev.info     || 0;

    document.getElementById("results-target").textContent = report.target || "—";

    // Agents run pills
    const agentsEl = document.getElementById("agents-run-pills");
    agentsEl.innerHTML = "";
    (report.agents_run || []).forEach(a => {
      const p = document.createElement("span");
      p.className = "pill done";
      p.textContent = a.replace("_agent", "");
      agentsEl.appendChild(p);
    });

    renderFindings(allFindings);
    renderPayloads(allPayloads);

    // Switch to results view
    document.querySelectorAll(".nav-link").forEach(l => l.classList.remove("active"));
    document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
    document.querySelector('[data-view="results"]').classList.add("active");
    document.getElementById("view-results").classList.add("active");

    pushLog("system", `Report loaded — ${allFindings.length} total findings.`, "info");
  } catch (err) {
    pushLog("system", `Could not load report: ${err}`, "error");
    setStatusBadge("Error", "error");
  }
}

// ── Findings table ─────────────────────────────────────────────────────────
function renderFindings(findings) {
  const tbody  = document.getElementById("findings-body");
  const noEl   = document.getElementById("no-findings");
  tbody.innerHTML = "";

  if (!findings.length) {
    noEl.classList.remove("hidden");
    return;
  }
  noEl.classList.add("hidden");

  findings.forEach((f, idx) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><span class="sev sev-${f.severity}">${f.severity}</span></td>
      <td>${escHtml(f.vuln_class || "—")}</td>
      <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(f.endpoint || '')}">${escHtml(f.endpoint || "—")}</td>
      <td>${escHtml(f.parameter || "—")}</td>
      <td><span class="pill">${escHtml(f.source_agent || "—")}</span></td>
      <td>${f.confirmed ? "✔" : "—"}</td>
      <td><button class="btn-detail" onclick="openModal(${idx})">Detail</button></td>
    `;
    tbody.appendChild(tr);
  });
}

function filterFindings() {
  const sev  = document.getElementById("filter-severity").value;
  const cls  = document.getElementById("filter-class").value;
  const filtered = allFindings.filter(f =>
    (!sev || f.severity  === sev) &&
    (!cls || f.vuln_class === cls)
  );
  renderFindings(filtered);
  highlightSelectedCard(sev);
}

// ── Summary card → severity filter ─────────────────────────────────────────
function filterBySeverity(sev) {
  const sevSelect = document.getElementById("filter-severity");
  // Clicking the already-active card clears the filter (toggle behavior)
  const nowSev = sevSelect.value === sev ? "" : sev;
  sevSelect.value = nowSev;
  filterFindings();

  const table = document.getElementById("findings-table");
  if (table) table.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function resetSeverityFilter() {
  const sevSelect = document.getElementById("filter-severity");
  if (sevSelect) sevSelect.value = "";
  highlightSelectedCard("");
}

function highlightSelectedCard(sev) {
  document.querySelectorAll(".summary-card").forEach(c => c.classList.remove("selected"));
  if (sev) {
    const card = document.getElementById(`card-${sev}`);
    if (card) card.classList.add("selected");
  }
}

// ── Payloads table ──────────────────────────────────────────────────────────
function renderPayloads(payloads) {
  const tbody = document.getElementById("payloads-body");
  const noEl  = document.getElementById("no-payloads");
  tbody.innerHTML = "";

  // payload_agent entries look like:
  //   { type: "generated_payload", vuln_class, payload, target_file, target_line }
  // custom ones added from the UI look like:
  //   { type: "generated_payload", vuln_class: "custom", payload, source: "user" }
  const rows = (payloads || []).filter(p => p && p.payload);

  if (!rows.length) {
    noEl.classList.remove("hidden");
    return;
  }
  noEl.classList.add("hidden");

  rows.forEach(p => {
    const tr = document.createElement("tr");
    const targetLoc = p.target_file
      ? `${escHtml(p.target_file)}${p.target_line ? ":" + p.target_line : ""}`
      : "—";
    tr.innerHTML = `
      <td>${escHtml(p.vuln_class || "—")}</td>
      <td class="payload-cell" title="${escHtml(p.payload)}">${escHtml(p.payload)}</td>
      <td>${escHtml(p.source || "vigolium/payload_agent")}</td>
      <td>${targetLoc}</td>
    `;
    tbody.appendChild(tr);
  });
}

// ── Finding modal ──────────────────────────────────────────────────────────
function openModal(idx) {
  const f = allFindings[idx];
  if (!f) return;

  document.getElementById("modal-title").textContent = `${f.vuln_class} — ${f.severity.toUpperCase()}`;

  const fields = [
    { label: "Endpoint",    value: f.endpoint     || "—" },
    { label: "Parameter",   value: f.parameter    || "—" },
    { label: "Agent",       value: f.source_agent || "—" },
    { label: "Confirmed",   value: f.confirmed ? "Yes" : "No" },
    { label: "Vuln Class",  value: f.vuln_class   || "—" },
    { label: "Severity",    value: f.severity     || "—" },
    { label: "Confidence",  value: f.confidence   || "—" },
  ];
  const grid = document.getElementById("modal-grid");
  grid.innerHTML = fields.map(fld => `
    <div class="modal-field">
      <label>${escHtml(fld.label)}</label>
      <p>${escHtml(fld.value)}</p>
    </div>
  `).join("");

  document.getElementById("modal-evidence").textContent = f.evidence || "(none)";
  document.getElementById("modal-payload").textContent  = f.payload  || "(none)";
  document.getElementById("modal-overlay").classList.remove("hidden");
}

function closeModal() {
  document.getElementById("modal-overlay").classList.add("hidden");
}

// ── History ────────────────────────────────────────────────────────────────
async function loadHistory() {
  try {
    const res   = await fetch("/api/scans");
    const scans = await res.json();
    const tbody = document.getElementById("history-body");
    const noEl  = document.getElementById("no-history");
    tbody.innerHTML = "";

    if (!scans.length) { noEl.classList.remove("hidden"); return; }
    noEl.classList.add("hidden");

    scans.forEach(s => {
      const dotCls = { running: "dot-running", done: "dot-done", error: "dot-error" }[s.status] || "dot-running";
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${escHtml(s.target || "—")}</td>
        <td><span class="status-dot ${dotCls}"></span>${s.status}</td>
        <td style="font-family:monospace;font-size:11px;color:var(--text-dim)">${s.scan_id.slice(0,12)}…</td>
        <td>${s.status === "done" ? `<button class="btn-view" onclick="viewHistoryScan('${s.scan_id}')">View</button>` : ""}</td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    console.error("History load error", err);
  }
}

async function viewHistoryScan(scanId) {
  activeScanId = scanId;
  await loadReport(scanId);
}

// ── Download report ────────────────────────────────────────────────────────
function downloadReport() {
  if (!lastReport) {
    pushLog("system", "No report loaded to download yet.", "error");
    return;
  }

  const target   = lastReport.target || "—";
  const bySev    = lastReport.by_severity || {};
  const agents   = lastReport.agents_run || [];
  const findings = allFindings || [];
  const payloads = (allPayloads || []).filter(p => p && p.payload);
  const generatedAt = new Date().toLocaleString();

  const sevRow = (label, key) => `
    <div class="s-card s-${key}">
      <div class="s-count">${bySev[key] || 0}</div>
      <div class="s-label">${label}</div>
    </div>`;

  const findingsRows = findings.map(f => `
    <tr>
      <td><span class="sev sev-${f.severity}">${escHtml(f.severity || "—")}</span></td>
      <td>${escHtml(f.vuln_class || "—")}</td>
      <td>${escHtml(f.endpoint || "—")}</td>
      <td>${escHtml(f.parameter || "—")}</td>
      <td>${escHtml(f.source_agent || "—")}</td>
      <td>${f.confirmed ? "Yes" : "No"}</td>
    </tr>
    ${(f.evidence || f.payload) ? `
    <tr class="detail-row">
      <td colspan="6">
        ${f.evidence ? `<div class="detail-block"><strong>Evidence</strong><pre>${escHtml(f.evidence)}</pre></div>` : ""}
        ${f.payload  ? `<div class="detail-block"><strong>Payload</strong><pre>${escHtml(f.payload)}</pre></div>`  : ""}
      </td>
    </tr>` : ""}
  `).join("");

  const payloadRows = payloads.map(p => `
    <tr>
      <td>${escHtml(p.vuln_class || "—")}</td>
      <td class="mono">${escHtml(p.payload)}</td>
      <td>${escHtml(p.source || "vigolium/payload_agent")}</td>
      <td>${p.target_file ? escHtml(p.target_file) + (p.target_line ? ":" + p.target_line : "") : "—"}</td>
    </tr>
  `).join("");

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>DAST Report — ${escHtml(target)}</title>
<style>
  body { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background:#0f1117; color:#e2e8f0; margin:0; padding:40px; }
  h1 { font-size:22px; margin-bottom:4px; }
  .meta { color:#8892a4; font-size:13px; margin-bottom:28px; }
  h2 { font-size:16px; margin:32px 0 12px; border-bottom:1px solid #2a3148; padding-bottom:8px; }
  .summary-row { display:flex; gap:12px; flex-wrap:wrap; margin-bottom:8px; }
  .s-card { background:#161b27; border:1px solid #2a3148; border-radius:10px; padding:16px 22px; text-align:center; min-width:100px; border-top-width:3px; }
  .s-count { font-size:26px; font-weight:800; }
  .s-label { font-size:11px; color:#8892a4; text-transform:uppercase; letter-spacing:.05em; margin-top:2px; }
  .s-critical{border-top-color:#ff4d6d;} .s-critical .s-count{color:#ff4d6d;}
  .s-high{border-top-color:#ff7c43;} .s-high .s-count{color:#ff7c43;}
  .s-medium{border-top-color:#ffd166;} .s-medium .s-count{color:#ffd166;}
  .s-low{border-top-color:#06d6a0;} .s-low .s-count{color:#06d6a0;}
  .s-info{border-top-color:#4ecdc4;} .s-info .s-count{color:#4ecdc4;}
  .pill { display:inline-block; padding:3px 10px; border-radius:20px; font-size:11px; font-weight:600; background:rgba(108,99,255,0.12); color:#6c63ff; border:1px solid rgba(108,99,255,0.3); margin:2px; }
  table { width:100%; border-collapse:collapse; font-size:13px; margin-top:8px; }
  th { text-align:left; padding:10px 12px; font-size:11px; color:#8892a4; text-transform:uppercase; letter-spacing:.05em; border-bottom:1px solid #2a3148; }
  td { padding:10px 12px; border-bottom:1px solid #2a3148; vertical-align:top; }
  .detail-row td { border-bottom:1px solid #2a3148; background:rgba(255,255,255,0.02); }
  .detail-block { margin-bottom:8px; }
  .detail-block strong { font-size:11px; color:#8892a4; text-transform:uppercase; }
  pre { background:#0f1117; border:1px solid #2a3148; border-radius:6px; padding:10px; font-size:12px; white-space:pre-wrap; word-break:break-all; margin-top:4px; }
  .mono { font-family:Consolas,'Fira Code',monospace; font-size:12px; }
  .sev { display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:700; text-transform:uppercase; }
  .sev-critical{background:rgba(255,77,109,.15);color:#ff4d6d;}
  .sev-high{background:rgba(255,124,67,.15);color:#ff7c43;}
  .sev-medium{background:rgba(255,209,102,.15);color:#ffd166;}
  .sev-low{background:rgba(6,214,160,.15);color:#06d6a0;}
  .sev-info{background:rgba(78,205,196,.15);color:#4ecdc4;}
  .empty { color:#8892a4; font-size:13px; padding:16px 0; }
  @media print { body { background:#fff; color:#111; } }
</style>
</head>
<body>
  <h1>DAST Scan Report</h1>
  <div class="meta">Target: ${escHtml(target)} &nbsp;•&nbsp; Generated: ${escHtml(generatedAt)} &nbsp;•&nbsp; Scan ID: ${escHtml(activeScanId || "—")}</div>

  <h2>Summary</h2>
  <div class="summary-row">
    ${sevRow("Critical", "critical")}
    ${sevRow("High", "high")}
    ${sevRow("Medium", "medium")}
    ${sevRow("Low", "low")}
    ${sevRow("Info", "info")}
  </div>

  <h2>Agents Run</h2>
  <div>${agents.length ? agents.map(a => `<span class="pill">${escHtml(a.replace("_agent",""))}</span>`).join("") : '<span class="empty">No agents recorded.</span>'}</div>

  <h2>Findings (${findings.length})</h2>
  ${findings.length ? `
  <table>
    <thead><tr><th>Severity</th><th>Type</th><th>Endpoint</th><th>Parameter</th><th>Agent</th><th>Confirmed</th></tr></thead>
    <tbody>${findingsRows}</tbody>
  </table>` : '<div class="empty">No findings recorded.</div>'}

  <h2>Payloads (${payloads.length})</h2>
  ${payloads.length ? `
  <table>
    <thead><tr><th>Vuln Class</th><th>Payload</th><th>Source</th><th>Target File / Line</th></tr></thead>
    <tbody>${payloadRows}</tbody>
  </table>` : '<div class="empty">No payloads recorded.</div>'}

</body>
</html>`;

  const blob = new Blob([html], { type: "text/html" });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement("a");
  const safeTarget = (target || "report").replace(/[^a-z0-9._-]+/gi, "_").slice(0, 60);
  a.href = url;
  a.download = `dast-report-${safeTarget}-${(activeScanId || "").slice(0,8) || Date.now()}.html`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);

  pushLog("system", "Report downloaded.", "info");
}

// ── Utilities ──────────────────────────────────────────────────────────────
function escHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}