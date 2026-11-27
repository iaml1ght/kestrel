"""Self-contained dashboard HTML. No CDN, no innerHTML, no template engine."""
from __future__ import annotations

import html

STYLE = """
:root { color-scheme: dark; --bg:#0b0f14; --panel:#111820; --line:#223140; --text:#dbe7f3; --muted:#7f93a8; --accent:#45d6a8; --warn:#ffc857; --bad:#ff6b6b; --good:#45d6a8; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:14px/1.45 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
header { display:flex; align-items:center; gap:12px; padding:14px 20px; border-bottom:1px solid var(--line); position:sticky; top:0; background:rgba(11,15,20,.94); backdrop-filter:blur(6px); z-index:2; }
h1 { font-size:15px; letter-spacing:.08em; margin:0; font-weight:600; }
.dot { width:8px; height:8px; border-radius:50%; background:var(--muted); }
.dot.on { background:var(--good); box-shadow:0 0 8px var(--good); }
.spacer { flex:1; }
.muted { color:var(--muted); }
.small { font-size:12px; }
main { max-width:1400px; margin:0 auto; padding:18px; display:grid; grid-template-columns:minmax(0,1.35fr) minmax(320px,.65fr); gap:16px; }
section { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px; min-width:0; }
section h2 { margin:0 0 10px; font-size:13px; letter-spacing:.06em; color:var(--accent); text-transform:uppercase; }
.stack { display:grid; gap:10px; }
.row { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
.grow { flex:1; min-width:0; }
input, select, textarea, button { font:inherit; color:var(--text); background:#0c131a; border:1px solid var(--line); border-radius:7px; padding:8px 10px; }
input:focus, select:focus, textarea:focus { outline:1px solid var(--accent); border-color:var(--accent); }
textarea { resize:vertical; min-height:78px; width:100%; }
button { cursor:pointer; background:#15222d; }
button:hover { border-color:var(--accent); }
button.primary { background:var(--accent); color:#062018; border-color:var(--accent); font-weight:700; }
button.bad { border-color:var(--bad); color:var(--bad); }
button:disabled { opacity:.45; cursor:not-allowed; }
table { width:100%; border-collapse:collapse; font-size:13px; table-layout:fixed; }
th, td { text-align:left; padding:8px 6px; border-bottom:1px solid var(--line); vertical-align:top; overflow-wrap:anywhere; }
th { color:var(--muted); font-weight:500; font-size:11px; letter-spacing:.04em; }
tr:last-child td { border-bottom:0; }
.pill { display:inline-block; padding:1px 7px; border-radius:99px; font-size:11px; border:1px solid var(--line); white-space:nowrap; }
.pill.ok { color:var(--good); border-color:var(--good); }
.pill.no { color:var(--warn); border-color:var(--warn); }
.pill.err { color:var(--bad); border-color:var(--bad); }
.empty { color:var(--muted); padding:10px 0; }
.sev { display:flex; gap:6px; flex-wrap:wrap; margin:8px 0 12px; }
.sev button.active { background:var(--accent); color:#062018; border-color:var(--accent); }
.approval { border:1px solid var(--line); border-radius:8px; padding:10px; margin-bottom:8px; }
.approval .prompt { white-space:pre-wrap; overflow-wrap:anywhere; margin:6px 0; }
.toast { position:fixed; right:16px; bottom:16px; background:#15222d; border:1px solid var(--accent); border-radius:8px; padding:10px 12px; max-width:min(440px,90vw); display:none; z-index:9; }
.toast.show { display:block; }
.toast.err { border-color:var(--bad); }
.login { max-width:380px; margin:14vh auto; }
.login h1 { margin-bottom:14px; }
@media (max-width:960px) { main { grid-template-columns:1fr; } }
"""

BODY = """
<main>
  <section id="sessions-card">
    <div class="row"><h2 class="grow">Sessions</h2><button id="refresh-sessions" type="button">refresh</button></div>
    <div class="stack">
      <table aria-label="Sessions">
        <thead><tr><th style="width:20%">name</th><th style="width:18%">program</th><th style="width:9%">scope</th><th style="width:8%">pkts</th><th style="width:10%">confirmed</th><th style="width:12%">status</th><th style="width:23%">action</th></tr></thead>
        <tbody id="session-rows"></tbody>
      </table>
      <div id="sessions-empty" class="empty">No sessions yet. Import a scope CSV to begin.</div>
    </div>
  </section>
  <section id="import-card">
    <h2>Import scope CSV</h2>
    <form id="upload-form" class="stack">
      <div class="row"><input id="upload-name" class="grow" placeholder="session name (e.g. crapi)" required maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"></div>
      <div class="row"><input id="upload-program" class="grow" placeholder="program name (defaults to session name)" maxlength="120"></div>
      <div class="row"><input id="upload-file" class="grow" type="file" accept=".csv,text/csv" required></div>
      <div class="row"><button class="primary" type="submit">Import draft</button><span class="muted small">Scope stays unauthorized until you approve it.</span></div>
    </form>
  </section>
  <section id="morning-card" style="grid-column:1/-1">
    <div class="row"><h2 class="grow">Morning Report</h2><select id="morning-session" aria-label="Session"></select><button id="morning-load" type="button">load</button></div>
    <div class="sev" id="morning-sev"></div>
    <div id="morning-summary" class="muted small"></div>
    <div style="overflow:auto"><table aria-label="Confirmed findings"><thead><tr><th style="width:10%">sev</th><th style="width:36%">title</th><th style="width:28%">endpoint</th><th style="width:26%">verdict</th></tr></thead><tbody id="morning-rows"></tbody></table></div>
    <div id="morning-empty" class="empty">Select a session and load the report.</div>
  </section>
  <section id="hive-card">
    <div class="row"><h2 class="grow">Hive</h2><span id="hive-state" class="pill">checking</span><button id="refresh-hive" type="button">refresh</button></div>
    <div class="stack" style="margin-bottom:14px">
      <textarea id="prompt-text" placeholder="Task prompt for the hive (e.g. triage the latest BOLA candidates)" maxlength="8000"></textarea>
      <div class="row"><select id="prompt-bot"><option value="hunter">hunter</option><option value="boss">boss</option><option value="dev">dev</option><option value="judge">judge</option></select><button id="prompt-send" class="primary" type="button">Send task</button></div>
    </div>
    <h2>Approval queue</h2>
    <div id="approvals"></div>
    <div id="approvals-empty" class="empty">Nothing waiting.</div>
  </section>
</main>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
"""

SCRIPT = """
(function(){
  "use strict";
  var actor = "__ACTOR__";
  var state = { sessions: [], morningSession: "", severity: "CRITICAL" };
  var SEVS = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"];
  function el(tag, cls, text) { var n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = String(text); return n; }
  function toast(msg, bad) { var t = document.getElementById("toast"); t.textContent = msg; t.className = "toast show" + (bad ? " err" : ""); clearTimeout(t._timer); t._timer = setTimeout(function(){ t.className = "toast"; }, 4500); }
  function api(path, opts) {
    opts = opts || {};
    var headers = Object.assign({"X-Requested-With":"reconflow-dashboard"}, opts.headers || {});
    var init = {method: opts.method || "GET", headers: headers, credentials: "same-origin"};
    if (opts.body !== undefined) { init.body = opts.body; if (!(opts.body instanceof FormData)) init.headers["Content-Type"] = "application/json"; }
    return fetch(path, init).then(function(r){ return r.json().catch(function(){ return {ok:false,error:"invalid response"}; }).then(function(data){ if (!r.ok || data.ok === false) throw new Error(data.error || ("HTTP " + r.status)); return data; }); });
  }
  function pill(text, cls) { return el("span", "pill " + (cls || ""), text); }
  function renderSessions() {
    var body = document.getElementById("session-rows");
    body.replaceChildren();
    document.getElementById("sessions-empty").style.display = state.sessions.length ? "none" : "block";
    var select = document.getElementById("morning-session");
    var current = select.value;
    select.replaceChildren();
    state.sessions.forEach(function(s){
      var tr = el("tr");
      tr.appendChild(el("td", "", s.name));
      tr.appendChild(el("td", "", s.program));
      var scope = el("td"); scope.appendChild(pill(s.authorized ? "authorized" : "draft", s.authorized ? "ok" : "no")); tr.appendChild(scope);
      tr.appendChild(el("td", "", s.packets));
      tr.appendChild(el("td", "", s.confirmed));
      var status = el("td"); status.appendChild(pill(s.error ? "invalid" : (s.authorized ? "live" : "review"), s.error ? "err" : (s.authorized ? "ok" : "no"))); tr.appendChild(status);
      var action = el("td");
      var btn = el("button", "primary", s.authorized ? "re-approve" : "Approve");
      btn.type = "button";
      btn.addEventListener("click", function(){ approve(s.name, btn); });
      action.appendChild(btn);
      tr.appendChild(action);
      body.appendChild(tr);
      var option = el("option", "", s.name); option.value = s.name; select.appendChild(option);
    });
    if (current && state.sessions.some(function(s){ return s.name === current; })) select.value = current;
    if (!state.morningSession && state.sessions.length) state.morningSession = state.sessions[0].name;
    if (state.morningSession) select.value = state.morningSession;
  }
  function loadSessions() { return api("/api/sessions").then(function(data){ state.sessions = data.sessions || []; renderSessions(); }); }
  function approve(name, btn) {
    btn.disabled = true;
    api("/api/sessions/" + encodeURIComponent(name) + "/approve", {method:"POST", body: JSON.stringify({actor: actor})})
      .then(function(){ toast("Scope approved: " + name); return loadSessions(); })
      .catch(function(err){ toast("Approval failed: " + err.message, true); })
      .then(function(){ btn.disabled = false; });
  }
  function upload(ev) {
    ev.preventDefault();
    var name = document.getElementById("upload-name").value.trim();
    var program = document.getElementById("upload-program").value.trim() || name;
    var file = document.getElementById("upload-file").files[0];
    if (!name || !file) { toast("Session name and CSV are required", true); return; }
    var fd = new FormData();
    fd.append("name", name); fd.append("program", program); fd.append("file", file);
    api("/api/sessions/upload", {method:"POST", body: fd})
      .then(function(data){ toast("Imported " + data.session.program + " (" + data.session.scope_path + ")"); document.getElementById("upload-form").reset(); return loadSessions(); })
      .catch(function(err){ toast("Import failed: " + err.message, true); });
  }
  function renderSeverities() {
    var box = document.getElementById("morning-sev"); box.replaceChildren();
    ["ALL"].concat(SEVS).forEach(function(sev){
      var b = el("button", sev === state.severity ? "active" : "", sev); b.type = "button";
      b.addEventListener("click", function(){ state.severity = sev; renderSeverities(); loadMorning(); });
      box.appendChild(b);
    });
  }
  function loadMorning() {
    var name = document.getElementById("morning-session").value;
    if (!name) { toast("No session selected", true); return; }
    state.morningSession = name;
    var path = "/api/sessions/" + encodeURIComponent(name) + "/morning";
    if (state.severity !== "ALL") path += "?severity=" + encodeURIComponent(state.severity);
    api(path).then(function(data){
      var d = data.digest || {};
      var ov = d.overview || {};
      var summary = document.getElementById("morning-summary");
      summary.textContent = "exchanges=" + (ov.exchanges_logged || 0) + "  confirmed=" + (ov.confirmed_total || 0) + "  suspect=" + (ov.suspect_total || 0) + "  hypotheses=" + (ov.hypotheses_total || 0) + "  filter=" + (d.filter || "ALL");
      var body = document.getElementById("morning-rows"); body.replaceChildren();
      var rows = d.confirmed || [];
      document.getElementById("morning-empty").style.display = rows.length ? "none" : "block";
      rows.forEach(function(row){
        var tr = el("tr");
        var sev = el("td"); sev.appendChild(pill(row.severity || "INFO", String(row.severity || "").toLowerCase())); tr.appendChild(sev);
        tr.appendChild(el("td", "", row.title || row.id || ""));
        tr.appendChild(el("td", "", row.endpoint || ""));
        tr.appendChild(el("td", "", (row.verdict || "") + (row.gap ? " — " + row.gap : "")));
        body.appendChild(tr);
      });
    }).catch(function(err){ toast("Morning report failed: " + err.message, true); });
  }
  function hiveStatus() {
    api("/api/hive/status").then(function(data){
      var h = data.hive || {}; var s = document.getElementById("hive-state");
      if (h.reachable) { s.textContent = "online"; s.className = "pill ok"; } else { s.textContent = "offline"; s.className = "pill err"; }
    }).catch(function(){ var s = document.getElementById("hive-state"); s.textContent = "offline"; s.className = "pill err"; });
  }
  function loadApprovals() {
    api("/api/hive/approvals").then(function(data){
      var box = document.getElementById("approvals"); box.replaceChildren();
      var rows = data.approvals || [];
      document.getElementById("approvals-empty").style.display = rows.length ? "none" : "block";
      rows.forEach(function(a){
        var card = el("div", "approval");
        var head = el("div", "row");
        head.appendChild(el("strong", "", a.title || a.id || "approval"));
        head.appendChild(el("span", "muted small", a.status || ""));
        card.appendChild(head);
        card.appendChild(el("div", "prompt", a.prompt || a.summary || ""));
        var actions = el("div", "row");
        var yes = el("button", "primary", "Approve"); yes.type = "button";
        var no = el("button", "bad", "Reject"); no.type = "button";
        yes.addEventListener("click", function(){ decide(a.id, true, yes, no); });
        no.addEventListener("click", function(){ decide(a.id, false, yes, no); });
        actions.appendChild(yes); actions.appendChild(no); card.appendChild(actions);
        box.appendChild(card);
      });
    }).catch(function(err){ toast("Approvals unavailable: " + err.message, true); });
  }
  function decide(id, ok, yes, no) {
    if (!id) { toast("Approval id missing", true); return; }
    yes.disabled = true; no.disabled = true;
    api("/api/hive/approvals/" + encodeURIComponent(id), {method:"POST", body: JSON.stringify({ok: ok, note: ok ? "approved from dashboard" : "rejected from dashboard"})})
      .then(function(){ toast(ok ? "Approved" : "Rejected"); loadApprovals(); })
      .catch(function(err){ toast("Decision failed: " + err.message, true); yes.disabled = false; no.disabled = false; });
  }
  function sendPrompt() {
    var text = document.getElementById("prompt-text").value.trim();
    var bot = document.getElementById("prompt-bot").value;
    if (!text) { toast("Prompt is empty", true); return; }
    var btn = document.getElementById("prompt-send"); btn.disabled = true;
    api("/api/hive/prompt", {method:"POST", body: JSON.stringify({prompt: text, bot: bot})})
      .then(function(data){ toast("Task queued: " + ((data.task && (data.task.id || data.task.title)) || "ok")); document.getElementById("prompt-text").value = ""; })
      .catch(function(err){ toast("Prompt failed: " + err.message, true); })
      .then(function(){ btn.disabled = false; });
  }
  document.getElementById("refresh-sessions").addEventListener("click", function(){ loadSessions().catch(function(err){ toast(err.message, true); }); });
  document.getElementById("upload-form").addEventListener("submit", upload);
  document.getElementById("morning-load").addEventListener("click", loadMorning);
  document.getElementById("refresh-hive").addEventListener("click", function(){ hiveStatus(); loadApprovals(); });
  document.getElementById("prompt-send").addEventListener("click", sendPrompt);
  renderSeverities();
  loadSessions().then(function(){ hiveStatus(); loadApprovals(); }).catch(function(err){ toast("Sessions failed: " + err.message, true); });
})();
"""


def render_dashboard(*, token_required: bool = False, actor: str = "dashboard") -> str:
    safe_actor = html.escape(actor or "dashboard")
    body = BODY.replace("__ACTOR__", safe_actor)
    script = SCRIPT.replace("__ACTOR__", safe_actor)
    logout = '<form method="post" action="/logout" style="margin:0"><button type="submit">lock</button></form>' if token_required else ""
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>kestrel // unified console</title><style>" + STYLE + "</style></head><body>"
        "<header><span class=\"dot on\"></span><h1>KESTREL // UNIFIED CONSOLE</h1><span class=\"spacer\"></span>"
        "<span class=\"muted small\">actor " + safe_actor + "</span>" + logout + "</header>"
        + body +
        "<script>" + script + "</script></body></html>"
    )


def render_login(error: str = "") -> str:
    message = '<p class="pill err">' + html.escape(error) + '</p>' if error else '<p class="muted small">Enter the dashboard token configured at startup.</p>'
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>kestrel // login</title><style>" + STYLE + "</style></head><body>"
        "<main><section class=\"login\"><h1>KESTREL // LOCKED</h1>" + message +
        "<form method=\"post\" action=\"/login\" class=\"stack\">"
        "<input type=\"password\" name=\"token\" autocomplete=\"current-password\" placeholder=\"dashboard token\" required>"
        "<button class=\"primary\" type=\"submit\">Unlock</button></form>"
        "</section></main></body></html>"
    )


__all__ = ["render_dashboard", "render_login", "STYLE"]
