"use strict";

const $ = (sel) => document.querySelector(sel);
const el = (tag, cls, txt) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (txt !== undefined) e.textContent = txt;
  return e;
};

let STATE = null;
let POLL_MS = 4000;
let wlKey = null; // promote key currently in the whitelist modal

function toast(msg, isErr) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast" + (isErr ? " err" : "");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => (t.className = "toast hidden"), 3500);
}

async function api(path, opts) {
  const r = await fetch(path, Object.assign({ headers: { "Content-Type": "application/json" } }, opts));
  let data = null;
  try { data = await r.json(); } catch (_) {}
  if (!r.ok) throw new Error((data && data.error) || ("HTTP " + r.status));
  return data;
}

function post(key, action, body) {
  return api(`/api/promotes/${encodeURIComponent(key)}/${action}`, {
    method: "POST", body: JSON.stringify(body || {}),
  });
}

/* ---------- rendering ---------- */
function confStr(c) {
  return typeof c === "number" ? c.toFixed(2) : (c || "?");
}

function renderStats(targets) {
  const strip = $("#stats");
  strip.innerHTML = "";
  for (const t of targets) {
    const card = el("div", "stat-card");
    const name = el("a", "name name-link");
    name.href = "#/target/" + encodeURIComponent(t.name);
    name.title = "open " + t.name + " details";
    const dot = el("span", "dot " + (t.timer_active === true ? "on" : t.timer_active === false ? "off" : ""));
    dot.title = t.timer_active === null ? "timer state unknown" : (t.timer_active ? "watch timer active" : "watch timer inactive");
    name.append(dot, document.createTextNode(t.name));
    card.append(name);

    const row = el("div", "stat-row");
    const w = el("div");
    const wbig = el("div", "stat-big " + (t.waiting_for_llm > 0 ? "waiting" : "zero"), String(t.waiting_for_llm || 0));
    w.append(wbig, el("div", "stat-label", "waiting"));
    const o = el("div");
    o.style.textAlign = "right";
    o.append(el("div", "stat-big " + (t.open_promotes > 0 ? "" : "zero"), String(t.open_promotes || 0)),
             el("div", "stat-label", "open promotes"));
    row.append(w, o);
    card.append(row);

    if (t.pending && t.pending.status) {
      card.append(el("div", "pending-note", `⏳ ${t.pending.status} · ${t.pending.range || ""}`));
    }
    card.append(el("div", "stat-meta", t.last_sha ? ("HEAD " + t.last_sha) : "no baseline yet"));
    strip.append(card);
  }
}

function verdictBlock(claude) {
  const v = el("div", "verdict");
  if (claude.error) {
    v.append(el("span", "badge error", "triage error"));
    v.append(el("div", "why", claude.error));
    return v;
  }
  const verd = (claude.verdict || "?");
  const badge = el("span", "badge " + verd, `Claude: ${verd}` + (claude.confidence != null ? ` (${confStr(claude.confidence)})` : ""));
  v.append(badge);
  if (claude.reasoning) v.append(el("div", "why", claude.reasoning));
  const wl = claude.whitelist;
  if (wl && (wl.recommend || wl.risk)) {
    const rec = (wl.recommend || "").toLowerCase();
    const box = el("div", "wl-opinion " + (rec || ""));
    const head = el("div", "wl-head");
    head.append(el("span", "wl-rec", "Whitelist: " + (wl.recommend || "?")));
    box.append(head);
    if (wl.risk) box.append(el("div", "wl-risk", "⚠ " + wl.risk));
    v.append(box);
  }
  return v;
}

function compactCard(p) {
  // greyed, single-line row for terminal archive states (kept / whitelisted)
  const c = el("div", "card compact dim");
  c.append(el("span", "mini-badge " + p.status, p.status === "whitelisted" ? "whitelisted" : "kept"));
  c.append(el("span", "loc mini", `${p.target} · ${p.file}:${p.line != null ? p.line : "?"}`));
  if (p.status === "whitelisted" && p.whitelist_id) c.append(el("span", "mini-id", "→ " + p.whitelist_id));
  const a = el("div", "actions mini");
  const b = el("button", "btn small", "Restore");
  b.onclick = () => doRestore(p.key);
  a.append(b);
  c.append(a);
  return c;
}

function card(p) {
  if (p.section === "archive" && (p.status === "kept" || p.status === "whitelisted"))
    return compactCard(p);
  const c = el("div", "card" + (p.triaging ? " triaging" : ""));
  const top = el("div", "card-top");
  top.append(el("span", "tag target", p.target || "?"));
  if (p.bug_class) top.append(el("span", "tag cls", p.bug_class));
  if (p.confidence != null) top.append(el("span", "tag conf", "conf " + confStr(p.confidence)));
  c.append(top);

  c.append(el("div", "loc", p.file ? `${p.file}:${p.line != null ? p.line : "?"}` : (p.id || "?")));
  if (p.boundary) c.append(el("div", "boundary", "boundary: " + p.boundary));
  if (p.reason) c.append(el("div", "reason", p.reason));
  if (p.origin) c.append(el("div", "origin", "origin: " + p.origin));

  if (p.triaging) {
    const v = el("div", "verdict");
    v.append(el("span", "badge spin", "⚡ Claude is triaging…"));
    c.append(v);
  } else if (p.claude) {
    c.append(verdictBlock(p.claude));
  }
  if (p.whitelist_id) {
    const w = el("div", "origin", "whitelisted → " + p.whitelist_id);
    c.append(w);
  }

  c.append(actions(p));
  return c;
}

function actions(p) {
  const a = el("div", "actions");
  const mk = (label, cls, fn) => { const b = el("button", "btn " + cls, label); b.onclick = fn; return b; };

  if (p.section === "inbox") {
    const tb = mk(p.triaging ? "triaging…" : "⚡ Triage with Claude", "btn-claude", () => doTriage(p.key));
    if (p.triaging) tb.disabled = true;
    a.append(tb);
    a.append(mk("→ Human review", "btn-review", () => doStatus(p.key, "in-review")));
    a.append(mk("Resolve", "", () => doStatus(p.key, "resolved")));
    a.append(mk("Whitelist", "btn-ok", () => openWhitelist(p)));
  } else if (p.section === "review") {
    a.append(mk("⚡ Re-triage", "btn-claude", () => doTriage(p.key)));
    a.append(mk("Resolve", "", () => doStatus(p.key, "resolved")));
    a.append(mk("Whitelist", "btn-ok", () => openWhitelist(p)));
    a.append(mk("← Inbox", "", () => doStatus(p.key, "new")));
  } else { // archive, status=resolved (kept/whitelisted render as compactCard)
    a.append(mk("Whitelist", "btn-ok", () => openWhitelist(p)));
    a.append(mk("Won't whitelist", "btn-keep", () => doStatus(p.key, "kept")));
    a.append(mk("Restore", "", () => doRestore(p.key)));
  }
  return a;
}

function render() {
  if (!STATE) return;
  renderStats(STATE.targets || []);
  $("#gen").textContent = STATE.generated ? ("updated " + STATE.generated.replace("T", " ")) : "";
  const link = $("#omniroute");
  link.href = STATE.omniroute_url || "#";
  link.title = STATE.omniroute_url || "";

  const buckets = { inbox: [], review: [], archive: [] };
  for (const p of STATE.promotes || []) (buckets[p.section] || buckets.inbox).push(p);

  for (const sec of ["inbox", "review", "archive"]) {
    const box = $("#col-" + sec);
    box.innerHTML = "";
    $("#count-" + sec).textContent = buckets[sec].length;
    if (!buckets[sec].length) { box.append(el("div", "empty", "nothing here")); continue; }
    for (const p of buckets[sec]) box.append(card(p));
  }

  const ta = $("#triage-all");
  const inboxUntriaged = buckets.inbox.filter((p) => !p.triaging && !p.claude);
  ta.disabled = !STATE.claude_available || inboxUntriaged.length === 0;
  ta.textContent = STATE.claude_available
    ? `⚡ Triage inbox with Claude (${inboxUntriaged.length})`
    : "claude CLI not found";
}

/* ---------- actions ---------- */
async function doTriage(key) {
  try {
    await post(key, "triage");
    toast("Queued for Claude gate-3 — watch for the verdict.");
    bumpPoll();
    await refresh();
  } catch (e) { toast(e.message, true); }
}
async function doStatus(key, status) {
  try { await post(key, "status", { status }); await refresh(); }
  catch (e) { toast(e.message, true); }
}
async function doRestore(key) {
  try { await post(key, "restore"); await refresh(); }
  catch (e) { toast(e.message, true); }
}

/* whitelist modal */
function openWhitelist(p) {
  wlKey = p.key;
  $("#modal-sub").textContent = `${p.target} · ${p.file}:${p.line} · ${p.bug_class || ""}`;
  const warn = $("#wl-warn");
  const wl = p.claude && p.claude.whitelist;
  if (wl && (wl.risk || wl.recommend)) {
    const rec = (wl.recommend || "?").toLowerCase();
    warn.className = "wl-warn " + rec;
    warn.innerHTML = "";
    warn.append(el("div", "wl-warn-head", `Claude's whitelist call: ${wl.recommend || "?"}`));
    if (wl.risk) warn.append(el("div", "wl-warn-risk", "What a whitelist could miss: " + wl.risk));
  } else {
    warn.className = "wl-warn hidden";
  }
  $("#wl-kind").value = "instance";
  $("#wl-glob").value = "";
  $("#wl-regex").value = "";
  const sug = p.claude && p.claude.suggested_disposition;
  $("#wl-lesson").value = (sug && sug.lesson) || (p.claude && p.claude.reasoning) || "";
  $("#wl-rationale").value = "";
  $("#wl-error").className = "error hidden";
  $("#wl-pattern-fields").className = "hidden";
  $("#modal").className = "modal";
}
function closeWhitelist() { $("#modal").className = "modal hidden"; wlKey = null; }

async function confirmWhitelist() {
  if (!wlKey) return;
  const kind = $("#wl-kind").value;
  const body = {
    kind,
    lesson: $("#wl-lesson").value.trim() || undefined,
    rationale: $("#wl-rationale").value.trim() || undefined,
  };
  if (kind === "pattern") {
    body.file_glob = $("#wl-glob").value.trim() || undefined;
    body.snippet_regex = $("#wl-regex").value.trim() || undefined;
  }
  try {
    const r = await post(wlKey, "whitelist", body);
    closeWhitelist();
    toast("Whitelisted → " + r.disposition_id + " (" + r.message + ")");
    await refresh();
  } catch (e) {
    const err = $("#wl-error");
    err.textContent = e.message;
    err.className = "error";
  }
}

/* ---------- detail (per-project) view ---------- */
function currentRoute() {
  const m = (location.hash || "#/").match(/^#\/target\/(.+)$/);
  return m ? { view: "detail", name: decodeURIComponent(m[1]) } : { view: "main" };
}

function applyRoute() {
  const r = currentRoute();
  const main = $("#main-view"), detail = $("#detail-view");
  if (r.view === "detail") {
    main.classList.add("hidden");
    detail.classList.remove("hidden");
    renderDetail(r.name);
  } else {
    detail.classList.add("hidden");
    main.classList.remove("hidden");
    render();
  }
}

async function renderDetail(name) {
  const box = $("#detail-view");
  if (!box.dataset.name || box.dataset.name !== name) {
    box.innerHTML = "";
    box.append(el("div", "detail-loading", "Loading " + name + "…"));
    box.dataset.name = name;
  }
  let d;
  try { d = await api("/api/target/" + encodeURIComponent(name)); }
  catch (e) { box.innerHTML = ""; box.append(el("div", "error", "Failed: " + e.message)); return; }

  const head = el("div", "detail-head");
  head.append(el("span", "dot " + (d.timer_active === true ? "on" : d.timer_active === false ? "off" : "")));
  head.append(el("h2", "", d.name));
  if (d.asset) head.append(el("span", "detail-asset", d.asset));

  const meta = el("div", "detail-meta");
  if (d.branch) meta.append(el("span", "", "branch " + d.branch));
  if (d.rule_profile) meta.append(el("span", "", "profile " + d.rule_profile));
  if (d.last_sha) meta.append(el("span", "", "HEAD " + d.last_sha));

  const grid = el("div", "detail-grid");
  const stat = (label, val, sub) => {
    const c = el("div", "detail-stat");
    c.append(el("div", "detail-stat-val", val == null ? "—" : String(val)));
    c.append(el("div", "detail-stat-label", label));
    if (sub) c.append(el("div", "detail-stat-sub", sub));
    return c;
  };
  grid.append(stat("total promotes", d.total_promotes));
  grid.append(stat("total scans", d.total_scans));
  grid.append(stat("waiting · OmniRoute/Gemini", d.waiting_for_llm));
  grid.append(stat("time since last promote", d.last_promote_age || "—",
    d.last_promote_is_enrollment ? "none yet — since enrollment" : null));
  grid.append(stat("time since last scan", d.last_scan_age || "—"));
  grid.append(stat("enrolled on", d.enrolled_on || "—", d.enrolled_age));

  const sp = el("div", "detail-prompt");
  sp.append(el("h3", "", "System prompt sent to Gemini (via OmniRoute)"));
  const pre = el("pre", "prompt-pre");
  pre.textContent = d.system_prompt || "";
  sp.append(pre);

  const back = el("button", "btn back-btn", "← Back to dashboard");
  back.onclick = () => { location.hash = "#/"; };

  box.innerHTML = "";
  box.append(head, meta, grid, sp, back);
}

/* ---------- polling ---------- */
async function refresh() {
  try {
    STATE = await api("/api/state");
    if (currentRoute().view === "main") render();
  } catch (e) {
    toast("refresh failed: " + e.message, true);
  }
}
function bumpPoll() {
  // poll faster for a short while after kicking off background work
  POLL_MS = 1500;
  clearTimeout(bumpPoll._t);
  bumpPoll._t = setTimeout(() => (POLL_MS = 4000), 20000);
}
function loop() { refresh().finally(() => setTimeout(loop, POLL_MS)); }

/* ---------- wire up ---------- */
$("#wl-kind").addEventListener("change", (e) => {
  $("#wl-pattern-fields").className = e.target.value === "pattern" ? "" : "hidden";
});
$("#wl-cancel").addEventListener("click", closeWhitelist);
$("#wl-confirm").addEventListener("click", confirmWhitelist);
$("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeWhitelist(); });
$("#triage-all").addEventListener("click", async () => {
  if (!STATE) return;
  const targets = (STATE.promotes || []).filter((p) => p.section === "inbox" && !p.triaging && !p.claude);
  for (const p of targets) { try { await post(p.key, "triage"); } catch (_) {} }
  toast(`Queued ${targets.length} promote(s) for Claude.`);
  bumpPoll();
  await refresh();
});

window.addEventListener("hashchange", applyRoute);

loop();
applyRoute();
