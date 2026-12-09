"use strict";
/* Norn Central pages. Plain ES2020. Every API value goes through esc() or textContent; no storage, no inline code. */
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const DONE = ["done", "failed", "cancelled", "timeout"];
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isScalar = (v) => v === null || typeof v !== "object";

/* The dev user lives in the URL hash (#as=name): no browser storage. Extra keys carry "Run again" prefill. */
function parseHash(hash) {
  const q = new URLSearchParams(String(hash || "").replace(/^#/, ""));
  return { as: q.get("as") || "", kind: q.get("kind") || "", params: q.get("params") || "" };
}
const parseAs = (hash) => parseHash(hash).as;

const jsonHtml = (v) => `<details><summary>${esc(Array.isArray(v) ? `list (${v.length})` : "details")}</summary><pre>${esc(JSON.stringify(v, null, 2))}</pre></details>`;
function cellHtml(v) {
  if (isScalar(v)) return esc(v === null || v === "" ? "-" : v);
  if (Array.isArray(v) && v.every(isScalar)) return esc(v.join(", ") || "-");
  return jsonHtml(v);
}
/* Generic result: list of objects -> table; object -> key/value; text -> pre; nested -> collapsible JSON. */
function resultHtml(v) {
  if (v === null || v === undefined || v === "") return '<p class="muted">No result.</p>';
  if (typeof v === "string") return `<pre>${esc(v)}</pre>`;
  if (isScalar(v)) return `<p>${esc(v)}</p>`;
  if (Array.isArray(v)) {
    if (!v.length) return '<p class="muted">Empty.</p>';
    if (v.every(isObj)) {
      const cols = [...new Set(v.flatMap((o) => Object.keys(o)))];
      return `<table><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>${v.map((o) => `<tr>${cols.map((c) => `<td>${cellHtml(o[c])}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
    }
    return jsonHtml(v);
  }
  const keys = Object.keys(v);
  if (!keys.length) return '<p class="muted">Empty.</p>';
  return `<table class="kv"><tbody>${keys.map((k) => {
    const x = v[k];
    const body = Array.isArray(x) && x.length && x.every(isObj) ? resultHtml(x) : cellHtml(x);
    return `<tr><th>${esc(k)}</th><td>${body}</td></tr>`;
  }).join("")}</tbody></table>`;
}
const stateChip = (s) => `<span class="chip${s === "failed" || s === "timeout" ? " warn" : ""}">${esc(s)}</span>`;
const fmtTime = (t) => (t ? new Date(typeof t === "number" && t < 1e12 ? t * 1000 : t).toLocaleString() : "-");

if (typeof module !== "undefined") module.exports = { esc, resultHtml, parseAs, parseHash, stateChip };

/* ---- browser only below ---- */
if (typeof document !== "undefined") {
  const $ = (sel, root = document) => root.querySelector(sel);
  const hashInfo = parseHash(location.hash);
  let me = null;
  let devUser = "";

  function toast(msg, err) {
    const t = document.createElement("div");
    t.className = "toast" + (err ? " err" : "");
    t.textContent = msg;
    $("#toasts").appendChild(t);
    setTimeout(() => t.remove(), 6000);
  }
  class ApiError extends Error {
    constructor(status, body, retry) { super((body && body.error) || `HTTP ${status}`); this.status = status; this.body = body || {}; this.retry = retry; }
  }
  /* The only network call. Headers on every request; the dev user when in dev mode. */
  async function api(path, opts = {}) {
    const headers = { "X-Norn-Client": "1" };
    if (devUser) headers["X-Norn-Dev-User"] = devUser;
    const init = { method: opts.method || "GET", headers, credentials: "same-origin" };
    if (opts.body !== undefined) { init.method = opts.method || "POST"; headers["Content-Type"] = "application/json"; init.body = JSON.stringify(opts.body); }
    const r = await fetch(path, init);
    let body = null;
    try { body = await r.json(); } catch { /* not JSON */ }
    if (!r.ok) throw new ApiError(r.status, body, r.headers.get("Retry-After"));
    return body;
  }
  const post = (path, body) => api(path, { method: "POST", body: body ?? {} });
  /* Local sign-in: a 401 means the session ended (or never began), so go to the sign-in page and come back here. */
  function toLogin() { location.assign(`/login?next=${encodeURIComponent(location.pathname + location.search)}`); }
  /* One place that turns an API error into what the user sees. A 401 in local mode (or before /api/me answers) means
     the session ended; with a dev user it is only a toast, since there is no sign-in page in dev mode. */
  function fail(e) {
    if (e.status === 401 && (me ? me.auth === "local" : true) && !devUser) { toLogin(); return; }
    if (e.status === 401) toast("Your session has ended. Sign in again.", true);
    else if (e.status === 403) toast("Not allowed. Ask an admin for access.", true);
    else if (e.status === 429) toast(`Too many jobs. Try again in ${e.retry || "a little while"} s.`, true);
    else toast(e.message || "Request failed", true);
  }
  const guard = (fn) => async (...a) => { try { return await fn(...a); } catch (e) { fail(e); } };
  const withAs = (href) => (devUser ? `${href}#as=${encodeURIComponent(devUser)}` : href);
  const isAdmin = () => !!me && me.role === "admin";
  const isOperator = () => !!me && (me.role === "operator" || me.role === "admin");
  const setHtml = (el, html) => { el.innerHTML = html; };

  function renderTop() {
    const top = $("#top");
    const cur = location.pathname.replace(/\/$/, "");
    const nav = (me.nav || []).map((n) => `<a href="${esc(withAs(n.href))}"${n.href.replace(/\/$/, "") === cur ? ' class="cur"' : ""}>${esc(n.label)}</a>`).join("");
    const picker = me.demo && me.dev_users ? `<select id="devpick" aria-label="Dev user">${me.dev_users.map((u) => `<option value="${esc(u.name)}"${u.name === devUser ? " selected" : ""}>${esc(u.name)} (${esc(u.role)})</option>`).join("")}</select>` : "";
    setHtml(top, `<span class="brand">Norn Central</span><nav>${nav}</nav>${picker}<span class="who">${esc(me.name)} &middot; ${esc(me.role)}</span>${me.sign_out ? `<a href="${esc(me.sign_out)}">Sign out</a>` : ""}`);
    /* Dev only: switching user reloads, because the dev user is read from the URL hash at load. */
    const pick = $("#devpick");
    if (pick) pick.addEventListener("change", () => { location.hash = `as=${encodeURIComponent(pick.value)}`; location.reload(); });
  }

  /* ---- jobs ---- */
  function jobDetailHtml(j) {
    const mine = me.id === j.owner;
    const act = [];
    if (!DONE.includes(j.state) && (mine || isAdmin())) act.push('<button data-act="cancel">Cancel</button>');
    if (mine || isAdmin()) act.push(`<label class="row"><input type="checkbox" data-act="share"${j.shared ? " checked" : ""}> Shared</label>`);
    act.push('<button data-act="again">Run again</button>');
    const res = j.text ? `<pre>${esc(j.text)}</pre>` : resultHtml(j.result);
    return `<h2>${esc(j.kind)} ${stateChip(j.state)}</h2><div class="row">${act.join("")}</div>
<h3>Parameters</h3>${resultHtml(j.params || {})}
<h3>Result</h3>${res}
${j.error ? `<h3>Error</h3><p class="warn">${esc(j.error)}</p>` : ""}
${j.stderr_tail ? `<h3>stderr (tail)</h3><pre>${esc(j.stderr_tail)}</pre>` : ""}
<p class="muted">Owner ${esc(j.owner_name || j.owner)}; started ${esc(fmtTime(j.started))}; finished ${esc(fmtTime(j.finished))}</p>`;
  }
  function pageJobs(main) {
    let scope = "mine", sel = "", jobs = [], timer = 0;
    const scopes = [["mine", "My jobs"], ["shared", "Shared"], ...(isAdmin() ? [["all", "All"]] : [])];
    setHtml(main, `<h1>Jobs</h1><div class="tabs" id="tabs"></div><div class="cols"><div class="card" id="list"></div><div class="card" id="detail"><p class="muted">Select a job.</p></div></div>`);
    const drawTabs = () => setHtml($("#tabs"), scopes.map(([s, l]) => `<button data-scope="${esc(s)}"${s === scope ? ' class="on"' : ""}>${esc(l)}</button>`).join(""));
    const drawList = () => setHtml($("#list"), jobs.length ? `<table><thead><tr><th>Kind</th><th>Owner</th><th>State</th><th>Created</th><th>Finished</th></tr></thead><tbody>${jobs.map((j) => `<tr class="click${j.id === sel ? " sel" : ""}" data-id="${esc(j.id)}"><td>${esc(j.kind)}</td><td>${esc(j.owner_name || j.owner)}</td><td>${stateChip(j.state)}</td><td>${esc(fmtTime(j.created))}</td><td>${esc(fmtTime(j.finished))}</td></tr>`).join("")}</tbody></table>` : '<p class="muted">No jobs.</p>');
    let detail = null;
    const drawDetail = () => { if (detail) setHtml($("#detail"), jobDetailHtml(detail)); };
    const loadDetail = guard(async () => { if (sel) { detail = await api(`/api/jobs/${encodeURIComponent(sel)}`); drawDetail(); } });
    const load = guard(async () => {
      jobs = await api(`/api/jobs?scope=${scope}`);
      drawList();
      if (sel) await loadDetail();
      clearTimeout(timer);
      if (jobs.some((j) => !DONE.includes(j.state))) timer = setTimeout(load, 2000);
    });
    main.addEventListener("click", guard(async (ev) => {
      const t = ev.target;
      if (t.dataset.scope) { scope = t.dataset.scope; sel = ""; detail = null; setHtml($("#detail"), '<p class="muted">Select a job.</p>'); drawTabs(); return load(); }
      const row = t.closest("tr[data-id]");
      if (row) { sel = row.dataset.id; drawList(); return loadDetail(); }
      if (t.dataset.act === "cancel") { detail = await post(`/api/jobs/${encodeURIComponent(sel)}/cancel`); drawDetail(); return load(); }
      if (t.dataset.act === "again") location.href = withAs("/central/tools") + `${devUser ? "&" : "#"}kind=${encodeURIComponent(detail.kind)}&params=${encodeURIComponent(JSON.stringify(detail.params || {}))}`;
    }));
    main.addEventListener("change", guard(async (ev) => {
      if (ev.target.dataset.act === "share") { detail = await post(`/api/jobs/${encodeURIComponent(sel)}/share`, { shared: ev.target.checked }); drawDetail(); }
    }));
    drawTabs(); load();
  }

  /* ---- tools ---- */
  function paramHtml(k, p, pre) {
    const id = `f-${esc(k.name)}-${esc(p.name)}`;
    const v = pre === undefined ? "" : Array.isArray(pre) ? pre.join(", ") : String(pre);
    let input;
    if (p.type === "bool") input = `<input type="checkbox" id="${id}" data-p="${esc(p.name)}"${pre === true ? " checked" : ""}>`;
    else if (p.type === "enum") input = `<select id="${id}" data-p="${esc(p.name)}"><option value=""></option>${(p.choices || []).map((c) => `<option${c === v ? " selected" : ""}>${esc(c)}</option>`).join("")}</select>`;
    else input = `<input type="text" id="${id}" data-p="${esc(p.name)}" value="${esc(v)}" autocomplete="off" spellcheck="false" placeholder="${esc(p.type === "names" ? "comma separated" : p.type)}">`;
    return `<label for="${id}">${esc(p.name)}${p.required ? " *" : ""}</label>${input}${p.help ? `<p class="help">${esc(p.help)}</p>` : ""}<p class="ferr" data-err="${esc(p.name)}"></p>`;
  }
  function collectParams(form, k) {
    const out = {};
    for (const p of k.params || []) {
      const el = form.querySelector(`[data-p="${CSS.escape(p.name)}"]`);
      if (!el) continue;
      if (p.type === "bool") { if (el.checked) out[p.name] = true; continue; }
      const raw = el.value.trim();
      if (!raw) continue;
      if (p.type === "names") out[p.name] = raw.split(/[\s,]+/).filter(Boolean);
      else if (p.type === "port" && /^\d+$/.test(raw)) out[p.name] = Number(raw);
      else out[p.name] = raw;
    }
    return out;
  }
  function pageTools(main) {
    const pre = hashInfo;
    let preParams = {};
    try { preParams = pre.params ? JSON.parse(pre.params) : {}; } catch { preParams = {}; }
    setHtml(main, '<h1>Tools</h1><div id="kinds"><p class="muted">Loading...</p></div>');
    const timers = {};
    guard(async () => {
      const kinds = await api("/api/kinds");
      const groups = {};
      kinds.forEach((k) => (groups[k.group || "other"] ||= []).push(k));
      setHtml($("#kinds"), Object.keys(groups).sort().map((g) => `<h2>${esc(g)}</h2>${groups[g].map((k) => `<details class="card" id="k-${esc(k.name)}"${k.name === pre.kind ? " open" : ""}><summary><strong>${esc(k.title)}</strong> <span class="chip">${esc(k.name)}</span> <span class="chip">${esc(k.role)}</span></summary><form data-kind="${esc(k.name)}">${(k.params || []).map((p) => paramHtml(k, p, k.name === pre.kind ? preParams[p.name] : undefined)).join("")}<div class="row"><button type="submit" class="primary">Run</button></div></form><div class="out"></div></details>`).join("")}`).join(""));
      const byName = Object.fromEntries(kinds.map((k) => [k.name, k]));
      $("#kinds").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const form = ev.target, k = byName[form.dataset.kind], out = form.parentNode.querySelector(".out");
        form.querySelectorAll(".ferr").forEach((e) => { e.textContent = ""; });
        clearTimeout(timers[k.name]);
        try {
          const r = await post("/api/jobs", { kind: k.name, params: collectParams(form, k) });
          setHtml(out, `<p class="muted">Queued ${esc(r.id)}...</p>`);
          const poll = async () => {
            try {
              const j = await api(`/api/jobs/${encodeURIComponent(r.id)}`);
              setHtml(out, `<p>${stateChip(j.state)}</p>`);
              if (!DONE.includes(j.state)) { timers[k.name] = setTimeout(poll, 1000); return; }
              setHtml(out, jobDetailHtml(j).replace(/<div class="row">.*?<\/div>/s, ""));
            } catch (e) { fail(e); }
          };
          timers[k.name] = setTimeout(poll, 1000);
        } catch (e) {
          if (e.status === 400 && e.body.field) {
            const fe = form.querySelector(`[data-err="${CSS.escape(e.body.field)}"]`);
            if (fe) fe.textContent = e.message; else fail(e);
          } else fail(e);
        }
      });
    })();
  }

  /* ---- routes ---- */
  function pageRoutes(main) {
    let snaps = [];
    setHtml(main, `<h1>Routes</h1><div class="card" id="snaps"></div>
<div class="cols"><div class="card"><h2>Lookup</h2><form id="lk"><label for="lks">Snapshot</label><select id="lks"></select><label for="lkq">Query (IP or prefix)</label><input type="text" id="lkq" autocomplete="off"><label for="lkf">From table (optional)</label><input type="text" id="lkf" autocomplete="off"><div class="row"><button type="submit" class="primary">Look up</button></div></form><div id="lkout"></div></div>
<div class="card"><h2>Diff</h2><form id="df"><label for="dfb">Before</label><select id="dfb"></select><label for="dfa">After</label><select id="dfa"></select><div class="row"><button type="submit" class="primary">Compare</button></div></form><div id="dfout"></div></div></div>`);
    const opts = () => snaps.map((s) => `<option value="${esc(s.id)}">${esc(fmtTime(s.collected || s.created))} (${esc(s.id)})</option>`).join("");
    const draw = () => {
      setHtml($("#snaps"), `<div class="row"><h2>Snapshots</h2>${isOperator() ? '<button data-act="collect">Collect now</button>' : ""}</div>${snaps.length ? `<table><thead><tr><th>Collected</th><th>Tables</th><th>Routes</th><th>Pinned</th><th></th></tr></thead><tbody>${snaps.map((s) => `<tr><td>${esc(fmtTime(s.collected || s.created))}</td><td>${esc(s.tables)}</td><td>${esc(s.routes)}</td><td>${isOperator() ? `<input type="checkbox" data-pin="${esc(s.id)}"${s.pinned ? " checked" : ""} aria-label="Pinned">` : esc(s.pinned ? "yes" : "no")}</td><td><a href="${esc(withAs(`/routes/${encodeURIComponent(s.id)}/page`))}" target="_blank" rel="noopener">Open</a></td></tr>`).join("")}</tbody></table>` : '<p class="muted">No snapshots yet.</p>'}`);
      const keep = (id) => { const e = $(id); const v = e.value; setHtml(e, opts()); if (v) e.value = v; };
      ["#lks", "#dfb", "#dfa"].forEach(keep);
      if (snaps.length > 1 && $("#dfb").value === $("#dfa").value) $("#dfb").value = snaps[1].id;
    };
    const load = guard(async () => { snaps = await api("/api/routes/snapshots"); draw(); });
    main.addEventListener("click", guard(async (ev) => {
      if (ev.target.dataset.act === "collect") { const r = await post("/api/jobs", { kind: "routes.collect", params: {} }); toast(`Collecting (job ${r.id}). See Jobs.`); }
    }));
    main.addEventListener("change", guard(async (ev) => {
      const id = ev.target.dataset.pin;
      if (id) { await post("/api/routes/pin", { snapshot: id, pinned: ev.target.checked }); load(); }
    }));
    $("#lk").addEventListener("submit", guard(async (ev) => {
      ev.preventDefault();
      const body = { snapshot: $("#lks").value, query: $("#lkq").value.trim() };
      if ($("#lkf").value.trim()) body.from = $("#lkf").value.trim();
      setHtml($("#lkout"), lookupHtml(await post("/api/routes/lookup", body)));
    }));
    $("#df").addEventListener("submit", guard(async (ev) => {
      ev.preventDefault();
      setHtml($("#dfout"), diffHtml(await post("/api/routes/diff", { before: $("#dfb").value, after: $("#dfa").value })));
    }));
    load();
  }
  function lookupHtml(d) {
    let h = "";
    if (d.Owners && d.Owners.length) h += `<h3>Owners</h3>${resultHtml(d.Owners)}`;
    if (d.Paths) h += d.Paths.map((p) => `<h3>${esc(p.Outcome)}</h3><p>${esc(p.Detail)}</p>${resultHtml(p.Steps)}`).join("");
    if (d.Rows && d.Rows.length) h += `<h3>Routes</h3>${resultHtml(d.Rows)}`;
    else if (!d.Paths) h += '<p class="muted">No routes.</p>';
    if (d.NoRoute && d.NoRoute.length) h += `<h3>No route in</h3><p>${esc(d.NoRoute.join(", "))}</p>`;
    if (d.Note) h += `<p class="muted">${esc(d.Note)}</p>`;
    if (d.Ask) h += `<p class="muted">To ask the devices: <code>${esc(d.Ask)}</code></p>`;
    return h;
  }
  function diffHtml(d) {
    let h = `<h3>Summary</h3>${resultHtml(d.Summary || {})}<h3>Changes</h3>${resultHtml(d.Rows || [])}`;
    (d.Notes || []).concat(d.Warnings || []).forEach((n) => { h += `<p class="muted">${esc(n)}</p>`; });
    return h;
  }

  /* ---- estate (auto-discovery) ---- every value here is device or AWS text: esc() or textContent only */
  const ago = (sec) => (sec === null || sec === undefined ? "-" : sec < 90 ? `${Math.round(sec)} s` : sec < 5400 ? `${Math.round(sec / 60)} min` : sec < 172800 ? `${Math.round(sec / 3600)} h` : `${Math.round(sec / 86400)} d`);
  const stateOf = (s) => `<span class="chip${s === "missing" || s === "gone" || s === "expired" || s === "stale" ? " warn" : ""}">${esc(s)}</span>`;
  const itemsHtml = (list) => (list || []).map((i) => `${esc(i.kind)} ${i.name ? `${esc(i.name)} (${esc(i.key)})` : esc(i.key)}${i.why ? `: ${esc(i.why)}` : i.fields && i.fields.length ? ` (${esc(i.fields.join(", "))})` : ""}${i.detail ? `<br><span class="muted">${esc(i.detail)}</span>` : ""}`).join("<br>");
  function pageEstate(main) {
    setHtml(main, '<h1>Estate</h1><div id="est"><p class="muted">Loading...</p></div>');
    guard(async () => {
      const d = await api("/api/estate");
      const box = $("#est");
      if (!d.present) {
        setHtml(box, `<p class="muted">${d.configured ? "No estate saved yet. An admin can run discovery from Tools or Admin." : "This inventory has no discovery section, so nothing is learned."}</p>`);
        return;
      }
      let h = `<p class="muted">Generation ${esc(d.generation)}, last run ${esc(fmtTime(d.at))} (${esc(ago(d.age))} ago)${d.schedule ? `, every ${esc(d.schedule)}` : ""}.</p>`;
      if (d.review && d.review.length) h += `<div class="card"><h2 class="warn">Needs review</h2><p>${itemsHtml(d.review)}</p></div>`;
      h += `<div class="card"><h2>Drift</h2>${d.drift.length ? `<table><thead><tr><th>Run</th><th>Added</th><th>Changed</th><th>Missing</th><th>Gone</th><th>Back</th><th>Review</th></tr></thead><tbody>${d.drift.map((r) => `<tr${r.needs_review ? ' class="sel"' : ""}><td>${esc(fmtTime(r.at))}</td>${["added", "changed", "missing", "gone", "back"].map((k) => `<td>${esc(r.counts[k])}</td>`).join("")}<td>${r.needs_review ? `<span class="warn">${esc(r.counts.review)}</span>` : "0"}</td></tr>`).join("")}</tbody></table>` : '<p class="muted">No runs yet.</p>'}</div>`;
      for (const kind of Object.keys(d.entities).sort()) {
        const rows = d.entities[kind];
        h += `<div class="card"><h2>${esc(kind)} (${esc(rows.length)})</h2><table><thead><tr><th>Name</th><th>Key</th><th>State</th><th>Confirmed</th><th>Sources</th><th></th></tr></thead><tbody>${rows.map((r) => `<tr><td>${esc(r.name)}</td><td class="mono">${esc(r.key)}</td><td>${stateOf(r.state)}</td><td>${esc(ago(r.age))} ago</td><td>${esc((r.sources || []).join(", ") || "-")}</td><td>${jsonHtml(r.data)}</td></tr>`).join("")}</tbody></table></div>`;
      }
      h += `<div class="card"><h2>Candidates (${esc(d.candidates.length)})</h2>${d.candidates.length ? `<table><thead><tr><th>What</th><th>Seen by</th><th>Note</th><th>State</th></tr></thead><tbody>${d.candidates.map((c) => `<tr><td class="mono">${esc(c.what || c.key)}</td><td>${esc(c.seen_by)}</td><td>${esc(c.note)}</td><td>${stateOf(c.state)}</td></tr>`).join("")}</tbody></table>` : '<p class="muted">None.</p>'}</div>`;
      h += `<div class="card"><h2>Leads (${esc(d.leads.length)})</h2>${d.leads.length ? `<table><thead><tr><th>Address</th><th>From</th><th>Origin</th><th>Recorded</th><th>State</th></tr></thead><tbody>${d.leads.map((l) => `<tr><td class="mono">${esc(l.address)}</td><td>${esc(l.from || "-")}</td><td>${esc(l.origin)}</td><td>${esc(fmtTime(l.at))}</td><td>${stateOf(l.state)}</td></tr>`).join("")}</tbody></table>` : '<p class="muted">None.</p>'}</div>`;
      h += `<div class="card"><h2>Host keys (${esc(d.hostkeys.length)})</h2>${d.hostkeys.length ? `<table><thead><tr><th>Address</th><th>Device</th><th>Type</th><th>Fingerprint</th><th>Pinned</th><th>Changed</th></tr></thead><tbody>${d.hostkeys.map((k) => `<tr><td class="mono">${esc(k.address)}</td><td>${esc(k.device || "-")}</td><td>${esc(k.key_type || "-")}</td><td class="mono">${esc(k.fingerprint || "-")}</td><td>${esc(fmtTime(k.pinned_at))}</td><td>${k.changed ? '<span class="warn">changed</span>' : "no"}</td></tr>`).join("")}</tbody></table>` : '<p class="muted">None.</p>'}</div>`;
      setHtml(box, h);
    })();
  }

  /* ---- admin ---- */
  function pageAdmin(main) {
    setHtml(main, `<h1>Admin</h1>
<div class="card"><h2>Health</h2><div class="row"><button data-health="configure.check">Check configuration</button><button data-health="configure.check:conn">Check with connections</button><button data-health="inventory.validate">Validate inventory</button></div><div id="hout"></div></div>
<div class="card"><h2>Schedules</h2><div id="sched"></div></div>
<div class="card"><h2>Sessions</h2><div id="sess"></div></div>
<div class="card"><h2>Audit</h2><form id="af" class="row"><input type="text" id="aactor" placeholder="actor" aria-label="Actor"><input type="text" id="astatus" placeholder="status" aria-label="Status"><button type="submit">Filter</button></form><div id="aout"></div></div>
<div class="card"><h2>Config</h2><div id="cfg"></div></div>`);
    const loadSess = guard(async () => {
      const rows = await api("/api/admin/sessions");
      setHtml($("#sess"), rows.length ? `<table><thead><tr><th>User</th><th>Created</th><th>Last seen</th><th>IP</th><th>Source</th><th></th></tr></thead><tbody>${rows.map((r) => `<tr><td>${esc(r.user)}</td><td>${esc(fmtTime(r.created))}</td><td>${esc(fmtTime(r.last_seen))}</td><td>${esc(r.ip || "-")}</td><td>${esc(r.source || "-")}</td><td><button data-revoke="${esc(r.user)}">Sign out everywhere</button></td></tr>`).join("")}</tbody></table>` : '<p class="muted">No signed-in sessions.</p>');
    });
    const loadSched = guard(async () => {
      const s = await api("/api/admin/schedules");
      const rows = Array.isArray(s) ? s : Object.entries(s).map(([name, v]) => ({ name, ...(isObj(v) ? v : { value: v }) }));
      const when = (r) => (r.at ? `daily ${r.at} UTC` : r.every ? `every ${r.every}` : "-");
      setHtml($("#sched"), rows.length ? `<table><thead><tr><th>Name</th><th>Job</th><th>When</th><th>Enabled</th><th>Last run</th><th>Status</th><th></th></tr></thead><tbody>${rows.map((r) => `<tr><td>${esc(r.name)}</td><td>${esc(r.kind)}</td><td>${esc(when(r))}</td><td>${esc(r.enabled ? "yes" : "no")}</td><td>${esc(fmtTime(r.last_run))}</td><td>${r.status ? (DONE.includes(r.status) || r.status === "running" || r.status === "queued" ? stateChip(r.status) : esc(r.status)) : "-"}</td><td><button data-run="${esc(r.name)}">Run now</button></td></tr>`).join("")}</tbody></table>` : '<p class="muted">No schedules.</p>');
    });
    const loadAudit = guard(async () => {
      const q = new URLSearchParams({ limit: "200" });
      if ($("#aactor").value.trim()) q.set("actor", $("#aactor").value.trim());
      if ($("#astatus").value.trim()) q.set("status", $("#astatus").value.trim());
      const a = await api(`/api/admin/audit?${q}`);
      const recs = Array.isArray(a) ? a : a.records || [];
      // fixed columns: the records' other fields (pid, mode, ids) are in the audit file for whoever needs them
      setHtml($("#aout"), recs.length ? `<table class="audit"><thead><tr><th>Time</th><th>Actor</th><th>Role</th><th>Kind</th><th>Device</th><th>Request</th><th>Status</th></tr></thead><tbody>${recs.map((r) => `<tr><td>${esc(fmtTime(r.ts))}</td><td>${esc(r.actor || "-")}</td><td>${esc(r.role || "-")}</td><td>${esc(r.kind || "-")}</td><td>${esc(r.device || "-")}</td><td class="req">${esc([r.request, r.item, r.id].filter(Boolean).join(" "))}</td><td>${esc(r.status || "-")}</td></tr>`).join("")}</tbody></table>` : '<p class="muted">No records.</p>');
    });
    main.addEventListener("click", guard(async (ev) => {
      const t = ev.target;
      if (t.dataset.run) { await post(`/api/admin/schedules/${encodeURIComponent(t.dataset.run)}/run`); toast("Started. See Jobs."); loadSched(); }
      if (t.dataset.revoke) { await post("/api/admin/sessions/revoke", { user: t.dataset.revoke }); toast("Signed out everywhere."); loadSess(); }
      /* Health checks are ordinary jobs; poll the job until it ends (up to 600 s), then show its result in place. */
      if (t.dataset.health) {
        const [kind, conn] = t.dataset.health.split(":");
        const r = await post("/api/jobs", { kind, params: conn ? { test_connections: true } : {} });
        setHtml($("#hout"), '<p class="muted">Running...</p>');
        for (let i = 0; i < 600; i++) {
          await new Promise((res) => setTimeout(res, 1000));
          const j = await api(`/api/jobs/${encodeURIComponent(r.id)}`);
          if (DONE.includes(j.state)) { setHtml($("#hout"), jobDetailHtml(j).replace(/<div class="row">.*?<\/div>/s, "")); return; }
        }
      }
    }));
    $("#af").addEventListener("submit", (ev) => { ev.preventDefault(); loadAudit(); });
    guard(async () => setHtml($("#cfg"), resultHtml(await api("/api/admin/config"))))();
    loadSched(); loadAudit();
    /* The Sessions card exists only where Norn Central itself holds sessions (local mode). */
    if (me.auth === "local") loadSess(); else $("#sess").closest(".card").hidden = true;
  }

  const pages = { jobs: pageJobs, tools: pageTools, routes: pageRoutes, estate: pageEstate, admin: pageAdmin };
  document.addEventListener("DOMContentLoaded", async () => {
    const main = $("#main");
    /* Take the dev user from the hash, but drop it unless the server says this is a demo: outside dev mode the
       X-Norn-Dev-User header is ignored anyway, and it must not be sent where it means nothing. */
    devUser = hashInfo.as;
    try {
      me = await api("/api/me");
      if (!me.demo) devUser = "";
      renderTop();
      if (document.body.dataset.page === "admin" && !isAdmin()) { setHtml(main, '<p class="warn">Admins only. Ask an admin for access.</p>'); return; }
      (pages[document.body.dataset.page] || (() => {}))(main);
    } catch (e) { fail(e); setHtml(main, '<p class="warn">Could not load. Sign in again, or ask an admin.</p>'); }
  });
}
