"use strict";
/* Norn Central sign-in and sign-out. Plain ES2020. Nothing is stored by this script. */
/* Where to go after sign-in: a path on this server only ("/x", never "//x" or "/\x"), else "/". */
function safeNext(v) {
  const s = typeof v === "string" ? v : "";
  return s.startsWith("/") && !s.startsWith("//") && !s.startsWith("/\\") && !/[\u0000-\u001f]/.test(s) ? s : "/";
}
if (typeof module !== "undefined") module.exports = { safeNext };

if (typeof document !== "undefined") {
  const HEADERS = { "X-Norn-Client": "1", "Content-Type": "application/json" };
  const post = (path, body) => fetch(path, { method: "POST", headers: HEADERS, credentials: "same-origin", body: JSON.stringify(body || {}) });
  document.addEventListener("DOMContentLoaded", () => {
    const page = document.body.dataset.page;
    /* /logout serves this same script: end the session on the server, then go to the sign-in page. */
    if (page === "logout") {
      post("/api/logout").catch(() => null).then(() => location.replace("/login"));
      return;
    }
    const form = document.getElementById("lf");
    if (!form) return;
    const err = document.getElementById("lerr");
    const pw = document.getElementById("password");
    const go = document.getElementById("go");
    /* One message for every failed sign-in (401), as the server gives one answer; a 429 shows the lockout wait. The
       password field is cleared after every attempt and nothing is written to storage. */
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      err.textContent = "";
      go.disabled = true;
      try {
        const r = await post("/api/login", { name: document.getElementById("name").value.trim(), password: pw.value });
        if (r.ok) { location.assign(safeNext(new URLSearchParams(location.search).get("next"))); return; }
        if (r.status === 401) err.textContent = "Wrong name or password.";
        else if (r.status === 429) {
          const secs = parseInt(r.headers.get("Retry-After") || "", 10);
          const mins = Number.isFinite(secs) && secs > 0 ? Math.ceil(secs / 60) : 1;
          err.textContent = `Too many attempts. Try again in ${mins} minute${mins === 1 ? "" : "s"}.`;
        } else err.textContent = "Could not sign in. Try again in a moment.";
      } catch { err.textContent = "Could not reach the server. Try again in a moment."; }
      pw.value = "";
      go.disabled = false;
      pw.focus();
    });
  });
}
