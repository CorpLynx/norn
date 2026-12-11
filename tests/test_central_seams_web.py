"""Norn Central seams in the web layer: App's on_trace hook and the page's central mode (static checks + node)."""

import json
import os
import re
import shutil
import subprocess
from importlib import resources

import pytest

from norn.demo import install
from norn.web import server

APP_HTML = resources.files("norn.web").joinpath("static/app.html").read_text(encoding="utf-8")
NODE = shutil.which("node")
BODY = {"src": "10.1.10.25", "dst": "10.20.1.50", "protocol": "tcp", "port": 443}


def test_on_trace_called_once_per_finished_trace_with_the_entry():
    seen = []
    app = server.App(install(), demo=True, on_trace=seen.append)
    entry = app.run_trace(dict(BODY))
    assert len(seen) == 1 and seen[0] is entry and entry["id"] and entry["id"] in app.history
    app.run_trace(dict(BODY))
    assert len(seen) == 2


def test_without_on_trace_nothing_changes():
    app = server.App(install(), demo=True)
    assert app.on_trace is None
    entry = app.run_trace(dict(BODY))
    assert entry["id"] in app.history


def test_csp_allows_only_the_page_script():
    """Several people see each other's shared traces: script runs only if it is the page's own, byte for byte."""
    import base64
    import hashlib

    page = resources.files("norn.web").joinpath("static/app.html").read_text(encoding="utf-8")
    script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    script_src = server.PAGE_CSP.split("script-src ")[1].split(";")[0]
    assert script_src == f"'sha256-{digest}'"
    assert not re.search(r"<[^>]+\son[a-z]+\s*=", page, re.I) and "javascript:" not in page  # hashes cover neither


def test_page_has_no_storage_or_external_urls():
    for api in ("localStorage", "sessionStorage", "indexedDB", "document.cookie"):
        assert api not in APP_HTML
    assert not re.search(r"""(?:src|href)=["']https?://""", APP_HTML)


def test_central_paths_are_behind_a_central_check():
    # every central-only identifier is reached only through CEN()/can()/c.demo guards
    assert "X-Norn-Dev-User" in APP_HTML and APP_HTML.count("X-Norn-Dev-User") == 1
    assert 'DEV.user = pk.value' in APP_HTML                 # set only from the picker or #as= (both demo-only)
    assert "du = c.demo ?" in APP_HTML                      # the picker exists only in demo mode
    assert "S.boot.central && S.boot.central.demo" in APP_HTML  # #as= is read only in demo mode
    assert "const CEN = () => S.boot && S.boot.central" in APP_HTML
    assert "if (!c) return;" in APP_HTML                    # applyCentral is a no-op without central
    assert "const on = !!(CEN() && S.entry)" in APP_HTML
    assert 'can("console")' in APP_HTML and 'can("trace.run")' in APP_HTML and 'can("map.evidence")' in APP_HTML
    assert re.search(r"const can = perm => !CEN\(\)", APP_HTML)  # without central everything is allowed


def test_dynamic_central_values_go_through_esc():
    assert "${esc(x.owner_name)}" in APP_HTML and "${esc(u.name)}" in APP_HTML and "${esc(u.role)}" in APP_HTML
    assert "${x.owner_name}" not in APP_HTML and "${u.name}" not in APP_HTML


RUNNER = r"""
const vm = require("vm");
const html = require("fs").readFileSync(process.env.APP_HTML, "utf8");
const src = html.slice(html.lastIndexOf("<script>") + 8, html.lastIndexOf("</script>"));
const grab = (name) => { const i = src.indexOf(name); let d = 0, j = src.indexOf("{", i); const st = i;
  for (; j < src.length; j++) { if (src[j] === "{") d++; else if (src[j] === "}" && --d === 0) break; } return src.slice(st, j + 1); };
const code = [src.match(/const esc = .*/)[0], src.match(/const CEN = .*/)[0], src.match(/const can = .*/)[0], src.match(/const safeHref = .*/)[0],
  grab("function centralHtml")].join("\n");
const ctx = {S: {boot: JSON.parse(process.env.BOOT)}}; vm.createContext(ctx); vm.runInContext(code, ctx);
const c = ctx.S.boot.central;
process.stdout.write(JSON.stringify({cen: !!vm.runInContext("CEN()", ctx), run: vm.runInContext('can("trace.run")', ctx),
  cons: vm.runInContext('can("console")', ctx), ev: vm.runInContext('can("map.evidence")', ctx),
  html: c ? vm.runInContext("centralHtml(S.boot.central, null)", ctx) : null}));
"""


def _run(boot):
    r = subprocess.run([NODE, "-e", RUNNER], capture_output=True, text=True, timeout=30,
                       env={**os.environ, "APP_HTML": str(resources.files("norn.web").joinpath("static/app.html")), "BOOT": json.dumps(boot)})
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_bootstrap_handling_with_and_without_central():
    plain = _run({"mode": "demo"})
    assert plain == {"cen": False, "run": True, "cons": True, "ev": True, "html": None}
    c = {"user": {"name": "<b>Eve</b>", "role": "viewer"}, "permissions": ["trace.read"], "demo": True,
         "nav": [{"label": "Jobs", "href": "/central/jobs"}, {"label": "Bad", "href": "https://evil.example/"}],
         "sign_out": "/oauth2/sign_out", "dev_users": [{"name": "bob", "role": "operator"}]}
    out = _run({"central": c})
    assert out["cen"] and not out["run"] and not out["cons"] and not out["ev"]
    h = out["html"]
    assert "<b>Eve</b>" not in h and "&lt;b&gt;Eve&lt;/b&gt;" in h
    assert 'href="/central/jobs#as=%3Cb%3EEve%3C%2Fb%3E"' in h and "evil.example" not in h
    assert 'id="cdev"' in h and "Sign out" in h
    c.update(demo=False)
    assert 'id="cdev"' not in _run({"central": c})["html"] and "#as=" not in _run({"central": c})["html"]
