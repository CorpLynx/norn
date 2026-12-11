"""Static checks for the Norn Central pages (CSP, no storage, escaping) and a node run of the pure helpers."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parents[1] / "src" / "norn_central" / "static"
PAGES = ["jobs", "tools", "routes", "admin"]
HTML = {p: (STATIC / f"{p}.html").read_text() for p in PAGES}
LOGIN_JS = (STATIC / "login.js").read_text()
APP = (Path(__file__).resolve().parents[1] / "src" / "norn" / "web" / "static" / "app.html").read_text()
JS = (STATIC / "central.js").read_text()
CSS = (STATIC / "central.css").read_text()
NODE = shutil.which("node") or ("/opt/homebrew/bin/node" if Path("/opt/homebrew/bin/node").exists() else None)


@pytest.mark.parametrize("page", PAGES)
def test_page_is_csp_clean(page):
    h = HTML[page]
    assert f'<body data-page="{page}">' in h
    assert not re.search(r"<script(?![^>]*\bsrc=)", h), "inline script"
    assert not re.search(r"<style|\sstyle\s*=", h, re.I)
    assert not re.search(r"\son[a-z]+\s*=", h, re.I), "inline handler"
    assert not re.search(r"https?://|//cdn", h)
    refs = set(re.findall(r'(?:src|href)="([^"]+)"', h))
    assert refs == {"/central/static/central.css", "/central/static/central.js"}
    assert '<script src="/central/static/central.js" defer></script>' in h


@pytest.mark.parametrize("name,text", [("js", JS), ("css", CSS)])
def test_no_external_urls_or_storage(name, text):
    assert not re.search(r"https?://", text)
    assert not re.search(r"localStorage|sessionStorage|indexedDB|document\.cookie", text)
    if name == "css":
        assert "@import" not in text and "url(" not in text


def test_js_no_dynamic_code():
    assert not re.search(r"\beval\(|new Function|document\.write|insertAdjacentHTML|outerHTML", JS)


def test_innerhtml_only_in_one_helper():
    uses = re.findall(r"\.innerHTML\b[^\n]*", JS)
    assert len(uses) == 1 and uses[0].startswith(".innerHTML = html;")


def test_every_fetch_goes_through_api():
    assert len(re.findall(r"\bfetch\(", JS)) == 1
    assert '"X-Norn-Client": "1"' in JS and 'headers["Content-Type"] = "application/json"' in JS
    assert 'credentials: "same-origin"' in JS and "X-Norn-Dev-User" in JS


def test_markup_templates_escape_api_values():
    # API fields are never interpolated raw: every ${x.field}-style access inside markup goes through esc()/helpers
    for m in re.finditer(r"\$\{(\w+\.(?:name|title|kind|owner\w*|error|text|stderr_tail|help|label|Detail|Outcome))\}", JS):
        pytest.fail(f"raw interpolation: {m.group(0)}")


def test_pages_have_logic_and_user_values_use_textcontent():
    for p in PAGES:
        assert f"{p}:" in JS
    assert "t.textContent = msg" in JS


def _node(script: str) -> str:
    out = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30, cwd=STATIC)
    assert out.returncode == 0, out.stderr
    return out.stdout


@pytest.mark.skipif(NODE is None, reason="node not available")
def test_pure_helpers_under_node():
    script = """
const c = require('./central.js');
const r = {};
r.esc = c.esc('<a href="x">&\\'');
r.table = c.resultHtml([{a: 1, b: '<b>'}, {a: 2}]);
r.kv = c.resultHtml({k: 'v', n: {x: [1, 2]}, rows: [{p: 1}]});
r.text = c.resultHtml('line <1>');
r.nested = c.resultHtml([[1, {y: 2}]]);
r.empty = c.resultHtml(null);
r.as = [c.parseAs('#as=bob'), c.parseAs(''), c.parseAs('#as=a%20b&kind=x')];
r.hash = c.parseHash('#as=bob&kind=aws.find-ip&params=%7B%22ip%22%3A%221.2.3.4%22%7D');
r.chip = c.stateChip('failed');
console.log(JSON.stringify(r));
"""
    r = json.loads(_node(script))
    assert r["esc"] == "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
    assert "<table>" in r["table"] and "&lt;b&gt;" in r["table"] and "<b>" not in r["table"]
    assert "<th>a</th><th>b</th>" in r["table"]
    assert 'class="kv"' in r["kv"] and "<details>" in r["kv"]
    assert r["text"] == "<pre>line &lt;1&gt;</pre>"
    assert "<details>" in r["nested"] and "<script" not in r["nested"]
    assert "No result" in r["empty"]
    assert r["as"] == ["bob", "", "a b"]
    assert r["hash"]["kind"] == "aws.find-ip" and json.loads(r["hash"]["params"]) == {"ip": "1.2.3.4"}
    assert "warn" in r["chip"] and "red" not in r["chip"]


@pytest.mark.parametrize("page", ["login", "logout"])
def test_login_pages_are_csp_clean(page):
    h = (STATIC / f"{page}.html").read_text()
    assert f'<body data-page="{page}">' in h
    assert not re.search(r"<script(?![^>]*\bsrc=)", h) and not re.search(r"<style|\sstyle\s*=", h, re.I)
    assert not re.search(r"\son[a-z]+\s*=", h, re.I) and not re.search(r"https?://|//cdn", h)
    assert set(re.findall(r'(?:src|href)="([^"]+)"', h)) == {"/central/static/central.css", "/central/static/login.js"}


def test_login_form_fields():
    h = (STATIC / "login.html").read_text()
    assert 'autocomplete="username"' in h and 'autocomplete="current-password"' in h and 'type="password"' in h
    assert 'aria-live="polite"' in h and 'type="submit"' in h


def test_login_js_no_storage_no_dynamic_code_and_headers():
    assert not re.search(r"https?://|localStorage|sessionStorage|indexedDB|document\.cookie", LOGIN_JS)
    assert not re.search(r"\beval\(|new Function|innerHTML|document\.write", LOGIN_JS)
    assert '"X-Norn-Client": "1"' in LOGIN_JS and '"Content-Type": "application/json"' in LOGIN_JS
    assert 'credentials: "same-origin"' in LOGIN_JS and "/api/login" in LOGIN_JS and "/api/logout" in LOGIN_JS
    assert "Wrong name or password." in LOGIN_JS and "err.textContent" in LOGIN_JS


def test_central_js_local_401_and_sessions():
    assert "/login?next=" in JS and 'me.auth === "local"' in JS
    assert "/api/admin/sessions/revoke" in JS and "Sign out everywhere" in JS


def test_app_local_auth_redirect_is_guarded():
    m = re.search(r"if \(r\.status === 401 && CEN\(\) && CEN\(\)\.auth === \"local\"\) \{[^}]*?/login\?next=", APP)
    assert m, "the 401 redirect must be guarded by central.auth === local"
    assert APP.count("/login?next=") == 1


@pytest.mark.skipif(NODE is None, reason="node not available")
def test_safe_next_under_node():
    script = """
const {safeNext} = require('./login.js');
console.log(JSON.stringify(['/jobs?x=1#a', '//evil.com', '/\\\\evil', 'https://evil.com', '', null, 'jobs', '/ok'].map(safeNext)));
"""
    assert json.loads(_node(script)) == ["/jobs?x=1#a", "/", "/", "/", "/", "/", "/", "/ok"]
