import base64
import hashlib
import json
import re

from norn.routes.build import build_snapshot
from norn.routes.model import Device, Snapshot, Table
from norn.routes.render import render


def _scripts(page):
    return re.findall(r"<script>(.*?)</script>", page, re.S)


def test_csp_hashes_every_inline_script(route_fixtures):
    page = render(build_snapshot([route_fixtures]))
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1)
    assert "default-src 'none'" in csp and "connect-src" not in csp and "unsafe-eval" not in csp
    for body in _scripts(page):
        digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in csp
    assert "http://" not in page.split("<script>")[0] and "https://" not in page.split("<script>")[0]


def test_device_text_cannot_break_out_or_fill_placeholders():
    snap = Snapshot(title="t")
    evil = "</script><script>alert(1)</script>{{SCRIPTS}}<!--"
    snap.devices.append(Device(id="d", name=evil, platform="iosxe", kind="router"))
    snap.tables.append(Table(id="t", device="d", name=evil, kind="vrf"))
    page = render(snap)
    data = re.search(r'<script type="application/json" id="snapshot">(.*?)</script>', page, re.S).group(1)
    assert "<" not in data and json.loads(data)["devices"][0]["name"] == evil
    assert "{{SCRIPTS}}" in data  # left alone: the template is filled in one pass
    from norn.routes.render import SCRIPTS

    assert len(_scripts(page)) == len(SCRIPTS)


def test_page_is_written_private(route_fixtures, tmp_path):
    from norn.routes.render import write

    out = write(build_snapshot([route_fixtures]), tmp_path / "r.html")
    assert out.stat().st_mode & 0o777 == 0o600
