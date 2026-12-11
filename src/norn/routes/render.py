"""Write the snapshot as one self-contained HTML file.

Everything is inline: the page loads nothing from the network, so it opens from disk, from a share
or as an email attachment, and cannot leak what it shows. The Content-Security-Policy allows only
the page's own scripts (by SHA-256 hash) and no connections at all.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from importlib import resources
from pathlib import Path

from . import write_private
from .model import Snapshot

# Order matters: each file uses the globals the ones before it set (RVTheme, RVRouting, RVGraph), and app.js runs last.
SCRIPTS = [
    "vendor/cytoscape.min.js",
    "vendor/klay.js",
    "vendor/cytoscape-klay.js",
    "theme.js",
    "routing.js",
    "graph.js",
    "app.js",
]


def _asset(name: str) -> str:
    return resources.files("norn.routes").joinpath("static", name).read_text(encoding="utf-8")


def json_for_script(data: object) -> str:
    """JSON that is safe inside <script type="application/json">: no '</script>', no '<!--'."""
    text = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    return (
        text.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render(snap: Snapshot) -> str:
    """The page. `snap.generated` is the oldest capture's time; when no capture said, the page says so."""
    template = _asset("index.html")
    scripts = []
    hashes = []
    for name in SCRIPTS:
        # Escape first, hash after: the CSP hash must be of the exact text that ends up in the page.
        body = _asset(name).replace("</script", "<\\/script")
        digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()
        hashes.append(f"'sha256-{digest}'")
        scripts.append(f"<script>{body}</script>")
    csp = (
        "default-src 'none'; img-src data: blob:; style-src 'unsafe-inline'; "
        f"script-src {' '.join(hashes)}; base-uri 'none'; form-action 'none'"
    )
    values = {
        "CSP": csp,
        "TITLE": html.escape(f"{snap.title} | Norn routes"),
        "CSS": _asset("app.css"),
        "DATA": json_for_script(snap.to_dict()),
        "SCRIPTS": "\n".join(scripts),
    }
    # One pass over the template only: text from devices can never be taken for a placeholder.
    return re.sub(r"\{\{([A-Z]+)\}\}", lambda m: values[m.group(1)], template)


def write(snap: Snapshot, path: Path) -> Path:
    """The page holds internal addressing: written 0600, like the captures and Norn's maps (rule 9)."""
    write_private(path, render(snap))
    return path
