"""`norn routes`: every routing table at once, in the terminal or one offline page.

`norn trace run` follows one flow and asks each device whether it is allowed. This package answers a
different question: what does every collected table say about an address or a range? It reads every
IOS-XE, PAN-OS and AWS (VPC and Transit Gateway) table through Norn's read-only clients into capture
files, and from them builds a longest-prefix match in every table, a prefix search, and a route walk.

A route walk is a reading of saved tables, not a trace: it never evaluates ACLs, policy, NAT, security
groups or NACLs, never uses a trace's verdicts, and never feeds the engine (docs/routes-spec.md, D25).
"""

from __future__ import annotations

import os
from pathlib import Path

#: The capture format keeps the marker it had in route-viewer, so existing captures and
#: scripts/aws-routes.sh files still load.
FORMAT = "routeviewer"


def write_private(path: Path, text: str) -> None:
    """Write atomically, readable by the owner only (0600) from the moment the file exists."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
