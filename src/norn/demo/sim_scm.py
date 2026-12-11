"""Strata Cloud Manager configuration API simulator (GET only)."""

from __future__ import annotations

from typing import Any

from norn.demo.lab import SCM
from norn.errors import DeviceError


def get(endpoint: str, params: dict[str, Any]) -> dict[str, Any]:
    """The `ScmClient.transport_override` seam: answer one SCM GET from the SCM model in lab.py, paged like the real API
    (`data`, `offset`, `limit`, `total`). Unknown endpoints raise a 404 DeviceError."""
    folder = params.get("folder")
    offset, limit = int(params.get("offset", 0)), int(params.get("limit", 500))
    if endpoint == "/config/security/v1/security-rules":
        rules = SCM["rules"].get(folder, []) if params.get("position", "pre") == "pre" else []
        data = [dict(r, folder=folder, id=f"rule-{i}") for i, r in enumerate(rules)]
    elif endpoint.startswith("/config/objects/v1/"):
        kind = endpoint.rsplit("/", 1)[1]
        if kind not in SCM["objects"]:
            raise DeviceError(f"SCM GET {endpoint}: HTTP 404")
        data = [dict(o, folder="Shared") for o in SCM["objects"][kind]]
    elif endpoint == "/config/deployment/v1/service-connections":
        data = [dict(o) for o in SCM["service_connections"]]
    elif endpoint == "/config/deployment/v1/remote-networks":
        data = [dict(o) for o in SCM["remote_networks"]] if folder == "Remote Networks" else []
    elif endpoint in ("/config/network/v1/ipsec-tunnels", "/config/network/v1/ike-gateways"):
        key = "ipsec_tunnels" if endpoint.endswith("ipsec-tunnels") else "ike_gateways"
        wanted = "sc-" if folder == "Service Connections" else "branch-" if folder == "Remote Networks" else None
        data = [dict(o, folder=folder) for o in SCM[key] if wanted and wanted in o["name"]]
    else:
        raise DeviceError(f"SCM GET {endpoint}: HTTP 404")
    return {"data": data[offset:offset + limit], "offset": offset, "limit": limit, "total": len(data)}
