"""`norn routes collect`: read every routing table into capture files.

Every request goes through Norn's clients, so the usual guarantees hold unchanged:

* read-only allowlists for Cisco commands, PAN-OS XML API calls and AWS operations;
* credentials only from the environment variables the inventory names;
* PAN-OS through Panorama (``target=<serial>``, following HA to the active member) or directly;
* AWS across accounts by assume-role (with the packaged session policy and external ids) or profiles;
* VPN pre-shared keys cut from AWS answers before anything sees them;
* every request written to Norn's audit log.

What is asked:

* IOS-XE: ``show version``, ``show vrf``, ``show ip route``, ``show ip route vrf NAME`` per VRF.
  Norn's allowlist has no full ``show ip interface``; interface addresses come from the connected and
  local routes instead (see parsers.derive_interfaces).
* PAN-OS: ``show system info``, ``show interface all``, and the route table of the device's routing
  engine (legacy virtual routers or advanced logical routers; the other is tried if that fails).
* AWS, per account and region: VPCs, subnets, route tables, transit gateways and their attachments,
  the routes of every TGW route table an attachment is associated with (search, state active or
  blackhole), VPN connections, customer gateways, VPN gateways, peerings, NAT gateways, VPC endpoints,
  the entries of the prefix lists routes use, and, to say who owns an address, every ENI and each
  instance's Name tag and state (D22). Security groups are not read: ENIs carry their names, and
  `norn trace run` is what evaluates them.

Each device or account/region is written to its own capture file as soon as it is read, so a device
that fails does not lose the others. ``manifest.routes.json`` records what failed and why.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as SafeET

from norn import audit
from norn.inventory import load_inventory

from . import FORMAT, write_private
from .model import slug

MANIFEST = "manifest.routes.json"




@dataclass
class Result:
    """What happened to one device or account/region. `file` is set when a capture was written; `error` when nothing
    was (the other devices carry on). A capture can be written with `notes`: it is usable but incomplete."""

    target: str
    platform: str
    file: str = ""
    error: str = ""
    notes: list[str] = field(default_factory=list)  # problems: a command or call that failed
    info: list[str] = field(default_factory=list)  # context: Panorama target, HA redirection




# ---- IOS-XE --------------------------------------------------------------------------------------


def vrf_names(show_vrf: str) -> list[str]:
    """VRF names with IPv4 from `show vrf` (IOS-XE: Name, Default RD, Protocols, Interfaces)."""
    names = []
    # Only VRFs with an ipv4 address family have an IPv4 table to read. A long interface list wraps onto
    # lines indented with spaces only; those are not VRF rows.
    for line in show_vrf.splitlines():
        parts = line.split()
        if not parts or parts[0] in ("Name", "%") or line.startswith("  " * 6):
            continue
        if len(parts) >= 3 and re.match(r"[A-Za-z0-9._:/\-]{1,128}$", parts[0]):
            protocols = " ".join(parts[1:])
            if "ipv4" in protocols:
                names.append(parts[0])
    return names


def collect_iosxe(device: Any, out: Path, log: Callable[[str], None]) -> Result:
    """One router into <name>.iosxe.txt: each command's output after a `!! command:` marker. Only `show ip route` is
    required; a failed `show version`, `show vrf` or per-VRF table is recorded as a note and the rest still saved."""
    from norn.drivers.cisco_iosxe import CiscoClient

    res = Result(device.name, "iosxe")
    client = CiscoClient(device)
    chunks = [f"!! device: {device.name}", f"!! collected: {_now()}"]
    try:
        for cmd in ("show version", "show vrf", "show ip route"):
            try:
                text = client.show(cmd)
            except Exception as exc:  # noqa: BLE001 - one command failing still leaves the others
                if cmd == "show ip route":
                    raise
                res.notes.append(f"{cmd}: {exc}")
                continue
            chunks += [f"!! command: {cmd}", text.rstrip()]
            if cmd == "show vrf":
                for vrf in vrf_names(text):
                    vcmd = f"show ip route vrf {vrf}"
                    try:
                        chunks += [f"!! command: {vcmd}", client.show(vcmd).rstrip()]
                    except Exception as exc:  # noqa: BLE001
                        res.notes.append(f"{vcmd}: {exc}")
        path = out / f"{slug(device.name)}.iosxe.txt"
        write_private(path, "\n".join(chunks) + "\n")
        res.file = path.name
    finally:
        client.close()
    return res


# ---- PAN-OS --------------------------------------------------------------------------------------

PANOS_INFO = "<show><system><info></info></system></show>"
PANOS_IFACES = "<show><interface>all</interface></show>"
PANOS_LEGACY = "<show><routing><route></route></routing></show>"
PANOS_ADVANCED = "<show><advanced-routing><route></route></advanced-routing></show>"


def collect_panos(device: Any, panorama: Any, out: Path, log: Callable[[str], None]) -> Result:
    """One firewall into <name>.panos.xml: a bundle element holding each answered request's <response>. The answers are
    re-parsed with defusedxml (which refuses entity tricks) before they are written."""
    from norn.drivers.panos import make_client

    res = Result(device.name, "panos")
    client = make_client(device, panorama)
    bundle = ET.Element(f"{FORMAT}-panos", {"device": device.name, "collected": _now()})
    if client.target:
        bundle.set("via", f"panorama target={client.target}")
    res.info.extend(client.notes)

    def ask(cmd: str) -> bool:
        try:
            root = client.request({"type": "op", "cmd": cmd}, cmd)
        except Exception as exc:  # noqa: BLE001
            res.notes.append(f"{cmd}: {exc}")
            return False
        node = ET.SubElement(bundle, "command", {"cmd": cmd})
        node.append(SafeET.fromstring(ET.tostring(root)))
        return True

    try:
        ask(PANOS_INFO)
        ask(PANOS_IFACES)
        # The device's configured routing engine first. If it does not answer (the other engine is in use), try the
        # other; only when both fail is there nothing to save. parsers.panos ignores the error answer of the idle one.
        first, second = (
            (PANOS_ADVANCED, PANOS_LEGACY) if device.routing_engine == "advanced" else (PANOS_LEGACY, PANOS_ADVANCED)
        )
        if not ask(first) and not ask(second):
            raise RuntimeError("neither routing engine answered a route table request: " + "; ".join(res.notes[-2:]))
        path = out / f"{slug(device.name)}.panos.xml"
        write_private(path, ET.tostring(bundle, encoding="unicode"))
        res.file = path.name
    finally:
        client.close()
    return res


# ---- AWS -------------------------------------------------------------------------------------------

TGW_ROUTE_FILTER = [{"Name": "state", "Values": ["active", "blackhole"]}]


def collect_aws(env: Any, account: Any, region: str, out: Path, log: Callable[[str], None]) -> Result:
    """One account and region into <account>-<region>.aws.json (the EC2 API's own answers under "data"). Only
    DescribeRouteTables is required; any other failed read is a note, and its objects are simply missing."""
    from norn import aws_read

    acct = account.account_id
    res = Result(f"{account.name} {region}", "aws")
    # The reads shared with the web UI's AWS map (one reader, D25); a missing permission skips that kind of object.
    reading = aws_read.read(env, acct, region, ("peering", "vpn", "instances"))
    if reading.failed("describe_route_tables"):
        raise RuntimeError(next(f"{op}: {why}" for op, why in reading.errors if op == "ec2:DescribeRouteTables"))
    data: dict[str, Any] = dict(reading.data)

    # TGW route tables: the ones attachments are associated with, on transit gateways this account owns
    # (only the owner can search them). Norn's allowlist has no DescribeTransitGatewayRouteTables, so a
    # route table no attachment uses is not seen; it forwards nothing anyway.
    owned = {t["TransitGatewayId"] for t in data["TransitGateways"] if t.get("OwnerId") in (acct, None, "")}
    rts: dict[str, str] = {}
    for a in data["TransitGatewayAttachments"]:
        rt = (a.get("Association") or {}).get("TransitGatewayRouteTableId")
        if rt and a.get("TransitGatewayId") in owned:
            rts[rt] = a["TransitGatewayId"]
    tgw_rts: dict[str, Any] = {}
    for rt, tgw in sorted(rts.items()):
        try:
            ans = env.call(
                acct,
                region,
                "search_transit_gateway_routes",
                TransitGatewayRouteTableId=rt,
                Filters=TGW_ROUTE_FILTER,
                MaxResults=1000,
            )
        except Exception as exc:  # noqa: BLE001
            res.notes.append(f"ec2:SearchTransitGatewayRoutes {rt}: {aws_read.reason(exc)}")
            continue
        tgw_rts[rt] = {
            "TransitGatewayId": tgw,
            "Routes": ans.get("Routes", []),
            "AdditionalRoutesAvailable": bool(ans.get("AdditionalRoutesAvailable")),
        }
    data["TransitGatewayRouteTables"] = tgw_rts

    # Routes can point at a managed prefix list instead of a CIDR; the parser expands it, so its entries are needed.
    prefix_lists = set()
    for rtb in data["RouteTables"]:
        for r in rtb.get("Routes", []) or []:
            if r.get("DestinationPrefixListId"):
                prefix_lists.add(r["DestinationPrefixListId"])
    for rt in tgw_rts.values():
        for r in rt["Routes"]:
            if r.get("PrefixListId"):
                prefix_lists.add(r["PrefixListId"])
    pls: dict[str, list[str]] = {}
    for pl in sorted(prefix_lists):
        entries = reading.get("get_managed_prefix_list_entries", "Entries", env, PrefixListId=pl)
        if entries:
            pls[pl] = [e["Cidr"] for e in entries if e.get("Cidr")]
    data["PrefixLists"] = pls
    res.notes += [f"{op}: {why}" for op, why in reading.errors]

    doc = {
        FORMAT: "aws",
        "account": {"id": acct, "name": account.name},
        "region": region,
        "collected": _now(),
        "data": data,
    }
    path = out / f"{slug(account.name)}-{region}.aws.json"
    write_private(path, json.dumps(doc, indent=1, default=str))
    res.file = path.name
    return res


# ---- driver ------------------------------------------------------------------------------------------


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def collect(*args: Any, **kwargs: Any) -> list[Result]:
    """Read every device and AWS account/region of a Norn inventory into capture files in `out`.

    Arguments as for `_collect`. Norn's audit log records these requests as mode "routes".
    """
    with audit.mode("routes"):
        return _collect(*args, **kwargs)


# `_collect` always writes the manifest, even when every target failed: `routes build` reads it for the run time
# and for the failures it shows as page warnings.


def _collect(
    inventory_path: str | None,
    out: Path,
    *,
    demo: bool = False,
    only: list[str] | None = None,
    platforms: list[str] | None = None,
    log: Callable[[str], None] = print,
    inv: Any = None,
) -> list[Result]:
    if inv is None:
        if demo:
            from norn.demo import lab

            inv = lab.install()
        else:
            inv = load_inventory(inventory_path)
    wanted = set(platforms or ["aws", "panos", "iosxe"])
    picked = set(only or [])
    results: list[Result] = []
    out.mkdir(parents=True, exist_ok=True)

    def run(label: str, platform: str, fn: Callable[[], Result]) -> None:
        log(f"  {platform:6} {label} …")
        try:
            r = fn()
        except Exception as exc:  # noqa: BLE001 - keep going: one unreachable device must not stop the rest
            r = Result(label, platform, error=f"{type(exc).__name__}: {exc}")
        results.append(r)
        status = f"wrote {r.file}" if r.file else f"FAILED: {r.error}"
        log(f"  {platform:6} {label}: {status}" + (f" ({len(r.notes)} notes)" if r.notes else ""))

    panorama = None
    devices = [d for d in inv.devices.values() if not picked or d.name in picked]
    if any(d.platform == "panos" and d.via == "panorama" for d in devices) and "panos" in wanted:
        from norn.drivers.panos import PanoramaClient

        panorama = PanoramaClient(inv.panorama) if inv.panorama else None
    try:
        for d in devices:
            if d.platform == "cisco_iosxe" and "iosxe" in wanted:
                run(d.name, "iosxe", lambda d=d: collect_iosxe(d, out, log))
            elif d.platform == "panos" and "panos" in wanted:
                run(d.name, "panos", lambda d=d: collect_panos(d, panorama, out, log))
    finally:
        if panorama is not None:
            panorama.close()

    if "aws" in wanted and inv.aws_accounts:
        from norn.drivers.aws import AwsEnv

        env = AwsEnv(inv)
        try:
            for acct in inv.aws_accounts:
                if picked and acct.name not in picked and acct.account_id not in picked:
                    continue
                for region in acct.regions:
                    run(f"{acct.name} {region}", "aws", lambda a=acct, r=region: collect_aws(env, a, r, out, log))
        finally:
            env.close()

    manifest = {
        FORMAT: "manifest",
        "collected": _now(),
        "inventory": "demo lab" if demo else str(getattr(inv, "path", inventory_path or "")),
        "results": [r.__dict__ for r in results],
    }
    write_private(out / MANIFEST, json.dumps(manifest, indent=1))
    return results
