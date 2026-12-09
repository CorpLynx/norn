"""AWS Direct Connect and the router side of it (docs/autodiscovery-spec.md 6.6, G7-G9).

Cloud side, from answers already cut by `observe.aws.KEEP` (no `authKey`, no `customerRouterConfig`):
  DescribeVirtualInterfaces                 `virtualInterfaces[]`: id, type, state, customerAddress, amazonAddress (CIDR),
                                            directConnectGatewayId or virtualGatewayId
  DescribeDirectConnectGateways             the gateway and its state
  DescribeDirectConnectGatewayAttachments   which virtual interface is attached to which gateway
  ec2 DescribeTransitGatewayAttachments     resource-type direct-connect-gateway: `ResourceId` is the gateway id,
                                            `TransitGatewayAttachmentId` is what the engine follows
Router side: every address on the router's interfaces (Cisco `show ip interface brief`, PAN-OS `show interface all`; unlike
the tunnel joins a link-local 169.254.x.x address is kept, Direct Connect BGP runs on them) and, for IOS-XE, the BGP
neighbours of `show ip bgp summary`.

Formats are unverified on real equipment (V22 in docs/gaps-and-roadmap.md); anything unreadable is a DeviceError.
"""

from __future__ import annotations

import re
from typing import Any

from norn.discovery.model import AwsDxAttachment, AwsDxVif, RouterDx, clean_text, dx_ip, is_token, normalise_interface
from norn.discovery.observe import DEFAULT_ROW_CAP, ProvFactory, check_rows
from norn.discovery.observe import cisco as ocisco
from norn.discovery.observe import panos as opanos
from norn.errors import DeviceError

DEAD_VIF_STATES = ("deleted", "deleting", "rejected", "confirming", "pending", "verifying")  # not (yet) a working VIF
_VIF_OPER = {"available": "up", "down": "down", "testing": "unknown"}


def _list(resp: Any, key: str, what: str) -> list[Any]:
    try:
        rows = resp[key]
    except (KeyError, TypeError):
        raise DeviceError(f"AWS {what} answer is missing {key}") from None
    if not isinstance(rows, list):
        raise DeviceError(f"AWS {what}: {key} is not a list")
    return rows


def _token(v: Any, what: str) -> str | None:
    if v in (None, ""):
        return None
    if not isinstance(v, str) or not is_token(v):
        raise DeviceError(f"AWS {what}: unexpected id {clean_text(v)!r}")
    return v


def direct_connect(account: str, region: str, vif_resp: Any, gw_resp: Any, gwatt_resp: Any, tgwatt_resp: Any,
                   prov: ProvFactory, row_cap: int = DEFAULT_ROW_CAP, *,
                   owners: dict[str, str] | None = None) -> list[AwsDxVif | AwsDxAttachment]:
    """The IPv4 virtual interfaces of one account and region, each with the gateway it is attached to, and the Transit
    Gateway attachments of Direct Connect gateways. `owners` maps an AWS account id to the inventory's name for it (a
    Transit Gateway attachment is named after the account that owns the Transit Gateway when it is a known account).
    A virtual interface whose gateway is named by both the interface and the attachments, differently, gets no gateway
    (never pick one)."""
    vifs = _list(vif_resp, "virtualInterfaces", "DescribeVirtualInterfaces")
    gws = _list(gw_resp, "directConnectGateways", "DescribeDirectConnectGateways")
    gwatts = _list(gwatt_resp, "directConnectGatewayAttachments", "DescribeDirectConnectGatewayAttachments")
    tgwatts = _list(tgwatt_resp, "TransitGatewayAttachments", "DescribeTransitGatewayAttachments")
    for n, what in ((len(vifs), "DescribeVirtualInterfaces"), (len(gws), "DescribeDirectConnectGateways"),
                    (len(gwatts), "DescribeDirectConnectGatewayAttachments"),
                    (len(tgwatts), "DescribeTransitGatewayAttachments")):
        check_rows(n, row_cap, what)
    live_gws = {_token(g.get("directConnectGatewayId"), "gateway") for g in gws
                if isinstance(g, dict) and g.get("directConnectGatewayState") not in ("deleting", "deleted")}
    attached: dict[str, set[str]] = {}  # vif id -> gateways it is attached to
    for a in gwatts:
        if isinstance(a, dict) and a.get("attachmentState") in ("attached", "attaching"):
            vid, gid = _token(a.get("virtualInterfaceId"), "virtual interface"), _token(a.get("directConnectGatewayId"), "gateway")
            if vid and gid:
                attached.setdefault(vid, set()).add(gid)
    out: list[AwsDxVif | AwsDxAttachment] = []
    for v in vifs:
        if not isinstance(v, dict) or v.get("virtualInterfaceState") in DEAD_VIF_STATES:
            continue
        if str(v.get("addressFamily", "ipv4")).lower() != "ipv4":
            continue
        vid = _token(v.get("virtualInterfaceId"), "virtual interface")
        if not vid:
            raise DeviceError("AWS virtual interface without an id")
        customer, amazon = dx_ip(v.get("customerAddress")), dx_ip(v.get("amazonAddress"))
        if not customer or not amazon:
            raise DeviceError(f"AWS virtual interface {vid}: customerAddress or amazonAddress is not an IPv4 address")
        own = _token(v.get("directConnectGatewayId"), "gateway")
        seen = attached.get(vid, set())
        if own and seen and seen != {own}:
            gw = None  # the interface and the attachments disagree
        else:
            gw = own or (next(iter(seen)) if len(seen) == 1 else None)
        if gw and live_gws and gw not in live_gws:
            gw = None  # a gateway that no longer exists
        vgw = _token(v.get("virtualGatewayId"), "VGW") if not gw else None
        state = str(v.get("virtualInterfaceState", ""))
        fragment = {"vif": vid, "customer": customer, "amazon": amazon, "gateway": gw, "vgw": vgw, "state": state}
        out.append(AwsDxVif(account, region, vid, clean_text(v.get("virtualInterfaceName")), clean_text(v.get("virtualInterfaceType")),
                            customer, amazon, gw, vgw, _VIF_OPER.get(state, "unknown"),
                            prov("aws:directconnect.DescribeVirtualInterfaces", fragment)))
    for t in tgwatts:
        if not isinstance(t, dict) or t.get("ResourceType") != "direct-connect-gateway" \
                or t.get("State") in ("deleted", "deleting", "failed", "rejected"):
            continue
        gid, att = _token(t.get("ResourceId"), "gateway"), _token(t.get("TransitGatewayAttachmentId"), "attachment")
        if gid and att:
            owner = (owners or {}).get(str(t.get("TransitGatewayOwnerId") or ""), account)
            out.append(AwsDxAttachment(gid, att, owner, region,
                                       prov("aws:ec2.DescribeTransitGatewayAttachments", {"gateway": gid, "attachment": att})))
    return out


# ---- the router side -----------------------------------------------------------------------------------------------

def cisco_addresses(brief: str, row_cap: int = DEFAULT_ROW_CAP) -> tuple[tuple[str, str], ...]:
    """(interface, ip) for every addressed interface of `show ip interface brief`, link-local included."""
    return tuple((name, ip) for name, raw in ocisco._brief_rows(brief, row_cap)
                 if is_token(name) and (ip := dx_ip(raw)))


def panos_addresses(root: Any, row_cap: int = DEFAULT_ROW_CAP) -> tuple[tuple[str, str], ...]:
    """(interface, ip) for every addressed interface of `<show><interface>all` (C2), link-local included."""
    what = "show interface all"
    ifnet = opanos._result(root, what).find("ifnet")
    if ifnet is None:
        raise DeviceError(f"{what}: no <ifnet>")
    entries = ifnet.findall("entry")
    check_rows(len(entries), row_cap, what)
    out = []
    for e in entries:
        intf = normalise_interface(opanos._text(e, "name"), "panos")
        ip = dx_ip(opanos._text(e, "ip").split("/")[0])
        if ip and is_token(intf):
            out.append((intf, ip))
    return tuple(out)


_BGP_ROW = re.compile(r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<ver>\d)\s+(?P<asn>\S+)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\S+\s+(?P<state>\S+)\s*$")


def bgp_neighbors(text: str, row_cap: int = DEFAULT_ROW_CAP) -> tuple[tuple[str, str], ...]:
    """(neighbour address, oper) from `show ip bgp summary`: oper is `up` when the last column is a prefix count
    (Established) and `down` for Idle, Active, Connect and the like. `% BGP not active` is a real answer (no neighbours);
    any other `% ` line, or text with no `Neighbor` header and no such answer, is a DeviceError."""
    if not isinstance(text, str):
        raise DeviceError("show ip bgp summary: no text output")
    if re.search(r"^% BGP not active", text, re.M):
        return ()
    if re.search(r"^% ", text, re.M):
        raise DeviceError(f"show ip bgp summary: the device rejected the command: {clean_text(text.strip().splitlines()[0])!r}")
    lines = text.splitlines()
    head = next((i for i, ln in enumerate(lines) if ln.lstrip().startswith("Neighbor")), None)
    if head is None:
        raise DeviceError("show ip bgp summary: no Neighbor table in the answer")
    out = []
    for ln in lines[head + 1:]:
        if not ln.strip():
            continue
        m = _BGP_ROW.match(ln.strip())
        if not m:
            raise DeviceError(f"show ip bgp summary: unreadable row {clean_text(ln)!r}")
        ip = dx_ip(m.group("ip"))
        if ip:
            out.append((ip, "up" if m.group("state").isdigit() else "down"))
    check_rows(len(out), row_cap, "show ip bgp summary")
    return tuple(out)


def router_dx(device: str, interfaces: tuple[tuple[str, str], ...], bgp: tuple[tuple[str, str], ...] | None,
              prov: ProvFactory, source: str) -> RouterDx:
    fragment = {"interfaces": sorted(interfaces), "bgp": sorted(bgp) if bgp is not None else None}
    return RouterDx(device, interfaces, bgp, prov(source, fragment))
