"""PAN-OS and Panorama facts: `<show><vpn><flow>` (C4) and `<show><devices><all>` (C11).

Input is the parsed `<response>` element that `PanosClient.request` / `PanoramaClient` return (defusedxml).

Assumed formats (V21, unverified; tag names from pan-os-python and the PAN-OS CLI reference):

    <response status="success"><result>
      <IPSec><entry><name>aws-tun1</name><inner-if>tunnel.1</inner-if><outer-if>ethernet1/1</outer-if>
             <localip>203.0.113.1</localip><peerip>52.0.0.1</peerip><state>active</state></entry></IPSec>
    </result></response>

    <response status="success"><result><devices>
      <entry name="0071..."><serial>0071...</serial><hostname>fw-dc1</hostname><ip-address>10.0.0.3</ip-address>
             <model>PA-3220</model><connected>yes</connected><ha><state>active</state><peer><serial>0072...</serial>
             </peer></ha></entry>
    </devices></result></response>
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from norn.discovery.model import (InterfaceAddr, ManagedFirewall, TunnelEnd, clean_text, is_token, join_ip,
                                      normalise_interface)
from norn.discovery.observe import DEFAULT_ROW_CAP, ProvFactory, check_rows
from norn.errors import DeviceError


def _result(root: Any, what: str) -> Any:
    if root is None or getattr(root, "tag", None) != "response":
        raise DeviceError(f"{what}: not a PAN-OS <response>")
    if root.get("status") != "success":
        raise DeviceError(f"{what}: status={clean_text(root.get('status'))!r}")
    result = root.find("result")
    if result is None:
        raise DeviceError(f"{what}: no <result>")
    return result


def _text(el: Any, tag: str) -> str:
    return clean_text(el.findtext(tag) or "")


def vpn_flows(device: str, root: Any, prov: ProvFactory, row_cap: int = DEFAULT_ROW_CAP) -> list[TunnelEnd]:
    """One TunnelEnd per IPsec flow. A `<result>` with no `<IPSec>` element and no `<total>` is unreadable."""
    what = "show vpn flow"
    result = _result(root, what)
    entries = result.findall("./IPSec/entry")
    if not entries and result.find("IPSec") is None and result.find("total") is None:
        raise DeviceError(f"{what}: no <IPSec> or <total> in the answer")
    check_rows(len(entries), row_cap, what)
    out = []
    for e in entries:
        intf = normalise_interface(_text(e, "inner-if"), "panos")
        if not re.fullmatch(r"tunnel(\.\d{1,10})?", intf) or not is_token(intf):
            raise DeviceError(f"{what}: unexpected tunnel interface {intf!r}")
        state = _text(e, "state").lower()
        oper = "up" if state == "active" else "down" if state in ("init", "inactive", "down") else "unknown"
        local, peer = join_ip(_text(e, "localip")), join_ip(_text(e, "peerip"))
        fragment = {"name": _text(e, "name"), "interface": intf, "local": local, "peer": peer, "state": state}
        out.append(TunnelEnd(device, intf, local, peer, "ipsec", oper, prov("panos:show vpn flow", fragment)))
    return out


_SERIAL = re.compile(r"[A-Za-z0-9]{1,32}")


def managed_firewalls(root: Any, prov: ProvFactory, row_cap: int = DEFAULT_ROW_CAP) -> list[ManagedFirewall]:
    what = "show devices all"
    result = _result(root, what)
    devices = result.find("devices")
    if devices is None:
        raise DeviceError(f"{what}: no <devices>")
    entries = devices.findall("entry")
    check_rows(len(entries), row_cap, what)
    out = []
    for e in entries:
        serial = _text(e, "serial") or clean_text(e.get("name"))
        if not _SERIAL.fullmatch(serial):
            raise DeviceError(f"{what}: unexpected serial {serial!r}")
        peer = _text(e, "ha/peer/serial") or None
        if peer and not _SERIAL.fullmatch(peer):
            peer = None
        fw = {"serial": serial, "hostname": _text(e, "hostname"), "mgmt_ip": join_ip(_text(e, "ip-address")),
              "model": _text(e, "model"), "connected": _text(e, "connected").lower() == "yes", "ha_peer_serial": peer,
              "ha_state": _text(e, "ha/state").lower() or None}
        out.append(ManagedFirewall(**fw, prov=prov("panorama:show devices all", fw)))  # type: ignore[arg-type]
    return out


def interface_addresses(device: str, root: Any, prov: ProvFactory, row_cap: int = DEFAULT_ROW_CAP) -> list[InterfaceAddr]:
    """`<show><interface>all</interface></show>` (C2): `result/ifnet/entry` with `name` and `ip` (`a.b.c.d/len`)."""
    what = "show interface all"
    result = _result(root, what)
    ifnet = result.find("ifnet")
    if ifnet is None:
        raise DeviceError(f"{what}: no <ifnet>")
    entries = ifnet.findall("entry")
    check_rows(len(entries), row_cap, what)
    out = []
    for e in entries:
        intf = normalise_interface(_text(e, "name"), "panos")
        ip = join_ip(_text(e, "ip").split("/")[0])
        if ip and is_token(intf):
            out.append(InterfaceAddr(device, intf, ip, prov("panos:show interface all", {"interface": intf, "ip": ip})))
    return out


# ---- auto-discovery (docs/autodiscovery-spec.md 6.2): firewall identity, routing engine, interfaces ----------------------
@dataclass(frozen=True)
class SystemInfo:
    """`<show><system><info>` (C1). `advanced_routing` is True for `on`, False for `off`, None when the field is absent."""

    serial: str
    hostname: str
    model: str
    version: str
    advanced_routing: bool | None


@dataclass(frozen=True)
class IfaceRow:
    """One `<show><interface>all` (C2) row that has an IPv4 address. `vrf` is the virtual router (`vr:<name>`) or the
    logical router (`lr:<name>`) the interface forwards in, None when the row names neither."""

    interface: str
    ip: str
    prefix_len: int | None
    zone: str | None
    vrf: str | None


def system_info(root: Any) -> SystemInfo:
    what = "show system info"
    system = _result(root, what).find("system")
    if system is None:
        raise DeviceError(f"{what}: no <system>")
    serial = _text(system, "serial")
    if not _SERIAL.fullmatch(serial):
        raise DeviceError(f"{what}: unexpected serial {serial!r}")
    flag = _text(system, "advanced-routing").lower()
    return SystemInfo(serial=serial, hostname=_text(system, "hostname"), model=_text(system, "model"),
                      version=_text(system, "sw-version"),
                      advanced_routing=True if flag == "on" else False if flag == "off" else None)


def _router(fwd: str) -> str | None:
    kind, _, name = fwd.partition(":")
    name = clean_text(name, 63)
    return name if kind in ("vr", "lr") and name and is_token(name) else None


def interface_rows(root: Any, row_cap: int = DEFAULT_ROW_CAP) -> list[IfaceRow]:
    """Every `ifnet/entry` with a usable IPv4 address (link-local, loopback and `N/A` rows are left out, as in
    `interface_addresses`). An entry with no `<ip>` or an unreadable one is not an address, never an error."""
    what = "show interface all"
    ifnet = _result(root, what).find("ifnet")
    if ifnet is None:
        raise DeviceError(f"{what}: no <ifnet>")
    entries = ifnet.findall("entry")
    check_rows(len(entries), row_cap, what)
    out = []
    for e in entries:
        intf = normalise_interface(_text(e, "name"), "panos")
        raw = _text(e, "ip").split()[0] if _text(e, "ip") else ""
        ip = join_ip(raw.split("/")[0])
        if not ip or not is_token(intf):
            continue
        prefix = None
        if "/" in raw:
            try:
                prefix = ipaddress.ip_interface(raw).network.prefixlen
            except ValueError:
                prefix = None
        zone = clean_text(_text(e, "zone"), 63) or None
        out.append(IfaceRow(intf, ip, prefix, zone if zone and is_token(zone) else None, _router(_text(e, "fwd"))))
    return out


@dataclass(frozen=True)
class PanoramaDevice:
    """One `<show><devices><all>` (C11) entry, with the software version `ManagedFirewall` does not carry."""

    serial: str
    hostname: str
    mgmt_ip: str | None
    model: str
    version: str
    connected: bool
    ha_state: str | None
    ha_peer_serial: str | None


def panorama_devices(root: Any, row_cap: int = DEFAULT_ROW_CAP) -> list[PanoramaDevice]:
    what = "show devices all"
    devices = _result(root, what).find("devices")
    if devices is None:
        raise DeviceError(f"{what}: no <devices>")
    entries = devices.findall("entry")
    check_rows(len(entries), row_cap, what)
    out = []
    for e in entries:
        serial = _text(e, "serial") or clean_text(e.get("name"))
        if not _SERIAL.fullmatch(serial):
            raise DeviceError(f"{what}: unexpected serial {serial!r}")
        peer = _text(e, "ha/peer/serial") or None
        out.append(PanoramaDevice(
            serial=serial, hostname=_text(e, "hostname"), mgmt_ip=join_ip(_text(e, "ip-address")),
            model=_text(e, "model"), version=_text(e, "sw-version"), connected=_text(e, "connected").lower() == "yes",
            ha_state=_text(e, "ha/state").lower() or None, ha_peer_serial=peer if peer and _SERIAL.fullmatch(peer) else None))
    return out
