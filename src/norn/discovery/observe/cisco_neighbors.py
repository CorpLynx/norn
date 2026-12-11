"""IOS-XE identity, neighbour and first-hop-redundancy output (docs/autodiscovery-spec.md 6.3, 13.1).

`show version`, `show inventory`, `show vrf`, `show standby brief`, `show vrrp brief`, `show cdp neighbors detail` and
`show lldp neighbors detail`. Everything here is untrusted text: control characters are stripped, lengths are capped,
rows are bounded (`check_rows`) and anything that cannot be read is a `DeviceError`, never "no rows". A neighbour's
name, platform and capabilities are display-only: nothing here makes them an identity or a key. Its addresses are
leads, and an address is kept only if it parses as a usable IP address.

Assumed formats (V14 in docs/autodiscovery-spec.md, unverified on real equipment):

    show cdp neighbors detail                       show lldp neighbors detail
    -------------------------                       ------------------------------------------------
    Device ID: DIST-RTR2.example.com                Local Intf: Gi1
    Entry address(es):                              Chassis id: 0050.56a1.0a19
      IP address: 10.255.0.2                        Port id: Gi0/1
      IPv6 address: 2001:DB8::2  (global unicast)   System Name: lab-switch
    Platform: cisco C8300,  Capabilities: Router    System Description:
    Interface: GigabitEthernet1,  Port ID (outgoing port): GigabitEthernet5     ...free text...
    Holdtime : 148 sec                              Time remaining: 110 seconds
    Version :                                       System Capabilities: B,R
    ...free text...                                 Management Addresses:
    advertisement version: 2                            IP: 192.168.77.5
    Management address(es):
      IP address: 10.255.0.2

    show inventory                                  show standby brief
    NAME: "Chassis", DESCR: "Cisco C8300 Chassis"   Interface   Grp  Pri P State   Active   Standby   Virtual IP
    PID: C8300-1N1S-6T , VID: V01 , SN: FDO2231A0BC Gi2         1    110 P Active  local    10.1.10.3 10.1.10.254

    show vrrp brief
    Interface   Grp Pri Time  Own Pre State   Master addr/Group addr
    Gi2         1   100 3609      Y  Master  10.1.10.1       10.1.10.254

The free-text blocks (CDP `Version :`, LLDP `System Description:`) are skipped up to the next known key, so a hostile
neighbour cannot put a fake `IP address:` line in them.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from norn.discovery.model import clean_text, normalise_interface
from norn.discovery.observe import DEFAULT_ROW_CAP, check_rows
from norn.discovery.observe.cisco import _check_cli
from norn.errors import DeviceError

NAME_CAP = 64
TEXT_CAP = 96
MAX_ADDRESSES = 8      # per neighbour
MAX_CAPABILITIES = 12
SERIAL = re.compile(r"[A-Za-z0-9]{1,32}")
_HOSTNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
_INTERFACE = re.compile(r"[A-Za-z0-9._:/\-]{1,64}")


def usable_address(raw: object) -> str | None:
    """Canonical IPv4 or IPv6 address a neighbour can be asked for, or None (unparseable, link-local, loopback,
    multicast, unspecified)."""
    if not isinstance(raw, str):
        return None
    try:
        ip = ipaddress.ip_address(raw.strip().split("%")[0])
    except ValueError:
        return None
    if ip.is_link_local or ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return None
    return str(ip)


def _interface(raw: object) -> str | None:
    name = normalise_interface(clean_text(raw, 64), "cisco_iosxe")
    return name if _INTERFACE.fullmatch(name) else None


# ---- show version ---------------------------------------------------------------------------

_VERSION = re.compile(r"^Cisco IOS[- ]XE Software.*?Version\s+(?P<v>[^\s,]+)", re.I | re.M)
_VERSION_ANY = re.compile(r"\bVersion\s+(?P<v>[0-9][^\s,]*)", re.I)
_UPTIME = re.compile(r"^(?P<host>\S+) uptime is ", re.M)
_MODEL = re.compile(r"^cisco\s+(?P<model>\S+)(?:\s+\([^)]*\))?\s+processor", re.I | re.M)
_BOARD_ID = re.compile(r"^Processor board ID\s+(?P<serial>\S+)", re.I | re.M)


@dataclass(frozen=True)
class VersionInfo:
    version: str
    hostname: str | None
    model: str | None
    serial: str | None  # `Processor board ID`; None when the line is absent or is not a plain serial


def parse_version(text: str) -> VersionInfo:
    """Version, hostname, model and serial from `show version`. No version line at all raises DeviceError."""
    _check_cli(text, "show version")
    m = _VERSION.search(text) or _VERSION_ANY.search(text)
    if not m:
        raise DeviceError("show version: no 'Version' line")
    host = _UPTIME.search(text)
    hostname = host.group("host") if host and _HOSTNAME.fullmatch(host.group("host")) else None
    model = _MODEL.search(text)
    board = _BOARD_ID.search(text)
    serial = board.group("serial") if board and SERIAL.fullmatch(board.group("serial")) else None
    return VersionInfo(clean_text(m.group("v"), 32), hostname, clean_text(model.group("model"), 48) if model else None,
                       serial)


# ---- show inventory -------------------------------------------------------------------------

_INV_NAME = re.compile(r'^NAME:\s*"(?P<name>[^"]*)"', re.M)
_INV_PID = re.compile(r"^PID:\s*(?P<pid>[^,]*),\s*VID:\s*(?P<vid>[^,]*),\s*SN:\s*(?P<sn>.*)$")


def parse_inventory(text: str, row_cap: int = DEFAULT_ROW_CAP) -> str | None:
    """The chassis serial: the SN of the entry named "Chassis", else of the first entry. None when that entry has no SN
    (a virtual router). Output with no NAME/PID entry at all raises DeviceError."""
    _check_cli(text, "show inventory")
    if not text.strip():
        raise DeviceError("show inventory: empty answer")
    entries: list[tuple[str, str]] = []  # (name, sn)
    name: str | None = None
    for line in text.splitlines():
        n = _INV_NAME.match(line)
        if n:
            name = clean_text(n.group("name"), 64)
            continue
        p = _INV_PID.match(line.strip())
        if p and name is not None:
            entries.append((name, p.group("sn").strip()))
            name = None
    check_rows(len(entries), row_cap, "show inventory")
    if not entries:
        raise DeviceError("show inventory: no NAME/PID entries")
    chosen = next((e for e in entries if e[0].lower() == "chassis"), entries[0])
    sn = chosen[1]
    if not sn:
        return None
    if not SERIAL.fullmatch(sn):
        raise DeviceError(f"show inventory: unreadable serial {clean_text(sn, 40)!r}")
    return sn


# ---- show vrf ---------------------------------------------------------------------------

_VRF_ROW = re.compile(r"^ {0,3}(?P<name>[A-Za-z0-9._:/\-]{1,128})\s+(?P<rd><not set>|\S+)\s+(?P<proto>[a-z0-9,]+|--)"
                      r"(?:\s+(?P<ifs>.*))?$")


def parse_vrf(text: str, row_cap: int = DEFAULT_ROW_CAP) -> dict[str, list[str]]:
    """{vrf name: [interfaces]} from `show vrf` (blank output: none)."""
    _check_cli(text, "show vrf")
    out: dict[str, list[str]] = {}
    last: str | None = None
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if lines and lines[0].lstrip().lower().startswith("name"):
        lines = lines[1:]
    check_rows(len(lines), row_cap, "show vrf")
    for ln in lines:
        if ln.startswith(" " * 8) and last is not None:  # interface list wrapped onto an indented line
            out[last] += [i for i in (_interface(t) for t in ln.replace(",", " ").split()) if i]
            continue
        m = _VRF_ROW.match(ln.rstrip())
        if not m:
            raise DeviceError(f"show vrf: unreadable row {clean_text(ln)!r}")
        last = clean_text(m.group("name"), 64)
        out[last] = [i for i in (_interface(t) for t in (m.group("ifs") or "").replace(",", " ").split()) if i]
    return out


# ---- FHRP ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class FhrpEntry:
    interface: str
    group: int
    protocol: str  # hsrp | vrrp
    state: str     # as the router reports it, lower case (active, standby, master, backup, init, ...)
    virtual_ip: str | None
    priority: int


_STATE = re.compile(r"[A-Za-z]{2,16}")


def _virtual(raw: str, what: str) -> str | None:
    if raw.lower() in ("unknown", "none", "-", "local"):
        return None
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        raise DeviceError(f"{what}: {clean_text(raw, 40)!r} is not an IP address") from None


def _entry(what: str, protocol: str, intf: str, grp: str, pri: str, state: str, virtual: str) -> FhrpEntry:
    name = _interface(intf)
    if name is None or not _STATE.fullmatch(state) or int(grp) > 65535 or int(pri) > 255:
        raise DeviceError(f"{what}: unreadable row for {clean_text(intf, 40)!r}")
    return FhrpEntry(name, int(grp), protocol, state.lower(), _virtual(virtual, what), int(pri))


def _brief_lines(text: str, what: str, header: str, row_cap: int) -> list[str]:
    """The rows after the header. Blank output means the protocol is not configured; any other text without the header
    is a DeviceError."""
    _check_cli(text, what)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return []
    idx = next((i for i, ln in enumerate(lines) if ln.strip().lower().startswith(header)), None)
    if idx is None:
        raise DeviceError(f"{what}: no '{header}' header line")
    rows = lines[idx + 1:]
    check_rows(len(rows), row_cap, what)
    return rows


_STANDBY = re.compile(r"^(?P<intf>\S+)\s+(?P<grp>\d+)\s+(?P<pri>\d+)\s+(?:P\s+)?(?P<state>[A-Za-z]+)\s+"
                      r"(?P<active>\S+)\s+(?P<standby>\S+)\s+(?P<vip>\S+)$")


def parse_standby_brief(text: str, row_cap: int = DEFAULT_ROW_CAP) -> list[FhrpEntry]:
    """HSRP groups from `show standby brief`: interface, group, priority, state and virtual IP."""
    out = []
    for ln in _brief_lines(text, "show standby brief", "interface", row_cap):
        m = _STANDBY.match(ln.strip())
        if not m:
            raise DeviceError(f"show standby brief: unreadable row {clean_text(ln)!r}")
        out.append(_entry("show standby brief", "hsrp", m["intf"], m["grp"], m["pri"], m["state"], m["vip"]))
    return out


def parse_vrrp_brief(text: str, row_cap: int = DEFAULT_ROW_CAP) -> list[FhrpEntry]:
    """VRRP groups from `show vrrp brief`: interface, group, priority, state and virtual (group) IP."""
    out = []
    for ln in _brief_lines(text, "show vrrp brief", "interface", row_cap):
        tok = ln.split()
        # Interface Grp Pri Time [Own] [Pre] State Master-addr Group-addr: Own and Pre are `Y` or blank
        if len(tok) < 7 or not (tok[1].isdigit() and tok[2].isdigit() and tok[3].isdigit()):
            raise DeviceError(f"show vrrp brief: unreadable row {clean_text(ln)!r}")
        flags, (state, _master, group_addr) = tok[4:-3], tok[-3:]
        if len(flags) > 2 or any(f.upper() not in ("Y", "N") for f in flags):
            raise DeviceError(f"show vrrp brief: unreadable row {clean_text(ln)!r}")
        out.append(_entry("show vrrp brief", "vrrp", tok[0], tok[1], tok[2], state, group_addr))
    return out


# ---- neighbours ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Neighbor:
    protocol: str                      # cdp | lldp
    name: str                          # advertised: display only, never an identity
    addresses: tuple[str, ...]         # management or entry addresses, usable ones only, management first
    platform: str
    local_interface: str | None
    remote_interface: str | None
    capabilities: tuple[str, ...]


_SEPARATOR = re.compile(r"^\s*-{5,}\s*$")
_CDP_DEVICE = re.compile(r"^Device ID:\s*(?P<v>.*)$")
_CDP_IP = re.compile(r"^\s+IP(?:v6)? address:\s*(?P<ip>[0-9A-Fa-f:.]+)")
_CDP_PLATFORM = re.compile(r"^Platform:\s*(?P<platform>.*?),\s*Capabilities:\s*(?P<caps>.*)$")
_CDP_INTERFACE = re.compile(r"^Interface:\s*(?P<local>[^,]+),\s*Port ID \(outgoing port\):\s*(?P<remote>.*)$")
_CDP_SKIP_TO = ("advertisement version", "duplex", "native vlan", "vtp management domain", "management address",
                "power drawn", "holdtime", "total cdp entries", "-----")


def parse_cdp_detail(text: str, row_cap: int = DEFAULT_ROW_CAP) -> list[Neighbor]:
    """Neighbours from `show cdp neighbors detail`. Blank output means none; other text with no `Device ID:` line, or an
    entry without one, is a DeviceError."""
    _check_cli(text, "show cdp neighbors detail")
    if not text.strip():
        return []
    blocks: list[list[str]] = []
    for line in text.splitlines():
        if _CDP_DEVICE.match(line):
            blocks.append([line])
        elif blocks:
            blocks[-1].append(line)
    if not blocks:
        if re.search(r"Total cdp entries displayed\s*:\s*0", text, re.I):
            return []
        raise DeviceError("show cdp neighbors detail: no 'Device ID:' entries")
    check_rows(len(blocks), row_cap, "show cdp neighbors detail")
    out = []
    for block in blocks:
        name = clean_text(_CDP_DEVICE.match(block[0]).group("v"), NAME_CAP)  # type: ignore[union-attr]
        mgmt: list[str] = []
        entry: list[str] = []
        platform, caps, local, remote = "", (), None, None
        section = ""
        skipping = False
        ends = ("advertisement version",) if any(
            ln.strip().lower().startswith("advertisement version") for ln in block) else _CDP_SKIP_TO
        for line in block[1:]:
            low = line.strip().lower()
            if skipping:  # the free-text `Version :` block: ends only at `advertisement version` when there is one
                if not low.startswith(ends):
                    continue
                skipping = False
            if low.startswith("entry address"):
                section = "entry"
            elif low.startswith("management address"):
                section = "mgmt"
            elif (m := _CDP_IP.match(line)):
                if (ip := usable_address(m.group("ip"))) and len(mgmt) + len(entry) < 2 * MAX_ADDRESSES:
                    (mgmt if section == "mgmt" else entry).append(ip)
            elif (m := _CDP_PLATFORM.match(line)):
                platform = clean_text(m.group("platform"), TEXT_CAP)
                caps = tuple(clean_text(c, 24) for c in m.group("caps").split()[:MAX_CAPABILITIES])
                section = ""
            elif (m := _CDP_INTERFACE.match(line)):
                local, remote = _interface(m.group("local")), _interface(m.group("remote"))
                section = ""
            elif low.startswith("version"):
                skipping, section = True, ""
        addresses = tuple(dict.fromkeys(mgmt + entry))[:MAX_ADDRESSES]
        out.append(Neighbor("cdp", name, addresses, platform, local, remote, caps))
    return out


_LLDP_SKIP_TO = ("time remaining", "system capabilities", "enabled capabilities", "management address",
                 "auto negotiation", "-----")
_LLDP_LOCAL = re.compile(r"^Local Intf:\s*(?P<v>\S+)")
_LLDP_PORT = re.compile(r"^Port id:\s*(?P<v>.*)$", re.I)
_LLDP_NAME = re.compile(r"^System Name:\s*(?P<v>.*)$", re.I)
_LLDP_CAPS = re.compile(r"^System Capabilities:\s*(?P<v>.*)$", re.I)
_LLDP_IP = re.compile(r"^\s+IP:\s*(?P<ip>[0-9A-Fa-f:.]+)")
_LLDP_CHASSIS = re.compile(r"^Chassis id:\s*(?P<v>.*)$", re.I)


def parse_lldp_detail(text: str, row_cap: int = DEFAULT_ROW_CAP) -> list[Neighbor]:
    """Neighbours from `show lldp neighbors detail`. Blank output means none; other text with no `Local Intf:` entry is
    a DeviceError. With no `System Name:` the chassis id is the (display-only) name. LLDP does not advertise a
    platform, so it is empty."""
    _check_cli(text, "show lldp neighbors detail")
    if not text.strip():
        return []
    blocks: list[list[str]] = []
    for line in text.splitlines():
        if _LLDP_LOCAL.match(line):
            blocks.append([line])
        elif blocks:
            blocks[-1].append(line)
    if not blocks:
        if re.search(r"Total entries displayed\s*:\s*0", text, re.I):
            return []
        raise DeviceError("show lldp neighbors detail: no 'Local Intf:' entries")
    check_rows(len(blocks), row_cap, "show lldp neighbors detail")
    out = []
    for block in blocks:
        local = _interface(_LLDP_LOCAL.match(block[0]).group("v"))  # type: ignore[union-attr]
        name = chassis = ""
        remote, caps, addresses = None, (), []
        in_mgmt = skipping = False
        ends = ("time remaining",) if any(ln.strip().lower().startswith("time remaining") for ln in block) \
            else _LLDP_SKIP_TO
        for line in block[1:]:
            low = line.strip().lower()
            if skipping:  # the free-text `System Description:` block: ends only at `Time remaining` when there is one
                if not low.startswith(ends):
                    continue
                skipping = False
            if low.startswith("management address"):
                in_mgmt = True
            elif in_mgmt and (m := _LLDP_IP.match(line)):
                if (ip := usable_address(m.group("ip"))) and len(addresses) < MAX_ADDRESSES:
                    addresses.append(ip)
            elif (m := _LLDP_NAME.match(line)):
                name, in_mgmt = clean_text(m.group("v"), NAME_CAP), False
            elif (m := _LLDP_CHASSIS.match(line)):
                chassis, in_mgmt = clean_text(m.group("v"), NAME_CAP), False
            elif (m := _LLDP_PORT.match(line)):
                remote, in_mgmt = _interface(m.group("v")), False
            elif (m := _LLDP_CAPS.match(line)) and not low.startswith("enabled"):
                caps = tuple(clean_text(c, 12) for c in m.group("v").replace(",", " ").split()[:MAX_CAPABILITIES])
                in_mgmt = False
            elif low.startswith("system description"):
                skipping, in_mgmt = True, False
            elif low.startswith("time remaining"):
                in_mgmt = False
        out.append(Neighbor("lldp", name or chassis, tuple(dict.fromkeys(addresses)), "", local, remote, caps))
    return out
