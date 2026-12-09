"""IOS-XE simulator: answers `show` commands from the lab model in real IOS-XE output formats,
so the driver's parsers and ntc-templates run unchanged."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from norn.demo.lab import CISCO

INVALID = "                ^\n% Invalid input detected at '^' marker.\n"


# Real IOS accepts any unambiguous prefix of every keyword (`show run` = `show running-config`). The
# simulator does the same so a guard that only matches full words is exercised realistically.
_KEYWORDS = [k.split() for k in (
    "show ip cef", "show ip route", "show ip interface brief", "show ip interface", "show ip arp",
    "show ip access-lists", "show access-lists", "show ip nat statistics", "show ip nat translations",
    "show zone security", "show ip inspect interfaces", "show version", "show running-config", "show startup-config",
    "show derived-config", "show tech-support", "show archive", "show logging", "show snmp user",
    "show crypto pki certificates", "show aaa servers", "show interfaces description", "show interface description",
    "show vrf", "show ip bgp", "show ip bgp summary", "show ip bgp vpnv4 vrf", "show ip static route",
)]


def expand_abbreviations(cmd: str) -> str | None:
    """Canonical full-word command, or None when a keyword is ambiguous. Unknown words pass through."""
    toks, out, cands = cmd.split(), [], _KEYWORDS
    for i, t in enumerate(toks):
        live = [k for k in cands if len(k) > i and k[i].startswith(t)]
        if not live:
            out.extend(toks[i:])
            break
        exact = [k for k in live if k[i] == t]
        pool = exact or live
        words = {k[i] for k in pool}
        if len(words) != 1:
            return None
        out.append(words.pop())
        cands = pool
    return " ".join(out)


class SimConnection:
    """Stands in for the Netmiko connection inside `CiscoClient` (the `connection_override` seam): the driver sends its
    commands to `send_command`, after its own allowlist check, and parses what comes back with ntc-templates as usual.
    A command the simulator does not know gets an IOS-style "% Invalid input" answer, like a real router."""

    def __init__(self, name: str):
        self.name = name
        self.dev = CISCO[name]

    def disconnect(self) -> None:
        pass

    def enable(self) -> None:
        pass

    # ---- dispatcher -------------------------------------------------------------------------
    def send_command(self, command: str, read_timeout: int = 60) -> str:
        cmd = expand_abbreviations(" ".join(command.split()))
        if cmd is None:
            return "% Ambiguous command:  " + repr(command) + "\n"
        handlers = [
            (r"show ip cef (?:vrf \S+ )?(\S+)", self._cef),
            (r"show ip route (?:vrf \S+ )?(\d+\.\d+\.\d+\.\d+)", self._route_one),
            (r"show ip route", lambda: self._route_table()),
            (r"show ip bgp summary", lambda: self._bgp_summary()),
            (r"show ip bgp vpnv4 vrf \S+ summary", lambda: self._bgp_summary()),
            (r"show ip bgp vpnv4 vrf \S+ (\d+\.\d+\.\d+\.\d+)", self._bgp_one),
            (r"show ip bgp (\d+\.\d+\.\d+\.\d+)", self._bgp_one),
            (r"show ip static route(?: vrf \S+)?", lambda: self._static()),
            (r"show ip interface brief", lambda: self._brief()),
            (r"show ip interface (\S+)", self._interface),
            (r"show ip arp (?:vrf \S+ )?(\S+)", self._arp),
            (r"show ip arp", lambda: self._arp(None)),
            (r"show ip access-lists (\S+)", self._acl),
            (r"show (?:ip )?access-lists", lambda: "".join(self._acl(n) for n in self.dev["acls"])),
            (r"show ip nat statistics", lambda: self._nat_statistics()),
            (r"show zone security", lambda: self._zones()),
            (r"show ip inspect interfaces", lambda: self._inspect()),
            (r"show ip nat translations", lambda: "! simulated sensitive output (never reachable through the norn guard)\n"),
            (r"show version", lambda: self._version()),
            (r"show inventory", lambda: self._inventory()),
            (r"show standby brief", lambda: self._standby()),
            (r"show vrrp brief", lambda: ""),
            (r"show cdp neighbors detail", lambda: self._cdp()),
            (r"show lldp neighbors detail", lambda: self._lldp()),
            (r"show (?:running-config|startup-config|derived-config)", lambda: self._running()),
            (r"show (?:tech-support|archive|logging|snmp user|crypto pki certificates|aaa servers)",
             lambda: "! simulated sensitive output (never reachable through the norn guard)\n"),
            (r"show vrf", lambda: "  Name      Default RD  Protocols  Interfaces\n"),
            (r"show interfaces? description", lambda: self._descriptions()),
            (r"show interfaces (Tunnel\d+)", self._tunnel),
            (r"show crypto session", lambda: self._crypto_sessions()),
        ]
        for pattern, fn in handlers:
            m = re.fullmatch(pattern, cmd)
            if m:
                return fn(*m.groups())
        return INVALID

    # ---- model helpers -------------------------------------------------------------------------
    def _connected(self) -> list[tuple[ipaddress.IPv4Network, str, str]]:
        out = []
        for i in self.dev["interfaces"]:
            iface = ipaddress.ip_interface(i["ip"])
            out.append((iface.network, i["name"], str(iface.ip)))
        return out

    def _lookup(self, ip: str) -> tuple[str, str, str | None, str] | None:
        """(prefix, kind, next_hop, interface) by longest match: receive > connected > routes."""
        addr = ipaddress.ip_address(ip)
        for _net, name, own in self._connected():
            if own == ip:
                return f"{own}/32", "receive", None, name
        best = None
        for net, name, _own in self._connected():
            if addr in net and (best is None or net.prefixlen > best[0].prefixlen):
                best = (net, "attached", None, name)
        for prefix, nh, name, _src in self.dev["routes"]:
            net = ipaddress.ip_network(prefix)
            if addr in net and (best is None or net.prefixlen > best[0].prefixlen):
                best = (net, "nexthop", nh, name)
        if best is None:
            return None
        return str(best[0]), best[1], best[2], best[3]

    # ---- commands ---------------------------------------------------------------------------------
    def _cef(self, ip: str) -> str:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return INVALID
        hit = self._lookup(ip)
        if hit is None:
            return "0.0.0.0/0\n  no route\n"
        prefix, kind, nh, name = hit
        if kind == "receive":
            return f"{prefix}\n  receive for {name}\n"
        if kind == "attached":
            return f"{prefix}\n  attached to {name}\n"
        return f"{prefix}\n  nexthop {nh} {name}\n"

    def _source(self, prefix: str, kind: str) -> str:
        if kind in ("attached", "receive"):
            return "connected"
        for p, _nh, _name, src in self.dev["routes"]:
            if p == prefix:
                return src
        return "static"

    def _route_one(self, ip: str) -> str:
        hit = self._lookup(ip)
        if hit is None:
            return "% Network not in table\n"
        prefix, kind, nh, name = hit
        if kind == "receive":
            prefix = next(str(n) for n, nm, _o in self._connected() if nm == name)
        src = self._source(prefix, kind)
        dist = {"connected": 0, "static": 1}.get(src, 20)
        lines = [f"Routing entry for {prefix}", f'  Known via "{src}", distance {dist}, metric 0',
                 "  Routing Descriptor Blocks:"]
        lines.append(f"  * directly connected, via {name}" if kind != "nexthop" else f"  * {nh}, via {name}")
        return "\n".join(lines) + "\n"

    def _route_table(self) -> str:
        lines = ["Codes: L - local, C - connected, S - static, B - BGP", "", "Gateway of last resort is 10.0.0.2 to network 0.0.0.0", ""]
        for prefix, nh, name, src in self.dev["routes"]:
            code = "S*" if prefix == "0.0.0.0/0" else ("B " if src.startswith("bgp") else "S ")
            dist = "[1/0]" if code.startswith("S") else "[20/0]"
            lines.append(f"{code}    {prefix} {dist} via {nh}, {name}")
        for net, name, own in self._connected():
            lines.append(f"C        {net} is directly connected, {name}")
            if net.prefixlen < 32:
                lines.append(f"L        {own}/32 is directly connected, {name}")
        return "\n".join(lines) + "\n"

    def _bgp_routes(self) -> list[tuple[str, str, str]]:
        """(prefix, neighbor address, 'bgp <asn>') for routes the lab model says BGP learned."""
        return [(p, nh, src) for p, nh, _n, src in self.dev["routes"] if src.startswith("bgp")]

    def _bgp_one(self, ip: str) -> str:
        """`show ip bgp <ip>`: the longest-match BGP entry, or the 'not in table' line."""
        addr = ipaddress.ip_address(ip)
        hits = [r for r in self._bgp_routes() if addr in ipaddress.ip_network(r[0])]
        if not hits:
            return "% Network not in table\n"
        prefix, nh, src = max(hits, key=lambda r: ipaddress.ip_network(r[0]).prefixlen)
        asn = src.split()[1]
        return (f"BGP routing table entry for {prefix}, version 5\nPaths: (1 available, best #1, table default)\n"
                f"  Refresh Epoch 1\n  {asn}\n    {nh} from {nh} ({nh})\n"
                "      Origin IGP, metric 0, localpref 100, valid, external, best\n")

    def _bgp_summary(self) -> str:
        routes = self._bgp_routes()
        if not routes and not self.dev.get("bgp_neighbors"):
            return "% BGP not active\n"
        neighbors: dict[str, tuple[str, int]] = {nh: (asn, 0) for nh, asn in self.dev.get("bgp_neighbors", ())}
        for _p, nh, src in routes:
            asn, count = neighbors.get(nh, (src.split()[1], 0))
            neighbors[nh] = (asn, count + 1)
        out = [f"BGP router identifier {self.dev['mgmt']}, local AS number 65001",
               "BGP table version is 12, main routing table version 12", "",
               "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd"]
        for nh, (asn, count) in neighbors.items():
            out.append(f"{nh:<15} 4 {asn:>9}    1234    1240       12    0    0 2d03h {count:>11}")
        return "\n".join(out) + "\n"

    def _static(self) -> str:
        out = ["Codes in []: A - active, N - non-active, B - BFD-tracked, D - DHCP, X - Unresolved", "",
               "Static local RIB for default", ""]
        out += [f"M  {p}  [1/0] via {nh} [A]" for p, nh, _n, src in self.dev["routes"] if src == "static"]
        return "\n".join(out) + "\n"

    def _brief(self) -> str:
        lines = ["Interface              IP-Address      OK? Method Status                Protocol"]
        for i in self.dev["interfaces"]:
            ip = i["ip"].split("/")[0]
            lines.append(f"{i['name']:<22} {ip:<15} YES manual up                    up      ")
        return "\n".join(lines) + "\n"

    def _tunnel(self, name: str) -> str:
        i = self._find_intf(name)
        if i is None:
            return INVALID
        t = i.get("tunnel") or {}
        lines = [f"{i['name']} is up, line protocol is up", "  Hardware is Tunnel",
                 f"  Description: {i.get('desc', '')}", f"  Internet address is {i['ip']}",
                 "  MTU 9976 bytes, BW 100 Kbit/sec, DLY 50000 usec,"]
        if t:
            lines += [f"  Tunnel source {t['source']} ({t['source_if']}), destination {t['destination']}",
                      f"  Tunnel protocol/transport {t['transport']}"]
            if t.get("protection"):
                lines.append(f'  Tunnel protection via IPSec (profile "{t["protection"]}")')
        else:
            lines += ["  Tunnel source UNKNOWN, destination UNKNOWN", "  Tunnel protocol/transport GRE/IP"]
        return "\n".join(lines) + "\n"

    def _crypto_sessions(self) -> str:
        blocks = []
        for i in self.dev["interfaces"]:
            t = i.get("tunnel") or {}
            if t.get("session"):
                blocks.append(f"Interface: {i['name']}\nProfile: {t.get('protection', 'default')}\n"
                              f"Session status: {t['session']}\nPeer: {t['destination']} port 500\n"
                              f"  Session ID: 1\n  IKEv2 SA: local {t['source']}/500 remote {t['destination']}/500 Active\n"
                              "  IPSEC FLOW: permit ip 0.0.0.0/0.0.0.0 0.0.0.0/0.0.0.0\n"
                              "        Active SAs: 2, origin: crypto map\n")
        return ("Crypto session current status\n\n" + "\n".join(blocks)) if blocks else ""

    def _find_intf(self, name: str) -> dict[str, Any] | None:
        aliases = {"gi": "GigabitEthernet", "tu": "Tunnel", "lo": "Loopback"}
        m = re.fullmatch(r"([A-Za-z]+?)(\d.*)", name)
        if m and m.group(1).lower() in aliases:
            name = aliases[m.group(1).lower()] + m.group(2)
        return next((i for i in self.dev["interfaces"] if i["name"].lower() == name.lower()), None)

    def _interface(self, name: str) -> str:
        i = self._find_intf(name)
        if i is None:
            return INVALID
        iface = ipaddress.ip_interface(i["ip"])
        out = [f"{i['name']} is up, line protocol is up", f"  Internet address is {iface.ip}/{iface.network.prefixlen}",
               "  Broadcast address is 255.255.255.255", "  MTU is 1500 bytes"]
        if i.get("vrf"):
            out.append(f'  VPN Routing/Forwarding "{i["vrf"]}"')
        out.append("  Outgoing Common access list is not set ")
        out.append(f"  Outgoing access list is {i['acl_out']}" if i.get("acl_out") else "  Outgoing access list is not set")
        out.append("  Inbound Common access list is not set ")
        out.append(f"  Inbound  access list is {i['acl_in']}" if i.get("acl_in") else "  Inbound  access list is not set")
        out.append("  Proxy ARP is enabled")
        return "\n".join(out) + "\n"

    def _nat_statistics(self) -> str:
        """`show ip nat statistics`: totals, then the Outside/Inside interface lists (omitted when empty)."""
        out = ["Total active translations: 0 (0 static, 0 dynamic; 0 extended)", "Peak translations: 0, occurred never"]
        for role in ("outside", "inside"):
            names = [i["name"] for i in self.dev["interfaces"] if i.get("nat") == role]
            if names:
                out += [f"{role.capitalize()} interfaces:", "  " + ", ".join(names)]
        out += ["Hits: 0  Misses: 0", "CEF Translated packets: 0, CEF Punted packets: 0", "Expired translations: 0",
                "Dynamic mappings:"]
        return "\n".join(out) + "\n"

    def _zones(self) -> str:
        """`show zone security`: the system zone 'self', then every zone with its member interfaces."""
        out = ["zone self", "  Description: System defined zone", ""]
        zones: dict[str, list[str]] = {}
        for i in self.dev["interfaces"]:
            if i.get("zone"):
                zones.setdefault(i["zone"], []).append(i["name"])
        for zone, names in zones.items():
            out += [f"zone {zone}", "  Description: simulated zone", "  Member Interfaces:"]
            out += [f"    {n}" for n in names] + [""]
        return "\n".join(out)

    def _inspect(self) -> str:
        """`show ip inspect interfaces` (classic CBAC): empty when no interface has an inspection rule."""
        blocks = []
        for i in self.dev["interfaces"]:
            if i.get("inspect"):
                blocks += [f" Interface {i['name']}", f"  Inbound inspection rule is {i['inspect']}",
                           "  Outgoing inspection rule is not set", "  Inbound access list is not set",
                           "  Outgoing access list is not set"]
        return "Interface Configuration\n" + "\n".join(blocks) + "\n" if blocks else ""

    def _arp(self, ip: str | None) -> str:
        header = "Protocol  Address          Age (min)  Hardware Addr   Type   Interface"
        rows = []
        for addr, mac in self.dev["arp"].items():
            if ip and addr != ip:
                continue
            hit = self._lookup(addr)
            intf = hit[3] if hit else "?"
            rows.append(f"Internet  {addr:<16} {'3':>10}   {mac}  ARPA   {intf}")
        return "\n".join([header] + rows) + "\n" if rows else header + "\n"

    def _acl(self, name: str) -> str:
        lines = self.dev["acls"].get(name)
        if lines is None:
            return ""
        return f"Extended IP access list {name}\n" + "".join(f"    {line}\n" for line in lines)

    def _version(self) -> str:
        d = self.dev
        return (f"Cisco IOS XE Software, Version {d['version']}\nCisco IOS Software [Dublin], Virtual XE Software, "
                f"Version {d['version']}, RELEASE SOFTWARE (fc2)\n\n{d['hostname']} uptime is 41 weeks, 2 days, 7 hours\n"
                f"cisco {d['model']} (1RU) processor with 3755424K/6147K bytes of memory.\n"
                f"Processor board ID {d['serial']}\n"
                "Configuration register is 0x2102\n\n(simulated device: norn demo lab)\n")

    # ---- auto-discovery (G1-G5) ----------------------------------------------------------------
    def _inventory(self) -> str:
        d = self.dev
        return (f'NAME: "Chassis", DESCR: "Cisco {d["model"]} Chassis"\n'
                f"PID: {d['model']:<18}, VID: V01  , SN: {d['serial']}\n\n"
                f'NAME: "module 0", DESCR: "Cisco {d["model"]} Built-In NIM controller"\n'
                "PID: C8300-1N1S-6T     , VID: V01  , SN: FOC00000000\n")

    def _standby(self) -> str:
        rows = self.dev.get("hsrp") or []
        if not rows:
            return ""
        out = ["                     P indicates configured to preempt.", "                     |",
               "Interface   Grp  Pri P State   Active          Standby         Virtual IP"]
        for r in rows:
            out.append(f"{r['interface'][:2] + r['interface'][-1]:<11} {r['group']:<4} {r['priority']:<3} P "
                       f"{r['state']:<7} local           unknown         {r['virtual_ip']}")
        return "\n".join(out) + "\n"

    def _cdp(self) -> str:
        out = []
        for n in self.dev.get("cdp") or []:
            out += ["-------------------------", f"Device ID: {n['name']}", "Entry address(es): ",
                    f"  IP address: {n['ip']}", f"Platform: {n['platform']},  Capabilities: {n['caps']} IGMP ",
                    f"Interface: {n['local']},  Port ID (outgoing port): {n['remote']}", "Holdtime : 148 sec", "",
                    "Version :", "Cisco IOS XE Software (simulated)", "", "advertisement version: 2",
                    "Management address(es):", f"  IP address: {n['ip']}", ""]
        return "\n".join(out) + "\n"

    def _lldp(self) -> str:
        rows = self.dev.get("lldp") or []
        if not rows:
            return "% LLDP is not enabled\n"
        out = []
        for n in rows:
            out += ["------------------------------------------------", f"Local Intf: {n['local']}",
                    "Chassis id: 0050.56a1.0a19", f"Port id: {n['remote']}", "Port Description: uplink",
                    f"System Name: {n['name']}", "", "System Description: ", "Simulated switch", "",
                    "Time remaining: 110 seconds", f"System Capabilities: {n['caps']}",
                    f"Enabled Capabilities: {n['caps']}", "Management Addresses:", f"    IP: {n['ip']}",
                    "Auto Negotiation - not supported", ""]
        return "\n".join(out) + f"\nTotal entries displayed: {len(rows)}\n"

    def _descriptions(self) -> str:
        lines = ["Interface                      Status         Protocol Description"]
        for i in self.dev["interfaces"]:
            lines.append(f"{i['name']:<30} up             up       {i.get('desc', '')}")
        return "\n".join(lines) + "\n"

    def _running(self) -> str:
        d = self.dev
        out = ["Building configuration...", "", "!", f"hostname {d['hostname']}", "!"]
        for i in d["interfaces"]:
            iface = ipaddress.ip_interface(i["ip"])
            out += [f"interface {i['name']}", f" description {i.get('desc', '')}",
                    f" ip address {iface.ip} {iface.network.netmask}"]
            if i.get("acl_in"):
                out.append(f" ip access-group {i['acl_in']} in")
            if i.get("acl_out"):
                out.append(f" ip access-group {i['acl_out']} out")
            if i.get("nat"):
                out.append(f" ip nat {i['nat']}")
            if i.get("zone"):
                out.append(f" zone-member security {i['zone']}")
            if i.get("inspect"):
                out.append(f" ip inspect {i['inspect']} in")
            out.append("!")
        for name, lines in d["acls"].items():
            out.append(f"ip access-list extended {name}")
            out += [f" {line}" for line in lines]
            out.append("!")
        for prefix, nh, name, src in d["routes"]:
            if src == "static":
                net = ipaddress.ip_network(prefix)
                out.append(f"ip route {net.network_address} {net.netmask} {name} {nh}")
        out += ["!", "end"]
        return "\n".join(out) + "\n"


def connect(device: Any) -> SimConnection:
    from norn.errors import DeviceError

    name = device.name
    if name not in CISCO:  # discovery logs in by address, with a throwaway Device named after it
        name = next((n for n, d in CISCO.items() if d["mgmt"] == getattr(device, "host", None)), name)
    if name not in CISCO:
        raise DeviceError(f"{device.name}: not part of the demo lab")
    return SimConnection(name)


def probe_host_key(address: str, port: int = 22) -> tuple[str, str, str]:
    """The `hostkeys.probe_override` seam: a deterministic ed25519-shaped key per address (not a usable key)."""
    import base64
    import hashlib
    import struct

    raw = hashlib.sha256(f"norn-demo-hostkey:{address}".encode()).digest()
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + raw
    return ("ssh-ed25519", base64.b64encode(blob).decode(),
            "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="))
