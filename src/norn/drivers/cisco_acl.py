"""Evaluate a flow against IOS / IOS-XE "show ip access-lists <name>" output.

Parsing uses the ntc-templates TextFSM template; this module adds first-match
evaluation and reports anything it could not evaluate instead of guessing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from norn.drivers.ntc import ntc_parse
from norn.errors import DeviceError
from norn.models import Flow
from norn.netutil import cisco_port, protocol_number, wildcard_match

# One ACE line of `show ip access-lists`: "   10 permit tcp any host 10.0.0.1 eq 22 (5 matches)". Captures the
# sequence number and the text without the trailing hit counter. It is the second, independent reading of the output:
# an ACE that this regex sees but the ntc template did not parse is reported as "could not parse", not skipped.
_ACE_LINE = re.compile(r"^\s+(\d+)\s+(?:permit|deny)\b.*?(?=\s*\(\d+ match(?:es)?\)|\s*$)", re.M)


@dataclass
class AclResult:
    """The verdict for one ACL. `uncertain` lists entries above the match that could not be evaluated;
    callers turn a deny with uncertain entries into UNKNOWN, and a permit with them into WARN."""

    name: str
    action: str  # permit | deny
    line: str  # matching sequence number or "implicit deny"
    exists: bool = True
    uncertain: list[str] = field(default_factory=list)  # entries above the match we could not evaluate

    @property
    def certain(self) -> bool:
        return not self.uncertain


def _addr_match(ip: str, any_: str, host: str, net: str, wc: str, group: str) -> bool | None:
    """True / False / None (cannot tell). The matchers below share this three-valued convention: None never
    means "no match"."""
    if any_:
        return True
    if host:
        return ip == host
    if net:
        return wildcard_match(ip, net, wc or "0.0.0.0")  # nosec B104 - a wildcard mask, not a bind address
    if group:
        return None  # object-group: contents not fetched
    return None


def _port_match(port: int | None, op: str, value: str, start: str, end: str) -> bool | None:
    if not op:
        return True
    if op in ("precedence", "tos"):
        return None
    if port is None:
        return None
    if op == "range":
        lo, hi = cisco_port(start), cisco_port(end)
        if lo is None or hi is None:
            return None
        return lo <= port <= hi
    values = [cisco_port(v) for v in value.split()]
    if not values or any(v is None for v in values):
        return None
    if op == "eq":
        return port in values
    if op == "neq":
        return port not in values
    if op == "lt":
        return port < values[0]
    if op == "gt":
        return port > values[0]
    return None


def _proto_match(flow_proto: int, ace_proto: str, service_group: str) -> bool | None:
    if service_group and not ace_proto:
        return None
    p = (ace_proto or "").lower()
    if p == "ip":
        return True
    if p == "object-group":
        return None
    try:
        return protocol_number(p) == flow_proto
    except ValueError:
        return None


def _entry_match(rec: dict[str, Any], flow: Flow) -> bool | None:
    """Does one ACE match the flow? Every criterion gives True, False or None. One False means the ACE cannot match;
    otherwise one None means it might (uncertain); only all True is a certain match."""
    proto = protocol_number(flow.protocol)
    if rec.get("STATE") == "inactive":
        return False
    if rec["ACL_TYPE"] == "Standard":
        return _addr_match(flow.src, rec["SRC_ANY"], rec["SRC_HOST"], rec["SRC_NETWORK"], rec["SRC_WILDCARD"], "")

    results = [
        _proto_match(proto, rec["PROTOCOL"], rec["SERVICE_OBJECT_GROUP_NAME"]),
        _addr_match(flow.src, rec["SRC_ANY"], rec["SRC_HOST"], rec["SRC_NETWORK"], rec["SRC_WILDCARD"],
                    rec["SRC_NETWORK_OBJECT_GROUP_NAME"]),
        _addr_match(flow.dst, rec["DST_ANY"], rec["DST_HOST"], rec["DST_NETWORK"], rec["DST_WILDCARD"],
                    rec["DST_NETWORK_OBJECT_GROUP_NAME"]),
    ]
    if proto in (6, 17):
        results.append(_port_match(flow.src_port, rec["SRC_PORT_MATCH"], rec["SRC_PORT"],
                                   rec["SRC_PORT_RANGE_START"], rec["SRC_PORT_RANGE_END"]))
        results.append(_port_match(flow.dst_port, rec["DST_PORT_MATCH"], rec["DST_PORT"],
                                   rec["DST_PORT_RANGE_START"], rec["DST_PORT_RANGE_END"]))
    for side in ("SRC", "DST"):  # precedence / tos are not evaluated, for any protocol
        if rec.get(f"{side}_PORT_MATCH") in ("precedence", "tos"):
            results.append(None)
    flags = (rec.get("TCP_FLAG") or "").split()
    if flags:
        lone = len(flags) == 1 and not rec.get("FLAGS_MATCH")
        if lone and flags[0] in ("established", "ack", "+ack", "rst"):
            if not flow.reply:
                results.append(False)  # the first packet of a new TCP flow (SYN) has neither ACK nor RST
            elif flags[0] == "rst":
                results.append(None)  # a normal reply carries ACK, not RST: whether this one resets is unknown
            else:
                results.append(True)  # a reply carries ACK: `established` / `ack` match
        else:
            results.append(None)  # several flags or match-any / match-all: not evaluated
    icmp_type = rec.get("ICMP_TYPE")
    if icmp_type and proto == 1:
        results.append(icmp_type == ("echo-reply" if flow.reply else "echo"))  # norn models ICMP as echo / echo-reply

    if any(r is False for r in results):
        return False
    if any(r is None for r in results):
        return None
    return True


def evaluate_acl(name: str, output: str, flow: Flow) -> AclResult:
    """First-match evaluation of `show ip access-lists <name>` output against a flow, in sequence-number order.

    An ACE that does not match for certain is added to `uncertain` and evaluation continues, so a later permit or
    deny is reported together with what might have caught the flow first. Falling off the end is the implicit deny.
    A parse failure raises DeviceError (via ntc_parse) rather than returning "no entries".
    """
    if ":" in flow.src or ":" in flow.dst:  # wildcard masks and host matches here are IPv4 only; never guess
        raise DeviceError(f"ACL {name}: IPv6 is not evaluated")
    records = [r for r in ntc_parse("show ip access-lists", output) if r.get("LINE_NUM")]
    raw_lines = {m.group(1): " ".join(m.group(0).split()) for m in _ACE_LINE.finditer(output)}
    if not raw_lines and not records:
        # IOS permits all traffic when an interface references an ACL that doesn't exist.
        return AclResult(name=name, action="permit", line="ACL not defined (IOS permits all)", exists=False)

    # Sequence numbers the regex saw but the template did not: uncertain entries, never silently dropped.
    parsed_seqs = {r["LINE_NUM"] for r in records}
    unparsed = [seq for seq in raw_lines if seq not in parsed_seqs]
    uncertain: list[str] = []
    order = sorted(set(parsed_seqs) | set(unparsed), key=int)
    by_seq = {r["LINE_NUM"]: r for r in records}
    for seq in order:
        rec = by_seq.get(seq)
        if rec is None:
            uncertain.append(f"{seq} (could not parse: {raw_lines[seq]})")
            continue
        verdict = _entry_match(rec, flow)
        if verdict is None:
            uncertain.append(f"{seq} ({raw_lines.get(seq, rec['ACTION'])})")
        elif verdict:
            return AclResult(name=name, action=rec["ACTION"], line=raw_lines.get(seq, seq), uncertain=uncertain)
    return AclResult(name=name, action="deny", line="implicit deny", uncertain=uncertain)
