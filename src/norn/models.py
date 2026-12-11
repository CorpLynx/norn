"""Data model shared by the engine, drivers and output renderers."""

from __future__ import annotations

import dataclasses
import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from norn.netutil import protocol_name


class Status(str, Enum):
    """The verdict of one hop. UNKNOWN is first class (D6): it means Norn could not evaluate the component, and it
    is never treated as PASS. The engine turns any UNKNOWN hop on an otherwise good path into INCOMPLETE (D24)."""

    PASS = "PASS"  # component forwards / permits the flow
    BLOCK = "BLOCK"  # component drops / denies the flow
    WARN = "WARN"  # forwards, but something looks wrong (e.g. return path)
    UNKNOWN = "UNKNOWN"  # could not determine
    INFO = "INFO"  # informational step (lookup, NAT, handoff)


class Outcome(str, Enum):
    """The verdict of a whole trace; the CLI exit code is derived from it (D8, output.exit_code). There is no
    UNKNOWN outcome: "could not tell" at trace level is INCOMPLETE."""

    REACHABLE = "REACHABLE"
    BLOCKED = "BLOCKED"
    EXITED = "EXITED"  # left the networks norn knows about (internet, unmanaged next hop)
    INCOMPLETE = "INCOMPLETE"  # could not finish the trace


class SymmetryStatus(str, Enum):
    SYMMETRIC = "SYMMETRIC"  # both directions crossed the same devices (and the same interfaces / zones / members)
    ASYMMETRIC = "ASYMMETRIC"  # the return path differs from the forward path; see the details
    UNKNOWN = "UNKNOWN"  # could not be decided (a direction is unverified); never read as symmetric
    NOT_RUN = "NOT_RUN"  # no return trace was run (forward trace did not end REACHABLE)


@dataclass
class Flow:
    """The packet being traced. Immutable by convention: NAT produces a new Flow through `with_changes`."""

    src: str
    dst: str
    protocol: str = "tcp"  # tcp | udp | icmp | <number>
    dst_port: int | None = None
    src_port: int | None = None
    application: str | None = None
    user: str | None = None
    # True only for the return trace (symmetry.return_flow): these packets answer an established exchange (a TCP
    # reply carries ACK, an ICMP reply is echo-reply), which stateless filters (IOS ACLs, AWS NACLs) match differently
    # from a new flow. Stateful devices still evaluate it as a new session (D16).
    reply: bool = False

    def __post_init__(self) -> None:
        ipaddress.ip_address(self.src)
        ipaddress.ip_address(self.dst)

    @property
    def src_ip(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        return ipaddress.ip_address(self.src)

    @property
    def dst_ip(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        return ipaddress.ip_address(self.dst)

    def with_changes(self, **kwargs: Any) -> Flow:
        return dataclasses.replace(self, **kwargs)

    def describe(self) -> str:
        proto = protocol_name(self.protocol)
        port = f":{self.dst_port}" if self.dst_port else ""
        return f"{self.src} -> {self.dst}{port} ({proto})"


MAX_TEXT = 256 * 1024  # hard cap on any stored device output (console output, Evidence)


def truncate(text: str, limit: int = MAX_TEXT) -> str:
    return text if len(text) <= limit else text[:limit] + "\n[truncated]"


@dataclass
class Evidence:
    """A read-only request that was sent and the relevant part of its answer."""

    source: str  # device / account that answered
    request: str  # command, API call or XML
    response: str = ""

    def __post_init__(self) -> None:
        self.response = truncate(self.response)


@dataclass
class Hop:
    """One row of the path: one component (router, firewall rule check, security group, route table, link...) and what
    it decided. This is the unit the table, JSON, text output and path map all show; field names are part of the JSON
    contract (snake_case), so renaming one breaks users' `--query` expressions and saved traces."""

    domain: str  # cisco | panos | prisma | aws | engine
    node: str  # device name or AWS resource id
    component: str  # router, firewall, security-group, nacl, route-table, tgw-route-table, ...
    status: Status
    summary: str
    ingress: str | None = None
    egress: str | None = None
    policy: str | None = None
    nat: str | None = None
    details: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    index: int = 0
    # Where the hop is, for grouping on the map. Keys used: site (on-prem / Prisma), cloud, account,
    # account_name, region, vpc, vrf, zone_from, zone_to, serial, device_group. All optional.
    location: dict[str, str] = field(default_factory=dict)
    # Wall-clock milliseconds of the driver step (or link resolution) that produced this hop; set on the first hop of
    # a step only. Serialised only when set.
    elapsed_ms: int | None = None
    # Learned-topology facts about a link hop (origin, age_s, oper, sources); only when the inventory has a `topology:`
    # section (docs/discovery-spec.md 11). Serialised only when set.
    link: dict[str, Any] | None = None

@dataclass
class Symmetry:
    status: SymmetryStatus
    details: list[str] = field(default_factory=list)


@dataclass
class ReturnPath:
    """The optional reverse trace (destination back to source) and its comparison with the forward path."""

    flow: Flow  # the flow that was (or would have been) traced: src/dst swapped, ports swapped
    outcome: Outcome | None  # None = not run
    reason: str
    symmetry: Symmetry
    hops: list[Hop] = field(default_factory=list)  # numbered after the forward hops, so an index is unique per result
    warnings: list[str] = field(default_factory=list)
    cancelled: bool = False  # the user cancelled during the return trace (the forward result stands)


@dataclass
class TraceResult:
    """The finished trace. `to_dict()` is the JSON contract (`-o json`, `--query`, the path map's only input)."""

    flow: Flow
    outcome: Outcome
    reason: str
    hops: list[Hop] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    final_flow: Flow | None = None
    cancelled: bool = False  # the user cancelled; outcome is INCOMPLETE and hops are those found before that
    return_path: ReturnPath | None = None  # only with --return / "return": true

    def to_dict(self) -> dict[str, Any]:
        """Plain dict for JSON: top-level keys are PascalCase, hop fields snake_case. Optional keys (`elapsed_ms`,
        `link`, `reply`, `FinalFlow`, `Return`, `Cancelled`) are left out when unset so older output never changes."""
        def convert(value: Any) -> Any:
            if isinstance(value, Enum):
                return value.value
            if dataclasses.is_dataclass(value):
                out = {k: convert(v) for k, v in dataclasses.asdict(value).items()}
                if isinstance(value, Hop) and out.get("elapsed_ms") is None:
                    out.pop("elapsed_ms", None)  # additive field: absent unless timed
                if isinstance(value, Hop) and out.get("link") is None:
                    out.pop("link", None)  # additive field: only with a `topology:` section
                if isinstance(value, Flow) and not out.get("reply"):
                    out.pop("reply", None)  # additive field: only on a return flow
                return out
            if isinstance(value, list):
                return [convert(v) for v in value]
            if isinstance(value, dict):
                return {k: convert(v) for k, v in value.items()}
            return value

        data = {
            "Flow": convert(self.flow),
            "Outcome": self.outcome.value,
            "Reason": self.reason,
            "Hops": [convert(h) for h in self.hops],
            "Warnings": list(self.warnings),
        }
        if self.cancelled:
            data["Cancelled"] = True
        if self.final_flow and self.final_flow != self.flow:
            data["FinalFlow"] = convert(self.final_flow)
        if self.return_path is not None:  # additive: absent unless the return trace was asked for
            r = self.return_path
            data["Return"] = {
                "Flow": convert(r.flow),
                "Outcome": r.outcome.value if r.outcome else None,
                "Reason": r.reason,
                "Hops": [convert(h) for h in r.hops],
                "Warnings": list(r.warnings),
                "Symmetry": {"status": r.symmetry.status.value, "details": list(r.symmetry.details)},
            }
            if r.cancelled:
                data["Return"]["Cancelled"] = True
        return data
