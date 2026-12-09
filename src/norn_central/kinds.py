"""Job kinds: the only commands Norn Central runs as `norn` subprocesses.

Why fixed templates: C7 says a user never supplies a flag or a path. Every value is validated first, then placed
right after its own option in an argv template written here. Nothing a user sends is ever an option.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}")
PROTOCOL_NAMES = ("tcp", "udp", "icmp")
MAX_NAMES = 50
ROLES = ("viewer", "operator", "admin")


class ParamError(ValueError):
    """A parameter is wrong; `field` names it (the API answers 400 `{error, field}`)."""

    def __init__(self, field: str, message: str = "") -> None:
        super().__init__(message or f"invalid {field}")
        self.field = field


@dataclass(frozen=True)
class Param:
    name: str
    type: str
    required: bool = False
    choices: tuple[str, ...] = ()
    help: str = ""


# ----- value checks: each returns the normalized value or raises ParamError ---------------------------------------
def _name(field: str, value: Any) -> str:
    if not isinstance(value, str) or not NAME_RE.fullmatch(value):
        raise ParamError(field, f"{field} must match [A-Za-z0-9][A-Za-z0-9_.:/-]{{0,127}}")
    return value


def _ip(field: str, value: Any, *, v4_only: bool = False) -> str:
    if not isinstance(value, str) or not value.isascii() or value != value.strip():
        raise ParamError(field, f"{field} must be an IP address")
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        raise ParamError(field, f"{field} must be an IP address") from None
    if v4_only and addr.version != 4:
        raise ParamError(field, f"{field} must be an IPv4 address")
    return str(addr)


def _ip_or_cidr(field: str, value: Any) -> str:
    if not isinstance(value, str) or not value.isascii() or value != value.strip():
        raise ParamError(field, f"{field} must be an IP address or CIDR")
    try:
        return str(ipaddress.ip_network(value, strict=False) if "/" in value else ipaddress.ip_address(value))
    except ValueError:
        raise ParamError(field, f"{field} must be an IP address or CIDR") from None


def _port(field: str, value: Any) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ParamError(field, f"{field} must be an integer 1..65535")
    return value


def _protocol(field: str, value: Any) -> str:
    if type(value) is int and 0 <= value <= 255:
        return str(value)
    if isinstance(value, str) and value.isascii():
        low = value.lower()
        if low in PROTOCOL_NAMES:
            return low
        if low.isdigit() and len(low) <= 3 and int(low) <= 255:
            return str(int(low))
    raise ParamError(field, f"{field} must be tcp, udp, icmp or 0..255")


def _enum(field: str, value: Any, choices: tuple[str, ...]) -> str:
    if not isinstance(value, str) or value not in choices:
        raise ParamError(field, f"{field} must be one of {', '.join(choices)}")
    return value


def _bool(field: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise ParamError(field, f"{field} must be true or false")
    return value


def _list(field: str, value: Any, one: Callable[[str, Any], Any]) -> list[Any]:
    if not isinstance(value, (list, tuple)) or len(value) > MAX_NAMES:
        raise ParamError(field, f"{field} must be a list of at most {MAX_NAMES}")
    return [one(field, v) for v in value]


# Free text for names other systems choose: PAN-OS users ("corp\\alice", "alice@corp.com"), Prisma folders ("Mobile
# Users"). argv is a list (never a shell), so what matters is that it cannot be read as an option or break a line.
_LABEL_RE = re.compile(r"[^\x00-\x1f\x7f-\x9f\u2028\u2029]{1,128}")


def _label(field: str, value: Any) -> str:
    if not isinstance(value, str) or not _LABEL_RE.fullmatch(value) or value != value.strip() or value[0] == "-":
        raise ParamError(field, f"{field} must be 1-128 printable characters, not starting with '-' or a space")
    return value


def _check(p: Param, value: Any) -> Any:
    t = p.type
    if t == "ipv4":
        return _ip(p.name, value, v4_only=True)
    if t == "ip":
        return _ip(p.name, value)
    if t == "ip_or_cidr":
        return _ip_or_cidr(p.name, value)
    if t == "port":
        return _port(p.name, value)
    if t == "protocol":
        return _protocol(p.name, value)
    if t == "name":
        return _name(p.name, value)
    if t == "names":
        return _list(p.name, value, _name)
    if t == "label":
        return _label(p.name, value)
    if t == "enum":
        return _enum(p.name, value, p.choices)
    if t == "enums":
        return _list(p.name, value, lambda f, v: _enum(f, v, p.choices))
    if t == "bool":
        return _bool(p.name, value)
    raise ParamError(p.name, f"unknown parameter type {t}")


# ----- kinds -------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Kind:
    """One runnable command. `params` says what a user may send; `build` makes the argv from validated values only.

    `role` is the lowest role that may run it. `on_done` names a CentralApp hook ("routes_snapshot" or "aws_map")."""

    name: str
    title: str
    group: str
    role: str
    command: str  # "aws find-ip"
    params: tuple[Param, ...]
    timeout: float
    build: Callable[[dict, Any], list[str]]  # argv after the global options
    on_done: str | None = None  # "routes_snapshot" | "aws_map"

    def argv(self, params: dict, ctx: Any) -> list[str]:
        """The subprocess arguments after the global options; `params` must come from `validate`."""
        return self.build(params, ctx)

    def output_for(self, params: dict) -> str:
        if self.name == "panorama.generate-inventory":
            return "text"
        if self.name == "topology.show" and params.get("as_inventory") is True:
            return "text"
        return "json"


def validate(kind: Kind, raw: dict) -> dict:
    """Check `raw` against the kind's parameters; return a clean dict of normalized values."""
    if not isinstance(raw, dict):
        raise ParamError("params", "params must be an object")
    known = {p.name: p for p in kind.params}
    for key in raw:
        if key not in known:
            raise ParamError(str(key)[:64], f"unknown parameter {str(key)[:64]!r}")
    clean: dict[str, Any] = {}
    for p in kind.params:
        value = raw.get(p.name)
        if value is None:
            if p.required:
                raise ParamError(p.name, f"{p.name} is required")
            continue
        clean[p.name] = _check(p, value)
    return clean


# Template entries: (option, param, mode); mode "v" = option then value, "f" = flag, "r" = repeated option.
_Entry = tuple[str, str, str]


def _template(command: str, entries: list[_Entry], fixed: Callable[[Any], list[str]] | None = None) -> Callable:
    """Make the `build` function for a kind. The command words and every option name come from this file; a user value
    is only ever placed right after its own option, and `validate` has already refused anything flag-like."""
    words = command.split()

    def build(params: dict, ctx: Any) -> list[str]:
        argv = list(words)
        if fixed is not None:
            argv += fixed(ctx)
        for option, key, mode in entries:
            value = params.get(key)
            if value is None:
                continue
            if mode == "f":
                if value is True:
                    argv.append(option)
            elif mode == "r":
                for item in value:
                    argv += [option, item]
            else:
                argv += [option, str(value)]
        return argv

    return build


_P = Param
# The `--only` names of `norn discover run` (sources/__init__.py GROUPS): a test keeps the two in step.
DISCOVER_GROUPS = ("aws", "panos", "cisco", "prisma", "links", "networks")
_FLOW_PARAMS = (
    _P("source", "ip", True), _P("destination", "ip", True), _P("port", "port"), _P("protocol", "protocol"),
    _P("source_port", "port"), _P("application", "name"), _P("user", "label"),
)
_FLOW_ENTRIES: list[_Entry] = [
    ("--source", "source", "v"), ("--destination", "destination", "v"), ("--port", "port", "v"),
    ("--protocol", "protocol", "v"), ("--source-port", "source_port", "v"), ("--application", "application", "v"),
    ("--user", "user", "v"),
]


def _kind(name: str, title: str, role: str, params: tuple[Param, ...], timeout: float, entries: list[_Entry],
          *, on_done: str | None = None, fixed: Callable[[Any], list[str]] | None = None) -> Kind:
    command = name.replace(".", " ", 1)
    return Kind(name, title, command.split()[0], role, command, params, timeout,
                _template(command, entries, fixed), on_done)


def _captures(ctx: Any) -> list[str]:
    return ["--out-dir", str(Path(ctx.job_dir) / "captures")]


_KINDS = [
    _kind("aws.find-ip", "Find an IP in AWS", "operator", (_P("ip", "ip", True),), 120, [("--ip", "ip", "v")]),
    _kind("aws.describe-route", "Describe a subnet's route", "operator",
          (_P("account", "name", True), _P("region", "name", True), _P("subnet_id", "name", True),
           _P("destination", "ip", True)), 60,
          [("--account", "account", "v"), ("--region", "region", "v"), ("--subnet-id", "subnet_id", "v"),
           ("--destination", "destination", "v")]),
    _kind("aws.search-tgw-routes", "Search transit gateway routes", "operator",
          (_P("account", "name", True), _P("region", "name", True), _P("route_table_id", "name", True),
           _P("destination", "ip", True)), 60,
          [("--account", "account", "v"), ("--region", "region", "v"), ("--route-table-id", "route_table_id", "v"),
           ("--destination", "destination", "v")]),
    _kind("aws.map", "Map AWS", "admin", (), 900, [], on_done="aws_map"),
    _kind("cisco.show-route", "Cisco: show route", "operator",
          (_P("device", "name", True), _P("destination", "ip", True), _P("vrf", "name")), 90,
          [("--device", "device", "v"), ("--destination", "destination", "v"), ("--vrf", "vrf", "v")]),
    _kind("cisco.check-acl", "Cisco: check an ACL", "operator",
          (_P("device", "name", True), _P("acl", "name", True)) + _FLOW_PARAMS, 90,
          [("--device", "device", "v"), ("--acl", "acl", "v")] + _FLOW_ENTRIES),
    _kind("panos.lookup-route", "PAN-OS: look up a route", "operator",
          (_P("device", "name", True), _P("destination", "ip", True), _P("virtual_router", "name")), 90,
          [("--device", "device", "v"), ("--destination", "destination", "v"),
           ("--virtual-router", "virtual_router", "v")]),
    _kind("panos.test-security-policy", "PAN-OS: test security policy", "operator",
          (_P("device", "name", True), _P("from_zone", "name"), _P("to_zone", "name")) + _FLOW_PARAMS, 90,
          [("--device", "device", "v"), ("--from-zone", "from_zone", "v"), ("--to-zone", "to_zone", "v")]
          + _FLOW_ENTRIES),
    _kind("panos.test-nat-policy", "PAN-OS: test NAT policy", "operator",
          (_P("device", "name", True), _P("from_zone", "name"), _P("to_zone", "name")) + _FLOW_PARAMS, 90,
          [("--device", "device", "v"), ("--from-zone", "from_zone", "v"), ("--to-zone", "to_zone", "v")]
          + _FLOW_ENTRIES),
    _kind("prisma.list-security-rules", "Prisma: list security rules", "operator", (_P("folder", "label"),), 120,
          [("--folder", "folder", "v")]),
    _kind("prisma.test-security-policy", "Prisma: test security policy", "operator",
          (_P("folder", "label"), _P("from_zone", "name"), _P("to_zone", "name")) + _FLOW_PARAMS, 120,
          [("--folder", "folder", "v"), ("--from-zone", "from_zone", "v"), ("--to-zone", "to_zone", "v")]
          + _FLOW_ENTRIES),
    _kind("panorama.list-devices", "Panorama: list firewalls", "operator", (_P("connected_only", "bool"),), 120,
          [("--connected-only", "connected_only", "f")]),
    _kind("panorama.show-device", "Panorama: show a firewall", "operator", (_P("device", "name", True),), 60,
          [("--device", "device", "v")]),
    _kind("inventory.list", "List the inventory", "viewer", (), 30, []),
    _kind("inventory.resolve", "Resolve an IP to a device", "operator", (_P("ip", "ip", True), _P("aws", "bool")), 120,
          [("--ip", "ip", "v"), ("--aws", "aws", "f")]),
    _kind("inventory.validate", "Validate the inventory", "admin", (), 30, []),
    _kind("inventory.discover", "Discover device facts", "admin", (_P("devices", "names"),), 600,
          [("--device", "devices", "r")]),
    _kind("panorama.generate-inventory", "Panorama: suggest inventory entries", "admin",
          (_P("all", "bool"), _P("include_passive", "bool")), 300,
          [("--all", "all", "f"), ("--include-passive", "include_passive", "f")]),
    _kind("configure.check", "Check configuration", "admin", (_P("test_connections", "bool"),), 300,
          [("--test-connections", "test_connections", "f")]),
    _kind("topology.show", "Show topology links", "viewer",
          (_P("origin", "enum", choices=("declared", "learned", "inferred")), _P("stale", "bool"),
           _P("device", "name"), _P("as_inventory", "bool")), 30,
          [("--origin", "origin", "v"), ("--stale", "stale", "f"), ("--device", "device", "v"),
           ("--as-inventory", "as_inventory", "f")]),
    _kind("topology.diff", "Diff topology", "viewer", (), 30, []),
    _kind("topology.crawl", "Crawl topology", "admin",
          (_P("devices", "names"), _P("scope", "enum", choices=("control-plane", "devices", "all")),
           _P("no_aws", "bool"), _P("no_prisma", "bool"), _P("force", "bool")), 1800,
          [("--device", "devices", "r"), ("--scope", "scope", "v"), ("--no-aws", "no_aws", "f"),
           ("--no-prisma", "no_prisma", "f"), ("--force", "force", "f")]),
    _kind("topology.clear", "Clear learned topology", "admin", (), 30, []),
    _kind("discover.run", "Run discovery", "admin",
          (_P("only", "enums", choices=DISCOVER_GROUPS), _P("dry_run", "bool")), 1800,
          [("--only", "only", "r"), ("--dry-run", "dry_run", "f")]),
    _kind("routes.collect", "Collect routes", "operator",
          (_P("only", "names"), _P("platforms", "enums", choices=("aws", "panos", "iosxe"))), 1800,
          [("--only", "only", "r"), ("--platform", "platforms", "r")], on_done="routes_snapshot", fixed=_captures),
]

# To add a kind: append one `_kind(...)` above, then add a test in tests/test_central_kinds.py. The parity test fails
# when a Norn command is neither here nor in IN_PROCESS / NOT_CARRIED below.
REGISTRY: dict[str, Kind] = {k.name: k for k in _KINDS}

IN_PROCESS: dict[str, str] = {
    "trace run": "the Trace page calls norn.web.server.App.run_trace in-process for progress, cancel and history",
    "viz render": "the path map is rendered in-process by norn.viz from stored traces; no user file paths",
    "routes build": "built in-process by norn.routes.render for every collected snapshot",
    "routes lookup": "answered in-process by norn.routes.report from a stored snapshot",
    "routes diff": "answered in-process by norn.routes.diff between two stored snapshots",
}

NOT_CARRIED: dict[str, str] = {
    "serve": "Norn Central is the server",
    "demo serve": "norn-central --demo replaces it",
    "demo scenarios": "demo lab data is reached through norn-central --demo, not as a job",
    "discover show": "the Estate page shows the saved estate (GET /api/estate); no job needed",
    "discover diff": "the Estate page shows the drift timeline (GET /api/estate); no job needed",
    "discover export": "prints YAML for a person to paste; Norn Central never edits the inventory (C12)",
    "discover clear": "deletes the estate file by hand on the CLI; not offered as a job",
    "discover hostkeys list": "reads the pinned SSH host keys on the CLI host; not offered as a job",
    "discover hostkeys forget": "clears a pinned host key after an out-of-band check by a person; never a job",
}
