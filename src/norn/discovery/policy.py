"""The inventory's optional `topology:` section (docs/discovery-spec.md section 7.4)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from norn.errors import InventoryError


@dataclass(frozen=True)
class CrawlLimits:
    """Bounds on a crawl: overall timeout, devices, parallel sessions, pause and per-device command/time budget,
    row cap per parsed table, AWS parallelism and the per-device re-crawl cooldown (seconds)."""

    timeout: float = 600.0
    max_devices: int = 200
    device_sessions: int = 4
    command_gap: float = 1.0
    device_seconds: float = 60.0
    device_commands: int = 40
    row_cap: int = 2000
    aws_concurrency: int = 8
    cooldown: float = 900.0


@dataclass(frozen=True)
class TopologyPolicy:
    """`use_learned`: whether traces may use learned links. `ttl_fresh`/`ttl_max` (seconds): how long after its last
    confirmation a learned link counts as fresh, and how long before it is expired and unusable."""

    use_learned: bool = True
    ttl_fresh: float = 3600.0
    ttl_max: float = 86400.0
    crawl: CrawlLimits = field(default_factory=CrawlLimits)


# key -> (min, max, integer?)
_TOP = {"ttl_fresh": (60, 30 * 86400, False), "ttl_max": (60, 30 * 86400, False)}
_CRAWL = {
    "timeout": (10, 7200, False),
    "max_devices": (1, 5000, True),
    "device_sessions": (1, 32, True),
    "command_gap": (0.5, 60, False),
    "aws_concurrency": (1, 32, True),
    "row_cap": (10, 20000, True),
    "cooldown": (0, 86400, False),
}
_BUDGET = {"seconds": (5, 3600, False), "commands": (1, 500, True)}


def _number(value: Any, where: str, lo: float, hi: float, integer: bool) -> float | int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or (integer and not isinstance(value, int)):
        raise InventoryError(f"{where} must be {'an integer' if integer else 'a number'}")
    if not lo <= value <= hi:
        raise InventoryError(f"{where} must be between {lo} and {hi}")
    return value


def _mapping(raw: Any, where: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise InventoryError(f"{where} must be a mapping")
    unknown = sorted(set(map(str, raw)) - allowed)
    if unknown:
        raise InventoryError(f"{where}: unknown key(s) {', '.join(unknown)}")
    return raw


def parse_topology(raw: Any) -> TopologyPolicy | None:
    """None when the section is absent: then no store is read and traces use declared links only."""
    if raw is None:
        return None
    top = _mapping(raw, "topology", {"use_learned", "crawl", *_TOP})
    use_learned = top.get("use_learned", True)
    if not isinstance(use_learned, bool):
        raise InventoryError("topology.use_learned must be true or false")
    ttl = {k: float(_number(top[k], f"topology.{k}", *_TOP[k])) for k in _TOP if k in top}
    defaults = TopologyPolicy()
    ttl_fresh = ttl.get("ttl_fresh", defaults.ttl_fresh)
    ttl_max = ttl.get("ttl_max", defaults.ttl_max)
    if ttl_fresh > ttl_max:
        raise InventoryError("topology.ttl_fresh must not be larger than topology.ttl_max")

    limits: dict[str, Any] = {}
    if top.get("crawl") is not None:
        crawl = _mapping(top["crawl"], "topology.crawl", {"device_budget", *_CRAWL})
        for k, rule in _CRAWL.items():
            if k in crawl:
                limits[k] = _number(crawl[k], f"topology.crawl.{k}", *rule)
        if crawl.get("device_budget") is not None:
            budget = _mapping(crawl["device_budget"], "topology.crawl.device_budget", set(_BUDGET))
            if "seconds" in budget:
                limits["device_seconds"] = _number(budget["seconds"], "topology.crawl.device_budget.seconds",
                                                   *_BUDGET["seconds"])
            if "commands" in budget:
                limits["device_commands"] = _number(budget["commands"], "topology.crawl.device_budget.commands",
                                                    *_BUDGET["commands"])
    for k in ("timeout", "command_gap", "device_seconds", "cooldown"):
        if k in limits:
            limits[k] = float(limits[k])
    return TopologyPolicy(use_learned=use_learned, ttl_fresh=ttl_fresh, ttl_max=ttl_max, crawl=CrawlLimits(**limits))


# ---- the `discovery:` section (docs/autodiscovery-spec.md sections 10 and 16.3) --------------------------------
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_ROLE_NAME = re.compile(r"[\w+=,.@-]{1,64}")
_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-\d")
_ACCOUNT = re.compile(r"\d{12}")
_ROLE_ARN = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]{1,512}")
_SCHEDULE = re.compile(r"(\d{1,4})([smhd])")
_IGNORE_TOKEN = re.compile(r"[A-Za-z0-9._:/-]{1,64}")
_SCHEDULE_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
HOST_KEY_MODES = ("known_hosts", "pin_on_first_use")


@dataclass(frozen=True)
class ScopePolicy:
    """`login_prefixes`: the only addresses Norn may log in to without a registry naming them. `exclude` is cut out."""

    login_prefixes: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()


@dataclass(frozen=True)
class CiscoPolicy:
    seeds: tuple[str, ...] = ()
    max_depth: int = 3
    host_keys: str = "known_hosts"


@dataclass(frozen=True)
class AwsPolicy:
    base_account_id: str | None = None
    organization_role_arn: str | None = None
    network_accounts: tuple[str, ...] = ()
    role_name: str = "NornReadOnly"
    external_id_env: str | None = None
    regions: str | tuple[str, ...] = "auto"


@dataclass(frozen=True)
class DiscoveryLimits:
    timeout: float = 1800.0
    max_devices: int = 500
    device_sessions: int = 4
    aws_concurrency: int = 8
    max_accounts: int = 300


@dataclass(frozen=True)
class DiscoveryPolicy:
    scope: ScopePolicy = field(default_factory=ScopePolicy)
    cisco: CiscoPolicy = field(default_factory=CiscoPolicy)
    aws: AwsPolicy = field(default_factory=AwsPolicy)
    prisma: bool = False
    schedule: str = "6h"
    missing_runs: int = 2
    gone_days: int = 30
    unconfirmed_days: int = 14
    ignore: tuple[str, ...] = ()
    limits: DiscoveryLimits = field(default_factory=DiscoveryLimits)
    links: TopologyPolicy = field(default_factory=TopologyPolicy)

    @property
    def schedule_seconds(self) -> int:
        m = _SCHEDULE.fullmatch(self.schedule)
        return int(m.group(1)) * _SCHEDULE_UNITS[m.group(2)] if m else 21600

    @property
    def stale_after(self) -> float:
        """Seconds after its last confirmation that a learned fact (other than a link) is shown as stale: two
        schedule intervals, so one missed run is tolerated and a fact is not stale for most of every interval.
        Learned links keep `links.ttl_fresh` (D18)."""
        return 2.0 * self.schedule_seconds

    def fresh_for(self, kind: str) -> float:
        return self.links.ttl_fresh if kind == "link" else self.stale_after

    def may_login(self, address: str) -> bool:
        """True only for an address inside a login prefix, not inside an exclude prefix and not ignored. Anything that
        is not an IP address is False. This is the one scope check every source uses."""
        try:
            ip = ipaddress.ip_address(str(address).strip())
        except ValueError:
            return False

        def inside(prefixes: tuple[str, ...]) -> bool:
            for p in prefixes:
                net = ipaddress.ip_network(p, strict=False)
                if net.version == ip.version and ip in net:
                    return True
            return False

        if not inside(self.scope.login_prefixes) or inside(self.scope.exclude):
            return False
        return not self.ignored(str(ip))

    def ignored(self, address: str) -> bool:
        """True for an address the owner listed in `ignore:` (itself, or inside a listed prefix). Never contacted, and
        never a lead."""
        try:
            ip = ipaddress.ip_address(str(address).strip())
        except ValueError:
            return False
        for item in self.ignore:
            try:
                if ip == ipaddress.ip_address(item):
                    return True
            except ValueError:
                pass
            if "/" in item and _is_prefix(item):
                net = ipaddress.ip_network(item, strict=False)
                if net.version == ip.version and ip in net:
                    return True
        return False


def _is_prefix(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _list(raw: Any, where: str) -> list[Any]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise InventoryError(f"{where} must be a list")
    return raw


def _prefixes(raw: Any, where: str) -> tuple[str, ...]:
    out = []
    for v in _list(raw, where):
        try:
            out.append(str(ipaddress.ip_network(str(v), strict=False)))
        except ValueError:
            raise InventoryError(f"{where}: {v!r} is not a prefix") from None
    return tuple(out)


def _addresses(raw: Any, where: str) -> tuple[str, ...]:
    out = []
    for v in _list(raw, where):
        try:
            out.append(str(ipaddress.ip_address(str(v))))
        except ValueError:
            raise InventoryError(f"{where}: {v!r} is not an IP address") from None
    return tuple(out)


def _account_id(value: Any, where: str) -> str:
    text = str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    if not _ACCOUNT.fullmatch(text):
        raise InventoryError(f"{where} must be a 12-digit AWS account id (quote it in YAML)")
    return text


def _env_name(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _ENV_NAME.fullmatch(value):
        raise InventoryError(f"{where} must be the name of an environment variable")
    return value


def _parse_scope(raw: Any) -> ScopePolicy:
    if raw is None:
        return ScopePolicy()
    sc = _mapping(raw, "discovery.scope", {"login_prefixes", "exclude"})
    return ScopePolicy(login_prefixes=_prefixes(sc.get("login_prefixes"), "discovery.scope.login_prefixes"),
                       exclude=_prefixes(sc.get("exclude"), "discovery.scope.exclude"))


def _parse_cisco(raw: Any) -> CiscoPolicy:
    if raw is None:
        return CiscoPolicy()
    c = _mapping(raw, "discovery.cisco", {"seeds", "max_depth", "host_keys"})
    mode = c.get("host_keys", "known_hosts")
    if mode not in HOST_KEY_MODES:
        raise InventoryError(f"discovery.cisco.host_keys must be one of {', '.join(HOST_KEY_MODES)}")
    depth = _number(c["max_depth"], "discovery.cisco.max_depth", 0, 10, True) if "max_depth" in c else 3
    return CiscoPolicy(seeds=_addresses(c.get("seeds"), "discovery.cisco.seeds"), max_depth=int(depth), host_keys=mode)


def _parse_aws(raw: Any) -> AwsPolicy:
    if raw is None:
        return AwsPolicy()
    a = _mapping(raw, "discovery.aws", {"base_account_id", "organization_role_arn", "network_accounts", "role_name",
                                        "external_id_env", "regions"})
    base = _account_id(a["base_account_id"], "discovery.aws.base_account_id") if a.get("base_account_id") else None
    org = a.get("organization_role_arn")
    if org is not None and not (isinstance(org, str) and _ROLE_ARN.fullmatch(org)):
        raise InventoryError("discovery.aws.organization_role_arn must be an IAM role ARN")
    nets = tuple(_account_id(v, f"discovery.aws.network_accounts[{i}]")
                 for i, v in enumerate(_list(a.get("network_accounts"), "discovery.aws.network_accounts")))
    role = a.get("role_name", "NornReadOnly")
    if not isinstance(role, str) or not _ROLE_NAME.fullmatch(role):
        raise InventoryError("discovery.aws.role_name must be an IAM role name")
    ext = _env_name(a["external_id_env"], "discovery.aws.external_id_env") if a.get("external_id_env") else None
    regions: str | tuple[str, ...] = a.get("regions", "auto")
    if regions != "auto":
        if not isinstance(regions, list) or not regions or not all(isinstance(r, str) and _REGION.fullmatch(r)
                                                                   for r in regions):
            raise InventoryError("discovery.aws.regions must be \"auto\" or a non-empty list of region names")
        regions = tuple(regions)
    return AwsPolicy(base_account_id=base, organization_role_arn=org, network_accounts=nets, role_name=role,
                     external_id_env=ext, regions=regions)


_LIMITS = {"timeout": (10, 86400, False), "max_devices": (1, 5000, True), "device_sessions": (1, 32, True),
           "aws_concurrency": (1, 32, True), "max_accounts": (1, 5000, True)}


def _parse_limits(raw: Any) -> DiscoveryLimits:
    if raw is None:
        return DiscoveryLimits()
    lim = _mapping(raw, "discovery.limits", set(_LIMITS))
    values = {k: _number(lim[k], f"discovery.limits.{k}", *rule) for k, rule in _LIMITS.items() if k in lim}
    if "timeout" in values:
        values["timeout"] = float(values["timeout"])
    return DiscoveryLimits(**values)


def parse_discovery(raw: Any) -> DiscoveryPolicy | None:
    """The `discovery:` section, or None when it is absent. Its `links:` mapping is parsed by parse_topology, so it takes
    what the top-level `topology:` section takes."""
    if raw is None:
        return None
    d = _mapping(raw, "discovery", {"scope", "cisco", "aws", "prisma", "schedule", "missing_runs", "gone_days",
                                    "unconfirmed_days", "ignore", "limits", "links"})
    prisma = d.get("prisma", False)
    if not isinstance(prisma, bool):
        raise InventoryError("discovery.prisma must be true or false")
    schedule = d.get("schedule", "6h")
    m = _SCHEDULE.fullmatch(schedule) if isinstance(schedule, str) else None
    if not m or not 60 <= int(m.group(1)) * _SCHEDULE_UNITS[m.group(2)] <= 30 * 86400:
        raise InventoryError("discovery.schedule must look like 30m, 6h or 1d (between 1 minute and 30 days)")
    counts = {"missing_runs": (1, 100), "gone_days": (1, 3650), "unconfirmed_days": (1, 3650)}
    nums = {k: int(_number(d[k], f"discovery.{k}", lo, hi, True)) for k, (lo, hi) in counts.items() if k in d}
    ignore = []
    for v in _list(d.get("ignore"), "discovery.ignore"):
        text = str(v).strip() if isinstance(v, (str, int)) and not isinstance(v, bool) else ""
        if not _IGNORE_TOKEN.fullmatch(text):
            raise InventoryError(f"discovery.ignore: {v!r} must be an address, prefix, serial or account id")
        try:
            text = str(ipaddress.ip_network(text, strict=False)) if "/" in text else str(ipaddress.ip_address(text))
        except ValueError:
            pass
        ignore.append(text)
    return DiscoveryPolicy(scope=_parse_scope(d.get("scope")), cisco=_parse_cisco(d.get("cisco")),
                           aws=_parse_aws(d.get("aws")), prisma=prisma, schedule=schedule, ignore=tuple(ignore),
                           limits=_parse_limits(d.get("limits")),
                           links=parse_topology(d.get("links")) or TopologyPolicy(), **nums)
