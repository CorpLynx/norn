"""Source: firewalls and routers running in AWS (AD1; docs/autodiscovery-spec.md 6.2 steps 3 and 4, 16.1).

For every PAN-OS and Cisco device the earlier sources reported, the device's interface addresses (the `address` facts of
that device) and its management address, when private, are looked up as EC2 network interfaces in every account and
region of the run (`aws_common.run_accounts`), with one `DescribeNetworkInterfaces` per account, region and chunk of
addresses. Overlapping private address space is the norm across VPCs, so one match means nothing. The decision:

* `appliance` fact (key = the device key): addresses of the device sit on at least TWO different network interfaces of
  ONE instance, and no address of the device matches anything else (another instance, or an interface with no
  instance). Then the GWLB chain is read (target groups, GWLB, endpoint service, endpoints in every account) and
  `gwlb_endpoints` and `gwlb_zone` filled in.
* otherwise, when any address matched anything: a `candidate` fact `appliance:<device key>` listing every match.
  Never a guess; the device stays on-prem in the effective inventory.

Subjects: `aws:<account id>/<region>` (covers `appliance`) for each lookup, and `join` for the decision (covers
`appliance` and `candidate`). A lookup that fails leaves `join` unanswered too: an instance that could not be searched
might hold a second match, and a failed query is not evidence of absence. The same goes for a GWLB read that fails.

Every call goes through `AwsEnv.call` (the allowlist, the audit log, the deadline); no new operation is used.
"""

from __future__ import annotations

import contextvars
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from norn.discovery.estate import Fact, Observed, SubjectResult
from norn.discovery.model import clean_text, digest
from norn.discovery.sources import RunContext
from norn.discovery.sources.aws_common import aws_env, run_accounts
from norn.discovery.sources.panorama import ignored

PLATFORMS = ("panos", "cisco_iosxe")
CHUNK = 50                # addresses per DescribeNetworkInterfaces filter (EC2 allows 200 values)
NOTE_MAX = 600
DEAD_ENDPOINT_STATES = ("deleted", "deleting", "failed", "rejected", "expired")


JOIN = "appliances:join"  # subject names are unique across sources (resolve keys support by them)


@dataclass(frozen=True)
class Match:
    account_id: str
    region: str
    eni: str
    instance: str | None
    device_index: int | None
    ips: tuple[str, ...]       # the device's addresses on this interface
    all_ips: tuple[str, ...]   # every private address of the interface


@dataclass(frozen=True)
class Dev:
    key: str
    platform: str
    addresses: tuple[str, ...]            # private addresses to look for (interfaces, then management), sorted
    zones: tuple[tuple[str, str], ...]    # (address, zone) from the address facts, when the platform reports zones


def _private(value: Any) -> str | None:
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    if ip.version != 4 or ip.is_global or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return None
    return str(ip)


def devices(ctx: RunContext) -> list[Dev]:
    # a run's `found` lists a fact once per subject that reported it (panorama, then panos): the later one wins
    latest = {k: {f.key: f for f in ctx.found.get(k, [])} for k in ("device", "address")}
    by_dev: dict[str, list[dict[str, Any]]] = {}
    for f in latest["address"].values():
        by_dev.setdefault(str(f.data.get("device")), []).append(dict(f.data))
    out = []
    for f in sorted(latest["device"].values(), key=lambda f: f.key):
        d = f.data
        if d.get("platform") not in PLATFORMS or ignored(ctx.policy, str(d.get("serial") or ""), d.get("mgmt")):
            continue
        rows = by_dev.get(f.key, [])
        addrs = {a for a in (_private(r.get("ip")) for r in rows) if a}
        if (mgmt := _private(d.get("mgmt"))):
            addrs.add(mgmt)
        zones = tuple(sorted((str(r["ip"]), str(r["zone"])) for r in rows if r.get("zone") and r.get("ip")))
        if addrs:
            out.append(Dev(f.key, str(d["platform"]), tuple(sorted(addrs, key=ipaddress.ip_address)), zones))
    return out


def _chunks(items: list[str], n: int) -> list[list[str]]:
    return [items[i:i + n] for i in range(0, len(items), n)]


def _matches(account_id: str, region: str, enis: list[dict[str, Any]], addrs: set[str]) -> list[Match]:
    out = []
    for eni in enis:
        allips = {str(p.get("PrivateIpAddress")) for p in eni.get("PrivateIpAddresses", []) if p.get("PrivateIpAddress")}
        if eni.get("PrivateIpAddress"):
            allips.add(str(eni["PrivateIpAddress"]))
        ips = tuple(sorted(allips & addrs, key=ipaddress.ip_address))
        if not ips or not eni.get("NetworkInterfaceId"):
            continue
        att = eni.get("Attachment") or {}
        idx = att.get("DeviceIndex")
        out.append(Match(account_id, region, str(eni["NetworkInterfaceId"]), att.get("InstanceId") or None,
                         idx if isinstance(idx, int) else None, ips, tuple(sorted(allips))))
    return out


def decide(matches: list[Match]) -> tuple[bool, str]:
    """(is_appliance, note). The mapping is learned only when every match belongs to one instance and its interfaces
    hold at least two of the device's addresses on at least two different network interfaces."""
    if not matches:
        return False, ""
    instances = {(m.account_id, m.region, m.instance) for m in matches}
    where = "; ".join(f"{m.account_id}/{m.region} {m.eni} instance {m.instance or 'none'} ({', '.join(m.ips)})"
                      for m in sorted(matches, key=lambda m: (m.account_id, m.region, m.eni)))
    if len(instances) == 1 and None not in {i[2] for i in instances}:
        addrs = {ip for m in matches for ip in m.ips}
        if len(addrs) >= 2 and len({m.eni for m in matches}) >= 2:
            return True, where
        why = "one match is not enough to learn the mapping (two addresses on two interfaces of one instance are needed)"
    elif len(instances) > 1:
        why = f"addresses match {len(instances)} different instances or interfaces"
    else:
        why = "a matching interface has no instance attached"
    return False, clean_text(f"{why}: {where}", NOTE_MAX)


class AwsAppliancesSource:
    name = "aws_appliances"

    def plan(self, ctx: RunContext) -> list[str]:
        devs, accts = devices(ctx), run_accounts(ctx)
        if not devs or not accts:
            return []
        n = len({a for d in devs for a in d.addresses})
        out = [f"eni:{a.account_id}/{r}: ec2:DescribeNetworkInterfaces filter addresses.private-ip-address "
               f"({n} addresses of {len(devs)} devices, {-(-n // CHUNK)} request(s))"
               for a in accts for r in a.regions]
        out.append("join: for each firewall or router found on one instance: elbv2:DescribeTargetGroups, "
                   "elbv2:DescribeTargetHealth, elbv2:DescribeLoadBalancers, ec2:DescribeVpcEndpointServiceConfigurations "
                   "and ec2:DescribeVpcEndpoints (filter service-name) in every account")
        return out

    def run(self, ctx: RunContext) -> list[SubjectResult]:
        devs, accts = devices(ctx), run_accounts(ctx)
        if not devs or not accts:
            return []
        env = aws_env(ctx)
        everything = sorted({a for d in devs for a in d.addresses}, key=ipaddress.ip_address)
        where = list(dict.fromkeys((a.account_id, r) for a in accts for r in a.regions))

        def look(pair: tuple[str, str]) -> list[Match]:
            account_id, region = pair
            seen: dict[str, dict[str, Any]] = {}
            for chunk in _chunks(everything, CHUNK):
                resp = env.call(account_id, region, "describe_network_interfaces",
                                Filters=[{"Name": "addresses.private-ip-address", "Values": chunk}])
                for eni in resp.get("NetworkInterfaces", []):
                    seen.setdefault(str(eni.get("NetworkInterfaceId")), eni)
            return _matches(account_id, region, list(seen.values()), set(everything))

        found: dict[tuple[str, str], list[Match]] = {}
        errors: dict[tuple[str, str], str] = {}
        workers = max(1, min(ctx.policy.limits.aws_concurrency, len(where)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pair: pool.submit(contextvars.copy_context().run, look, pair) for pair in where}
            for pair, fut in futures.items():
                try:
                    found[pair] = fut.result()
                except Exception as exc:  # noqa: BLE001 - one account or region failing is an unanswered subject
                    errors[pair] = clean_text(f"{type(exc).__name__}: {exc}", 300)
        results = [SubjectResult(f"eni:{a}/{r}", pair not in errors, covers=("appliance",), error=errors.get(pair))
                   for pair in where for a, r in [pair]]
        if errors:
            bad = ", ".join(f"{a}/{r}" for a, r in sorted(errors))
            results.append(SubjectResult(JOIN, False, covers=("appliance", "candidate"),
                                         error=clean_text(f"not concluded: {len(errors)} lookup(s) failed ({bad})", 300)))
            return results
        try:
            results.append(self._join(ctx, env, devs, [m for ms in found.values() for m in ms]))
        except Exception as exc:  # noqa: BLE001 - a GWLB read that fails must not turn into "no GWLB"
            results.append(SubjectResult(JOIN, False, covers=("appliance", "candidate"),
                                         error=clean_text(f"{type(exc).__name__}: {exc}", 300)))
        return results

    @staticmethod
    def _join(ctx: RunContext, env: Any, devs: list[Dev], matches: list[Match]) -> SubjectResult:
        observed = []
        for dev in devs:
            mine = [Match(m.account_id, m.region, m.eni, m.instance, m.device_index,
                          tuple(ip for ip in m.ips if ip in dev.addresses), m.all_ips)
                    for m in matches if set(m.ips) & set(dev.addresses)]
            if not mine:
                continue
            ok, note = decide(mine)
            if ok:
                m0 = mine[0]
                endpoints, zone = gwlb(ctx, env, m0.account_id, m0.region, str(m0.instance), mine, dict(dev.zones))
                data = {"device": dev.key, "account_id": m0.account_id, "region": m0.region,
                        "instance_id": m0.instance, "gwlb_endpoints": endpoints, "gwlb_zone": zone}
                observed.append(Observed(Fact("appliance", dev.key, data), digest(data)))
            else:
                data = {"what": "appliance", "seen_by": "aws", "note": note}
                observed.append(Observed(Fact("candidate", f"appliance:{dev.key}", data), digest(data)))
        return SubjectResult(JOIN, True, tuple(observed), covers=("appliance", "candidate"))


def gwlb(ctx: RunContext, env: Any, account_id: str, region: str, instance: str, mine: list[Match],
         zones: dict[str, str]) -> tuple[list[str], str | None]:
    """Spec 6.2 step 4: the instance's target groups, the Gateway Load Balancer they belong to, its endpoint service,
    and that service's endpoints in every account. Returns (endpoint ids, zone of the firewall interface registered in
    the target group or None). Raises when a read fails: the caller then answers nothing."""
    own_ips = {ip for m in mine for ip in m.all_ips}
    registered_zones: set[str | None] = set()
    lb_arns: list[str] = []
    for tg in env.call(account_id, region, "describe_target_groups", service="elbv2").get("TargetGroups", []):
        arns = [str(a) for a in tg.get("LoadBalancerArns") or ()]
        if not arns:
            continue
        health = env.call(account_id, region, "describe_target_health", service="elbv2",
                          TargetGroupArn=tg["TargetGroupArn"]).get("TargetHealthDescriptions", [])
        hit = False
        for h in health:
            target = str((h.get("Target") or {}).get("Id") or "")
            if target == instance:
                # An instance target receives traffic on its primary interface (device index 0).
                primary = [m for m in mine if m.device_index == 0]
                zs = {zones.get(ip) for m in primary for ip in m.ips} or {None}
                registered_zones.add(zs.pop() if len(zs) == 1 else None)
                hit = True
            elif target in own_ips:  # an IP target: that address is the registered interface
                registered_zones.add(zones.get(target))
                hit = True
        if hit:
            lb_arns += [a for a in arns if a not in lb_arns]
    gateways = []
    if lb_arns:
        lbs = env.call(account_id, region, "describe_load_balancers", service="elbv2",
                       LoadBalancerArns=sorted(lb_arns)).get("LoadBalancers", [])
        gateways = [str(lb["LoadBalancerArn"]) for lb in lbs if lb.get("Type") == "gateway"]
    if not gateways:
        return [], None
    configs = env.call(account_id, region, "describe_vpc_endpoint_service_configurations").get("ServiceConfigurations", [])
    names = sorted({str(c["ServiceName"]) for c in configs if c.get("ServiceName")
                    and set(c.get("GatewayLoadBalancerArns") or ()) & set(gateways)})
    endpoints: set[str] = set()
    if names:
        for acct in run_accounts(ctx):
            if region not in acct.regions:
                continue
            resp = env.call(acct.account_id, region, "describe_vpc_endpoints",
                            Filters=[{"Name": "service-name", "Values": names}])
            endpoints |= {str(e["VpcEndpointId"]) for e in resp.get("VpcEndpoints", [])
                          if e.get("VpcEndpointId") and str(e.get("State", "")).lower() not in DEAD_ENDPOINT_STATES
                          and e.get("ServiceName") in names}
    zone = next(iter(registered_zones)) if len(registered_zones) == 1 else None
    return sorted(endpoints), zone


SOURCE = AwsAppliancesSource()
