"""The crawl (docs/discovery-spec.md section 8): ask the inventory's control planes and devices about tunnels, join the
answers into links, merge them with the declared links and the previous store, save.

Only what the inventory names is contacted. Every request goes through a discovery client (clients.py) or AwsEnv /
ScmClient, so the read-only guards, deadline, audit and transport seams apply. Audit records carry "mode": "crawl".
A subject that fails is recorded as unanswered: its links are kept as they were, never concluded absent.
"""

from __future__ import annotations

import contextlib
import contextvars
import secrets
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from norn import audit
from norn.discovery.clients import Budget, DiscoveryCiscoClient, DiscoveryPanorama, DiscoveryPanos
from norn.discovery.join import join
from norn.discovery.merge import MergeReport, merge
from norn.discovery.model import AwsDxVif, ManagedFirewall, Observation, Provenance, Unanswered, clean_text
from norn.discovery.observe import aws as oaws
from norn.discovery.observe import cisco as ocisco
from norn.discovery.observe import directconnect as odx
from norn.discovery.observe import panos as opanos
from norn.discovery.observe import provenance_factory
from norn.discovery.observe import scm as oscm
from norn.discovery.plan import SCOPES
from norn.discovery.policy import TopologyPolicy
from norn.discovery.store import RunRecord, StoreState, TopologyStore
from norn.drivers.cisco_iosxe import AUTH_COOLDOWN, CiscoClient
from norn.errors import CredentialError, Deadline, DeviceError, NornError
from norn.inventory import Device, Inventory

AUTH_STRIKES = 2  # auth failures for one credential before it is not tried again this run

# Cisco discovery commands, in order (B3, B6 per tunnel, B7)
_BRIEF, _CRYPTO = "show ip interface brief", "show crypto session"
_VPN_FLOW, _IFACES = "<show><vpn><flow></flow></vpn></show>", "<show><interface>all</interface></show>"
_DEVICES = "<show><devices><all></all></devices></show>"
_BGP = "show ip bgp summary"  # Direct Connect (spec 6.6): on the trace allowlist only, see DiscoveryCiscoClient.trace_commands


@dataclass
class CrawlResult:
    run: RunRecord
    state: StoreState
    report: MergeReport
    observations: int
    skipped: dict[str, str] = field(default_factory=dict)  # subject -> why it was not contacted (cooldown)
    path: str = ""

    @property
    def complete(self) -> bool:
        return not self.run.subjects_failed

    def summary(self) -> dict[str, Any]:
        r = self.report
        return {"Run": self.run.id, "SubjectsOk": len(self.run.subjects_ok), "SubjectsFailed": self.run.subjects_failed,
                "Skipped": self.skipped, "Observations": self.observations,
                "Links": len([lk for lk in self.state.links if lk.origin != "declared"]),
                "New": len(r.new), "Changed": len(r.changed), "Confirmed": r.confirmed,
                "DeclaredConflicts": r.declared_conflicts, "Absent": len(r.absent), "Removed": len(r.removed),
                "Candidates": len(self.state.candidates), "Store": self.path}


def _dx_gateway_attachments(env: Any, account_id: str, region: str, vifs: Any, gws: Any) -> dict[str, list]:
    """DescribeDirectConnectGatewayAttachments, which AWS refuses without a gateway or virtual interface id: asked once
    per gateway the account owns and once per virtual interface it owns (a gateway in another account), each
    attachment kept once."""
    asks = [("directConnectGatewayId", g.get("directConnectGatewayId"))
            for g in (gws or {}).get("directConnectGateways") or [] if isinstance(g, dict)]
    asks += [("virtualInterfaceId", v.get("virtualInterfaceId"))
             for v in (vifs or {}).get("virtualInterfaces") or [] if isinstance(v, dict)]
    out: list = []
    seen: set[tuple[Any, Any]] = set()
    for param, value in asks:
        if not isinstance(value, str) or not value:
            continue
        part = env.call(account_id, region, "describe_direct_connect_gateway_attachments", service="directconnect",
                        **{param: value})
        for a in (part or {}).get("directConnectGatewayAttachments") or []:
            key = (a.get("directConnectGatewayId"), a.get("virtualInterfaceId")) if isinstance(a, dict) else (id(a), None)
            if key not in seen:
                seen.add(key)
                out.append(a)
    return {"directConnectGatewayAttachments": out}


class Crawler:
    """One crawl. run() reads the previous store, collects observations (Panorama, AWS regions and SCM in parallel, then
    devices with a small session pool), joins them, merges, saves and audits. Every subject is guarded: a failure of any
    kind makes it `Unanswered`, which keeps its stored links untouched. Limits come from the inventory's `topology:`
    crawl section (policy.CrawlLimits)."""

    def __init__(self, inv: Inventory, *, scope: str = "all", devices: tuple[str, ...] = (), aws: bool = True,
                 prisma: bool = True, force: bool = False, timeout: float | None = None,
                 store: TopologyStore | None = None, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep, deadline: Deadline | None = None,
                 aws_env: Any = None, audit_mode: str | None = "crawl", directconnect: bool = False) -> None:
        if scope not in SCOPES:
            raise NornError(f"scope must be one of {', '.join(SCOPES)}")
        for name in devices:
            inv.device(name)
        self.inv, self.scope, self.only, self.aws, self.prisma, self.force = inv, scope, devices, aws, prisma, force
        self.policy: TopologyPolicy = inv.topology or TopologyPolicy()
        self.limits = self.policy.crawl
        # `deadline`, `aws_env`, `audit_mode` and `directconnect` are for auto-discovery's links source (it shares its run
        # deadline and AwsEnv, keeps its audit mode and adds the Direct Connect reads); `norn topology crawl` passes none
        # of them and behaves as it always did.
        self.deadline = deadline or Deadline(timeout or self.limits.timeout)
        self.shared_env, self.audit_mode, self.directconnect = aws_env, audit_mode, directconnect
        self._vifs: list[AwsDxVif] = []  # filled by the AWS reads, which run before the devices
        self.store = store or TopologyStore(inv)
        self.clock, self.sleep = clock, sleep
        self.run_id = secrets.token_hex(16)
        self._lock = threading.Lock()
        self._strikes: dict[str, int] = {}
        self._auth_failed: dict[str, float] = {}
        self._answered: set[str] = set()

    # ---- helpers ------------------------------------------------------------------------------
    def _prov(self, subject: str) -> Callable[[str, object], Provenance]:
        return provenance_factory(subject, self.run_id, self.clock())

    def _unanswered(self, subject: str, source: str, exc: BaseException) -> Unanswered:
        reason = clean_text(f"{type(exc).__name__}: {exc}", 128)  # the link store keeps at most 128 characters
        return Unanswered(subject, source, reason, Provenance(source, subject, self.clock(), self.run_id, ""))

    def _guard(self, subject: str, source: str, fn: Callable[[], list[Observation]]) -> list[Observation]:
        """Run one subject. Any failure, a parser's included, rejects that subject's whole observation set. A subject
        that answers is recorded as answered even with nothing to report (no tunnels is a real answer)."""
        try:
            out = fn()
        except Exception as exc:  # noqa: BLE001 - every failure is an unanswered subject, never "no rows"
            return [self._unanswered(subject, source, exc)]
        with self._lock:
            self._answered.add(subject)
        return out

    def _run_parallel(self, jobs: list[Callable[[], list[Observation]]], workers: int) -> list[Observation]:
        out: list[Observation] = []
        if not jobs:
            return out
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(jobs)))) as pool:
            # contextvars do not cross into pool threads by themselves: audit mode "crawl" must
            futures = [pool.submit(contextvars.copy_context().run, job) for job in jobs]
            for f in futures:
                out.extend(f.result())
        return out

    # ---- control planes ---------------------------------------------------------------------------
    def _panorama(self) -> list[Observation]:
        from norn.drivers.panos import PanoramaClient

        client = PanoramaClient(self.inv.panorama)  # type: ignore[arg-type]
        client.api.deadline = self.deadline
        try:
            pano = DiscoveryPanorama(client.api, self.deadline)
            return list(opanos.managed_firewalls(pano.op(_DEVICES), self._prov("panorama"), self.limits.row_cap))
        finally:
            client.close()

    def _aws_jobs(self, env: Any) -> list[tuple[str, Callable[[], list[Observation]]]]:
        jobs = []
        for acct in self.inv.aws_accounts:
            for region in acct.regions:
                subject = f"aws:{acct.name}/{region}"

                def job(acct: Any = acct, region: str = region, subject: str = subject) -> list[Observation]:
                    vpn = env.call(acct.account_id, region, "describe_vpn_connections")
                    cgw = env.call(acct.account_id, region, "describe_customer_gateways")
                    att = env.call(acct.account_id, region, "describe_transit_gateway_attachments",
                                   Filters=[{"Name": "resource-type", "Values": ["vpn"]}])
                    return list(oaws.aws_vpns(acct.name, region, vpn, cgw, att, self._prov(subject), self.limits.row_cap))
                jobs.append((subject, job))
        return jobs

    def _dx_jobs(self, env: Any) -> list[tuple[str, Callable[[], list[Observation]]]]:
        """Direct Connect per account and region, a subject of its own so that a role without the Direct Connect reads
        (or a region without the service) never makes the VPN reads of the same region unanswered."""
        jobs = []
        owners = {a.account_id: a.name for a in self.inv.aws_accounts}
        for acct in self.inv.aws_accounts:
            for region in acct.regions:
                subject = f"aws-dx:{acct.name}/{region}"

                def job(acct: Any = acct, region: str = region, subject: str = subject) -> list[Observation]:
                    dx = "directconnect"
                    vifs = env.call(acct.account_id, region, "describe_virtual_interfaces", service=dx)
                    gws = env.call(acct.account_id, region, "describe_direct_connect_gateways", service=dx)
                    atts = _dx_gateway_attachments(env, acct.account_id, region, vifs, gws)
                    tgw = env.call(acct.account_id, region, "describe_transit_gateway_attachments",
                                   Filters=[{"Name": "resource-type", "Values": ["direct-connect-gateway"]}])
                    return list(odx.direct_connect(acct.name, region, vifs, gws, atts, tgw, self._prov(subject),
                                                   self.limits.row_cap, owners=owners))
                jobs.append((subject, job))
        return jobs

    def _scm(self) -> list[Observation]:
        from norn.drivers.prisma import ScmClient

        scm = ScmClient()
        scm.deadline = self.deadline
        prisma = self.inv.prisma
        sc_folder, rn_folder = "Service Connections", prisma.remote_networks_folder if prisma else "Remote Networks"

        def both(path: str) -> list[Any]:
            return scm.get_all(path, {"folder": sc_folder}) + scm.get_all(path, {"folder": rn_folder})
        try:
            return list(oscm.prisma_tunnels(scm.get_all(oscm.SERVICE_CONNECTIONS, {}),
                                            scm.get_all(oscm.REMOTE_NETWORKS, {"folder": rn_folder}),
                                            both(oscm.IPSEC_TUNNELS), both(oscm.IKE_GATEWAYS),
                                            self._prov("scm"), self.limits.row_cap))
        finally:
            scm.close()

    # ---- devices ------------------------------------------------------------------------------------
    def _cisco(self, dev: Device) -> list[Observation]:
        client = DiscoveryCiscoClient(dev, Budget(dev.name, self.limits, sleep=self.sleep), self.deadline,
                                      trace_commands=(_BGP,))
        prov = self._prov(dev.name)
        try:
            brief = client.show(_BRIEF)
            out: list[Observation] = list(ocisco.interface_addresses(dev.name, brief, prov, self.limits.row_cap))
            if self._vifs:  # Direct Connect: the router's addresses (link-local too) and its BGP neighbours
                out += self._cisco_dx(dev.name, client, brief, prov)
            names = ocisco.tunnel_names(brief, self.limits.row_cap)
            if names:
                details = [ocisco.parse_tunnel(client.show(f"show interfaces {n}"), n) for n in names]
                sessions = ocisco.parse_crypto_sessions(client.show(_CRYPTO), self.limits.row_cap)
                out += ocisco.tunnel_ends(dev.name, details, sessions, prov)
            return out
        except Exception:
            if dev.name in CiscoClient._auth_failed:  # set by CiscoClient._connect on an authentication failure
                self._strike(dev.username_env or "cisco", dev.name)
            raise
        finally:
            client.close()

    def _cisco_dx(self, device: str, client: DiscoveryCiscoClient, brief: str, prov: Any) -> list[Observation]:
        """What a router says about the virtual interfaces seen this run. `show ip bgp summary` is read with the trace
        allowlist (it is not on the discovery one); a router that answers `% BGP not active` has no neighbours."""
        interfaces = odx.cisco_addresses(brief, self.limits.row_cap)
        try:
            text = client.show(_BGP)
        except DeviceError as exc:
            if "BGP not active" not in str(exc):  # the client turns an IOS `% ` line into an error
                raise
            text = "% BGP not active\n"
        neighbors = odx.bgp_neighbors(text, self.limits.row_cap)
        if any(ip == v.customer_ip for v in self._vifs for _i, ip in interfaces) \
                or any(ip == v.amazon_ip for v in self._vifs for ip, _s in neighbors):
            return [odx.router_dx(device, interfaces, neighbors, prov, "cisco:show ip bgp summary")]
        return []

    def _panos_target(self, dev: Device, managed: dict[str, ManagedFirewall]) -> str | None:
        if dev.via != "panorama":
            return None
        serial = dev.serial or ""
        fw = managed.get(serial)
        if (fw and self.inv.panorama and self.inv.panorama.follow_ha_active and fw.ha_state
                and "passive" in fw.ha_state and fw.ha_peer_serial in managed):
            return fw.ha_peer_serial
        return serial

    def _panos(self, dev: Device, managed: dict[str, ManagedFirewall], panorama_api: Any) -> list[Observation]:
        from norn.drivers.panos import direct_api

        target = self._panos_target(dev, managed)
        api = panorama_api if target else direct_api(dev)
        api.deadline = self.deadline
        client = DiscoveryPanos(api, dev, Budget(dev.name, self.limits, sleep=self.sleep), target=target,
                                deadline=self.deadline)
        prov = self._prov(dev.name)
        try:
            ifaces = client.op(_IFACES)
            out: list[Observation] = list(opanos.interface_addresses(dev.name, ifaces, prov, self.limits.row_cap))
            if self._vifs:  # Direct Connect: addresses only; no BGP peer command is on the discovery allowlist, so inferred
                addrs = odx.panos_addresses(ifaces, self.limits.row_cap)
                if any(ip == v.customer_ip for v in self._vifs for _i, ip in addrs):
                    out.append(odx.router_dx(dev.name, addrs, None, prov, "panos:show interface all"))
            out += opanos.vpn_flows(dev.name, client.op(_VPN_FLOW), prov, self.limits.row_cap)
            return out
        finally:
            if not target:
                api.close()

    def _strike(self, credential: str, device: str) -> None:
        with self._lock:
            self._strikes[credential] = self._strikes.get(credential, 0) + 1
            self._auth_failed[device] = self.clock()

    def _stopped(self, dev: Device) -> bool:
        with self._lock:
            return self._strikes.get(dev.username_env or "cisco", 0) >= AUTH_STRIKES

    def _devices(self) -> list[Device]:
        devs = [d for d in self.inv.devices.values() if d.platform in ("cisco_iosxe", "panos")
                and (not self.only or d.name in self.only)]
        return devs[: self.limits.max_devices]

    def _recently_crawled(self, previous: StoreState, now: float) -> set[str]:
        if self.force or not self.limits.cooldown:
            return set()
        return {s for r in previous.runs if now - r.ended < self.limits.cooldown for s in r.subjects_ok}

    # ---- the run ------------------------------------------------------------------------------------
    def run(self) -> CrawlResult:
        started = self.clock()
        previous = self.store.load()
        with (audit.mode(self.audit_mode) if self.audit_mode else contextlib.nullcontext()):
            audit.log("crawl", "-", f"begin run={self.run_id} scope={self.scope} devices={len(self._devices())} "
                      f"aws={self.aws} prisma={self.prisma} timeout={self.deadline.seconds:g}", "ok")
            obs, skipped = self._collect(previous, started)
            found = join(obs, self.inv)
            ok, failed = self._subjects(obs, skipped)
            run = RunRecord(self.run_id, started, self.clock(), sorted(ok), failed)
            state, report = merge(found, self.inv, previous, run, self.clock())
            state.auth_failed.update(self._auth_failed)
            now = self.clock()
            state.auth_failed = {d: t for d, t in state.auth_failed.items() if now - t < AUTH_COOLDOWN}
            path = self.store.save(state)
            audit.log("crawl", "-", f"end run={self.run_id} ok={len(ok)} failed={len(failed)} "
                      f"links={len(found.links)} new={len(report.new)} changed={len(report.changed)}", "ok")
        return CrawlResult(run, state, report, len(obs), skipped, str(path))

    # Order matters: Panorama first (its device list says which firewall is the active HA member), then control planes,
    # then devices. A device crawled within `cooldown`, or whose login failed recently, is skipped and not marked answered.
    def _collect(self, previous: StoreState, now: float) -> tuple[list[Observation], dict[str, str]]:
        obs: list[Observation] = []
        skipped: dict[str, str] = {}
        managed: dict[str, ManagedFirewall] = {}
        if self.scope in ("control-plane", "all") or any(d.via == "panorama" for d in self._devices()):
            if self.inv.panorama:
                pano = self._guard("panorama", "panorama:show devices all", self._panorama)
                obs += pano
                managed = {o.serial: o for o in pano if isinstance(o, ManagedFirewall)}
        if self.scope in ("control-plane", "all"):
            jobs: list[Callable[[], list[Observation]]] = []
            env = None
            if self.aws and self.inv.aws_accounts:
                from norn.drivers.aws import AwsEnv

                env = self.shared_env or AwsEnv(self.inv)
                env.deadline = self.deadline
                jobs += [lambda s=s, j=j: self._guard(s, "aws:ec2.DescribeVpnConnections", j)
                         for s, j in self._aws_jobs(env)]
                if self.directconnect:
                    jobs += [lambda s=s, j=j: self._guard(s, "aws:directconnect.DescribeVirtualInterfaces", j)
                             for s, j in self._dx_jobs(env)]
            if self.prisma and self.inv.prisma:
                jobs.append(lambda: self._guard("scm", "scm:service-connections", self._scm))
            try:
                found = self._run_parallel(jobs, self.limits.aws_concurrency)
                obs += found
                self._vifs = [o for o in found if isinstance(o, AwsDxVif)]
            finally:
                if env is not None and env is not self.shared_env:
                    env.close()
        if self.scope in ("devices", "all"):
            recent = self._recently_crawled(previous, now)
            jobs = []
            panorama_api = None
            if self.inv.panorama and any(d.via == "panorama" for d in self._devices()):
                from norn.drivers.panos import PanoramaClient

                panorama_api = PanoramaClient(self.inv.panorama).api
            for dev in self._devices():
                if dev.name in recent:
                    skipped[dev.name] = f"crawled less than {int(self.limits.cooldown)}s ago (use --force)"
                    continue
                failed_at = previous.auth_failed.get(dev.name)
                if failed_at is not None and now - failed_at < AUTH_COOLDOWN:
                    obs.append(self._unanswered(dev.name, "ssh", CredentialError(
                        f"authentication failed {int(now - failed_at)}s ago; not retrying for "
                        f"{int(AUTH_COOLDOWN - (now - failed_at))}s")))
                    continue
                jobs.append(self._device_job(dev, managed, panorama_api))
            try:
                obs += self._run_parallel(jobs, self.limits.device_sessions)
            finally:
                if panorama_api is not None:
                    panorama_api.close()
        return obs, skipped

    def _device_job(self, dev: Device, managed: dict[str, ManagedFirewall], panorama_api: Any) -> Callable[[], list[Observation]]:
        def job() -> list[Observation]:
            if dev.platform == "cisco_iosxe":
                if self._stopped(dev):
                    return [self._unanswered(dev.name, "ssh", CredentialError(
                        f"{dev.username_env}: {AUTH_STRIKES} authentication failures this run; not tried again"))]
                return self._guard(dev.name, "cisco:tunnels", lambda: self._cisco(dev))
            return self._guard(dev.name, "panos:tunnels", lambda: self._panos(dev, managed, panorama_api))
        return job

    def _subjects(self, obs: list[Observation], skipped: dict[str, str]) -> tuple[set[str], dict[str, str]]:
        failed = {o.subject: o.reason for o in obs if isinstance(o, Unanswered)}
        ok = set(self._answered) - set(failed) - set(skipped)
        return ok, failed
