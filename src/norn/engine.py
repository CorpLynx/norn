"""Hop-by-hop orchestration across Cisco, PAN-OS, Prisma Access and AWS.

`Tracer` is the trace loop. It finds where the source lives, asks the driver for that position what it would do with
the flow (`steps.StepResult`), and follows the answer to the next position until the path ends. The engine owns
topology (inventory links, next-hop owners, the learned-link view); drivers only answer for one device or one cloud
walk. `Clients` holds the lazily created, read-only connections one trace shares. See docs/dev/core.md."""

from __future__ import annotations

import ipaddress
import time
from typing import Any, Callable

from norn import audit, symmetry
from norn.discovery.store import TopologyStore
from norn.discovery.view import TopologyView, Unusable, link_hop, unusable_hop
from norn.drivers import cisco_iosxe, panos, prisma
from norn.errors import CancelToken, Cancelled, Deadline, NornError, ReadOnlyViolation
from norn.inventory import Device, Inventory, LinkEnd
from norn.models import Flow, Hop, Outcome, Status, TraceResult
from norn.netutil import longest_match
from norn.steps import AwsAt, DeviceAt, Egress, Position, PrismaAt, StepResult

DEFAULT_MAX_HOPS = 64  # hops in the result (source, device, AWS component and link hops all count)
ONPREM_SITE = "On-prem"
PRISMA_SITE = "Prisma Access"
LEAD_NOTE = "not in Norn's estate (lead recorded)"


def _failure(exc: Exception) -> str:
    """User-facing text for any driver failure. NornError messages are already clean; anything else
    (netmiko, botocore, requests, IndexError on a resource that isn't visible...) gets its type name."""
    return str(exc) if isinstance(exc, NornError) else f"{type(exc).__name__}: {str(exc)[:300]}"


def _audit_kind(pos: Position, inv: Inventory) -> str:
    """The audit `kind` (ssh|panos|scm|aws) for the transport a position is served by."""
    if isinstance(pos, DeviceAt) and pos.device in inv.devices:
        return "ssh" if inv.devices[pos.device].platform == "cisco_iosxe" else "panos"
    return "scm" if isinstance(pos, PrismaAt) else "aws"


def _topology_view(inv: Inventory, use_learned: bool | None) -> TopologyView:
    """Declared links, plus learned ones from topology.json when the inventory has a `topology:` section that allows
    them and the caller did not pass use_learned=False (`trace run --no-learned`). No section: the store is never read."""
    policy = inv.topology
    wanted = policy is not None and policy.use_learned and use_learned is not False
    state = TopologyStore(inv).load() if wanted else None
    return TopologyView(inv, state, time.time(), use_learned=wanted)


class Clients:
    """Lazily-created, per-run connections. Close with .close()."""

    def __init__(self, inv: Inventory, deadline: Deadline | None = None):
        self.inv = inv
        self.deadline = deadline
        self._devices: dict[str, Any] = {}
        self._scm: prisma.ScmClient | None = None
        self._aws: Any = None
        self._panorama: panos.PanoramaClient | None = None

    @property
    def panorama(self) -> panos.PanoramaClient | None:
        if self._panorama is None and self.inv.panorama:
            self._panorama = panos.PanoramaClient(self.inv.panorama)
            self._panorama.api.deadline = self.deadline
        return self._panorama

    def device(self, dev: Device) -> Any:
        if dev.name not in self._devices:
            if dev.platform == "cisco_iosxe":
                client = cisco_iosxe.CiscoClient(dev)
                client.deadline = self.deadline
            else:
                client = panos.make_client(dev, self.panorama)
                client.api.deadline = self.deadline
            self._devices[dev.name] = client
        return self._devices[dev.name]

    @property
    def scm(self) -> prisma.ScmClient:
        if self._scm is None:
            self._scm = prisma.ScmClient()
            self._scm.deadline = self.deadline
        return self._scm

    @property
    def aws(self) -> Any:
        if self._aws is None:
            from norn.drivers.aws import AwsEnv

            if not self.inv.aws_accounts:
                raise NornError("no AWS accounts in the inventory (aws.accounts)")
            self._aws = AwsEnv(self.inv)
            self._aws.deadline = self.deadline
        return self._aws

    def set_deadline(self, deadline: Deadline | None) -> None:
        """Point this object and every client already created at a new Deadline (clients created later get it too)."""
        self.deadline = deadline
        for c in (*self._devices.values(), self._scm, self._aws):
            if c is not None:
                c.deadline = deadline
        for c in (*self._devices.values(), self._panorama):
            api = getattr(c, "api", None)
            if api is not None:
                api.deadline = deadline

    def close(self) -> None:
        """Close every client that has a close(); one failing never stops the rest, and this never raises."""
        for c in (*self._devices.values(), self._panorama, self._scm, self._aws):
            fn = getattr(c, "close", None) if c is not None else None
            if callable(fn):
                try:
                    fn()
                except Exception:  # noqa: BLE001 - closing is best effort
                    pass


class Tracer:
    """One trace run. A Tracer is single use: its Deadline starts in __init__, and `trace` or `trace_with_return`
    closes the clients when done. Callbacks (`progress`, `on_event`) are for the CLI spinner and the web UI; an
    exception in one never breaks a trace. `cancel` is the only way another thread stops a trace (D19, Deadline)."""

    def __init__(self, inv: Inventory, *, max_hops: int = DEFAULT_MAX_HOPS, check_return: bool = True,
                 progress: Callable[[str], None] | None = None, timeout: float | None = None,
                 cancel: CancelToken | None = None, on_event: Callable[[dict], None] | None = None,
                 use_learned: bool | None = None):
        self.inv = inv
        self.timeout = timeout if timeout is not None else inv.trace_timeout
        self.cancel = cancel if cancel is not None else CancelToken()
        self.deadline = Deadline(self.timeout, self.cancel)  # starts now: one Tracer = one trace
        self.clients = Clients(inv, self.deadline)
        self.max_hops = max_hops
        self.check_return = check_return
        self.stateful_replies: dict[str, int] = {}  # return trace only: see symmetry.stateful_reply_enis
        self._progress_cb = progress
        self._on_event = on_event
        self.view = _topology_view(inv, use_learned)
        self.tagged = inv.topology is not None  # link hops carry [declared]/[learned ..] and a `link` field

    def progress(self, msg: str) -> None:
        """Progress text for the caller. A raising callback never breaks a trace."""
        if self._progress_cb is not None:
            try:
                self._progress_cb(msg)
            except Exception:  # noqa: BLE001
                pass

    def _emit(self, event: dict) -> None:
        if self._on_event is not None:
            try:
                self._on_event(event)
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _pos_text(pos: Position) -> str:
        if isinstance(pos, DeviceAt):
            return f"device {pos.device}"
        if isinstance(pos, AwsAt):
            return f"aws {pos.kind} {pos.resource_id or pos.ip or ''}".strip()
        if isinstance(pos, PrismaAt):
            return f"prisma {pos.entry} {pos.name or ''}".strip()
        return str(pos)

    # ---- locations (for map grouping) ---------------------------------------------------------------
    def device_location(self, dev: Device) -> dict[str, str]:
        """Base `Hop.location` for a device: its AWS account/region if it has an `aws:` block, else its site.
        `_step` merges this under whatever the driver put on each hop."""
        if dev.aws and dev.aws.account:
            acct = self.inv.account(dev.aws.account)
            loc = {"cloud": "aws", "account": acct.account_id if acct else dev.aws.account,
                   "account_name": acct.name if acct else dev.aws.account}
            if dev.aws.region:
                loc["region"] = dev.aws.region
            return loc
        return {"site": dev.site or ONPREM_SITE}

    # ---- source --------------------------------------------------------------------------------
    def locate_source(self, flow: Flow, start_at: str | None) -> tuple[Position, Hop]:
        """Decide where the trace starts, and return the first (INFO) hop saying how that was decided.
        Order matters, most specific first: --start-at, an inventory network prefix (its gateway device), a Prisma
        Access pool or prefix, an address a device owns, then a search of every AWS account/region for an ENI with
        that IP. Anything else is an error: Norn does not guess where an address lives."""
        def info(summary: str, location: dict[str, str]) -> Hop:
            return Hop(domain="engine", node=flow.src, component="source", status=Status.INFO, summary=summary,
                       location=location)

        if start_at:
            dev = self.inv.device(start_at)
            return DeviceAt(device=start_at), info(f"starting at {start_at} (--start-at)", self.device_location(dev))
        net = self.inv.network_for(flow.src)
        if self.inv.unresolved_networks:  # learned networks whose gateway discovery could not tell (never guessed)
            hit = longest_match(flow.src, self.inv.unresolved_networks)
            if hit and (net is None or ipaddress.ip_network(hit).prefixlen > ipaddress.ip_network(net.prefix).prefixlen):
                raise NornError(f"can't tell where {flow.src} lives: {hit} is connected on "
                                f"{', '.join(self.inv.unresolved_networks[hit])} and discovery could not tell which is "
                                "its gateway. Pass --start-at <device> with one of them.")
        if net:
            gw = self.inv.device(net.gateway)
            return (DeviceAt(device=net.gateway, vrf=net.vrf),
                    info(f"{flow.src} is in {net.prefix}; gateway {net.gateway}", self.device_location(gw)))
        loc = self.inv.prisma_location(flow.src)
        if loc:
            return (PrismaAt(entry="source", name=loc[1]),
                    info(f"{flow.src} is a Prisma Access {loc[0].replace('_', ' ')} ({loc[1]})", {"site": PRISMA_SITE}))
        owned = self.inv.device_by_address(flow.src)
        if owned:
            return (DeviceAt(device=owned[0].name),
                    info(f"{flow.src} is an address on {owned[0].name}", self.device_location(owned[0])))
        if self.inv.aws_accounts:
            self.progress(f"searching {len(self.clients.aws.targets())} AWS account/region pairs for {flow.src}")
            hit = self.clients.aws.find_eni(flow.src)
            if hit:
                acct, region, eni = hit
                owner = (eni.get("Attachment") or {}).get("InstanceId") or eni.get("Description") or eni.get("InterfaceType")
                a = self.inv.account(acct)
                where = {"cloud": "aws", "account": acct, "account_name": a.name if a else acct, "region": region,
                         "vpc": eni["VpcId"]}
                return (AwsAt(kind="source_eni", account=acct, region=region, resource_id=eni["NetworkInterfaceId"]),
                        info(f"{flow.src} is {eni['NetworkInterfaceId']} ({owner}) in {eni['VpcId']}, {acct}/{region}",
                             where))
        raise NornError(
            f"can't tell where {flow.src} lives. Add its prefix under 'networks' in the inventory, "
            "or pass --start-at <device>.")

    # ---- dispatch -------------------------------------------------------------------------------
    def _step(self, pos: Position, flow: Flow) -> StepResult:
        """Hand the flow to the driver that serves this kind of position. The engine, not the driver, adds the
        base `location` to each hop, so every driver gets map grouping for free."""
        if isinstance(pos, DeviceAt):
            dev = self.inv.device(pos.device)
            self.progress(f"querying {dev.name} ({dev.platform})")
            client = self.clients.device(dev)
            if dev.platform == "cisco_iosxe":
                res = cisco_iosxe.step(client, pos, flow)
            else:
                res = panos.step(client, pos, flow)
            base = self.device_location(dev)
            for h in res.hops:
                h.location = {**base, **h.location}
            return res
        if isinstance(pos, AwsAt):
            from norn.drivers.aws import AwsWalker

            self.progress(f"walking AWS from {pos.kind} {pos.resource_id or pos.ip}")
            return AwsWalker(self.clients.aws, self.inv, check_return=self.check_return, view=self.view,
                             stateful_replies=self.stateful_replies).walk(pos, flow)
        if isinstance(pos, PrismaAt):
            if not self.inv.prisma:
                raise NornError("path enters Prisma Access but prisma_access is not configured in the inventory")
            self.progress("evaluating Prisma Access security rules (Strata Cloud Manager)")
            res = prisma.step(self.clients.scm, self.inv, pos, flow, view=self.view)
            for h in res.hops:
                h.location = {"site": PRISMA_SITE, **h.location}
            return res
        raise NornError(f"unknown position {pos!r}")

    def _emit_hops(self, new: list[Hop]) -> None:
        if new:
            self._emit({"event": "hops", "count": len(new),
                        "hops": [{"node": h.node, "status": h.status.value, "component": h.component} for h in new]})

    def _from_link_end(self, there: LinkEnd) -> Position:
        """Turn the far end of an inventory link into the position the trace continues from."""
        if there.device:
            return DeviceAt(device=there.device, arrival_interface=there.interface, arrival_ip=there.next_hop)
        if there.aws_tgw_attachment:
            return AwsAt(kind="tgw_attachment", resource_id=there.aws_tgw_attachment, account=there.aws_account,
                         region=there.aws_region)
        if there.aws_vgw:
            return AwsAt(kind="vgw", resource_id=there.aws_vgw, account=there.aws_account, region=there.aws_region)
        return PrismaAt(entry="service_connection", name=there.prisma_service_connection)

    def _egress_ip(self, dev: Device, interface: str | None) -> str | None:
        if not interface:
            return None
        client = self.clients.device(dev)
        if dev.platform == "panos":
            return (client.interfaces().get(interface, {}).get("ip") or "").split("/")[0] or None
        ips = client.interface(interface).get("IP_ADDRESS") or []
        return ips[0] if ips else None

    def _resolve_egress(self, eg: Egress, flow: Flow) -> tuple[Position | None, Outcome | None, str, Hop | None]:
        """Where does a device's egress lead? Returns (next position, terminal outcome, reason, link/engine hop);
        exactly one of the first two is set. The order is the rule: a link on (device, interface or next hop) wins,
        then an AWS-hosted appliance re-enters AWS, then "connected" means REACHABLE, then a next hop owned by an
        inventory device, and only then do we decide between EXITED and INCOMPLETE. Every branch that cannot be
        sure (half-known link, duplicate address owners, internal next hop not in the inventory) is INCOMPLETE with
        an UNKNOWN hop (D19, D24); EXITED needs the destination provably outside every known network."""
        dev = self.inv.device(eg.device)
        hit = self.view.from_device(eg.device, eg.interface, eg.next_hop)
        if isinstance(hit, Unusable):  # never guess: a link norn only half knows does not forward the trace
            return None, Outcome.INCOMPLETE, f"{eg.device} {eg.interface}: {hit.reason}", unusable_hop(
                hit, eg.device, location=self.device_location(dev))
        if hit:
            lk, there = hit.link, hit.far_end
            hop = link_hop(hit, lk.name, f"{eg.device} {eg.interface} -> {there.label()}", self.tagged)
            if there.external:
                # A declared external link (ISP, carrier, partner) may legitimately carry private destinations; only a
                # destination inside one of the inventory's own networks proves the flow should not leave here.
                if self.inv.network_for(flow.dst) is not None:
                    why = (f"{flow.dst} is in a known internal network but the path leaves via {eg.device} "
                           f"{eg.interface} to {there.external}; a misroute or a missing route, not verified")
                    return None, Outcome.INCOMPLETE, why, Hop(domain="engine", node=eg.device, component="next-hop",
                                                              status=Status.UNKNOWN, summary=why,
                                                              location=self.device_location(dev))
                return None, Outcome.EXITED, f"leaves via {eg.device} {eg.interface} to {there.external}", hop
            return self._from_link_end(there), None, "", hop
        if dev.aws:
            ip = self._egress_ip(dev, eg.interface)
            acct = self.inv.account(dev.aws.account) if dev.aws.account else None
            if not ip:
                return None, Outcome.INCOMPLETE, f"{dev.name}: can't find the IP of egress interface {eg.interface}", None
            return AwsAt(kind="appliance_egress", ip=ip, account=acct.account_id if acct else None,
                         region=dev.aws.region), None, "", None
        if eg.next_hop is None:
            owner = self.inv.device_by_address(flow.dst)
            where = f" ({owner[0].name})" if owner else ""
            return None, Outcome.REACHABLE, f"{flow.dst}{where} is on a subnet connected to {eg.device} {eg.interface}", None
        hit = self.inv.device_by_address(eg.next_hop)
        if hit:
            nxt, intf = hit
            return DeviceAt(device=nxt.name, arrival_ip=eg.next_hop, arrival_interface=intf), None, "", None
        claimed = self.inv.ambiguous_owners(eg.next_hop)
        if claimed:  # never guess which device it is
            why = (f"next hop {eg.next_hop} from {eg.device} is claimed by several devices ({', '.join(claimed)}); "
                   "fix the duplicate address and run 'norn inventory discover' again")
            return None, Outcome.INCOMPLETE, why, Hop(domain="engine", node=eg.device, component="next-hop",
                                                       status=Status.UNKNOWN, summary=why)
        hint = "run 'norn inventory discover' or add a link"
        if self._leaves_known_network(eg.next_hop) and not self.inv.outside_known_networks(flow.dst):
            why = (f"{flow.dst} is an internal address but {eg.device} forwards it to {eg.next_hop}, a public next hop "
                   "outside the inventory; a misroute or a missing route, not verified")
            return None, Outcome.INCOMPLETE, why, Hop(domain="engine", node=eg.device, component="next-hop",
                                                      status=Status.UNKNOWN, summary=why,
                                                      location=self.device_location(dev))
        if self._leaves_known_network(eg.next_hop):
            exit_hop = Hop(domain="engine", node=eg.device, component="next-hop", status=Status.INFO,
                           summary=f"leaves via {eg.device} to {eg.next_hop}, a global address outside the inventory",
                           location=self.device_location(dev))
            self._note_lead(eg, exit_hop)
            return None, Outcome.EXITED, (f"next hop {eg.next_hop} from {eg.device} is not in the inventory "
                                          f"({hint})"), exit_hop
        why = (f"next hop {eg.next_hop} from {eg.device} is an internal address that is not in the inventory, "
               f"so the path beyond it cannot be verified ({hint})")
        internal_hop = Hop(domain="engine", node=eg.device, component="next-hop", status=Status.UNKNOWN, summary=why,
                           location=self.device_location(dev))
        self._note_lead(eg, internal_hop)
        return None, Outcome.INCOMPLETE, why, internal_hop

    def _note_lead(self, eg: Egress, hop: Hop) -> None:
        """Auto-discovery (spec 8): a next hop no known device owns, inside the login scope or a learned VPC, is left as
        a lead for the next discovery run. Only the local leads file is written; nothing is sent, and a failure here
        never changes the trace."""
        try:
            from norn.discovery.leads import maybe_record_from_trace

            if eg.next_hop and maybe_record_from_trace(self.inv, eg.next_hop, eg.device):
                hop.details.append(LEAD_NOTE)
        except Exception:  # noqa: BLE001
            pass

    def _leaves_known_network(self, ip: str) -> bool:
        """True only for a global address outside every inventory network. A private address, an address inside an
        inventory network, or text that is not an IP is internal/unclear (never guess that it left)."""
        return self.inv.outside_known_networks(ip)

    def _failure_outcome(self, exc: Exception, pos: Position) -> tuple[bool, Hop | None]:
        """Shared handling for a driver or egress-resolution failure: (cancelled, UNKNOWN hop to append)."""
        if self.cancel.cancelled:  # a driver wrapped the Cancelled it hit: still a cancel, not a device fault
            return True, None
        if isinstance(exc, ReadOnlyViolation):  # normally logged at the choke point already
            audit.refused(exc, _audit_kind(pos, self.inv), str(getattr(pos, "device", "") or "-"), str(exc))
        where: dict[str, str] = {}
        if isinstance(pos, DeviceAt) and pos.device in self.inv.devices:
            where = self.device_location(self.inv.devices[pos.device])
        elif isinstance(pos, PrismaAt):
            where = {"site": PRISMA_SITE}
        return False, Hop(domain="engine", node=getattr(pos, "device", None) or type(pos).__name__,
                          component="error", status=Status.UNKNOWN, summary=_failure(exc), location=where)

    # ---- main loop ---------------------------------------------------------------------------------
    def trace(self, flow: Flow, start_at: str | None = None) -> TraceResult:
        """Forward trace only. Closes the device and AWS connections when it returns."""
        return self._trace(flow, start_at, close=True)

    def trace_with_return(self, flow: Flow, start_at: str | None = None) -> TraceResult:
        """Forward trace, then (only if it ended REACHABLE) the reverse trace and a symmetry comparison.

        Both traces run on this Tracer: one cancel token and the same read-only drivers and connections. The return
        trace gets a fresh time budget of the same length as the forward one (a slow forward trace must not make a
        good path end "return unverified"); a cancel still stops both. A forward trace that did not end REACHABLE gets no return
        trace (Symmetry NOT_RUN) because there is no complete path to compare:
        BLOCKED / INCOMPLETE: the forward path is not established; EXITED: the destination is outside the networks
        norn knows, so the reverse trace would start from an address it cannot locate or evaluate.
        The result keeps the forward Outcome; the return verdict is in `return_path` (see output.exit_code)."""
        try:
            with audit.direction("forward"):
                fwd = self._trace(flow, start_at, close=False)
            if fwd.outcome != Outcome.REACHABLE:
                why = "cancelled by user" if fwd.cancelled else f"the forward trace ended {fwd.outcome.value}"
                fwd.return_path = symmetry.not_run(fwd, f"return trace not run: {why}")
                return fwd
            why = symmetry.untraceable_return(fwd)
            if why:
                fwd.return_path = symmetry.not_run(fwd, f"return trace not run: {why}")
                return fwd
            rflow, notes = symmetry.return_flow(fwd)
            self.progress(f"tracing the return path {rflow.describe()}")
            keep, self.check_return = self.check_return, False  # the AWS return-NACL check is this trace
            self.stateful_replies = symmetry.stateful_reply_enis(fwd)  # SGs the request passed also pass the reply
            self.deadline = self.deadline.renewed()
            self.clients.set_deadline(self.deadline)
            try:
                with audit.direction("return"):
                    rres = self._trace(rflow, None, close=False)
            finally:
                self.check_return = keep
                self.stateful_replies = {}
            fwd.return_path = symmetry.compare(fwd, rflow, rres, notes)
            fwd.warnings = list(dict.fromkeys(fwd.warnings + symmetry.forward_warnings(fwd.return_path)))
            return fwd
        finally:
            self.clients.close()

    def _trace(self, flow: Flow, start_at: str | None, *, close: bool) -> TraceResult:
        """The loop. Each pass: loop check, driver step, then either a verdict, an explicit next position, or an
        egress for `_resolve_egress`. Nothing in here raises for a device failure: the failure becomes an UNKNOWN hop
        and the trace ends INCOMPLETE with the hops found so far (never guess, D24). `close=False` lets
        `trace_with_return` keep the connections open for the second trace."""
        original = flow
        hops: list[Hop] = []
        warnings: list[str] = []
        outcome, reason = Outcome.INCOMPLETE, f"max hops reached ({self.max_hops})"
        visited: set[str] = set()
        cancelled = False
        try:
            pos, first = self.locate_source(flow, start_at)
            hops.append(first)
            # Each pass of this loop is one position. The cap on passes only guards against a driver that returns no
            # hops; the user-visible limit is the number of hops in the result (checked next).
            for _ in range(self.max_hops):  # step cap: a loop guard; the real limit is len(hops) below
                if len(hops) >= self.max_hops:
                    break
                # Loop detection: the same position with the same (possibly NAT-rewritten) flow seen twice means
                # the network forwards in a circle. Protocol and ports are in the key because NAT or a different
                # port can legitimately revisit a device (D24).
                key = f"{pos!r}|{flow.src}|{flow.dst}|{flow.protocol}|{flow.src_port}|{flow.dst_port}"
                if key in visited:
                    outcome, reason = Outcome.BLOCKED, f"forwarding loop: {pos} visited twice"
                    break
                visited.add(key)
                self._emit({"event": "step_start", "position": self._pos_text(pos)})
                t0 = time.monotonic()
                try:
                    self.deadline.check()
                    res = self._step(pos, flow)
                except (Cancelled, KeyboardInterrupt):  # Ctrl-C in the CLI is the same as a cancel
                    cancelled = True
                    break
                except Exception as exc:  # any driver failure becomes an UNKNOWN hop; hops so far are kept
                    cancelled, bad = self._failure_outcome(exc, pos)
                    if bad is not None:
                        hops.append(bad)
                        self._emit_hops([bad])
                        outcome, reason = Outcome.INCOMPLETE, _failure(exc)
                    break
                if res.hops:
                    res.hops[0].elapsed_ms = int((time.monotonic() - t0) * 1000)
                hops.extend(res.hops)
                self._emit_hops(res.hops)
                warnings.extend(res.warnings)
                flow = res.flow
                # A driver ends the trace (outcome), names the next position itself (AWS to device, Prisma to a link,
                # GWLB resume), or reports an egress and leaves "where does that go" to the engine.
                if res.outcome:
                    outcome, reason = res.outcome, res.reason
                    break
                if res.next is not None:
                    pos = res.next
                    continue
                if res.egress is None:
                    outcome, reason = Outcome.INCOMPLETE, "driver returned no next step"
                    break
                t0 = time.monotonic()
                try:
                    self.deadline.check()
                    nxt, term, why, link_hop = self._resolve_egress(res.egress, flow)
                except (Cancelled, KeyboardInterrupt):
                    cancelled = True
                    break
                except Exception as exc:  # e.g. the egress interface IP lookup failed on the device
                    cancelled, bad = self._failure_outcome(exc, DeviceAt(device=res.egress.device))
                    if bad is not None:
                        hops.append(bad)
                        self._emit_hops([bad])
                        outcome, reason = Outcome.INCOMPLETE, _failure(exc)
                    break
                if link_hop:
                    link_hop.elapsed_ms = int((time.monotonic() - t0) * 1000)
                    hops.append(link_hop)
                    self._emit_hops([link_hop])
                if term:
                    outcome, reason = term, why
                    break
                pos = nxt  # type: ignore[assignment]
        except (Cancelled, KeyboardInterrupt):
            cancelled = True
        except Exception as exc:  # e.g. source lookup in AWS failed
            if self.cancel.cancelled:
                cancelled = True
            else:
                outcome, reason = Outcome.INCOMPLETE, _failure(exc)
        finally:
            if close:
                self.clients.close()

        # Everything below runs after the loop: cancel handling, the never-guess downgrade, numbering the hops.
        if cancelled:  # keep the hops found so far; never a verified result
            self.cancel.cancel()
            outcome, reason = Outcome.INCOMPLETE, "cancelled by user"
            warnings.append("trace cancelled; the hops listed are those found before it stopped")

        unknown = sum(h.status == Status.UNKNOWN for h in hops)
        # never guess: a skipped component is not a verified path, whether it ends at dst or leaves the network
        if outcome in (Outcome.REACHABLE, Outcome.EXITED) and unknown:
            outcome, reason = Outcome.INCOMPLETE, f"{reason}, but {unknown} hop(s) could not be evaluated (UNKNOWN)"
            warnings.append("some components could not be evaluated; see UNKNOWN hops")
        for i, h in enumerate(hops, start=1):
            h.index = i
        self._emit({"event": "end", "outcome": outcome.value, "reason": reason})
        return TraceResult(flow=original, outcome=outcome, reason=reason, hops=hops,
                           warnings=list(dict.fromkeys(warnings)), final_flow=flow, cancelled=cancelled)
