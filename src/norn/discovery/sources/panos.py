"""Source: what each PAN-OS firewall says about itself (AD1; docs/autodiscovery-spec.md 6.2 step 2, 16.1).

For every firewall the `panorama` source found (plus declared PAN-OS devices that have a serial), through Panorama with
`target=<serial>` or directly for a declared `via: direct`: C1 `show system info` and C2 `show interface all`, nothing
else. An HA pair is asked through its active member only; the passive member's facts stay the ones Panorama gave.

Subject `panos:<serial>`, covering `device` and `address`. Facts: the `device` fact again with `routing_engine` and
`virtual_routers` filled in, and one `address` fact per interface address, `<ip>@panos:<serial>`. Beyond the minimum of
16.1 an address fact also carries `zone` (the firewall's zone of that interface), which the GWLB step of
`aws_appliances` needs.

The serial in `show system info` must equal the one asked for: an answer from another identity makes the subject
unanswered ("never trust a mismatched identity"). Any failure is an unanswered subject, never "no addresses". Two
authentication failures on one credential stop that credential for the rest of the run (as D18 does for SSH), so
discovery cannot lock the account out. Requests go only through DiscoveryPanos (the C1/C2 allowlist, the per-device
budget, the run deadline); the per-device session slots are held by the XML API client itself.
"""

from __future__ import annotations

import contextvars
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from norn.discovery.clients import Budget, DiscoveryPanos
from norn.discovery.crawl import AUTH_STRIKES
from norn.discovery.estate import Fact, Observed, SubjectResult
from norn.discovery.model import clean_text, digest
from norn.discovery.observe import panos as opanos
from norn.discovery.sources import RunContext
from norn.discovery.sources.panorama import device_data, ignored
from norn.errors import CredentialError, DeviceError
from norn.inventory import Device

SYSTEM_INFO = "<show><system><info></info></system></show>"   # C1
INTERFACES = "<show><interface>all</interface></show>"        # C2

_sleep: Callable[[float], None] = time.sleep  # tests replace this: the per-device command gap would otherwise wait


@dataclass
class Target:
    serial: str
    name: str
    via: str                 # panorama | direct
    base: dict[str, Any]     # the device fact's data as known before this source asks
    device: Device


def _is_auth_failure(exc: BaseException) -> bool:
    return isinstance(exc, CredentialError) or (isinstance(exc, DeviceError) and "API key rejected" in str(exc))


def _active_first(members: list[dict[str, Any]]) -> dict[str, Any]:
    """The member of an HA group to ask: the active one, else the lowest serial."""
    members = sorted(members, key=lambda d: str(d["serial"]))
    return next((m for m in members if str(m.get("ha_state") or "").startswith("active")), members[0])


def targets(ctx: RunContext) -> list[Target]:
    """Firewalls to ask, one per HA group, in serial order."""
    found = [dict(f.data) for f in ctx.found.get("device", []) if f.data.get("platform") == "panos" and f.data.get("serial")]
    by_serial = {str(d["serial"]): d for d in found}  # a fact reported twice in a run: the later one wins
    groups: dict[str, list[dict[str, Any]]] = {}
    for d in by_serial.values():
        peer = d.get("ha_peer")
        gid = min(str(d["serial"]), str(peer)) if peer and str(peer) in by_serial else str(d["serial"])
        groups.setdefault(gid, []).append(d)
    chosen: dict[str, Target] = {}
    group_of: dict[str, str] = {}
    for gid, members in groups.items():
        d = _active_first(members)
        serial = str(d["serial"])
        name = clean_text(d.get("hostname") or serial, 63) or serial
        chosen[gid] = Target(serial, name, "panorama", d, Device(name=name, platform="panos", host=d.get("mgmt"),
                                                                 serial=serial, via="panorama"))
        for m in members:
            group_of[str(m["serial"])] = gid
    for dev in ctx.inv.devices.values():
        if dev.platform != "panos" or not dev.serial or ignored(ctx.policy, dev.serial, dev.host):
            continue
        gid = group_of.get(dev.serial)
        if gid is not None:
            if dev.via == "direct" and dev.host:  # a declared direct device is asked on its own address
                base = dict(by_serial[dev.serial])
                chosen[gid] = Target(dev.serial, dev.name, "direct", base, dev)
            continue
        base = device_data(serial=dev.serial, hostname=dev.name, mgmt=dev.host, via=dev.via, ha_peer=None,
                           ha_state=None, model="", version="")
        chosen[dev.serial] = Target(dev.serial, dev.name, dev.via, base, dev)
    return [chosen[k] for k in sorted(chosen, key=lambda g: chosen[g].serial)]


class PanosSource:
    name = "panos"

    def plan(self, ctx: RunContext) -> list[str]:
        out = []
        for t in targets(ctx):
            how = f"[via Panorama, target={t.serial}]" if t.via == "panorama" else f"[direct {t.device.host}]"
            out += [f"panos:{t.serial} ({t.name}): {SYSTEM_INFO}  (C1) {how}",
                    f"panos:{t.serial} ({t.name}): {INTERFACES}  (C2) {how}"]
        return out

    def run(self, ctx: RunContext) -> list[SubjectResult]:
        todo = targets(ctx)
        if not todo:
            return []
        limits = ctx.policy.links.crawl
        lock = threading.Lock()
        strikes: dict[str, int] = {}
        panorama = None
        if any(t.via == "panorama" for t in todo) and ctx.inv.panorama:
            from norn.drivers.panos import PanoramaClient

            panorama = PanoramaClient(ctx.inv.panorama)
            panorama.api.deadline = ctx.deadline

        def credential(t: Target) -> str:
            if t.via == "panorama":
                return (ctx.inv.panorama.api_key_env if ctx.inv.panorama else None) or "panorama"
            return t.device.api_key_env or "panos"

        def unanswered(t: Target, why: str) -> SubjectResult:
            return SubjectResult(f"panos:{t.serial}", False, covers=("device", "address"), error=clean_text(why, 300))

        def job(t: Target) -> SubjectResult:
            cred = credential(t)
            with lock:
                stopped = strikes.get(cred, 0) >= AUTH_STRIKES
            if stopped:
                return unanswered(t, f"{cred}: {AUTH_STRIKES} authentication failures this run; not tried again")
            try:
                return self._ask(ctx, t, panorama, Budget(t.name, limits, sleep=_sleep))
            except Exception as exc:  # noqa: BLE001 - every failure is an unanswered subject, never "no addresses"
                if _is_auth_failure(exc):
                    with lock:
                        strikes[cred] = strikes.get(cred, 0) + 1
                return unanswered(t, f"{type(exc).__name__}: {exc}")

        try:
            workers = max(1, min(ctx.policy.limits.device_sessions, len(todo)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                # audit mode "discover" is a context variable: it must cross into the pool threads
                futures = [pool.submit(contextvars.copy_context().run, job, t) for t in todo]
                return [f.result() for f in futures]
        finally:
            if panorama is not None:
                panorama.close()

    @staticmethod
    def _ask(ctx: RunContext, t: Target, panorama: Any, budget: Budget) -> SubjectResult:
        row_cap = ctx.policy.links.crawl.row_cap
        own = None
        if t.via == "panorama":
            if panorama is None:
                raise DeviceError(f"{t.name}: asked through Panorama but the inventory has no panorama section")
            api, target = panorama.api, t.serial
        else:
            from norn.drivers.panos import direct_api

            if not t.device.host:
                raise DeviceError(f"{t.name}: direct access but no management address")
            api = own = direct_api(t.device)
            api.deadline = ctx.deadline
            target = None
        try:
            client = DiscoveryPanos(api, t.device, budget, target=target, deadline=ctx.deadline)
            info = opanos.system_info(client.op(SYSTEM_INFO))
            if info.serial != t.serial:
                raise DeviceError(f"identity mismatch: asked for serial {t.serial}, the answer is from "
                                  f"{clean_text(info.serial, 32)}; nothing from it is used")
            rows = opanos.interface_rows(client.op(INTERFACES), row_cap)
        finally:
            if own is not None:
                own.close()
        key = f"panos:{t.serial}"
        routers = sorted({r.vrf for r in rows if r.vrf})
        engine = None if info.advanced_routing is None else "advanced" if info.advanced_routing else "legacy"
        data = dict(t.base)
        data.update(routing_engine=engine, virtual_routers=routers,
                    model=info.model or data.get("model") or "", version=info.version or data.get("version") or "")
        data["hostname"] = data.get("hostname") or clean_text(info.hostname, 63)
        facts = [Observed(Fact("device", key, data), digest(data))]
        seen: set[str] = set()
        for r in sorted(rows, key=lambda r: (r.ip, r.interface)):
            if r.ip in seen:
                continue
            seen.add(r.ip)
            adata = {"ip": r.ip, "device": key, "interface": r.interface, "vrf": r.vrf, "prefix_len": r.prefix_len,
                     "zone": r.zone}
            facts.append(Observed(Fact("address", f"{r.ip}@{key}", adata), digest(adata)))
        return SubjectResult(key, True, tuple(facts), covers=("device", "address"))


SOURCE = PanosSource()
