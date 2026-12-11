"""Source: Panorama's managed firewalls (AD1; docs/autodiscovery-spec.md 6.2 step 1, 16.1).

One request, C11 `show devices all`, through DiscoveryPanorama. One `device` fact per CONNECTED firewall, keyed
`panos:<serial>`; an HA pair gives two facts, each naming the other as `ha_peer` (the effective inventory folds them into
one device). Details only the firewall itself can give (`routing_engine`, `virtual_routers`) are left empty here: the
`panos` source fills them in. Firewalls named in `discovery.ignore` (by serial, management address or a prefix that holds
it) are left out. With no `panorama:` in the inventory nothing is asked. An unreachable Panorama, a rejected key or an
unreadable answer is one unanswered subject, never "no firewalls".
"""

from __future__ import annotations

import ipaddress

from norn.discovery.clients import DiscoveryPanorama
from norn.discovery.estate import Fact, Observed, SubjectResult
from norn.discovery.model import clean_text, digest
from norn.discovery.observe import panos as opanos
from norn.discovery.policy import DiscoveryPolicy
from norn.discovery.sources import RunContext

DEVICES = "<show><devices><all></all></devices></show>"


def ignored(policy: DiscoveryPolicy, serial: str | None, address: str | None) -> bool:
    """True when `discovery.ignore` names this firewall: its serial, its management address, or a prefix holding it."""
    for item in policy.ignore:
        if serial and item == serial:
            return True
        if not address:
            continue
        try:
            if "/" in item:
                if ipaddress.ip_address(address) in ipaddress.ip_network(item, strict=False):
                    return True
            elif ipaddress.ip_address(item) == ipaddress.ip_address(address):
                return True
        except ValueError:
            continue
    return False


def device_data(*, serial: str, hostname: str, mgmt: str | None, via: str, ha_peer: str | None, ha_state: str | None,
                model: str, version: str, routing_engine: str | None = None,
                virtual_routers: list[str] | None = None) -> dict:
    """The data fields of a PAN-OS `device` fact exactly as spec 16.1 lists them."""
    return {"platform": "panos", "hostname": hostname, "serial": serial, "mgmt": mgmt, "via": via,
            "ha_peer": ha_peer, "ha_state": ha_state, "routing_engine": routing_engine,
            "virtual_routers": list(virtual_routers or []), "vrfs": [], "model": model, "version": version}


class PanoramaSource:
    name = "panorama"

    def plan(self, ctx: RunContext) -> list[str]:
        if not ctx.inv.panorama:
            return []
        return [f"panorama {ctx.inv.panorama.host}: {DEVICES}  (C11, every managed firewall)"]

    def run(self, ctx: RunContext) -> list[SubjectResult]:
        if not ctx.inv.panorama:
            return []
        try:
            devices = self._ask(ctx)
        except Exception as exc:  # noqa: BLE001 - unreachable, rejected key or unreadable answer: one unanswered subject
            return [SubjectResult("panorama", False, covers=("device",),
                                  error=clean_text(f"{type(exc).__name__}: {exc}", 300))]
        observed = []
        for d in devices:
            if not d.connected or ignored(ctx.policy, d.serial, d.mgmt_ip):
                continue
            # Panorama does not know the routing engine or the virtual routers (the firewall's own `panos` subject
            # does): keep what the last run learned, so a run where that subject fails is not drift.
            prev = ctx.previous.entities.get(("device", f"panos:{d.serial}")) if ctx.previous else None
            known = prev.fact.data if prev else {}
            data = device_data(serial=d.serial, hostname=d.hostname, mgmt=d.mgmt_ip, via="panorama",
                               ha_peer=d.ha_peer_serial, ha_state=d.ha_state, model=d.model, version=d.version,
                               routing_engine=known.get("routing_engine"),
                               virtual_routers=list(known.get("virtual_routers") or []))
            observed.append(Observed(Fact("device", f"panos:{d.serial}", data), digest(data)))
        return [SubjectResult("panorama", True, tuple(observed), covers=("device",))]

    @staticmethod
    def _ask(ctx: RunContext) -> list[opanos.PanoramaDevice]:
        from norn.drivers.panos import PanoramaClient

        client = PanoramaClient(ctx.inv.panorama)  # type: ignore[arg-type]
        client.api.deadline = ctx.deadline
        try:
            root = DiscoveryPanorama(client.api, ctx.deadline).op(DEVICES)
            return opanos.panorama_devices(root, ctx.policy.links.crawl.row_cap)
        finally:
            client.close()


SOURCE = PanoramaSource()
