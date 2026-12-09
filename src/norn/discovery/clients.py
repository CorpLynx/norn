"""Crawler-only clients (docs/discovery-spec.md 6.1, 6.2). Trace and console code never constructs these.

Each one checks the request against the DISCOVERY allowlist first, then sends it through the normal client, so the
trace guard, the deadline, the audit log and the transport seams all still apply. They also enforce the per-device
crawl budget: a gap between commands, a command count and a time limit (section 7.4).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from norn import audit
from norn.discovery.policy import CrawlLimits
from norn.drivers.cisco_iosxe import CiscoClient
from norn.errors import Deadline, DeviceError, ReadOnlyViolation
from norn.inventory import Device
from norn.readonly import check_cisco_command, check_cisco_discovery_command, check_panos_discovery_request


class Budget:
    """Per-device: `command_gap` seconds between commands, at most `device_commands`, within `device_seconds`."""

    def __init__(self, name: str, limits: CrawlLimits, *, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.name, self.limits, self.sleep, self.clock = name, limits, sleep, clock
        self.count = 0
        self.started: float | None = None
        self.last: float | None = None

    def spend(self) -> None:
        now = self.clock()
        if self.started is None:
            self.started = now
        if self.count >= self.limits.device_commands:
            raise DeviceError(f"{self.name}: crawl budget of {self.limits.device_commands} commands used up")
        if now - self.started > self.limits.device_seconds:
            raise DeviceError(f"{self.name}: crawl budget of {int(self.limits.device_seconds)}s used up")
        if self.last is not None:
            wait = self.limits.command_gap - (now - self.last)
            if wait > 0:
                self.sleep(wait)
        self.count += 1
        self.last = self.clock()


class DiscoveryCiscoClient(CiscoClient):
    """`trace_commands`: exact commands this client may also send although they are only on the TRACE allowlist (Direct
    Connect reads `show ip bgp summary` with it, docs/autodiscovery-spec.md 6.6). Each is still checked against
    `check_cisco_command`, and everything else against the discovery allowlist."""

    def __init__(self, device: Device, budget: Budget, deadline: Deadline | None = None, *,
                 trace_commands: tuple[str, ...] = ()) -> None:
        super().__init__(device)
        self.budget = budget
        self.deadline = deadline
        self.trace_commands = trace_commands

    def _check_command(self, command: str) -> str:
        if command in self.trace_commands:
            return check_cisco_command(command)
        return check_cisco_discovery_command(command)

    def show(self, command: str) -> str:
        try:
            self._check_command(command)
        except ReadOnlyViolation as exc:
            audit.refused(exc, "ssh", self.device.name, command)
            raise
        if command not in self._cache:
            if self.deadline:
                self.deadline.check()
            self.budget.spend()
        return super().show(command)


class DiscoveryPanos:
    """One firewall, direct or through Panorama with target=<serial>. Only the C1/C2/C4 op trees."""

    def __init__(self, api: Any, device: Device, budget: Budget, *, target: str | None = None,
                 deadline: Deadline | None = None) -> None:
        self.api, self.device, self.budget, self.target, self.deadline = api, device, budget, target, deadline

    def op(self, cmd: str) -> Any:
        params = {"type": "op", "cmd": cmd}
        if self.device.vsys:
            params["vsys"] = self.device.vsys
        label = cmd
        if self.target:
            params["target"] = self.target
            label = f"{cmd}  [via Panorama, target={self.target}]"
        try:
            check_panos_discovery_request(params, panorama=False)
        except ReadOnlyViolation as exc:
            audit.refused(exc, "panos", self.device.name, cmd)
            raise
        if self.deadline:
            self.deadline.check()
        self.budget.spend()
        return self.api.request(params, label, source=self.device.name)


class DiscoveryPanorama:
    """Panorama itself: only C11 (`show devices all`)."""

    def __init__(self, api: Any, deadline: Deadline | None = None) -> None:
        self.api, self.deadline = api, deadline

    def op(self, cmd: str) -> Any:
        params = {"type": "op", "cmd": cmd}
        try:
            check_panos_discovery_request(params, panorama=True)
        except ReadOnlyViolation as exc:
            audit.refused(exc, "panos", "panorama", cmd)
            raise
        if self.deadline:
            self.deadline.check()
        return self.api.request(params, cmd)
