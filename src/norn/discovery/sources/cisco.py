"""Source: Cisco IOS-XE seeds and the neighbour walk (AD4; docs/autodiscovery-spec.md 6.3, 12, 13.A, 13.B, 16, 17).

Addresses to visit: `discovery.cisco.seeds`, the management addresses of declared cisco_iosxe devices, the open leads, and
the management addresses of neighbours found this run, breadth first up to `max_depth` hops from a seed and
`limits.max_devices` in all. **Only an address inside the login scope (`policy.may_login`) is ever contacted or probed.**
A neighbour outside it is a `candidate` fact and nothing more.

Per address: the host-key step, then one SSH session with the platform's default credentials (the environment variable
names of `defaults.cisco_iosxe`, exactly as a declared device gets them; never a literal credential), every command through
`DiscoveryCiscoClient` (the discovery allowlist, the per-device budget, the run deadline, the audit log).

Host keys (`discovery.cisco.host_keys`): `known_hosts` never probes and never pins (Netmiko uses the system known_hosts
as it does for a trace); `pin_on_first_use` probes the key first (key exchange only, hostkeys.py), pins it if there is
none, refuses the login when it differs from the pinned one (no credential is sent), and otherwise logs in with
`ssh_strict: True` against the pinned file. The login never turns host-key checking off.

Identity is the serial read in Norn's own session. Two addresses that answer with one serial are one device, reached by
the first address. A neighbour's advertised name and platform are display-only (a candidate's note). Any failure of an
address (unreachable, a changed host key, a parser that cannot read the output, a spent budget) leaves that subject
unanswered, so nothing it reported before is marked missing. Two authentication failures stop the credential for the run
and a failed device is not retried for AUTH_COOLDOWN, which is kept in `<estate dir>/discover-auth.json`.

The pinned key is reported as a `hostkey` fact in a subject of its own (`hostkey:<address>`): a refused login leaves
`cisco:<address>` unanswered, and the changed key must still reach the drift review.

shortcut: `show ip interface brief` carries no mask and `show ip interface <name>` is not on the discovery allowlist, so an
address fact's `prefix_len` is None. The `networks` source reads connected prefixes from the route tables instead.
"""

from __future__ import annotations

import contextvars
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from norn.discovery import hostkeys
from norn.discovery.clients import Budget, DiscoveryCiscoClient
from norn.discovery.crawl import AUTH_STRIKES
from norn.discovery.estate import Fact, Observed, SubjectResult, thaw
from norn.discovery.model import InterfaceAddr, clean_text, digest, normalise_interface
from norn.discovery.observe import cisco as ocisco
from norn.discovery.observe import cisco_neighbors as nbr
from norn.discovery.sources import RunContext
from norn.drivers.cisco_iosxe import AUTH_COOLDOWN, CiscoClient
from norn.errors import CredentialError, DeviceError
from norn.inventory import DEFAULT_ENV, Device

SLEEP = time.sleep  # the budget's pause between commands; a test replaces it

VERSION, INVENTORY, BRIEF, VRF = "show version", "show inventory", "show ip interface brief", "show vrf"
STANDBY, VRRP, CDP, LLDP = "show standby brief", "show vrrp brief", "show cdp neighbors detail", "show lldp neighbors detail"
COMMANDS = (VERSION, INVENTORY, BRIEF, VRF, STANDBY, VRRP, CDP, LLDP)
_UNSUPPORTED = re.compile(r"Invalid input|Incomplete command|Unrecognized command|not enabled|not supported", re.I)
AUTH_FILE = "discover-auth.json"
_NOTE_CAP = 200


def _fact(kind: str, key: str, data: dict[str, Any]) -> Observed:
    return Observed(Fact(kind, key, data), digest({"kind": kind, "key": key, **data}))


# ---- one address ---------------------------------------------------------------------------------------------------

@dataclass
class _Seen:
    """What one address answered (parsed, nothing raw) or why it did not."""
    address: str
    depth: int
    error: str | None = None
    version: nbr.VersionInfo | None = None
    serial: str | None = None
    brief: list[InterfaceAddr] = field(default_factory=list)
    vrfs: dict[str, list[str]] = field(default_factory=dict)
    fhrp: list[nbr.FhrpEntry] = field(default_factory=list)
    neighbors: list[nbr.Neighbor] = field(default_factory=list)
    hostkey: hostkeys.HostKeyCheck | None = None


class _Auth:
    """Authentication failures: per credential this run (stop at AUTH_STRIKES), per address across runs (cooldown)."""

    def __init__(self, now: float) -> None:
        self.lock = threading.Lock()
        self.strikes: dict[str, int] = {}
        self.failed: dict[str, float] = self._load(now)  # address -> wall-clock time of the last failure
        self.dirty = False

    @staticmethod
    def _path() -> Path:
        return hostkeys.pinned_path().parent / AUTH_FILE

    def _load(self, now: float) -> dict[str, float]:
        try:
            raw = json.loads("\n".join(hostkeys._read_lines(self._path())) or "{}")
        except (ValueError, DeviceError, OSError):
            return {}
        if not isinstance(raw, dict):
            return {}
        return {str(a): float(t) for a, t in raw.items()
                if isinstance(t, (int, float)) and not isinstance(t, bool) and 0 <= now - t < AUTH_COOLDOWN}

    def save(self) -> None:
        if self.dirty:
            hostkeys.write_private(self._path(), json.dumps(self.failed, sort_keys=True))

    def cooling(self, address: str, now: float) -> float:
        """Seconds still to wait for this address, or 0."""
        with self.lock:
            then = self.failed.get(address)
        return max(0.0, AUTH_COOLDOWN - (now - then)) if then is not None else 0.0

    def stopped(self, credential: str) -> bool:
        with self.lock:
            return self.strikes.get(credential, 0) >= AUTH_STRIKES

    def strike(self, credential: str, address: str, now: float) -> None:
        with self.lock:
            self.strikes[credential] = self.strikes.get(credential, 0) + 1
            self.failed[address] = now
            self.dirty = True


class _PinnedClient(DiscoveryCiscoClient):
    """The discovery client for `pin_on_first_use`: the same allowlist and budget, and the login also verifies against
    the pinned file (strict, so a key that is not the pinned one is rejected before authentication)."""

    def _host_key_params(self) -> dict[str, Any]:
        return hostkeys.client_params()


class CiscoSource:
    name = "cisco"

    # ---- plan --------------------------------------------------------------------------------------------------
    def plan(self, ctx: RunContext) -> list[str]:
        out: list[str] = []
        pin = ctx.policy.cisco.host_keys == "pin_on_first_use"
        for address in self._initial(ctx):
            if not ctx.policy.may_login(address):
                out.append(f"cisco {address}: not contacted (outside discovery.scope or ignored)")
                continue
            if pin:
                out.append(f"cisco {address}: SSH key exchange only (no login) to pin its host key on first use")
            for cmd in COMMANDS:
                note = " (only if show version has no serial)" if cmd == INVENTORY else ""
                out.append(f"cisco {address}: ssh `{cmd}`{note}")
        out.append(f"cisco: neighbours inside the login scope are visited the same way, up to {ctx.policy.cisco.max_depth} "
                   f"hops from a seed and {ctx.policy.limits.max_devices} devices; others are only recorded")
        return out

    def _initial(self, ctx: RunContext) -> list[str]:
        """Seeds, declared Cisco management addresses and open leads, in that order, without repeats."""
        found: list[str] = list(ctx.policy.cisco.seeds)
        found += [d.host for d in ctx.inv.devices.values() if d.platform == "cisco_iosxe" and d.host]
        found += [str(f.data.get("address") or f.key) for f in ctx.leads]
        return list(dict.fromkeys(nbr.usable_address(a) or a for a in found))

    # ---- run -----------------------------------------------------------------------------------------------------
    def run(self, ctx: RunContext) -> list[SubjectResult]:
        policy = ctx.policy
        auth = _Auth(ctx.now)
        results: list[SubjectResult] = []
        visited: set[str] = set()
        devices: set[str] = set()      # serials seen so far
        owned: dict[str, str] = {}     # address on a seen device -> serial
        noted: set[str] = set()        # neighbour addresses already reported as candidates
        seeds = set(policy.cisco.seeds)
        level = [(a, 0) for a in self._initial(ctx)]
        sessions = 0

        while level:
            batch: list[tuple[str, int]] = []
            for address, depth in level:
                if address in visited:
                    continue
                visited.add(address)
                if not policy.may_login(address):
                    if address in seeds:
                        results.append(SubjectResult(f"cisco:{address}", False, error=(
                            "outside discovery.scope.login_prefixes (or excluded or ignored); not contacted")))
                    continue
                if sessions >= policy.limits.max_devices:
                    results.append(SubjectResult(f"cisco:{address}", False, error=(
                        f"limits.max_devices ({policy.limits.max_devices}) reached; not visited")))
                    continue
                sessions += 1
                batch.append((address, depth))
            if not batch:
                break
            level = self._settle(ctx, self._run_batch(ctx, auth, batch), results, devices, owned, visited, noted, sessions)
        auth.save()
        return results

    def _run_batch(self, ctx: RunContext, auth: _Auth, batch: list[tuple[str, int]]) -> list[_Seen]:
        workers = max(1, min(ctx.policy.limits.device_sessions, len(batch)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            # contextvars do not cross into pool threads by themselves: audit mode "discover" must
            futures = [pool.submit(contextvars.copy_context().run, self._visit, ctx, auth, a, d) for a, d in batch]
            return [f.result() for f in futures]

    # ---- one visit (a worker thread; never raises) -------------------------------------------------------------------
    def _visit(self, ctx: RunContext, auth: _Auth, address: str, depth: int) -> _Seen:
        seen = _Seen(address, depth)
        dev = self._device(ctx, address)
        credential = dev.username_env or "cisco"
        before = CiscoClient._auth_failed.get(address)
        try:
            ctx.deadline.check()
            if auth.stopped(credential):
                raise CredentialError(f"{credential}: {AUTH_STRIKES} authentication failures this run; not tried again")
            wait = auth.cooling(address, time.time())
            if wait > 0:
                raise CredentialError(f"authentication failed recently; not retrying for another {int(wait)}s")
            pin = ctx.policy.cisco.host_keys == "pin_on_first_use"
            if pin:
                seen.hostkey = hostkeys.check(address)
                if seen.hostkey.state == "changed":
                    pinned = seen.hostkey.pinned.fingerprint if seen.hostkey.pinned else "?"
                    raise DeviceError(f"the SSH host key of {address} is not the pinned one (pinned {pinned}, now "
                                      f"{seen.hostkey.fingerprint}); login refused, no credential sent. Verify it out of "
                                      f"band, then `norn discover hostkeys forget {address}`")
            self._session(ctx, dev, seen, pin)
        except Exception as exc:  # noqa: BLE001 - every failure is an unanswered subject, never "no rows"
            seen.error = clean_text(f"{type(exc).__name__}: {exc}", 300)
            if CiscoClient._auth_failed.get(address) not in (None, before):
                auth.strike(credential, address, time.time())  # set by CiscoClient._connect on an authentication failure
        return seen

    @staticmethod
    def _device(ctx: RunContext, address: str) -> Device:
        """A throwaway Device for the session: the platform's default credential names, and ssh_strict always True."""
        raw = ctx.inv.defaults.get("cisco_iosxe") if isinstance(ctx.inv.defaults, dict) else None
        merged = {**DEFAULT_ENV["cisco_iosxe"], **(raw if isinstance(raw, dict) else {})}
        return Device(name=address, platform="cisco_iosxe", host=address, ssh_strict=True,
                      username_env=merged.get("username_env"), password_env=merged.get("password_env"),
                      secret_env=merged.get("secret_env"))

    def _session(self, ctx: RunContext, dev: Device, seen: _Seen, pin: bool) -> None:
        limits = ctx.policy.links.crawl
        row_cap = limits.row_cap
        budget = Budget(dev.name, limits, sleep=lambda s: SLEEP(s))
        client = (_PinnedClient if pin else DiscoveryCiscoClient)(dev, budget, ctx.deadline)
        try:
            version = nbr.parse_version(client.show(VERSION))
            serial = version.serial or nbr.parse_inventory(client.show(INVENTORY), row_cap)
            if not serial:
                raise DeviceError("no serial number in show version or show inventory: identity cannot be established")
            seen.version, seen.serial = version, serial
            seen.brief = ocisco.interface_addresses(dev.name, client.show(BRIEF), lambda *_: None, row_cap)
            seen.vrfs = nbr.parse_vrf(self._optional(client, VRF), row_cap)
            seen.fhrp = (nbr.parse_standby_brief(self._optional(client, STANDBY), row_cap)
                         + nbr.parse_vrrp_brief(self._optional(client, VRRP), row_cap))
            seen.neighbors = (nbr.parse_cdp_detail(self._optional(client, CDP), row_cap)
                              + nbr.parse_lldp_detail(self._optional(client, LLDP), row_cap))
        finally:
            client.close()

    @staticmethod
    def _optional(client: DiscoveryCiscoClient, command: str) -> str:
        """A command the device does not support or has switched off (LLDP not enabled) is not a failure of the subject."""
        try:
            return client.show(command)
        except DeviceError as exc:
            if _UNSUPPORTED.search(str(exc)):
                return ""
            raise

    # ---- turning answers into facts and the next level (single thread) -------------------------------------------------
    def _settle(self, ctx: RunContext, seen: list[_Seen], results: list[SubjectResult], devices: set[str],
                owned: dict[str, str], visited: set[str], noted: set[str], sessions: int) -> list[tuple[str, int]]:
        answered: list[_Seen] = []
        for s in seen:
            subject = f"cisco:{s.address}"
            if s.error is not None:
                results.append(SubjectResult(subject, False, error=s.error))
            elif s.serial in devices:  # the same device reached on another address: one device, the first address is mgmt
                results.append(SubjectResult(subject, True))
            else:
                devices.add(s.serial)  # type: ignore[arg-type]
                answered.append(s)
                for row in s.brief:
                    owned.setdefault(row.ip, s.serial)  # type: ignore[arg-type]
            if s.hostkey is not None:
                results.append(self._hostkey_result(ctx, s))
        nxt: list[tuple[str, int]] = []
        queued: set[str] = set()
        for s in answered:
            facts = self._device_facts(s)
            facts += self._neighbour_facts(ctx, s, owned, visited, noted, nxt, queued, sessions)
            results.append(SubjectResult(f"cisco:{s.address}", True, tuple(facts),
                                         covers=("device", "address", "hostkey", "candidate")))
        return nxt

    @staticmethod
    def _device_facts(s: _Seen) -> list[Observed]:
        assert s.version is not None and s.serial is not None
        key = f"cisco:{s.serial}"
        vrf_of = {normalise_interface(i, "cisco_iosxe"): name for name, ifs in s.vrfs.items() for i in ifs}
        out = [_fact("device", key, {
            "platform": "cisco_iosxe", "hostname": s.version.hostname, "serial": s.serial, "mgmt": s.address,
            "via": "ssh", "ha_peer": None, "ha_state": None, "routing_engine": None, "virtual_routers": [],
            "vrfs": sorted(s.vrfs), "model": s.version.model, "version": s.version.version})]
        done: set[str] = set()
        for row in s.brief:
            if row.ip in done:
                continue
            done.add(row.ip)
            fhrp = [{"group": f.group, "protocol": f.protocol, "state": f.state, "virtual_ip": f.virtual_ip,
                     "priority": f.priority} for f in s.fhrp if f.interface == row.interface]
            out.append(_fact("address", f"{row.ip}@{key}", {
                "ip": row.ip, "device": key, "interface": row.interface, "vrf": vrf_of.get(row.interface),
                "prefix_len": None, "fhrp": fhrp}))
        return out

    @staticmethod
    def _neighbour_facts(ctx: RunContext, s: _Seen, owned: dict[str, str], visited: set[str], noted: set[str],
                         nxt: list[tuple[str, int]], queued: set[str], sessions: int) -> list[Observed]:
        """Each neighbour's first usable address: in scope and within the limits it is visited next, anything else is a
        candidate that is never contacted or probed. The advertised name and platform go into the note only."""
        policy = ctx.policy
        out: list[Observed] = []
        for n in s.neighbors:
            if not n.addresses:
                continue
            address = next((a for a in n.addresses if policy.may_login(a)), n.addresses[0])
            if address in owned or address in visited or address in queued or address in noted:
                continue
            why = None
            if not policy.may_login(address):
                why = "outside the login scope; never contacted"
            elif s.depth + 1 > policy.cisco.max_depth:
                why = f"not visited: beyond max_depth {policy.cisco.max_depth}"
            elif sessions + len(nxt) >= policy.limits.max_devices:
                why = f"not visited: limits.max_devices ({policy.limits.max_devices}) reached"
            if why is None:
                nxt.append((address, s.depth + 1))
                queued.add(address)
                continue
            noted.add(address)
            platform = f" ({n.platform})" if n.platform else ""     # display text only, never an identity
            note = clean_text(f"{n.protocol.upper()} neighbour {n.name!r}{platform} on {n.local_interface}; {why}",
                              _NOTE_CAP)
            out.append(_fact("candidate", f"neighbor:{address}", {"what": "device", "address": address,
                                                                    "seen_by": f"cisco:{s.serial}", "note": note}))
        return out

    # ---- the host-key fact -------------------------------------------------------------------------------------------------
    @staticmethod
    def _hostkey_result(ctx: RunContext, s: _Seen) -> SubjectResult:
        """The pinned key as a fact, in a subject of its own so that a refused login (an unanswered `cisco:<address>`)
        still reports it. A key that differs from the pinned one carries `changed: true` and the NEW fingerprint, which
        is what drift `review` shows. An unchanged key is reported exactly as before, so nothing is flagged again."""
        chk = s.hostkey
        assert chk is not None
        prev = None
        if ctx.previous is not None and (ent := ctx.previous.entities.get(("hostkey", chk.address))) is not None:
            prev = thaw(ent.fact.data)
        if chk.state == "changed":
            old = chk.pinned
            pinned_at = prev.get("pinned_at") if prev and old and prev.get("fingerprint") == old.fingerprint else ctx.now
            data = {"address": chk.address, "key_type": chk.key_type, "fingerprint": chk.fingerprint, "key": chk.key,
                    "pinned_at": pinned_at, "device": (prev or {}).get("device"), "changed": True}
        elif prev and prev.get("fingerprint") == chk.fingerprint and not prev.get("changed"):
            data = dict(prev)
        else:
            data = {"address": chk.address, "key_type": chk.key_type, "fingerprint": chk.fingerprint, "key": chk.key,
                    "pinned_at": ctx.now, "device": f"cisco:{s.serial}" if s.serial else None, "changed": False}
        return SubjectResult(f"hostkey:{chk.address}", True, (_fact("hostkey", chk.address, data),), covers=("hostkey",))


SOURCE = CiscoSource()
