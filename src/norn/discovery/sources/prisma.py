"""Source: Prisma Access service connections and remote networks from SCM (AD7; docs/autodiscovery-spec.md 6.4, 16.4).

Two GETs through ScmClient (its allowlist and keep-list apply): the service connections and the remote networks. One
fact per object, with the object's `subnets` as validated IP networks. The Mobile Users pools stay declared (decision D).
Any SCM failure leaves the subject "scm" unanswered, so nothing is marked missing because of it.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from norn.discovery.estate import Fact, Observed, SubjectResult
from norn.discovery.model import clean_text, digest
from norn.discovery.observe import DEFAULT_ROW_CAP, check_rows
from norn.discovery.observe.scm import REMOTE_NETWORKS, SERVICE_CONNECTIONS
from norn.discovery.sources import RunContext
from norn.errors import DeviceError

SUBJECT = "scm"


def _folder(ctx: RunContext) -> str:
    return ctx.inv.prisma.remote_networks_folder if ctx.inv.prisma else "Remote Networks"


def _prefixes(raw: Any, dropped: list[str]) -> list[str]:
    out: list[str] = []
    for p in raw if isinstance(raw, list) else []:
        try:
            net = str(ipaddress.ip_network(str(p).strip(), strict=False))
        except ValueError:
            dropped.append(clean_text(p, 60))
            continue
        if net not in out:
            out.append(net)
    return sorted(out)


def _facts(rows: list[Any], kind: str, source: str) -> list[Observed]:
    out: list[Observed] = []
    for r in rows:
        if not isinstance(r, dict):
            raise DeviceError(f"{source}: item is not an object")
        name = clean_text(r.get("name"))
        if not name:
            raise DeviceError(f"{source}: object without a name")
        dropped: list[str] = []
        data: dict[str, Any] = {"kind": kind, "name": name, "prefixes": _prefixes(r.get("subnets"), dropped)}
        if dropped:
            data["dropped"] = dropped  # the note: subnets that were not IP networks
        out.append(Observed(Fact("prisma", f"{kind}:{name}", data), digest({"source": source, **data})))
    return out


class PrismaSource:
    name = "prisma"

    def plan(self, ctx: RunContext) -> list[str]:
        if not ctx.policy.prisma:
            return []
        return [f"GET {SERVICE_CONNECTIONS}", f"GET {REMOTE_NETWORKS} (folder {_folder(ctx)})"]

    def run(self, ctx: RunContext) -> list[SubjectResult]:
        if not ctx.policy.prisma:
            return []
        from norn.drivers.prisma import ScmClient

        scm = ScmClient()
        scm.deadline = ctx.deadline
        try:
            scs = scm.get_all(SERVICE_CONNECTIONS, {})
            rns = scm.get_all(REMOTE_NETWORKS, {"folder": _folder(ctx)})
            for rows, what in ((scs, "service-connections"), (rns, "remote-networks")):
                check_rows(len(rows), DEFAULT_ROW_CAP, f"SCM {what}")
            observed = (_facts(scs, "service_connection", "scm:service-connections")
                        + _facts(rns, "remote_network", "scm:remote-networks"))
        except Exception as exc:  # noqa: BLE001 - one subject's failure, never a crash
            return [SubjectResult(SUBJECT, False, error=clean_text(f"{type(exc).__name__}: {exc}", 300))]
        finally:
            scm.close()
        return [SubjectResult(SUBJECT, True, tuple(observed), ("prisma",))]


SOURCE = PrismaSource()
