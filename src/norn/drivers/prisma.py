"""Prisma Access via the Strata Cloud Manager (SCM) configuration API.

Prisma Access has no API equivalent of `test security-policy-match`, so norn
reads the security rules for the folder (GET only) and evaluates them in order.
Rule criteria norn can't evaluate (App-ID, users without --user, URL
categories, HIP, FQDN/dynamic objects) are reported as uncertain instead of
guessed. Prisma Access routing is taken from the inventory.
"""

from __future__ import annotations

import ipaddress
import os
import time
from dataclasses import dataclass, field
from typing import Any

import requests

from norn import audit
from norn.discovery.observe.scm import keep_scm_fields
from norn.discovery.view import Unusable, declared_only, link_hop, unusable_hop
from norn.errors import CredentialError, Deadline, DeviceError, ReadOnlyViolation
from norn.inventory import Inventory
from norn.models import Evidence, Flow, Hop, Outcome, Status
from norn.netutil import ip_in_range, longest_match, protocol_number
from norn.readonly import check_http_method, check_scm_endpoint
from norn.steps import AwsAt, DeviceAt, PrismaAt, StepResult, ipv6_unknown

DEFAULT_API_URL = "https://api.strata.paloaltonetworks.com"
DEFAULT_TOKEN_URL = "https://auth.apps.paloaltonetworks.com/am/oauth2/access_token"

MAX_PAGES = 200

PREDEFINED_SERVICES = {
    "service-http": {"tcp": {"port": "80,8080"}},
    "service-https": {"tcp": {"port": "443"}},
}


class ScmClient:
    """Strata Cloud Manager API client: OAuth2 client-credentials token, then paged GETs, nothing else (D3).
    Credentials come from NORN_SCM_CLIENT_ID, NORN_SCM_CLIENT_SECRET and NORN_SCM_TSG_ID. Results are cached per
    (endpoint, params) for the run. `transport_override` is the simulation seam (below the guards)."""

    def __init__(self, timeout: int = 30):
        self.api_url = os.environ.get("NORN_SCM_API_URL", DEFAULT_API_URL).rstrip("/")
        self.token_url = os.environ.get("NORN_SCM_TOKEN_URL", DEFAULT_TOKEN_URL)
        for url in (self.api_url, self.token_url):
            if not url.lower().startswith("https://"):
                raise DeviceError("NORN_SCM_API_URL / NORN_SCM_TOKEN_URL must use https://")
        self.timeout = timeout
        self._token: str | None = None
        self._token_expiry = 0.0
        self._cache: dict[str, list[dict[str, Any]]] = {}
        self.evidence: list[Evidence] = []

    def close(self) -> None:
        """Forget the cached OAuth token. Requests use no persistent session, so there is nothing to close;
        the client stays usable (a new token is fetched on demand). Idempotent, never raises. A seam
        transport_override is not touched."""
        self._token = None
        self._token_expiry = 0.0

    def _get_token(self) -> str:
        # Reuse the token until a minute before it expires, so a long trace never sends a request with a token that
        # expires in flight.
        if self._token and time.time() < self._token_expiry - 60:
            return self._token
        client_id = os.environ.get("NORN_SCM_CLIENT_ID")
        secret = os.environ.get("NORN_SCM_CLIENT_SECRET")
        tsg = os.environ.get("NORN_SCM_TSG_ID")
        missing = [n for n, v in (("NORN_SCM_CLIENT_ID", client_id), ("NORN_SCM_CLIENT_SECRET", secret),
                                  ("NORN_SCM_TSG_ID", tsg)) if not v]
        if missing:
            raise CredentialError(f"Strata Cloud Manager credentials missing: {', '.join(missing)}")
        # OAuth2 client-credentials token request. This is authentication, not a config change.
        audit.log("scm", "strata-cloud-manager", f"POST {self.token_url} (OAuth2 token request)", "ok")
        try:
            resp = requests.post(self.token_url, data={"grant_type": "client_credentials", "scope": f"tsg_id:{tsg}"},
                                 auth=(client_id, secret), timeout=self.timeout, allow_redirects=False)
        except requests.RequestException as exc:
            raise DeviceError(f"SCM token request failed: {exc}") from None
        if resp.status_code != 200:  # includes 3xx: the client secret is never sent to a redirect target
            raise DeviceError(f"SCM token request failed: HTTP {resp.status_code}")
        try:
            body = resp.json()
            token = body["access_token"]
            expires = int(body.get("expires_in", 900))
        except (ValueError, KeyError, TypeError, AttributeError):
            raise DeviceError("SCM token response is not valid (no access_token); body not shown") from None
        if not isinstance(token, str) or not token:
            raise DeviceError("SCM token response is not valid (no access_token); body not shown")
        self._token = token
        self._token_expiry = time.time() + expires
        return self._token

    # Simulation seam (demo lab, tests): callable(endpoint, params) -> response JSON dict.
    transport_override: Any = None

    deadline: Deadline | None = None  # overall trace budget, set by the engine

    def _get_page(self, endpoint: str, q: dict[str, Any]) -> dict[str, Any]:
        check_http_method("GET")
        try:
            check_scm_endpoint(endpoint)
        except ReadOnlyViolation as exc:
            audit.refused(exc, "scm", "strata-cloud-manager", f"GET {endpoint}")
            raise
        if self.deadline:
            self.deadline.check()
        try:
            data = self._fetch(endpoint, q)
        except Exception:
            audit.log("scm", "strata-cloud-manager", f"GET {endpoint} {q}", "error")
            raise
        audit.log("scm", "strata-cloud-manager", f"GET {endpoint} {q}", "ok")
        if isinstance(data, dict) and isinstance(data.get("data"), list):  # IKE gateways carry pre-shared keys
            data = {**data, "data": keep_scm_fields(endpoint, data["data"])}
        return data

    def _fetch(self, endpoint: str, q: dict[str, Any]) -> dict[str, Any]:
        if ScmClient.transport_override is not None:
            return ScmClient.transport_override(endpoint, q)
        for attempt in (1, 2):  # one retry on a timeout; safe because this is a read-only GET
            try:
                # No redirects: the Authorization header must not follow a 3xx to another host.
                resp = requests.get(f"{self.api_url}{endpoint}", params=q, timeout=self.timeout,
                                    allow_redirects=False, headers={"Authorization": f"Bearer {self._get_token()}"})
                break
            except requests.Timeout as exc:
                if attempt == 2:
                    raise DeviceError(f"SCM GET {endpoint} failed: {exc}") from None
                if self.deadline:
                    self.deadline.check()
            except requests.RequestException as exc:
                raise DeviceError(f"SCM GET {endpoint} failed: {exc}") from None
        if resp.status_code != 200:
            raise DeviceError(f"SCM GET {endpoint} failed: HTTP {resp.status_code} {resp.text[:200]}")
        try:
            return resp.json()
        except ValueError:
            raise DeviceError(f"SCM GET {endpoint}: response is not JSON") from None

    def get_all(self, endpoint: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        """Every item of a paged listing. Stops on an empty page, on reaching `total`, or (when the API gives no total)
        on a short page; more than MAX_PAGES pages is an error. A page without a `data` list raises: a failed read is
        never an empty rulebase (D24)."""
        check_http_method("GET")
        key = endpoint + repr(sorted(params.items()))
        if key in self._cache:
            return self._cache[key]
        items: list[dict[str, Any]] = []
        limit, offset = 500, 0
        for _page in range(MAX_PAGES):
            q = {**params, "limit": limit, "offset": offset}
            page = self._get_page(endpoint, q)
            # A 200 without a `data` list (missing, null, an `_errors` body) is an unanswered query, never "no rows".
            data = page.get("data") if isinstance(page, dict) else None
            if not isinstance(data, list):
                raise DeviceError(f"SCM GET {endpoint}: response has no 'data' list (not an answer)")
            items.extend(data)
            total = page.get("total")
            if not data:
                break  # an empty page ends the listing
            offset += len(data)  # SCM may clamp the limit, so advance by what arrived
            if isinstance(total, int) and not isinstance(total, bool):
                if offset >= total:
                    break
            elif len(data) < limit:
                break  # no total given: fall back to a short page
        else:
            raise DeviceError(f"SCM GET {endpoint}: more than {MAX_PAGES} pages; giving up")
        self.evidence.append(Evidence("strata-cloud-manager", f"GET {endpoint} {params}", f"{len(items)} items"))
        self._cache[key] = items
        return items

    def security_rules(self, folder: str) -> list[dict[str, Any]]:
        """Pre rules then post rules for one folder, in evaluation order, each tagged with `_position`."""
        pre = self.get_all("/config/security/v1/security-rules", {"folder": folder, "position": "pre"})
        post = self.get_all("/config/security/v1/security-rules", {"folder": folder, "position": "post"})
        return [dict(r, _position="pre") for r in pre] + [dict(r, _position="post") for r in post]

    def objects(self, kind: str, folder: str) -> dict[str, dict[str, Any]]:
        return {o["name"]: o for o in self.get_all(f"/config/objects/v1/{kind}", {"folder": folder})}


# ---- rule evaluation ------------------------------------------------------------------
@dataclass
class RuleEval:
    rule: str | None
    action: str | None
    position: str | None = None
    uncertain: list[str] = field(default_factory=list)


class Resolver:
    """Resolves the names inside a rule (address objects and groups, services, applications) against SCM objects
    for one folder. Every method returns True, False or None; None means "cannot tell" (FQDN, dynamic group, EDL,
    unknown object, App-ID) and must never be read as a non-match."""

    def __init__(self, scm: ScmClient, folder: str):
        self.scm, self.folder = scm, folder

    def _addresses(self) -> dict[str, dict[str, Any]]:
        return self.scm.objects("addresses", self.folder)

    def _groups(self) -> dict[str, dict[str, Any]]:
        return self.scm.objects("address-groups", self.folder)

    def address_match(self, ip: str, members: list[str], depth: int = 0) -> bool | None:
        if not members or "any" in members:
            return True
        uncertain = False
        for m in members:
            r = self._one_address(ip, m, depth)
            if r is True:
                return True
            if r is None:
                uncertain = True
        return None if uncertain else False

    def _one_address(self, ip: str, name: str, depth: int) -> bool | None:
        if depth > 10:
            return None
        literal = _literal_match(ip, name)
        if literal is not None:
            return literal
        obj = self._addresses().get(name)
        if obj:
            if obj.get("ip_netmask"):
                return _literal_match(ip, obj["ip_netmask"])
            if obj.get("ip_range"):
                return _literal_match(ip, obj["ip_range"])
            return None  # fqdn / wildcard
        grp = self._groups().get(name)
        if grp:
            if grp.get("static"):
                return self.address_match(ip, grp["static"], depth + 1)
            return None  # dynamic group
        return None  # EDL, region or unknown object

    def application_match(self, app: str | None, apps: list[str]) -> bool | None:
        """A named app is certain; an app that is not listed may still be inside a listed application
        group or filter (not expanded here), and a failed lookup of those is uncertain too."""
        if not app:
            return None
        if app in apps:
            return True
        for kind in ("application-groups", "application-filters"):
            try:
                objs = self.scm.objects(kind, self.folder)
            except DeviceError:
                return None
            if any(a in objs for a in apps):
                return None
        return False

    def service_match(self, flow: Flow, services: list[str], rule_apps: list[str], depth: int = 0) -> bool | None:
        if not services or "any" in services:
            return True
        proto = protocol_number(flow.protocol)
        uncertain = False
        for name in services:
            if name == "application-default":
                # PAN-OS matches `application-default` only on the application's standard ports, which norn
                # does not know (neither for app "any" nor for --application), so it is never a certain match.
                uncertain = True
                continue
            obj = PREDEFINED_SERVICES.get(name) or (self.scm.objects("services", self.folder).get(name) or {}).get("protocol")
            if obj is None:
                grp = self.scm.objects("service-groups", self.folder).get(name)
                if grp and depth < 10:
                    r = self.service_match(flow, grp.get("members", []), rule_apps, depth + 1)
                    if r is True:
                        return True
                    uncertain = uncertain or r is None
                else:
                    uncertain = True
                continue
            key = {6: "tcp", 17: "udp"}.get(proto)
            if key and key in obj:
                entry = obj[key] if isinstance(obj[key], dict) else {}
                r = _port_spec(flow.dst_port, entry.get("port", ""))
                if r is not False and entry.get("source_port"):
                    # The service also restricts the source port: both must match.
                    rs = _port_spec(flow.src_port, entry["source_port"])
                    r = False if rs is False else (None if (rs is None or r is None) else True)
                if r is True:
                    return True
                uncertain = uncertain or r is None
        return None if uncertain else False


def _port_spec(port: int | None, spec: Any) -> bool | None:
    """Port-spec match like netutil.port_in_spec, but an unparseable part is None (can't tell), not False."""
    if port is None:
        return None
    result: bool | None = False
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        lo, sep, hi = part.partition("-")
        if sep:
            if not (lo.strip().isdigit() and hi.strip().isdigit()):
                result = None if result is False else result
                continue
            if int(lo) <= port <= int(hi):
                return True
        elif part.isdigit():
            if int(part) == port:
                return True
        else:
            result = None if result is False else result
    return result


def _literal_match(ip: str, value: str) -> bool | None:
    value = value.strip()
    try:
        if "-" in value:
            a, b = value.split("-", 1)
            return ip_in_range(ip, a.strip(), b.strip())
        return ipaddress.ip_address(ip) in ipaddress.ip_network(value, strict=False)
    except TypeError:  # an IPv6 object against an IPv4 flow (or the reverse): the address families differ
        return False
    except ValueError:
        return None


def _list(rule: dict[str, Any], key: str) -> list[str]:
    v = rule.get(key)
    if v is None:
        return ["any"]
    return list(v) if isinstance(v, list) else [v]


def _zone_match(zone: str, zones: list[str]) -> bool:
    return "any" in zones or zone in zones


def evaluate_rules(rules: list[dict[str, Any]], resolver: Resolver, flow: Flow, from_zone: str, to_zone: str) -> RuleEval:
    """First-match evaluation of SCM rules in order. A rule is skipped when any criterion is False. When none is False
    but some are None the rule is recorded in `uncertain` and evaluation continues, so the caller knows what might have
    matched earlier than the rule that finally did. Disabled rules are skipped; a zone mismatch needs no object reads."""
    uncertain: list[str] = []
    for rule in rules:
        if rule.get("disabled"):
            continue
        name = rule.get("name", "?")
        if not _zone_match(from_zone, _list(rule, "from")) or not _zone_match(to_zone, _list(rule, "to")):
            continue
        checks: dict[str, bool | None] = {}
        src = resolver.address_match(flow.src, _list(rule, "source"))
        if rule.get("negate_source") and src is not None:
            src = not src
        checks["source"] = src
        dst = resolver.address_match(flow.dst, _list(rule, "destination"))
        if rule.get("negate_destination") and dst is not None:
            dst = not dst
        checks["destination"] = dst
        apps = _list(rule, "application")
        checks["service"] = resolver.service_match(flow, _list(rule, "service"), apps)
        if apps != ["any"]:
            checks["application"] = resolver.application_match(flow.application, apps)
        users = _list(rule, "source_user")
        if users != ["any"]:
            # An exact user match is certain; otherwise the user may still be in a listed group.
            exact = bool(flow.user) and any(flow.user.lower() == u.lower() for u in users)
            checks["user"] = True if exact else None
        if _list(rule, "category") != ["any"]:
            checks["url-category"] = None
        if rule.get("schedule"):  # a time-limited rule is not always in force; the clock is not evaluated
            checks["schedule"] = None
        for hip in ("source_hip", "destination_hip"):
            if _list(rule, hip) != ["any"]:
                checks[hip] = None

        # One definite mismatch rules the rule out whatever the other criteria are; only then do unknowns matter.
        if any(v is False for v in checks.values()):
            continue
        unknown = [k for k, v in checks.items() if v is None]
        if unknown:
            uncertain.append(f"{name} (depends on {', '.join(unknown)})")
            continue
        return RuleEval(rule=name, action=rule.get("action"), position=rule.get("_position"), uncertain=uncertain)
    return RuleEval(rule=None, action=None, uncertain=uncertain)


# ---- hop evaluation -----------------------------------------------------------------
def step(scm: ScmClient, inv: Inventory, at: PrismaAt, flow: Flow, view: Any = None) -> StepResult:
    """Evaluate Prisma Access security policy for one flow, then follow the matching service connection.

    This is a configuration read, not a live test (D2: no live API exists). Zones and the next hop come from the
    inventory, because the config API does not expose Prisma Access routing. The flow is never rewritten. The result
    is a `next` position (device or TGW attachment behind the service connection), or an outcome.
    """
    cfg = inv.prisma
    assert cfg is not None
    v6 = ipv6_unknown(flow, "prisma", "prisma-access", "security policy")
    if v6:
        return v6
    start = len(scm.evidence)
    details: list[str] = []
    src_loc = inv.prisma_location(flow.src)
    dst_loc = inv.prisma_location(flow.dst)

    def folder_for(loc: tuple[str, str] | None) -> str | None:
        if not loc:
            return None
        return cfg.mobile_users_folder if loc[0] == "mobile_users" else cfg.remote_networks_folder

    if at.entry == "source":
        from_zone = cfg.user_zone
        folder = folder_for(src_loc)
    else:
        from_zone = cfg.internal_zone
        folder = folder_for(dst_loc) or folder_for(src_loc)

    # Routing (from the inventory; Prisma Access routing state isn't exposed by the config API). The service connection
    # with the longest matching prefix wins; two with the same prefix length tie, and a tie is UNKNOWN below.
    sc_match = None
    best = None
    tied: list[Any] = []
    for sc in cfg.service_connections:
        hit = longest_match(flow.dst, sc.routes)
        if not hit:
            continue
        plen = ipaddress.ip_network(hit).prefixlen
        if best is None or plen > ipaddress.ip_network(best).prefixlen:
            best, sc_match, tied = hit, sc, [sc]
        elif plen == ipaddress.ip_network(best).prefixlen:
            tied.append(sc)
    if dst_loc:
        to_zone, route = cfg.user_zone, f"{flow.dst} is a Prisma Access {dst_loc[0].replace('_', ' ')} ({dst_loc[1]})"
    elif sc_match:
        to_zone, route = cfg.internal_zone, f"{best} via service connection {sc_match.name}"
    else:
        to_zone, route = cfg.internet_zone, f"{flow.dst} not internal; egress to internet"

    def hop(status: Status, summary: str, **kw: Any) -> Hop:
        return Hop(domain="prisma", node="prisma-access", component=f"security policy ({folder})", status=status,
                   summary=summary, details=details, evidence=scm.evidence[start:], **kw)

    if not folder:
        return StepResult([hop(Status.UNKNOWN, "can't tell which Prisma Access folder applies")], flow,
                          outcome=Outcome.INCOMPLETE, reason="Prisma Access folder unknown")

    if len(tied) > 1 and not dst_loc:  # never silently pick one (like ECMP)
        names = ", ".join(sc.name for sc in tied)
        details.append(f"service connections {names} all route {flow.dst} at /{ipaddress.ip_network(best).prefixlen}")
        return StepResult([hop(Status.UNKNOWN, f"{flow.dst} matches several service connections equally: {names}")],
                          flow, outcome=Outcome.INCOMPLETE,
                          reason=f"Prisma Access: service connections {names} tie for {flow.dst}; norn will not pick one")
    if not dst_loc and not sc_match and not inv.outside_known_networks(flow.dst):
        return StepResult([hop(Status.UNKNOWN, f"no service-connection route for {flow.dst}, which is not a public "
                               "address / is a known internal network; Prisma Access routing is not read (G8)")],
                          flow, outcome=Outcome.INCOMPLETE,
                          reason=f"Prisma Access: no service-connection route for {flow.dst}, so norn can't tell "
                                 "where it goes")

    rules = scm.security_rules(folder)
    if not rules:
        return StepResult([hop(Status.UNKNOWN, f"SCM returned no security rules for folder {folder}")], flow,
                          outcome=Outcome.INCOMPLETE,
                          reason=f"SCM returned no security rules for folder {folder}; check the folder name in the inventory")
    result = evaluate_rules(rules, Resolver(scm, folder), flow, from_zone, to_zone)
    zones = f"{from_zone} -> {to_zone}"
    if result.uncertain:
        details.append("rules above the match that norn could not evaluate: " + "; ".join(result.uncertain))
    details.append(f"evaluated {len(rules)} rules from SCM folder '{folder}' (config, not a live policy test)")

    if result.rule is None:
        if result.uncertain:
            return StepResult([hop(Status.UNKNOWN, f"{zones}: no definite match", policy="undetermined")], flow,
                              outcome=Outcome.INCOMPLETE, reason="Prisma Access: match depends on criteria norn can't evaluate")
        if from_zone == to_zone:
            details.append("no rule matched; intrazone-default allows")
            policy, status = "intrazone-default (allow)", Status.WARN
        else:
            return StepResult([hop(Status.BLOCK, f"{zones}: no rule matched", policy="interzone-default (deny)")],
                              flow, outcome=Outcome.BLOCKED, reason="Prisma Access: no rule matches; interzone default denies")
    else:
        action = (result.action or "unknown").lower()
        policy = f"{result.rule} [{result.position}] ({action})"
        if action != "allow" and result.uncertain:
            # An earlier rule norn could not evaluate might allow the flow before this deny is reached.
            return StepResult([hop(Status.UNKNOWN, f"{zones}: rule {result.rule} -> {action}, but earlier rules "
                                   "could not be evaluated", policy=policy)], flow, outcome=Outcome.INCOMPLETE,
                              reason=f"Prisma Access: {result.rule} ({action}) is only reached if the rules above it "
                                     "do not match, and norn can't tell")
        if action != "allow":
            return StepResult([hop(Status.BLOCK, f"{zones}: rule {result.rule} -> {action}", policy=policy)], flow,
                              outcome=Outcome.BLOCKED, reason=f"Prisma Access rule {result.rule} action {action}")
        if result.uncertain:
            # An earlier rule norn could not evaluate might be a deny that catches the flow first.
            return StepResult([hop(Status.UNKNOWN, f"{zones}: rule {result.rule} -> allow, but earlier rules "
                                   "could not be evaluated", policy=policy)], flow, outcome=Outcome.INCOMPLETE,
                              reason=f"Prisma Access: {result.rule} (allow) is only reached if the rules above it "
                                     "do not match, and norn can't tell")
        status = Status.PASS

    h = hop(status, f"{zones}; {route}", policy=policy)
    if dst_loc:
        return StepResult([h], flow, outcome=Outcome.REACHABLE, reason=f"delivered to Prisma Access {dst_loc[1]}")
    if sc_match:
        v = view if view is not None else declared_only(inv)
        hit = v.from_prisma(sc_match.name)
        if isinstance(hit, Unusable):  # never guess which device is behind the service connection
            return StepResult([h, unusable_hop(hit, f"SC {sc_match.name}")], flow, outcome=Outcome.INCOMPLETE,
                              reason=f"service connection {sc_match.name}: {hit.reason}")
        if not hit:
            return StepResult([h], flow, outcome=Outcome.EXITED,
                              reason=f"leaves Prisma Access via service connection {sc_match.name} (no link in inventory)")
        there = hit.far_end
        hops = [h]
        if view is not None and inv.topology is not None:  # learned-topology tag only with a `topology:` section
            hops.append(link_hop(hit, hit.link.name, f"Prisma Access SC {sc_match.name} -> {there.label()}", True))
        if there.device:
            return StepResult(hops, flow, next=DeviceAt(device=there.device, arrival_interface=there.interface))
        if there.aws_tgw_attachment:
            return StepResult(hops, flow, next=AwsAt(kind="tgw_attachment", resource_id=there.aws_tgw_attachment,
                                                     account=there.aws_account, region=there.aws_region))
    return StepResult([h], flow, outcome=Outcome.EXITED, reason="egresses Prisma Access to the internet")
