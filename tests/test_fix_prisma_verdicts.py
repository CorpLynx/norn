"""Prisma Access verdict fixes: bad SCM answers are never "no rules", application-default is uncertain,
non-public destinations without a service-connection route are not internet traffic, and small robustness cases."""
import pytest

from norn.demo import install
from norn.drivers import prisma
from norn.drivers.prisma import Resolver, ScmClient, evaluate_rules
from norn.engine import Tracer
from norn.errors import DeviceError
from norn.inventory import PrismaServiceConnection
from norn.models import Flow, Outcome

MU = "100.64.1.5"


@pytest.fixture
def inv(monkeypatch):
    i = install()
    monkeypatch.setattr(ScmClient, "transport_override", ScmClient.transport_override)  # restored afterwards
    return i


def _wrap(monkeypatch, fn):
    orig = ScmClient.transport_override
    monkeypatch.setattr(ScmClient, "transport_override", lambda ep, q: fn(orig, ep, q))


def _trace(inv, dst="10.20.1.50", port=443, **kw):
    return Tracer(inv).trace(Flow(src=MU, dst=dst, protocol="tcp", dst_port=port, **kw))


def _prisma_hops(r):
    return [h for h in r.hops if h.domain == "prisma"]


# ---- 1. bad / empty rule data -------------------------------------------------------------
@pytest.mark.parametrize("body", [{}, {"data": None}, {"_errors": [{"message": "boom"}]}, {"data": "x"}])
def test_response_without_data_list_is_not_no_rules(inv, monkeypatch, body):
    _wrap(monkeypatch, lambda orig, ep, q: body if "security-rules" in ep else orig(ep, q))
    r = _trace(inv)
    assert r.outcome != Outcome.BLOCKED
    assert r.outcome == Outcome.INCOMPLETE


def test_get_all_raises_on_missing_data(inv, monkeypatch):
    _wrap(monkeypatch, lambda orig, ep, q: {"_errors": []})
    with pytest.raises(DeviceError, match="no 'data' list"):
        ScmClient(inv.prisma).get_all("/config/security/v1/security-rules", {"folder": "Mobile Users"})


def test_empty_rulebase_is_incomplete(inv, monkeypatch):
    _wrap(monkeypatch, lambda orig, ep, q: {"data": [], "total": 0} if "security-rules" in ep else orig(ep, q))
    r = _trace(inv)
    assert r.outcome == Outcome.INCOMPLETE
    assert "no security rules" in r.reason and "Mobile Users" in r.reason


def test_pagination_follows_total_when_server_clamps_limit(inv, monkeypatch):
    items = [{"name": f"o{i}"} for i in range(7)]
    seen = []

    def fake(orig, ep, q):
        seen.append(q["offset"])
        return {"data": items[q["offset"]:q["offset"] + 3], "total": 7}  # clamps 500 to 3

    _wrap(monkeypatch, fake)
    got = ScmClient(inv.prisma).get_all("/config/objects/v1/addresses", {"folder": "x"})
    assert [g["name"] for g in got] == [i["name"] for i in items]
    assert seen == [0, 3, 6]


def test_pagination_page_cap(inv, monkeypatch):
    _wrap(monkeypatch, lambda orig, ep, q: {"data": [{"name": "a"}], "total": 10**9})
    with pytest.raises(DeviceError, match="pages"):
        ScmClient(inv.prisma).get_all("/config/objects/v1/addresses", {"folder": "x"})


# ---- 2. application-default ---------------------------------------------------------------
def _ev(inv, rules, flow):
    return evaluate_rules(rules, Resolver(ScmClient(inv.prisma), "Mobile Users"), flow, "trust", "trust")


def test_application_default_with_app_any_is_uncertain(inv):
    rule = {"name": "r", "from": ["trust"], "to": ["trust"], "application": ["any"],
            "service": ["application-default"], "action": "allow"}
    res = _ev(inv, [rule], Flow(src=MU, dst="10.1.1.1", protocol="tcp", dst_port=12345))
    assert res.rule is None and any("service" in u for u in res.uncertain)


def test_application_default_with_listed_application_is_uncertain(inv):
    rule = {"name": "r", "from": ["trust"], "to": ["trust"], "application": ["ssh"],
            "service": ["application-default"], "action": "deny"}
    res = _ev(inv, [rule], Flow(src=MU, dst="10.1.1.1", protocol="tcp", dst_port=22, application="ssh"))
    assert res.rule is None and any("service" in u for u in res.uncertain)


# ---- 3. destinations without a service-connection route ------------------------------------
def test_private_destination_outside_sc_routes_is_incomplete(inv):
    r = _trace(inv, dst="192.168.50.5")
    assert r.outcome == Outcome.INCOMPLETE
    assert "no service-connection route" in r.reason
    assert "internet" not in r.reason


def test_global_destination_still_evaluated_as_internet(inv):
    r = _trace(inv, dst="93.184.216.34", application="web-browsing")
    assert r.outcome == Outcome.EXITED
    assert "internet" in r.reason


# ---- 4. small fixes ------------------------------------------------------------------------
def test_ipv6_range_object_does_not_crash(inv, monkeypatch):
    assert prisma._literal_match("10.1.1.1", "2001:db8::1-2001:db8::9") is False
    assert prisma._literal_match("10.1.1.1", "2001:db8::/32") is False
    _wrap(monkeypatch, lambda orig, ep, q: (
        {"data": [{"name": "v6", "ip_range": "2001:db8::1-2001:db8::9"}], "total": 1} if ep.endswith("/addresses")
        else orig(ep, q)))
    rule = {"name": "r", "from": ["trust"], "to": ["trust"], "source": ["v6"], "action": "allow"}
    res = _ev(inv, [rule], Flow(src=MU, dst="10.1.1.1", protocol="tcp", dst_port=443))
    assert res.rule is None and not res.uncertain


def test_source_port_service_restriction(inv, monkeypatch):
    svc = {"name": "sp", "protocol": {"tcp": {"port": "443", "source_port": "1000-2000"}}}
    _wrap(monkeypatch, lambda orig, ep, q: (
        {"data": [svc], "total": 1} if ep.endswith("/services") else orig(ep, q)))
    rule = {"name": "r", "from": ["trust"], "to": ["trust"], "service": ["sp"], "action": "allow"}
    base = dict(src=MU, dst="10.1.1.1", protocol="tcp", dst_port=443)
    assert _ev(inv, [rule], Flow(**base, src_port=1500)).rule == "r"
    assert _ev(inv, [rule], Flow(**base, src_port=5000)).rule is None
    res = _ev(inv, [rule], Flow(**base))  # source port unknown: uncertain, not a match
    assert res.rule is None and res.uncertain


def test_tied_service_connections_are_incomplete(inv, monkeypatch):
    scs = list(inv.prisma.service_connections) + [PrismaServiceConnection(name="SC-Other", routes=["10.0.0.0/8"])]
    monkeypatch.setattr(inv.prisma, "service_connections", scs)
    r = _trace(inv)
    assert r.outcome == Outcome.INCOMPLETE
    assert "SC-US-East" in r.reason and "SC-Other" in r.reason


def test_token_bad_body_raises_device_error(monkeypatch):
    for k in ("NORN_SCM_CLIENT_ID", "NORN_SCM_CLIENT_SECRET", "NORN_SCM_TSG_ID"):
        monkeypatch.setenv(k, "x")

    class Resp:
        status_code = 200
        def __init__(self, js): self._js = js
        def json(self):
            if isinstance(self._js, Exception):
                raise self._js
            return self._js

    for js in (ValueError("not json"), {"nope": 1}, [1], {"access_token": None}):
        monkeypatch.setattr(prisma.requests, "post", lambda *a, _js=js, **k: Resp(_js))
        with pytest.raises(DeviceError, match="token response"):
            ScmClient()._get_token()
