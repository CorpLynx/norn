import json
import stat

import pytest


def test_demo_collection_writes_private_captures(demo_captures):
    files = sorted(p.name for p in demo_captures.iterdir() if not p.name.endswith(".log"))
    assert "core-rtr1.iosxe.txt" in files and "fw-dc1.panos.xml" in files and "network-us-east-1.aws.json" in files
    for name in files:
        assert stat.S_IMODE((demo_captures / name).stat().st_mode) == 0o600, name
    manifest = json.loads((demo_captures / "manifest.routes.json").read_text())
    assert all(not r["error"] for r in manifest["results"])
    # Panorama and HA context is information, not a warning
    fw = next(r for r in manifest["results"] if r["target"] == "fw-dc1")
    assert any("HA" in i for i in fw["info"]) and not fw["notes"]


def test_aws_capture_has_no_vpn_secrets(demo_captures):
    text = (demo_captures / "network-us-east-1.aws.json").read_text()
    assert "PreSharedKey" not in text and "CustomerGatewayConfiguration" not in text


def test_requests_go_through_norns_guards(demo_captures, monkeypatch):
    from norn.errors import ReadOnlyViolation
    from norn.readonly import check_cisco_command, check_panos_request

    from norn.routes import collect as c

    for cmd in ("show version", "show vrf", "show ip route", "show ip route vrf CUST-A"):
        check_cisco_command(cmd)
    for cmd in (c.PANOS_INFO, c.PANOS_IFACES, c.PANOS_LEGACY, c.PANOS_ADVANCED):
        check_panos_request({"type": "op", "cmd": cmd})
    with pytest.raises(ReadOnlyViolation):
        check_cisco_command("show ip route vrf *")  # why routes collect asks VRF by VRF


def test_collection_is_audited_as_routes(tmp_path, monkeypatch):
    log = tmp_path / "audit.log"
    monkeypatch.setenv("NORN_AUDIT_LOG", str(log))
    from norn.routes.collect import collect

    results = collect(None, tmp_path / "out", demo=True, platforms=["iosxe"], log=lambda _m: None)
    assert [r.target for r in results] == ["core-rtr1"] and not results[0].error
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert records and all(r.get("mode") == "routes" for r in records)
    assert {r.get("request") or r.get("command") for r in records} >= {"show ip route"}
