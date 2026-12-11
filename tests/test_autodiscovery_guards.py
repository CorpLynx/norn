"""The read-only additions for auto-discovery (docs/autodiscovery-spec.md 13.1/13.2, D29, G1-G11): exact commands and
calls, the separate Organizations guard, the IAM files kept in step, and keep-lists that cut every secret."""

import json
from pathlib import Path
from types import SimpleNamespace as NS

import boto3
import pytest

from norn.discovery.observe import aws as oaws
from norn.errors import ReadOnlyViolation
from norn.readonly import (
    _AWS_ALLOWED,
    _AWS_ORG_ALLOWED,
    AWS_IAM_PREFIX,
    _aws_before_call,
    _aws_before_call_org,
    check_aws_org_operation,
    check_cisco_command,
    check_cisco_discovery_command,
    install_aws_guard,
    install_aws_org_guard,
)

ROOT = Path(__file__).parents[1]
SECRET = "s3cr3t-bgp-md5"
NEW_CISCO = ("show cdp neighbors detail", "show lldp neighbors detail", "show inventory", "show standby brief",
             "show vrrp brief")


@pytest.mark.parametrize("cmd", NEW_CISCO)
def test_new_cisco_commands_are_discovery_only(cmd):
    assert check_cisco_discovery_command(cmd) == cmd
    with pytest.raises(ReadOnlyViolation):
        check_cisco_command(cmd)  # never on the trace or console allowlist


@pytest.mark.parametrize("cmd", [
    "show cdp neighbors", "show cdp neighbors detail | include Password", "show cdp neighbors  detail",
    "show lldp neighbors detail\nreload", "show inventory raw", "show standby", "show standby all",
    "show vrrp brief all", "clear cdp table", "show cdp entry *",
])
def test_cisco_discovery_variants_are_refused(cmd):
    with pytest.raises(ReadOnlyViolation):
        check_cisco_discovery_command(cmd)


def test_new_aws_calls_are_on_the_readonly_allowlist():
    assert {("ec2", "DescribeRegions"), ("directconnect", "DescribeVirtualInterfaces"),
            ("directconnect", "DescribeDirectConnectGateways"),
            ("directconnect", "DescribeDirectConnectGatewayAttachments")} <= _AWS_ALLOWED
    assert not any(s == "directconnect" and not o.startswith("Describe") for s, o in _AWS_ALLOWED)


def test_organizations_only_through_the_org_guard():
    assert not any(s == "organizations" for s, _ in _AWS_ALLOWED)
    assert _AWS_ORG_ALLOWED == {("organizations", "ListAccounts"), ("organizations", "DescribeOrganization")}
    check_aws_org_operation("organizations", "ListAccounts")
    for service, op in (("ec2", "DescribeVpcs"), ("sts", "AssumeRole"), ("organizations", "ListRoots"),
                        ("organizations", "CreateAccount"), ("organizations", "ListPoliciesForTarget")):
        with pytest.raises(ReadOnlyViolation):
            check_aws_org_operation(service, op)
    _aws_before_call_org(model=NS(name="DescribeOrganization", service_model=NS(service_name="organizations")))
    with pytest.raises(ReadOnlyViolation):
        _aws_before_call_org(model=NS(name="DescribeVpcs", service_model=NS(service_name="ec2")))
    with pytest.raises(ReadOnlyViolation):
        _aws_before_call(model=NS(name="ListAccounts", service_model=NS(service_name="organizations")))


def _session():
    return boto3.Session(aws_access_key_id="AKIAEXAMPLE", aws_secret_access_key="x", region_name="us-east-1")


def test_botocore_guards_refuse_before_sending():
    org = install_aws_org_guard(_session())
    with pytest.raises(ReadOnlyViolation):
        org.client("ec2").describe_vpcs()
    with pytest.raises(ReadOnlyViolation):
        org.client("organizations").list_roots()
    ro = install_aws_guard(_session())
    with pytest.raises(ReadOnlyViolation):
        ro.client("organizations").list_accounts()
    with pytest.raises(ReadOnlyViolation):
        ro.client("directconnect").describe_connections()


def _actions(path):
    return {a for st in json.loads(path.read_text())["Statement"] for a in st["Action"]}


def test_iam_files_match_the_allowlists():
    want = {f"{AWS_IAM_PREFIX.get(s, s)}:{o}" for s, o in _AWS_ALLOWED if s != "sts"}
    for p in (ROOT / "iam" / "norn-readonly-policy.json", ROOT / "src" / "norn" / "data" / "norn-readonly-policy.json"):
        assert _actions(p) == want
    org = {f"{s}:{o}" for s, o in _AWS_ORG_ALLOWED}
    repo, packaged = ROOT / "iam" / "norn-org-reader-policy.json", ROOT / "src/norn/data/norn-org-reader-policy.json"
    assert repo.read_text() == packaged.read_text()
    assert _actions(repo) == org
    assert not (_actions(ROOT / "iam" / "norn-readonly-policy.json") & org)


VIF_RESP = {"virtualInterfaces": [{
    "virtualInterfaceId": "dxvif-ffabc123", "virtualInterfaceType": "transit", "virtualInterfaceState": "available",
    "ownerAccount": "111111111111", "vlan": 101, "asn": 65010, "amazonSideAsn": 64512, "authKey": SECRET,
    "amazonAddress": "169.254.10.1/30", "customerAddress": "169.254.10.2/30", "directConnectGatewayId": "dxgw-1",
    "customerRouterConfig": f"neighbor 169.254.10.1 password {SECRET}", "tags": [{"key": "k", "value": SECRET}],
    "bgpPeers": [{"bgpPeerId": "dxpeer-1", "asn": 65010, "authKey": SECRET, "amazonAddress": "169.254.10.1/30",
                  "customerAddress": "169.254.10.2/30", "bgpStatus": "up", "bgpPeerState": "available"}],
}]}


def test_direct_connect_keep_list_cuts_bgp_keys():
    kept = oaws.keep_fields("directconnect", "DescribeVirtualInterfaces", VIF_RESP)
    assert SECRET not in json.dumps(kept)
    vif = kept["virtualInterfaces"][0]
    assert vif["customerAddress"] == "169.254.10.2/30" and vif["directConnectGatewayId"] == "dxgw-1"
    assert "authKey" not in vif and "customerRouterConfig" not in vif and "tags" not in vif
    assert vif["bgpPeers"] == [{"bgpPeerId": "dxpeer-1", "asn": 65010, "amazonAddress": "169.254.10.1/30",
                                "customerAddress": "169.254.10.2/30", "bgpStatus": "up", "bgpPeerState": "available"}]
    weird = {"virtualInterfaces": [{"virtualInterfaceId": {"x": SECRET}, "bgpPeers": {"authKey": SECRET}}]}
    assert SECRET not in json.dumps(oaws.keep_fields("directconnect", "DescribeVirtualInterfaces", weird))


def test_organizations_keep_list_cuts_email_addresses():
    accounts = {"Accounts": [{"Id": "111111111111", "Name": "net", "Email": "owner@example.com", "Status": "ACTIVE",
                              "Arn": "arn:aws:organizations::1:account/o-1/111111111111"}], "NextToken": "t"}
    kept = oaws.keep_fields("organizations", "ListAccounts", accounts)
    assert kept == {"Accounts": [{"Id": "111111111111", "Name": "net", "Status": "ACTIVE"}], "NextToken": "t"}
    org = {"Organization": {"Id": "o-1", "MasterAccountId": "999999999999", "MasterAccountEmail": "root@example.com",
                            "FeatureSet": "ALL", "AvailablePolicyTypes": []}}
    assert oaws.keep_fields("organizations", "DescribeOrganization", org) == {
        "Organization": {"Id": "o-1", "MasterAccountId": "999999999999", "FeatureSet": "ALL"}}


def test_aws_env_cuts_secrets_before_cache_evidence_and_audit(tmp_path, monkeypatch):
    from norn.drivers.aws import AwsEnv

    log = tmp_path / "audit.log"
    monkeypatch.setenv("NORN_AUDIT_LOG", str(log))

    class Backend:
        def call(self, account_id, region, op, params):
            assert op == "describe_virtual_interfaces"
            return json.loads(json.dumps(VIF_RESP))

    class Inv:
        def account(self, _):
            return None

    monkeypatch.setattr(AwsEnv, "backend_override", staticmethod(lambda env: Backend()))
    env = AwsEnv(Inv())
    got = env.call("111111111111", "us-east-1", "describe_virtual_interfaces", service="directconnect")
    assert SECRET not in json.dumps(got)
    assert SECRET not in json.dumps(env._cache, default=str)
    assert SECRET not in json.dumps([e.__dict__ if hasattr(e, "__dict__") else e for e in env.evidence], default=str)
    assert not log.exists() or SECRET not in log.read_text()
