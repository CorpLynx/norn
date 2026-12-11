"""D26: the base session may make the web-identity exchange (EKS IRSA); per-account sessions never may."""

import json
from types import SimpleNamespace as NS

import boto3
import pytest

from norn.drivers import aws
from norn.errors import ReadOnlyViolation
from norn.inventory import load_inventory
from norn.readonly import install_aws_base_guard, install_aws_guard


def _model(service, op):
    return NS(name=op, service_model=NS(service_name=service))


def _session():
    return boto3.Session(aws_access_key_id="x", aws_secret_access_key="y", region_name="us-east-1")


def _before(session, service, op):
    """Emit what botocore emits before sending, with the real operation model (no network)."""
    model = session.client(service).meta.service_model.operation_model(op)
    session.events.emit(f"before-call.{service}.{op}", model=model, params={}, request_signer=None, context={})


def test_base_session_allows_the_web_identity_exchange_and_nothing_else_new():
    base = install_aws_base_guard(_session())
    _before(base, "sts", "AssumeRoleWithWebIdentity")
    _before(base, "ec2", "DescribeVpcs")
    for service, op in (("sts", "GetCallerIdentity"), ("sts", "AssumeRoleWithSAML"), ("ec2", "CreateVpc"),
                        ("iam", "ListRoles")):
        with pytest.raises(ReadOnlyViolation):
            _before(base, service, op)


def test_account_sessions_refuse_it():
    with pytest.raises(ReadOnlyViolation):
        _before(install_aws_guard(_session()), "sts", "AssumeRoleWithWebIdentity")


def test_the_exchange_is_audited_without_the_token(tmp_path, monkeypatch):
    log = tmp_path / "audit.log"
    monkeypatch.setenv("NORN_AUDIT_LOG", str(log))
    base = install_aws_base_guard(_session())
    base.events.emit("after-call.sts.AssumeRoleWithWebIdentity", http_response=NS(status_code=200), parsed={},
                     model=_model("sts", "AssumeRoleWithWebIdentity"), context={})
    base.events.emit("after-call-error.sts.AssumeRoleWithWebIdentity", exception=OSError("down"), context={})
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert [(r["device"], r["request"], r["status"]) for r in records] == [
        ("base", "sts.AssumeRoleWithWebIdentity", "ok"), ("base", "sts.AssumeRoleWithWebIdentity", "error")]


def test_awsenv_keeps_the_base_guard_when_an_account_uses_the_base_identity(tmp_path, monkeypatch):
    """An account with no role_arn or profile reads with the base session itself; the strict guard must not be
    added to it, or the web-identity exchange that resolves its credentials would be refused."""
    inv = tmp_path / "inventory.yaml"
    inv.write_text("aws:\n  regions: [us-east-1]\n  accounts:\n    - name: hub\n      account_id: '999999999999'\n")
    for k in ("AWS_PROFILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")  # _before names no region; CI has no AWS config to supply one
    monkeypatch.setattr(aws.AwsEnv, "backend_override", None)
    env = aws.AwsEnv(load_inventory(str(inv)))
    sess = env.session("999999999999")
    assert sess is env.base
    _before(sess, "sts", "AssumeRoleWithWebIdentity")
    with pytest.raises(ReadOnlyViolation):
        _before(sess, "ec2", "CreateVpc")
