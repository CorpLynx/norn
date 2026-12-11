"""norn.aws_read: one reader for the AWS map and `norn routes` (D22, D25)."""

import pytest

from norn import aws_read


class FakeEnv:
    def __init__(self, answers, fail=()):
        self.answers, self.fail, self.ops = answers, set(fail), []

    def call(self, acct, region, op, service="ec2", **params):
        self.ops.append(op)
        if op in self.fail:
            raise RuntimeError(f"AccessDenied on {op} second line")
        return self.answers.get(op, {})


def test_core_is_always_read_and_parts_add_to_it():
    env = FakeEnv({})
    aws_read.read(env, "1", "us-east-1")
    core = [op for part, _, op in aws_read.CALLS if part == "core"]
    assert env.ops == core
    env = FakeEnv({})
    aws_read.read(env, "1", "us-east-1", ("vpn", "peering"))
    assert {"describe_vpn_connections", "describe_vpc_peering_connections"} <= set(env.ops)
    assert "describe_security_groups" not in env.ops and "describe_instances" not in env.ops
    with pytest.raises(ValueError):
        aws_read.read(FakeEnv({}), "1", "us-east-1", ("everything",))


def test_instances_keep_only_id_state_and_name():
    env = FakeEnv({"describe_instances": {"Reservations": [{"Instances": [{
        "InstanceId": "i-1", "State": {"Name": "running", "Code": 16}, "KeyName": "secret-key", "UserData": "x",
        "IamInstanceProfile": {"Arn": "arn"}, "Tags": [{"Key": "Name", "Value": "web-1"}, {"Key": "Owner", "Value": "bob"}],
    }]}]}})
    r = aws_read.read(env, "1", "us-east-1", ("instances",))
    assert r.data["Instances"] == [{"InstanceId": "i-1", "State": {"Name": "running"},
                                    "Tags": [{"Key": "Name", "Value": "web-1"}]}]


def test_a_failed_read_is_recorded_not_silent():
    r = aws_read.read(FakeEnv({}, fail={"describe_route_tables"}), "1", "us-east-1")
    assert r.data["RouteTables"] == [] and r.failed("describe_route_tables")
    label, why = r.errors[0]
    assert label == "ec2:DescribeRouteTables" and " " not in why and "AccessDenied" in why


def test_map_and_routes_share_the_reader(monkeypatch, tmp_path):
    from norn.demo import install
    from norn.routes.collect import collect
    from norn.web.aws_map import build_aws_map

    seen = []
    real = aws_read.read

    def spy(env, acct, region, parts=()):
        seen.append((acct, region))
        return real(env, acct, region, parts)

    monkeypatch.setattr(aws_read, "read", spy)
    results = collect(None, tmp_path, demo=True, platforms=["aws"], log=lambda _m: None)
    assert results and not [r for r in results if r.error]
    by_routes = list(seen)
    build_aws_map(install(), progress=None)
    assert by_routes and sorted(seen[len(by_routes):]) == sorted(by_routes)
