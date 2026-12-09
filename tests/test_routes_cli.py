import json

from click.testing import CliRunner

from norn import cli


def run(*args):
    return CliRunner().invoke(cli.cli, cli.hoist_global_options(list(args)))


def test_build_writes_a_private_page_and_json(route_fixtures, tmp_path):
    out = tmp_path / "page.html"
    res = run("routes", "build", str(route_fixtures), "--out-file", str(out), "--json", str(tmp_path / "s.json"),
              "-o", "json")
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["OutFile"] == str(out.resolve()) and data["Tables"] > 0
    assert oct(out.stat().st_mode & 0o777) == "0o600" and oct((tmp_path / "s.json").stat().st_mode & 0o777) == "0o600"


def test_build_needs_html_and_captures(route_fixtures, tmp_path):
    assert run("routes", "build", str(route_fixtures), "--out-file", str(tmp_path / "x.txt")).exit_code == 2
    assert run("routes", "build").exit_code == 2
    (tmp_path / "notes.txt").write_text("hello")
    res = run("routes", "build", str(tmp_path / "notes.txt"), "--out-file", str(tmp_path / "x.html"))
    assert res.exit_code != 0 and "no routing tables" in str(res.exception or res.output)


def test_lookup_every_table(route_fixtures):
    res = run("routes", "lookup", "10.1.1.9", str(route_fixtures), "-o", "json")
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert any(r["Prefix"] == "10.1.0.0/16" and r["Protocol"] == "local" for r in data["Rows"])
    table = run("routes", "lookup", "10.1.1.9", str(route_fixtures))
    assert table.exit_code == 0 and "10.1.0.0/16" in table.output


def test_lookup_a_prefix(route_fixtures):
    data = json.loads(run("routes", "lookup", "10.1.0.0/16", str(route_fixtures), "-o", "json").output)
    assert data["Kind"] == "prefix" and {r["Relation"] for r in data["Rows"]} >= {"exact"}
    assert run("routes", "lookup", "10.1.0.0/16", str(route_fixtures), "--from", "tgw-rtb-1").exit_code == 2
    assert run("routes", "lookup", "not-an-ip", str(route_fixtures)).exit_code == 2


def test_walk_ends_with_the_trace_command(route_fixtures):
    res = run("routes", "lookup", "10.1.2.20", str(route_fixtures), "--from", "tgw-rtb-1")
    assert res.exit_code == 0, res.output
    assert "norn trace run -s SOURCE -d 10.1.2.20 -p PORT" in res.output
    assert "does not evaluate ACLs" in res.output
    # a blackhole is an answer, not an error: exit 0 (trace exit codes are for traces)
    data = json.loads(run("routes", "lookup", "192.168.4.4", str(route_fixtures), "--from", "a-private-rt",
                          "-o", "json").output)
    assert data["Paths"] and data["Paths"][0]["Outcome"] == "blackhole"
    assert run("routes", "lookup", "10.1.2.20", str(route_fixtures), "--from", "no-such-table").exit_code == 2


def test_text_output_has_one_record_per_line(route_fixtures):
    res = run("routes", "lookup", "10.1.2.20", str(route_fixtures), "--from", "tgw-rtb-1", "-o", "text")
    lines = [line.split() for line in res.output.splitlines()]
    assert lines[0][:3] == ["PATH", "1", "local"] and lines[1][0] == "STEP"
    assert lines[-1][:4] == ["ASK", "norn", "trace", "run"]
