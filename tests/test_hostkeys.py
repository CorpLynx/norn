"""discovery/hostkeys.py (AD4): the pinned-key store, the key-exchange-only probe, and that a mismatching key is rejected
by the same paramiko/Netmiko configuration the discovery login uses (before any credential is sent). Only 127.0.0.1."""

import base64
import hashlib
import os
import socket
import stat
import threading

import paramiko
import pytest
from click.testing import CliRunner

from norn.discovery import hostkeys
from norn.errors import DeviceError


@pytest.fixture(autouse=True)
def estate(tmp_path, monkeypatch):
    monkeypatch.setenv("NORN_ESTATE", str(tmp_path / "state" / "estate.json"))
    monkeypatch.setattr(hostkeys, "probe_override", None)
    return tmp_path / "state"


def _key(n: int) -> tuple[str, str]:
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + hashlib.sha256(bytes([n])).digest()
    return "ssh-ed25519", base64.b64encode(blob).decode()


def _audit() -> str:
    p = os.environ["NORN_AUDIT_LOG"]
    return open(p).read() if os.path.exists(p) else ""


def test_pin_get_list_forget_and_audit(estate):
    t, k = _key(1)
    pinned = hostkeys.pin("10.255.0.1", t, k)
    path = estate / "known_hosts"
    assert hostkeys.pinned_path() == path
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_text() == f"10.255.0.1 {t} {k}\n"  # OpenSSH known_hosts format
    assert pinned.fingerprint.startswith("SHA256:") and hostkeys.get("10.255.0.1") == pinned
    assert hostkeys.get("10.255.0.2") is None
    assert [p.address for p in hostkeys.list_pinned()] == ["10.255.0.1"]
    t2, k2 = _key(2)
    hostkeys.pin("10.255.0.1", t2, k2)  # replaces, never duplicates
    assert path.read_text().count("10.255.0.1") == 1
    assert hostkeys.forget("10.255.0.1") is True and hostkeys.forget("10.255.0.1") is False
    assert hostkeys.get("10.255.0.1") is None
    log = _audit()
    assert "hostkey.pin" in log and "hostkey.forget" in log and k not in log  # fingerprints, never key material


def test_other_port_uses_bracketed_name(estate):
    t, k = _key(3)
    hostkeys.pin("10.255.0.1", t, k, port=2222)
    assert (estate / "known_hosts").read_text().startswith("[10.255.0.1]:2222 ")
    assert hostkeys.get("10.255.0.1") is None and hostkeys.get("10.255.0.1", 2222) is not None


def test_never_follows_a_symlink(estate, tmp_path):
    estate.mkdir(parents=True)
    target = tmp_path / "elsewhere"
    target.write_text("untouched\n")
    (estate / "known_hosts").symlink_to(target)
    t, k = _key(1)
    with pytest.raises(DeviceError):
        hostkeys.get("10.255.0.1")  # a symlinked file is not "nothing pinned"
    with pytest.raises(DeviceError):
        hostkeys.pin("10.255.0.1", t, k)
    assert target.read_text() == "untouched\n"
    link_dir = tmp_path / "linkdir"
    link_dir.symlink_to(tmp_path)
    with pytest.raises(DeviceError):
        hostkeys.write_private(link_dir / "known_hosts", "x")


def test_bad_inputs(estate):
    with pytest.raises(DeviceError):
        hostkeys.pin("10.255.0.1", "ssh-ed25519", "not base64!!")
    with pytest.raises(DeviceError):
        hostkeys.pin("10.255.0.1", "bad type", _key(1)[1])
    with pytest.raises(ValueError):
        hostkeys.pin("not-an-ip", *_key(1))


def test_check_new_match_changed(estate):
    t, k = _key(1)
    calls = []
    current = {"key": (t, k)}

    def fake(addr, port):
        calls.append(addr)
        kt, kk = current["key"]
        return kt, kk, hostkeys.fingerprint(kk)

    hostkeys.probe_override = fake
    first = hostkeys.check("10.255.0.1")
    assert first.state == "new" and hostkeys.get("10.255.0.1").key == k
    assert hostkeys.check("10.255.0.1").state == "match"
    current["key"] = _key(9)
    changed = hostkeys.check("10.255.0.1")
    assert changed.state == "changed" and changed.key == _key(9)[1] and changed.pinned.key == k
    assert hostkeys.get("10.255.0.1").key == k  # the pin is never replaced by a check
    assert "hostkey.changed" in _audit() and "refused" in _audit()


# ---- a real paramiko server on loopback ----------------------------------------------------------------------------

class _Server(paramiko.ServerInterface):
    def __init__(self):
        self.auth_attempts = 0

    def check_auth_password(self, username, password):
        self.auth_attempts += 1
        return paramiko.AUTH_FAILED

    def check_auth_none(self, username):
        self.auth_attempts += 1
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"


@pytest.fixture
def ssh_server():
    host_key = paramiko.RSAKey.generate(2048)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    server = _Server()
    stop = threading.Event()

    def serve():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except OSError:
                continue
            t = paramiko.Transport(conn)
            t.add_server_key(host_key)
            try:
                t.start_server(server=server)
                t.join(2)
            except Exception:  # noqa: BLE001, S110
                pass
            finally:
                t.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield sock.getsockname()[1], host_key, server
    stop.set()
    sock.close()
    thread.join(2)


def test_real_probe_reads_the_key_and_never_authenticates(ssh_server):
    port, host_key, server = ssh_server
    key_type, key, fp = hostkeys.probe("127.0.0.1", port, timeout=5)
    assert (key_type, key) == ("ssh-rsa", host_key.get_base64())
    assert fp == "SHA256:" + base64.b64encode(hashlib.sha256(host_key.asbytes()).digest()).decode().rstrip("=")
    assert server.auth_attempts == 0


def test_probe_failure_is_a_device_error():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens
    with pytest.raises(DeviceError):
        hostkeys.probe("127.0.0.1", port, timeout=1)


def _netmiko_client(path):
    """The paramiko client Netmiko builds for the options discovery passes (`hostkeys.client_params`)."""
    from netmiko.base_connection import BaseConnection

    params = hostkeys.client_params(path)
    assert params["ssh_strict"] is True  # strict means RejectPolicy in Netmiko; never AutoAddPolicy
    bc = BaseConnection.__new__(BaseConnection)
    bc.system_host_keys, bc.alt_host_keys, bc.alt_key_file = params["system_host_keys"], params["alt_host_keys"], params["alt_key_file"]
    bc.key_policy = paramiko.RejectPolicy()
    client = bc._build_ssh_client()
    assert not isinstance(client._policy, paramiko.AutoAddPolicy)
    return client


def _connect(client, port):
    client.connect("127.0.0.1", port=port, username="norn", password="SECRET-NEVER-SENT", allow_agent=False,
                   look_for_keys=False, timeout=5, banner_timeout=5, auth_timeout=5)


def test_a_mismatching_pinned_key_is_rejected_before_authentication(ssh_server, tmp_path):
    port, host_key, server = ssh_server
    wrong = paramiko.RSAKey.generate(2048)
    pinned = tmp_path / "known_hosts"
    pinned.write_text(f"[127.0.0.1]:{port} ssh-rsa {wrong.get_base64()}\n")
    client = _netmiko_client(pinned)
    with pytest.raises(paramiko.BadHostKeyException):
        _connect(client, port)
    assert server.auth_attempts == 0  # the password was never offered


def test_an_unknown_host_is_rejected_not_added(ssh_server, tmp_path):
    port, _hk, server = ssh_server
    pinned = tmp_path / "known_hosts"
    pinned.write_text("")
    client = _netmiko_client(pinned)
    with pytest.raises(paramiko.SSHException):
        _connect(client, port)
    assert server.auth_attempts == 0 and pinned.read_text() == ""


def test_the_matching_pinned_key_is_accepted_and_authentication_proceeds(ssh_server, tmp_path):
    port, host_key, server = ssh_server
    pinned = tmp_path / "known_hosts"
    pinned.write_text(f"[127.0.0.1]:{port} ssh-rsa {host_key.get_base64()}\n")
    client = _netmiko_client(pinned)
    with pytest.raises(paramiko.AuthenticationException):  # the server refuses the password: the key check passed
        _connect(client, port)
    assert server.auth_attempts >= 1


def test_cli_hostkeys_list_and_forget(estate, monkeypatch):
    from norn.cli import cli

    t, k = _key(1)
    hostkeys.pin("10.255.0.1", t, k)
    r = CliRunner().invoke(cli, ["-o", "json", "discover", "hostkeys", "list"])
    assert r.exit_code == 0, r.output
    assert "10.255.0.1" in r.output and "SHA256:" in r.output and k not in r.output
    r = CliRunner().invoke(cli, ["discover", "hostkeys", "forget", "10.255.0.1"], input="n\n")
    assert r.exit_code != 0 and hostkeys.get("10.255.0.1") is not None  # asked first; declined
    r = CliRunner().invoke(cli, ["discover", "hostkeys", "forget", "10.255.0.1", "--yes"])
    assert r.exit_code == 0, r.output
    assert hostkeys.get("10.255.0.1") is None
    r = CliRunner().invoke(cli, ["discover", "hostkeys", "forget", "not-an-ip", "--yes"])
    assert r.exit_code != 0
