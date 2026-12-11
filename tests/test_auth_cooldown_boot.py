"""A host that booted less than AUTH_COOLDOWN seconds ago must still log in (time.monotonic() counts from boot)."""

import sys
import types
from types import SimpleNamespace

import pytest

from norn.demo import install
from norn.drivers import cisco_iosxe
from norn.drivers.cisco_iosxe import CiscoClient
from norn.errors import DeviceError


def _clock(monkeypatch, t):
    """Replace only cisco_iosxe's view of the clock (patching time.monotonic itself would stall pytest)."""
    monkeypatch.setattr(cisco_iosxe, "time", SimpleNamespace(monotonic=lambda: t))


@pytest.fixture
def fake_netmiko(monkeypatch):
    dev = install().devices["core-rtr1"]  # first: it sets connection_override, which is patched below
    calls = []

    class AuthErr(Exception):
        pass

    def handler(**kw):
        calls.append(kw)
        raise AuthErr()

    nm, exc = types.ModuleType("netmiko"), types.ModuleType("netmiko.exceptions")
    nm.ConnectHandler = handler
    exc.NetmikoAuthenticationException = AuthErr
    exc.NetmikoTimeoutException = TimeoutError
    monkeypatch.setitem(sys.modules, "netmiko", nm)
    monkeypatch.setitem(sys.modules, "netmiko.exceptions", exc)
    monkeypatch.setattr(CiscoClient, "connection_override", None)
    monkeypatch.setattr(CiscoClient, "_auth_failed", {})
    monkeypatch.setenv("U", "u")
    monkeypatch.setenv("P", "p")
    monkeypatch.setattr(dev, "username_env", "U")
    monkeypatch.setattr(dev, "password_env", "P")
    monkeypatch.setattr(dev, "secret_env", None)
    return dev, calls


def test_first_login_is_tried_right_after_boot(fake_netmiko, monkeypatch):
    dev, calls = fake_netmiko
    _clock(monkeypatch, 12.0)  # host up for 12 s
    with pytest.raises(DeviceError, match="SSH failed"):
        CiscoClient(dev).show("show version")
    assert len(calls) == 1


def test_cooldown_still_applies_after_a_failure_right_after_boot(fake_netmiko, monkeypatch):
    dev, calls = fake_netmiko
    _clock(monkeypatch, 12.0)
    with pytest.raises(DeviceError, match="SSH failed"):
        CiscoClient(dev).show("show version")
    with pytest.raises(DeviceError, match="cooldown"):
        CiscoClient(dev).show("show version")
    _clock(monkeypatch, 12.0 + cisco_iosxe.AUTH_COOLDOWN + 1)
    with pytest.raises(DeviceError, match="SSH failed"):
        CiscoClient(dev).show("show version")
    assert len(calls) == 2
