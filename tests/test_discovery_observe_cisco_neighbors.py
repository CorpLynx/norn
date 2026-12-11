"""discovery/observe/cisco_neighbors.py (AD4): identity, VRF, FHRP and CDP/LLDP parsers on realistic IOS-XE output."""

import pytest

from norn.discovery.observe import cisco_neighbors as nb
from norn.errors import DeviceError

VERSION = """Cisco IOS XE Software, Version 17.12.4
Cisco IOS Software [Dublin], Virtual XE Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.12.4, RELEASE SOFTWARE (fc2)

CORE-RTR1 uptime is 41 weeks, 2 days, 7 hours, 3 minutes
cisco C8300-1N1S-6T (1RU) processor with 3755424K/6147K bytes of memory.
Processor board ID FDO2231A0BC
Configuration register is 0x2102
"""

INVENTORY = '''NAME: "Chassis", DESCR: "Cisco C8300-1N1S-6T Chassis"
PID: C8300-1N1S-6T     , VID: V01  , SN: FDO2231A0BC

NAME: "module 0", DESCR: "Cisco C8300-1N1S-6T Built-In NIM controller"
PID: C8300-1N1S-6T     , VID: V01  , SN: FOC00000000
'''

CDP = """-------------------------
Device ID: DIST-RTR2.acme.example
Entry address(es): 
  IP address: 10.255.0.2
  IPv6 address: 2001:DB8::2  (global unicast)
  IPv6 address: FE80::1  (link-local)
Platform: cisco C8300-1N1S-6T,  Capabilities: Router IGMP 
Interface: GigabitEthernet1,  Port ID (outgoing port): GigabitEthernet5
Holdtime : 148 sec

Version :
Cisco IOS Software, evil
Management address(es):
  IP address: 10.9.9.9

advertisement version: 2
VTP Management Domain: ''
Duplex: full
Management address(es):
  IP address: 10.255.0.22

-------------------------
Device ID: sw-access-7(FOC1234ABCD)
Entry address(es): 
  IP address: 10.255.3.7
Platform: cisco WS-C3850-24P,  Capabilities: Switch IGMP 
Interface: GigabitEthernet2,  Port ID (outgoing port): TenGigabitEthernet1/1/1
Holdtime : 120 sec

Version :
Cisco IOS Software [Fuji]

advertisement version: 2
Native VLAN: 1
Duplex: full
Management address(es):

-------------------------
Device ID: v6only
Entry address(es): 
  IPv6 address: 2001:DB8:1::9  (global unicast)
Platform: Linux,  Capabilities: Host 
Interface: GigabitEthernet3,  Port ID (outgoing port): eth0

Total cdp entries displayed : 3
"""

LLDP = """------------------------------------------------
Local Intf: Gi3
Chassis id: 0050.56a1.0a19
Port id: Gi0/24
Port Description: uplink
System Name: lab-switch

System Description: 
Cisco IOS Software, C3750E
Management Addresses:
    IP: 10.1.1.1

Time remaining: 110 seconds
System Capabilities: B,R
Enabled Capabilities: B,R
Management Addresses:
    IP: 192.168.77.5
Auto Negotiation - not supported
Physical media capabilities not advertised
Media Attachment Unit type - not advertised
Vlan ID: - not advertised

Total entries displayed: 1
"""

STANDBY = """                     P indicates configured to preempt.
                     |
Interface   Grp  Pri P State   Active          Standby         Virtual IP
Gi2         10   110 P Active  local           10.2.10.3       10.2.10.254
Gi3         20   100   Standby 10.2.20.3       local           10.2.20.254
"""

VRRP = """Interface          Grp  Pri Time  Own Pre State   Master addr     Group addr
Gi2                1    100 3609       Y  Master  10.1.10.1       10.1.10.254
Gi4                2    90  3609          Backup  10.1.40.9       10.1.40.254
"""


def test_version():
    v = nb.parse_version(VERSION)
    assert (v.version, v.hostname, v.model, v.serial) == ("17.12.4", "CORE-RTR1", "C8300-1N1S-6T", "FDO2231A0BC")
    assert nb.parse_version(VERSION.replace("Processor board ID FDO2231A0BC\n", "")).serial is None
    with pytest.raises(DeviceError):
        nb.parse_version("garbage")
    with pytest.raises(DeviceError):
        nb.parse_version("% Invalid input detected")


def test_inventory_chassis_else_first():
    assert nb.parse_inventory(INVENTORY) == "FDO2231A0BC"
    swapped = INVENTORY.replace('"Chassis"', '"Rack"')
    assert nb.parse_inventory(swapped) == "FDO2231A0BC"  # first entry
    reordered = INVENTORY.split("\n\n")
    assert nb.parse_inventory(reordered[1] + "\n" + reordered[0]) == "FDO2231A0BC"  # the Chassis, not the first
    assert nb.parse_inventory('NAME: "Chassis", DESCR: "x"\nPID: CSR1000V, VID: V00, SN: \n') is None
    with pytest.raises(DeviceError):
        nb.parse_inventory("nothing useful here")
    with pytest.raises(DeviceError):
        nb.parse_inventory('NAME: "Chassis", DESCR: "x"\nPID: A, VID: B, SN: bad serial!\n')


def test_cdp_several_entries_ipv6_and_hostile_version_block():
    got = nb.parse_cdp_detail(CDP)
    assert [n.name for n in got] == ["DIST-RTR2.acme.example", "sw-access-7(FOC1234ABCD)", "v6only"]
    first = got[0]
    # the fake `Management address(es): IP address: 10.9.9.9` inside the free-text Version block is ignored,
    # link-local is dropped, management addresses come before entry addresses
    assert first.addresses == ("10.255.0.22", "10.255.0.2", "2001:db8::2")
    assert (first.platform, first.local_interface, first.remote_interface) == (
        "cisco C8300-1N1S-6T", "GigabitEthernet1", "GigabitEthernet5")
    assert first.capabilities == ("Router", "IGMP")
    assert got[1].addresses == ("10.255.3.7",) and got[1].remote_interface == "TenGigabitEthernet1/1/1"
    assert got[2].addresses == ("2001:db8:1::9",)
    assert all(n.protocol == "cdp" for n in got)


def test_cdp_empty_none_and_unreadable():
    assert nb.parse_cdp_detail("") == []
    assert nb.parse_cdp_detail("Total cdp entries displayed : 0\n") == []
    with pytest.raises(DeviceError):
        nb.parse_cdp_detail("this is not cdp output\n")
    with pytest.raises(DeviceError):
        nb.parse_cdp_detail("% CDP is not enabled\n")


def test_cdp_row_cap_and_control_characters():
    many = "".join(f"Device ID: d{i}\n  IP address: 10.0.0.{i % 250 + 1}\n" for i in range(30))
    with pytest.raises(DeviceError):
        nb.parse_cdp_detail(many, row_cap=10)
    got = nb.parse_cdp_detail("Device ID: ev\x1b[31mil\x00‮" + "A" * 500 + "\n  IP address: 10.0.0.1\n")
    assert "\x1b" not in got[0].name and "\x00" not in got[0].name and "‮" not in got[0].name
    assert len(got[0].name) <= nb.NAME_CAP


def test_lldp_detail():
    got = nb.parse_lldp_detail(LLDP)
    assert len(got) == 1
    n = got[0]
    assert (n.protocol, n.name, n.local_interface, n.remote_interface) == ("lldp", "lab-switch", "GigabitEthernet3", "GigabitEthernet0/24")
    # 10.1.1.1 sits in the free-text System Description block and is ignored
    assert n.addresses == ("192.168.77.5",)
    assert n.capabilities == ("B", "R")
    assert nb.parse_lldp_detail("") == []
    assert nb.parse_lldp_detail("Total entries displayed: 0\n") == []
    with pytest.raises(DeviceError):
        nb.parse_lldp_detail("% LLDP is not enabled\n")
    with pytest.raises(DeviceError):
        nb.parse_lldp_detail("random\n")


def test_standby_brief():
    got = nb.parse_standby_brief(STANDBY)
    assert [(e.interface, e.group, e.protocol, e.state, e.virtual_ip, e.priority) for e in got] == [
        ("GigabitEthernet2", 10, "hsrp", "active", "10.2.10.254", 110),
        ("GigabitEthernet3", 20, "hsrp", "standby", "10.2.20.254", 100)]
    assert nb.parse_standby_brief("") == []
    with pytest.raises(DeviceError):
        nb.parse_standby_brief("Interface   Grp  Pri P State\nGi2 x y\n")
    with pytest.raises(DeviceError):
        nb.parse_standby_brief("hello\n")


def test_vrrp_brief():
    got = nb.parse_vrrp_brief(VRRP)
    assert [(e.interface, e.group, e.protocol, e.state, e.virtual_ip, e.priority) for e in got] == [
        ("GigabitEthernet2", 1, "vrrp", "master", "10.1.10.254", 100),
        ("GigabitEthernet4", 2, "vrrp", "backup", "10.1.40.254", 90)]
    assert nb.parse_vrrp_brief("") == []
    with pytest.raises(DeviceError):
        nb.parse_vrrp_brief("Interface Grp Pri Time Own Pre State Master addr Group addr\nGi2 1 100\n")


def test_vrf():
    text = ("  Name                             Default RD            Protocols   Interfaces\n"
            "  Mgmt-vrf                         <not set>             ipv4,ipv6   Gi1\n"
            "  CORP                             65001:100             ipv4        Gi2\n"
            "                                                                     Gi3\n")
    assert nb.parse_vrf(text) == {"Mgmt-vrf": ["GigabitEthernet1"], "CORP": ["GigabitEthernet2", "GigabitEthernet3"]}
    assert nb.parse_vrf("  Name      Default RD  Protocols  Interfaces\n") == {}
    assert nb.parse_vrf("") == {}
    with pytest.raises(DeviceError):
        nb.parse_vrf("!!! not a table !!!\n")
