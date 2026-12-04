"""802.1Q: access ports, a trunk between two switches, a trunk to a host with a VLAN sub-interface.

    a10 (vlan 10) ---+                +--- b10 (vlan 10)
    a20 (vlan 20) --- sw1 ==trunk== sw2 --- b20 (vlan 20)
    t10 (eth0.10) ---+  10+20         (all hosts in 10.0.0.0/24, so only VLANs keep them apart)
       trunk "tp" allows only 10
"""
import pytest
from scapy.all import IP, UDP, Dot1Q, Ether, Raw

HOSTS = {  # name: (switch, port, ip, mac, host-side vlan sub-interface)
    "a10": ("sw1", "ap10", "10.0.0.1", "02:00:00:00:10:01", None),
    "a20": ("sw1", "ap20", "10.0.0.2", "02:00:00:00:20:02", None),
    "b10": ("sw2", "bp10", "10.0.0.3", "02:00:00:00:10:03", None),
    "b20": ("sw2", "bp20", "10.0.0.4", "02:00:00:00:20:04", None),
    "t10": ("sw1", "tp", "10.0.0.5", "02:00:00:00:10:05", 10),
}


def udp(src, dst, mark, *tags):
    p = Ether(src=src, dst=dst)
    for t in tags:
        p = p / Dot1Q(vlan=t)
    return bytes(p / IP(src="10.0.0.9", dst="10.0.0.255") / UDP(sport=9, dport=9) / Raw(mark))


@pytest.fixture
def vl(lab):
    for s in ("sw1", "sw2"):
        lab.add_ns(s)
    lab.link("sw1", "t12", "sw2", "t21")
    for name, (sw, port, ip, mac, vlan) in HOSTS.items():
        lab.host(name, sw, port, ip, mac, vlan=vlan)
    lab.switch("sw1", ["ap10,access=10", "ap20,access=20", "t12,trunk=10+20", "tp,trunk=10"], "--stp", "off")
    lab.switch("sw2", ["bp10,access=10", "bp20,access=20", "t21,trunk=10+20"], "--stp", "off")
    return lab


def test_same_vlan_reaches_across_trunk(vl):
    assert vl.ping("a10", "10.0.0.3")
    assert vl.ping("a20", "10.0.0.4")
    assert vl.ping("t10", "10.0.0.3")  # host tagging with an eth0.10 sub-interface


def test_different_vlans_isolated(vl):
    assert not vl.ping("a10", "10.0.0.4", wait=1)
    assert not vl.ping("a10", "10.0.0.2", wait=1)
    assert not vl.ping("b20", "10.0.0.3", wait=1)
    fdb1 = vl.fdb("sw1")
    assert all(vid in (10, 20) for vid, _ in fdb1)


def test_broadcast_stays_in_vlan_and_is_tagged_on_trunk(vl):
    mac = HOSTS["a10"][3]
    with vl.sniffer("b10", 2) as b10, vl.sniffer("a20", 2) as a20, vl.sniffer("b20", 2) as b20, \
            vl.sniffer("sw1", 2, iface="t12") as trunk:
        vl.send("a10", [udp(mac, "ff:ff:ff:ff:ff:ff", b"MARK-bcast10")])
    assert "MARK-bcast10" in b10.text()
    assert "MARK-bcast10" not in a20.text() and "MARK-bcast10" not in b20.text()
    on_trunk = [l for l in trunk.frames() if "MARK-bcast10" in l]
    assert on_trunk and all(l.startswith("vlan=10 ") for l in on_trunk), trunk.frames()
    # ...and leaves the access port untagged.
    assert any(l.startswith("vlan=- ") for l in b10.frames() if "MARK-bcast10" in l)


def test_vlan_hopping_blocked(vl):
    """An access-port host forging tags (single, and the classic double tag) reaches no other VLAN."""
    mac = HOSTS["a10"][3]
    before = int(vl.ports("sw1")["ap10"]["drop_vlan"])
    with vl.sniffer("a20", 2) as a20, vl.sniffer("b20", 2) as b20, vl.sniffer("b10", 2) as b10:
        vl.send("a10", [udp(mac, "ff:ff:ff:ff:ff:ff", b"MARK-hop1", 20),
                        udp(mac, "ff:ff:ff:ff:ff:ff", b"MARK-hop2", 10, 20)])
    for s in (a20, b20, b10):
        assert "MARK-hop" not in s.text()
    assert int(vl.ports("sw1")["ap10"]["drop_vlan"]) == before + 2


def test_trunk_drops_vlans_not_allowed(vl):
    mac = HOSTS["t10"][3]
    with vl.sniffer("a20", 2) as a20, vl.sniffer("a10", 2) as a10:
        vl.send("t10", [udp(mac, "ff:ff:ff:ff:ff:ff", b"MARK-v20", 20),
                        udp(mac, "ff:ff:ff:ff:ff:ff", b"MARK-v10", 10),
                        udp(mac, "ff:ff:ff:ff:ff:ff", b"MARK-untagged")])  # no native VLAN on "tp"
    assert "MARK-v10" in a10.text()
    assert "MARK-v20" not in a20.text()
    assert "MARK-untagged" not in a10.text() + a20.text()
    assert int(vl.ports("sw1")["tp"]["drop_vlan"]) >= 2
