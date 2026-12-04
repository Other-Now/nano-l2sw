"""802.1D STP interop with the Linux kernel bridge, on a triangle (tests/lab.py:ring).

Timers for the whole tree: hello 1 s, max age 6 s, forward delay 4 s (the root's
values propagate in its BPDUs; the kernel's minimum forward delay is 2 s).
"""
import time

import pytest
from lab import ring, ring_converged, sh

NAMES = ("sw1", "sw2", "sw3")
PEER = {("sw1", "p12"): ("sw2", "p21"), ("sw1", "p13"): ("sw3", "p31"),
        ("sw2", "p21"): ("sw1", "p12"), ("sw2", "p23"): ("sw3", "p32"),
        ("sw3", "p31"): ("sw1", "p13"), ("sw3", "p32"): ("sw2", "p23")}


def blocked(lab):
    out = []
    for n in NAMES:
        _, ports = lab.stp(n)
        out += [(n, p) for p, info in ports.items() if info["state"] == "blocking"]
    return out


def bid(lab, n):
    return lab.stp(n)[0]["id"]


@pytest.mark.parametrize("root", ["kernel", "nano"])
def test_ring_converges_with_kernel_bridge(lab, root):
    # sw3 is the kernel bridge. Make it, or nano sw1, the root.
    prios = (0x8000, 0x8000, 0x1000) if root == "kernel" else (0x1000, 0x8000, 0x8000)
    ring(lab, prios=prios)
    lab.wait(lambda: ring_converged(lab), 30, "ring converged")
    root_name = "sw3" if root == "kernel" else "sw1"
    for n in NAMES:
        assert lab.stp(n)[0]["root"] == bid(lab, root_name), n  # everyone agrees, kernel included

    # Exactly one blocked port, on the segment between the two non-roots, at the
    # end belonging to the bridge with the higher ID (802.1D designated-port rule).
    others = [n for n in NAMES if n != root_name]
    (bn, bp), = blocked(lab)
    loser = max(others, key=lambda n: bid(lab, n))
    assert bn == loser and PEER[(bn, bp)][0] in others

    for a, b in (("h1", "10.0.0.2"), ("h1", "10.0.0.3"), ("h2", "10.0.0.3")):
        assert lab.ping(a, b, count=2), (a, b)


def test_direct_link_failure_kernel_root(lab):
    """The bridge holding the blocked port loses its root port: 2 x forward delay, then traffic flows."""
    ring(lab, prios=(0x8000, 0x8000, 0x1000))
    lab.wait(lambda: ring_converged(lab), 30, "ring converged")
    (bn, bp), = blocked(lab)  # sw1 or sw2 (a nano switch)
    root_if = "p13" if bn == "sw1" else "p23"
    host = "h1" if bn == "sw1" else "h2"
    assert lab.ping(host, "10.0.0.3")

    t0 = time.time()
    sh("ip", "link", "set", "dev", PEER[(bn, root_if)][1], "down", ns="sw3")  # bn sees carrier loss
    lab.wait(lambda: lab.stp(bn)[1][bp]["state"] == "forwarding", 15, "alternate port forwarding")
    took = time.time() - t0
    assert 7.5 < took < 9.5, took  # listening 4 s + learning 4 s
    assert lab.stp(bn)[1][bp]["role"] == "root"
    assert lab.ping(host, "10.0.0.3", count=2)
    # Our TCN reached the kernel root, which now advertises a topology change.
    lab.wait(lambda: lab.stp("sw3")[0]["tc"] == "1", 3, "kernel root saw the TCN")


def test_fast_uplink_failover(lab):
    """Same failure with --fast-uplink: the alternate port forwards at once."""
    ring(lab, prios=(0x8000, 0x8000, 0x1000), extra=("--fast-uplink",))
    lab.wait(lambda: ring_converged(lab), 30, "ring converged")
    (bn, bp), = blocked(lab)
    root_if = "p13" if bn == "sw1" else "p23"
    sh("ip", "link", "set", "dev", PEER[(bn, root_if)][1], "down", ns="sw3")
    lab.wait(lambda: lab.stp(bn)[1][bp]["state"] == "forwarding", 1, "alternate port forwarding at once")
    assert lab.ping("h1" if bn == "sw1" else "h2", "10.0.0.3", count=2)


def test_no_stp_means_storm(lab):
    """Loop without STP: one broadcast circulates forever. With STP: it arrives once."""
    from scapy.all import Ether, Raw
    bcast = bytes(Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff", type=0x88b5) / Raw(b"MARK-storm"))

    ring(lab, stp=False)
    time.sleep(1)
    before = lab.rx_packets("h3")
    lab.send("h1", [bcast])
    time.sleep(1)
    storm = lab.rx_packets("h3") - before
    lab.stop()
    assert storm > 1000, storm  # the same frame, over and over

    ring(lab, stp=True)
    lab.wait(lambda: ring_converged(lab), 30, "ring converged")
    with lab.sniffer("h3") as s:  # count copies of our frame; sw3's hello BPDUs also reach h3
        lab.send("h1", [bcast])
        time.sleep(1)
    assert sum("MARK-storm" in l for l in s.frames()) == 1
