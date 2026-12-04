"""MAC learning, filtering, flooding, aging, station moves, table cap. One switch, three hosts, no STP."""
import time

import pytest
from lab import sh
from scapy.all import IP, UDP, Ether, Raw

MAC = {i: f"02:00:00:00:00:0{i}" for i in (1, 2, 3)}


def frame(src, dst, mark):
    return bytes(Ether(src=src, dst=dst) / IP(src="10.0.0.9", dst="10.0.0.8") / UDP(sport=9, dport=9) / Raw(mark))


@pytest.fixture
def star(lab):
    def build(*args):
        lab.add_ns("sw")
        for i in (1, 2, 3):
            lab.host(f"h{i}", "sw", f"hp{i}", f"10.0.0.{i}", MAC[i])
        lab.switch("sw", ["hp1", "hp2", "hp3"], "--stp", "off", *args)
        return lab
    return build


def test_learning(star):
    lab = star()
    assert lab.ping("h1", "10.0.0.2", count=2)
    fdb = lab.fdb("sw")
    assert fdb[(1, MAC[1])] == 1 and fdb[(1, MAC[2])] == 2
    assert (1, MAC[3]) not in fdb


def test_known_unicast_is_not_flooded(star):
    lab = star()
    assert lab.ping("h1", "10.0.0.2")  # both now known
    with lab.sniffer("h3", 1.5) as s3, lab.sniffer("h2", 1.5) as s2:
        lab.send("h1", [frame(MAC[1], MAC[2], b"MARK-known"), frame(MAC[1], "02:00:00:00:00:99", b"MARK-unknown")])
    assert "MARK-known" in s2.text()
    assert "MARK-known" not in s3.text()  # filtered: only the destination port gets it
    assert "MARK-unknown" in s3.text()    # unknown unicast floods


def test_aging(star):
    lab = star("--aging", "2")
    assert lab.ping("h1", "10.0.0.2")
    assert lab.fdb("sw")
    t0 = time.time()
    lab.wait(lambda: not lab.fdb("sw"), 5, "table aged out")
    assert time.time() - t0 < 3.5  # aging 2 s + 1 s sweep period


def test_station_move(star):
    lab = star()
    assert lab.ping("h1", "10.0.0.2")
    lab.send("h3", [frame(MAC[1], "ff:ff:ff:ff:ff:ff", b"MARK-move")])  # h1's MAC now behind port 3
    lab.wait(lambda: lab.fdb("sw").get((1, MAC[1])) == 3, 2, "MAC moved to port 3")
    assert int(dict(t.split("=") for t in lab.ctl("sw", "info").split())["fdb_moves"]) >= 1


def test_link_down_flushes_port(star):
    lab = star("--aging", "300")
    assert lab.ping("h1", "10.0.0.2")
    sh("ip", "link", "set", "dev", "eth0", "down", ns="h2")
    lab.wait(lambda: (1, MAC[2]) not in lab.fdb("sw"), 2, "port 2 entries flushed")
    assert lab.fdb("sw").get((1, MAC[1])) == 1


def test_table_cap(star):
    lab = star("--fdb-max", "16")
    srcs = [f"02:aa:00:00:00:{i:02x}" for i in range(100)]
    lab.send("h1", [frame(s, "ff:ff:ff:ff:ff:ff", b"MARK-fill") for s in srcs])
    time.sleep(0.5)
    info = dict(t.split("=") for t in lab.ctl("sw", "info").split())
    assert int(info["fdb_size"]) == 16
    assert int(info["fdb_full_drops"]) >= 84


UDP_RX = ("import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('0.0.0.0',5001));"
          "s.settimeout(2);n=0\ntry:\n  while True: s.recv(64); n+=1\nexcept socket.timeout: print(n)")
UDP_TX = ("import socket,time;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
          "for i in range(200): s.sendto(b'x'*16,('10.0.0.2',5001)); time.sleep(0.001)")
TCP_RX = ("import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('0.0.0.0',5002));"
          "s.listen();s.settimeout(5);c,_=s.accept();n=0\nwhile (d:=c.recv(65536)): n+=len(d)\nprint(n)")
TCP_TX = "import socket;s=socket.create_connection(('10.0.0.2',5002),timeout=5);s.sendall(b'y'*1000000);s.close()"


def host_stack_traffic(lab):
    """UDP and TCP from the hosts' own stacks (not Scapy): veth hands these over with offloaded checksums."""
    import subprocess
    import sys
    py = lambda ns, code: subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-c", code],
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    rx = py("h2", UDP_RX)
    time.sleep(0.3)
    py("h1", UDP_TX).wait()
    udp = int(rx.communicate(timeout=10)[0] or 0)
    rx = py("h2", TCP_RX)
    time.sleep(0.3)
    tx = py("h1", TCP_TX)
    tx.wait(timeout=10)
    out = rx.communicate(timeout=10)[0].strip()
    tcp = int(out) if out else 0
    csum_err = int(sh("cat", "/proc/net/snmp", ns="h2").split("Udp:")[2].split()[6])  # Udp InCsumErrors
    return udp, tcp, csum_err


def test_offloaded_checksums_completed(star):
    lab = star()
    assert lab.ping("h1", "10.0.0.2")
    udp, tcp, csum_err = host_stack_traffic(lab)
    assert udp == 200 and tcp == 1000000 and csum_err == 0
    assert int(lab.ports("sw")["hp1"]["csum_fixed"]) >= 200


def test_without_checksum_fix_host_traffic_dies(star):
    """The bug this switch had: ping and Scapy tests passed, real UDP/TCP was dropped by the receiver."""
    lab = star("--no-csum-fix")
    assert lab.ping("h1", "10.0.0.2")  # ICMP checksums are computed in software: unaffected
    udp, tcp, csum_err = host_stack_traffic(lab)
    assert udp == 0 and tcp == 0 and csum_err >= 200
