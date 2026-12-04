r"""Switch labs in network namespaces: nano-l2sw switches, Linux kernel bridges, hosts.

Must run inside scripts/run.sh (private /run, private network namespace).
Every switch, bridge and host is its own netns; links are veth pairs.
"""
from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time

RUN = "/run/l2sw"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def sh(*cmd: str, ns: str | None = None, check: bool = True) -> str:
    if ns:
        cmd = ("ip", "netns", "exec", ns) + cmd
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} -> {r.returncode}: {r.stderr.strip()}")
    return r.stdout


def kv(line: str) -> dict[str, str]:
    return dict(t.split("=", 1) for t in line.split() if "=" in t)


class Lab:
    def __init__(self, l2swd: str):
        self.l2swd = l2swd
        self.namespaces: list[str] = []
        self.procs: dict[str, subprocess.Popen] = {}
        self.kind: dict[str, str] = {}  # switch name -> "nano" | "kernel"

    # ------------------------------------------------------------ building blocks
    def add_ns(self, name: str) -> None:
        sh("ip", "netns", "add", name)
        self.namespaces.append(name)
        sh("ip", "link", "set", "lo", "up", ns=name)
        # No IPv6: its router/MLD chatter would show up in every flood count.
        for k in ("all", "default"):
            sh("sysctl", "-qw", f"net.ipv6.conf.{k}.disable_ipv6=1", ns=name)

    def link(self, a: str, a_if: str, b: str, b_if: str) -> None:
        sh("ip", "link", "add", a_if, "netns", a, "type", "veth", "peer", "name", b_if, "netns", b)
        sh("ip", "link", "set", "dev", a_if, "up", ns=a)
        sh("ip", "link", "set", "dev", b_if, "up", ns=b)

    def host(self, name: str, sw: str, sw_if: str, ip: str, mac: str, vlan: int | None = None) -> None:
        """A host with eth0 cabled to switch port sw_if. vlan= makes eth0 a tagged sub-interface host."""
        self.add_ns(name)
        self.link(name, "eth0", sw, sw_if)
        sh("ip", "link", "set", "dev", "eth0", "address", mac, ns=name)
        dev = "eth0"
        if vlan is not None:
            dev = f"eth0.{vlan}"
            sh("ip", "link", "add", "link", "eth0", "name", dev, "type", "vlan", "id", str(vlan), ns=name)
            sh("ip", "link", "set", "dev", dev, "up", ns=name)
        sh("ip", "addr", "add", f"{ip}/24", "dev", dev, ns=name)

    def switch(self, name: str, ports: list[str], *args: str) -> None:
        """Start l2swd in netns `name` (which must exist and hold the port interfaces)."""
        ctl = f"{RUN}/{name}.sock"
        log = open(f"{RUN}/{name}.log", "w")
        cmd = ["ip", "netns", "exec", name, self.l2swd, "--name", name, "--ctl", ctl]
        for p in ports:
            cmd += ["--port", p]
        cmd += list(args)
        self.procs[name] = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        self.kind[name] = "nano"
        deadline = time.time() + 5
        while time.time() < deadline:
            if self.procs[name].poll() is not None:
                raise RuntimeError(f"l2swd {name} exited: " + open(f"{RUN}/{name}.log").read())
            try:
                self.ctl(name, "info")
                return
            except OSError:
                time.sleep(0.05)
        raise TimeoutError(f"l2swd {name} control socket")

    def kbridge(self, name: str, ifs: list[str], stp: bool = True, prio: int = 0x8000,
                hello: float = 1, max_age: float = 6, fwd_delay: float = 4) -> None:
        """A Linux kernel bridge br0 in netns `name` over the given interfaces."""
        cs = lambda s: str(int(s * 100))  # centiseconds
        sh("ip", "link", "add", "br0", "type", "bridge", "stp_state", "1" if stp else "0", "priority", str(prio),
           "hello_time", cs(hello), "max_age", cs(max_age), "forward_delay", cs(fwd_delay), "ageing_time", "30000",
           # Snooping makes br0 itself send an IGMPv3 report (224.0.0.106); in a loop with STP off
           # that report alone starts a storm before the test injects anything.
           "mcast_snooping", "0",
           ns=name)
        for i in ifs:
            sh("ip", "link", "set", "dev", i, "master", "br0", ns=name)
        sh("ip", "link", "set", "dev", "br0", "up", ns=name)
        self.kind[name] = "kernel"

    # ------------------------------------------------------------ control / state
    def ctl(self, sw: str, cmd: str) -> str:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect(f"{RUN}/{sw}.sock")
        s.sendall(cmd.encode() + b"\n")
        out = b""
        while chunk := s.recv(65536):
            out += chunk
        s.close()
        return out.decode()

    def fdb(self, sw: str) -> dict[tuple[int, str], int]:
        out = {}
        for line in self.ctl(sw, "fdb").splitlines():
            vid, mac, port, _age = line.split()
            out[(int(vid), mac)] = int(port)
        return out

    def ports(self, sw: str) -> dict[str, dict[str, str]]:
        return {kv(l)["name"]: kv(l) for l in self.ctl(sw, "ports").splitlines()}

    def stp(self, sw: str) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
        """(bridge info, {ifname: port info}) for a nano switch or a kernel bridge, in one format."""
        if self.kind[sw] == "nano":
            lines = self.ctl(sw, "stp").splitlines()
            br = kv(lines[0])
            return br, {kv(l)["name"]: kv(l) for l in lines[1:]}
        rd = lambda p: sh("cat", f"/sys/class/net/{p}", ns=sw).strip()
        br = {"id": rd("br0/bridge/bridge_id"), "root": rd("br0/bridge/root_id"),
              "root_port": rd("br0/bridge/root_port"), "tc": rd("br0/bridge/topology_change")}
        br["is_root"] = "1" if br["id"] == br["root"] else "0"
        states = {"0": "disabled", "1": "listening", "2": "learning", "3": "forwarding", "4": "blocking"}
        ports = {}
        for p in sh("ls", "/sys/class/net/br0/brif", ns=sw).split():
            ports[p] = {"name": p, "state": states[rd(f"br0/brif/{p}/state")],
                        "port_no": str(int(rd(f"br0/brif/{p}/port_no"), 16)),
                        "cost": rd(f"br0/brif/{p}/path_cost")}
        return br, ports

    def ping(self, src: str, dst_ip: str, count: int = 1, wait: float = 1) -> bool:
        r = subprocess.run(["ip", "netns", "exec", src, "ping", "-c", str(count), "-W", str(wait), "-i", "0.2", dst_ip],
                           capture_output=True)
        return r.returncode == 0

    def rx_packets(self, ns: str, dev: str = "eth0") -> int:
        return int(sh("cat", f"/sys/class/net/{dev}/statistics/rx_packets", ns=ns))

    def wait(self, pred, timeout: float, what: str, step: float = 0.1):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if (v := pred()):
                return v
            time.sleep(step)
        raise TimeoutError(what)

    # ------------------------------------------------------------ scapy (tests/pkt.py in a netns)
    def send(self, ns: str, frames: list[bytes], iface: str = "eth0") -> None:
        sh(sys.executable, f"{HERE}/pkt.py", "send", iface, *[f.hex() for f in frames], ns=ns)

    def sniffer(self, ns: str, seconds: float = 0, iface: str = "eth0") -> "Sniffer":
        return Sniffer(ns, iface, seconds)

    def log(self, sw: str) -> str:
        return open(f"{RUN}/{sw}.log", errors="replace").read()

    def stop(self) -> None:
        for p in self.procs.values():
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
        for p in self.procs.values():
            try:
                p.wait(2)
            except subprocess.TimeoutExpired:
                p.kill()
        for n in reversed(self.namespaces):
            sh("ip", "netns", "del", n, check=False)
        self.procs.clear()
        self.namespaces.clear()


# ---------------------------------------------------------------- standard topologies
def ring(lab: Lab, kinds=("nano", "nano", "kernel"), prios=(0x8000, 0x8000, 0x8000), stp: bool = True,
         timers=(1, 6, 4), extra: tuple[str, ...] = ()) -> None:
    """Three switches in a triangle, one host on each.

        h1 - sw1 --p12/p21-- sw2 - h2
               \\              /
             p13/p31      p23/p32
                 \\          /
                    sw3 - h3

    Host hN is 10.0.0.N, MAC 02:00:00:00:00:0N, on port "hp" of swN.
    """
    names = ["sw1", "sw2", "sw3"]
    for n in names:
        lab.add_ns(n)
    lab.link("sw1", "p12", "sw2", "p21")
    lab.link("sw2", "p23", "sw3", "p32")
    lab.link("sw3", "p31", "sw1", "p13")
    for i, n in enumerate(names, 1):
        lab.host(f"h{i}", n, "hp", f"10.0.0.{i}", f"02:00:00:00:00:0{i}")
    hello, max_age, fwd = timers
    for i, (n, kind, prio) in enumerate(zip(names, kinds, prios), 1):
        ifs = ["hp"] + sorted(i_ for i_ in sh("ls", "/sys/class/net", ns=n).split() if i_.startswith("p") and i_ != "hp")
        if kind == "kernel":
            lab.kbridge(n, ifs, stp=stp, prio=prio, hello=hello, max_age=max_age, fwd_delay=fwd)
        else:
            lab.switch(n, ifs, "--stp", "on" if stp else "off", "--priority", str(prio), "--hello", str(hello),
                       "--max-age", str(max_age), "--fwd-delay", str(fwd), *extra)


def ring_converged(lab: Lab) -> bool:
    """All three agree on the root and every port is either forwarding or blocking (no transitions)."""
    roots, states = set(), []
    for n in ("sw1", "sw2", "sw3"):
        br, ports = lab.stp(n)
        roots.add(br["root"])
        states += [p["state"] for p in ports.values()]
    return len(roots) == 1 and all(s in ("forwarding", "blocking") for s in states) and states.count("blocking") == 1


class Sniffer:
    """Capture on `iface` in netns `ns` while the with-block runs.

        with lab.sniffer("h3") as s:
            lab.send("h1", [frame])
        assert "MARK" not in s.text()
    """
    def __init__(self, ns: str, iface: str, seconds: float = 0):
        self.p = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, f"{HERE}/pkt.py", "sniff", iface],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert self.p.stdout.readline().strip() == "ready"
        self.lines: list[str] | None = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.frames()

    def frames(self) -> list[str]:
        if self.lines is None:
            out, _ = self.p.communicate(input="", timeout=30)
            self.lines = out.splitlines()
        return self.lines

    def text(self) -> str:
        return "\n".join(self.frames())
