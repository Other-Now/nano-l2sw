"""Scapy helper, run inside a host netns via `ip netns exec`:

    pkt.py send IFACE HEXFRAME [HEXFRAME...]
    pkt.py sniff IFACE   -> prints "ready", captures until stdin closes, then one line per frame:
                            "vlan=<id[/id]|-> src dst <payload repr>"
"""
import sys
import time

from scapy.all import AsyncSniffer, Dot1Q, Ether, Raw, conf, sendp  # noqa: E402

conf.verb = 0


def main() -> None:
    cmd, iface = sys.argv[1], sys.argv[2]
    if cmd == "send":
        sendp([Ether(bytes.fromhex(h)) for h in sys.argv[3:]], iface=iface)
    elif cmd == "sniff":
        s = AsyncSniffer(iface=iface, store=True)
        s.start()
        while not getattr(s, "running", True) or s.thread is None:
            time.sleep(0.01)
        time.sleep(0.2)  # let the socket open
        print("ready", flush=True)
        sys.stdin.read()  # until the test closes our stdin
        time.sleep(0.3)   # frames still in flight
        for p in s.stop():
            vlans = []
            q = p
            while q.haslayer(Dot1Q):
                q = q[Dot1Q]
                vlans.append(str(q.vlan))
                q = q.payload
            load = bytes(p[Raw].load) if p.haslayer(Raw) else b""
            print(f"vlan={'/'.join(vlans) or '-'} {p.src} {p.dst} {load!r}", flush=True)


if __name__ == "__main__":
    main()
