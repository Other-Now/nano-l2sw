"""1 kHz UDP probe stream for measuring outages.

    udpflow.py send DST_IP PORT            (until killed)
    udpflow.py recv PORT                   (until stdin closes; then prints JSON stats)

The receiver reports the largest gap between consecutive arrivals: with a
1 ms send interval, that gap is the outage length to within a few ms.
"""
import json
import socket
import struct
import sys
import threading
import time


def send(dst: str, port: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    seq = 0
    nxt = time.monotonic()
    while True:
        try:
            s.sendto(struct.pack("!Qd", seq, time.time()), (dst, port))
        except OSError:
            pass  # e.g. ENOBUFS while the path is down
        seq += 1
        nxt += 0.001
        d = nxt - time.monotonic()
        if d > 0:
            time.sleep(d)


def recv(port: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    s.settimeout(0.2)
    st = {"n": 0, "max_gap_ms": 0.0, "gap_end": 0.0, "last": None, "last_seq": None, "seqs": set(), "gaps": []}
    done = threading.Event()

    def loop():
        while not done.is_set():
            try:
                data, _ = s.recvfrom(64)
            except socket.timeout:
                continue
            now = time.time()
            seq, _ = struct.unpack("!Qd", data[:16])
            st["n"] += 1
            st["seqs"].add(seq)
            if st["last"] is not None and (now - st["last"]) * 1000 > 20:
                # (gap start, gap ms, seq jump): a jump much smaller than the gap means the sender stalled
                st["gaps"].append((st["last"], round((now - st["last"]) * 1000, 1), seq - st["last_seq"]))
            st["last_seq"] = seq
            if st["last"] is not None and (now - st["last"]) * 1000 > st["max_gap_ms"]:
                st["max_gap_ms"] = (now - st["last"]) * 1000
                st["gap_end"] = now
            st["last"] = now

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    print("ready", flush=True)
    sys.stdin.read()
    done.set()
    t.join()
    seqs = st["seqs"]
    lost = (max(seqs) - min(seqs) + 1 - len(seqs)) if seqs else 0
    print(json.dumps({"received": st["n"], "lost": lost, "max_gap_ms": round(st["max_gap_ms"], 1),
                      "gap_end": st["gap_end"], "gaps": st["gaps"]}), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "send":
        send(sys.argv[2], int(sys.argv[3]))
    else:
        recv(int(sys.argv[2]))
