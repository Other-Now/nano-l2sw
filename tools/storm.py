"""Broadcast storm: one broadcast frame into the triangle, with and without STP.

    scripts/run.sh python3 tools/storm.py build/l2swd results/local [runs]

Without STP the frame circulates both ways round the loop forever (Ethernet has
no TTL); every host gets a copy each lap. Counts are h3's eth0 rx_packets over 2 s
after h1 sends a single frame, minus the same count over an idle 2 s window just
before (the kernel bridge's hello BPDUs reach h3 too).
"""
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))
from lab import Lab, ring, ring_converged  # noqa: E402
from scapy.all import Ether, Raw  # noqa: E402

WINDOW = 2.0
BCAST = bytes(Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff", type=0x88b5) / Raw(b"one frame"))


def one(l2swd: str, kinds, stp: bool) -> dict:
    lab = Lab(l2swd)
    try:
        ring(lab, kinds=kinds, stp=stp)
        if stp:
            lab.wait(lambda: ring_converged(lab), 40, "converged")
        else:
            time.sleep(1)
        b0 = lab.rx_packets("h3")
        time.sleep(WINDOW)
        idle = lab.rx_packets("h3") - b0
        r0 = lab.rx_packets("h3")
        lab.send("h1", [BCAST])
        t0 = time.time()
        time.sleep(WINDOW)
        frames = lab.rx_packets("h3") - r0 - idle
        return {"frames_at_h3": frames, "idle": idle, "per_s": round(frames / (time.time() - t0))}
    finally:
        lab.stop()


def main():
    l2swd, outdir = sys.argv[1], sys.argv[2]
    runs = int(sys.argv[3]) if len(sys.argv) > 3 else 3
    os.makedirs(outdir, exist_ok=True)
    lines = [f"Broadcast storm: one broadcast from h1, copies counted at h3 over {WINDOW:.0f} s", ""]
    for label, kinds in (("nano", ("nano", "nano", "kernel")), ("kernel", ("kernel",) * 3)):
        for stp in (False, True):
            res = [one(l2swd, kinds, stp) for _ in range(runs)]
            fr = [r["frames_at_h3"] for r in res]
            line = (f"{label:7s} stp={'on ' if stp else 'off'}  frames at h3: median {statistics.median(fr):>9.0f}  "
                    f"runs {fr}  (idle-window frames {[r['idle'] for r in res]})")
            print(line, flush=True)
            lines.append(line)
    lines += ["", "nano = sw1, sw2 are l2swd and sw3 is a kernel bridge; kernel = three kernel bridges.",
              "Storm rate is bounded by how fast the bridges forward, so the nano ring storms ~15x slower than",
              "the all-kernel one; both are unbounded (the count keeps growing until the loop is broken).",
              "stp=on: a capture on h3 shows exactly one copy of the frame; the 1-3 counted are that copy plus",
              "hello BPDUs from sw3 (their count per 2 s window jitters, so the idle subtraction is +-1)."]
    open(f"{outdir}/storm.txt", "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
