"""STP reconvergence after a link failure, measured as the outage on a 1 kHz UDP stream.

    scripts/run.sh python3 tools/reconverge.py build/l2swd results/local [runs]

Triangle from tests/lab.py:ring. Priorities: sw3 = 0x1000 (root), sw1 = 0x7000,
sw2 = 0x8000, so sw2's port p21 (toward sw1) is the one blocked port.
Timers: hello 1 s, max age 6 s, forward delay 4 s.

Scenarios
  direct    cut sw2-sw3. sw2 sees its root port's carrier drop; its alternate p21
            must go listening -> learning -> forwarding.   Flow h2 -> h3.
            802.1D predicts 2 x forward_delay = 8 s.
  indirect  cut sw1-sw3. sw1 loses its root port and has no alternate; it claims
            to be root, but sw2 ignores that inferior BPDU until the stored info on
            p21 ages out (max_age), then p21 listens + learns.   Flow h1 -> h3.
            802.1D predicts up to max_age + 2 x forward_delay = 14 s.
  direct+fast  "direct" with --fast-uplink (non-standard).

Each is run with sw1/sw2 = nano-l2sw (sw3 = kernel bridge) and with all three
kernel bridges, as the reference.
"""
import json
import os
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))
from lab import Lab, ring, ring_converged, sh  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PRIOS = (0x7000, 0x8000, 0x1000)
SCEN = {  # name: (cut: (ns, ifname), flow src host, extra l2swd args)
    "direct": (("sw3", "p32"), "h2", ()),
    "indirect": (("sw3", "p31"), "h1", ()),
    "direct+fast": (("sw3", "p32"), "h2", ("--fast-uplink",)),
}


def one(l2swd: str, kinds, scen: str) -> dict:
    (cut_ns, cut_if), src, extra = SCEN[scen]
    lab = Lab(l2swd)
    try:
        ring(lab, kinds=kinds, prios=PRIOS, extra=extra)
        lab.wait(lambda: ring_converged(lab), 40, "converged")
        _, ports = lab.stp("sw2")
        assert ports["p21"]["state"] == "blocking", ports
        # Static ARP so neighbour timeouts cannot add to the outage.
        sh("ip", "neigh", "replace", "10.0.0.3", "lladdr", "02:00:00:00:00:03", "dev", "eth0", ns=src)
        sh("ip", "neigh", "replace", f"10.0.0.{src[1]}", "lladdr", f"02:00:00:00:00:0{src[1]}", "dev", "eth0", ns="h3")
        rx = subprocess.Popen(["ip", "netns", "exec", "h3", sys.executable, f"{HERE}/udpflow.py", "recv", "5001"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert rx.stdout.readline().strip() == "ready"
        tx = subprocess.Popen(["ip", "netns", "exec", src, sys.executable, f"{HERE}/udpflow.py", "send", "10.0.0.3",
                               "5001"])
        time.sleep(2)
        t_cut = time.time()
        sh("ip", "link", "set", "dev", cut_if, "down", ns=cut_ns)
        time.sleep(20 if scen != "direct+fast" else 4)
        tx.terminate()
        tx.wait()
        out, _ = rx.communicate("", timeout=10)
        r = json.loads(out.strip().splitlines()[-1])
        r["gap_end_after_cut_ms"] = round((r.pop("gap_end") - t_cut) * 1000, 1)
        r["gaps"] = [(round((t - t_cut) * 1000), g, j) for t, g, j in r["gaps"]]
        return r
    finally:
        lab.stop()


def main():
    l2swd, outdir = sys.argv[1], sys.argv[2]
    runs = int(sys.argv[3]) if len(sys.argv) > 3 else 3
    os.makedirs(outdir, exist_ok=True)
    rows = []
    for scen in ("direct", "indirect", "direct+fast"):
        for label, kinds in (("nano", ("nano", "nano", "kernel")), ("kernel", ("kernel", "kernel", "kernel"))):
            if scen == "direct+fast" and label == "kernel":
                continue  # the kernel has no such option
            res = [one(l2swd, kinds, scen) for _ in range(runs)]
            lost = [r["lost"] for r in res]  # 1 probe per ms, so lost probes = outage in ms
            gaps = [r["max_gap_ms"] for r in res]
            rows.append((scen, label, lost, gaps, res))
            print(f"{scen:12s} {label:7s} lost(ms): {lost} max gap(ms): {gaps}", flush=True)
    with open(f"{outdir}/reconverge.txt", "w") as f:
        f.write("STP reconvergence: outage on a 1 kHz UDP stream\n")
        f.write("outage = probes lost x 1 ms (robust to Python scheduling jitter); largest arrival gap shown too\n")
        f.write("timers hello 1 s / max age 6 s / forward delay 4 s; sw3 = kernel bridge, root\n")
        f.write("bridges = 'nano': sw1, sw2 are l2swd; 'kernel': all three are Linux bridges\n\n")
        f.write(f"{'scenario':12s} {'bridges':8s} {'median_ms':>10s}  {'lost_ms_per_run':24s} max_gap_ms\n")
        for scen, label, lost, gaps, _ in rows:
            f.write(f"{scen:12s} {label:8s} {statistics.median(lost):10.0f}  {str(lost):24s} {gaps}\n")
        f.write("\nraw (gaps: [ms after cut, gap ms, seq jump]):\n")
        for scen, label, _, _, res in rows:
            f.write(f"{scen} {label} {json.dumps(res)}\n")
    print(open(f"{outdir}/reconverge.txt").read())


if __name__ == "__main__":
    main()
