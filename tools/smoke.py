"""Quick manual check: the 2-nano + 1-kernel ring converges and hosts can ping."""
import os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))
from lab import Lab, ring, ring_converged

lab = Lab(sys.argv[1])
try:
    ring(lab, prios=(0x8000, 0x8000, 0x1000))
    t0 = time.time()
    lab.wait(lambda: ring_converged(lab), 30, "converged")
    print(f"converged in {time.time()-t0:.1f}s")
    for n in ("sw1", "sw2", "sw3"):
        br, ports = lab.stp(n)
        print(n, br["id"], "root", br["root"], {k: v["state"] for k, v in ports.items()})
    for a, b in (("h1", "10.0.0.2"), ("h1", "10.0.0.3"), ("h2", "10.0.0.3")):
        print(a, "->", b, lab.ping(a, b, count=2))
    print(lab.ctl("sw1", "fdb"))
    print(lab.ctl("sw1", "ports"))
finally:
    for n in ("sw1", "sw2"):
        if n in lab.procs:
            print("----", n); print(lab.log(n)[-1500:])
    lab.stop()
