"""Time an SNMP walk of dot1dTpFdbTable as the MAC table grows.

    SNMP_ROOT=... scripts/run.sh python3 tools/snmp_scale.py build/l2swd build/l2sw-agentx results/local

One switch, one host; the host sends frames from N distinct source MACs, then
snmpbulkwalk reads the FDB table through snmpd -> AgentX -> l2sw-agentx -> l2swd.
"""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))
from lab import RUN, Lab, kv  # noqa: E402
from scapy.all import Ether, Raw  # noqa: E402

FDB = ".1.3.6.1.2.1.17.4.3.1.2"


def main():
    l2swd, agentx, outdir = sys.argv[1:4]
    os.makedirs(outdir, exist_ok=True)
    lines = ["SNMP walk of dot1dTpFdbTable.dot1dTpFdbPort (snmpbulkwalk -Cr50, v2c, loopback)", "",
             f"{'fdb_entries':>12s} {'rows_walked':>12s} {'walk_ms':>9s} {'us_per_row':>11s}"]
    for n in (100, 1000, 10000):
        lab = Lab(l2swd)
        try:
            lab.add_ns("sw")
            lab.host("h1", "sw", "hp1", "10.0.0.1", "02:00:00:00:00:01")
            lab.add_ns("dummy")
            lab.link("sw", "hp2", "dummy", "eth0")
            lab.switch("sw", ["hp1", "hp2"], "--stp", "off", "--aging", "600", "--fdb-max", "65536")
            if os.path.exists(f"{RUN}/agentx.sock"):
                os.unlink(f"{RUN}/agentx.sock")
            open(f"{RUN}/snmpd.conf", "w").write("master agentx\nagentXSocket unix:/run/l2sw/agentx.sock\n"
                                                 "rocommunity public 127.0.0.1\n")
            os.makedirs(f"{RUN}/snmp", exist_ok=True)
            env = dict(os.environ, SNMP_PERSISTENT_DIR=f"{RUN}/snmp", MIBS="")
            lab.procs["snmpd"] = subprocess.Popen(["ip", "netns", "exec", "sw", "snmpd", "-f", "-Lo", "-C", "-c",
                                                   f"{RUN}/snmpd.conf", "udp:127.0.0.1:1161"],
                                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
            lab.wait(lambda: os.path.exists(f"{RUN}/agentx.sock"), 5, "snmpd")
            lab.procs["agentx"] = subprocess.Popen(["ip", "netns", "exec", "sw", agentx, "--ctl", f"{RUN}/sw.sock",
                                                    "--agentx", f"unix:{RUN}/agentx.sock"],
                                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
            frames = [bytes(Ether(src=f"02:bb:{i >> 16 & 255:02x}:{i >> 8 & 255:02x}:{i & 255:02x}:01",
                                  dst="ff:ff:ff:ff:ff:ff", type=0x88b5) / Raw(b"x")) for i in range(n)]
            for i in range(0, n, 2000):
                lab.send("h1", frames[i:i + 2000])
            lab.wait(lambda: int(kv(lab.ctl("sw", "info"))["fdb_size"]) >= n, 20, "fdb filled")
            time.sleep(2)  # subagent registered
            best = None
            for _ in range(3):
                t0 = time.perf_counter()
                r = subprocess.run(["ip", "netns", "exec", "sw", "snmpbulkwalk", "-v2c", "-c", "public", "-Cr50",
                                    "-On", "-Oq", "-t", "10", "udp:127.0.0.1:1161", FDB],
                                   capture_output=True, text=True, env=env)
                ms = (time.perf_counter() - t0) * 1000
                rows = len(r.stdout.splitlines())
                best = ms if best is None else min(best, ms)
            line = f"{n:12d} {rows:12d} {best:9.0f} {best * 1000 / max(rows, 1):11.1f}"
            print(line, flush=True)
            lines.append(line)
        finally:
            lab.stop()
    lines += ["", "best of 3. The subagent rebuilds its whole OID map from the switch at most every 500 ms."]
    open(f"{outdir}/snmp_scale.txt", "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
