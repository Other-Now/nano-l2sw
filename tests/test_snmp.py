"""BRIDGE-MIB over SNMP: snmpd (master agentx) + l2sw-agentx subagent + l2swd, all in the switch netns."""
import os
import shutil
import subprocess
import time

import pytest
from lab import RUN, kv

B = ".1.3.6.1.2.1.17"
MAC = {i: f"02:00:00:00:00:0{i}" for i in (1, 2)}


def walk(lab, oid=B):
    r = subprocess.run(["ip", "netns", "exec", "sw", "snmpwalk", "-v2c", "-c", "public", "-On", "-Oq", "-Ox", "-t", "2",
                        "-r", "1", "udp:127.0.0.1:1161", oid], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    out = {}
    for line in r.stdout.splitlines():
        k, _, v = line.partition(" ")
        out[k] = v.strip().strip('"').strip()
    return out


def hexmac(m):  # "02:00:..." -> "02 00 00 00 00 01" (snmpwalk -Ox style)
    return m.replace(":", " ").upper()


@pytest.fixture
def snmp(lab, agentx):
    if not shutil.which("snmpd") or not os.access(agentx, os.X_OK):
        pytest.skip("snmpd or l2sw-agentx not available")
    lab.add_ns("sw")
    for i in (1, 2):
        lab.host(f"h{i}", "sw", f"hp{i}", f"10.0.0.{i}", MAC[i])
    lab.switch("sw", ["hp1", "hp2"], "--priority", "0x7000", "--hello", "1", "--max-age", "6", "--fwd-delay", "1",
               "--aging", "120")
    os.makedirs(f"{RUN}/snmp", exist_ok=True)
    if os.path.exists(f"{RUN}/agentx.sock"):  # left by a previous test's snmpd
        os.unlink(f"{RUN}/agentx.sock")
    with open(f"{RUN}/snmpd.conf", "w") as f:
        f.write("master agentx\nagentXSocket unix:/run/l2sw/agentx.sock\n"
                "rocommunity public 127.0.0.1\n")
    env = dict(os.environ, SNMP_PERSISTENT_DIR=f"{RUN}/snmp", MIBS="")
    log = open(f"{RUN}/snmpd.log", "w")
    lab.procs["snmpd"] = subprocess.Popen(
        ["ip", "netns", "exec", "sw", "snmpd", "-f", "-Lo", "-C", "-c", f"{RUN}/snmpd.conf",
         "udp:127.0.0.1:1161"], stdout=log, stderr=subprocess.STDOUT, env=env)
    lab.wait(lambda: os.path.exists(f"{RUN}/agentx.sock"), 5, "snmpd agentx socket")
    alog = open(f"{RUN}/l2sw-agentx.log", "w")
    lab.procs["l2sw-agentx"] = subprocess.Popen(
        ["ip", "netns", "exec", "sw", agentx, "--ctl", f"{RUN}/sw.sock", "--agentx", f"unix:{RUN}/agentx.sock"],
        stdout=alog, stderr=subprocess.STDOUT, env=env)
    lab.wait(lambda: lab.stp("sw")[1]["hp1"]["state"] == "forwarding", 5, "ports forwarding")
    assert lab.ping("h1", "10.0.0.2", count=2)
    lab.wait(lambda: f"{B}.1.2.0" in walk(lab, f"{B}.1"), 10, "subagent registered", step=0.5)
    return lab


def test_bridge_mib_matches_switch(snmp):
    lab = snmp
    m = walk(lab)
    info = kv(lab.ctl("sw", "info"))
    br, ports = lab.stp("sw")

    assert m[f"{B}.1.1.0"] == hexmac(info["mac"])  # dot1dBaseBridgeAddress
    assert m[f"{B}.1.2.0"] == "2"                  # dot1dBaseNumPorts
    assert m[f"{B}.2.1.0"] == "3"                  # dot1dStpProtocolSpecification = ieee8021d
    assert m[f"{B}.2.2.0"] == str(0x7000)          # dot1dStpPriority
    assert m[f"{B}.2.5.0"].replace(" ", "").lower() == br["root"].replace(".", "")  # DesignatedRoot
    assert m[f"{B}.2.7.0"] == "0"                  # RootPort: we are the root
    assert m[f"{B}.2.14.0"] == "100"               # BridgeForwardDelay, centiseconds
    for n in (1, 2):
        assert m[f"{B}.2.15.1.3.{n}"] == "5"       # dot1dStpPortState = forwarding

    # dot1dTpFdbTable: index = the 6 MAC octets; Port column must match the switch's table.
    fdb = lab.fdb("sw")
    for i in (1, 2):
        idx = ".".join(str(int(x, 16)) for x in MAC[i].split(":"))
        assert m[f"{B}.4.3.1.2.{idx}"] == str(fdb[(1, MAC[i])])
        assert m[f"{B}.4.3.1.3.{idx}"] == "3"      # learned
    assert int(m[f"{B}.4.4.1.3.1"]) > 0            # dot1dTpPortInFrames on port 1


def test_stp_state_change_visible(snmp):
    lab = snmp
    from lab import sh
    sh("ip", "link", "set", "dev", "eth0", "down", ns="h2")
    time.sleep(0.6)  # subagent caches for 500 ms
    m = walk(lab, f"{B}.2.15.1.3")
    assert m[f"{B}.2.15.1.3.2"] == "1"  # disabled
    assert m[f"{B}.2.15.1.3.1"] == "5"
