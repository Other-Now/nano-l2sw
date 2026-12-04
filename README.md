# nano-l2sw

A user-space Ethernet switch in C++20, running over veth pairs in Linux network namespaces. It does:

- MAC learning and aging
- 802.1Q access and trunk ports
- 802.1D spanning tree that interoperates with the Linux kernel bridge's STP
- an SNMP AgentX subagent (net-snmp) serving BRIDGE-MIB

```
 h1 ── sw1 (l2swd) ──── sw2 (l2swd) ── h2        each box is a network namespace,
         \                 /                       each line a veth pair
          \               /
           sw3 (Linux kernel bridge, STP on) ── h3

 snmpwalk ─UDP─▶ snmpd (master) ─AgentX─▶ l2sw-agentx ─unix socket─▶ l2swd
```

## Results

All numbers come from veth in network namespaces on a laptop: an i5-9300H under WSL2,
kernel 6.18. There is no real NIC. The files are in [results/local](results/local).

| What | Result |
|---|---|
| STP interop | The triangle converges with **the kernel bridge as root or a nano switch as root**. All three bridges agree on the root, and exactly one port blocks, at the end the 802.1D rules predict. The kernel root sets `topology_change` after a nano TCN. |
| Reconvergence, direct link failure (1 kHz UDP probe, timers 1/6/4 s) | **8.0 s** (8001 ms lost in each of 3 runs) for nano, against 8.2–8.3 s for an all-kernel ring. That is 2 × forward_delay, as 802.1D predicts. |
| Reconvergence, indirect failure | **12.8–13.3 s** for nano, against 12.4–13.8 s for kernel. 802.1D bound: max_age + 2 × forward_delay = 14 s; where the cut falls in the hello cycle sets how much of max_age is left. |
| `--fast-uplink` (non-standard, UplinkFast-style) | **0–1 probes lost (≤ 1 ms)**, against 8 s. |
| Loop without STP | 1 broadcast becomes **~68,000 copies** at one host in 2 s (all-kernel ring: ~282,000), and the count only grows. **With STP: exactly 1 copy.** |
| VLAN isolation (Scapy) | Broadcasts stay in their VLAN and are tagged on the trunk. Single- and double-tagged VLAN-hopping frames from an access port are all dropped and counted. A trunk drops VLANs it doesn't allow, and untagged frames when it has no native VLAN. |
| MAC table lookup, random order | **12 ns at 1k entries, 76 ns at 1M** (34 MB slot array), against 30 and 223 ns for `std::unordered_map` (median of 5 runs). See [mac_bench.txt](results/local/mac_bench.txt). |
| SNMP FDB walk | ~115 µs per row end to end: **10k entries = 1.2 s** (snmpbulkwalk → snmpd → AgentX → subagent → switch). |

### The bug worth reading about

Every functional test passed: ping, Scapy-crafted frames, VLAN isolation, STP. Then the first
reconvergence run received **zero** UDP probes through the nano switches, even before any link was
cut. On the receiver, `/proc/net/snmp` showed `Udp InCsumErrors` = every datagram (1969 of 1969).

**Cause.** veth hands host-stack TCP/UDP over with **CHECKSUM_PARTIAL**: the checksum field holds
only the pseudo-header sum. A kernel bridge keeps that state in the skb. An AF_PACKET switch
forwards bytes, so the receiver saw garbage checksums. The kernel does flag this case, as
`TP_STATUS_CSUMNOTREADY` in `PACKET_AUXDATA`. Ping and Scapy compute their checksums in software,
which is why they passed.

**Fix.** Finish the TCP/UDP checksum when that flag is set.

**Regression tests.** `test_offloaded_checksums_completed` checks that 200 UDP datagrams and 1 MB
of TCP get through. With `--no-csum-fix`, `test_without_checksum_fix_host_traffic_dies` checks that
0 UDP and 0 TCP get through, with ≥ 200 checksum errors.

Two smaller ones are in [docs/NOTES.md](docs/NOTES.md):
- an interface named `h` that iproute2 parses as `help`
- a "storm" that started before the test sent anything: the kernel bridge's own IGMPv3 report,
  sent because multicast snooping was on

## Layout

| Path | What |
|---|---|
| [src/switch.cpp](src/switch.cpp) | AF_PACKET per port, epoll loop, `PACKET_AUXDATA` VLAN recovery, ingress/egress VLAN rules, flooding, netlink carrier events, control socket |
| [src/stp.cpp](src/stp.cpp) | 802.1D-1998 clause 8 state machine, pure logic with an injected clock; BPDU encode/decode |
| [src/mac_table.cpp](src/mac_table.cpp) | open-addressing FDB, backward-shift delete, aging, hard cap |
| [agentx/l2sw_agentx.cpp](agentx/l2sw_agentx.cpp) | net-snmp AgentX subagent for BRIDGE-MIB (dot1dBase, dot1dStp, dot1dTp) |
| [tests/unit_tests.cpp](tests/unit_tests.cpp) | MAC table vs `std::map` (400k random operations); BPDU bytes; STP on a simulated ring: convergence, direct and indirect failure timing, fast uplink, TCN |
| [tests/test_*.py](tests) | pytest + Scapy in namespaces: switching, VLAN, STP-with-kernel, SNMP |
| [tools/](tools) | reconvergence, storm, SNMP-scale measurements; `l2swctl.py` |

## Run it

```bash
# Ubuntu 24.04. With sudo: apt install snmpd snmp libsnmp-dev. Without: scripts/deps.sh ~/l2-deps
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release [-DSNMP_ROOT=~/l2-deps/root] && cmake --build build -j
build/unit_tests
python3 -m venv .venv && .venv/bin/pip install pytest scapy==2.6.1
[SNMP_ROOT=~/l2-deps/root] scripts/run.sh .venv/bin/python -m pytest tests/   # no sudo needed: user namespaces
scripts/run.sh python3 tools/reconverge.py build/l2swd results/local 3
scripts/run.sh .venv/bin/python tools/storm.py build/l2swd results/local 3
```

Run the switch by hand:

```bash
l2swd --name sw1 --ctl /run/l2sw/sw1.sock \
      --port eth1,access=10 --port eth2,trunk=10+20,native=1,cost=4 \
      --stp on --priority 4096 --hello 1 --max-age 6 --fwd-delay 4
tools/l2swctl.py /run/l2sw/sw1.sock stp      # also: fdb, ports, info, flush
```

CI (GitHub Actions) builds release and ASan+UBSan, runs every test under both, and re-runs the
measurements on the runner (`results/ci` in the artifact).

## Not in scope

- **RSTP/MSTP.** The Linux bridge only speaks 802.1D in the kernel (RSTP needs mstpd), so 802.1D
  is what interop requires. `--fast-uplink` shows the gain RSTP's alternate role gives. It is not
  RSTP.
- **Q-BRIDGE-MIB.** BRIDGE-MIB's FDB table has no VLAN index. There is also no SNMP SET.
- **Throughput.** One thread and one syscall per frame, with no PACKET_MMAP ring or batching. This
  is a protocol project, not a fast dataplane.
- LACP, IGMP snooping and port security are not implemented.
