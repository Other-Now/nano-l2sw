# nano-l2sw study notes

Read this the day before an interview. Every section points at the code that does it.

## 1. The forwarding path ([src/switch.cpp](../src/switch.cpp) `handle_frame`)

One AF_PACKET socket per port, all in one epoll loop, single-threaded. Per frame:

1. **Get the VLAN tag.** veth (like most NICs) *strips* the 802.1Q tag on receive and hands
   it over as metadata. Without `PACKET_AUXDATA` every frame on a trunk looks untagged.
   With it, `tp_status & TP_STATUS_VLAN_VALID` + `tp_vlan_tci`. If the tag is still in-band
   (rx-vlan offload off), strip it by hand.
2. **Link-local?** `01:80:C2:00:00:0X` is never forwarded. `...:00` with LLC `42 42 03` is a
   BPDU, which goes to STP.
3. **Ingress VLAN.**
   - Access port: a tagged frame is dropped (that's the VLAN-hopping defence), and the VLAN is
     the port's access VLAN.
   - Trunk: an untagged frame goes to the native VLAN, or is dropped if there is none. A tagged
     frame must carry an allowed VID.
4. **Port state.** In Learning or Forwarding, learn `(vid, src MAC) -> port`. Only Forwarding
   continues past this point.
5. **Destination.**
   - Known unicast is sent out its one port. If that is the ingress port, the frame is filtered.
   - Unknown unicast, broadcast and multicast are flooded to every *other* forwarding port in
     the VLAN.
6. **Egress.** An access port sends untagged. A trunk sends tagged, unless the VLAN is the
   native one.

Interview one-liners:
- "A switch learns from the **source**, forwards on the **destination**."
- "Unknown unicast floods. That's why a MAC table overflow attack turns a switch into a hub."
  That is why the table has a hard cap (`--fdb-max`) and counts `full_drops`
  (dot1dTpLearnedEntryDiscards).
- Station move: the same MAC appears on a new port, so the entry is overwritten (`fdb_moves`).
- Aging: entries unseen for 300 s are removed. During an STP topology change the aging time
  drops to forward_delay (802.1D 8.3.5), so stale entries clear quickly after a re-route.

## 2. The MAC table ([src/mac_table.cpp](../src/mac_table.cpp))

- Key = `vid << 48 | mac`. The slot is 16 bytes (key, last-seen ms, port).
- Open addressing with linear probing, kept at most 50 % full. The hash is the splitmix64
  finalizer, because one vendor's MACs share their top 3 bytes.
- **Backward-shift delete**: no tombstones. On erase, walk forward and pull back any entry
  whose home slot is not cyclically in `(hole, j]`. Aging deletes in a sweep, so the sweep
  re-checks slot `i` after an erase (an entry may have shifted into it).
- Tested with 400k random learn/lookup/erase/age operations against `std::map` in
  [tests/unit_tests.cpp](../tests/unit_tests.cpp).
- Why not `std::unordered_map`? It is node-based, so a lookup chases a pointer to a heap node:
  two cache misses where this needs one. See `results/local/mac_bench.txt`. Hardware does the
  same job with a hash into SRAM/TCAM buckets.

## 3. Spanning tree, 802.1D-1998 ([src/stp.cpp](../src/stp.cpp))

**Why it exists.** Ethernet frames have no TTL. In a loop one broadcast circulates forever, and
every switch floods each copy, so it multiplies. See `results/local/storm.txt`: one frame
becomes tens of thousands of copies in 2 s. MAC tables also thrash, because the same source is
seen on two ports.

**Algorithm.**
1. Elect the **root bridge**: the lowest bridge ID, which is 16-bit priority then MAC.
2. Each non-root bridge picks its **root port**: the lowest (root path cost, designated bridge ID,
   designated port ID, own port ID).
3. Each segment gets one **designated port**: the one offering the best path to the root.
4. Every other port **blocks**. In a triangle exactly one port blocks: on the segment between the
   two non-roots, at the end of the bridge with the higher ID. The test asserts exactly this.

The priority vector compares in order (root ID, root path cost, sender bridge ID, sender port
ID), lowest wins. `supersedes()` / `should_become_root_port()` are that comparison.

**BPDUs.**
- 802.3 length frame, LLC `42 42 03`, to `01:80:C2:00:00:00`.
- A Config BPDU is 35 bytes: flags TC/TCA, root ID, cost, bridge ID, port ID, message age,
  max age, hello, forward delay. Times are in 1/256 s.
- A TCN BPDU is 4 bytes.
- The root sends a Config BPDU every hello time. Other bridges *relay* it when it arrives on
  their root port, with message age +1.

**Port states.**
- Blocking → Listening (forward_delay) → Learning (forward_delay) → Forwarding.
- Listening is there so the new topology settles before frames move. Learning fills the MAC
  table so the port doesn't flood everything when it opens.

**Timers.**
- Hello 2 s, max age 20 s, forward delay 15 s by default. The lab uses 1/6/4.
- The **root's** timers apply tree-wide: they are carried in every BPDU.
- Stored info on a port expires max_age after the root sent it (the message-age timer).

**Failure cases** (measured in `results/local/reconverge.txt`):
- *Direct*: you see your root port's carrier drop. The alternate becomes root port at once, but
  still has to go listening → learning. **Outage = 2 × forward_delay** (8 s in the lab, 30 s
  with default timers).
- *Indirect*: the failure is elsewhere. The upstream bridge now claims to be root. You
  **ignore** its inferior BPDU (802.1D accepts only better info) until your stored info ages
  out. **Outage ≤ max_age + 2 × forward_delay** (14 s here, 50 s with defaults).
- That is why RSTP (802.1w) exists: proposal/agreement handshakes and alternate/backup port
  roles bring it down to under a second. Linux's kernel bridge does **only** 802.1D. RSTP needs
  `mstpd` in user space. So interop with the kernel means 802.1D, which is what this implements.

**Topology change.**
- When a port starts or stops forwarding, the non-root sends a TCN on its root port every hello
  until a Config BPDU comes back with TCA.
- The root then sets TC in its BPDUs for max_age + forward_delay.
- Every bridge seeing TC ages its MAC table at forward_delay instead of 300 s.
- The STP test checks that **the kernel root sets topology_change after our TCN**, which proves
  the TCN wire format interoperates.

**`--fast-uplink` (non-standard, off by default).** If the root port's link dies and an
alternate port already holds root info, that port forwards immediately. This is the UplinkFast
idea, and RSTP's alternate role. It is safe on a leaf bridge: the far end of the alternate
segment is already the designated, forwarding port. The measured outage drops from about 8 s to
about 20 ms. Cisco's version also floods dummy frames so upstream MAC tables re-learn; this one
relies on TC short aging.

## 4. The checksum bug (the story to tell)

**Symptom.**
- Every test passed: ping, Scapy-crafted frames, VLAN isolation, STP.
- The first reconvergence run then received **zero** UDP probes through the nano switches, even
  before any link was cut. The kernel-bridge reference run was fine.
- `/proc/net/snmp` on the receiver: `Udp InCsumErrors` = every datagram.

**Cause.**
- A host's TCP/UDP stack on veth leaves checksum completion to "the NIC" (CHECKSUM_PARTIAL). The
  checksum field holds only the pseudo-header sum.
- A kernel bridge passes the skb with that state attached, and the final device fills the sum in.
- An AF_PACKET switch gets **bytes**. The kernel flags the case in `PACKET_AUXDATA` as
  `TP_STATUS_CSUMNOTREADY`, which I ignored, so I forwarded a wrong checksum.
- ICMP (ping) and Scapy compute their checksums in software, which is why they passed.

**Fix.** When `TP_STATUS_CSUMNOTREADY` is set, recompute the TCP/UDP checksum over IPv4/IPv6
before forwarding (`complete_l4_checksum`, counted in `csum_fixed`).

**Regression test.** `test_offloaded_checksums_completed` sends 200 UDP datagrams and 1 MB of TCP
from host stacks. `test_without_checksum_fix_host_traffic_dies` runs `--no-csum-fix` and asserts
the failure: 0 UDP, 0 TCP, ≥ 200 InCsumErrors.

**Lesson.** Test with the traffic real hosts send, not only with crafted packets. It is the same
class of bug as any user-space dataplane (DPDK, a TAP-based VPN) meeting offloads.

## 5. Two lab traps worth mentioning

- **iproute2 abbreviations.** An interface named `h` made `ip link set h up` print the
  `ip link help` usage, because `h` is read as `help`. Always write `ip link set dev NAME`.
- **The storm that started itself.** With STP off, the triangle was already storming before the
  test injected anything. A capture showed the kernel bridge's own `br0` sending an IGMPv3 report
  to 224.0.0.22 (it joins 224.0.0.106 for multicast-router discovery while snooping is on). The
  lab now sets `mcast_snooping 0`. The lesson: any multicast, including the bridge's own,
  becomes a storm in an unprotected loop.

## 6. SNMP / AgentX ([agentx/l2sw_agentx.cpp](../agentx/l2sw_agentx.cpp))

- **snmpd** is the master agent. It owns UDP 161 (1161 in the lab), communities and access
  control.
- **AgentX** (RFC 2741) lets a separate process register a subtree, here
  `1.3.6.1.2.1.17` (BRIDGE-MIB, RFC 4188), over a unix socket.
- The subagent asks l2swd for `info/ports/stp/fdb` over l2swd's control socket. It builds a
  sorted `std::map<OID, value>`, rebuilt at most every 500 ms. GET is an exact lookup, GETNEXT is
  `upper_bound`, and the agent library turns GETBULK into GETNEXTs.
- Why a separate process? The switch stays single-threaded, with no SNMP library in the
  dataplane. If the subagent crashes, forwarding doesn't stop.

Objects served:

| Group | OIDs |
|---|---|
| dot1dBase | BridgeAddress, NumPorts, Type, PortTable |
| dot1dStp | ProtocolSpecification=ieee8021d(3), Priority, TimeSinceTopologyChange, TopChanges, DesignatedRoot, RootCost, RootPort, timers in centiseconds, PortTable (state 1–5, designated root/bridge/port, ForwardTransitions) |
| dot1dTp | LearnedEntryDiscards, AgingTime, FdbTable (indexed by the 6 MAC octets), PortTable (in/out frames, discards) |

Limits:
- **BRIDGE-MIB has no VLAN index.** Per-VLAN FDB is Q-BRIDGE-MIB (dot1qTpFdbTable), which is not
  implemented. If a MAC is in two VLANs, the first one wins.
- Read-only: no SET.
- Cost: an FDB walk takes about 115 µs per row through snmpd → AgentX → subagent (see
  `snmp_scale.txt`), so 10k entries take about 1.2 s. Real switches have the same problem, which
  is why streaming telemetry (gNMI) replaced polling for big tables.

## 7. What it is not (say this before they ask)

- 802.1D only: no RSTP/MSTP, no LACP, no IGMP snooping, no port security.
- One thread, one `recvmsg`/`send` per frame: no `PACKET_MMAP`/TPACKET_V3 ring, no batching. It
  is a correctness/protocol project, not a throughput one.
- All numbers come from veth in network namespaces on a WSL2 laptop (and GitHub CI). There is no
  real NIC.
