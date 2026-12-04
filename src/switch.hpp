#pragma once
#include <bitset>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "mac_table.hpp"
#include "stp.hpp"

namespace l2 {

struct PortConfig {
    std::string ifname;
    bool trunk = false;
    uint16_t access_vid = 1;           // access port: the one VLAN
    std::vector<uint16_t> trunk_vids;  // trunk: allowed VLANs (tagged)
    uint16_t native_vid = 0;           // trunk: untagged frames map here; 0 = drop untagged
    uint32_t cost = 2;                 // STP path cost (Linux gives a 10G veth cost 2)
};

struct SwitchConfig {
    std::string name = "sw";
    std::vector<PortConfig> ports;
    bool stp = true;
    StpConfig stp_cfg;
    uint32_t aging_ms = 300000;
    size_t fdb_max = 65536;
    bool csum_fix = true;  // --no-csum-fix: forward offloaded checksums unfinished (to show the bug)
    std::string ctl_path;  // unix socket for l2swctl / the AgentX subagent
};

class Switch {
public:
    explicit Switch(SwitchConfig cfg);
    ~Switch();
    void run();  // never returns
    void stop() { stop_ = true; }

private:
    struct Port {
        PortConfig cfg;
        int ifindex = 0;
        int fd = -1;
        uint64_t mac = 0;
        bool link = false;
        std::bitset<4096> vlans;
        uint64_t rx = 0, tx = 0, rx_drop_vlan = 0, rx_drop_state = 0, bpdu_rx = 0, bpdu_tx = 0, csum_fixed = 0;
    };

    void open_port(Port& p, int index);
    void open_netlink();
    void open_ctl();
    void on_port_readable(int i);
    void on_netlink();
    void on_ctl();
    void handle_frame(int in, uint8_t* f, size_t n, bool tag_valid, uint16_t tci, bool csum_partial);
    void send_on(int out, const uint8_t* f, size_t n, uint16_t vid);
    void send_bpdu(int port, const uint8_t* llc_payload, size_t len);
    PortState state(int i) const;
    void set_link(int i, bool up);
    std::string cmd(const std::string& line);

    SwitchConfig cfg_;
    std::vector<Port> ports_;  // index 0 unused: ports are 1..n like STP and BRIDGE-MIB
    MacTable fdb_;
    std::unique_ptr<Stp> stp_;
    int ep_ = -1, nl_ = -1, ctl_ = -1;
    bool stop_ = false;
    uint64_t bridge_mac_ = 0;
    uint64_t flooded_ = 0, forwarded_ = 0, filtered_ = 0;
};

int64_t now_ms();

}  // namespace l2
