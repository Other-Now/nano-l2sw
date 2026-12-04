// IEEE 802.1D-1998 Spanning Tree Protocol (clause 8), the version the Linux
// kernel bridge implements, so the two interoperate.
//
// Pure logic: no sockets, no clock. The owner calls rx_*() for received BPDUs,
// link_up()/link_down() for carrier changes, and tick(now) regularly. Output goes
// through the callbacks. Times are milliseconds.
#pragma once
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace l2 {

enum class PortState : uint8_t { Disabled = 1, Blocking, Listening, Learning, Forwarding };
const char* to_string(PortState s);

// Bridge ID: 16-bit priority, then the 48-bit MAC. Lower is better.
using BridgeId = uint64_t;
inline BridgeId make_bridge_id(uint16_t prio, uint64_t mac) { return (uint64_t(prio) << 48) | (mac & 0xFFFFFFFFFFFFull); }
std::string bid_str(BridgeId b);  // "8000.0a1b2c3d4e5f", the kernel's format

struct ConfigBpdu {
    bool tc = false, tca = false;
    BridgeId root = 0;
    uint32_t root_cost = 0;
    BridgeId bridge = 0;
    uint16_t port = 0;
    uint32_t message_age = 0, max_age = 0, hello = 0, fwd_delay = 0;  // ms
};

// Wire format (after the 3-byte LLC header 42 42 03).
size_t encode_config(const ConfigBpdu& b, uint8_t* out);  // 35 bytes
size_t encode_tcn(uint8_t* out);                          // 4 bytes
enum class BpduType { Config, Tcn, Ignore };
BpduType decode_bpdu(const uint8_t* p, size_t n, ConfigBpdu* out);

struct StpConfig {
    uint16_t priority = 0x8000;
    uint32_t hello = 2000, max_age = 20000, fwd_delay = 15000, hold = 1000;
    // Non-standard, off by default: when the root port's link goes down and an
    // alternate port already holds root information, forward on it at once
    // instead of listening/learning (the idea behind Cisco UplinkFast and RSTP's
    // alternate-port role). Only correct for a leaf-ish bridge.
    bool fast_uplink = false;
};

class Stp {
public:
    struct Callbacks {
        std::function<void(int port, const uint8_t* bpdu, size_t len)> send;  // LLC payload
        std::function<void(int port, PortState from, PortState to)> state_change;
    };

    // ports are numbered 1..n_ports; costs[i] is the path cost of port i+1.
    Stp(uint64_t bridge_mac, int n_ports, std::vector<uint32_t> costs, StpConfig cfg, Callbacks cb, int64_t now);

    void rx_config(int port, const ConfigBpdu& b, int64_t now);
    void rx_tcn(int port, int64_t now);
    void link_up(int port, int64_t now);
    void link_down(int port, int64_t now);
    void tick(int64_t now);

    // --- state for the data plane, the CLI and SNMP
    PortState state(int port) const { return ports_[port].state; }
    bool topology_change() const { return topology_change_; }
    BridgeId bridge_id() const { return bridge_id_; }
    BridgeId root() const { return designated_root_; }
    uint32_t root_cost() const { return root_path_cost_; }
    int root_port() const { return root_port_; }
    bool is_root() const { return designated_root_ == bridge_id_; }
    uint32_t max_age() const { return max_age_; }
    uint32_t hello() const { return hello_; }
    uint32_t fwd_delay() const { return fwd_delay_; }
    const StpConfig& config() const { return cfg_; }
    uint64_t topology_changes() const { return tc_count_; }
    int64_t last_topology_change() const { return last_tc_; }

    struct PortInfo {
        uint16_t port_id;
        uint32_t path_cost;
        PortState state;
        BridgeId designated_root, designated_bridge;
        uint32_t designated_cost;
        uint16_t designated_port;
        uint64_t fwd_transitions;
        const char* role;  // root / designated / alternate / disabled
    };
    PortInfo port_info(int port) const;
    int n_ports() const { return int(ports_.size()) - 1; }

private:
    struct Timer {
        std::optional<int64_t> at;
        void start(int64_t t) { at = t; }
        void stop() { at.reset(); }
        bool active() const { return at.has_value(); }
        bool expired(int64_t now) {
            if (at && now >= *at) { at.reset(); return true; }
            return false;
        }
    };
    struct Port {
        uint16_t port_id = 0;
        uint32_t path_cost = 0;
        PortState state = PortState::Disabled;
        BridgeId designated_root = 0, designated_bridge = 0;
        uint32_t designated_cost = 0;
        uint16_t designated_port = 0;
        bool topology_change_ack = false, config_pending = false;
        Timer message_age, forward_delay, hold;
        int64_t message_age_expiry_base = 0;  // when the message-age timer would have started at age 0
        uint64_t fwd_transitions = 0;
    };

    bool is_designated(int p) const;
    bool supersedes(int p, const ConfigBpdu& b) const;
    bool should_become_root_port(int p, int rp) const;
    bool should_become_designated(int p) const;
    void become_designated(int p);
    void root_selection();
    void designated_selection();
    void configuration_update() { root_selection(); designated_selection(); }
    void port_state_selection(int64_t now);
    void make_forwarding(int p, int64_t now);
    void make_blocking(int p, int64_t now);
    void set_state(int p, PortState s);
    void topology_change_detection(int64_t now);
    void become_root_bridge(int64_t now);
    void transmit_config(int p, int64_t now);
    void transmit_tcn();
    void config_bpdu_generation(int64_t now);
    void record_config(int p, const ConfigBpdu& b, int64_t now);

    StpConfig cfg_;
    Callbacks cb_;
    std::vector<Port> ports_;  // index 0 unused
    BridgeId bridge_id_;
    BridgeId designated_root_;
    uint32_t root_path_cost_ = 0;
    int root_port_ = 0;
    uint32_t max_age_, hello_, fwd_delay_;  // current values (learned from the root)
    bool topology_change_ = false, topology_change_detected_ = false;
    Timer hello_timer_, tcn_timer_, tc_timer_;
    uint64_t tc_count_ = 0;
    int64_t last_tc_ = 0;
};

}  // namespace l2
