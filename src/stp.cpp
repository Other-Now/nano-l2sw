#include "stp.hpp"

#include <cstdio>

namespace l2 {

const char* to_string(PortState s) {
    switch (s) {
        case PortState::Disabled: return "disabled";
        case PortState::Blocking: return "blocking";
        case PortState::Listening: return "listening";
        case PortState::Learning: return "learning";
        case PortState::Forwarding: return "forwarding";
    }
    return "?";
}

std::string bid_str(BridgeId b) {
    char s[32];
    std::snprintf(s, sizeof s, "%04x.%012llx", unsigned(b >> 48), (unsigned long long)(b & 0xFFFFFFFFFFFFull));
    return s;
}

// ------------------------------------------------------------------ wire format
// Times on the wire are in 1/256 s.
static uint16_t to_wire(uint32_t ms) { return uint16_t((uint64_t(ms) * 256 + 500) / 1000); }
static uint32_t from_wire(uint16_t v) { return uint32_t(uint64_t(v) * 1000 / 256); }
static void put16(uint8_t* p, uint16_t v) { p[0] = v >> 8; p[1] = uint8_t(v); }
static void put32(uint8_t* p, uint32_t v) { put16(p, v >> 16); put16(p + 2, uint16_t(v)); }
static void put64(uint8_t* p, uint64_t v) { put32(p, uint32_t(v >> 32)); put32(p + 4, uint32_t(v)); }
static uint16_t get16(const uint8_t* p) { return uint16_t(p[0] << 8 | p[1]); }
static uint32_t get32(const uint8_t* p) { return uint32_t(get16(p)) << 16 | get16(p + 2); }
static uint64_t get64(const uint8_t* p) { return uint64_t(get32(p)) << 32 | get32(p + 4); }

size_t encode_config(const ConfigBpdu& b, uint8_t* o) {
    put16(o, 0);  // protocol id
    o[2] = 0;     // version: 802.1D
    o[3] = 0x00;  // type: configuration
    o[4] = (b.tc ? 0x01 : 0) | (b.tca ? 0x80 : 0);
    put64(o + 5, b.root);
    put32(o + 13, b.root_cost);
    put64(o + 17, b.bridge);
    put16(o + 25, b.port);
    put16(o + 27, to_wire(b.message_age));
    put16(o + 29, to_wire(b.max_age));
    put16(o + 31, to_wire(b.hello));
    put16(o + 33, to_wire(b.fwd_delay));
    return 35;
}

size_t encode_tcn(uint8_t* o) {
    put16(o, 0);
    o[2] = 0;
    o[3] = 0x80;
    return 4;
}

BpduType decode_bpdu(const uint8_t* p, size_t n, ConfigBpdu* out) {
    if (n < 4 || get16(p) != 0) return BpduType::Ignore;
    if (p[3] == 0x80) return BpduType::Tcn;
    // Type 0x02 is an RST BPDU; an 802.1D bridge ignores it, like Linux does.
    if (p[3] != 0x00 || n < 35) return BpduType::Ignore;
    out->tc = p[4] & 0x01;
    out->tca = p[4] & 0x80;
    out->root = get64(p + 5);
    out->root_cost = get32(p + 13);
    out->bridge = get64(p + 17);
    out->port = get16(p + 25);
    out->message_age = from_wire(get16(p + 27));
    out->max_age = from_wire(get16(p + 29));
    out->hello = from_wire(get16(p + 31));
    out->fwd_delay = from_wire(get16(p + 33));
    return BpduType::Config;
}

// ------------------------------------------------------------------ the protocol
// Function names follow 802.1D-1998 clause 8.6/8.7 (and Linux br_stp.c).

Stp::Stp(uint64_t bridge_mac, int n_ports, std::vector<uint32_t> costs, StpConfig cfg, Callbacks cb, int64_t now)
    : cfg_(cfg), cb_(std::move(cb)), ports_(n_ports + 1) {
    bridge_id_ = make_bridge_id(cfg.priority, bridge_mac);
    designated_root_ = bridge_id_;
    max_age_ = cfg.max_age;
    hello_ = cfg.hello;
    fwd_delay_ = cfg.fwd_delay;
    for (int p = 1; p <= n_ports; ++p) {
        Port& P = ports_[p];
        P.port_id = uint16_t(0x8000 | p);  // priority 0x80, port number p (Linux's default layout)
        P.path_cost = costs.at(p - 1);
        P.state = PortState::Disabled;  // until link_up()
        P.designated_root = bridge_id_;
        P.designated_bridge = bridge_id_;
        P.designated_port = P.port_id;
    }
    port_state_selection(now);
    config_bpdu_generation(now);
    hello_timer_.start(now + hello_);
}

bool Stp::is_designated(int p) const {
    return ports_[p].designated_bridge == bridge_id_ && ports_[p].designated_port == ports_[p].port_id;
}

// 8.6.2.2: is the received information better than what this port holds?
bool Stp::supersedes(int p, const ConfigBpdu& b) const {
    const Port& P = ports_[p];
    if (b.root != P.designated_root) return b.root < P.designated_root;
    if (b.root_cost != P.designated_cost) return b.root_cost < P.designated_cost;
    if (b.bridge != P.designated_bridge) return b.bridge < P.designated_bridge;
    if (b.bridge != bridge_id_) return true;  // same designated bridge: accept its news (Linux does too)
    return b.port <= P.designated_port;
}

void Stp::record_config(int p, const ConfigBpdu& b, int64_t now) {
    Port& P = ports_[p];
    P.designated_root = b.root;
    P.designated_cost = b.root_cost;
    P.designated_bridge = b.bridge;
    P.designated_port = b.port;
    // The information expires max_age after the root sent it.
    P.message_age_expiry_base = now - b.message_age;
    P.message_age.start(now + int64_t(b.max_age) - b.message_age);
}

bool Stp::should_become_root_port(int p, int rp) const {
    const Port& P = ports_[p];
    if (is_designated(p) || P.state == PortState::Disabled) return false;
    if (P.designated_root >= bridge_id_) return false;  // offers no better root than ourselves
    if (!rp) return true;
    const Port& R = ports_[rp];
    if (P.designated_root != R.designated_root) return P.designated_root < R.designated_root;
    uint32_t pc = P.designated_cost + P.path_cost, rc = R.designated_cost + R.path_cost;
    if (pc != rc) return pc < rc;
    if (P.designated_bridge != R.designated_bridge) return P.designated_bridge < R.designated_bridge;
    if (P.designated_port != R.designated_port) return P.designated_port < R.designated_port;
    return P.port_id < R.port_id;
}

void Stp::root_selection() {
    int rp = 0;
    for (int p = 1; p <= n_ports(); ++p)
        if (should_become_root_port(p, rp)) rp = p;
    root_port_ = rp;
    if (!rp) {
        designated_root_ = bridge_id_;
        root_path_cost_ = 0;
    } else {
        designated_root_ = ports_[rp].designated_root;
        root_path_cost_ = ports_[rp].designated_cost + ports_[rp].path_cost;
    }
}

bool Stp::should_become_designated(int p) const {
    const Port& P = ports_[p];
    if (is_designated(p)) return true;
    if (P.designated_root != designated_root_) return true;
    if (root_path_cost_ != P.designated_cost) return root_path_cost_ < P.designated_cost;
    if (bridge_id_ != P.designated_bridge) return bridge_id_ < P.designated_bridge;
    return P.port_id < P.designated_port;
}

void Stp::become_designated(int p) {
    Port& P = ports_[p];
    P.designated_root = designated_root_;
    P.designated_cost = root_path_cost_;
    P.designated_bridge = bridge_id_;
    P.designated_port = P.port_id;
}

void Stp::designated_selection() {
    for (int p = 1; p <= n_ports(); ++p)
        if (ports_[p].state != PortState::Disabled && should_become_designated(p)) become_designated(p);
}

void Stp::set_state(int p, PortState s) {
    PortState old = ports_[p].state;
    if (old == s) return;
    ports_[p].state = s;
    if (s == PortState::Forwarding) ++ports_[p].fwd_transitions;
    if (cb_.state_change) cb_.state_change(p, old, s);
}

void Stp::make_forwarding(int p, int64_t now) {
    Port& P = ports_[p];
    if (P.state == PortState::Blocking) {
        set_state(p, PortState::Listening);
        P.forward_delay.start(now + fwd_delay_);
    }
}

void Stp::make_blocking(int p, int64_t now) {
    Port& P = ports_[p];
    if (P.state != PortState::Disabled && P.state != PortState::Blocking) {
        if (P.state == PortState::Forwarding || P.state == PortState::Learning) topology_change_detection(now);
        set_state(p, PortState::Blocking);
        P.forward_delay.stop();
    }
}

void Stp::port_state_selection(int64_t now) {
    for (int p = 1; p <= n_ports(); ++p) {
        Port& P = ports_[p];
        if (P.state == PortState::Disabled) continue;
        if (p == root_port_) {
            P.config_pending = false;
            P.topology_change_ack = false;
            make_forwarding(p, now);
        } else if (is_designated(p)) {
            P.message_age.stop();
            make_forwarding(p, now);
        } else {
            P.config_pending = false;
            P.topology_change_ack = false;
            make_blocking(p, now);
        }
    }
}

void Stp::topology_change_detection(int64_t now) {
    ++tc_count_;
    last_tc_ = now;
    if (is_root()) {
        topology_change_ = true;
        tc_timer_.start(now + cfg_.max_age + cfg_.fwd_delay);
    } else if (!topology_change_detected_) {
        transmit_tcn();
        tcn_timer_.start(now + cfg_.hello);
    }
    topology_change_detected_ = true;
}

void Stp::become_root_bridge(int64_t now) {
    max_age_ = cfg_.max_age;
    hello_ = cfg_.hello;
    fwd_delay_ = cfg_.fwd_delay;
    topology_change_detection(now);
    tcn_timer_.stop();
    config_bpdu_generation(now);
    hello_timer_.start(now + hello_);
}

void Stp::transmit_config(int p, int64_t now) {
    Port& P = ports_[p];
    if (P.hold.active()) {  // at most one BPDU per hold time per port
        P.config_pending = true;
        return;
    }
    ConfigBpdu b;
    b.root = designated_root_;
    b.root_cost = root_path_cost_;
    b.bridge = bridge_id_;
    b.port = P.port_id;
    if (is_root()) {
        b.message_age = 0;
    } else {
        // Age of the root's information we are relaying, plus one wire unit.
        b.message_age = uint32_t(now - ports_[root_port_].message_age_expiry_base) + 4;
    }
    b.max_age = max_age_;
    b.hello = hello_;
    b.fwd_delay = fwd_delay_;
    b.tc = topology_change_;
    b.tca = P.topology_change_ack;
    if (b.message_age >= max_age_) return;  // stale: don't propagate
    uint8_t buf[64];
    size_t n = encode_config(b, buf);
    if (cb_.send) cb_.send(p, buf, n);
    P.topology_change_ack = false;
    P.config_pending = false;
    P.hold.start(now + cfg_.hold);
}

void Stp::transmit_tcn() {
    if (!root_port_) return;
    uint8_t buf[8];
    size_t n = encode_tcn(buf);
    if (cb_.send) cb_.send(root_port_, buf, n);
}

void Stp::config_bpdu_generation(int64_t now) {
    for (int p = 1; p <= n_ports(); ++p)
        if (ports_[p].state != PortState::Disabled && is_designated(p)) transmit_config(p, now);
}

// 8.7.1
void Stp::rx_config(int p, const ConfigBpdu& b, int64_t now) {
    if (p < 1 || p > n_ports() || ports_[p].state == PortState::Disabled) return;
    bool was_root = is_root();
    if (supersedes(p, b)) {
        record_config(p, b, now);
        configuration_update();
        port_state_selection(now);
        if (!is_root() && was_root) {
            hello_timer_.stop();
            if (topology_change_detected_) {
                tc_timer_.stop();
                transmit_tcn();
                tcn_timer_.start(now + cfg_.hello);
            }
        }
        if (p == root_port_) {
            max_age_ = b.max_age;  // the root's timers rule the whole tree
            hello_ = b.hello;
            fwd_delay_ = b.fwd_delay;
            topology_change_ = b.tc;
            config_bpdu_generation(now);
            if (b.tca) {
                topology_change_detected_ = false;
                tcn_timer_.stop();
            }
        }
    } else if (is_designated(p)) {
        // Someone with worse information on our segment: tell them ours.
        transmit_config(p, now);
    }
}

// 8.7.2
void Stp::rx_tcn(int p, int64_t now) {
    if (p < 1 || p > n_ports() || ports_[p].state == PortState::Disabled) return;
    if (is_designated(p)) {
        topology_change_detection(now);
        ports_[p].topology_change_ack = true;
        transmit_config(p, now);
    }
}

void Stp::link_up(int p, int64_t now) {
    Port& P = ports_[p];
    if (P.state != PortState::Disabled) return;
    become_designated(p);
    set_state(p, PortState::Blocking);
    P.topology_change_ack = P.config_pending = false;
    P.message_age.stop();
    P.forward_delay.stop();
    P.hold.stop();
    configuration_update();
    port_state_selection(now);
}

void Stp::link_down(int p, int64_t now) {
    Port& P = ports_[p];
    if (P.state == PortState::Disabled) return;
    bool was_root = is_root();
    int old_rp = root_port_;
    become_designated(p);
    PortState old = P.state;
    set_state(p, PortState::Disabled);
    if (old == PortState::Forwarding || old == PortState::Learning) topology_change_detection(now);
    P.topology_change_ack = P.config_pending = false;
    P.message_age.stop();
    P.forward_delay.stop();
    P.hold.stop();
    configuration_update();
    port_state_selection(now);
    if (is_root() && !was_root) become_root_bridge(now);

    if (cfg_.fast_uplink && p == old_rp && root_port_ && root_port_ != p &&
        ports_[root_port_].state != PortState::Forwarding) {
        // The alternate port already had the root's BPDUs, so its far end is the
        // designated (forwarding) port of a segment that leads to the root. Skip
        // listening/learning; announce a topology change so tables re-learn.
        ports_[root_port_].forward_delay.stop();
        set_state(root_port_, PortState::Forwarding);
        topology_change_detection(now);
    }
}

void Stp::tick(int64_t now) {
    if (hello_timer_.expired(now)) {  // 8.7.6 (root only)
        config_bpdu_generation(now);
        hello_timer_.start(now + cfg_.hello);
    }
    if (tcn_timer_.expired(now)) {  // 8.7.7
        transmit_tcn();
        tcn_timer_.start(now + cfg_.hello);
    }
    if (tc_timer_.expired(now)) {  // 8.7.8
        topology_change_detected_ = false;
        topology_change_ = false;
    }
    for (int p = 1; p <= n_ports(); ++p) {
        Port& P = ports_[p];
        if (P.message_age.expired(now)) {  // 8.7.5: the information on this port timed out
            bool was_root = is_root();
            become_designated(p);
            configuration_update();
            port_state_selection(now);
            if (is_root() && !was_root) become_root_bridge(now);
        }
        if (P.forward_delay.expired(now)) {  // 8.7.4
            if (P.state == PortState::Listening) {
                set_state(p, PortState::Learning);
                P.forward_delay.start(now + fwd_delay_);
            } else if (P.state == PortState::Learning) {
                set_state(p, PortState::Forwarding);
                for (int q = 1; q <= n_ports(); ++q)
                    if (is_designated(q)) { topology_change_detection(now); break; }
            }
        }
        if (P.hold.expired(now) && P.config_pending) transmit_config(p, now);  // 8.7.9
    }
}

Stp::PortInfo Stp::port_info(int p) const {
    const Port& P = ports_[p];
    const char* role = P.state == PortState::Disabled ? "disabled"
                       : p == root_port_              ? "root"
                       : is_designated(p)             ? "designated"
                                                      : "alternate";
    return {P.port_id, P.path_cost, P.state, P.designated_root, P.designated_bridge,
            P.designated_cost, P.designated_port, P.fwd_transitions, role};
}

}  // namespace l2
