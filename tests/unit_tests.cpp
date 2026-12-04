// Unit tests: MAC table vs a reference map, BPDU wire format, and STP on a
// simulated network of bridges with a fake clock.
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <memory>
#include <map>
#include <random>
#include <unordered_map>

#include "mac_table.hpp"
#include "stp.hpp"

using namespace l2;

static int fails = 0, checks = 0;
#define CHECK(c)                                                              \
    do {                                                                      \
        ++checks;                                                             \
        if (!(c)) { ++fails; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } \
    } while (0)

// ------------------------------------------------------------------ MAC table
static void test_mac_basic() {
    MacTable t(8);
    CHECK(t.lookup(1, 0xaabbccddeeff) == 0);
    CHECK(t.learn(1, 0xaabbccddeeff, 3, 100));
    CHECK(t.lookup(1, 0xaabbccddeeff) == 3);
    CHECK(t.lookup(2, 0xaabbccddeeff) == 0);  // per-VLAN
    t.learn(1, 0xaabbccddeeff, 4, 200);       // station moved
    CHECK(t.lookup(1, 0xaabbccddeeff) == 4);
    CHECK(t.moves() == 1);
    for (uint64_t m = 1; m <= 7; ++m) CHECK(t.learn(1, m, 1, 300));
    CHECK(t.size() == 8);
    CHECK(!t.learn(1, 99, 1, 300));  // full: the cap holds
    CHECK(t.full_drops() == 1);
    CHECK(t.age(400, 150) == 1);     // only the entry last seen at 200 is >= 150 ms old... and none at 300
    CHECK(t.lookup(1, 0xaabbccddeeff) == 0);
    CHECK(t.flush_port(1) == 7);
    CHECK(t.size() == 0);
}

// Random learn/erase/age against std::map: catches backward-shift-delete bugs.
static void test_mac_vs_reference() {
    std::mt19937_64 rng(42);
    MacTable t(4096);
    std::map<std::pair<uint16_t, uint64_t>, std::pair<uint16_t, uint32_t>> ref;
    uint32_t now = 0;
    for (int op = 0; op < 400000; ++op) {
        now += 1;
        uint16_t vid = uint16_t(1 + rng() % 3);
        uint64_t mac = rng() % 3000;  // small space -> many hits and collisions
        int r = int(rng() % 100);
        if (r < 60) {
            uint16_t port = uint16_t(1 + rng() % 8);
            auto key = std::make_pair(vid, mac);
            bool fits = ref.count(key) || ref.size() < 4096;
            CHECK(t.learn(vid, mac, port, now) == fits);
            if (fits) ref[key] = {port, now};
        } else if (r < 85) {
            auto it = ref.find({vid, mac});
            uint16_t want = it == ref.end() ? 0 : it->second.first;
            if (t.lookup(vid, mac) != want) { CHECK(false); return; }
        } else if (r < 99) {
            CHECK(t.erase(vid, mac) == (ref.erase({vid, mac}) == 1));
        } else {
            size_t n = 0;
            for (auto it = ref.begin(); it != ref.end();)
                if (now - it->second.second >= 2000) { it = ref.erase(it); ++n; }
                else ++it;
            CHECK(t.age(now, 2000) == n);
        }
        if (t.size() != ref.size()) { CHECK(false); return; }
    }
    for (auto& [k, v] : ref) CHECK(t.lookup(k.first, k.second) == v.first);
}

// ------------------------------------------------------------------ BPDU wire format
static void test_bpdu_roundtrip() {
    ConfigBpdu b;
    b.tc = true;
    b.tca = false;
    b.root = make_bridge_id(0x1000, 0x020000000001);
    b.root_cost = 4;
    b.bridge = make_bridge_id(0x8000, 0x020000000002);
    b.port = 0x8002;
    b.message_age = 1000;
    b.max_age = 6000;
    b.hello = 1000;
    b.fwd_delay = 4000;
    uint8_t buf[64];
    CHECK(encode_config(b, buf) == 35);
    // Byte layout as in 802.1D 9.3.1: flags at 4, root id at 5, max age at 29 (6 s = 6*256 = 0x0600).
    CHECK(buf[3] == 0x00 && buf[4] == 0x01);
    CHECK(buf[5] == 0x10 && buf[6] == 0x00 && buf[12] == 0x01);
    CHECK(buf[29] == 0x06 && buf[30] == 0x00);
    ConfigBpdu d;
    CHECK(decode_bpdu(buf, 35, &d) == BpduType::Config);
    CHECK(d.tc && !d.tca && d.root == b.root && d.root_cost == 4 && d.bridge == b.bridge && d.port == 0x8002);
    CHECK(d.message_age == 1000 && d.max_age == 6000 && d.hello == 1000 && d.fwd_delay == 4000);
    CHECK(decode_bpdu(buf, 20, &d) == BpduType::Ignore);  // truncated
    CHECK(encode_tcn(buf) == 4 && decode_bpdu(buf, 4, &d) == BpduType::Tcn);
    buf[3] = 0x02;  // RST BPDU: an 802.1D bridge ignores it
    CHECK(decode_bpdu(buf, 36, &d) == BpduType::Ignore);
    CHECK(bid_str(b.root) == "1000.020000000001");
}

// ------------------------------------------------------------------ STP on a simulated network
struct Net {
    struct End { int br, port; };
    struct Msg { int br, port; std::vector<uint8_t> data; };
    std::vector<std::unique_ptr<Stp>> br;
    std::map<std::pair<int, int>, End> wire;  // (bridge, port) -> far end
    std::map<std::pair<int, int>, bool> up;
    std::deque<Msg> q;
    int64_t now = 0;
    int tc_seen_at_root = 0;

    int add(uint16_t prio, uint64_t mac, int nports, bool fast = false) {
        StpConfig c;
        c.priority = prio;
        c.hello = 1000; c.max_age = 6000; c.fwd_delay = 4000;
        c.fast_uplink = fast;
        int id = int(br.size());
        Stp::Callbacks cb;
        cb.send = [this, id](int p, const uint8_t* d, size_t n) {
            auto it = wire.find({id, p});
            if (it == wire.end() || !up[{id, p}]) return;
            q.push_back({it->second.br, it->second.port, std::vector<uint8_t>(d, d + n)});
        };
        br.push_back(std::make_unique<Stp>(mac, nports, std::vector<uint32_t>(nports, 2), c, cb, now));
        return id;
    }
    void link(int a, int pa, int b, int pb) {
        wire[{a, pa}] = {b, pb};
        wire[{b, pb}] = {a, pa};
        set_link(a, pa, b, pb, true);
    }
    void set_link(int a, int pa, int b, int pb, bool on) {
        up[{a, pa}] = up[{b, pb}] = on;
        if (on) { br[a]->link_up(pa, now); br[b]->link_up(pb, now); }
        else { br[a]->link_down(pa, now); br[b]->link_down(pb, now); }
    }
    void run(int64_t ms) {
        for (int64_t end = now + ms; now < end; now += 10) {
            while (!q.empty()) {
                Msg m = std::move(q.front());
                q.pop_front();
                ConfigBpdu b;
                switch (decode_bpdu(m.data.data(), m.data.size(), &b)) {
                    case BpduType::Config: br[m.br]->rx_config(m.port, b, now); break;
                    case BpduType::Tcn: br[m.br]->rx_tcn(m.port, now); break;
                    default: break;
                }
            }
            for (auto& b : br) b->tick(now);
        }
    }
    // Time until bridge b's port p is forwarding.
    int64_t until_forwarding(int b, int p, int64_t limit) {
        int64_t t0 = now;
        while (br[b]->state(p) != PortState::Forwarding && now - t0 < limit) run(10);
        return now - t0;
    }
};

// Ring: A(prio 0x1000) - B(0x2000) - C(0x8000) - A. A is root; C's port to B is the alternate.
//   A.p1 - B.p1,  B.p2 - C.p1,  C.p2 - A.p2
static void ring(Net& n, bool fast = false) {
    n.add(0x1000, 0x0a, 2);
    n.add(0x2000, 0x0b, 2);
    n.add(0x8000, 0x0c, 2, fast);
    n.link(0, 1, 1, 1);
    n.link(1, 2, 2, 1);
    n.link(2, 2, 0, 2);
}

static void test_stp_ring_converges() {
    Net n;
    ring(n);
    n.run(12000);  // 2 x fwd_delay plus slack
    for (auto& b : n.br) CHECK(b->root() == n.br[0]->bridge_id());
    CHECK(n.br[0]->is_root());
    CHECK(n.br[1]->root_port() == 1 && n.br[2]->root_port() == 2);
    CHECK(n.br[0]->state(1) == PortState::Forwarding && n.br[0]->state(2) == PortState::Forwarding);
    CHECK(n.br[1]->state(2) == PortState::Forwarding);  // B is designated on B-C (lower ID than C)
    CHECK(n.br[2]->state(1) == PortState::Blocking);    // C's alternate: the one blocked port
    CHECK(std::string(n.br[2]->port_info(1).role) == "alternate");
}

static void test_stp_direct_failure() {
    Net n;
    ring(n);
    n.run(12000);
    n.set_link(2, 2, 0, 2, false);  // C loses its root port; C sees the carrier drop
    CHECK(n.br[2]->root_port() == 1);
    CHECK(n.br[2]->state(1) == PortState::Listening);
    int64_t t = n.until_forwarding(2, 1, 20000);
    CHECK(t >= 8000 && t <= 8100);  // listening + learning = 2 x fwd_delay
}

static void test_stp_fast_uplink() {
    Net n;
    ring(n, true);
    n.run(12000);
    n.set_link(2, 2, 0, 2, false);
    CHECK(n.br[2]->state(1) == PortState::Forwarding);  // at once, no listening/learning
    n.run(3000);
    CHECK(n.br[0]->topology_change());  // the TCN reached the root, which now flags TC
}

static void test_stp_indirect_failure() {
    Net n;
    ring(n);
    n.run(12000);
    // A-B fails. C does not see a carrier change: its stored info on C.p1 (from B,
    // "root A via cost 2") must age out (max_age) before it takes over B-C.
    n.set_link(0, 1, 1, 1, false);
    int64_t t = n.until_forwarding(2, 1, 30000);
    CHECK(t >= 8000 && t <= 14100);  // 802.1D: up to max_age + 2 x fwd_delay
    std::printf("  indirect failure: C.p1 forwarding after %lld ms\n", (long long)t);
    n.run(2000);
    CHECK(n.br[1]->root_port() == 2);  // B now reaches A through C
}

static void test_stp_tcn_flow() {
    Net n;
    ring(n);
    n.run(12000);
    n.run(12000);  // let the start-up topology change expire (max_age + fwd_delay)
    CHECK(!n.br[0]->topology_change());
    uint64_t before = n.br[0]->topology_changes();
    // C gets a new forwarding port: a host-facing port coming up is a topology change.
    n.br[1]->link_down(2, n.now);
    n.up[{1, 2}] = n.up[{2, 1}] = false;
    n.br[2]->link_down(1, n.now);
    n.run(200);
    CHECK(n.br[0]->topology_changes() > before);  // B's TCN reached A
    CHECK(n.br[0]->topology_change());
    n.run(1500);
    CHECK(n.br[2]->topology_change());  // and A's TC flag came back down to C
}

int main() {
    test_mac_basic();
    test_mac_vs_reference();
    test_bpdu_roundtrip();
    test_stp_ring_converges();
    test_stp_direct_failure();
    test_stp_fast_uplink();
    test_stp_indirect_failure();
    test_stp_tcn_flow();
    std::printf("%d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
