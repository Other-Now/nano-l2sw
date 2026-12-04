// l2sw-agentx: a net-snmp AgentX subagent that serves BRIDGE-MIB (RFC 4188) for l2swd.
//
//   snmpd (master, "master agentx")  <--AgentX-->  l2sw-agentx  <--unix socket-->  l2swd
//
// The switch stays single-threaded and SNMP-free: this process asks it for
// "info", "ports", "stp" and "fdb" over its control socket, turns the answers
// into a sorted OID -> value map, and answers GET / GETNEXT from that map.
// GETBULK is turned into GETNEXTs by the agent library.
//
//   l2sw-agentx --ctl /run/l2sw/sw1.sock --agentx unix:/run/l2sw/agentx.sock
#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <cstring>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::string g_ctl;
volatile sig_atomic_t g_stop = 0;

struct Value {
    u_char type;
    std::string bytes;  // OCTET STRING payload, or the raw long/u_long
    static Value integer(long v) { return {ASN_INTEGER, std::string(reinterpret_cast<char*>(&v), sizeof v)}; }
    static Value counter(unsigned long v) { return {ASN_COUNTER, std::string(reinterpret_cast<char*>(&v), sizeof v)}; }
    static Value ticks(unsigned long v) { return {ASN_TIMETICKS, std::string(reinterpret_cast<char*>(&v), sizeof v)}; }
    static Value octets(std::string s) { return {ASN_OCTET_STR, std::move(s)}; }
};
using Oid = std::vector<oid>;
std::map<Oid, Value> g_mib;
std::chrono::steady_clock::time_point g_built{};

const Oid kBridge = {1, 3, 6, 1, 2, 1, 17};

std::string ask(const std::string& cmd) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    std::strncpy(sa.sun_path, g_ctl.c_str(), sizeof sa.sun_path - 1);
    std::string out;
    if (connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa) == 0) {
        std::string line = cmd + "\n";
        send(fd, line.data(), line.size(), MSG_NOSIGNAL);
        char buf[65536];
        ssize_t n;
        while ((n = recv(fd, buf, sizeof buf, 0)) > 0) out.append(buf, size_t(n));
    }
    close(fd);
    return out;
}

// "key=val key=val" -> map
std::map<std::string, std::string> kv(const std::string& line) {
    std::map<std::string, std::string> m;
    std::istringstream is(line);
    std::string tok;
    while (is >> tok) {
        auto eq = tok.find('=');
        if (eq != std::string::npos) m[tok.substr(0, eq)] = tok.substr(eq + 1);
    }
    return m;
}

std::string mac_bytes(const std::string& s) {  // "aa:bb:cc:dd:ee:ff" -> 6 bytes
    std::string b;
    for (size_t i = 0; i < 6 && i * 3 + 2 <= s.size(); ++i) b.push_back(char(std::stoul(s.substr(i * 3, 2), nullptr, 16)));
    return b;
}
std::string bid_bytes(const std::string& s) {  // "8000.0a1b2c3d4e5f" -> 8 bytes
    std::string b;
    std::string hex = s.substr(0, 4) + s.substr(5);
    for (size_t i = 0; i < 16; i += 2) b.push_back(char(std::stoul(hex.substr(i, 2), nullptr, 16)));
    return b;
}
std::string u16_bytes(unsigned v) { return std::string{char(v >> 8), char(v & 0xff)}; }
long l(const std::map<std::string, std::string>& m, const char* k) {
    auto it = m.find(k);
    return it == m.end() ? 0 : std::stol(it->second, nullptr, 0);
}

void put(Oid tail, Value v) {
    Oid o = kBridge;
    o.insert(o.end(), tail.begin(), tail.end());
    g_mib[o] = std::move(v);
}

void rebuild() {
    auto now = std::chrono::steady_clock::now();
    if (now - g_built < std::chrono::milliseconds(500)) return;  // a walk is many requests: cache briefly
    g_built = now;
    g_mib.clear();
    std::string info = ask("info");
    if (info.empty()) return;  // switch not running: serve nothing
    auto I = kv(info);

    // dot1dBase
    put({1, 1, 0}, Value::octets(mac_bytes(I["mac"])));        // dot1dBaseBridgeAddress
    put({1, 2, 0}, Value::integer(l(I, "ports")));             // dot1dBaseNumPorts
    put({1, 3, 0}, Value::integer(2));                         // dot1dBaseType: transparent-only
    std::istringstream ps(ask("ports"));
    std::string line;
    struct PortRow { long ifindex = 0; unsigned long rx = 0, tx = 0, drops = 0; };
    std::map<long, PortRow> rows;
    while (std::getline(ps, line)) {
        if (line.rfind("port ", 0)) continue;
        long n = std::stol(line.substr(5));
        auto P = kv(line);
        rows[n] = {l(P, "ifindex"), (unsigned long)l(P, "rx"), (unsigned long)l(P, "tx"),
                   (unsigned long)(l(P, "drop_vlan") + l(P, "drop_state"))};
    }
    for (auto& [n, r] : rows) {  // dot1dBasePortTable (columns 1, 2, 4, 5)
        put({1, 4, 1, 1, oid(n)}, Value::integer(n));
        put({1, 4, 1, 2, oid(n)}, Value::integer(r.ifindex));
        put({1, 4, 1, 4, oid(n)}, Value::counter(0));
        put({1, 4, 1, 5, oid(n)}, Value::counter(0));
    }

    // dot1dStp
    std::istringstream ss(ask("stp"));
    while (std::getline(ss, line)) {
        auto S = kv(line);
        if (line.rfind("bridge ", 0) == 0) {
            put({2, 1, 0}, Value::integer(3));  // dot1dStpProtocolSpecification: ieee8021d
            put({2, 2, 0}, Value::integer(l(S, "priority")));
            long tc_age = l(S, "tc_age_ms");
            put({2, 3, 0}, Value::ticks(tc_age < 0 ? 0 : (unsigned long)tc_age / 10));  // hundredths of a second
            put({2, 4, 0}, Value::counter((unsigned long)l(S, "tc_count")));
            put({2, 5, 0}, Value::octets(bid_bytes(S["root"])));
            put({2, 6, 0}, Value::integer(l(S, "root_cost")));
            put({2, 7, 0}, Value::integer(l(S, "root_port")));
            put({2, 8, 0}, Value::integer(l(S, "max_age") / 10));  // Timeout: centiseconds
            put({2, 9, 0}, Value::integer(l(S, "hello") / 10));
            put({2, 10, 0}, Value::integer(l(S, "hold") / 10));
            put({2, 11, 0}, Value::integer(l(S, "fwd_delay") / 10));
            put({2, 12, 0}, Value::integer(l(S, "bridge_max_age") / 10));
            put({2, 13, 0}, Value::integer(l(S, "bridge_hello") / 10));
            put({2, 14, 0}, Value::integer(l(S, "bridge_fwd_delay") / 10));
        } else if (line.rfind("port ", 0) == 0) {  // dot1dStpPortTable
            oid n = oid(std::stol(line.substr(5)));
            static const std::map<std::string, long> st = {
                {"disabled", 1}, {"blocking", 2}, {"listening", 3}, {"learning", 4}, {"forwarding", 5}};
            unsigned id = unsigned(std::stoul(S["id"], nullptr, 16));
            put({2, 15, 1, 1, n}, Value::integer(long(n)));
            put({2, 15, 1, 2, n}, Value::integer(id >> 8));
            put({2, 15, 1, 3, n}, Value::integer(st.at(S["state"])));
            put({2, 15, 1, 4, n}, Value::integer(1));  // enabled
            put({2, 15, 1, 5, n}, Value::integer(l(S, "cost")));
            put({2, 15, 1, 6, n}, Value::octets(bid_bytes(S["droot"])));
            put({2, 15, 1, 7, n}, Value::integer(l(S, "dcost")));
            put({2, 15, 1, 8, n}, Value::octets(bid_bytes(S["dbridge"])));
            put({2, 15, 1, 9, n}, Value::octets(u16_bytes(unsigned(std::stoul(S["dport"], nullptr, 16)))));
            put({2, 15, 1, 10, n}, Value::counter((unsigned long)l(S, "fwd_transitions")));
        }
    }

    // dot1dTp
    put({4, 1, 0}, Value::counter((unsigned long)l(I, "fdb_full_drops")));  // dot1dTpLearnedEntryDiscards
    put({4, 2, 0}, Value::integer(l(I, "aging_ms") / 1000));               // dot1dTpAgingTime
    // dot1dTpFdbTable is indexed by MAC only (BRIDGE-MIB predates VLANs; per-VLAN
    // tables are Q-BRIDGE-MIB). If a MAC is in several VLANs, the first one wins.
    std::istringstream fs(ask("fdb"));
    while (std::getline(fs, line)) {
        std::istringstream ls(line);
        std::string vid, mac;
        long port;
        if (!(ls >> vid >> mac >> port)) continue;
        Oid idx;
        for (char c : mac_bytes(mac)) idx.push_back(oid(static_cast<unsigned char>(c)));
        Oid a = {4, 3, 1, 1};
        a.insert(a.end(), idx.begin(), idx.end());
        Oid full = kBridge;
        full.insert(full.end(), a.begin(), a.end());
        if (g_mib.count(full)) continue;
        put(a, Value::octets(mac_bytes(mac)));
        Oid p = {4, 3, 1, 2}; p.insert(p.end(), idx.begin(), idx.end());
        put(p, Value::integer(port));
        Oid s = {4, 3, 1, 3}; s.insert(s.end(), idx.begin(), idx.end());
        put(s, Value::integer(3));  // learned
    }
    for (auto& [n, r] : rows) {  // dot1dTpPortTable
        put({4, 4, 1, 1, oid(n)}, Value::integer(n));
        put({4, 4, 1, 2, oid(n)}, Value::integer(1500));
        put({4, 4, 1, 3, oid(n)}, Value::counter(r.rx));
        put({4, 4, 1, 4, oid(n)}, Value::counter(r.tx));
        put({4, 4, 1, 5, oid(n)}, Value::counter(r.drops));
    }
}

void set_value(netsnmp_variable_list* vb, const Value& v) {
    snmp_set_var_typed_value(vb, v.type, reinterpret_cast<const u_char*>(v.bytes.data()), v.bytes.size());
}

int handler(netsnmp_mib_handler*, netsnmp_handler_registration*, netsnmp_agent_request_info* reqinfo,
            netsnmp_request_info* requests) {
    rebuild();
    for (netsnmp_request_info* r = requests; r; r = r->next) {
        netsnmp_variable_list* vb = r->requestvb;
        Oid key(vb->name, vb->name + vb->name_length);
        if (reqinfo->mode == MODE_GET) {
            auto it = g_mib.find(key);
            if (it == g_mib.end()) netsnmp_set_request_error(reqinfo, r, SNMP_NOSUCHINSTANCE);
            else set_value(vb, it->second);
        } else if (reqinfo->mode == MODE_GETNEXT) {
            auto it = g_mib.upper_bound(key);
            if (it == g_mib.end()) continue;  // past our subtree: the agent moves on
            snmp_set_var_objid(vb, it->first.data(), it->first.size());
            set_value(vb, it->second);
        } else {
            netsnmp_set_request_error(reqinfo, r, SNMP_ERR_NOTWRITABLE);
        }
    }
    return SNMP_ERR_NOERROR;
}

}  // namespace

int main(int argc, char** argv) {
    std::string agentx = "unix:/run/l2sw/agentx.sock";
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!std::strcmp(argv[i], "--ctl")) g_ctl = argv[i + 1];
        else if (!std::strcmp(argv[i], "--agentx")) agentx = argv[i + 1];
    }
    if (g_ctl.empty()) {
        std::fprintf(stderr, "usage: l2sw-agentx --ctl SWITCH_SOCKET [--agentx MASTER_SOCKET]\n");
        return 2;
    }
    snmp_enable_stderrlog();
    netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_AGENT_ROLE, 1);  // subagent
    netsnmp_ds_set_string(NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_AGENT_X_SOCKET, agentx.c_str());
    netsnmp_ds_set_int(NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_AGENT_AGENTX_PING_INTERVAL, 1);  // reconnect if snmpd restarts
    init_agent("l2sw-agentx");

    auto* reg = netsnmp_create_handler_registration("bridgeMib", handler, kBridge.data(), kBridge.size(),
                                                    HANDLER_CAN_RONLY);
    if (netsnmp_register_handler(reg) != MIB_REGISTERED_OK) {
        std::fprintf(stderr, "l2sw-agentx: register failed\n");
        return 1;
    }
    init_snmp("l2sw-agentx");
    std::signal(SIGTERM, [](int) { g_stop = 1; });
    std::signal(SIGINT, [](int) { g_stop = 1; });
    std::fprintf(stderr, "l2sw-agentx: serving BRIDGE-MIB via %s\n", agentx.c_str());
    while (!g_stop) agent_check_and_process(1);
    snmp_shutdown("l2sw-agentx");
}
