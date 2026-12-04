// l2swd: a user-space learning switch.
//
//   l2swd --name sw1 --ctl /run/l2sw/sw1.sock
//         --port eth1,access=10 --port eth2,trunk=10+20,native=1,cost=4
//         --stp on --priority 4096 --hello 1 --max-age 6 --fwd-delay 4
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>

#include "switch.hpp"

using namespace l2;

static std::vector<uint16_t> parse_vids(const std::string& s) {
    // "10+20+100-105"
    std::vector<uint16_t> v;
    size_t i = 0;
    while (i < s.size()) {
        size_t j = s.find('+', i);
        std::string tok = s.substr(i, j == std::string::npos ? std::string::npos : j - i);
        size_t dash = tok.find('-');
        int a = std::stoi(tok.substr(0, dash)), b = dash == std::string::npos ? a : std::stoi(tok.substr(dash + 1));
        for (int x = a; x <= b; ++x) {
            if (x < 1 || x > 4094) throw std::runtime_error("VLAN out of range: " + tok);
            v.push_back(uint16_t(x));
        }
        if (j == std::string::npos) break;
        i = j + 1;
    }
    return v;
}

static PortConfig parse_port(const std::string& s) {
    PortConfig p;
    size_t i = s.find(',');
    p.ifname = s.substr(0, i);
    while (i != std::string::npos) {
        size_t j = s.find(',', i + 1);
        std::string kv = s.substr(i + 1, j == std::string::npos ? std::string::npos : j - i - 1);
        size_t eq = kv.find('=');
        std::string k = kv.substr(0, eq), v = eq == std::string::npos ? "" : kv.substr(eq + 1);
        if (k == "access") { p.trunk = false; p.access_vid = parse_vids(v).at(0); }
        else if (k == "trunk") { p.trunk = true; p.trunk_vids = parse_vids(v); }
        else if (k == "native") p.native_vid = uint16_t(std::stoi(v));
        else if (k == "cost") p.cost = uint32_t(std::stoul(v));
        else throw std::runtime_error("unknown port option: " + k);
        i = j;
    }
    return p;
}

static uint32_t secs_ms(const char* s) { return uint32_t(std::atof(s) * 1000 + 0.5); }

static void usage() {
    std::fprintf(stderr,
                 "usage: l2swd --port IF[,access=V|,trunk=V+V-V][,native=V][,cost=N] ... [--name N] [--ctl PATH]\n"
                 "             [--stp on|off] [--priority P] [--hello S] [--max-age S] [--fwd-delay S] [--fast-uplink]\n"
                 "             [--aging S] [--fdb-max N]\n");
    std::exit(2);
}

int main(int argc, char** argv) {
    SwitchConfig cfg;
    try {
        for (int i = 1; i < argc; ++i) {
            std::string a = argv[i];
            auto next = [&]() -> const char* {
                if (i + 1 >= argc) usage();
                return argv[++i];
            };
            if (a == "--port") cfg.ports.push_back(parse_port(next()));
            else if (a == "--name") cfg.name = next();
            else if (a == "--ctl") cfg.ctl_path = next();
            else if (a == "--stp") cfg.stp = std::strcmp(next(), "off") != 0;
            else if (a == "--priority") cfg.stp_cfg.priority = uint16_t(std::stoi(next(), nullptr, 0));
            else if (a == "--hello") cfg.stp_cfg.hello = secs_ms(next());
            else if (a == "--max-age") cfg.stp_cfg.max_age = secs_ms(next());
            else if (a == "--fwd-delay") cfg.stp_cfg.fwd_delay = secs_ms(next());
            else if (a == "--fast-uplink") cfg.stp_cfg.fast_uplink = true;
            else if (a == "--aging") cfg.aging_ms = secs_ms(next());
            else if (a == "--fdb-max") cfg.fdb_max = std::stoul(next());
            else if (a == "--no-csum-fix") cfg.csum_fix = false;
            else usage();
        }
        if (cfg.ports.empty()) usage();
        setvbuf(stderr, nullptr, _IOLBF, 0);
        Switch sw(cfg);
        sw.run();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "l2swd: %s\n", e.what());
        return 1;
    }
}
