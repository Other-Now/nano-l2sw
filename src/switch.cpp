#include "switch.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <stdexcept>

namespace l2 {

int64_t now_ms() {
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return int64_t(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

static void die(const std::string& what) { throw std::runtime_error(what + ": " + std::strerror(errno)); }
static uint64_t get48(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 6; ++i) v = v << 8 | p[i];
    return v;
}
static void put48(uint8_t* p, uint64_t v) {
    for (int i = 5; i >= 0; --i) { p[i] = uint8_t(v); v >>= 8; }
}
static std::string mac_str(uint64_t m) {
    char s[20];
    std::snprintf(s, sizeof s, "%02x:%02x:%02x:%02x:%02x:%02x", unsigned(m >> 40 & 0xff), unsigned(m >> 32 & 0xff),
                  unsigned(m >> 24 & 0xff), unsigned(m >> 16 & 0xff), unsigned(m >> 8 & 0xff), unsigned(m & 0xff));
    return s;
}
#ifndef IFF_LOWER_UP
#define IFF_LOWER_UP 0x10000  // <linux/if.h> clashes with <net/if.h>
#endif
static constexpr uint64_t kStpGroup = 0x0180C2000000ull;
static constexpr int kFdNetlink = -2, kFdCtl = -3;  // epoll tags (ports use their index)

static void logf(const std::string& name, const char* fmt, ...) __attribute__((format(printf, 2, 3)));
static void logf(const std::string& name, const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    std::fprintf(stderr, "%lld %s %s\n", (long long)now_ms(), name.c_str(), buf);
}

Switch::Switch(SwitchConfig cfg) : cfg_(std::move(cfg)), fdb_(cfg_.fdb_max) {
    ep_ = epoll_create1(0);
    if (ep_ < 0) die("epoll_create1");
    ports_.resize(cfg_.ports.size() + 1);
    for (size_t i = 0; i < cfg_.ports.size(); ++i) {
        ports_[i + 1].cfg = cfg_.ports[i];
        open_port(ports_[i + 1], int(i + 1));
    }
    // Bridge MAC = lowest port MAC, like the Linux bridge.
    bridge_mac_ = ports_[1].mac;
    for (size_t i = 2; i < ports_.size(); ++i) bridge_mac_ = std::min(bridge_mac_, ports_[i].mac);

    if (cfg_.stp) {
        std::vector<uint32_t> costs;
        for (size_t i = 1; i < ports_.size(); ++i) costs.push_back(ports_[i].cfg.cost);
        Stp::Callbacks cb;
        cb.send = [this](int p, const uint8_t* b, size_t n) { send_bpdu(p, b, n); };
        cb.state_change = [this](int p, PortState from, PortState to) {
            logf(cfg_.name, "port %d (%s) %s -> %s", p, ports_[p].cfg.ifname.c_str(), to_string(from), to_string(to));
            if (to == PortState::Blocking || to == PortState::Disabled) fdb_.flush_port(uint16_t(p));
        };
        stp_ = std::make_unique<Stp>(bridge_mac_, int(ports_.size() - 1), costs, cfg_.stp_cfg, cb, now_ms());
    }
    open_netlink();  // learns the initial carrier state of every port
    if (!cfg_.ctl_path.empty()) open_ctl();
    logf(cfg_.name, "up: %zu ports, bridge %s, stp %s", ports_.size() - 1, mac_str(bridge_mac_).c_str(),
         cfg_.stp ? bid_str(stp_->bridge_id()).c_str() : "off");
}

Switch::~Switch() {
    for (auto& p : ports_)
        if (p.fd >= 0) close(p.fd);
    if (nl_ >= 0) close(nl_);
    if (ctl_ >= 0) close(ctl_);
    if (!cfg_.ctl_path.empty()) unlink(cfg_.ctl_path.c_str());
    if (ep_ >= 0) close(ep_);
}

void Switch::open_port(Port& p, int index) {
    const char* ifn = p.cfg.ifname.c_str();
    p.ifindex = int(if_nametoindex(ifn));
    if (!p.ifindex) die(std::string("no interface ") + ifn);
    p.fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK, htons(ETH_P_ALL));
    if (p.fd < 0) die("socket(AF_PACKET)");

    // Bring the interface up and read its MAC.
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, ifn, IFNAMSIZ - 1);
    if (ioctl(p.fd, SIOCGIFFLAGS, &ifr) < 0) die("SIOCGIFFLAGS");
    ifr.ifr_flags |= IFF_UP;
    if (ioctl(p.fd, SIOCSIFFLAGS, &ifr) < 0) die("SIOCSIFFLAGS");
    if (ioctl(p.fd, SIOCGIFHWADDR, &ifr) < 0) die("SIOCGIFHWADDR");
    p.mac = get48(reinterpret_cast<uint8_t*>(ifr.ifr_hwaddr.sa_data));

    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = p.ifindex;
    if (bind(p.fd, reinterpret_cast<sockaddr*>(&sll), sizeof sll) < 0) die("bind(AF_PACKET)");

    packet_mreq mr{};
    mr.mr_ifindex = p.ifindex;
    mr.mr_type = PACKET_MR_PROMISC;
    if (setsockopt(p.fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof mr) < 0) die("PACKET_MR_PROMISC");
    int one = 1;
    // veth (and most NICs) strip the 802.1Q tag on receive and hand it over as
    // metadata. Without PACKET_AUXDATA a trunk port would see every frame untagged.
    if (setsockopt(p.fd, SOL_PACKET, PACKET_AUXDATA, &one, sizeof one) < 0) die("PACKET_AUXDATA");
    // Don't receive our own transmissions back.
    if (setsockopt(p.fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof one) < 0) die("PACKET_IGNORE_OUTGOING");
    int rcv = 4 << 20;
    setsockopt(p.fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);

    if (p.cfg.trunk) {
        for (uint16_t v : p.cfg.trunk_vids) p.vlans.set(v);
        if (p.cfg.native_vid) p.vlans.set(p.cfg.native_vid);
    } else {
        p.vlans.set(p.cfg.access_vid);
    }
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u64 = uint64_t(index);
    if (epoll_ctl(ep_, EPOLL_CTL_ADD, p.fd, &ev) < 0) die("epoll_ctl");
}

void Switch::open_netlink() {
    nl_ = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (nl_ < 0) die("socket(NETLINK_ROUTE)");
    sockaddr_nl sa{};
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_LINK;
    if (bind(nl_, reinterpret_cast<sockaddr*>(&sa), sizeof sa) < 0) die("bind(netlink)");
    struct {
        nlmsghdr nh;
        ifinfomsg ifi;
    } req{};
    req.nh.nlmsg_len = sizeof req;
    req.nh.nlmsg_type = RTM_GETLINK;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.ifi.ifi_family = AF_UNSPEC;
    if (send(nl_, &req, sizeof req, 0) < 0) die("RTM_GETLINK");
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u64 = uint64_t(int64_t(kFdNetlink));
    epoll_ctl(ep_, EPOLL_CTL_ADD, nl_, &ev);
}

void Switch::open_ctl() {
    ctl_ = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    std::strncpy(sa.sun_path, cfg_.ctl_path.c_str(), sizeof sa.sun_path - 1);
    unlink(cfg_.ctl_path.c_str());
    if (bind(ctl_, reinterpret_cast<sockaddr*>(&sa), sizeof sa) < 0) die("bind(ctl)");
    listen(ctl_, 8);
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.u64 = uint64_t(int64_t(kFdCtl));
    epoll_ctl(ep_, EPOLL_CTL_ADD, ctl_, &ev);
}

PortState Switch::state(int i) const {
    if (stp_) return stp_->state(i);
    return ports_[i].link ? PortState::Forwarding : PortState::Disabled;
}

void Switch::set_link(int i, bool up) {
    Port& p = ports_[i];
    if (p.link == up) return;
    p.link = up;
    logf(cfg_.name, "port %d (%s) link %s", i, p.cfg.ifname.c_str(), up ? "up" : "down");
    if (!up) fdb_.flush_port(uint16_t(i));
    if (stp_) up ? stp_->link_up(i, now_ms()) : stp_->link_down(i, now_ms());
}

void Switch::on_netlink() {
    alignas(nlmsghdr) char buf[16384];
    for (;;) {
        ssize_t n = recv(nl_, buf, sizeof buf, 0);
        if (n <= 0) return;
        for (auto* nh = reinterpret_cast<nlmsghdr*>(buf); NLMSG_OK(nh, size_t(n)); nh = NLMSG_NEXT(nh, n)) {
            if (nh->nlmsg_type != RTM_NEWLINK && nh->nlmsg_type != RTM_DELLINK) continue;
            auto* ifi = static_cast<ifinfomsg*>(NLMSG_DATA(nh));
            bool up = nh->nlmsg_type == RTM_NEWLINK && (ifi->ifi_flags & IFF_UP) && (ifi->ifi_flags & IFF_LOWER_UP);
            for (size_t i = 1; i < ports_.size(); ++i)
                if (ports_[i].ifindex == ifi->ifi_index) set_link(int(i), up);
        }
    }
}

void Switch::on_port_readable(int i) {
    Port& p = ports_[i];
    uint8_t frame[9216 + 4];
    alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(tpacket_auxdata))];
    // Up to 64 frames per wakeup so one busy port can't starve the others.
    for (int k = 0; k < 64; ++k) {
        iovec iov{frame + 4, sizeof frame - 4};  // 4 bytes of headroom to re-insert a tag
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof cbuf;
        ssize_t n = recvmsg(p.fd, &msg, 0);
        if (n < 0) return;
        bool tag_valid = false, csum_partial = false;
        uint16_t tci = 0;
        for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == SOL_PACKET && c->cmsg_type == PACKET_AUXDATA) {
                auto* aux = reinterpret_cast<tpacket_auxdata*>(CMSG_DATA(c));
                if (aux->tp_status & TP_STATUS_VLAN_VALID) { tag_valid = true; tci = aux->tp_vlan_tci; }
                // Sent by a local stack with checksum offload (veth, tap...): the L4
                // checksum field holds only the pseudo-header sum. A kernel bridge
                // carries that state in the skb; we forward bytes, so finish it here.
                if (aux->tp_status & TP_STATUS_CSUMNOTREADY) csum_partial = true;
            }
        }
        ++p.rx;
        handle_frame(i, frame + 4, size_t(n), tag_valid, tci, csum_partial && cfg_.csum_fix);
    }
}

// Fill in the TCP/UDP checksum of an untagged IPv4/IPv6 frame (no IPv6 extension headers).
static bool complete_l4_checksum(uint8_t* f, size_t n) {
    uint16_t et = uint16_t(f[12] << 8 | f[13]);
    uint8_t* l3 = f + 14;
    size_t l3len = n - 14;
    uint32_t sum = 0;
    auto add = [&sum](const uint8_t* p, size_t len) {
        for (size_t i = 0; i + 1 < len; i += 2) sum += uint32_t(p[i] << 8 | p[i + 1]);
        if (len & 1) sum += uint32_t(p[len - 1] << 8);
    };
    uint8_t proto;
    uint8_t* l4;
    size_t l4len;
    if (et == 0x0800 && l3len >= 20) {
        size_t ihl = size_t(l3[0] & 0x0F) * 4;
        size_t tot = size_t(l3[2] << 8 | l3[3]);
        if (ihl < 20 || tot > l3len || tot < ihl) return false;
        proto = l3[9];
        l4 = l3 + ihl;
        l4len = tot - ihl;
        add(l3 + 12, 8);  // src + dst address
    } else if (et == 0x86DD && l3len >= 40) {
        proto = l3[6];
        l4 = l3 + 40;
        l4len = size_t(l3[4] << 8 | l3[5]);
        if (l4len + 40 > l3len) return false;
        add(l3 + 8, 32);
    } else {
        return false;
    }
    size_t off;
    if (proto == 6 && l4len >= 20) off = 16;
    else if (proto == 17 && l4len >= 8) off = 6;
    else return false;
    sum += proto + uint32_t(l4len);
    l4[off] = l4[off + 1] = 0;
    add(l4, l4len);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    uint16_t c = uint16_t(~sum);
    if (proto == 17 && c == 0) c = 0xFFFF;  // UDP: 0 means "no checksum"
    l4[off] = uint8_t(c >> 8);
    l4[off + 1] = uint8_t(c);
    return true;
}

void Switch::handle_frame(int in, uint8_t* f, size_t n, bool tag_valid, uint16_t tci, bool csum_partial) {
    if (n < 14) return;
    Port& P = ports_[in];
    bool tagged = false;
    uint16_t vid = 0;
    if (tag_valid) {  // the kernel already removed the tag from the bytes
        tagged = true;
        vid = tci & 0x0FFF;
    } else if (n >= 18 && f[12] == 0x81 && f[13] == 0x00) {  // tag still in-band
        tagged = true;
        vid = uint16_t((f[14] << 8 | f[15]) & 0x0FFF);
        std::memmove(f + 4, f, 12);
        f += 4;
        n -= 4;
    }
    uint64_t dst = get48(f), src = get48(f + 6);
    if (csum_partial && complete_l4_checksum(f, n)) ++P.csum_fixed;

    // 01:80:C2:00:00:0X is link-local (STP, LACP, LLDP...): never forwarded.
    if ((dst & ~0xFull) == kStpGroup) {
        if (dst == kStpGroup && stp_ && !tagged && n >= 17 && f[14] == 0x42 && f[15] == 0x42 && f[16] == 0x03) {
            ++P.bpdu_rx;
            ConfigBpdu b;
            switch (decode_bpdu(f + 17, n - 17, &b)) {
                case BpduType::Config: stp_->rx_config(in, b, now_ms()); break;
                case BpduType::Tcn: stp_->rx_tcn(in, now_ms()); break;
                case BpduType::Ignore: break;
            }
        }
        return;
    }

    // Ingress VLAN classification.
    if (!P.cfg.trunk) {
        if (tagged && vid != 0) { ++P.rx_drop_vlan; return; }  // tagged frame on an access port
        vid = P.cfg.access_vid;
    } else if (!tagged || vid == 0) {
        if (!P.cfg.native_vid) { ++P.rx_drop_vlan; return; }
        vid = P.cfg.native_vid;
    } else if (!P.vlans[vid]) {
        ++P.rx_drop_vlan;  // VLAN not allowed on this trunk
        return;
    }

    PortState st = state(in);
    if (st != PortState::Learning && st != PortState::Forwarding) { ++P.rx_drop_state; return; }
    if (!(src >> 40 & 1)) fdb_.learn(vid, src, uint16_t(in), uint32_t(now_ms()));
    if (st != PortState::Forwarding) { ++P.rx_drop_state; return; }

    if (!(dst >> 40 & 1)) {  // unicast
        uint16_t out = fdb_.lookup(vid, dst);
        if (out == in) { ++filtered_; return; }  // destination is on the segment it came from
        if (out && state(out) == PortState::Forwarding && ports_[out].vlans[vid]) {
            ++forwarded_;
            send_on(out, f, n, vid);
            return;
        }
    }
    ++flooded_;  // broadcast, multicast, or unknown unicast
    for (size_t o = 1; o < ports_.size(); ++o)
        if (int(o) != in && ports_[o].vlans[vid] && state(int(o)) == PortState::Forwarding) send_on(int(o), f, n, vid);
}

void Switch::send_on(int out, const uint8_t* f, size_t n, uint16_t vid) {
    Port& p = ports_[out];
    bool tag = p.cfg.trunk && vid != p.cfg.native_vid;
    ssize_t r;
    if (!tag) {
        r = send(p.fd, f, n, MSG_DONTWAIT);
    } else {
        uint8_t buf[9216 + 8];
        std::memcpy(buf, f, 12);
        buf[12] = 0x81; buf[13] = 0x00;
        buf[14] = uint8_t(vid >> 8); buf[15] = uint8_t(vid);
        std::memcpy(buf + 16, f + 12, n - 12);
        r = send(p.fd, buf, n + 4, MSG_DONTWAIT);
    }
    if (r > 0) ++p.tx;
}

void Switch::send_bpdu(int port, const uint8_t* b, size_t len) {
    Port& p = ports_[port];
    uint8_t f[64] = {};
    put48(f, kStpGroup);
    put48(f + 6, p.mac);
    uint16_t l = uint16_t(3 + len);  // 802.3 length field, then LLC
    f[12] = uint8_t(l >> 8); f[13] = uint8_t(l);
    f[14] = 0x42; f[15] = 0x42; f[16] = 0x03;
    std::memcpy(f + 17, b, len);
    size_t n = std::max<size_t>(17 + len, 60);
    if (send(p.fd, f, n, MSG_DONTWAIT) > 0) ++p.bpdu_tx;
}

void Switch::on_ctl() {
    for (;;) {
        int c = accept4(ctl_, nullptr, nullptr, SOCK_CLOEXEC);
        if (c < 0) return;
        timeval tv{0, 200000};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        char buf[256];
        ssize_t n = recv(c, buf, sizeof buf - 1, 0);
        if (n > 0) {
            buf[n] = 0;
            std::string line(buf);
            while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
            std::string out = cmd(line);
            for (size_t off = 0; off < out.size();) {
                ssize_t w = send(c, out.data() + off, out.size() - off, MSG_NOSIGNAL);
                if (w <= 0) break;
                off += size_t(w);
            }
        }
        close(c);
    }
}

std::string Switch::cmd(const std::string& line) {
    std::ostringstream o;
    int64_t now = now_ms();
    if (line == "fdb") {
        fdb_.for_each([&](uint16_t vid, uint64_t mac, uint16_t port, uint32_t seen) {
            o << vid << ' ' << mac_str(mac) << ' ' << port << ' ' << uint32_t(uint32_t(now) - seen) << '\n';
        });
    } else if (line == "info") {
        o << "name=" << cfg_.name << " mac=" << mac_str(bridge_mac_) << " ports=" << ports_.size() - 1
          << " aging_ms=" << cfg_.aging_ms << " fdb_size=" << fdb_.size() << " fdb_max=" << fdb_.capacity()
          << " fdb_full_drops=" << fdb_.full_drops() << " fdb_moves=" << fdb_.moves() << " flooded=" << flooded_
          << " forwarded=" << forwarded_ << " filtered=" << filtered_ << " stp=" << (stp_ ? 1 : 0) << '\n';
    } else if (line == "ports") {
        for (size_t i = 1; i < ports_.size(); ++i) {
            const Port& p = ports_[i];
            o << "port " << i << " name=" << p.cfg.ifname << " ifindex=" << p.ifindex << " mac=" << mac_str(p.mac)
              << " link=" << p.link << " mode=" << (p.cfg.trunk ? "trunk" : "access") << " state=" << to_string(state(int(i)))
              << " rx=" << p.rx << " tx=" << p.tx << " drop_vlan=" << p.rx_drop_vlan << " drop_state=" << p.rx_drop_state
              << " bpdu_rx=" << p.bpdu_rx << " bpdu_tx=" << p.bpdu_tx << " csum_fixed=" << p.csum_fixed << '\n';
        }
    } else if (line == "stp") {
        if (!stp_) return "stp=off\n";
        const Stp& s = *stp_;
        o << "bridge id=" << bid_str(s.bridge_id()) << " root=" << bid_str(s.root()) << " root_cost=" << s.root_cost()
          << " root_port=" << s.root_port() << " is_root=" << s.is_root() << " tc=" << s.topology_change()
          << " tc_count=" << s.topology_changes() << " tc_age_ms=" << (s.topology_changes() ? now - s.last_topology_change() : -1)
          << " max_age=" << s.max_age() << " hello=" << s.hello() << " fwd_delay=" << s.fwd_delay()
          << " bridge_max_age=" << s.config().max_age << " bridge_hello=" << s.config().hello
          << " bridge_fwd_delay=" << s.config().fwd_delay << " hold=" << s.config().hold << " priority=" << s.config().priority
          << '\n';
        for (int i = 1; i <= s.n_ports(); ++i) {
            auto pi = s.port_info(i);
            char id[8];
            std::snprintf(id, sizeof id, "%04x", pi.port_id);
            char dp[8];
            std::snprintf(dp, sizeof dp, "%04x", pi.designated_port);
            o << "port " << i << " name=" << ports_[i].cfg.ifname << " id=" << id << " cost=" << pi.path_cost
              << " state=" << to_string(pi.state) << " role=" << pi.role << " droot=" << bid_str(pi.designated_root)
              << " dcost=" << pi.designated_cost << " dbridge=" << bid_str(pi.designated_bridge) << " dport=" << dp
              << " fwd_transitions=" << pi.fwd_transitions << '\n';
        }
    } else if (line == "flush") {
        fdb_.clear();
        o << "ok\n";
    } else {
        o << "error: commands are fdb, info, ports, stp, flush\n";
    }
    return o.str();
}

void Switch::run() {
    epoll_event evs[32];
    int64_t last_age = now_ms();
    while (!stop_) {
        int n = epoll_wait(ep_, evs, 32, 20);
        for (int k = 0; k < n; ++k) {
            int64_t tag = int64_t(evs[k].data.u64);
            if (tag == kFdNetlink) on_netlink();
            else if (tag == kFdCtl) on_ctl();
            else on_port_readable(int(tag));
        }
        int64_t now = now_ms();
        if (stp_) stp_->tick(now);
        if (now - last_age >= 1000) {
            last_age = now;
            // During a topology change, age entries out after forward_delay (802.1D 8.3.5).
            uint32_t max_age = (stp_ && stp_->topology_change()) ? stp_->fwd_delay() : cfg_.aging_ms;
            fdb_.age(uint32_t(now), max_age);
        }
    }
}

}  // namespace l2
