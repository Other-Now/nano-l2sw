// MAC address table (FDB): (VLAN, MAC) -> port, with last-seen time for aging.
//
// Flat open-addressing hash, linear probing, backward-shift delete. One 16-byte
// slot per entry, so a lookup is usually one cache line. Key = vid<<48 | mac;
// vid is always 1..4094 here, so key 0 can mean "empty".
#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>

namespace l2 {

inline uint64_t mac_key(uint16_t vid, uint64_t mac48) { return (uint64_t(vid) << 48) | (mac48 & 0xFFFFFFFFFFFFull); }

class MacTable {
public:
    struct Slot {
        uint64_t key = 0;
        uint32_t last_seen = 0;  // ms, wraps every ~49 days (ages are short differences)
        uint16_t port = 0;
    };

    // max_entries is a hard cap (like a hardware TCAM size); the slot array is 2x that.
    explicit MacTable(size_t max_entries = 65536);

    // Learn or refresh. Returns false only if the table is full and the key is new.
    bool learn(uint16_t vid, uint64_t mac, uint16_t port, uint32_t now_ms);
    // Port for (vid, mac), or 0 if unknown.
    uint16_t lookup(uint16_t vid, uint64_t mac) const;
    bool erase(uint16_t vid, uint64_t mac);
    // Remove entries not seen for >= max_age_ms. Returns how many were removed.
    size_t age(uint32_t now_ms, uint32_t max_age_ms);
    // Remove all entries on one port (link down / STP blocking).
    size_t flush_port(uint16_t port);
    void clear();

    size_t size() const { return size_; }
    size_t capacity() const { return max_entries_; }
    uint64_t moves() const { return moves_; }
    uint64_t full_drops() const { return full_drops_; }

    template <class F> void for_each(F&& f) const {
        for (const Slot& s : slots_)
            if (s.key) f(uint16_t(s.key >> 48), s.key & 0xFFFFFFFFFFFFull, s.port, s.last_seen);
    }

private:
    size_t home(uint64_t key) const;
    void erase_slot(size_t i);

    std::vector<Slot> slots_;
    size_t mask_;
    size_t size_ = 0;
    size_t max_entries_;
    uint64_t moves_ = 0;
    uint64_t full_drops_ = 0;
};

}  // namespace l2
