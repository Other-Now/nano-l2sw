#include "mac_table.hpp"

namespace l2 {

static size_t pow2_at_least(size_t n) {
    size_t p = 16;
    while (p < n) p <<= 1;
    return p;
}

MacTable::MacTable(size_t max_entries)
    : slots_(pow2_at_least(max_entries * 2)), mask_(slots_.size() - 1), max_entries_(max_entries) {}

size_t MacTable::home(uint64_t key) const {
    // splitmix64 finalizer: MACs from one vendor share the top 3 bytes, so mix well.
    key ^= key >> 30; key *= 0xbf58476d1ce4e5b9ull;
    key ^= key >> 27; key *= 0x94d049bb133111ebull;
    key ^= key >> 31;
    return key & mask_;
}

bool MacTable::learn(uint16_t vid, uint64_t mac, uint16_t port, uint32_t now_ms) {
    uint64_t k = mac_key(vid, mac);
    for (size_t i = home(k);; i = (i + 1) & mask_) {
        Slot& s = slots_[i];
        if (s.key == k) {
            if (s.port != port) { s.port = port; ++moves_; }  // station moved
            s.last_seen = now_ms;
            return true;
        }
        if (s.key == 0) {
            if (size_ >= max_entries_) { ++full_drops_; return false; }
            s.key = k; s.port = port; s.last_seen = now_ms;
            ++size_;
            return true;
        }
    }
}

uint16_t MacTable::lookup(uint16_t vid, uint64_t mac) const {
    uint64_t k = mac_key(vid, mac);
    for (size_t i = home(k);; i = (i + 1) & mask_) {
        const Slot& s = slots_[i];
        if (s.key == k) return s.port;
        if (s.key == 0) return 0;
    }
}

// Backward-shift deletion: keeps probe chains intact without tombstones.
void MacTable::erase_slot(size_t i) {
    size_t j = i;
    for (;;) {
        j = (j + 1) & mask_;
        if (slots_[j].key == 0) break;
        size_t h = home(slots_[j].key);
        // Move j back to i if its home is not cyclically in (i, j].
        bool in_range = (i <= j) ? (i < h && h <= j) : (i < h || h <= j);
        if (!in_range) { slots_[i] = slots_[j]; i = j; }
    }
    slots_[i] = Slot{};
    --size_;
}

bool MacTable::erase(uint16_t vid, uint64_t mac) {
    uint64_t k = mac_key(vid, mac);
    for (size_t i = home(k);; i = (i + 1) & mask_) {
        if (slots_[i].key == k) { erase_slot(i); return true; }
        if (slots_[i].key == 0) return false;
    }
}

size_t MacTable::age(uint32_t now_ms, uint32_t max_age_ms) {
    size_t n = 0;
    // Erasing shifts later entries backwards into i, so re-check i after an erase.
    for (size_t i = 0; i < slots_.size();) {
        Slot& s = slots_[i];
        if (s.key && uint32_t(now_ms - s.last_seen) >= max_age_ms) { erase_slot(i); ++n; }
        else ++i;
    }
    return n;
}

size_t MacTable::flush_port(uint16_t port) {
    size_t n = 0;
    for (size_t i = 0; i < slots_.size();) {
        if (slots_[i].key && slots_[i].port == port) { erase_slot(i); ++n; }
        else ++i;
    }
    return n;
}

void MacTable::clear() {
    for (Slot& s : slots_) s = Slot{};
    size_ = 0;
}

}  // namespace l2
