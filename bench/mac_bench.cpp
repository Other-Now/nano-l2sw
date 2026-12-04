// MAC table lookup cost vs table size, against std::unordered_map.
//
//   mac_bench [lookups_per_size]
//
// Keys are random MACs in VLAN 1..4. Lookups hit in random order, which is the
// worst case for caches and the realistic one for a switch with many stations.
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <unordered_map>
#include <vector>

#include "mac_table.hpp"

using namespace l2;
using clk = std::chrono::steady_clock;

static double ns_since(clk::time_point t0, size_t n) {
    return std::chrono::duration<double, std::nano>(clk::now() - t0).count() / double(n);
}

int main(int argc, char** argv) {
    size_t lookups = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 20'000'000;
    std::printf("%10s %10s %12s %12s %12s %14s\n", "entries", "slots_MB", "learn_ns", "hit_ns", "miss_ns", "umap_hit_ns");
    for (size_t n : {1'000ul, 16'000ul, 256'000ul, 1'000'000ul, 4'000'000ul}) {
        std::mt19937_64 rng(n);
        std::vector<std::pair<uint16_t, uint64_t>> keys(n);
        for (auto& k : keys) k = {uint16_t(1 + rng() % 4), rng() & 0xFEFFFFFFFFFFull};  // unicast
        std::vector<uint32_t> order(lookups);
        for (auto& o : order) o = uint32_t(rng() % n);

        MacTable t(n);
        auto t0 = clk::now();
        for (size_t i = 0; i < n; ++i) t.learn(keys[i].first, keys[i].second, uint16_t(1 + i % 48), 0);
        double learn = ns_since(t0, n);

        uint64_t sink = 0;
        t0 = clk::now();
        for (uint32_t o : order) sink += t.lookup(keys[o].first, keys[o].second);
        double hit = ns_since(t0, lookups);

        t0 = clk::now();
        for (uint32_t o : order) sink += t.lookup(keys[o].first, keys[o].second ^ 0x010000000000ull);  // never present
        double miss = ns_since(t0, lookups);

        std::unordered_map<uint64_t, uint16_t> um;
        um.reserve(n);
        for (size_t i = 0; i < n; ++i) um[mac_key(keys[i].first, keys[i].second)] = uint16_t(1 + i % 48);
        t0 = clk::now();
        for (uint32_t o : order) sink += um.find(mac_key(keys[o].first, keys[o].second))->second;
        double uhit = ns_since(t0, lookups);

        size_t slots = 16;
        while (slots < 2 * n) slots <<= 1;  // same sizing rule as MacTable
        double mb = double(slots) * sizeof(MacTable::Slot) / 1e6;
        std::printf("%10zu %10.2f %12.1f %12.1f %12.1f %14.1f%s\n", n, mb, learn, hit, miss, uhit, sink == 42 ? " " : "");
    }
}
