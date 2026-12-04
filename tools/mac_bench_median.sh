#!/bin/bash
# Median of N runs of mac_bench, per cell (laptop numbers swing run to run).
#   tools/mac_bench_median.sh build/mac_bench 5 > results/local/mac_bench.txt
set -euo pipefail
bin=$1; n=${2:-5}
tmp=$(mktemp -d)
for i in $(seq "$n"); do "$bin" 20000000 > "$tmp/$i"; done
python3 - "$tmp" "$n" <<'PY'
import sys, statistics
d, n = sys.argv[1], int(sys.argv[2])
runs = [open(f"{d}/{i}").read().splitlines() for i in range(1, n + 1)]
print(runs[0][0] + f"   (median of {n} runs)")
for row in range(1, len(runs[0])):
    cells = [r[row].split() for r in runs]
    med = [cells[0][0], cells[0][1]] + [f"{statistics.median(float(c[k]) for c in cells):.1f}" for k in range(2, 6)]
    print(f"{med[0]:>10s} {med[1]:>10s} {med[2]:>12s} {med[3]:>12s} {med[4]:>12s} {med[5]:>14s}")
PY
echo
echo "CPU: $(lscpu | sed -n 's/^Model name: *//p'), kernel $(uname -r); random-order lookups, 20M per size"
rm -rf "$tmp"
