#!/bin/bash
# Fetch net-snmp without root: download the Ubuntu 24.04 .debs and unpack them.
#
#   scripts/deps.sh ~/l2-deps
#   cmake -S . -B build -DSNMP_ROOT=~/l2-deps/root
#   SNMP_ROOT=~/l2-deps/root scripts/run.sh ...
#
# Where you can `sudo apt-get install snmpd snmp libsnmp-dev`, skip this.
set -euo pipefail
dest="${1:-$HOME/l2-deps}"
mkdir -p "$dest/debs" "$dest/root"
cd "$dest/debs"
apt-get download snmpd snmp libsnmp40t64 libsnmp-dev libsnmp-base libnetsnmptrapd40t64 libpci3 libwrap0 libwrap0-dev
for d in *.deb; do dpkg -x "$d" "$dest/root"; done
echo "net-snmp unpacked: SNMP_ROOT=$dest/root"
