#!/bin/bash
# Run a command inside a private network + mount namespace.
#
#   scripts/run.sh python3 -m pytest tests/
#
# As root (CI): unshare --net --mount.
# As a normal user (no sudo): adds --user --map-root-user, so we are "root"
# only over namespaces we created. Nothing touches the host's network.
#
# SNMP_ROOT: optional root of unpacked net-snmp .debs (scripts/deps.sh) for a box
# where snmpd cannot be installed. If unset, snmpd/snmpwalk come from /usr.
set -euo pipefail

if [[ "${1:-}" != "--inside" ]]; then
    if [[ $(id -u) -eq 0 ]]; then
        exec unshare --net --mount "$0" --inside "$@"
    else
        exec unshare --user --map-root-user --net --mount "$0" --inside "$@"
    fi
fi
shift

# Private /run so `ip netns add` and our sockets stay inside this namespace, and
# a sysfs that shows this namespace's interfaces (the inherited one shows the host's).
mount -t tmpfs none /run
mkdir -p /run/netns /run/l2sw
mount -t sysfs none /sys

if [[ -n "${SNMP_ROOT:-}" ]]; then
    export PATH="$SNMP_ROOT/usr/sbin:$SNMP_ROOT/usr/bin:$PATH"
    export LD_LIBRARY_PATH="$SNMP_ROOT/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
ip link set lo up
exec "$@"
