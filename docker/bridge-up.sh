#!/bin/sh
# Ensure /dev/net/tun exists and create a Linux bridge with the given member
# TAPs. Each member TAP is created (if missing) and brought UP, then enslaved
# to the bridge. Idempotent. Runs on the shared host network namespace.
#
# This is how sta/echod share the daemons' TAPs without AF_PACKET: each side
# gets its own TUNSETIFF fd on its own TAP, and the kernel bridge forwards
# frames between the daemon TAP and the test TAP.
#
# Usage: bridge-up.sh <bridge> <member-tap> [<member-tap> ...]
set -e

BR="$1"
if [ -z "$BR" ]; then
    echo "usage: bridge-up.sh <bridge> <member-tap>..." >&2
    exit 2
fi
shift

mkdir -p /dev/net
[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200
chmod 0666 /dev/net/tun

# Bridge up (idempotent).
ip link add name "$BR" type bridge 2>/dev/null || true
ip link set "$BR" up 2>/dev/null || true

for TAP in "$@"; do
    ip tuntap add dev "$TAP" mode tap 2>/dev/null || true
    ip link set "$TAP" up 2>/dev/null || true
    # Enslave if not already.
    if ! ip link show master "$BR" | grep -qw "$TAP"; then
        ip link set "$TAP" master "$BR" 2>/dev/null || true
    fi
done

ip link show "$BR" 2>/dev/null || true