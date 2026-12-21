#!/bin/sh
# Ensure a TAP device named by $1 exists and is UP, so the daemon can attach
# to it via TUNSETIFF and write frames (the kernel drops writes to a DOWN
# interface with EIO). Runs on the shared (host) network namespace, which is
# how separate acd/wtp/sta containers share the same TAPs.
set -e
TAP="$1"
if [ -z "$TAP" ]; then
    echo "usage: tap-up.sh <tap-name>" >&2
    exit 2
fi

mkdir -p /dev/net
[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200
chmod 0666 /dev/net/tun

# Create if missing, then bring it up (idempotent).
ip tuntap add dev "$TAP" mode tap 2>/dev/null || true
ip link set "$TAP" up 2>/dev/null || true
ip link show "$TAP" 2>/dev/null || true