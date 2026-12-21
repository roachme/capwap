#!/usr/bin/env bash
# Cross-build the CAPWAP WTP as a static musl binary for an OpenWrt rootfs.
#
# The runtime state-machine uses plain UDP sockets; libpcap is only needed by
# the (dead) goto_* fixture harness in common/pcap.c. On OpenWrt we therefore
# compile the libpcap-free stub (common/pcap_stub.c, guarded by CW_OPENWRT)
# instead of common/pcap.c, so the daemon is fully self-contained with no
# external library dependency.
#
# Expected to run inside a Debian container with musl-tools (see the
# scripts/openwrt-wtp.sh wrapper). Mounts:
#   repo  -> /src:ro    (read-only source)
#   out   -> /out       (writable dir receiving the binary)
set -euo pipefail

CC=${CC:-musl-gcc}
OUT=${OUT:-/out/wtp}
SRC=/src

# All CAPWAP translation units the WTP links against. Note common_os/pcap.c
# is deliberately excluded in favour of common_os/pcap_stub.c (libpcap is not
# needed on OpenWrt).
SRCS="$SRC/common_os/pcap_stub.c $SRC/common_os/tap.c \
      $SRC/wtp/src/main.c \
      $SRC/libcapwap/src/*.c"

$CC -static -O2 -Wall -DCW_OPENWRT \
    -I "$SRC" -I "$SRC/libcapwap/include/capwap" -I "$SRC/libcapwap/src" $SRCS -o "$OUT"

echo "Built:"
file "$OUT"