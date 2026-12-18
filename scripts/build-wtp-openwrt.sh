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

# All capwap/common translation units the WTP links against. Note common/pcap.c
# is deliberately excluded in favour of common/pcap_stub.c.
SRCS="$SRC/common/common.c \
      $SRC/common/pcap_stub.c \
      $SRC/wtp/wtp.c \
      $SRC/capwap/base.c $SRC/capwap/buf.c $SRC/capwap/capwap.c \
      $SRC/capwap/change_state.c \
      $SRC/capwap/config_status_request.c $SRC/capwap/config_status_response.c \
      $SRC/capwap/data.c \
      $SRC/capwap/discovery_request.c $SRC/capwap/discovery_response.c \
      $SRC/capwap/dtls.c $SRC/capwap/echo.c \
      $SRC/capwap/join_request.c $SRC/capwap/join_response.c \
      $SRC/capwap/keepalive.c $SRC/capwap/tlv.c"

$CC -static -O2 -Wall -DCW_OPENWRT \
    -I "$SRC" -I "$SRC/capwap" $SRCS -o "$OUT"

echo "Built:"
file "$OUT"