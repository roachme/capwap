#!/usr/bin/env bash
# Build the CAPWAP WTP for OpenWrt (musl rootfs) and run it in Docker.
#
# Usage:
#   scripts/openwrt-wtp.sh [AC_IP] [TAG]
#     AC_IP  - address of the AC the WTP should join.
#              Defaults to 127.0.0.1 on the host network (--network=host), which
#              is the simplest dev setup: the container shares the host's
#              network namespace, so the AC running on the host is reachable at
#              127.0.0.1. Pass a real IP for a remote/separate-network AC.
#     TAG    - image tag to stamp. Defaults to capwap/openwrt-wtp:dev.
#
# Pipeline:
#   1. Cross-compile the WTP statically for musl in a throwaway Debian
#      container. libpcap is omitted: it is only used by the dead goto_*
#      fixture harness, so the runtime WTP is fully self-contained.
#   2. `docker build -f Dockerfile.openwrt` lays the binary into an
#      openwrt/rootfs image.
#   3. `docker run` that image as the WTP, contacting the AC on 5246/5247.
#
# Requires: docker, network access to Docker Hub (debian:12-slim, openwrt/rootfs).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

AC_IP="${1:-127.0.0.1}"
TAG="${2:-capwap/openwrt-wtp:dev}"
BUILDER="debian:12-slim"

mkdir -p build

echo "== 1/3 cross-compile static musl WTP =="
docker run --rm -v "$ROOT":/src:ro -v "$ROOT/build":/out -w /src \
    "$BUILDER" sh -c 'apt-get update -qq >/dev/null 2>&1 && \
    apt-get install -y -qq musl-tools file >/dev/null 2>&1 && \
    /src/scripts/build-wtp-openwrt.sh'

echo "== 2/3 build OpenWrt image =="
docker build -f Dockerfile.openwrt -t "$TAG" "$ROOT"

echo "== 3/3 run WTP inside OpenWrt (AC at ${AC_IP}:5246) =="
echo "Stop with Ctrl-C.  Override AC: scripts/openwrt-wtp.sh <AC_IP>"
docker run --rm --name capwap-openwrt-wtp \
    --network=host \
    -e CW_AC_IP="${AC_IP}" \
    "$TAG"