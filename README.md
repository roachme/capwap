# CAPWAP WTP on OpenWrt

Run the CAPWAP WTP (RFC 5415 control plane) on an **OpenWrt musl rootfs** in
Docker, for local development — no WiFi hardware, SDK, or cross-toolchain
installation needed. The WTP joins a CAPWAP AC and progresses through
Discovery → Join → Config Status → Change State → **RUN**.

## CAPWAP data-plane stand (repo root)

The repo root is also the home of the **6-container stand**: an AC, two WTPs,
and two stations in one chain. Bring the whole thing up from the root with a
single command:

```bash
make up          # build images + start ac, wtp1, wtp2, sta1, sta2
```

eqiv. `docker compose up --build` (uses the root `compose.yml`).

Topology and round-trip ping:

```
sta1 --[brA]-- wtp1 --tunnel--> ac --tunnel--> wtp2 --[brB]-- sta2
```

`sta1` (the pinger) sends a marked frame across to `sta2` (the ponger), which
MAC-swaps and sends it back. Verify with:

```bash
make logs C=sta1     # expect: sta: ping ok (iter N)
make logs C=sta2     # expect: sta: ponged 29 bytes (iter N)
```

Useful `make` targets: `up`, `down`, `status`, `logs C=<svc>`, `clean-stack`.
See `compose.yml` for the full environment (per-WTP source ports and session
IDs keep two WTPs on the same `127.0.0.1` distinct to the AC).

## Overview

| Piece                    | What it is                                                              |
|--------------------------|-------------------------------------------------------------------------|
| `scripts/build-wtp-openwrt.sh` | Cross-compiles `wtp` to a **static musl** binary (no libpcap).    |
| `scripts/openwrt-wtp.sh`       | One-shot pipeline: build binary → build image → run in OpenWrt.   |
| `Dockerfile.openwrt`           | `openwrt/rootfs` image with `build/wtp` installed at `/usr/sbin/wtp`.   |
| `common/pcap_stub.c`           | libpcap-free no-op hooks so the WTP links on targets without libpcap.   |

The WTP's runtime state machine uses plain UDP sockets (ports 5246/5247).
`libpcap` is only used by the dead `goto_*` capture-fixture harness, so on
OpenWrt we link against the no-op stub and ship a self-contained binary.

The `openwrt/rootfs` image uses **musl libc**, which is why we cross-compile
statically with `musl-gcc` rather than the host's glibc `gcc`. Host builds via
`make ac` / `make wtp` are unaffected.

## Prerequisites

- Docker (the user runs in the `docker` group; no `sudo` needed)
- Network access to Docker Hub (`debian:12-slim`, `openwrt/rootfs`)
- A buildable AC on the host: `make ac` (glibc build), for the WTP to join

## Start the WTP on OpenWrt

### 1. Run the AC on the host

```sh
make ac
./build/ac          # listens on 5246 (control) and 5247 (data)
```

### 2. Start the WTP in OpenWrt

```sh
scripts/openwrt-wtp.sh            # joins an AC on the host (127.0.0.1)
scripts/openwrt-wtp.sh 192.168.1.5    # join an AC at a specific address
```

That single command:

1. Cross-compiles `build/wtp` to a static musl binary in a throwaway
   Debian container (uses `scripts/build-wtp-openwrt.sh`).
2. `docker build -f Dockerfile.openwrt` bakes it into an `openwrt/rootfs`
   image tagged `capwap/openwrt-wtp:dev`.
3. `docker run --network=host` runs the WTP; the host-network flag makes the
   OpenWrt container share the host's network namespace so it reaches an AC
   on the host at `127.0.0.1`.

### 3. Verify it joined

In the AC log you should see the WTP reach `RUN` with zero retransmissions:

```
[AC] <- Discovery Request (seq=1, model=...)
[AC] -> WTP WTP-AP-01 now in RUN (active=1/32)
```

### Running against an AC on a different host

Pass its address as the first argument; ports remain `CW_AC_IP:5246/5247`.
The AC address and control port are runtime-configurable without a rebuild:

```sh
docker run --rm --network=host \
  -e CW_AC_IP=192.168.1.5 -e CW_AC_PORT=5246 \
  capwap/openwrt-wtp:dev
```

`wtp/wtp.c` reads `CW_AC_IP` / `CW_AC_PORT` (defaults: compiled `AC_SERVER_IP`
/ `5246`), so one binary works on a host, in Docker, or on OpenWrt.

## Do it step by step (without the wrapper)

```sh
# 1. Build the static musl WTP -> build/wtp
docker run --rm -v "$PWD":/src:ro -v "$PWD/build":/out -w /src \
  debian:12-slim sh -c 'apt-get update -qq >/dev/null 2>&1 && \
  apt-get install -y -qq musl-tools file >/dev/null 2>&1 && \
  /src/scripts/build-wtp-openwrt.sh'

# 2. Build the OpenWrt image
docker build -f Dockerfile.openwrt -t capwap/openwrt-wtp:dev .

# 3. Run the WTP inside OpenWrt (host network => reaches AC at 127.0.0.1)
docker run --rm --network=host -e CW_AC_IP=127.0.0.1 capwap/openwrt-wtp:dev
```

## Why no libpcap

`common/pcap.c` (the writable capture harness) links `-lpcap`, which is rarely
present on OpenWrt. `common/pcap_stub.c` provides no-op `pcap_save()` /
`pcap_save_port()` guarded by `CW_OPENWRT`, so the WTP builds on musl with no
external library. `scripts/build-wtp-openwrt.sh` compiles the stub instead of
`pcap.c` and omits `-lpcap`.

## Other OpenWrt-related assets

- `openwrt/wireless.luci-config` — UCI `wireless` config with two AP SSIDs on a
  mac80211 radio (used with `openwrt/setup-wifi.sh`).
- `openwrt/setup-wifi.sh` — configures and starts `hostapd` to broadcast those
  SSIDs, then verifies with `iwinfo`.
- A working `iwinfo` for the OpenWrt rootfs: the running snapshot's `iwinfo`
  package is currently broken (installs no binary), so install the
  ABI-consistent `23.05.5` bundle (`iwinfo` + `libiwinfo`/`libnl-tiny`/`libuci`/
  `libubox`/`libubus`). See the code comments/PR for exact provenance.

> **WiFi warning:** starting `hostapd` on a real NIC (e.g. `wlp0s20f3`) takes
> the device out of client mode and drops the host's own Wi-Fi connection.