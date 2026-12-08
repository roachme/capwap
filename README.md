# CAPWAP in C

This project is a small CAPWAP implementation written in C. It is being
built for the following deployment model:

- **AC:** a Linux virtual machine in the target deployment.
- **WTP:** an OpenWrt wireless router, initially a Cudy WR3000U v1 using the
  MediaTek Filogic target and ARMv8/aarch64.
- **Development:** both AC and WTP run in Docker so protocol behavior can be
  tested without hardware.

The implementation follows CAPWAP RFC 5415 and the IEEE 802.11 binding in RFC
5416. The RFC text used during development is in `docs/rfc/`.

## Current prototype features

The current prototype provides:

- CAPWAP transport and control header codecs.
- TLV element encoding and decoding with malformed-input checks.
- Discovery and least-loaded AC selection.
- DTLS-PSK control-channel setup using mbedTLS.
- Join, configuration status, configure, and run state handling.
- Echo, retransmission, timeout, session replacement, and AC failover logic.
- Fragmentation and reassembly for control messages.
- Configuration update, clear configuration, reset, WTP event, and change-state
  messages.
- AC retransmission of its administrative requests.
- Initial CAPWAP data-channel support on UDP 5247, including keep-alives and
  802.3 data headers.
- Initial station configuration message support.
- IPv4 and IPv6 address elements in the codec.
- UTF-8 and length validation for text fields.
- Docker integration tests covering normal operation, AC selection, failover,
  DTLS failure, clear-text rejection, data-channel binding, station messages,
  and a lost administrative response.

The data path and station handling are still prototype functionality. The
Docker WTP currently uses deterministic test radio information, emits a
synthetic Ethernet frame, and simulates station state. It does not yet control
hostapd/nl80211 or forward traffic through a real Linux bridge on OpenWrt.

## Requirements

For local builds:

- C compiler with C99 support.
- GNU make.
- mbedTLS development libraries.
- POSIX sockets and `poll()`.

For the integration stack:

- Docker Engine.
- Docker Compose v2 (`docker compose`).

The Docker image installs the mbedTLS runtime and builds the AC and WTP from
the source tree. The image is a development and test image; it is not yet a
production AC or OpenWrt package.

## Build and unit tests

Build the libraries, daemons, and test tools:

```sh
make
```

Run the codec tests with AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
make test
```

Build from a clean tree:

```sh
make clean
make test
make all
```

The resulting local binaries are in `build/`:

- `build/ac`
- `build/wtp`
- `build/clear_join`
- `build/ue_test` — deterministic Ethernet-shaped frame sender/listener for the Docker UE test
- `build/test_wire`
- `build/test_msg`
- `build/test_frag`
- `build/test_data`

## Docker development stack

The Compose stack starts two AC containers and one WTP container on a private
Docker network:

- `ac` at `172.28.0.10`, advertised as `ac-docker`.
- `ac-alt` at `172.28.0.11`, advertised as a more heavily loaded fallback.
- `wtp` at `172.28.0.20`.

The stack uses UDP 5246 for CAPWAP control traffic and UDP 5247 for the data
channel. Two additional deterministic test endpoints, `ue1` and `ue2`, exchange
a 60-byte Ethernet-shaped test frame over the private Docker network. Their
fixed source MACs are `02:00:00:00:00:01` and `02:00:00:00:00:02`.

This verifies the C frame generator/listener and Docker endpoint connectivity;
it does **not** exercise Wi-Fi association, station management, or forwarding
through WTP/AC. The WTP's synthetic CAPWAP frame remains a separate test. A
TAP/bridge path connecting UE traffic to CAPWAP is still open work. The test PSK
is defined directly in `docker/compose.yml`; do not use that key outside this
test network.

Start and build the stack:

```sh
docker compose -f docker/compose.yml up -d --build
```

Follow both daemons' logs:

```sh
docker compose -f docker/compose.yml logs -f ac wtp
```

Follow one service or inspect its recent output:

```sh
docker compose -f docker/compose.yml logs -f ac
docker compose -f docker/compose.yml logs --tail=100 wtp
```

You can also use Docker's native container log command. Find the container
names with `docker ps`; with the default Compose project they are typically
`capwap-ac-1`, `capwap-ac-alt-1`, and `capwap-wtp-1`:

```sh
docker logs -f capwap-ac-1
docker logs --tail=100 capwap-wtp-1
```

AC and WTP logs are written to stdout/stderr, so Docker captures them. Daemon
log messages include UTC timestamps, a service tag, and the process ID.

Stop and remove containers, networks, and volumes:

```sh
docker compose -f docker/compose.yml down -v --remove-orphans
```

Run the complete end-to-end test. The script builds the images, starts the
stack, checks the protocol flow, stops the stack, and removes its resources:

```sh
scripts/stack-test.sh
```

The test also verifies that the WTP does not reach RUN with a wrong PSK,
that a clear-text join is rejected by the AC, and that the UE test endpoints
exchange the Ethernet-shaped frame over Docker networking.

## AC test commands

The AC handles administrative test commands through Unix signals. With the
Compose stack running, send a command to the primary AC:

```sh
# Configuration Update Request
docker compose -f docker/compose.yml kill -s USR1 ac

# Clear Configuration Request
docker compose -f docker/compose.yml kill -s USR2 ac

# Reset Request
docker compose -f docker/compose.yml kill -s HUP ac
```

The WTP logs the result of each request and the AC logs the response. The
current stack deliberately drops the first configuration-update response to
exercise AC retransmission and duplicate-response handling.

## Runtime configuration

The daemons currently use environment variables rather than a configuration
file. The most relevant variables are listed below.

### AC

Required:

- `AC_ADDR`: IPv4 address advertised in discovery and used for local identity.
- `CAPWAP_PSK_ID`: DTLS-PSK identity.
- `CAPWAP_PSK`: DTLS-PSK as a hexadecimal string.

Common optional values:

- `AC_NAME`, default `ac`.
- `AC_PORT`, default `5246`.
- `AC_DATA_PORT`, default `5247`.
- `AC_ECHO_SECONDS`, default `30`.
- `AC_ECHO_TIMEOUT_MS`, default `90000`.
- `AC_MTU`, default `1200`.
- `AC_ADMIN_RETX_MS`, default `3000`.
- `AC_ADMIN_MAX_RETX`, default `5`.
- `AC_MAX_WTPS`, default `64`. Joins beyond this many WTPs are refused with
  a Join Response carrying Result Code 4 (Resource Depletion).

`AC_REPORT_ACTIVE` and `AC_REPORT_MAX` are test controls that override the
advertised AC load for deterministic discovery tests.

### WTP

Required:

- `WTP_AC`: comma-separated IPv4 addresses of candidate ACs.
- `WTP_NAME`: WTP name.
- `CAPWAP_PSK_ID`: DTLS-PSK identity.
- `CAPWAP_PSK`: DTLS-PSK as a hexadecimal string.

Common optional values:

- `WTP_AC_PORT`, default `5246`.
- `WTP_ECHO_MS`, default `30000`.
- `WTP_RETX_MS`, default `3000`.
- `WTP_MAX_RETX`, default `5`.
- `WTP_SILENT_MS`, default `30000`.
- `WTP_MTU`, default `1200`.
- `WTP_DATA_KEEPALIVE_MS`, default `30000`.
- `WTP_DATA_DEAD_MS`, default `60000`.
- `WTP_MAX_DISCOVERIES`, default `10`.
- `WTP_MAX_DISC_INTERVAL_MS`, default `20000`.
- `WTP_DISC_INTERVAL_MS`, default `5000`.

`WTP_DUPLICATE_REQUESTS` and `WTP_DROP_ADMIN_RESPONSE_ONCE` are test controls
used by the Docker stack and should not be enabled in a deployment.

## Deployment direction

### AC virtual machine

The intended AC deployment is a Linux VM with UDP 5246 and 5247 reachable from
the WTP network. A production deployment still needs a release package or
installation procedure, service management, persistent configuration, and
credential provisioning. Until those are implemented, use the Docker image for
AC development and testing.

### Cudy WR3000U v1 OpenWrt WTP

The first hardware target is:

- Model: `Cudy WR3000U v1`.
- Board: `cudy,wr3000u-v1`.
- OpenWrt: `25.12.5`, revision `r33051-f5dae5ece4`.
- Target: `mediatek/filogic`.
- CPU: ARMv8 Processor rev 4, expected aarch64/musl userspace.
- Root filesystem: squashfs.

Before packaging for the router, confirm the exact SDK package architecture,
RAM and flash sizes, DSA interfaces, wireless radios, hostapd version, and
available storage on the device. The planned OpenWrt integration is an SDK
package, a procd service, and UCI configuration for AC endpoints, identity,
DTLS credentials, radio settings, and the tunnel interface.

The first hardware milestone is intentionally small: start the WTP through
procd, read its UCI configuration, join the Docker AC over DTLS, survive an AC
restart, and exchange a test 802.3 frame. Real hostapd/nl80211 radio control,
station operations, and production Ethernet forwarding follow after this
protocol milestone is stable.

## Limitations

This is an active prototype and is not production-ready. Known limitations
include:

- The daemons use environment configuration and do not yet install as managed
  VM/OpenWrt services.
- The WTP event loop uses `poll()` rather than OpenWrt `uloop`.
- The Docker WTP uses fake radio data and synthetic frames.
- Docker UEs exchange Ethernet-shaped frames directly over the Docker network;
  they are not connected to the CAPWAP data path.
- Real hostapd/nl80211 integration and station management are not implemented.
- A real bridge/TAP forwarding path is not implemented.
- Interoperability with an independent CAPWAP implementation is not yet
  verified.
- The test PSK in Compose is intentionally public and must not be reused.

See `TODO.md` for the implementation and deployment roadmap.

## Project diagrams and technical reference

- [`docs/PROJECT_OVERVIEW.md`](docs/PROJECT_OVERVIEW.md) — big-picture
  architecture, deployment views, Docker topology, and visual protocol flow.
- [`docs/TECHNICAL_ARCHITECTURE.md`](docs/TECHNICAL_ARCHITECTURE.md) — detailed
  implementation reference for processes, sockets, codecs, DTLS, state machines,
  timers, retries, testing, and planned forwarding.
