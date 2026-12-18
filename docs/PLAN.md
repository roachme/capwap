# CAPWAP Implementation Plan

This document is the working roadmap for completing the CAPWAP
implementation. It is derived from the architecture in
[`ARCHITECTURE.md`](ARCHITECTURE.md): phases add protocol behavior in the
order the architecture depends on it, and each phase lists deliverables and
an explicit "done when" exit criterion.

Status key: [x] done, [~] in progress, [ ] open.

## Phase 0 — Baseline and contracts (current state)

The prototype today implements: the full control-path wire formats, the
session lifecycle over plain UDP (discovery, join, configuration, RUN), echo
and retransmission, control fragmentation and bounded reassembly, AC
administrative commands, failover between two ACs, an initial data channel
(keepalive + 802.3 payload codec), station configuration messages with
simulated station state, and codec unit tests plus a Docker integration
stack.

- [x] Codec library: wire, control messages, fragmentation, data channel
- [x] Unit tests for all four codec modules (ASan/UBSan via `make test`)
- [x] Docker development stack: two ACs, one WTP, two simulated STAs
- [x] Integration coverage: AC selection, join/configure, administrative
      retries, failover, STA frame exchange
- [x] Acceptance of the architecture document
- [~] Gap audit: every section of RFC 5415/5416 mapped to code, tests, or a
      phase below (tracked in `ARCHITECTURE.md` status markers)

**Exit criterion:** the gap audit is complete and each item is filed under a
phase below.

## Phase 1 — Control plane complete (RFC 5415 core)

Goal: the control channel behaves per RFC 5415 for every message the daemons
exchange, with no known behavioral deviation.

- [x] Full RFC state machines: WTP states Sulking, Idle, Discovery, Join,
      Configure, Data Check, Run, Reset replace the simplified
      `ST_DISCOVERY/ST_JOIN/ST_CONFIGURE/ST_RUN` enum; AC peer lifecycle
      gains Config and Data Check spans (state transition map in
      ARCHITECTURE.md §3.4)
- [x] ChangeStatePendingTimer: AC refuses/clears a change-state exchange that
      exceeds the timer
- [x] Complete Result Code element support: all RFC 5415 §4.6.35 result
      codes, including Failure – Missing Mandatory / Unrecognized Message
      Element handling per §4.5.1.5
- [x] Sequence-number wraparound tests (255 → 0 with pending request)
- [x] Fragment edge cases: exact MTU boundaries, out-of-order and duplicate
      fragments, fragment ID reuse, offset overflow
- [x] Multi-radio bookkeeping: distinct RIDs across discovery, join,
      config-status, change-state, and station messages
- [x] Primary Discovery (types 19/20) for AC re-selection after failover
- [x] IPv6 control transport and dual-stack discovery alongside IPv4
- [x] Wireshark capture fixtures for every control message type (golden
      packets checked into `capwap/tests/fixtures/`)

**Done when:** every RFC 5415 control-message type the AC and WTP exchange
follows the full RFC state machine and round-trips through a Wireshark-
verified capture fixture (`scripts/fixtures.sh` regenerates and verifies the
golden packets under `capwap/tests/fixtures/`). The Docker `stack-test.sh`
end-to-end run is a Phase 2 deliverable (see below).

## Phase 2 — Data plane and IEEE 802.11 binding (RFC 5416)

Goal: Ethernet frames traverse the CAPWAP data channel end to end, per RFC
5416 §6.2, replacing synthetic-only traffic.

- [ ] WTP-side TAP interface; include its fd in the WTP `poll()` loop
- [ ] Read 802.3 frames from TAP, encapsulate with `capwap_data_encode()`,
      send on UDP 5247
- [ ] Decode WTP data frames on the AC; write payload to a per-session
      TAP/bridge interface
- [ ] AC reverse path: forward frames from the upstream interface back to the
      correct WTP session
- [ ] Forwarding policy: broadcast, unknown unicast, known unicast,
      destination-MAC validation, no loop/reflection
- [ ] Explicit WTP data states Unbound → Bound → Dead, driven by
      DataChannelKeepAlive / DataChannelDeadInterval and the RFC data
      binding rules (frames dropped while unbound)
- [ ] DataCheckTimer on the AC: session reset if the post-join data keepalive
      exchange does not complete
- [ ] Data-channel fragmentation for payloads over the MTU
- [ ] Per-WTP data counters: frames, bytes, malformed, drops, keepalive
      failures
- [ ] Docker TAP/bridge setup and teardown; connect `sta1`/`sta2` through the
      WTP/AC data path instead of direct UDP
- [ ] End-to-end STA scenarios: unicast, broadcast, ARP, bidirectional
      traffic, station add/delete, link loss and rebinding

**Done when:** `scripts/stack-test.sh` verifies a frame from `sta2` reaches
`sta1` through `wtp` and `ac` over the TAP/bridge path, plus a loss/recovery
scenario.

## Phase 3 — Security (RFC 5417 threat model)

Goal: a deployment-grade authenticated and encrypted control channel.

- [ ] DTLS 1.2 (RFC 6347) transport shim with the CAPWAP/DTLS command and
      notification API from RFC 5415 §2.3.2; WaitDTLS and DTLSSessionDelete
      timers
- [ ] Join flow moved inside the DTLS session; clear-text joins refused once
      security is enabled
- [ ] Credential provisioning (files with restrictive permissions; no public
      test credentials in release builds)
- [ ] Session ID and control exchange protected by DTLS; data-channel binding
      keyed from the DTLS session
- [ ] Rejection-path tests: wrong credentials, expired credentials, replay,
      truncated handshake, DoS attempt on the DTLS listener
- [ ] Keep plain-UDP mode available as an explicit test-only option

**Done when:** the stack test runs the full discovery/join/config/RUN flow
over DTLS with a fresh provisioned credential set, and the threat scenarios
above fail closed.

## Phase 4 — Radio and station backend

Goal: separate the WTP from simulated radio data behind a platform-neutral
interface.

- [ ] Radio backend interface: list radios, radio state, station add/delete,
      station statistics, radio statistics (RFC 5416 §6 radio statistics
      elements)
- [ ] Deterministic mock radio backend for Docker (replaces hard-coded
      `fill_info()` data)
- [ ] Station lifecycle on the backend: add, delete, authorization, timeout,
      roaming, reassociation, duplicate MAC
- [ ] hostapd/nl80211 backend for OpenWrt (radio/station discovery and
      operations)
- [ ] Translate hostapd association/disassociation events into WTP Event
      messages
- [ ] Stats reporting per StatisticsTimer/ReportInterval
- [ ] Recovery when hostapd or a radio restarts

**Done when:** the Docker WTP reports real backend-interfaces statistics and
performs station add/delete over the interface, and the same binary builds
for OpenWrt with the hostapd backend.

## Phase 5 — Configuration and management

- [ ] Validated config files replace environment variables (separate AC and
      WTP schemas)
- [ ] Configuration reload without dropping active sessions
- [ ] Unix-domain management socket on the AC; `capwapctl` CLI (status, WTP
      list, update, reset, disconnect, session inspection)
- [ ] Structured log fields while keeping readable Docker logs
- [ ] Graceful shutdown and signal handling for both daemons

**Done when:** an operator can restart, reconfigure, and inspect both
daemons without environment edits, and reload preserves sessions.

## Phase 6 — Deployment

### AC VM

- [ ] Repeatable release build/package separate from the Docker image
- [ ] systemd service, dedicated service account, restart policy, readiness
- [ ] Provisioned credentials (see Phase 3), persistent configuration, log
      rotation
- [ ] Firewall documentation: UDP 5246/5247 access rules
- [ ] Resource and peer limits; least-privilege service configuration

### OpenWrt WTP (Cudy WR3000U v1, `cudy,wr3000u-v1`, 25.12.5)

- [ ] Download and pin the `mediatek/filogic` SDK; confirm architecture and
      toolchain
- [ ] SDK package Makefile with declared dependencies; musl cross-build;
      measure footprint
- [ ] procd init script and UCI schema: AC endpoints, identity, credentials,
      radio settings, tunnel interface
- [ ] `uloop`/libubox evaluation against the current `poll()` loop
- [ ] TAP/bridge data path on device (Phase 2) and hostapd backend (Phase 4)
- [ ] Hardware acceptance: boot/reboot, link loss, AC failover, config
      persistence, resource use against the Docker AC, then the VM AC

**Done when:** the WR3000U v1 joins the VM AC over DTLS, survives an AC
restart and a rebind, and forwards a test frame; repeatable for additional
OpenWrt targets afterwards.

## Phase 7 — Hardening, interoperability, and observability

- [ ] Codec fuzzing: wire headers, elements, messages, fragmentation,
      keepalives, data packets (libFuzzer or AFL)
- [ ] Soak tests: multiple WTPs, repeated failover, peer-table exhaustion,
      resource limits
- [ ] Malformed/oversized/unexpected-RID/unexpected-WBID/unbound data packet
      tests
- [ ] Verification against RFC 5415/5416 and an independent CAPWAP
      implementation
- [ ] Capture suite (Phase 1 fixtures) extended to data channel and DTLS
- [ ] Security hardening review per RFC 5417, including credential rotation
      and incident response documentation
- [ ] Project license decision

**Done when:** CI runs unit tests, fuzz targets, soak tests, and one
interop session against a second implementation.

## Delivery sequence

```mermaid
flowchart LR
    P0[P0 baseline] --> P1[P1 control plane]
    P1 --> P2[P2 data plane / 802.11]
    P1 --> P3[P3 security]
    P2 --> P4[P4 radio backend]
    P3 --> P5[P5 management]
    P4 --> P6[P6 deployment]
    P3 --> P6
    P2 --> P6
    P6 --> P7[P7 hardening / interop]
```

The critical path is P1 → P2 → P4 → P6: control plane correctness unlocks
the data plane, which unlocks real radio use on hardware. P3 (security) can
proceed in parallel with P2 because the DTLS shim does not change the codec
or state machines.

## Decisions and deferred work

- **Image data / firmware upgrade** (types 15/16, Image Identifier 25):
  deferred, not part of hardware milestone 1; revisit with AC packaging in
  phase 6.
- **Data Transfer** (types 21/22): deferred until a real use case appears.
- **Primary Discovery** (19/20): added in phase 1 as part of AC re-selection
  after failover.
- **Native 802.11 (split MAC) data mode**: codec-ready; the 802.3 mode is
  the delivery target for the bridge-based data path.
- **Plain-UDP mode**: retained as an explicit test-only option after phase 3.