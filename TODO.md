# TODO

## Project target

Implement CAPWAP in C. During development, run both AC and WTP in Docker for
repeatable integration tests. The deployment targets are an AC on a virtual
machine and a WTP on OpenWrt hardware.

Status key: [x] done, [~] in progress, [ ] open.

## Current development baseline

- [x] C wire, control-message, fragmentation, data-channel codecs and unit tests
- [x] DTLS-PSK control channel, discovery/join/configure/run flow
- [x] Docker Compose development stack with two ACs and one WTP
- [x] Stack coverage for selection, DTLS, administrative requests, failover,
      wrong PSK and clear-text join rejection
- [x] AC retransmits update, clear-configuration and reset requests; stack test
      drops an initial response and verifies retry/duplicate-response handling
- [x] Initial CAPWAP data-channel keep-alive and 802.3 frame codec support
- [x] Station configuration message codec and simulated add/delete handling
- [x] Add a C UE frame generator/listener and two deterministic Docker UE services
      with fixed MAC addresses (test-network Ethernet only; not Wi-Fi or CAPWAP
      forwarding)
- [x] Add project overview and technical architecture documentation with diagrams

## Priority 1: complete an end-to-end Docker data path

Goal: make Docker traffic traverse the CAPWAP data channel, so the integration
stack tests actual Ethernet forwarding instead of only protocol messages and
synthetic frames.

- [ ] Keep Docker Compose configuration explicitly test-only; require
      provisioned PSK secrets for deployment and never reuse the test key
- [ ] Add a WTP-side TAP interface and include its file descriptor in the WTP
      poll loop
- [ ] Read Ethernet frames from the WTP TAP interface and encapsulate them with
      `capwap_data_encode()` over UDP 5247
- [ ] Decode incoming WTP data frames and write the Ethernet payload to the TAP
      interface
- [ ] Add an AC-side TAP or bridge interface for each WTP data session
- [ ] Forward decoded WTP frames to the AC-side interface and reverse traffic
      back to the correct WTP
- [ ] Handle broadcast, unknown unicast, and known unicast forwarding
- [ ] Add frame size, MTU, source-MAC, and destination-MAC validation
- [ ] Prevent forwarding loops and duplicate frame reflection
- [ ] Add explicit WTP data states: unbound, bound, and dead
- [ ] Reject data frames until the control session and Session ID are bound
- [ ] Add per-WTP data counters for frames, bytes, malformed packets, drops, and
      keepalive failures
- [ ] Connect `ue1` and `ue2` to the TAP/bridge path instead of direct UDP
      endpoint-to-endpoint testing
- [ ] Add end-to-end UE unicast, broadcast, ARP, bidirectional traffic,
      station add/delete, and recovery tests
- [ ] Add Docker TAP permissions, bridge setup, and teardown to the test stack
- [ ] Test data-channel loss, rebinding, WTP restart, and AC failover

## Priority 2: strengthen protocol correctness and recovery

- [ ] Add stack tests for lost clear/reset responses, malformed and duplicate
      station requests, lost Join/Configuration/Echo responses, data-channel
      loss/recovery, and process restart recovery
- [ ] Review bounds, malformed packets, sequence matching, and retry timeouts
      for every request/response exchange
- [ ] Test sequence-number wraparound, maximum element lengths, zero-length
      elements, and exact fragmentation boundaries
- [ ] Verify fragment offsets, F/M/L flags, MTU calculations, and reassembly
      behavior under out-of-order and incomplete fragments
- [ ] Handle simultaneous AC failover and data-channel recovery
- [ ] Improve stale-session cleanup and same-name WTP replacement behavior
- [ ] Define result codes for unsupported operations instead of reporting
      successful hardware changes in production mode
- [ ] Complete multi-radio/radio-ID handling and add corresponding tests
- [ ] Add capability negotiation for WBID, radio types, tunnel mode, MAC mode,
      encryption, MTU, and supported control addresses
- [ ] Add IPv6 control and data transport with dual-stack configuration
- [ ] Verify wire behavior against RFC 5415/5416 and a reference peer
- [ ] Test against a second CAPWAP implementation when available
- [ ] Capture and inspect representative packets with Wireshark

## Priority 3: real station and radio integration

- [ ] Define a platform-neutral radio backend interface for listing radios,
      changing radio state, adding/deleting stations, and reading statistics
- [ ] Keep a deterministic mock radio backend for Docker tests
- [ ] Implement station lifecycle tracking: add, delete, authorization,
      timeout, roaming, reassociation, and duplicate-MAC handling
- [ ] Track station-to-radio mapping and station statistics
- [ ] Read radio count, radio types, and operational state from hostapd/nl80211
      or `iw` on OpenWrt
- [ ] Integrate hostapd control sockets for radio and station operations
- [ ] Translate hostapd association/disassociation events into WTP events
- [ ] Recover cleanly when hostapd or a radio restarts
- [ ] Test multiple radios and radio-specific station operations
- [ ] Ensure simulated station handling is clearly test-only and cannot be
      enabled accidentally in a deployment

## Priority 4: configuration, management, and observability

- [ ] Replace environment-only runtime configuration with validated config files
- [ ] Add separate AC and WTP configuration schemas
- [ ] Map WTP configuration to OpenWrt UCI
- [ ] Support secure credential files with restrictive permissions
- [ ] Add configuration reload and validation without losing active sessions
- [ ] Add AC status reporting for WTP count, session state, data counters,
      retransmissions, fragments, stations, and last error
- [ ] Add WTP status reporting for AC selection, control state, data state,
      radio state, station count, and reconnect reason
- [ ] Add a Unix-domain management socket to the AC
- [ ] Add a `capwapctl` CLI for status, WTP listing, update, reset, disconnect,
      and session inspection
- [ ] Keep management commands separate from the CAPWAP control port
- [ ] Add structured log fields while retaining readable Docker logs
- [ ] Add graceful shutdown and signal handling for both daemons

## Priority 5: AC virtual-machine deployment

- [ ] Pick and document the initial VM OS/release, packages, and deployment
      method; document firewall requirements for UDP 5246 and 5247
- [ ] Add a repeatable AC release build/package separate from the Docker image
- [ ] Add a systemd service and dedicated service account
- [ ] Add service restart policy, readiness checks, and graceful shutdown
- [ ] Require provisioned DTLS credentials; document secret permissions,
      provisioning, rotation, and backup
- [ ] Add persistent configuration and log rotation
- [ ] Test WTP join, reconnect, failover, and session recovery across AC and
      VM/network restarts
- [ ] Add resource limits, peer limits, station limits, and least-privilege
      service configuration

## Priority 6: OpenWrt WTP deployment

Initial target: Cudy WR3000U v1 (`cudy,wr3000u-v1`) running OpenWrt 25.12.5
(r33051-f5dae5ece4), target `mediatek/filogic`, ARMv8/aarch64, squashfs.
Keep architecture and platform dependencies isolated so additional OpenWrt
targets can be added after the first device works. The current near-term focus
remains Docker images and integration tests for both AC and WTP.

- [ ] Download and pin the matching OpenWrt 25.12.5 `mediatek/filogic` SDK;
      confirm SDK package architecture and staging toolchain
- [ ] Record WR3000U v1 RAM/flash layout, DSA network ports, wireless radios,
      hostapd version, and available storage before packaging
- [ ] Add an OpenWrt SDK package Makefile and declare required dependencies
- [ ] Cross-build with musl and measure binary/RAM/flash footprint
- [ ] Confirm mbedTLS compatibility with the target OpenWrt release
- [ ] Add a procd init script and UCI configuration for AC endpoints, WTP
      identity, DTLS credentials, radio settings, and tunnel interface
- [ ] Start only after network and radio dependencies are available
- [ ] Check whether `uloop`/libubox should replace or complement `poll()`
- [ ] Integrate the TAP/bridge data path on the router
- [ ] Integrate radio discovery and station operations with hostapd/nl80211
- [ ] Run the hardware WTP against the Docker AC, then the VM AC
- [ ] Verify boot/reboot, link loss, AC failover, configuration persistence,
      and resource use on the WR3000U v1
- [ ] Once the first device is stable, add other OpenWrt targets by SDK
      architecture/subtarget and track hardware-specific radio integration

## Priority 7: testing, interoperability, and security

- [ ] Add codec fuzzing for wire headers, elements, messages, fragmentation,
      keepalives, and data packets using libFuzzer or AFL
- [ ] Run clean ASan/UBSan checks on both daemons and all unit tests
- [ ] Add long-running soak tests with multiple WTPs and repeated failover
- [ ] Add Docker services for multiple concurrent WTPs with distinct radios,
      names, and Session IDs
- [ ] Test peer-table exhaustion and configured resource limits
- [ ] Test malformed, oversized, unexpected-RID, unexpected-WBID, and
      unbound data packets
- [ ] Confirm DTLS identity and PSK rejection behavior for all failure cases
- [ ] Define deployment security requirements, including credential handling,
      least privilege, resource limits, and network exposure
- [ ] Remove public test credentials from production examples and release builds
- [ ] Document credential rotation and incident response
- [ ] Decide and add a project license

## Suggested delivery sequence

1. WTP TAP interface and AC TAP/bridge forwarding.
2. Docker UE traffic through CAPWAP UDP 5247.
3. Data-path recovery, MTU, broadcast, and forwarding tests.
4. Radio backend abstraction with a deterministic Docker mock.
5. hostapd/nl80211 and real station lifecycle integration.
6. OpenWrt package, UCI configuration, and procd service.
7. AC VM packaging, management CLI, observability, and production hardening.
