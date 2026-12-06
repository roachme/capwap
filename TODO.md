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

## Immediate milestone: Docker images and integration prototype

Goal: use Docker images for both AC and WTP during current development, with a
repeatable integration stack. The first hardware WTP target is the Cudy WR3000U
v1 in the office (`cudy,wr3000u-v1`, MediaTek `mediatek/filogic`, ARMv8/aarch64);
keep the C implementation portable so support can expand to other OpenWrt
devices later.

- [x] Document Docker image build, stack start/stop/log/test commands, AC test
      commands, and the current UE test scope in README.md
- [ ] Keep Docker Compose configuration explicitly test-only; require
      provisioned PSK secrets for deployment and never reuse the test key
- [ ] Add stack tests for lost clear/reset responses, malformed and duplicate
      station requests, data-channel loss/recovery, and restart recovery
- [ ] Connect the UE containers to a WTP-side TAP/bridge and encapsulate frames
      over CAPWAP UDP 5247; forward decapsulated frames from the AC to the UE
      bridge (current UE traffic stays on the Docker network)
- [ ] Add end-to-end UE unicast/broadcast, station add/delete, and recovery
      tests that traverse the WTP/AC path; current UE test only checks Docker
      endpoint-to-endpoint UDP delivery of an Ethernet-shaped test frame
- [ ] Make simulated station handling clearly test-only; otherwise return an
      explicit unsupported/failure result instead of claiming host changes
- [ ] Read radio count, types, and operational state from the host via
      hostapd/nl80211/iw; keep an explicit deterministic Docker test mode
- [ ] Complete multi-radio/radio-ID handling and add corresponding tests
- [ ] Review bounds, malformed packets, sequence matching, and retry timeouts
      for every request/response exchange
- [ ] Verify wire behavior against RFC 5415/5416 and a reference peer when
      available
- [ ] Run codec fuzzing and clean ASan/UBSan builds of both daemons

## Deployment milestones

### AC on a virtual machine

- [ ] Pick and document the initial VM OS/release, packages, and deployment
      method; document network/firewall requirements for UDP 5246 and 5247
- [ ] Add a repeatable AC release build/package for that VM target (separate
      from the Docker integration image)
- [ ] Require provisioned DTLS credentials; document secret file permissions,
      provisioning, and rotation
- [ ] Add service management, persistent configuration, useful logs, and
      graceful shutdown/restart behavior
- [ ] Test WTP join, reconnect, and session recovery across AC and VM/network
      restarts

### WTP on OpenWrt hardware

Initial target: Cudy WR3000U v1 (`cudy,wr3000u-v1`) running OpenWrt 25.12.5
(r33051-f5dae5ece4), target `mediatek/filogic`, ARMv8/aarch64, squashfs.
Keep architecture and platform dependencies isolated so additional OpenWrt
targets can be added after the first device works. The current near-term focus
remains Docker images and integration tests for both AC and WTP.

- [ ] Download and pin the matching OpenWrt 25.12.5 `mediatek/filogic` SDK;
      confirm the SDK package architecture and staging toolchain
- [ ] Record the WR3000U v1 RAM/flash layout, DSA network ports, wireless
      radios, hostapd version, and available storage before packaging
- [ ] Add an OpenWrt SDK package Makefile and declare required dependencies
- [ ] Check whether `uloop`/libubox is needed for the selected release; port
      from `poll()` if it benefits OpenWrt lifecycle/integration
- [ ] Add a procd init script and UCI configuration for AC endpoints, WTP
      identity, DTLS credentials, radio settings, and tunnel interface
- [ ] Cross-build and run on the WR3000U v1 (Cortex-A53/aarch64, musl);
      measure binary/RAM footprint and confirm mbedTLS compatibility
- [ ] Integrate radio discovery and station operations with hostapd/nl80211
- [ ] Run the hardware WTP against the Docker AC, then the VM AC
- [ ] Verify boot/reboot, link loss, AC failover, configuration persistence,
      and resource use on the WR3000U v1
- [ ] Once the first device is stable, add other OpenWrt targets by SDK
      architecture/subtarget and track hardware-specific radio integration

## Protocol interop and security

- [ ] Confirm control-message RID/WBID values against RFC text or a reference
      implementation
- [ ] Confirm tunnel-mode, radio-type, and data-header bit values against
      RFC 5415/5416
- [ ] Test against a second CAPWAP implementation if available
- [ ] Fuzz the wire/message/data codecs (libFuzzer or AFL)
- [ ] Run clean ASan/UBSan checks on both daemons and all unit tests
- [ ] Define deployment security requirements, including credential handling,
      least privilege, and resource limits
- [ ] Decide and add a project license
