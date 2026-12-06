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

## Next: finish the Docker-based CAPWAP prototype

- [ ] Document Docker build, startup, logs, tests, and AC command usage in
      README.md
- [ ] Add realistic test coverage for lost AC responses to clear and reset,
      malformed and duplicate station requests, data-channel loss and recovery
- [ ] Verify data-channel keep-alives and encapsulation against RFC 5415/5416
      and a second implementation
- [ ] Forward actual Ethernet frames between CAPWAP and a local Linux
      interface/bridge instead of logging synthetic test traffic
- [ ] Replace simulated station state with real station/radio operations, or
      explicitly report unsupported operations
- [ ] Read real radio count, radio types, and operational state from the host
      (hostapd/nl80211/iw); retain an explicit test-mode configuration for Docker
- [ ] Complete configuration and validation for multiple radios and radio IDs
- [ ] Review error handling, bounds, sequence matching, and retransmission
      timeout behavior across all control requests
- [ ] Run codec fuzzing and clean ASan/UBSan builds of the daemons
- [ ] Validate the on-wire behavior against RFC 5415/5416 and another CAPWAP
      implementation where available

## AC deployment: virtual machine

- [ ] Document supported VM OS, packages, ports (UDP 5246/5247), and network
      requirements
- [ ] Add a production-oriented AC build/runtime image or VM packaging workflow
- [ ] Replace test-only PSK defaults with required secret configuration and
      document key rotation and permissions
- [ ] Add service management, persistent configuration, logs, and graceful
      shutdown for the VM deployment
- [ ] Test AC reachability and WTP session recovery across VM/network restarts

## WTP deployment: OpenWrt

- [ ] Port the event loop from `poll()` to `uloop` (libubox)
- [ ] Add an OpenWrt SDK package Makefile and dependencies
- [ ] Add procd init script and UCI configuration for AC endpoints, identity,
      DTLS credentials, radio settings, and tunnel interface
- [ ] Cross-build for supported OpenWrt targets (MIPS/ARM, musl) and verify
      mbedTLS compatibility
- [ ] Measure binary/RAM footprint and trim dependencies as needed
- [ ] Integrate with hostapd/nl80211 for radio and station management
- [ ] Run WTP on real OpenWrt hardware against the Docker AC, then the VM AC
- [ ] Verify reboot, link loss, AC failover, and configuration persistence on
      hardware

## Protocol interop and security

- [ ] Confirm control-message RID/WBID values with RFC text or a reference
      implementation
- [ ] Confirm tunnel-mode, radio-type, and data-header bit values against
      RFC 5415/5416
- [ ] Test against a second CAPWAP implementation if available
- [ ] Fuzz the wire/message/data codecs (libFuzzer or AFL)
- [ ] Run clean ASan/UBSan checks on both daemons and all unit tests
- [ ] Decide and add a project license
