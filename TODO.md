# TODO

Status key: [x] done, [ ] open, [~] in progress.

## Stage 2 (committed)

- [x] Wire codec (header, control header, TLV elements) with tests
- [x] Discovery/Join request and response, with mandatory-element checks
- [x] Echo request/response
- [x] WTP state machine (DISCOVERY -> JOIN -> RUN) with retransmits
- [x] AC discovery, join, echo, session expiry
- [x] Docker stack and end-to-end test (clear text control)

## Stage 3: DTLS on the control channel (done)

- [x] DTLS module (`src/dtls.c`, mbedTLS 3.6, PSK, cookie verification)
- [x] WTP uses DTLS after discovery (DISCOVERY -> DTLS -> JOIN -> RUN)
- [x] AC uses DTLS for join and echo; discovery stays clear text
- [x] Makefile links mbedTLS for the daemons
- [x] Clear-text echo is rejected by the AC (checked with a raw UDP packet)
- [x] Docker: builder and runtime images install mbedTLS
- [x] Compose sets `CAPWAP_PSK_ID` and `CAPWAP_PSK` on both sides (test-only key)
- [x] Stack test: DTLS sync, AC outage and resync
- [x] Stack test: wrong PSK never reaches RUN (negative test)
- [x] Handshake verified end to end (local smoke test and Docker stack test;
      no separate in-process unit test)
- [x] Clear-text join rejection is in the stack test (phase 5, via tools/clear_join)

## Stage 4: Configure state and config messages (done)

- [x] Configuration Status Request/Response (codec, tests, daemons)
- [x] Configuration Update Request/Response (AC sends on SIGUSR1)
- [x] WTP goes JOIN -> CONFIGURE -> RUN; AC timers applied by the WTP
- [x] Clear Configuration Request/Response (AC sends on SIGUSR2)
- [x] WTP Event Request/Response (WTP reports reboot statistics after RUN)
- [x] Change State Event Request/Response (WTP reports radio 1 enabled after RUN)
- [x] Reset Request/Response (AC sends on SIGHUP; WTP simulates a reboot
      and rejoins). The reboot is simulated, not a process restart.
- [x] AC replaces a stale session when a WTP restarts from a new address
- [x] AC rebuilds the DTLS peer on a new ClientHello (CLIENT_RECONNECT)
- [x] Stack test covers every message above
- [ ] AC retransmits its own requests (update, clear, reset are sent once)

## Stage 5: Protocol correctness

- [x] Fragmentation and reassembly (RFC 5415 3.4): `src/frag.c`, used on DTLS
      in both daemons. Clear-text discovery is not fragmented.
- [x] Discovery: WTP_AC lists several ACs. The WTP collects replies for
      DiscoveryInterval (WTP_DISC_INTERVAL_MS), connects to the least loaded
      AC (active/max WTPs), and falls back to another AC when the selected one
      is lost.
- [x] Discovery: MaxDiscoveries (10), random spacing up to MaxDiscoveryInterval
      (20 s), then SilentInterval (30 s), per RFC 5415 4.7-4.8
- [x] Sequence numbers: 8-bit wrap is natural; duplicates are answered from a
      per-peer response cache on the AC (tested in the stack)
- [x] Session ID on rejoin: same session is refreshed, a new one replaces the stale one
- [x] Echo, retransmit, silent and discovery timers use the spec defaults
- [x] UTF-8 validation (with length caps) on names, locations, descriptors, image IDs
- [x] IPv6 control and local address elements in the codec (daemons still use IPv4 transport)
- [x] AC Information sub-elements (Hardware and Software Version, required)
- [x] Review of bit and enum values: tunnel and radio-type bits match the RFC
      figures; R-MAC field is "not supported"; control RID/WBID still unverified
      (the RFC does not say what they must be for control messages)

## Stage 6: 802.11 binding (RFC 5416)

- [ ] WTP Radio Information per radio, real radio types from hostapd/iw
- [ ] Data channel: UDP 5247, WBID 1, RID and header flags
- [ ] Keep-alive packets on the data channel (K bit)
- [ ] Tunnel modes: 802.3 tunnel at minimum
- [ ] Forward frames between the tunnel and a local interface (tun/bridge)
- [ ] Station configuration messages (add/delete station)

## Stage 7: OpenWrt

- [ ] Port the event loop from `poll()` to `uloop`
- [ ] Package Makefile for the OpenWrt SDK
- [ ] procd init script and UCI config
- [ ] Cross-build for MIPS/ARM with musl
- [ ] Binary size check and trimming
- [ ] Run WTP on real OpenWrt hardware against the Docker AC

## Interop and verification

- [ ] Check control RID/WBID choice (0 and 1) against RFC text or a reference implementation
- [ ] Check tunnel-mode and radio-type bit values against RFC 5415/5416
- [ ] Test against a second CAPWAP implementation if one can be found
- [ ] Run the fuzzer on the codec (libFuzzer or AFL) — not started
- [ ] Clean run with ASan/UBSan on both daemons

## Housekeeping

- [ ] Document build and test commands in README.md (README is empty)
- [ ] Remove the test-only PSK default from anything that looks production-like
- [ ] Decide on license
