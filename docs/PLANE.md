# CAPWAP Data Plane (PLANE.md)

This document is the working roadmap for the **CAPWAP data channel** (UDP
5247). It complements [`PLAN.md`](PLAN.md), which covers the full protocol and
the delivery sequence. Here we track only the data plane — keep-alives,
IEEE 802.3 frame encapsulation, WTP/AC data binding, and the bridge path —
so it can be worked on independently of the control plane.

Status key: `[x]` done, `[~]` in progress, `[ ]` open. Data-plane items that
belong to a broader phase (e.g. security keying) are cross-referenced to
`PLAN.md` rather than restated.

---

## Where the data plane is today

The data channel is **plain UDP on `5247`** (`CW_DATA_PORT`, `capwap/data.h`).
Both daemons live on `127.0.0.1` and speak directly over loopback; there is no
TAP, bridge, MTU fragmentation, or per-packet binding check yet.

What actually exists in the tree:

- `capwap/keepalive.c` — `cw_data_keepalive_put()`: 8-byte CAPWAP transport
  header with the **K** bit set, the 16-bit message-element length, and a
  Session ID element (type 35, 16 bytes).
- `capwap/data.c` — `cw_data_frame_put()`: a CAPWAP transport header (WBID
  1 = IEEE 802.11 binding, **T** bit selects native-802.11 vs IEEE 802.3)
  followed by the raw Ethernet frame. Single-datagram payloads only.
- `wtp/wtp.c`
  - `handle_data_check()` — sends the data keep-alive (K=1) on the connected
    data socket and blocks on `recv()` for the AC's echo.
  - `handle_run()` — sends echo requests on the control channel and one
    **synthetic IEEE 802.3 broadcast/ARP frame** over the data channel.
- `ac/ac.c`
  - `data_plane_thread()` — binds UDP `5247`, echoes incoming K=1 keep-alives
    back with **K=0** so the WTP's `recv()` unblocks, and currently just logs
    K=0 data frames.
  - Every WTP is tracked as a per-peer **session** (`wtp_peer_t`,
    `MAX_WTP_PEERS`) keyed by control-plane address, carrying the `session_id`
    learned during Join — the seed for data binding.

The happy path runs end to end: the WTP reaches RUN, the AC echoes the data
keep-alive (30-byte reply), and the AC logs the synthetic frame. That is the
boundary this plan grows from.

---

## Architecture at a glance

```mermaid
flowchart LR
    Frame[802.3 frame] --> Encode[cw_data_frame_put]
    Encode --> Header[CAPWAP data header\nRID + WBID + flags]
    Header --> UDP[UDP 5247]
    UDP --> Decode[AC data_plane_thread]
    Decode --> Inspect[validate + forward/bridge]

    Session[WTP Session ID] --> KA[cw_data_keepalive_put]
    KA --> UDP
    UDP --> KAD[AC echoes K=0]
    KAD --> OUT[WTP clears outstanding timer]
```

Two distinct packet kinds share UDP 5247 (RFC 5415 §4.4):

| Kind | Header | Purpose |
|------|--------|---------|
| **Data channel keep-alive** | K=1 + Session ID element | Bind the data path; AC echoes with K=0 |
| **Data payload** | K=0, T selects 802.11/802.3, WBID=1 | Carry an Ethernet/802.11 frame |

---

## Phase DP-1 — Bind the data channel to a session  `[x]`

Goal: the AC accepts data and keep-alives **only** from a WTP it has joined,
keyed by the Session ID, and drops everything else.

- [x] Per-WTP session registry on the AC (`wtp_peer_t`, keyed by control
      address; stores `session_id` from Join)
- [x] Data `data_plane_thread` looks up the sender against joined sessions
      before echoing a keep-alive or accepting a frame (validated by the
      keep-alive's Session ID; K=0 frames validated by the bound data source
      address)
- [x] Drop keep-alives/frames whose Session ID (or source address) does not
      match a joined WTP; log a counter
- [ ] WTP keeps its data socket bound to the same session for the whole
      session lifetime

**Done when:** a frame or keep-alive from an unjoined/unknown source is
ignored, and a joined WTP's keep-alive is echoed and accepted.

---

## Phase DP-2 — Data state machine (Unbound → Bound → Dead)  `[ ]`

Goal: model the RFC 5415 §4.4.2 data states explicitly instead of implicitly.

- [ ] WTP data states: **Unbound** (before control session), **Bound** (after a
      successful keep-alive exchange), **Dead** (after `DataChannelDeadInterval`
      without traffic)
- [ ] Keep-alive timed data channel on the WTP (data channel accurate timer),
      distinct from the control echo interval
- [ ] Frames received while **Unbound/Dead** are dropped (RFC requirement)
- [ ] AC-side `DataCheckTimer`: reset the session if the post-Join data
      keep-alive exchange does not complete
- [ ] Link the WTP's data lifetime to the control session: teardown the data
      channel when the control session resets (this exercises the AC peer
      registry's deletion path — peers are currently only ever added)

**Done when:** a timed-out WTP is dropped on the AC (peer removed, connected
count decreases) and a WTP whose data go silent is marked Dead rather than
sending.

---

## Phase DP-3 — Data fragmentation and MTU  `[ ]`

Goal: carry payloads larger than one datagram, mirroring the control channel.

- [ ] Use the F/M/L flags to fragment/defragment data payloads over the MTU
- [ ] MTU handling and avoidance between WTP and AC (`WTP_MTU`/`AC_MTU`)
- [ ] Fragment edge cases: exact MTU boundaries, out-of-order and duplicate
      fragments, fragment ID reuse, offset overflow
- [ ] Data-channel fragmentation unit tests

**Done when:** a frame larger than the MTU round-trips intact over UDP 5247.

---

## Phase DP-4 — Real interface / bridge path (RFC 5416 §6.2)  `[ ]`

Goal: Ethernet frames traverse the data channel end to end between real
interfaces, replacing the single synthetic frame.

- [ ] WTP-side **TAP interface**; include its fd in the WTP `poll()` loop
- [ ] Read 802.3 frames from the TAP, encapsulate with `cw_data_frame_put()`
      (K=0, T=0), send on UDP 5247
- [ ] Decode on the AC and write the payload to a per-session TAP/bridge
      interface
- [ ] AC reverse path: forward frames from the wired/upstream interface back
      to the correct WTP session
- [ ] Forwarding policy: broadcast, unknown unicast, known unicast,
      destination-MAC validation, no loop/reflection (RFC 5416)
- [ ] Docker TAP/bridge setup and teardown; route `sta1`/`sta2` traffic through
      the WTP/AC data path instead of direct UDP
- [ ] End-to-end STA scenarios: unicast, broadcast, ARP, bidirectional traffic,
      link loss, rebinding

**Done when:** a frame from a station reaches another station through the WTP
and AC over TAP/bridge, plus a loss/recovery scenario passes.

---

## Phase DP-5 — Data counters and observability  `[ ]`

Goal: the data plane is measurable and auditable.

- [ ] Per-WTP data counters: frames, bytes, malformed, dropped, keep-alive
      failures, binding failures
- [ ] Structured log fields for data events (keep-alive echo, frame, drop)
- [ ] Capture fixtures: Wireshark entries for both a K=1 keep-alive and a
      K=0 802.3 frame on UDP 5247

**Done when:** per-WTP counters appear in `capwapctl`/logs and a keep-alive
and a data frame verify in Wireshark against checked-in fixtures.

---

## Out of scope here

- **Control plane** state machines, timers, retransmission — see `PLAN.md`
  phase 1 and `capwap_states.md`.
- **DTLS data-keying** (RFC 5416 data protection) — `PLAN.md` phase 3; the
  data binding here is plain-text keep-alive binding only.
- **Native 802.11 (split MAC) data mode** — codec-ready (T bit) but the 802.3
  mode is the delivery target for the bridge path.
- **Data Transfer Request/Response** (RFC 5415 types 21/22) — deferred until a
  use case appears.

---

## Delivery sequence

```mermaid
flowchart LR
    DP1[DP-1 bind to session] --> DP2[DP-2 data states]
    DP2 --> DP4[DP-4 TAP/bridge]
    DP1 --> DP3[DP-3 fragmentation]
    DP2 --> DP5[DP-5 counters]
    DP3 --> DP4
    DP4 --> DP5
```

Critical path: DP-1 → DP-2 → DP-4 (correct binding unlocks the state machine,
which unlocks real interface use). DP-3 is independent of the interface path
and can proceed in parallel with DP-2.