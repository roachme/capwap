# CAPWAP Protocol Architecture

This document is the design reference for the CAPWAP implementation in this
repository. It describes the protocol architecture first, then the component
and deployment architecture. It is written against RFC 5415 (CAPWAP Protocol
Specification) and RFC 5416 (CAPWAP binding for IEEE 802.11); the RFC texts
are kept in `docs/rfc/`.

The companion document [`PLAN.md`](PLAN.md) turns this architecture into a
phased implementation plan. [`PROJECT_OVERVIEW.md`](PROJECT_OVERVIEW.md)
provides the big-picture view, and [`../README.md`](../README.md) covers build
and run instructions.

Implementation status is marked per section: **implemented** means the
prototype behaves as described today, **planned** means the architecture
targets it but the code does not yet.

## 1. Scope and references

- RFC 5415 — CAPWAP protocol specification (control and data channels).
- RFC 5416 — IEEE 802.11 binding: radio information, station configuration,
  802.3 data encapsulation, radio statistics, and 802.11 message elements.
- RFC 5417 — threat analysis for CAPWAP 802.11 deployments; drives the
  security architecture (section 5).
- RFC 6347 — DTLS 1.2, the transport for the future authenticated and
  encrypted control channel.

Notation follows RFC 5415: the control channel uses request/response message
pairs over UDP, an odd message type is a request and the following even type
is its response, and the sequence number matches requests to responses.

## 2. System context

```mermaid
flowchart LR
    STA[Wireless station STA] -->|Wi-Fi radio| WTP
    subgraph WAN[Wireless termination domain]
        WTP[WTP\nOpenWrt router\nCudy WR3000U v1]
    end
    subgraph LAN[Centralized domain]
        AC[AC\nLinux VM]
    end
    WTP -->|"CAPWAP control: UDP 5246\nCAPWAP data: UDP 5247"| AC
    AC --> LAN2[Upstream network]
```

- **AC (Access Controller)**: terminates CAPWAP sessions, authenticates WTPs,
  assigns configuration, forwards 802.3 frames between WTPs and the wired
  network. One AC serves many WTPs.
- **WTP (Wireless Termination Point)**: owns the Wi-Fi radios, terminates
  802.11 from stations, and tunnels frames to the AC. A WTP talks to exactly
  one AC at a time (plus discovery candidates), per RFC 5415 §2.3.
- **STA**: a wireless station behind a WTP radio. In the Docker development
  stack a station is simulated by the `sta_test` utility, which emits and
  receives Ethernet-shaped test frames (RFC 5416 §6.2 802.3 encapsulation).

Transport is plain UDP: control on 5246, data on 5247. The development stack
runs AC, WTP, and simulated stations as Docker containers on one private
network (`172.28.0.0/24`).

## 3. Control plane architecture

### 3.1 Wire formats

A control datagram is: CAPWAP transport header, optional control header,
zero or more message element TLVs.

```text
UDP payload:

+-----------------------+-----------------------+----------------------+
| CAPWAP transport      | CAPWAP control        | message elements     |
| header                | header                | TLVs                 |
+-----------------------+-----------------------+----------------------+
```

**Transport header** (RFC 5415 §4.3): 9 flag bits (T, F, L, W, M, K +
reserved), HLEN in 32-bit words, RID (radio identifier), WBID (wireless
binding identifier), fragment ID, fragment offset in 8-byte units, optional
radio MAC, optional wireless-specific information. Constants:
`CAPWAP_HDR_LEN` 8 bytes, `CAPWAP_HDR_MAX` 128 bytes, WBID for IEEE 802.11 is
1.

**Control header** (RFC 5415 §4.5.1): message type, sequence number, message
element length, flags; 8 bytes total (`CAPWAP_CTRL_HDR_LEN`).

**Message element** (RFC 5415 §4.6): 16-bit type, 16-bit length, value
(`CAPWAP_ELEM_HDR_LEN` 4 bytes). Element type values 1–1023 are CAPWAP
protocol elements (RFC 5415), 1024–2047 belong to the IEEE 802.11 binding
(RFC 5416).

### 3.2 Control messages

RFC 5415 message types and their status in this implementation:

| Type | Message | Pair | Status |
|---|---|---|---|
| 1/2 | Discovery Request / Response | WTP→AC / AC→WTP | implemented |
| 3/4 | Join Request / Response | WTP→AC / AC→WTP | implemented |
| 5/6 | Configuration Status Request / Response | WTP→AC / AC→WTP | implemented |
| 7/8 | Configuration Update Request / Response | AC→WTP / WTP→AC | implemented |
| 9/10 | WTP Event Request / Response | WTP→AC / AC→WTP | implemented |
| 11/12 | Change State Event Request / Response | WTP→AC / AC→WTP | implemented |
| 13/14 | Echo Request / Response | WTP→AC / AC→WTP | implemented |
| 15/16 | Image Data Request / Response | AC→WTP / WTP→AC | planned (firmware) |
| 17/18 | Reset Request / Response | AC→WTP / WTP→AC | implemented |
| 19/20 | Primary Discovery Request / Response | WTP→AC / AC→WTP | planned |
| 21/22 | Data Transfer Request / Response | WTP→AC / AC→WTP | planned |
| 23/24 | Clear Configuration Request / Response | AC→WTP / WTP→AC | implemented |
| 25/26 | Station Configuration Request / Response | AC→WTP / WTP→AC | implemented |

The implemented codec and dispatch cover the session lifecycle exchanges;
Image Data, Primary Discovery, and Data Transfer are RFC 5415 message types
that the roadmap adds later (see `PLAN.md` phases 1 and 6).

### 3.3 Message elements

Implemented element types, all matching the RFC 5415 / RFC 5416 registry:

| Type | Element | Used in |
|---|---|---|
| 1 | AC Descriptor | Discovery/Join responses |
| 2/3 | AC IPv4 / IPv6 List | Discovery/Join responses |
| 4 | AC Name | Discovery/Join |
| 8/18 | Add / Delete Station | Station Configuration |
| 10/11 | CAPWAP Control IPv4 / IPv6 Address | Join |
| 12 | CAPWAP Timers | Configuration responses |
| 16 | Decryption Error Report Period | Configuration response |
| 20 | Discovery Type | Discovery/Join requests |
| 23 | Idle Timeout | Configuration response |
| 25 | Image Identifier | Reset request |
| 28 | Location Data | WTP descriptor/config update |
| 30/50 | CAPWAP Local IPv4 / IPv6 Address | Join/config status |
| 31/32 | Radio Administrative / Operational State | Config status, Change State |
| 33 | Result Code | all responses |
| 35 | Session ID | Join, data keepalive |
| 36 | Statistics Timer | Config status request |
| 38 | WTP Board Data | Discovery/Join requests |
| 39 | WTP Descriptor | Discovery/Join requests |
| 40 | WTP Fallback | Configuration response |
| 41 | WTP Frame Tunnel Mode | Discovery/Join requests |
| 44 | WTP MAC Type | Discovery/Join requests |
| 45 | WTP Name | Discovery/Join requests |
| 48 | WTP Reboot Statistics | Config status request, WTP Event |
| 53 | ECN Support | Discovery/Join |
| 1048 | IEEE 802.11 WTP Radio Information (RFC 5416 §6.25) | Discovery/Join/Config status |

Element processing rules follow RFC 5415 §4.5.1.5: a request missing a
mandatory element is answered with Result Code "Failure – Missing Mandatory
Message Element"; an unrecognized element is rejected with "Failure –
Unrecognized Message Element"; malformed input is discarded without a
response.

### 3.4 State machines

RFC 5415 §2.3 defines one integrated state machine used by both roles:

```mermaid
stateDiagram-v2
    [*] --> Start
    Start --> Idle
    Idle --> Discovery: discovery needed
    Discovery --> Idle: AC discovery thread
    Idle --> Join: WTP selects AC
    Join --> Configure: Join Response OK
    Configure --> "Data Check"
    "Data Check" --> Run: data channel bound
    Run --> Reset: reset/no AC
    Run --> Sulking: session failure
    Join --> Sulking: join rejected / timeout
```

Relevant RFC 5415 states: Start, Sulking, Idle, Discovery, Join, Configure,
Data Check, Run, Reset (the DTLS Setup/Connect/Teardown states apply once the
security layer exists, section 5). The AC additionally uses the three-thread
structure from RFC 5415 §2.3 (Listener, Discovery, Service); this
implementation concentrates those roles in one process with a peer table
(section 6.4).

Mapping of the current implementation (verified phase 1):

- The WTP drives the full RFC state set from `capwap/capwap.h`
  (`CW_STATE_*`) in a `handle_*` loop in `wtp/wtp.c`: Start → Idle →
  Discovery → Join → Configure → Data Check → Run, plus Sulking and
  Reset. Discovery retries at DiscoveryInterval up to MaxDiscoveries
  (CW_PROTO_VAR_MAX_DISCOVERIES); exhausting them enters Sulking for
  SilentInterval, then returns to Idle. Join failure (result code /
  timeout) goes to Sulking. Session loss in Run/Configure/Data Check
  returns to discovery via Reset after a SilentInterval back-off.
- The AC tracks each WTP peer with the same lifecycle (`p->state`):
  Discovery → Join (learns the WTP's radios for RID bookkeeping) →
  Configure → Run. The Change State exchange is gated by
  ChangeStatePendingTimer (CW_TIMER_CHANGE_STATE_PENDING, 25 s): a peer
  that does not complete it is reaped on the next cycle. Peers are removed
  when their session ends (IdleTimeout-based cleanup / same-name
  replacement).

### 3.5 Sequencing and reliability

- Each request carries the next sequence number; the counter wraps at 255
  (RFC 5415 §4.5.1.2).
- The sender retransmits a request until a response with a matching sequence
  number and message type arrives, up to the retry limit.
- The AC caches the last response per peer so a duplicated request is
  answered from cache instead of being processed twice.
- Discovery is stateless: any Discovery Request is answered without creating
  a peer.

### 3.6 Fragmentation and reassembly

RFC 5415 §4.5.2: a control message larger than the session MTU is split into
fragments. Fragments carry the transport header with the F bit set and use
fragment ID plus offset (8-byte units); only the offset-0 fragment carries the
control header.

```mermaid
flowchart LR
    Message[Complete CAPWAP message] --> Split[capwap_frag_next]
    Split --> F1[Fragment 1\nF + offset 0]
    Split --> FN[Fragment N]
    F1 --> UDP[UDP 5246]
    FN --> UDP
    UDP --> Reasm[capwap_reasm_feed]
    Reasm --> Complete[Complete message]
```

Bounds are finite by design: `CAPWAP_MSG_MAX` 4096 bytes, `CAPWAP_HDR_MAX`
128 bytes, reassembly bitmap tracks 8-byte blocks, a new fragment ID discards
an incomplete message. Malformed, out-of-order, or inconsistent fragments are
rejected by the codec and logged by the daemon.

### 3.7 Timers

RFC 5415 §4.7 timers and how the implementation configures them:

| RFC timer | Meaning | Implementation |
|---|---|---|
| DiscoveryInterval | min wait between discovery attempts | `WTP_DISC_INTERVAL_MS` |
| MaxDiscoveryInterval | upper bound for randomized discovery | `WTP_MAX_DISC_INTERVAL_MS` |
| RetransmitInterval | request retransmission period | `WTP_RETX_MS`, `AC_ADMIN_RETX_MS` |
| MaxRetransmission | retry limit before failure | `WTP_MAX_RETX`, `AC_ADMIN_MAX_RETX` |
| EchoInterval | WTP echo period | `WTP_ECHO_MS`; advertised by `AC_ECHO_SECONDS` |
| IdleTimeout | remove silent session | `AC_ECHO_TIMEOUT_MS` |
| SilentInterval | pause after failed join/discovery | `WTP_SILENT_MS` |
| WaitJoin | max time to receive a Join Request | `JOIN_TIMEOUT_MS` (30 s) |
| DataChannelKeepAlive | data keepalive period | `WTP_DATA_KEEPALIVE_MS` |
| DataChannelDeadInterval | data channel deemed dead | `WTP_DATA_DEAD_MS` |
| DataCheckTimer | AC waits for data keepalive during Data Check | planned (phase 2) |
| ChangeStatePendingTimer | AC waits for Change State response | planned (phase 1) |
| StatisticsTimer/ReportInterval | status/statistics reporting | planned (phase 4) |
| WaitDTLS / DTLSSessionDelete | DTLS handshake/session timers | planned (phase 3) |

## 4. Data plane architecture

```mermaid
flowchart LR
    Frame[802.3 frame] --> Encode[capwap_data_encode]
    Encode --> Header[CAPWAP data header\nRID + WBID + flags]
    Header --> UDP[UDP 5247]
    UDP --> Decode[capwap_data_decode]
    Decode --> Inspect[AC logs / forwards frame]

    Session[WTP Session ID] --> KA[capwap_keepalive_encode]
    KA --> UDP
    UDP --> KAD[capwap_keepalive_decode]
    KAD --> ECHO[AC echoes keepalive]
    ECHO --> OUT[WTP clears outstanding timer]
```

- **Data payload** (RFC 5415 §4.4.2, RFC 5416 §6.2): a CAPWAP transport
  header with the WBID of the binding followed by the frame. This
  implementation transports IEEE 802.3 Ethernet frames; the native 802.11
  mode (MAC mode "split", frame tunnel mode) is codec-ready but not used by
  the simulated stations.
- **Data channel keepalive** (RFC 5415 §4.4.1): transport header with the K
  bit set, message element length, and a Session ID element. Keepalives bind
  the data path: the AC only accepts data or keepalives after the Session ID
  and source address match a joined WTP, and echoes the keepalive; the WTP
  clears its outstanding timer on the echo.
- **Data states**: the WTP data channel is Unbound before the control session
  is established, Bound after a successful keepalive exchange, and Dead after
  DataChannelDeadInterval without traffic. Frames received while unbound are
  dropped (RFC 5415 §4.4.2 requirements).
- The data channel can fragment like the control channel (F/M/L flags); the
  current codec handles single-datagram payloads and the roadmap adds data
  fragmentation with MTU negotiation.

Current prototype boundary: the WTP generates one synthetic 802.3 frame after
entering RUN and the AC decodes and logs it; neither daemon reads frames from
a TAP or bridge yet. The planned TAP/bridge path is described in section 6.5
and planned in `PLAN.md` phase 2.

## 5. Security architecture

RFC 5417 analyzes the threats to CAPWAP deployments: spoofing of AC or WTP,
replay of control messages, eavesdropping on clear-text control and data,
session hijacking, and resource-exhaustion attacks on the AC. The control
plane of a conformant deployment runs over DTLS between WTP and AC.

Current state and target:

| Property | Today | Target (phase 3) |
|---|---|---|
| Control channel confidentiality/integrity | none (plain UDP) | DTLS 1.2 (RFC 6347) |
| Peer authentication | none; any host on UDP 5246 can join | provisioned credentials |
| Replay protection | none | DTLS sequencing |
| Data channel protection | clear text | keepalive binding + DTLS-derived keying (RFC 5416) |
| DoS resistance | fixed peer cap | rate limiting, resource limits |
| Session ID | random 16 bytes, plaintext | carried inside DTLS |

The security layer is architected as a transport shim so codec and state
machines do not change: RFC 5415 §2.3.2 couples the CAPWAP and DTLS state
machines through a small command/notification API (DTLSListen, DTLSConnect,
DTLSTeardown and their notifications). The join flow moves from "Join over
UDP" to "DTLS handshake, then Join over DTLS", with the WaitDTLS and
DTLSSessionDelete timers governing the handshake. Until phase 3 lands, the
deployment boundary is "isolated test network only".

## 6. Component architecture

### 6.1 Layering

```mermaid
flowchart TB
    subgraph Apps[Applications]
        AC[ac/ac.c - AC daemon]
        WTP[wtp/wtp.c - WTP daemon]
    end
    subgraph Platform[Platform backends - planned]
        RADIO[radio abstraction\nmock + hostapd/nl80211]
        PATH[TAP / bridge data path]
    end
    subgraph Lib[libcapwap.a - state-free codec]
        WIRE[capwap/src/wire.c - headers + elements]
        MSG[capwap/src/msg.c - control messages]
        FRAG[capwap/src/frag.c - fragmentation]
        DATA[capwap/src/data.c - data channel]
    end
    subgraph Shared[Shared runtime]
        DAEMON[capwap/src/daemon.h - logging + time]
        BYTES[capwap/src/bytes.h - big-endian helpers]
    end

    AC --> Lib
    WTP --> Lib
    AC --> DAEMON
    WTP --> DAEMON
    WTP --> RADIO
    WTP --> PATH
    AC --> PATH
```

The codec library is deliberately state-free: it encodes and decodes
datagrams in caller-provided buffers and reports malformed input through a
negative error value (`enum capwap_err`). All session state, timers, and
policy live in the daemons.

### 6.2 File map

| File | Responsibility |
|---|---|
| `capwap/include/capwap/wire.h` | Transport/control header and element codec API, message type and result constants |
| `capwap/include/capwap/msg.h` | Control-message codec API; WTP/AC/element structs; element type registry |
| `capwap/include/capwap/frag.h` | `capwap_frag_next()` / `capwap_reasm_feed()` and reassembly state |
| `capwap/include/capwap/data.h` | Data keepalive and 802.3/native data payload codec |
| `capwap/src/wire.c` | Header decode/encode, generic element parser/writer |
| `capwap/src/msg.c` | Encoders/decoders for every implemented message type |
| `capwap/src/frag.c` | MTU splitting and bounded reassembly |
| `capwap/src/data.c` | Data keepalive + payload codec |
| `capwap/src/bytes.h` | Network-byte-order get/put helpers |
| `capwap/src/daemon.h` | UTC timestamped line-buffered logging, monotonic clock helpers |
| `ac/ac.c` | AC session management, control dispatch, administrative commands, data binding |
| `wtp/wtp.c` | WTP discovery, AC selection, request/retransmit engine, data keepalive |
| `sta/sta_test.c` | Simulated STA: deterministic Ethernet-shaped frame sender/listener |
| `docker/` | Multi-stage image and Compose stack (two ACs, WTP, two STAs) |
| `scripts/stack-test.sh` | Executable integration specification |
| `capwap/tests/` | Codec unit tests (ASan/UBSan) |

### 6.3 Codec contracts

- Encoders write a complete datagram (transport header + control header +
  elements) into a caller buffer and return the length or a negative error;
  decoders validate a complete datagram and return `CAPWAP_OK` or an error.
- `capwap_msg_parse()` validates headers without committing to a message
  type; message-specific decoders then check required and recognized
  elements.
- Strings are length-carrying `struct capwap_str` views into the datagram
  (never owned by the codec), with UTF-8 and length validation on text
  fields.
- Bounds: `CAPWAP_MSG_MAX` 4096, `CAPWAP_HDR_MAX` 128, `CAPWAP_MAX_RADIOS`
  31, `CAPWAP_MAX_CTRL_ADDRS` 8, `CAPWAP_MAX_STATIONS` 8, text fields capped
  at `CAPWAP_TEXT_MAX` 1024.

### 6.4 Daemon internals

**AC** (`ac/ac.c`) — one process, one control socket, one data socket,
`poll()` event loop. Per-peer state in a fixed table (up to
`MAX_PEERS` 64): source address, joined flag, Session ID, WTP name,
reassembly state, last-seen time, data binding address, cached response, and
pending administrative request. Dispatch by message type; unjoined peers may
only Join. Administrative commands are triggered by signals (SIGUSR1 =
Configuration Update, SIGUSR2 = Clear Configuration, SIGHUP = Reset) and are
retransmitted with the AC's own retry policy.

**WTP** (`wtp/wtp.c`) — one process, control socket, data socket, and a
simulated-STA socket; `poll()` event loop. Discovery sends requests to all
configured candidates (`WTP_AC`, up to `MAX_ACS` 8) and collects replies for
one discovery interval; `select_ac()` chooses the least-loaded AC
(active_wtps / max_wtps). One pending request at a time: sequence, message
type, attempts, deadline. Data keepalive, echo, WTP Event, and Change State
run once in RUN. Frames from the simulated STA socket are encapsulated and
sent on the data channel; data frames from the AC are delivered to the STA
socket.

### 6.5 Planned data path

```mermaid
flowchart LR
    STA[Docker STA or real station] --> Bridge[WTP Linux bridge]
    Bridge --> TAP[WTP TAP interface]
    TAP --> WTPEncap[WTP data encoder]
    WTPEncap -->|UDP 5247| ACDecap[AC data decoder]
    ACDecap --> ACBridge[AC bridge / uplink]
    ACBridge --> Network[Upstream network]
    Network --> ACBridge
    ACBridge --> ACEncap[AC reverse encoder]
    ACEncap -->|UDP 5247| WTPDecap[WTP data decoder]
    WTPDecap --> TAP
```

Requirements for this boundary: interface ownership, frame read/write in both
event loops, forwarding policy (broadcast, unknown unicast, known unicast),
MAC validation, loop prevention, MTU handling, and per-WTP data counters.

## 7. Cross-cutting contracts

- **Address family**: both control and data paths support IPv4 today; IPv6
  element codecs exist (Local IPv6 Address 50, Control IPv6 Address 11, AC
  IPv6 List 3) and dual-stack transport is planned.
- **MTU**: `WTP_MTU` / `AC_MTU` (default 1200) bound control datagrams;
  `capwap_frag_next()` guarantees no produced datagram exceeds the MTU.
- **Radio identifiers**: RIDs are 0-based per RFC 5416; discovery and join
  advertise one element per radio; multi-radio and radio-ID bookkeeping are
  partially implemented and completed in the roadmap.
- **Result codes**: responses carry a Result Code element; implemented values
  are 0 (Success), 4 (Join – Resource Depletion), 9 (Join – Binding Not
  Supported). The full RFC 5415 result code set is added in phase 1.
- **Limits**: `MAX_PEERS` 64 (AC), `MAX_ACS` 8 (WTP), joined sessions capped
  by `AC_MAX_WTPS`; exceeding the cap refuses joins with Result Code 4.

## 8. Testing architecture

- **Unit**: `capwap/tests/test_wire.c`, `test_msg.c`, `test_frag.c`,
  `test_data.c` exercise the codec library and build with
  AddressSanitizer/UndefinedBehaviorSanitizer (`make test`).
- **Integration**: `scripts/stack-test.sh` is an executable specification.
  It builds the Docker stack (primary AC, backup AC, WTP, two simulated
  STAs) and verifies: STA frame exchange, least-loaded AC selection, join
  and configuration, data keepalive and synthetic frame, administrative
  update/clear/reset including the retransmission path (the stack drops one
  response on purpose), and failover after the primary AC stops.
- **Planned**: golden-packet fixtures from captured Wireshark traces, codec
  fuzzing, soak tests, multi-WTP load, and interoperability against an
  independent CAPWAP implementation (phase 7).

## 9. Deployment architecture

- **Development**: Docker image builds `ac`, `wtp`, and `sta_test` from the
  source tree; Compose places them on `172.28.0.0/24` (`ac` .10, `ac-alt`
  .11, `wtp` .20, `sta1` .30, `sta2` .31).
- **AC VM**: Linux VM with UDP 5246/5247 reachable from WTPs; planned
  systemd service, validated config files, and management socket
  (phase 6).
- **OpenWrt WTP**: first target Cudy WR3000U v1 (`cudy,wr3000u-v1`), OpenWrt
  25.12.5, `mediatek/filogic`, arm64/musl. Planned packaging: SDK package,
  procd init, UCI configuration, radio backend via hostapd/nl80211, TAP or
  bridge data path (phase 6).

## 10. Configuration reference

Both daemons are configured by environment variables today; validated config
files replace this in phase 5.

**WTP**: `WTP_AC` (candidate AC list), `WTP_NAME`, `WTP_AC_PORT` (5246),
`WTP_ECHO_MS` (30000), `WTP_RETX_MS` (3000), `WTP_MAX_RETX` (5),
`WTP_SILENT_MS` (30000), `WTP_MTU` (1200), `WTP_DATA_KEEPALIVE_MS` (30000),
`WTP_DATA_DEAD_MS` (60000), `WTP_MAX_DISCOVERIES` (10),
`WTP_MAX_DISC_INTERVAL_MS` (20000), `WTP_DISC_INTERVAL_MS` (5000),
`WTP_STA` / `WTP_STA_PORT` (simulated-STA endpoint; test topology only).

**AC**: `AC_ADDR` (advertised IPv4 address, required), `AC_NAME` (ac),
`AC_PORT` (5246), `AC_DATA_PORT` (5247), `AC_ECHO_SECONDS` (30),
`AC_ECHO_TIMEOUT_MS` (90000), `AC_MTU` (1200), `AC_ADMIN_RETX_MS` (3000),
`AC_ADMIN_MAX_RETX` (5), `AC_MAX_WTPS` (64).

Test controls that must not be enabled in a deployment: `WTP_DUPLICATE_REQUESTS`,
`WTP_DROP_ADMIN_RESPONSE_ONCE`, `AC_REPORT_ACTIVE`, `AC_REPORT_MAX`.

## 11. Security boundaries

Today the prototype:

- accepts data payloads only after Session ID/source binding through a
  keepalive;
- accepts only Join Requests from unjoined peers;
- logs and drops malformed control datagrams without responding.

Deployment gaps tracked by the roadmap: no authentication or encryption on
either channel, environment-based configuration, no credential
provisioning/rotation, and unresolved least-privilege and resource-limit
policy. Until phase 3 lands, deploy only on an isolated test network.