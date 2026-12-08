# CAPWAP Technical Architecture

This document describes how the current C implementation works. It is written
against the source tree and the Docker integration stack as implemented today.

## 1. Process and socket model

The AC and WTP are single-process, event-driven daemons. Each uses POSIX UDP
sockets and `poll()` rather than threads.

```mermaid
flowchart TB
    subgraph ACProc[AC process: src/ac.c]
        ACControl[UDP control socket\nCAPWAP_CTRL_PORT 5246]
        ACData[UDP data socket\nCAPWAP_DATA_PORT 5247]
        ACPoll[poll() event loop]
        ACPeers[peer table\nup to 64 peers]
        ACTimers[tick()\nhandshake/session/admin timers]
        ACControl --> ACPoll
        ACData --> ACPoll
        ACPoll --> ACPeers
        ACTimers --> ACPoll
    end

    subgraph WTPProc[WTP process: src/wtp.c]
        WControl[UDP control socket]
        WData[UDP data socket]
        WPoll[poll() event loop]
        WState[state machine]
        WTimers[on_timer()\nretries/echo/data timers]
        WControl --> WPoll
        WData --> WPoll
        WPoll --> WState
        WTimers --> WPoll
    end

    ACControl <-- "UDP 5246" --> WControl
    ACData <-- "UDP 5247" --> WData
```

The AC has one control socket and one data socket. The WTP also has one socket
for each channel. The WTP connects its control and data sockets to the selected
AC after discovery. The AC uses source address and CAPWAP Session ID to track
sessions and bind data traffic.

## 2. Source organization

```mermaid
flowchart LR
    subgraph Public[Public codec interfaces]
        WireH[include/capwap/wire.h]
        MsgH[include/capwap/msg.h]
        FragH[include/capwap/frag.h]
        DataH[include/capwap/data.h]
    end

    subgraph Library[libcapwap.a]
        Wire[src/wire.c]
        Msg[src/msg.c]
        Frag[src/frag.c]
        Data[src/data.c]
    end

    subgraph Runtime[Runtime adapters]
        DTLSH[src/dtls.h]
        DTLS[src/dtls.c]
        Daemon[src/daemon.h\nlogging + time helpers]
    end

    subgraph Apps[Applications]
        AC[src/ac.c]
        WTP[src/wtp.c]
        Clear[tools/clear_join.c]
        UE[tools/ue_test.c]
    end

    WireH --> Wire
    MsgH --> Msg
    FragH --> Frag
    DataH --> Data
    Wire --> Msg
    Wire --> Data
    Wire --> Frag
    Msg --> AC
    Msg --> WTP
    Data --> AC
    Data --> WTP
    Frag --> DTLS
    DTLSH --> DTLS
    DTLS --> AC
    DTLS --> WTP
    Daemon --> AC
    Daemon --> WTP
```

| File | Responsibility |
|---|---|
| `src/wire.c` | CAPWAP transport header, control header, and generic element parsing/encoding |
| `src/msg.c` | Discovery, join, configuration, echo, event, station, reset, and administrative message codecs |
| `src/frag.c` | CAPWAP fragmentation parsing and bounded reassembly |
| `src/data.c` | K-bit data keepalive and 802.3/native data payload codec |
| `src/dtls.c` | mbedTLS DTLS 1.2 datagram adapter, PSK identity checking, CAPWAP DTLS preamble, handshake, reads, writes, fragmentation calls |
| `src/ac.c` | AC peer/session management, control dispatch, administrative commands, data binding |
| `src/wtp.c` | WTP discovery, AC selection, state machine, control requests, data keepalive, simulated station handling |
| `src/daemon.h` | UTC timestamped, line-buffered daemon logging and monotonic time helpers |
| `tools/ue_test.c` | Deterministic Docker endpoint test utility; it does not use the CAPWAP data channel |

## 3. CAPWAP packet layers

### 3.1 Control path

The control path is a CAPWAP message carried inside a CAPWAP transport header
and then protected by the DTLS adapter after discovery.

```text
UDP payload after discovery:

+----------------------+----------------------+----------------------+
| CAPWAP DTLS preamble | DTLS datagram record | encrypted CAPWAP     |
| 4 bytes              | mbedTLS              | fragments/messages   |
+----------------------+----------------------+----------------------+

Decrypted application payload:

+----------------------+----------------------+----------------------+
| CAPWAP transport    | CAPWAP control      | message elements     |
| header               | header              | TLVs                 |
+----------------------+----------------------+----------------------+
```

The DTLS adapter prepends a four-byte CAPWAP DTLS preamble before sending a
record. The WTP and AC remove the preamble before feeding the record into
mbedTLS. The control message may be fragmented before DTLS writes and is
reassembled after DTLS reads.

Important constants are defined in [`include/capwap/wire.h`](../include/capwap/wire.h):

- Control UDP port: `5246`.
- Data UDP port: `5247`.
- CAPWAP transport header base length: 8 bytes.
- Control message header length: 8 bytes.
- IEEE 802.11 binding WBID: `1`.
- Session ID element: type `35`.

### 3.2 Data path

The data channel is a separate UDP socket. It carries either a CAPWAP keepalive
or a CAPWAP data payload.

```mermaid
flowchart LR
    Frame[802.3 frame] --> Encode[capwap_data_encode()]
    Encode --> Header[CAPWAP data header\nRID + WBID + flags]
    Header --> UDP[UDP 5247]
    UDP --> Decode[capwap_data_decode()]
    Decode --> Inspect[AC currently logs frame]
    Decode -. future .-> Bridge[AC bridge/TAP forwarding]

    Session[WTP Session ID] --> KAEncode[capwap_keepalive_encode()]
    KAEncode --> UDP
    UDP --> KADecode[capwap_keepalive_decode()]
    KADecode --> KAAck[AC echoes keepalive]
    KAAck --> WTPAck[WTP clears outstanding timer]
```

The current WTP generates one synthetic 802.3 frame after entering RUN. The AC
decodes and logs it. Neither daemon currently reads frames from a TAP, bridge,
wireless interface, or hostapd. This is why the Docker UE test is separate from
the CAPWAP data path.

## 4. WTP state machine

The WTP state enum is defined in `src/wtp.c`:

```mermaid
stateDiagram-v2
    [*] --> DISCOVERY
    DISCOVERY --> DTLS: discovery replies collected\nselect lowest load AC
    DISCOVERY --> DISCOVERY: retry / silent interval
    DTLS --> JOIN: DTLS handshake established
    DTLS --> DISCOVERY: handshake failed or timeout
    JOIN --> CONFIGURE: Join Response success
    JOIN --> DISCOVERY: join rejected / timeout
    CONFIGURE --> RUN: Configuration Status Response
    CONFIGURE --> DISCOVERY: timeout / lost AC
    RUN --> RUN: echo, change state, WTP event
    RUN --> RUN: admin update / clear response
    RUN --> DISCOVERY: AC lost, data dead, reset
```

### Discovery

1. `load_config()` reads `WTP_AC`, `WTP_NAME`, and DTLS credentials.
2. `fill_info()` creates deterministic WTP information for the Docker build.
3. `send_discovery()` sends a clear-text Discovery Request to every configured AC.
4. Replies are collected for `WTP_DISC_INTERVAL_MS`.
5. `load_score()` compares `active_wtps / max_wtps`.
6. `select_ac()` connects both sockets to the selected AC and starts DTLS.

The WTP can hold up to eight configured AC candidates. The Docker test configures
`172.28.0.10` and `172.28.0.11`.

### Join and configure

After DTLS succeeds:

1. The WTP sends Join Request.
2. The AC validates the request. A malformed request is dropped silently, as
   RFC 5415 requires. Otherwise the AC checks the binding (802.11 only) and
   the `AC_MAX_WTPS` limit.
3. If the join is refused, the Join Response carries a failure Result Code:
   9 (Binding Not Supported) or 4 (Resource Depletion). The WTP logs the
   rejection, waits `WTP_SILENT_MS`, and returns to discovery.
4. If the join is accepted, the AC records the WTP Session ID and replies with
   Result Code 0.
5. The WTP sends Configuration Status Request with two simulated radios.
6. The AC responds with echo and discovery timers.
7. The WTP enters RUN and schedules Change State, WTP Event, synthetic data,
   keepalive, and Echo activity.

A DTLS peer that has not joined within 30 seconds of creation is removed.

## 5. AC peer lifecycle

The AC maintains a fixed peer table of up to 64 entries. Each peer contains:

- Source control address and port.
- mbedTLS DTLS connection.
- Handshake and joined flags.
- Session ID and WTP name.
- Fragment reassembly state.
- Last-seen timestamp.
- Data-channel binding address.
- Cached response for duplicate request handling.
- Pending administrative request and retransmission state.

```mermaid
stateDiagram-v2
    [*] --> Unknown
    Unknown --> Handshaking: DTLS datagram from new source
    Handshaking --> Established: mbedTLS handshake complete
    Handshaking --> Removed: failure or 30s timeout
    Established --> Joined: Join Request accepted
    Joined --> Joined: echo/config/event/control traffic
    Joined --> Removed: echo timeout
    Joined --> Handshaking: WTP restart from same address
    Joined --> Replaced: same WTP name joins with new session
    Replaced --> Removed
    Removed --> [*]
```

Discovery is handled independently of the DTLS peer table. A clear-text
Discovery Request gets a clear-text response. Any other clear-text control
message is rejected and logged.

## 6. DTLS-PSK behavior

`src/dtls.c` wraps mbedTLS datagram TLS:

```mermaid
sequenceDiagram
    participant W as WTP
    participant D as DTLS adapter
    participant A as AC
    participant P as PSK callback

    W->>A: UDP datagram with CAPWAP DTLS preamble
    A->>D: feed encrypted record
    D->>P: validate PSK identity
    P-->>D: matching identity + PSK
    D-->>W: handshake records
    D-->>A: handshake complete
    W->>A: encrypted CAPWAP control fragments
    A->>D: decrypt records
    D-->>A: clear CAPWAP fragments
```

The implementation:

- Requires TLS 1.2 or newer as configured by mbedTLS.
- Uses a PSK identity callback on the AC server side.
- Uses the configured identity and PSK on the WTP client side.
- Uses DTLS cookies on the server side.
- Does not perform certificate verification because the prototype uses PSK.
- Uses `MBEDTLS_SSL_VERIFY_NONE`; deployment credential and security policy are
  still open work.

## 7. Fragmentation and reassembly

`src/dtls.c` calls `capwap_frag_next()` for each outgoing control datagram.
Incoming fragments are passed to a `struct capwap_reasm` owned by the AC peer or
WTP.

```mermaid
flowchart LR
    Message[Complete CAPWAP message] --> Split[capwap_frag_next()]
    Split --> F1[Fragment 1\nF/M/L flags + offset]
    Split --> F2[Fragment 2]
    Split --> FN[Fragment N]
    F1 --> DTLS[DTLS transport]
    F2 --> DTLS
    FN --> DTLS
    DTLS --> Reasm[capwap_reasm_feed()]
    Reasm --> Complete[Complete message]
```

The codec bounds are intentionally finite:

- `CAPWAP_MSG_MAX`: 4096 bytes.
- `CAPWAP_HDR_MAX`: 128 bytes.
- Reassembly uses a bitmap of 64-byte blocks.

Malformed, incomplete, out-of-range, or inconsistent fragments are rejected by
the codec and logged by the daemon.

## 8. Control message dispatch

Odd CAPWAP message types are requests and even types are responses in the
current dispatch logic. The AC caches the last response for a request so a
retransmitted request with the same sequence and message type can be answered
without processing it twice.

```mermaid
flowchart TB
    Datagram[UDP 5246 datagram] --> Prefix{CAPWAP preamble?}
    Prefix -->|clear text| Clear[Only Discovery Request accepted]
    Prefix -->|DTLS| Feed[Feed DTLS record]
    Feed --> Handshake{Handshake complete?}
    Handshake -->|no| HS[Advance handshake]
    Handshake -->|yes| Read[Read decrypted bytes]
    Read --> Reasm[Fragment reassembly]
    Reasm --> Parse[capwap_msg_parse()]
    Parse --> Duplicate{Cached duplicate request?}
    Duplicate -->|yes| Cache[Resend cached response]
    Duplicate -->|no| Dispatch[Dispatch by message type]
    Dispatch --> Join[Join]
    Dispatch --> Config[Configuration]
    Dispatch --> Echo[Echo]
    Dispatch --> Event[WTP event]
    Dispatch --> Admin[Update / clear / reset response]
    Dispatch --> Station[Station configuration response]
```

The WTP performs the corresponding response matching with pending sequence and
message type. Requests are retransmitted until `WTP_MAX_RETX` is reached. A
failed established session returns to discovery.

## 9. Timers and recovery

### WTP timers

| Timer or setting | Purpose |
|---|---|
| `WTP_RETX_MS` | Control request retransmission interval |
| `WTP_MAX_RETX` | Maximum attempts before treating a request as failed |
| `WTP_ECHO_MS` | Echo request interval after configuration |
| `WTP_SILENT_MS` | Delay after failed discovery/session |
| `WTP_DATA_KEEPALIVE_MS` | Data-channel keepalive interval |
| `WTP_DATA_DEAD_MS` | Time before an unanswered data channel is considered dead |
| `WTP_DISC_INTERVAL_MS` | Window for collecting AC discovery replies |
| `WTP_MAX_DISC_INTERVAL_MS` | Upper bound for randomized discovery scheduling |

### AC timers

| Timer or setting | Purpose |
|---|---|
| `AC_ECHO_SECONDS` | Advertised WTP echo interval |
| `AC_ECHO_TIMEOUT_MS` | Remove a joined WTP that stops sending traffic |
| `AC_ADMIN_RETX_MS` | Administrative request retransmission interval |
| `AC_ADMIN_MAX_RETX` | Maximum administrative retries |
| `HANDSHAKE_TIMEOUT_MS` | Maximum time for an AC-side DTLS handshake |

```mermaid
flowchart TB
    Request[Pending request] --> Wait[Wait for response]
    Wait -->|response matches seq/type| Complete[Clear pending state]
    Wait -->|timer expires| Retry{Attempts left?}
    Retry -->|yes| Resend[Retransmit]
    Resend --> Wait
    Retry -->|no, discovery| Silent[Silent interval]
    Retry -->|no, established| Rejoin[Abandon session\nreturn to discovery]
```

The integration test deliberately drops the first configuration-update response
from the WTP to verify the AC retransmission path and duplicate-response
handling.

## 10. Administrative commands

The AC maps Unix signals to test commands:

| Signal | CAPWAP request |
|---|---|
| `SIGUSR1` | Configuration Update Request |
| `SIGUSR2` | Clear Configuration Request |
| `SIGHUP` | Reset Request |

The request is stored in the AC peer structure with sequence number, encoded
bytes, retry count, and deadline. The AC resends it until a matching response
arrives or the retry limit is reached.

The WTP currently applies these commands as follows:

- Configuration Update changes the local echo interval and logs location data.
- Clear Configuration restores the initial echo interval.
- Reset sends a response, increments a simulated reboot counter, and returns to
  discovery.
- Station Configuration adds/removes entries in an in-memory simulated station
  list and sends a success response.

No command currently changes hostapd, nl80211, a radio, or a Linux bridge.

## 11. Docker implementation

The multi-stage Docker build is defined in `docker/Dockerfile`:

```mermaid
flowchart TB
    Source[Project source] --> Build[Debian trixie build stage\nmake + gcc + mbedTLS headers]
    Build --> Binaries[ac\nwtp\nclear_join\nue_test]
    Binaries --> Runtime[Debian trixie runtime\nlibmbedtls21]
    Runtime --> Compose[Docker Compose services]
    Compose --> AC[ac]
    Compose --> ALT[ac-alt]
    Compose --> WTP[wtp]
    Compose --> UE1[ue1]
    Compose --> UE2[ue2]
```

The Compose network is `172.28.0.0/24`:

| Service | Address | Function |
|---|---:|---|
| `ac` | `172.28.0.10` | Primary AC, advertised load 1/10 |
| `ac-alt` | `172.28.0.11` | Backup AC, advertised load 8/10 |
| `wtp` | `172.28.0.20` | Docker WTP |
| `ue1` | `172.28.0.30` | UDP 9000 listener |
| `ue2` | `172.28.0.31` | Sends one frame to `ue1` |

`ue_test` sends a 60-byte UDP payload whose first 14 bytes have the shape of
an Ethernet header. It is a test utility, not a CAPWAP endpoint and not a raw
Ethernet interface implementation.

## 12. Test coverage

The unit tests exercise the codec library:

- `tests/test_wire.c`
- `tests/test_msg.c`
- `tests/test_frag.c`
- `tests/test_data.c`

They are built with AddressSanitizer and UndefinedBehaviorSanitizer by
`make test`.

The integration test in `scripts/stack-test.sh` currently verifies:

```mermaid
flowchart LR
    Build[Build image] --> UE[UE frame exchange]
    UE --> Select[Least-loaded AC selection]
    Select --> Secure[DTLS + join + configure]
    Secure --> Data[Data keepalive + synthetic 802.3 frame]
    Data --> Admin[Update + clear + reset\nincluding retry]
    Admin --> Failover[Primary AC outage + fallback AC]
    Failover --> Negative[Wrong PSK + clear-text rejection]
```

The integration test does not yet verify:

- UE traffic traversing the WTP/AC data channel.
- TAP or bridge forwarding.
- Real Wi-Fi association.
- hostapd/nl80211 station operations.
- OpenWrt package installation or hardware behavior.
- Interoperability with an independent CAPWAP implementation.

## 13. Planned data-path architecture

The next meaningful implementation step is to replace synthetic-only traffic
with an explicit interface boundary.

```mermaid
flowchart LR
    UE[Docker UE or real station] --> Bridge[WTP Linux bridge]
    Bridge --> TAP[WTP TAP interface]
    TAP --> WTPEncap[WTP CAPWAP data encoder]
    WTPEncap -->|UDP 5247| ACDecap[AC CAPWAP data decoder]
    ACDecap --> ACBridge[AC bridge / uplink]
    ACBridge --> Network[Upstream network]
    Network --> ACBridge
    ACBridge --> ACEncap[AC reverse data encoder]
    ACEncap -->|UDP 5247| WTPDecap[WTP data decoder]
    WTPDecap --> TAP
```

This diagram describes planned work. It requires interface ownership, frame
read/write integration in both event loops, forwarding policy, MTU handling,
station/radio association, and appropriate Docker privileges for TAP access.

## 14. Deployment mapping

### AC VM

The AC process needs:

- Linux userspace.
- mbedTLS runtime.
- UDP 5246 and 5247 reachable from WTPs.
- Provisioned PSK identity and key.
- Service management and persistent configuration, which are not implemented
  yet.

### OpenWrt WTP

The first target is the Cudy WR3000U v1 on OpenWrt 25.12.5, target
`mediatek/filogic`, ARMv8/aarch64. The planned packaging layers are:

```mermaid
flowchart TB
    UCI[UCI configuration\nAC endpoints + identity + credentials] --> Procd[procd service]
    Procd --> WTPBin[WTP binary]
    WTPBin --> OpenSSL[mbedTLS/OpenWrt dependency]
    WTPBin --> Radio[hostapd/nl80211\nplanned]
    WTPBin --> Tunnel[TAP/bridge\nplanned]
```

The current binary still reads environment variables and uses `poll()`. OpenWrt
integration, `procd`, UCI, radio discovery, station operations, and production
forwarding remain roadmap items.

## 15. Security boundaries

Current prototype security properties:

- Control messages after discovery use DTLS-PSK.
- The AC checks the configured PSK identity through the mbedTLS callback.
- The AC uses DTLS cookies during server handshakes.
- Clear-text non-discovery messages are rejected.
- Data payloads are accepted only after Session ID/source binding through a
  keepalive.

Current deployment gaps:

- Docker uses a public test PSK embedded in Compose.
- Runtime configuration is environment-based.
- There is no credential file provisioning or rotation procedure.
- Certificate-based authentication is not implemented.
- Least-privilege and resource-limit policies are not finalized.

Never reuse the Compose PSK outside the isolated test stack.
