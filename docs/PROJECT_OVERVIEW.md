# CAPWAP Project Overview

This project implements a small CAPWAP Access Controller (AC) and Wireless
Termination Point (WTP) in C.

The intended deployment is:

- **AC:** Linux virtual machine.
- **WTP:** OpenWrt wireless router, initially a Cudy WR3000U v1.
- **Development:** AC and WTP run as Docker containers so protocol behavior is
  repeatable before hardware integration.

The project is currently a protocol prototype. It implements the CAPWAP control
lifecycle, DTLS-PSK protection, message codecs, retries, failover, and an initial
802.3 data-channel codec. Real Wi-Fi control and production Ethernet forwarding
are still future work.

## The big picture

```mermaid
flowchart LR
    User((Wireless user)) -. future .-> Radio[OpenWrt Wi-Fi radio]
    Radio -. future .-> WTP_HW[WTP on Cudy WR3000U v1]
    WTP_HW -. future CAPWAP .-> AC_VM[AC on Linux VM]
    AC_VM -. future .-> Network[(Enterprise network)]

    subgraph Development[Current Docker development]
        UE1[ue1\nframe listener]
        UE2[ue2\nframe sender]
        WTP[wtp\n172.28.0.20]
        AC[ac\n172.28.0.10]
        ALT[ac-alt\n172.28.0.11]
        UE1 <-- Ethernet-shaped UDP test --> UE2
        WTP <-- UDP 5246\nDTLS control --> AC
        WTP <-- UDP 5246\nDTLS control --> ALT
        WTP <-- UDP 5247\ndata keepalive + synthetic 802.3 --> AC
    end

    WTP -. planned TAP/bridge .-> UE1
    AC -. planned forwarding .-> UE2
```

The Docker UEs currently test endpoint connectivity and the C frame utility.
Their traffic does **not** pass through the WTP and AC. The WTP's current data
frame is generated internally as a deterministic synthetic frame.

## Components at a glance

```mermaid
flowchart TB
    subgraph Code[Source tree]
        Wire[src/wire.c\nCAPWAP headers + elements]
        Msg[src/msg.c\ncontrol messages]
        Frag[src/frag.c\nfragmentation + reassembly]
        Data[src/data.c\ndata channel codec]
        DTLS[src/dtls.c\nmbedTLS DTLS-PSK adapter]
        AC[src/ac.c\nAccess Controller daemon]
        WTP[src/wtp.c\nWTP daemon]
        UE[tools/ue_test.c\nDocker UE test utility]
    end

    Wire --> Msg
    Wire --> Data
    Msg --> AC
    Msg --> WTP
    Frag --> DTLS
    DTLS --> AC
    DTLS --> WTP
    Data --> AC
    Data --> WTP
    UE --> Docker[Docker Compose test stack]
    AC --> Docker
    WTP --> Docker
```

| Component | Role | Current status |
|---|---|---|
| `ac` | Terminates DTLS control sessions, answers WTP requests, tracks peers, sends administrative commands, binds data sessions | Implemented prototype |
| `wtp` | Discovers ACs, selects one, establishes DTLS, joins, configures, enters RUN, sends echoes and data keepalives | Implemented prototype |
| `libcapwap.a` | Wire, message, fragmentation, and data codecs | Unit tested |
| `ue_test` | Generates and receives deterministic Ethernet-shaped test frames | Docker test utility |
| `ac-alt` | More heavily loaded AC used to test selection and failover | Docker test service |
| `stack-test.sh` | Builds the stack and checks the complete Docker scenario | Integration test |

## How a WTP joins an AC

```mermaid
sequenceDiagram
    participant W as WTP
    participant A1 as AC
    participant A2 as AC-alt

    W->>A1: Discovery Request\nclear text, UDP 5246
    A1-->>W: Discovery Response\nload 1/10
    W->>A2: Discovery Request\nclear text, UDP 5246
    A2-->>W: Discovery Response\nload 8/10
    Note over W: Collect replies and choose lowest load
    W->>A1: DTLS ClientHello\nCAPWAP DTLS preamble
    A1-->>W: DTLS handshake\nPSK identity + PSK
    W->>A1: Join Request\nprotected by DTLS
    A1-->>W: Join Response
    W->>A1: Configuration Status Request
    A1-->>W: Configuration Status Response
    Note over W: Enter RUN
    W->>A1: Echo Request / Response
    W->>A1: WTP Event / Change State
    A1-->>W: Station Configuration Request\nsimulated station in Docker
```

Discovery is deliberately clear text. Once an AC is selected, control messages
use DTLS over UDP 5246. The configured PSK is test-only and is not suitable for
deployment.

## The running Docker stack

```mermaid
flowchart LR
    subgraph Net[Docker network: 172.28.0.0/24]
        AC[ac\n172.28.0.10\nload 1/10]
        ALT[ac-alt\n172.28.0.11\nload 8/10]
        WTP[wtp\n172.28.0.20]
        UE1[ue1\n172.28.0.30]
        UE2[ue2\n172.28.0.31]
    end

    WTP -- "control: UDP 5246\nDTLS after discovery" --> AC
    WTP -- "control: UDP 5246\nbackup" --> ALT
    WTP -- "data: UDP 5247\nkeepalive + synthetic frame" --> AC
    UE2 -- "UDP 9000\n60-byte test frame" --> UE1
```

The normal test sequence is:

1. Compose builds one development image containing the AC, WTP, clear-text join
   probe, and UE utility.
2. Both ACs and the WTP start on a private network.
3. `ue2` sends one deterministic frame to `ue1`.
4. The WTP discovers both ACs and selects the least-loaded AC.
5. DTLS, join, configuration, echo, data keepalive, station, and synthetic data
   checks run.
6. The primary AC receives administrative update, clear, and reset commands.
7. The WTP fails over to `ac-alt` after the primary AC stops.
8. Wrong-PSK and clear-text negative tests verify rejection behavior.

Run it with:

```sh
scripts/stack-test.sh
```

## What is implemented and what is next

```mermaid
flowchart TB
    Done[Implemented now\nCAPWAP codecs\nDTLS-PSK\ndiscovery + join\nconfiguration + RUN\nretries + fragments\nAC failover\ndata keepalive\nDocker tests]
    Next[Next integration step\nTAP interface on WTP\nbridge attachment\nAC data forwarding\nUE traffic through CAPWAP]
    Hardware[Hardware step\nOpenWrt package\nprocd + UCI\nhostapd/nl80211\nreal station operations]
    Done --> Next --> Hardware
```

The most important boundary is the data path. The control path is already a
working prototype. The data codec and keepalive are present, but the project
still needs a real WTP-side TAP/bridge and AC-side forwarding path before the
Docker UEs can represent wireless clients traversing CAPWAP.

## Target deployment

```mermaid
flowchart LR
    WiFi[Client devices] --> AP[Wi-Fi radio + hostapd\nOpenWrt WTP]
    AP --> Tunnel[CAPWAP tunnel\nUDP 5246 + 5247]
    Tunnel --> VM[Linux VM\nCAPWAP AC]
    VM --> LAN[Upstream LAN\nservices + networks]
```

The first hardware target is the Cudy WR3000U v1:

- Board: `cudy,wr3000u-v1`
- OpenWrt: `25.12.5`, revision `r33051-f5dae5ece4`
- Target: `mediatek/filogic`
- CPU: ARMv8/aarch64
- Root filesystem: squashfs

Hardware deployment still requires SDK packaging, configuration management,
DTLS credential provisioning, service management, radio integration, and real
traffic forwarding.

## Where to read next

- [`README.md`](../README.md) — build and run instructions.
- [`TECHNICAL_ARCHITECTURE.md`](TECHNICAL_ARCHITECTURE.md) — implementation
  details and protocol behavior.
- [`TODO.md`](../TODO.md) — current roadmap and open work.
- [`scripts/stack-test.sh`](../scripts/stack-test.sh) — executable integration
  specification.
