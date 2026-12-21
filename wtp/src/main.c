#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <poll.h>
#include <errno.h>
#include <time.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <net/if.h>

#include "../../libcapwap/src/common.h"
#include "../../common_os/tap.h"
#include "../../libcapwap/include/capwap/capwap.h"

#define AC_SERVER_IP    "127.0.0.1"
#define CW_CTRL_PORT    5246

/* Data-plane state of a WTP session (RFC 5415 §4.6.2). A WTP is Unbound before
 * the binding keep-alive succeeds, Bound once it does, and Dead after the
 * channel is silent past DataChannelDeadInterval. Frames are only bridged in
 * Bound state. */
typedef enum data_state {
    DATA_UNBOUND,
    DATA_BOUND,
    DATA_DEAD,
} data_state_t;

typedef struct wtp_session {
    capwap_state_t state;
    int            ctrl_sock;
    int            data_sock;
    int            tap_fd;         /* -1 if no WTP-side TAP configured (synthetic mode) */
    uint8_t        seq_num;
    uint8_t        echo_interval;
    uint8_t        discovery_attempts;
    uint8_t        session_id[16];
    char           ac_name[CW_MAX_STR_LEN];
    char           wtp_name[CW_MAX_STR_LEN];

    /* Data-plane bookkeeping */
    data_state_t   data_state;
    int64_t        last_ka_rx_ms;  /* monotonic ms of last successful keep-alive echo */
    int64_t        last_ka_tx_ms;  /* monotonic ms keep-alive was last sent */
    int64_t        last_echo_ms;   /* monotonic ms control echo last succeeded */
    uint64_t       frames_tx;      /* broad: frames bridged WTP -> AC */
    uint64_t       frames_rx;      /* broad: frames bridged AC -> WTP */
} wtp_session_t;

/* Monotonic clock in milliseconds (RFC 5415 timers). Consistent with ac.c. */
static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* True if a K=0 data packet `buf` (already past the transport header) is a
 * data-keep-alive reply rather than a tunneled Ethernet frame. The AC echoes a
 * keep-alive with K cleared but keeps the Session ID message element (type 35)
 * in the body; an Ethernet frame begins (after the header) with a destination
 * MAC, so the two are distinguishable by the leading element-length + TLV. */
static bool rx_is_keepalive_reply(cw_buf_t *buf)
{
    cw_buf_t rb = *buf;
    uint16_t elems_len;
    if (cw_buf_get16(&rb, &elems_len) < 0)
        return false;
    uint16_t type, len;
    if (cw_buf_get16(&rb, &type) < 0)
        return false;
    if (type != CW_MSG_ELEM_SESSION_ID)
        return false;
    if (cw_buf_get16(&rb, &len) < 0)
        return false;
    return len == CW_SESSION_ID_LEN;
}

/* Send a control request and wait for its matching response */
static int send_and_recv(wtp_session_t *wtp, cw_buf_t *tx,
        uint32_t expected_resp_type, cw_buf_t *rx_out,
        uint8_t *rx_storage, size_t rx_cap)
{
    if (send(wtp->ctrl_sock, tx->data, tx->offset, 0) != (ssize_t)tx->offset) {
        CW_LOG_E("send");
        return -1;
    }

    ssize_t n = recv(wtp->ctrl_sock, rx_storage, rx_cap, 0);
    if (n <= 0) {
        CW_LOG_E("recv timeout/error");
        return -1;
    }

    cw_buf_init(rx_out, rx_storage, (size_t)n);

    cw_hdr_t hdr;
    cw_ctrl_hdr_t ctrl;
    if (cw_hdr_get(rx_out, &hdr) < 0 || cw_ctrl_hdr_get(rx_out, &ctrl) < 0) {
        CW_LOG_E("Malformed response header");
        return -1;
    }

    if (ctrl.msg_type != expected_resp_type || ctrl.seq_num != wtp->seq_num) {
        CW_LOG_E("Unexpected response: type=%u (expected %u), seq=%u (expected %u)",
                ctrl.msg_type, expected_resp_type, ctrl.seq_num, wtp->seq_num);
        return -1;
    }

    return 0;
}

static void init_control_packet(cw_buf_t *tx, uint32_t msg_type, uint8_t seq_num, size_t *ctrl_start)
{
    bool use_dtls = false;
    cw_hdr_t hdr = { .preamble = 0, .hlen = 2, .rid = 0, .wbid = 1 };
    cw_preamble_put(&hdr, use_dtls);
    cw_hdr_put(tx, &hdr);

    *ctrl_start = tx->offset;
    cw_ctrl_hdr_t ctrl = { .msg_type = msg_type, .seq_num = seq_num };
    cw_ctrl_hdr_put(tx, &ctrl);
}

static capwap_state_t handle_sulking(wtp_session_t *wtp)
{
    /* RFC 5415 §4.8.5/§4.7.13: after MaxDiscoveries, ignore ACs for the
     * SilentInterval, then restart discovery from Idle. */
    CW_LOG_I("Entering SULKING (ignoring ACs for %us)", CW_TIMER_SILENT_INTERVAL);
    sleep(CW_TIMER_SILENT_INTERVAL);

    /* TODO: The FailedDTLSSessionCount, DiscoveryCount, and FailedDTLSAuthFailCount
     * counters are reset to zero.  */
    wtp->discovery_attempts = 0;
    CW_LOG_I("Leaving SULKING, restarting discovery");
    return CW_STATE_IDLE;
}

static capwap_state_t handle_reset(wtp_session_t *wtp)
{
    /* An orderly back-out of a failed session (RFC 5415 §4.8): return to
     * discovery after the silent interval rather than terminating the daemon. */
    CW_LOG_I("Resetting session, backing off %us before retry", CW_TIMER_SILENT_INTERVAL);
    sleep(CW_TIMER_SILENT_INTERVAL);
    wtp->discovery_attempts = 0;
    // FIXME: Should go into DTLS Teardown
    return CW_STATE_IDLE;
}

static capwap_state_t handle_discovery(wtp_session_t *wtp)
{
    uint8_t tx_buf[CW_PACKET_SIZE], rx_buf[CW_PACKET_SIZE];
    cw_buf_t tx, rx;
    size_t ctrl_start;

    cw_discovery_req_t req = {
        .discovery_type    = CW_CTRL_MSG_DISCOVERY_REQ,
        .frame_tunnel_mode = 0x04,
        .mac_type          = 0,
        .board_data = {
            .vendor_id    = 23,
            .model_num    = "AP-100",
            .serial_num   = "SN-987654",
            .base_mac     = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
            .has_base_mac = true,
        },
        .descriptor = {
            .max_radios    = 1,
            .radios_in_use = 1,
            .wbid          = 1,
            .vendor_id     = 23,
            .hw_version    = "1.0.0",
            .sw_version    = "2.1.0",
            .boot_version  = "1.0.1",
        },
        .radio_count = 1,
        .radios[0]   = { .radio_id = 1, .radio_type = 0x04 | 0x08 },
    };

    wtp->seq_num++;
    cw_buf_init(&tx, tx_buf, sizeof(tx_buf));
    init_control_packet(&tx, CW_CTRL_MSG_DISCOVERY_REQ, wtp->seq_num, &ctrl_start);
    cw_discovery_request_put(&tx, &req);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    CW_LOG_I("-> Sending Discovery Request (seq=%u)", wtp->seq_num);
    if (send_and_recv(wtp, &tx, CW_CTRL_MSG_DISCOVERY_RES, &rx, rx_buf, sizeof(rx_buf)) < 0) {
        /* Protocol retry (RFC 5415 §4.8.5): wait DiscoveryInterval and try again,
         * up to MaxDiscoveries. Exhausting them drops the WTP into Sulking. */
        wtp->discovery_attempts++;
        CW_LOG_E("Discovery attempt %u/%u failed",
                wtp->discovery_attempts, CW_PROTO_VAR_MAX_DISCOVERIES);
        if (wtp->discovery_attempts >= CW_PROTO_VAR_MAX_DISCOVERIES)
            return CW_STATE_SULKING;
        sleep(CW_TIMER_DISCOVERY_INTERVAL);
        return CW_STATE_DISCOVERY;
    }

    cw_discovery_resp_t resp;
    if (cw_discovery_response_get(&rx, &resp) < 0) {
        CW_LOG_E("Failed to parse Discovery Response");
        wtp->discovery_attempts++;
        if (wtp->discovery_attempts >= CW_PROTO_VAR_MAX_DISCOVERIES)
            return CW_STATE_SULKING;
        sleep(CW_TIMER_DISCOVERY_INTERVAL);
        return CW_STATE_DISCOVERY;
    }

    /* Discovery succeeded: reset the retry counter for the next phase. */
    wtp->discovery_attempts = 0;
    CW_LOG_I("<- Received Discovery Response from AC '%s' (active WTPs: %u/%u)",
            resp.ac_name, resp.ac_descriptor.active_wtps, resp.ac_descriptor.max_wtps);
    return CW_STATE_JOIN;
}

static capwap_state_t handle_join(wtp_session_t *wtp)
{
    uint8_t tx_buf[CW_PACKET_SIZE], rx_buf[CW_PACKET_SIZE];
    cw_buf_t tx, rx;
    size_t ctrl_start;

    cw_join_request_t req = {
        .location_data     = "my fridge",
        .frame_tunnel_mode = 0x04,
        .mac_type          = 0,
        .board_data = {
            .vendor_id    = 23,
            .model_num    = "AP-100",
            .serial_num   = "SN-987654",
            .base_mac     = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
            .has_base_mac = true,
        },
        .descriptor = {
            .max_radios    = 1,
            .radios_in_use = 1,
            .wbid          = 1,
            .vendor_id     = 23,
            .hw_version    = "1.0.0",
            .sw_version    = "2.1.0",
            .boot_version  = "1.0.1",
        },
        .radio_count = 1,
        .radios[0]   = { .radio_id = 1, .radio_type = 0x04 | 0x08 },
    };

    const char *wtp_name = wtp->wtp_name[0] ? wtp->wtp_name : "WTP-AP-01";
    snprintf(req.wtp_name, sizeof(req.wtp_name), "%s", wtp_name);
    memcpy(req.session_id, wtp->session_id, CW_SESSION_ID_LEN);

    wtp->seq_num++;
    cw_buf_init(&tx, tx_buf, sizeof(tx_buf));
    init_control_packet(&tx, CW_CTRL_MSG_JOIN_REQ, wtp->seq_num, &ctrl_start);
    cw_join_request_put(&tx, &req);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    CW_LOG_I("-> Sending Join Request (seq=%u)", wtp->seq_num);
    if (send_and_recv(wtp, &tx, CW_CTRL_MSG_JOIN_RES, &rx, rx_buf, sizeof(rx_buf)) < 0)
        return CW_STATE_RESET;

    cw_join_response_t resp;
    if (cw_join_response_get(&rx, &resp) < 0 || resp.result_code != 0) {
        CW_LOG_E("Join failed (result=%u)", resp.result_code);
        return CW_STATE_RESET;
    }

    strncpy(wtp->ac_name, resp.ac_name, sizeof(wtp->ac_name) - 1);
    CW_LOG_I("<- Joined AC '%s' successfully!", wtp->ac_name);
    return CW_STATE_CONFIGURE;
}

static capwap_state_t handle_configure(wtp_session_t *wtp)
{
    uint8_t tx_buf[CW_PACKET_SIZE], rx_buf[CW_PACKET_SIZE];
    cw_buf_t tx, rx;
    size_t ctrl_start;

    cw_config_status_req_t req = {
        .statistics_timer = 120,
        .reboot_stats     = { .reboot_count = 1 },
        .radio_count      = 1,
        .admin_states[0]  = { .radio_id = 1, .admin_state = 1 },
        .radios[0]        = { .radio_id = 1, .radio_type = 0x04 | 0x08 },
    };
    strncpy(req.ac_name, wtp->ac_name, sizeof(req.ac_name) - 1);

    wtp->seq_num++;
    cw_buf_init(&tx, tx_buf, sizeof(tx_buf));
    init_control_packet(&tx, CW_CTRL_MSG_CONFIGURATION_STATUS_REQ, wtp->seq_num, &ctrl_start);
    cw_config_status_req_put(&tx, &req);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    CW_LOG_I("-> Sending Config Status Request (seq=%u)", wtp->seq_num);
    if (send_and_recv(wtp, &tx, CW_CTRL_MSG_CONFIGURATION_STATUS_RES, &rx, rx_buf, sizeof(rx_buf)) < 0)
        return CW_STATE_RESET;

    cw_config_status_resp_t resp;
    if (cw_config_status_resp_get(&rx, &resp) < 0) {
        CW_LOG_E("Failed to parse Config Status Response");
        return CW_STATE_RESET;
    }

    wtp->echo_interval = resp.echo_interval;
    CW_LOG_I("<- Configured (echo_interval=%us, idle_timeout=%us)",
            resp.echo_interval, resp.idle_timeout);
    return CW_STATE_DATA_CHECK;
}

static capwap_state_t handle_data_check(wtp_session_t *wtp)
{
    uint8_t tx_buf[CW_PACKET_SIZE], rx_buf[CW_PACKET_SIZE];
    cw_buf_t tx, rx;
    size_t ctrl_start;

    /* 1. Send Data Channel Keep-Alive (UDP 5247, K=1) and wait for AC echo */
    cw_buf_init(&tx, tx_buf, sizeof(tx_buf));
    cw_data_keepalive_put(&tx, wtp->session_id);

    CW_LOG_I("-> Sending Data Keep-Alive on UDP %d", CW_DATA_PORT);
    if (send(wtp->data_sock, tx.data, tx.offset, 0) != (ssize_t)tx.offset) {
        CW_LOG_E("data send");
        return CW_STATE_RESET;
    }

    ssize_t dn = recv(wtp->data_sock, rx_buf, sizeof(rx_buf), 0);
    if (dn <= 0) {
        CW_LOG_E("data keep-alive timeout");
        return CW_STATE_RESET;
    }
    CW_LOG_I("<- Received Data Keep-Alive reply (%zd bytes)", dn);
    wtp->last_ka_rx_ms = now_ms();
    wtp->data_state = DATA_BOUND;

    /* 2. Send Change State Event Request (UDP 5246) */
    cw_change_state_event_req_t req = {
        .result_code = 0,
        .radio_count = 1,
        .radios[0]   = { .radio_id = 1, .state = 1, .cause = 0 },
    };

    wtp->seq_num++;
    cw_buf_init(&tx, tx_buf, sizeof(tx_buf));
    init_control_packet(&tx, CW_CTRL_MSG_CHANGE_STATE_EVENT_REQ, wtp->seq_num, &ctrl_start);
    cw_change_state_event_req_put(&tx, &req);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    if (send_and_recv(wtp, &tx, CW_CTRL_MSG_CHANGE_STATE_EVENT_RES, &rx, rx_buf, sizeof(rx_buf)) < 0)
        return CW_STATE_RESET;

    CW_LOG_I("<- Entered RUN State!");
    return CW_STATE_RUN;
}

/* Send one control-channel Echo Request (send-only; the poll reader updates
 * last_echo_ms on the matching Echo Response). Returns 0, or -1 on send failure. */
static int wtp_send_echo(wtp_session_t *wtp)
{
    uint8_t tx_buf[CW_PACKET_SIZE];
    cw_buf_t tx;
    size_t ctrl_start;

    wtp->seq_num++;
    cw_buf_init(&tx, tx_buf, sizeof(tx_buf));
    init_control_packet(&tx, CW_CTRL_MSG_ECHO_REQ, wtp->seq_num, &ctrl_start);
    cw_echo_req_put(&tx);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    if (send(wtp->ctrl_sock, tx.data, tx.offset, 0) != (ssize_t)tx.offset)
        return -1;
    CW_LOG_I("-> Echo Request (seq=%u)", wtp->seq_num);
    return 0;
}

/* RUN-state data-plane loop. Routes between three fds with a bounded poll:
 *   control socket (echo + control responses),
 *   data socket     (frames from the AC  -> write to the WTP-side TAP),
 *   TAP fd          (frames from the wired side -> encapsulate -> AC).
 * A WTP without a configured TAP (CW_WTP_TAP unset) keeps the old synthetic
 * demo traffic so the daemon still exercises the data path in a plain lab.
 *
 * Returns the next control-plane state (CW_STATE_RUN, or CW_STATE_RESET if a
 * control/data keep-alive stops being answered). */
static void wtp_send_synthetic_frame(wtp_session_t *wtp);

static capwap_state_t handle_run(wtp_session_t *wtp)
{
    const int idl_ka_ms = 2000;          /* data keep-alive interval */
    const int data_dead_ms = 5000;       /* DataChannelDeadInterval */
    const int echo_interval_ms =
        (wtp->echo_interval > 0 ? wtp->echo_interval : 2) * 1000;
    const int loop_ms = 250;             /* poll/timer granularity */

    wtp->last_ka_tx_ms = now_ms();
    wtp->last_echo_ms  = now_ms();

    while (1) {
        struct pollfd pfd[3];
        int nfds = 0;
        pfd[nfds++] = (struct pollfd){ .fd = wtp->ctrl_sock, .events = POLLIN };
        pfd[nfds++] = (struct pollfd){ .fd = wtp->data_sock, .events = POLLIN };
        if (wtp->tap_fd >= 0)
            pfd[nfds++] = (struct pollfd){ .fd = wtp->tap_fd,   .events = POLLIN };

        int pr = poll(pfd, (nfds_t)nfds, loop_ms);
        if (pr < 0 && errno != EINTR)
            return CW_STATE_RESET;

        int64_t now = now_ms();

        /* Control socket: handle an incoming Echo Response / control packet. */
        if (pr > 0 && (pfd[0].revents & POLLIN)) {
            uint8_t rx_buf[CW_PACKET_SIZE];
            ssize_t n = recv(wtp->ctrl_sock, rx_buf, sizeof(rx_buf), 0);
            if (n > 0) {
                cw_buf_t rx;
                cw_buf_init(&rx, rx_buf, (size_t)n);
                cw_hdr_t hdr;
                cw_ctrl_hdr_t ctrl;
                if (cw_hdr_get(&rx, &hdr) == 0 && cw_ctrl_hdr_get(&rx, &ctrl) == 0) {
                    if (ctrl.msg_type == CW_CTRL_MSG_ECHO_RES) {
                        wtp->last_echo_ms = now_ms();
                        CW_LOG_I("<- Received Echo Response (seq=%u)", ctrl.seq_num);
                    }
                }
            }
        }

        /* Data socket: frames from the AC -> TAP (downlink). The AC echoes a
         * data keep-alive with K cleared but a Session ID element in the body,
         * so a K=0 packet is a keep-alive reply iff it carries that element;
         * otherwise it is a tunneled Ethernet frame. */
        if (pr > 0 && (pfd[1].revents & POLLIN)) {
            while (1) {
                uint8_t rx_buf[CW_PACKET_SIZE];
                /* MSG_DONTWAIT: never block draining; return EAGAIN when empty
                 * so the poll loop stays responsive to timers (keep-alive, dead
                 * check) instead of stalling up to the socket's 2s timeout. */
                ssize_t n = recv(wtp->data_sock, rx_buf, sizeof(rx_buf), MSG_DONTWAIT);
                if (n <= 0)
                    break;
                cw_buf_t rx;
                cw_buf_init(&rx, rx_buf, (size_t)n);
                cw_hdr_t hdr;
                if (cw_hdr_get(&rx, &hdr) < 0)
                    continue;
                if ((hdr.flags & CW_HDR_FLAG_K) || rx_is_keepalive_reply(&rx)) {
                    wtp->last_ka_rx_ms = now_ms();
                    if (wtp->data_state == DATA_UNBOUND) {
                        CW_LOG_I("Data channel bound (Unbound -> Bound)");
                        wtp->data_state = DATA_BOUND;
                    }
                    continue;
                }
                if (hdr.flags & CW_HDR_FLAG_T)
                    continue; /* native 802.11 not converted in this mode */
                if (wtp->tap_fd >= 0) {
                    const uint8_t *frame = rx_buf + rx.offset;
                    size_t flen = (size_t)n - (size_t)rx.offset;
                    if (write(wtp->tap_fd, frame, flen) == (ssize_t)flen) {
                        wtp->frames_rx++;
                        CW_LOG_I("<- tunneled station frame (%zu B) <- AC (5247) "
                                 "%02x:%02x:%02x:%02x:%02x:%02x -> %02x:%02x:%02x:%02x:%02x:%02x -> wired",
                                 flen,
                                 frame[0], frame[1], frame[2], frame[3], frame[4], frame[5],
                                 frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]);
                    }
                }
            }
        }

        /* TAP socket: frames from the wired side -> AC (uplink), Bound only. */
        if (pr > 0 && wtp->tap_fd >= 0 && (pfd[2].revents & POLLIN)) {
            while (1) {
                uint8_t frame[CW_PACKET_SIZE];
                ssize_t r = read(wtp->tap_fd, frame, sizeof(frame));
                if (r <= 0)
                    break;
                if (wtp->data_state != DATA_BOUND) {
                    CW_LOG_D("unbound: wired frame dropped");
                    continue;
                }
                uint8_t out[CW_PACKET_SIZE];
                cw_buf_t tx;
                cw_buf_init(&tx, out, sizeof(out));
                if (cw_data_frame_put(&tx, 1, false, frame, (size_t)r) < 0) {
                    CW_LOG_W("-> wired frame too large for one datagram, dropped");
                    continue;
                }
                if (send(wtp->data_sock, tx.data, tx.offset, 0) == (ssize_t)tx.offset) {
                    wtp->frames_tx++;
                    CW_LOG_I("-> tunneled station frame (%zd B) "
                             "%02x:%02x:%02x:%02x:%02x:%02x -> %02x:%02x:%02x:%02x:%02x:%02x -> AC (5247)",
                             r,
                             frame[6], frame[7], frame[8], frame[9], frame[10], frame[11],
                             frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]);
                } else {
                    CW_LOG_W("-> wired frame (%zd bytes) -> AC: send failed", r);
                }
            }
        }

        /* Timers. */
        if (now - wtp->last_ka_tx_ms >= idl_ka_ms) {
            wtp->last_ka_tx_ms = now;
            /* Send-only keep-alive; the echo is picked up by the poll reader
             * above (updates last_ka_rx_ms), so we never block the loop. */
            uint8_t tx_buf[CW_PACKET_SIZE];
            cw_buf_t tx;
            cw_buf_init(&tx, tx_buf, sizeof(tx_buf));
            cw_data_keepalive_put(&tx, wtp->session_id);
            if (send(wtp->data_sock, tx.data, tx.offset, 0) != (ssize_t)tx.offset)
                return CW_STATE_RESET;
            CW_LOG_D("-> Data Keep-Alive (%zu bytes) -> AC", tx.offset);
            /* Synthetic fallback: emit a demo frame each keep-alive cycle when
             * no real TAP is bridged, so plain labs still see data traffic. */
            if (wtp->tap_fd < 0)
                wtp_send_synthetic_frame(wtp);
        }
        if (now - wtp->last_echo_ms >= echo_interval_ms) {
            if (wtp_send_echo(wtp) < 0)
                return CW_STATE_RESET;
        }
        if (wtp->data_state == DATA_BOUND && now - wtp->last_ka_rx_ms >= data_dead_ms) {
            CW_LOG_W("Data channel silent past DataChannelDeadInterval (Bound -> Dead -> reset)");
            wtp->data_state = DATA_DEAD;
            return CW_STATE_RESET;
        }
    }
}

/* Synthetic demo frame used only when no CW_WTP_TAP is configured. */
static void wtp_send_synthetic_frame(wtp_session_t *wtp)
{
    uint8_t dummy_eth_frame[] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, /* Dst MAC: Broadcast */
        0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22, /* Src MAC: Wireless Client */
        0x08, 0x06,                         /* EtherType: ARP (0x0806) */
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01 /* Sample ARP payload */
    };
    uint8_t out[CW_PACKET_SIZE];
    cw_buf_t tx;
    cw_buf_init(&tx, out, sizeof(out));
    if (cw_data_frame_put(&tx, 1, false, dummy_eth_frame, sizeof(dummy_eth_frame)) < 0)
        return;
    if (send(wtp->data_sock, tx.data, tx.offset, 0) == (ssize_t)tx.offset) {
        wtp->frames_tx++;
        CW_LOG_D("-> synthetic frame -> AC (%zu bytes)", tx.offset);
    } else {
        CW_LOG_W("-> synthetic frame -> AC: send failed");
    }
}

static int open_udp_client(const char *ip, uint16_t port, uint16_t src_port)
{
    /* Dual-stack: choose the socket family from the address literal so the WTP
     * can talk to an IPv4 AC ("127.0.0.1") or an IPv6 AC ("::1"). */
    int family = (strchr(ip, ':') != NULL) ? AF_INET6 : AF_INET;

    int sock = socket(family, SOCK_DGRAM, 0);
    if (sock < 0)
        return -1;

    /* Bind an explicit local source port when requested, so two WTPs on the
     * same host netns/IP show up as distinct peers to the AC (which keys data
     * peers by source IP:port). Control and data sockets must differ. */
    if (src_port != 0) {
        struct sockaddr_storage csrc;
        memset(&csrc, 0, sizeof(csrc));
        socklen_t clen;
        if (family == AF_INET6) {
            struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&csrc;
            a6->sin6_family = AF_INET6;
            a6->sin6_port   = htons(src_port);
            a6->sin6_addr   = in6addr_any;
            clen = sizeof(*a6);
        } else {
            struct sockaddr_in *a4 = (struct sockaddr_in *)&csrc;
            a4->sin_family = AF_INET;
            a4->sin_port   = htons(src_port);
            a4->sin_addr.s_addr = htonl(INADDR_ANY);
            clen = sizeof(*a4);
        }
        if (bind(sock, (struct sockaddr *)&csrc, clen) < 0) {
            close(sock);
            return -1;
        }
    }

    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t addrlen;
    if (family == AF_INET6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
        a6->sin6_family = AF_INET6;
        a6->sin6_port   = htons(port);
        if (inet_pton(AF_INET6, ip, &a6->sin6_addr) != 1) {
            close(sock);
            return -1;
        }
        addrlen = sizeof(*a6);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;
        a4->sin_family = AF_INET;
        a4->sin_port   = htons(port);
        if (inet_pton(AF_INET, ip, &a4->sin_addr) != 1) {
            close(sock);
            return -1;
        }
        addrlen = sizeof(*a4);
    }

    if (connect(sock, (struct sockaddr *)&ss, addrlen) < 0) {
        close(sock);
        return -1;
    }
    return sock;
}

int main(void)
{
    /* AC address and control port are runtime-configurable so one binary runs
     * on a host, in Docker, or on OpenWrt without a rebuild. CW_AC_IP is the
     * controller's reachable address; CW_AC_PORT overrides the 5246 default. */
    const char *ac_ip = getenv("CW_AC_IP");
    if (!ac_ip || ac_ip[0] == '\0')
        ac_ip = AC_SERVER_IP;
    const char *ac_port_env = getenv("CW_AC_PORT");
    int  ac_port = (ac_port_env && atoi(ac_port_env) > 0)
                       ? atoi(ac_port_env) : CW_CTRL_PORT;
    /* Optional explicit local source ports so two WTPs on one host netns are
     * distinct AC peers: CW_SRC_CTRL and CW_SRC_DATA (default 0 = ephemeral). */
    const char *src_ctrl_env = getenv("CW_SRC_CTRL");
    const char *src_data_env = getenv("CW_SRC_DATA");
    uint16_t src_ctrl = src_ctrl_env ? (uint16_t)atoi(src_ctrl_env) : 0;
    uint16_t src_data = src_data_env ? (uint16_t)atoi(src_data_env) : 0;
    CW_LOG_INIT("WTP");

    CW_LOG_I("Connecting to AC %s:%d", ac_ip, ac_port);

    int ctrl_sock = open_udp_client(ac_ip, ac_port, src_ctrl);
    int data_sock = open_udp_client(ac_ip, CW_DATA_PORT, src_data); /* 5247 */

    if (ctrl_sock < 0 || data_sock < 0) {
        CW_LOG_E("socket setup");
        if (ctrl_sock >= 0) close(ctrl_sock);
        if (data_sock >= 0) close(data_sock);
        return 1;
    }
    /* WTP name is configurable so multiple WTPs can join one AC as distinct
     * peers (CW_WTP_NAME, e.g. "WTP-AP-02"). Defaults to WTP-AP-01. */
    const char *wtp_name_env = getenv("CW_WTP_NAME");
    if (!wtp_name_env)
        wtp_name_env = "WTP-AP-01";
    wtp_session_t wtp = {
        .ctrl_sock     = ctrl_sock,
        .data_sock     = data_sock,
        .tap_fd        = -1,
        .state         = CW_STATE_START,
        .seq_num       = 0,
        .echo_interval = 2,
        .discovery_attempts = 0,
        .data_state    = DATA_UNBOUND,
        .last_ka_rx_ms = 0,
        .last_ka_tx_ms = 0,
        .last_echo_ms  = 0,
        .frames_tx     = 0,
        .frames_rx     = 0,
    };
    snprintf(wtp.wtp_name, sizeof(wtp.wtp_name), "%s", wtp_name_env);
    /* Session ID must be unique per WTP so the AC can tell keep-alives apart
     * and bind each data flow to the right peer. Derived from a seed (last
     * byte = CW_WTP_ID, default 1) so byte[0..14] stay stable while byte[15]
     * varies per instance. */
    {
        unsigned seed = 1;
        const char *seed_env = getenv("CW_WTP_ID");
        if (seed_env)
            seed = (unsigned)strtoul(seed_env, NULL, 10) & 0xFF;
        for (int i = 0; i < 16; i++)
            wtp.session_id[i] = (uint8_t)((i + 1) ^ seed);
    }

    /* Optional WTP-side TAP/bridge endpoint (CW_WTP_TAP). With it, RUN-state
     * frames are captured from and injected into a real interface instead of
     * the synthetic demo frame. Degrades to synthetic mode if unavailable. */
    const char *wtp_tap = getenv("CW_WTP_TAP");
    if (wtp_tap && wtp_tap[0] != '\0') {
        char ifname[IFNAMSIZ];
        wtp.tap_fd = tap_open(wtp_tap, ifname, sizeof(ifname));
        if (wtp.tap_fd >= 0)
            CW_LOG_I("Data plane bridged to WTP-side TAP '%s'", ifname);
        else
            CW_LOG_W("CW_WTP_TAP=%s set but TAP unavailable; using synthetic data", wtp_tap);
    }

    while (1) {
        switch (wtp.state) {
            case CW_STATE_START:
                wtp.state = CW_STATE_IDLE;
                break;
            case CW_STATE_IDLE:
                wtp.state = CW_STATE_DISCOVERY;
                break;
            case CW_STATE_DISCOVERY:
                wtp.state = handle_discovery(&wtp);
                break;
            case CW_STATE_JOIN:
                wtp.state = handle_join(&wtp);
                break;
            case CW_STATE_CONFIGURE:
                wtp.state = handle_configure(&wtp);
                break;
            case CW_STATE_DATA_CHECK:
                wtp.state = handle_data_check(&wtp);
                break;
            case CW_STATE_RUN:
                wtp.state = handle_run(&wtp);
                break;
            case CW_STATE_SULKING:
                wtp.state = handle_sulking(&wtp);
                break;
            case CW_STATE_RESET:
                wtp.state = handle_reset(&wtp);
                break;
            case CW_STATE_IMAGE_DATA:
            case CW_STATE_DTLS_SETUP:
            case CW_STATE_AUTHORIZE:
            case CW_STATE_DTLS_CONNECT:
            case CW_STATE_DTLS_TEARDOWN:
            default:
                CW_LOG_E("State machine reset/error, exiting.");
                close(ctrl_sock);
                close(data_sock);
                if (wtp.tap_fd >= 0) close(wtp.tap_fd);
                return 1;
        }
    }
    close(ctrl_sock);
    close(data_sock);
    if (wtp.tap_fd >= 0) close(wtp.tap_fd);
    return 0;
}
