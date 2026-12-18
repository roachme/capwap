#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "../common/log.h"
#include "../common/pcap.h"
#include "../capwap/capwap.h"
#include "../common/common.h"
#include "../capwap/buf.h"
#include "../capwap/base.h"
#include "../capwap/discovery_request.h"
#include "../capwap/join_request.h"
#include "../capwap/config_status_request.h"
#include "../capwap/config_status_response.h"
#include "../capwap/change_state.h"
#include "../capwap/echo.h"
#include "../capwap/keepalive.h"
#include "../capwap/data.h"

#define PACKET_SIZE         1400

#define AC_SERVER_IP    "127.0.0.1"
#define CW_CTRL_PORT    5246
#define PACKET_SIZE     1400

typedef struct wtp_session {
    capwap_state_t state;
    int            ctrl_sock;
    int            data_sock;
    uint8_t        seq_num;
    uint8_t        echo_interval;
    uint8_t        discovery_attempts;
    uint8_t        session_id[16];
    char           ac_name[CW_MAX_STR_LEN];
} wtp_session_t;

capwap_state_t goto_discovery_request(void)
{
    uint8_t packets[PACKET_SIZE];
    cw_buf_t tx;

    cw_discovery_req_t disc_req = {
        .discovery_type    = CW_CTRL_MSG_DISCOVERY_REQ, /* 1 = Static Configuration */
        .frame_tunnel_mode = 0x04,                /* Native frame tunneling */
        .mac_type          = 0,                   /* Local MAC */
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
            .wbid          = 1, /* IEEE 802.11 */
            .vendor_id     = 23,
            .hw_version    = "1.0.0",
            .sw_version    = "2.1.0",
            .boot_version  = "1.0.1",
        },
        .radio_count = 1,
        .radios[0]   = { .radio_id = 1, .radio_type = 0x04 | 0x08 }, /* 802.11g/n */
    };

    cw_buf_init(&tx, packets, sizeof(packets));

    cw_hdr_t hdr = {
        .preamble = 0,
        .hlen     = 2,
        .rid      = 0,
        .wbid     = 1,
    };
    cw_hdr_put(&tx, &hdr);

    size_t ctrl_start = tx.offset;
    cw_ctrl_hdr_t ctrl = {
        .msg_type     = CW_CTRL_MSG_DISCOVERY_REQ, /* 1 */
        .seq_num      = 1,
        .msg_elem_len = 0,
        .flags        = 0,
    };
    cw_ctrl_hdr_put(&tx, &ctrl);

    cw_discovery_request_put(&tx, &disc_req);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    CW_LOG_I("discovery request TX offset: %zu", tx.offset);
    pcap_save(&tx, "discovery_request.pcap");
    return CW_STATE_JOIN;
}

capwap_state_t goto_join_request(void)
{
    uint8_t packets[PACKET_SIZE];
    cw_buf_t tx;

    cw_join_request_t join_request = {
        .location_data     = "my fridge",
        .wtp_name          = "WTP-AP-01",
        .session_id        = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 },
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

    cw_buf_init(&tx, packets, sizeof(packets));

    cw_hdr_t hdr = {
        .preamble = 0,
        .hlen     = 2,
        .rid      = 0,
        .wbid     = 1,
    };
    cw_hdr_put(&tx, &hdr);

    size_t ctrl_start = tx.offset;
    cw_ctrl_hdr_t ctrl = {
        .msg_type     = CW_CTRL_MSG_JOIN_REQ,
        .seq_num      = 2,
        .msg_elem_len = 0,
        .flags        = 0,
    };
    cw_ctrl_hdr_put(&tx, &ctrl);

    cw_join_request_put(&tx, &join_request);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    CW_LOG_I("join request TX offset: %zu", tx.offset);
    pcap_save(&tx, "join_request.pcap");
    return CW_STATE_JOIN;
}

capwap_state_t goto_config_status_request(void)
{
    uint8_t packets[PACKET_SIZE];
    cw_buf_t tx;

    cw_config_status_req_t config_req = {
        .ac_name          = "CAPWAP-AC-01",
        .statistics_timer = 120, /* Report statistics every 120 seconds */
        .reboot_stats = {
            .reboot_count          = 1,
            .ac_initiated_count    = 0,
            .link_failure_count    = 0,
            .sw_failure_count      = 0,
            .hw_failure_count      = 0,
            .other_failure_count   = 0,
            .unknown_failure_count = 0,
            .last_failure_type     = 0, /* 0 = Not Supported */
        },
        .radio_count     = 1,
        .admin_states[0] = { .radio_id = 1, .admin_state = 1 },          /* 1 = Enabled */
        .radios[0]       = { .radio_id = 1, .radio_type = 0x04 | 0x08 }, /* 802.11g/n */
    };

    cw_buf_init(&tx, packets, sizeof(packets));

    /* 1. CAPWAP Transport Header */
    cw_hdr_t hdr = {
        .preamble = 0,
        .hlen     = 2,
        .rid      = 0,
        .wbid     = 1, /* IEEE 802.11 */
    };
    cw_hdr_put(&tx, &hdr);

    /* 2. CAPWAP Control Header */
    size_t ctrl_start = tx.offset;
    cw_ctrl_hdr_t ctrl = {
        .msg_type     = CW_CTRL_MSG_CONFIGURATION_STATUS_REQ, /* 5 */
        .seq_num      = 3,
        .msg_elem_len = 0,
        .flags        = 0,
    };
    cw_ctrl_hdr_put(&tx, &ctrl);

    /* 3. Pack Configuration Status Request TLVs & backfill length */
    cw_config_status_req_put(&tx, &config_req);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    CW_LOG_I("config status request TX offset: %zu", tx.offset);
    pcap_save(&tx, "config_status_request.pcap");
    return CW_STATE_DATA_CHECK;
}

int goto_change_state_request(void)
{
    uint8_t packets[PACKET_SIZE];
    cw_buf_t tx;

    cw_change_state_event_req_t req = {
        .result_code = 0, /* CW_RESULT_SUCCESS */
        .radio_count = 1,
        .radios[0]   = {
            .radio_id = 1,
            .state    = CW_RADIO_OPER_STATE_ENABLED, /* 1 */
            .cause    = CW_RADIO_CAUSE_NORMAL,       /* 0 */
        },
    };

    cw_buf_init(&tx, packets, sizeof(packets));

    cw_hdr_t hdr = {
        .preamble = 0,
        .hlen     = 2,
        .rid      = 0,
        .wbid     = 1, /* IEEE 802.11 */
    };
    cw_hdr_put(&tx, &hdr);

    size_t ctrl_start = tx.offset;
    cw_ctrl_hdr_t ctrl = {
        .msg_type     = CW_CTRL_MSG_CHANGE_STATE_EVENT_REQ, /* 11 */
        .seq_num      = 4,
        .msg_elem_len = 0,
        .flags        = 0,
    };
    cw_ctrl_hdr_put(&tx, &ctrl);

    cw_change_state_event_req_put(&tx, &req);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    CW_LOG_I("change state event request TX offset: %zu", tx.offset);
    pcap_save(&tx, "change_state_request.pcap");
    return CW_STATE_RUN;
}

capwap_state_t goto_echo_request(void)
{
    uint8_t packets[PACKET_SIZE];
    cw_buf_t tx;

    cw_buf_init(&tx, packets, sizeof(packets));

    cw_hdr_t hdr = {
        .preamble = 0,
        .hlen     = 2,
        .rid      = 0,
        .wbid     = 1, /* IEEE 802.11 */
    };
    cw_hdr_put(&tx, &hdr);

    size_t ctrl_start = tx.offset;
    cw_ctrl_hdr_t ctrl = {
        .msg_type     = CW_CTRL_MSG_ECHO_REQ, /* 13 */
        .seq_num      = 5,
        .msg_elem_len = 0,
        .flags        = 0,
    };
    cw_ctrl_hdr_put(&tx, &ctrl);

    cw_echo_req_put(&tx);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    CW_LOG_I("echo request TX offset: %zu", tx.offset);
    pcap_save(&tx, "echo_request.pcap");
    return CW_STATE_RUN;
}

capwap_state_t goto_data_keepalive(void)
{
    uint8_t packets[PACKET_SIZE];
    cw_buf_t tx;

    uint8_t session_id[16] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    };

    cw_buf_init(&tx, packets, sizeof(packets));
    cw_data_keepalive_put(&tx, session_id);

    CW_LOG_I("data keep-alive TX offset: %zu", tx.offset);
    /* Save with UDP dst_port = 5247 so Wireshark uses CAPWAP-Data dissector */
    pcap_save_port(&tx, "data_keepalive.pcap", CW_DATA_UDP_PORT);
    return CW_STATE_RUN;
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
    cw_hdr_t hdr = { .preamble = 0, .hlen = 2, .rid = 0, .wbid = 1 };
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
    return CW_STATE_IDLE;
}

static capwap_state_t handle_discovery(wtp_session_t *wtp)
{
    uint8_t tx_buf[PACKET_SIZE], rx_buf[PACKET_SIZE];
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
    uint8_t tx_buf[PACKET_SIZE], rx_buf[PACKET_SIZE];
    cw_buf_t tx, rx;
    size_t ctrl_start;

    cw_join_request_t req = {
        .location_data     = "my fridge",
        .wtp_name          = "WTP-AP-01",
        .session_id        = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 },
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
    uint8_t tx_buf[PACKET_SIZE], rx_buf[PACKET_SIZE];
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
    uint8_t tx_buf[PACKET_SIZE], rx_buf[PACKET_SIZE];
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

static capwap_state_t handle_run(wtp_session_t *wtp)
{
    uint8_t tx_buf[PACKET_SIZE], rx_buf[PACKET_SIZE];
    cw_buf_t tx, rx;
    size_t ctrl_start;

    sleep(wtp->echo_interval > 0 ? wtp->echo_interval : 2);

    /* 1. Control Channel Echo Request (UDP 5246) */
    wtp->seq_num++;
    cw_buf_init(&tx, tx_buf, sizeof(tx_buf));
    init_control_packet(&tx, CW_CTRL_MSG_ECHO_REQ, wtp->seq_num, &ctrl_start);
    cw_echo_req_put(&tx);
    cw_ctrl_hdr_patch_len(&tx, ctrl_start);

    CW_LOG_I("-> Sending Echo Request (seq=%u)", wtp->seq_num);
    if (send_and_recv(wtp, &tx, CW_CTRL_MSG_ECHO_RES, &rx, rx_buf, sizeof(rx_buf)) < 0)
        return CW_STATE_RESET;

    /* 2. Encapsulated IEEE 802.3 Ethernet Frame over Data Channel (UDP 5247, K=0, T=0) */
    uint8_t dummy_eth_frame[] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, /* Dst MAC: Broadcast */
        0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22, /* Src MAC: Wireless Client */
        0x08, 0x06,                         /* EtherType: ARP (0x0806) */
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01 /* Sample ARP payload */
    };

    cw_buf_init(&tx, tx_buf, sizeof(tx_buf));
    cw_data_frame_put(&tx, 1, false, dummy_eth_frame, sizeof(dummy_eth_frame));

    CW_LOG_I("-> Sending Encapsulated 802.3 Data Frame on UDP %d (%zu bytes)",
            CW_DATA_PORT, tx.offset);
    send(wtp->data_sock, tx.data, tx.offset, 0);

    return CW_STATE_RUN;
}

static int open_udp_client(const char *ip, uint16_t port)
{
    /* Dual-stack: choose the socket family from the address literal so the WTP
     * can talk to an IPv4 AC ("127.0.0.1") or an IPv6 AC ("::1"). */
    int family = (strchr(ip, ':') != NULL) ? AF_INET6 : AF_INET;

    int sock = socket(family, SOCK_DGRAM, 0);
    if (sock < 0)
        return -1;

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
    CW_LOG_INIT("WTP");

    CW_LOG_I("Connecting to AC %s:%d", ac_ip, ac_port);

    int ctrl_sock = open_udp_client(ac_ip, ac_port);
    int data_sock = open_udp_client(ac_ip, CW_DATA_PORT); /* 5247 */

    if (ctrl_sock < 0 || data_sock < 0) {
        CW_LOG_E("socket setup");
        if (ctrl_sock >= 0) close(ctrl_sock);
        if (data_sock >= 0) close(data_sock);
        return 1;
    }
    wtp_session_t wtp = {
        .ctrl_sock     = ctrl_sock,
        .data_sock     = data_sock,
        .state         = CW_STATE_START,
        .seq_num       = 0,
        .echo_interval = 2,
        .discovery_attempts = 0,
        .session_id    = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 },
    };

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
                return 1;
        }
    }
    close(ctrl_sock);
    close(data_sock);
    return 0;
}
