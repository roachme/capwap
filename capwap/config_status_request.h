#ifndef CAPWAP_CONFIG_STATUS_REQUEST_H
#define CAPWAP_CONFIG_STATUS_REQUEST_H

#include "retcode.h"
#include "join_request.h"

/* Radio Administrative State (Type 31) */
typedef struct cw_radio_admin_state {
    uint8_t radio_id;       /* 1..31 */
    uint8_t admin_state;    /* 1 = Enabled, 2 = Disabled */
} cw_radio_admin_state_t;

/* WTP Reboot Statistics (Type 48, 15 bytes fixed) */
typedef struct cw_wtp_reboot_stats {
    uint16_t reboot_count;
    uint16_t ac_initiated_count;
    uint16_t link_failure_count;
    uint16_t sw_failure_count;
    uint16_t hw_failure_count;
    uint16_t other_failure_count;
    uint16_t unknown_failure_count;
    uint8_t  last_failure_type; /* 0=Not Supported, 1=AC Initiated, 2=Link, 3=SW, 4=HW, 5=Other, 255=Unknown */
} cw_wtp_reboot_stats_t;

/* Decryption Error Report Period (Type 16, 3 bytes per radio) */
typedef struct cw_decrypt_err_period {
    uint8_t  radio_id;
    uint16_t report_interval;   /* Seconds */
} cw_decrypt_err_period_t;

/* 1. Configuration Status Request (MsgType = 5) */
typedef struct cw_config_status_req {
    char                   ac_name[CW_MAX_STR_LEN];
    uint16_t               statistics_timer;
    cw_wtp_reboot_stats_t  reboot_stats;

    uint8_t                radio_count;
    cw_radio_admin_state_t admin_states[CW_MAX_RADIOS];
    struct {
        uint8_t  radio_id;
        uint32_t radio_type;
    } radios[CW_MAX_RADIOS];
} cw_config_status_req_t;

/* 2. Configuration Status Response (MsgType = 6) */
typedef struct cw_config_status_resp {
    uint8_t                 discovery_interval;     /* Seconds (default 5) */
    uint8_t                 echo_interval;          /* Seconds (default 30) */
    uint32_t                idle_timeout;           /* Seconds (default 300) */
    uint8_t                 wtp_fallback;           /* 1 = Enabled, 2 = Disabled */

    uint8_t                 ac_ipv4_count;
    uint32_t                ac_ipv4_list[CW_MAX_AC_LIST];

    uint8_t                 radio_count;
    cw_decrypt_err_period_t decrypt_periods[CW_MAX_RADIOS];
} cw_config_status_resp_t;

int cw_config_status_req_put(cw_buf_t *buf, cw_config_status_req_t *req);
int cw_config_status_req_get(cw_buf_t *buf, cw_config_status_req_t *req,
                             capwap_decode_result_t *dr);

#endif
