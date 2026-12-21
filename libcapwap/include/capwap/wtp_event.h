#ifndef CAPWAP_WTP_EVENT_H
#define CAPWAP_WTP_EVENT_H

#include <stdint.h>
#include <stdbool.h>

#include "buf.h"
#include "msgelem.h"
#include "config_status_request.h" /* cw_radio_admin_state_t */

/* 1. WTP Event Request (MsgType = 9, WTP -> AC, RFC 5415 §5.7).
 *
 * A WTP reports a condition (Radio Failure Alarm, Decryption Error Report,
 * IEEE 802.11 event, etc.) by sending a WTP Event Request. The mandatory
 * elements are the WTP name and identity plus one Radio Administrative State
 * per radio. Event-specific payload elements (for example the IEEE 802.11
 * Radio Fail Alarm, element 1047) are carried verbatim and skipped on decode
 * unless recognized below. */
typedef struct cw_wtp_event_req {
    /* Mandatory identity (RFC 5415 §5.7) */
    char  wtp_name[CW_MAX_STR_LEN];
    uint8_t frame_tunnel_mode;            /* Type 41 */
    uint8_t mac_type;                     /* Type 44 */

    /* Radio Administrative State (Type 31), one per radio (mandatory) */
    uint8_t radio_count;
    cw_radio_admin_state_t radios[CW_MAX_RADIOS];

    /* Optional Decryption Error Report (Type 15, 9 bytes fixed) */
    bool has_decrypt_err_report;
    struct {
        uint8_t  radio_id;
        uint16_t key_index;
        uint32_t count;                   /* number of decryption errors */
        uint16_t rate;                    /* errors per second */
    } decrypt_err_report;

    /* Optional IEEE 802.11 Radio Fail Alarm (Type 1047, 2 bytes). */
    bool has_radio_fail_alarm;
    struct {
        uint8_t radio_id;
        uint8_t type;                     /* alarm type */
    } radio_fail_alarm;
} cw_wtp_event_req_t;

/* 2. WTP Event Response (MsgType = 10, AC -> WTP) */
typedef struct cw_wtp_event_resp {
    uint32_t result_code;                 /* Type 33 (0 = Success) */
} cw_wtp_event_resp_t;

int cw_wtp_event_req_put(cw_buf_t *buf, cw_wtp_event_req_t *req);
int cw_wtp_event_req_get(cw_buf_t *buf, cw_wtp_event_req_t *req);
int cw_wtp_event_resp_put(cw_buf_t *buf, cw_wtp_event_resp_t *resp);
int cw_wtp_event_resp_get(cw_buf_t *buf, cw_wtp_event_resp_t *resp);

#endif /* CAPWAP_WTP_EVENT_H */