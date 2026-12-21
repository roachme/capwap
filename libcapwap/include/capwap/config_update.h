#ifndef CAPWAP_CONFIG_UPDATE_H
#define CAPWAP_CONFIG_UPDATE_H

#include <stdint.h>
#include <stdbool.h>

#include "buf.h"
#include "msgelem.h"
#include "config_status_request.h" /* cw_radio_admin_state_t */

/* RFC 5415 Message Element IDs used by Configuration Update (7/8) not already
 * shared in msgelem.h. */
#define CW_MSG_ELEM_START_CFG   54  /* Start of a Configuration Update */
#define CW_MSG_ELEM_END_CFG     55  /* End of a Configuration Update */

/* 1. Configuration Update Request (MsgType = 7, AC -> WTP, RFC 5415 §5.5).
 *
 * The request may begin with a Start flag (element 54) and ends with an End
 * flag (element 55) to bracket a burst of reconfiguration. It always carries
 * at least one Radio Administrative State element for the radio(s) being
 * reconfigured, and an optional Result Code (used when the AC acknowledges a
 * prior failure). */
typedef struct cw_config_update_req {
    /* Control markers */
    bool has_start;                       /* Start (54) element present  */
    bool has_end;                         /* End (55) element present    */
    uint32_t result_code;                 /* Type 33 (0 = Success)       */

    /* WTP Name (Type 45), optional */
    char wtp_name[CW_MAX_STR_LEN];
    bool has_wtp_name;

    /* Radio Administrative State (Type 31), one per radio (mandatory) */
    uint8_t radio_count;
    cw_radio_admin_state_t radios[CW_MAX_RADIOS];
} cw_config_update_req_t;

/* 2. Configuration Update Response (MsgType = 8, WTP -> AC) */
typedef struct cw_config_update_resp {
    uint32_t result_code;                 /* Type 33 (0 = Success, else config failure) */
} cw_config_update_resp_t;

int cw_config_update_req_put(cw_buf_t *buf, cw_config_update_req_t *req);
int cw_config_update_req_get(cw_buf_t *buf, cw_config_update_req_t *req,
                             capwap_decode_result_t *dr);
int cw_config_update_resp_put(cw_buf_t *buf, cw_config_update_resp_t *resp);
int cw_config_update_resp_get(cw_buf_t *buf, cw_config_update_resp_t *resp);

#endif /* CAPWAP_CONFIG_UPDATE_H */