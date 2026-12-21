#ifndef CAPWAP_RESET_H
#define CAPWAP_RESET_H

#include <stdint.h>
#include <stdbool.h>

#include "buf.h"
#include "msgelem.h"
#include "config_status_request.h" /* cw_radio_admin_state_t */

/* 1. Reset Request (MsgType = 17, WTP -> AC, RFC 5415 §5.15).
 *
 * A WTP asks the AC to allow it to reboot. The mandatory element is a Radio
 * Administrative State (Type 31) per radio; a vendor-specific element (Type 37)
 * may accompany it. */
typedef struct cw_reset_req {
    uint8_t radio_count;
    cw_radio_admin_state_t radios[CW_MAX_RADIOS];
} cw_reset_req_t;

/* 2. Reset Response (MsgType = 18, AC -> WTP) */
typedef struct cw_reset_resp {
    uint32_t result_code;                 /* Type 33 (0 = Success, else reset failure) */
} cw_reset_resp_t;

int cw_reset_req_put(cw_buf_t *buf, cw_reset_req_t *req);
int cw_reset_req_get(cw_buf_t *buf, cw_reset_req_t *req);
int cw_reset_resp_put(cw_buf_t *buf, cw_reset_resp_t *resp);
int cw_reset_resp_get(cw_buf_t *buf, cw_reset_resp_t *resp);

#endif /* CAPWAP_RESET_H */