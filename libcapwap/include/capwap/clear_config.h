#ifndef CAPWAP_CLEAR_CONFIG_H
#define CAPWAP_CLEAR_CONFIG_H

#include <stdint.h>
#include <stdbool.h>

#include "buf.h"
#include "msgelem.h"
#include "config_status_request.h" /* cw_radio_admin_state_t */

/* 1. Clear Configuration Request (MsgType = 23, AC -> WTP, RFC 5415 §5.19).
 *
 * The AC asks the WTP to clear its configuration for the named radio(s). The
 * request carries a Radio Administrative State (Type 31) for each radio whose
 * configuration is to be reset, and may include a vendor-specific element. */
typedef struct cw_clear_config_req {
    uint8_t radio_count;
    cw_radio_admin_state_t radios[CW_MAX_RADIOS];
    bool has_vendor_specific;
} cw_clear_config_req_t;

/* 2. Clear Configuration Response (MsgType = 24, WTP -> AC) */
typedef struct cw_clear_config_resp {
    uint32_t result_code;                 /* Type 33 */
} cw_clear_config_resp_t;

int cw_clear_config_req_put(cw_buf_t *buf, cw_clear_config_req_t *req);
int cw_clear_config_req_get(cw_buf_t *buf, cw_clear_config_req_t *req);
int cw_clear_config_resp_put(cw_buf_t *buf, cw_clear_config_resp_t *resp);
int cw_clear_config_resp_get(cw_buf_t *buf, cw_clear_config_resp_t *resp);

#endif /* CAPWAP_CLEAR_CONFIG_H */