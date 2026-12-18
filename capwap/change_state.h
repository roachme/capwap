#ifndef CAPWAP_CHANGE_STATE_H
#define CAPWAP_CHANGE_STATE_H

#include <stdint.h>
#include <stdbool.h>
#include "buf.h"

#define CW_CTRL_MSG_CHANGE_STATE_EVENT_REQ  11
#define CW_CTRL_MSG_CHANGE_STATE_EVENT_RES 12

/* Mandatory Message Element Type IDs (RFC 5415 Section 8.5 & 8.6) */
#define CW_MSG_ELEM_RADIO_OPERATIONAL_STATE     32
#define CW_MSG_ELEM_RESULT_CODE                 33

/* Radio Operational State Values (RFC 5415 Section 4.6.35) */
enum {
    CW_RADIO_OPER_STATE_ENABLED  = 1,
    CW_RADIO_OPER_STATE_DISABLED = 2,
};

/* Radio Operational Cause Values (RFC 5415 Section 4.6.35) */
enum {
    CW_RADIO_CAUSE_NORMAL           = 0,
    CW_RADIO_CAUSE_RADIO_FAILURE    = 1,
    CW_RADIO_CAUSE_SOFTWARE_FAILURE = 2,
    CW_RADIO_CAUSE_ADMIN_SET        = 3,
};

#define CW_MAX_RADIOS                           31

/* Radio Operational State (Type 32, 3 bytes per radio) */
typedef struct cw_radio_oper_state {
    uint8_t radio_id;   /* 1..31 */
    uint8_t state;      /* 1 = Enabled, 2 = Disabled */
    uint8_t cause;      /* 0 = Normal, 1 = Radio Failure, 2 = SW Failure, 3 = Admin Set */
} cw_radio_oper_state_t;

/* 1. Change State Event Request (MsgType = 11, WTP -> AC) */
typedef struct cw_change_state_event_req {
    uint32_t              result_code;                  /* Type 33 (0 = Success) */
    uint8_t               radio_count;
    cw_radio_oper_state_t radios[CW_MAX_RADIOS];        /* Type 32 (one per radio) */
} cw_change_state_event_req_t;

/* 2. Change State Event Response (MsgType = 12, AC -> WTP) */
typedef struct cw_change_state_event_resp {
    uint32_t              result_code;                  /* Type 33 (0 = Success) */
} cw_change_state_event_resp_t;

int cw_change_state_event_req_put(cw_buf_t *buf, cw_change_state_event_req_t *req);
int cw_change_state_event_req_get(cw_buf_t *buf, cw_change_state_event_req_t *req);
int cw_change_state_event_resp_put(cw_buf_t *buf, cw_change_state_event_resp_t *resp);
int cw_change_state_event_resp_get(cw_buf_t *buf, cw_change_state_event_resp_t *resp);

#endif /* CW_CHANGE_STATE_H */
