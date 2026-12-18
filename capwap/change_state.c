#include "change_state.h"
#include "buf.h"
#include "tlv.h"
#include "capwap.h"

#include <string.h>

static int radio_oper_state_put(cw_buf_t *buf, cw_radio_oper_state_t *st)
{
    uint8_t tmp[4];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));
    if (cw_buf_put8(&sub, st->radio_id) < 0)
        return -1;
    if (cw_buf_put8(&sub, st->state) < 0)
        return -1;
    if (cw_buf_put8(&sub, st->cause) < 0)
        return -1;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_RADIO_OPERATIONAL_STATE,
                            (uint16_t)sub.offset, sub.data);
}

/* Pack Change State Event Request (MsgType = 11) */
int cw_change_state_event_req_put(cw_buf_t *buf, cw_change_state_event_req_t *req)
{
    if (!buf || !req || req->radio_count == 0 || req->radio_count > CW_MAX_RADIOS)
        return -1;

    /* 1. Radio Operational State (Type 32, 3 bytes per radio) */
    for (uint8_t i = 0; i < req->radio_count; i++) {
        if (radio_oper_state_put(buf, &req->radios[i]) < 0)
            return -1;
    }

    /* 2. Result Code (Type 33, 4 bytes) */
    if (cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, req->result_code) < 0)
        return -1;

    return 0;
}

int cw_change_state_event_req_get(cw_buf_t *buf, cw_change_state_event_req_t *req)
{
    bool has_result_code = false;

    if (!buf || !req)
        return -1;

    memset(req, 0, sizeof(*req));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_MSG_ELEM_RADIO_OPERATIONAL_STATE:
            if (len != 3 || req->radio_count >= CW_MAX_RADIOS)
                return -1;
            buf->offset += 4;
            cw_buf_get8(buf, &req->radios[req->radio_count].radio_id);
            cw_buf_get8(buf, &req->radios[req->radio_count].state);
            cw_buf_get8(buf, &req->radios[req->radio_count].cause);
            req->radio_count++;
            break;

        case CW_MSG_ELEM_RESULT_CODE:
            if (cw_tlv_get32(buf, &type, &req->result_code) < 0)
                return -1;
            has_result_code = true;
            break;

        default:
            buf->offset += 4 + len;
            break;
        }
    }

    if (!has_result_code || req->radio_count == 0)
        return -1;

    return 0;
}

/* Pack Change State Event Response (MsgType = 12) */
int cw_change_state_event_resp_put(cw_buf_t *buf, cw_change_state_event_resp_t *resp)
{
    if (!buf || !resp)
        return -1;

    /* 1. Result Code (Type 33, 4 bytes) */
    return cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, resp->result_code);
}

int cw_change_state_event_resp_get(cw_buf_t *buf, cw_change_state_event_resp_t *resp)
{
    bool has_result_code = false;

    if (!buf || !resp)
        return -1;

    memset(resp, 0, sizeof(*resp));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_MSG_ELEM_RESULT_CODE:
            if (cw_tlv_get32(buf, &type, &resp->result_code) < 0)
                return -1;
            has_result_code = true;
            break;

        default:
            /* Skip optional vendor-specific elements */
            buf->offset += 4 + len;
            break;
        }
    }

    return has_result_code ? 0 : -1;
}
