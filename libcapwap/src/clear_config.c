#include <string.h>

#include "clear_config.h"
#include "buf.h"
#include "tlv.h"
#include "capwap.h"

static int radio_admin_state_put(cw_buf_t *buf, const cw_radio_admin_state_t *st)
{
    uint8_t tmp[4];
    cw_buf_t sub;
    cw_buf_init(&sub, tmp, sizeof(tmp));

    if (cw_buf_put8(&sub, st->radio_id) < 0)
        return -1;
    if (cw_buf_put8(&sub, st->admin_state) < 0)
        return -1;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_RADIO_ADMIN_STATE,
                            (uint16_t)sub.offset, sub.data);
}

/* Pack Clear Configuration Request (MsgType = 23, AC -> WTP). */
int cw_clear_config_req_put(cw_buf_t *buf, cw_clear_config_req_t *req)
{
    uint8_t i;

    if (!buf || !req)
        return -1;
    if (req->radio_count == 0 || req->radio_count > CW_MAX_RADIOS)
        return -1;

    /* Radio Administrative State (Type 31), one per radio to clear. */
    for (i = 0; i < req->radio_count; i++)
        if (radio_admin_state_put(buf, &req->radios[i]) < 0)
            return -1;

    return 0;
}

int cw_clear_config_req_get(cw_buf_t *buf, cw_clear_config_req_t *req)
{
    if (!buf || !req)
        return -1;

    memset(req, 0, sizeof(*req));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_MSG_ELEM_RADIO_ADMIN_STATE:
            if (len != 2 || req->radio_count >= CW_MAX_RADIOS)
                return -1;
            buf->offset += 4;
            cw_buf_get8(buf, &req->radios[req->radio_count].radio_id);
            cw_buf_get8(buf, &req->radios[req->radio_count].admin_state);
            req->radio_count++;
            break;

        case CW_MSG_ELEM_VENDOR_SPECIFIC:
            buf->offset += 4 + len;
            req->has_vendor_specific = true;
            break;

        default:
            buf->offset += 4 + len;
            break;
        }
    }

    return (req->radio_count == 0) ? -1 : 0;
}

/* Pack Clear Configuration Response (MsgType = 24, WTP -> AC). */
int cw_clear_config_resp_put(cw_buf_t *buf, cw_clear_config_resp_t *resp)
{
    if (!buf || !resp)
        return -1;

    return cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, resp->result_code);
}

int cw_clear_config_resp_get(cw_buf_t *buf, cw_clear_config_resp_t *resp)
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
            buf->offset += 4 + len;
            break;
        }
    }

    return has_result_code ? 0 : -1;
}