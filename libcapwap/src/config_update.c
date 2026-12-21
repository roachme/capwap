#include <string.h>

#include "config_update.h"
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

/* Pack Configuration Update Request (MsgType = 7, AC -> WTP). */
int cw_config_update_req_put(cw_buf_t *buf, cw_config_update_req_t *req)
{
    uint8_t i;

    if (!buf || !req)
        return -1;
    if (req->radio_count == 0 || req->radio_count > CW_MAX_RADIOS)
        return -1;

    /* 1. Optional Start of Config Update (Type 54) */
    if (req->has_start)
        if (cw_tlv_put8(buf, CW_MSG_ELEM_START_CFG, 0) < 0)
            return -1;

    /* 2. WTP Name (Type 45), optional */
    if (req->has_wtp_name)
        if (cw_tlv_puts(buf, CW_MSG_ELEM_WTP_NAME, req->wtp_name) < 0)
            return -1;

    /* 3. Radio Administrative State (Type 31, one per radio) */
    for (i = 0; i < req->radio_count; i++)
        if (radio_admin_state_put(buf, &req->radios[i]) < 0)
            return -1;

    /* 4. Result Code (Type 33), optional per RFC 5415 §5.5 */
    if (cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, req->result_code) < 0)
        return -1;

    /* 5. Optional End of Config Update (Type 55) */
    if (req->has_end)
        if (cw_tlv_put8(buf, CW_MSG_ELEM_END_CFG, 0) < 0)
            return -1;

    return 0;
}

int cw_config_update_req_get(cw_buf_t *buf, cw_config_update_req_t *req,
                             capwap_decode_result_t *dr)
{
    capwap_decode_result_t out = CAPWAP_DECODE_MALFORMED;

    if (!buf || !req)
        return -1;

    memset(req, 0, sizeof(*req));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0) {
            out = CAPWAP_DECODE_MALFORMED;
            goto done;
        }

        switch (type) {
        case CW_MSG_ELEM_START_CFG:
            /* Start (54) carries no payload (a zero-length flag element). */
            buf->offset += 4 + len;
            req->has_start = true;
            break;

        case CW_MSG_ELEM_END_CFG:
            buf->offset += 4 + len;
            req->has_end = true;
            break;

        case CW_MSG_ELEM_WTP_NAME:
            if (cw_tlv_gets(buf, &type, req->wtp_name, sizeof(req->wtp_name)) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            req->has_wtp_name = true;
            break;

        case CW_MSG_ELEM_RADIO_ADMIN_STATE:
            if (len != 2 || req->radio_count >= CW_MAX_RADIOS) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            buf->offset += 4;
            cw_buf_get8(buf, &req->radios[req->radio_count].radio_id);
            cw_buf_get8(buf, &req->radios[req->radio_count].admin_state);
            req->radio_count++;
            break;

        case CW_MSG_ELEM_RESULT_CODE:
            if (cw_tlv_get32(buf, &type, &req->result_code) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            break;

        default:
            /* Skip other vendor/optional config elements (e.g. IEEE 802.11
             * WLAN config). An unrecognized element is a Result 21 condition,
             * but continue scanning to still detect malformed elements. */
            out = CAPWAP_DECODE_UNKNOWN;
            buf->offset += 4 + len;
            break;
        }
    }

    /* At least one Radio Administrative State is mandatory. */
    if (req->radio_count == 0) {
        out = CAPWAP_DECODE_MISSING;
        goto done;
    }

    if (out != CAPWAP_DECODE_UNKNOWN)
        out = CAPWAP_DECODE_OK;

done:
    if (dr)
        *dr = out;
    return (out == CAPWAP_DECODE_OK) ? 0 : -1;
}

/* Pack Configuration Update Response (MsgType = 8, WTP -> AC). */
int cw_config_update_resp_put(cw_buf_t *buf, cw_config_update_resp_t *resp)
{
    if (!buf || !resp)
        return -1;

    return cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, resp->result_code);
}

int cw_config_update_resp_get(cw_buf_t *buf, cw_config_update_resp_t *resp)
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