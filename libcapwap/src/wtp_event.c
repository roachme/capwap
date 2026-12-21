#include <string.h>

#include "wtp_event.h"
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

/* Pack WTP Event Request (MsgType = 9, WTP -> AC). */
int cw_wtp_event_req_put(cw_buf_t *buf, cw_wtp_event_req_t *req)
{
    uint8_t i;

    if (!buf || !req)
        return -1;
    if (req->radio_count == 0 || req->radio_count > CW_MAX_RADIOS)
        return -1;

    /* 1. WTP Name (Type 45, mandatory) */
    if (cw_tlv_puts(buf, CW_MSG_ELEM_WTP_NAME, req->wtp_name) < 0)
        return -1;

    /* 2. WTP Frame Tunnel Mode (Type 41, mandatory) */
    if (cw_tlv_put8(buf, CW_MSG_ELEM_WTP_FRAME_TUNNEL_MODE, req->frame_tunnel_mode) < 0)
        return -1;

    /* 3. WTP MAC Type (Type 44, mandatory) */
    if (cw_tlv_put8(buf, CW_MSG_ELEM_WTP_MAC_TYPE, req->mac_type) < 0)
        return -1;

    /* 4. Radio Administrative State (Type 31, one per radio) */
    for (i = 0; i < req->radio_count; i++)
        if (radio_admin_state_put(buf, &req->radios[i]) < 0)
            return -1;

    /* 5. Optional Decryption Error Report (Type 15, 9 bytes fixed) */
    if (req->has_decrypt_err_report) {
        uint8_t tmp[9];
        cw_buf_t sub;
        cw_buf_init(&sub, tmp, sizeof(tmp));
        if (cw_buf_put8(&sub, req->decrypt_err_report.radio_id) < 0)
            return -1;
        if (cw_buf_put16(&sub, req->decrypt_err_report.key_index) < 0)
            return -1;
        if (cw_buf_put32(&sub, req->decrypt_err_report.count) < 0)
            return -1;
        if (cw_buf_put16(&sub, req->decrypt_err_report.rate) < 0)
            return -1;
        if (cw_tlv_put_bytes(buf, CW_MSG_ELEM_DECRYPT_ERR_REPORT,
                             (uint16_t)sub.offset, sub.data) < 0)
            return -1;
    }

    /* 6. Optional IEEE 802.11 Radio Fail Alarm (Type 1047, 2 bytes). */
    if (req->has_radio_fail_alarm) {
        uint8_t tmp[2];
        cw_buf_t sub;
        cw_buf_init(&sub, tmp, sizeof(tmp));
        if (cw_buf_put8(&sub, req->radio_fail_alarm.radio_id) < 0)
            return -1;
        if (cw_buf_put8(&sub, req->radio_fail_alarm.type) < 0)
            return -1;
        if (cw_tlv_put_bytes(buf, CW_MSG_ELEM_IEEE80211_WTP_RADIO_FAIL_ALARM,
                             (uint16_t)sub.offset, sub.data) < 0)
            return -1;
    }

    return 0;
}

int cw_wtp_event_req_get(cw_buf_t *buf, cw_wtp_event_req_t *req)
{
    bool has_name = false, has_tunnel_mode = false, has_mac_type = false;

    if (!buf || !req)
        return -1;

    memset(req, 0, sizeof(*req));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_MSG_ELEM_WTP_NAME:
            if (cw_tlv_gets(buf, &type, req->wtp_name, sizeof(req->wtp_name)) < 0)
                return -1;
            has_name = true;
            break;

        case CW_MSG_ELEM_WTP_FRAME_TUNNEL_MODE:
            if (cw_tlv_get8(buf, &type, &req->frame_tunnel_mode) < 0)
                return -1;
            has_tunnel_mode = true;
            break;

        case CW_MSG_ELEM_WTP_MAC_TYPE:
            if (cw_tlv_get8(buf, &type, &req->mac_type) < 0)
                return -1;
            has_mac_type = true;
            break;

        case CW_MSG_ELEM_RADIO_ADMIN_STATE:
            if (len != 2 || req->radio_count >= CW_MAX_RADIOS)
                return -1;
            buf->offset += 4;
            cw_buf_get8(buf, &req->radios[req->radio_count].radio_id);
            cw_buf_get8(buf, &req->radios[req->radio_count].admin_state);
            req->radio_count++;
            break;

        case CW_MSG_ELEM_DECRYPT_ERR_REPORT:
            if (len != 9)
                return -1;
            buf->offset += 4;
            cw_buf_get8(buf, &req->decrypt_err_report.radio_id);
            cw_buf_get16(buf, &req->decrypt_err_report.key_index);
            cw_buf_get32(buf, &req->decrypt_err_report.count);
            cw_buf_get16(buf, &req->decrypt_err_report.rate);
            req->has_decrypt_err_report = true;
            break;

        case CW_MSG_ELEM_IEEE80211_WTP_RADIO_FAIL_ALARM:
            if (len != 2)
                return -1;
            buf->offset += 4;
            cw_buf_get8(buf, &req->radio_fail_alarm.radio_id);
            cw_buf_get8(buf, &req->radio_fail_alarm.type);
            req->has_radio_fail_alarm = true;
            break;

        default:
            /* Skip event-specific elements (IEEE 802.11 event payload, etc.). */
            buf->offset += 4 + len;
            break;
        }
    }

    if (!has_name || !has_tunnel_mode || !has_mac_type || req->radio_count == 0)
        return -1;

    return 0;
}

/* Pack WTP Event Response (MsgType = 10, AC -> WTP). */
int cw_wtp_event_resp_put(cw_buf_t *buf, cw_wtp_event_resp_t *resp)
{
    if (!buf || !resp)
        return -1;

    return cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, resp->result_code);
}

int cw_wtp_event_resp_get(cw_buf_t *buf, cw_wtp_event_resp_t *resp)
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