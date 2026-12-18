#include "buf.h"
#include "tlv.h"
#include "packet.h"
#include "config_status_request.h"
#include "capwap.h"

static int radio_admin_state_put(cw_buf_t *buf, const cw_radio_admin_state_t *st)
{
    uint8_t tmp[4];
    cw_buf_t sub;
    cw_buf_init(&sub, tmp, sizeof(tmp));

    cw_buf_put8(&sub, st->radio_id);
    cw_buf_put8(&sub, st->admin_state);
    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_RADIO_ADMIN_STATE, (uint16_t)sub.offset, sub.data);
}

static int reboot_stats_put(cw_buf_t *buf, const cw_wtp_reboot_stats_t *rs)
{
    uint8_t tmp[16];
    cw_buf_t sub;
    cw_buf_init(&sub, tmp, sizeof(tmp));

    cw_buf_put16(&sub, rs->reboot_count);
    cw_buf_put16(&sub, rs->ac_initiated_count);
    cw_buf_put16(&sub, rs->link_failure_count);
    cw_buf_put16(&sub, rs->sw_failure_count);
    cw_buf_put16(&sub, rs->hw_failure_count);
    cw_buf_put16(&sub, rs->other_failure_count);
    cw_buf_put16(&sub, rs->unknown_failure_count);
    cw_buf_put8(&sub, rs->last_failure_type);

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_WTP_REBOOT_STATISTICS,
                            (uint16_t)sub.offset, sub.data);
}

static int radio_info_put(cw_buf_t *buf, uint8_t radio_id, uint32_t radio_type)
{
    uint8_t tmp[8];
    cw_buf_t sub;
    cw_buf_init(&sub, tmp, sizeof(tmp));

    cw_buf_put8(&sub, radio_id);
    cw_buf_put32(&sub, radio_type);
    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_IEEE80211_WTP_RADIO_INFO,
                            (uint16_t)sub.offset, sub.data);
}

/* Pack Configuration Status Request (MsgType = 5) */
int cw_config_status_req_put(cw_buf_t *buf, cw_config_status_req_t *req)
{
    if (!buf || !req || req->radio_count == 0 || req->radio_count > CW_MAX_RADIOS)
        return -1;

    if (cw_tlv_puts(buf, CW_MSG_ELEM_AC_NAME, req->ac_name) < 0)
        return -1;

    for (uint8_t i = 0; i < req->radio_count; i++) {
        if (radio_admin_state_put(buf, &req->admin_states[i]) < 0)
            return -1;
    }

    if (cw_tlv_put16(buf, CW_MSG_ELEM_STATISTICS_TIMER, req->statistics_timer) < 0)
        return -1;

    if (reboot_stats_put(buf, &req->reboot_stats) < 0)
        return -1;

    for (uint8_t i = 0; i < req->radio_count; i++) {
        if (radio_info_put(buf, req->radios[i].radio_id, req->radios[i].radio_type) < 0)
            return -1;
    }

    return 0;
}

int cw_config_status_req_get(cw_buf_t *buf, cw_config_status_req_t *req,
                             capwap_decode_result_t *dr)
{
    bool has_ac_name = false;
    bool has_stats_timer = false;
    bool has_reboot_stats = false;
    uint8_t admin_count = 0;

    if (!buf || !req)
        return -1;

    memset(req, 0, sizeof(*req));

    capwap_decode_result_t out = CAPWAP_DECODE_MALFORMED;

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0) {
            out = CAPWAP_DECODE_MALFORMED;
            goto done;
        }

        switch (type) {
        case CW_MSG_ELEM_AC_NAME:
            if (cw_tlv_gets(buf, &type, req->ac_name, sizeof(req->ac_name)) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            has_ac_name = true;
            break;

        case CW_MSG_ELEM_RADIO_ADMIN_STATE:
            if (len != 2 || admin_count >= CW_MAX_RADIOS) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            buf->offset += 4;
            cw_buf_get8(buf, &req->admin_states[admin_count].radio_id);
            cw_buf_get8(buf, &req->admin_states[admin_count].admin_state);
            admin_count++;
            break;

        case CW_MSG_ELEM_STATISTICS_TIMER:
            if (cw_tlv_get16(buf, &type, &req->statistics_timer) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            has_stats_timer = true;
            break;

        case CW_MSG_ELEM_WTP_REBOOT_STATISTICS:
            if (len != 15) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            buf->offset += 4;
            cw_buf_get16(buf, &req->reboot_stats.reboot_count);
            cw_buf_get16(buf, &req->reboot_stats.ac_initiated_count);
            cw_buf_get16(buf, &req->reboot_stats.link_failure_count);
            cw_buf_get16(buf, &req->reboot_stats.sw_failure_count);
            cw_buf_get16(buf, &req->reboot_stats.hw_failure_count);
            cw_buf_get16(buf, &req->reboot_stats.other_failure_count);
            cw_buf_get16(buf, &req->reboot_stats.unknown_failure_count);
            cw_buf_get8(buf, &req->reboot_stats.last_failure_type);
            has_reboot_stats = true;
            break;

        case CW_MSG_ELEM_IEEE80211_WTP_RADIO_INFO:
            if (len != 5 || req->radio_count >= CW_MAX_RADIOS) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            buf->offset += 4;
            cw_buf_get8(buf, &req->radios[req->radio_count].radio_id);
            cw_buf_get32(buf, &req->radios[req->radio_count].radio_type);
            req->radio_count++;
            break;

        default:
            out = CAPWAP_DECODE_UNKNOWN;
            buf->offset += 4 + len;
            break;
        }
    }

    if (!has_ac_name || !has_stats_timer || !has_reboot_stats ||
        admin_count == 0 || req->radio_count == 0) {
        out = CAPWAP_DECODE_MISSING;
        goto done;
    }

    /* An unrecognized element (§4.5.1.5: Result 21) outranks a fully decodable
     * request, so only mark OK when no unknown element was seen. */
    if (out != CAPWAP_DECODE_UNKNOWN)
        out = CAPWAP_DECODE_OK;

done:
    if (dr)
        *dr = out;
    return (out == CAPWAP_DECODE_OK) ? 0 : -1;
}
