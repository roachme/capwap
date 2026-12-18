#include <string.h>

#include "buf.h"
#include "tlv.h"
#include "base.h"
#include "capwap.h"
#include "config_status_request.h"
#include "config_status_response.h"

#include "base.h"
#include "buf.h"
#include "tlv.h"
#include "config_status_response.h"

static int capwap_timers_put(cw_buf_t *buf, uint8_t discovery_interval, uint8_t echo_interval)
{
    uint8_t tmp[4];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));
    if (cw_buf_put8(&sub, discovery_interval) < 0)
        return -1;
    if (cw_buf_put8(&sub, echo_interval) < 0)
        return -1;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_CAPWAP_TIMERS, (uint16_t)sub.offset, sub.data);
}

static int decrypt_err_period_put(cw_buf_t *buf, const cw_decrypt_err_period_t *dp)
{
    uint8_t tmp[4];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));
    if (cw_buf_put8(&sub, dp->radio_id) < 0)
        return -1;
    if (cw_buf_put16(&sub, dp->report_interval) < 0)
        return -1;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_DECRYPT_ERR_REPORT_PERIOD,
                            (uint16_t)sub.offset, sub.data);
}

static int ac_ipv4_list_put(cw_buf_t *buf, const uint32_t *ips, uint8_t count)
{
    uint8_t tmp[CW_MAX_AC_LIST * 4];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));
    for (uint8_t i = 0; i < count; i++) {
        if (cw_buf_put32(&sub, ips[i]) < 0)
            return -1;
    }

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_AC_IPV4_LIST, (uint16_t)sub.offset, sub.data);
}

int cw_config_status_resp_put(cw_buf_t *buf, cw_config_status_resp_t *resp)
{
    if (!buf || !resp)
        return -1;

    if (resp->radio_count == 0 || resp->radio_count > CW_MAX_RADIOS)
        return -1;

    /* 1. CAPWAP Timers (Type 12: Discovery Interval + Echo Interval) */
    if (capwap_timers_put(buf, resp->discovery_interval, resp->echo_interval) < 0)
        return -1;

    /* 2. Decryption Error Report Period (Type 16, one per radio) */
    for (uint8_t i = 0; i < resp->radio_count; i++) {
        if (decrypt_err_period_put(buf, &resp->decrypt_periods[i]) < 0)
            return -1;
    }

    /* 3. Idle Timeout (Type 23, 4 bytes) */
    if (cw_tlv_put32(buf, CW_MSG_ELEM_IDLE_TIMEOUT, resp->idle_timeout) < 0)
        return -1;

    /* 4. WTP Fallback (Type 40, 1 byte) */
    if (cw_tlv_put8(buf, CW_MSG_ELEM_WTP_FALLBACK, resp->wtp_fallback) < 0)
        return -1;

    /* 5. AC IPv4 List (Type 2, 4 bytes per backup AC IP) */
    if (resp->ac_ipv4_count > 0) {
        if (resp->ac_ipv4_count > CW_MAX_AC_LIST)
            return -1;
        if (ac_ipv4_list_put(buf, resp->ac_ipv4_list, resp->ac_ipv4_count) < 0)
            return -1;
    }

    return 0;
}

int cw_config_status_resp_get(cw_buf_t *buf, cw_config_status_resp_t *resp)
{
    bool has_timers = false;
    bool has_idle_timeout = false;
    bool has_wtp_fallback = false;

    if (!buf || !resp)
        return -1;

    memset(resp, 0, sizeof(*resp));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_MSG_ELEM_CAPWAP_TIMERS:
            if (len != 2)
                return -1;
            buf->offset += 4;
            cw_buf_get8(buf, &resp->discovery_interval);
            cw_buf_get8(buf, &resp->echo_interval);
            has_timers = true;
            break;

        case CW_MSG_ELEM_DECRYPT_ERR_REPORT_PERIOD:
            if (len != 3 || resp->radio_count >= CW_MAX_RADIOS)
                return -1;
            buf->offset += 4;
            cw_buf_get8(buf, &resp->decrypt_periods[resp->radio_count].radio_id);
            cw_buf_get16(buf, &resp->decrypt_periods[resp->radio_count].report_interval);
            resp->radio_count++;
            break;

        case CW_MSG_ELEM_IDLE_TIMEOUT:
            if (cw_tlv_get32(buf, &type, &resp->idle_timeout) < 0)
                return -1;
            has_idle_timeout = true;
            break;

        case CW_MSG_ELEM_WTP_FALLBACK:
            if (cw_tlv_get8(buf, &type, &resp->wtp_fallback) < 0)
                return -1;
            has_wtp_fallback = true;
            break;

        case CW_MSG_ELEM_AC_IPV4_LIST: {
            if (len == 0 || (len % 4) != 0)
                return -1;
            uint8_t count = (uint8_t)(len / 4);
            if (count > CW_MAX_AC_LIST)
                return -1;
            buf->offset += 4;
            for (uint8_t i = 0; i < count; i++) {
                cw_buf_get32(buf, &resp->ac_ipv4_list[i]);
            }
            resp->ac_ipv4_count = count;
            break;
        }

        default:
            /* Skip optional elements (e.g., Static IP, Vendor Specific) */
            buf->offset += 4 + len;
            break;
        }
    }

    if (!has_timers || !has_idle_timeout || !has_wtp_fallback || resp->radio_count == 0)
        return -1;

    return 0;
}
