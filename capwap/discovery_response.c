#include <string.h>

#include "buf.h"
#include "packet.h"
#include "capwap.h"
#include "discovery_response.h"

static int ac_name_put(cw_buf_t *buf, char *name)
{
    return cw_tlv_puts(buf, CW_MSG_ELEM_AC_NAME, name);
}

static int wtp_radio_info_put(cw_buf_t *buf, uint8_t radio_id, uint32_t radio_type)
{
    uint8_t tmpholder[8];
    cw_buf_t tmpbuf;

    cw_buf_init(&tmpbuf, tmpholder, sizeof(tmpholder));

    if (cw_buf_put8(&tmpbuf, radio_id) < 0)
        return -1;
    if (cw_buf_put32(&tmpbuf, radio_type) < 0)
        return -1;

    // Wrap all into outer TLV
    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_IEEE80211_WTP_RADIO_INFO, tmpbuf.offset, tmpbuf.data);
}

int cw_discovery_response_put(cw_buf_t *buf, uint16_t active_wtps, uint16_t max_wtps)
{
    char *ac_name = "CAPWAP-AC-01";
    uint32_t vendor_id = 23; /* IANA Enterprise ID */

    cw_ac_descriptor_t desc = {
        .stations     = 0,
        .limit        = CW_AC_MAX_STATIONS,
        .active_wtps  = active_wtps,
        .max_wtps     = max_wtps,
        .security     = CW_AC_SEC_PSK,
        .rmac_field   = CW_AC_RMAC_SUPPORTED,
        .reserved1    = 0,
        .dtls_policy  = CW_AC_DTLS_CLEAR_DATA_ENABLED,
        .hw_version   = { .vendor_id = vendor_id, .type = CW_AC_INFO_HARDWARE_VER,
                          .value = "AC-HW-1.0" },
        .sw_version   = { .vendor_id = vendor_id, .type = CW_AC_INFO_SOFTWARE_VER,
                          .value = "AC-SW-2.0" },
    };

    if (ac_descriptor_put(buf, &desc) < 0)
        return -1;
    if (ac_name_put(buf, ac_name) < 0)
        return -1;
    /* IEEE 802.11 WTP Radio Information (Type 1048, Radio ID 1, 802.11g/n = 0x0C)*/
    if (wtp_radio_info_put(buf, 1, 0x04 | 0x08) < 0)
        return -1;
    return 0;
}

int cw_discovery_response_get(cw_buf_t *buf, cw_discovery_resp_t *resp)
{
    if (!buf || !resp)
        return -1;

    memset(resp, 0, sizeof(*resp));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_MSG_ELEM_AC_DESCRIPTOR: {
            buf->offset += 4;
            cw_buf_t sub;
            cw_buf_init(&sub, buf->data + buf->offset, len);
            if (ac_descriptor_get(&sub, &resp->ac_descriptor) < 0)
                return -1;
            buf->offset += len;
            resp->has_ac_descriptor = true;
            break;
        }

        case CW_MSG_ELEM_AC_NAME:
            if (cw_tlv_gets(buf, &type, resp->ac_name, sizeof(resp->ac_name)) < 0)
                return -1;
            resp->has_ac_name = true;
            break;

        case CW_MSG_ELEM_IEEE80211_WTP_RADIO_INFO:
            if (len != 5 || resp->radio_count >= CW_MAX_RADIOS)
                return -1;
            buf->offset += 4;
            cw_buf_get8(buf, &resp->radios[resp->radio_count].radio_id);
            cw_buf_get32(buf, &resp->radios[resp->radio_count].radio_type);
            resp->radio_count++;
            break;

        default:
            /* Skip optional elements (e.g., AC IPv4/IPv6 List, CAPWAP Control IPv4 Addr) */
            buf->offset += 4 + len;
            break;
        }
    }

    if (!resp->has_ac_descriptor || !resp->has_ac_name || resp->radio_count == 0)
        return -1;

    return 0;
}
