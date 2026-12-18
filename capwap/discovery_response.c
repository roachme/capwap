#include <string.h>

#include "buf.h"
#include "tlv.h"
#include "packet.h"
#include "capwap.h"
#include "discovery_response.h"
#include "join_response.h"

static int ac_info_subelem_put(cw_buf_t *buf, uint32_t vendor_id, uint16_t type, char *ver)
{
    if (cw_buf_put32(buf, vendor_id) < 0)
        return -1;
    return cw_tlv_puts(buf, type, ver);
}


static int ac_descriptor_put(cw_buf_t *buf, uint32_t vendor_id,
                            char *hw_ver, char *sw_ver)
{
    uint8_t tmpholder[256] = {0};
    cw_buf_t tmpbuf;

    cw_buf_init(&tmpbuf, tmpholder, sizeof(tmpholder));

    /* 1. Fixed 12-byte AC descriptor header */
    if (cw_buf_put16(&tmpbuf, 0)) // Stations: 0 active
        return -1;
    if (cw_buf_put16(&tmpbuf, 100)) // Max stations: 100
        return -1;
    if (cw_buf_put16(&tmpbuf, 0)) // Active WTP: 0
        return -1;
    if (cw_buf_put16(&tmpbuf, 32)) // Max WTP: 32
        return -1;

    if (cw_buf_put8(&tmpbuf, CW_AC_SEC_PSK))  // Security: PSK
        return -1;
    if (cw_buf_put8(&tmpbuf, CW_AC_RMAC_SUPPORTED))
        return -1;
    if (cw_buf_put8(&tmpbuf, 0))  // Reserved: 0
        return -1;
    if (cw_buf_put8(&tmpbuf, CW_AC_DTLS_CLEAR_DATA_ENABLED))  // DTLS: control plane is enabled, data plane is disabled
        return -1;

    /* 2. Mandotory AC Information Sub-Elements */
    if (ac_info_subelem_put(&tmpbuf, vendor_id, CW_AC_INFO_HARDWARE_VER, hw_ver))  // HARDWARE VERSION
        return -1;
    if (ac_info_subelem_put(&tmpbuf, vendor_id, CW_AC_INFO_SOFTWARE_VER, hw_ver))  // SOFTWARE VERSION
        return -1;

    /* 3. Wrap entire payload into outer AC Descriptor TLV (type 1)*/
    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_AC_DESCRIPTOR, tmpbuf.offset, tmpbuf.data);
}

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

int cw_discovery_response_put(cw_buf_t *buf)
{
    char *ac_name = "CAPWAP-AC-01";
    char *hw_ver = "AC-HW-1.0";
    char *sw_ver = "AC-SW-2.0";
    uint32_t vendor_id = 23; /* IANA Enterprise ID */

    if (ac_descriptor_put(buf, vendor_id, hw_ver, sw_ver) < 0)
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
