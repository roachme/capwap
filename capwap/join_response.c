#include <string.h>
#include "base.h"
#include "tlv.h"
#include "buf.h"
#include "capwap.h"
#include "join_request.h"
#include "join_response.h"

/* FIXME:roachme: File capwap/discovery_response.c has this function as well.  */
static int ac_info_subelem_put(cw_buf_t *buf, cw_ac_info_subelem_t *sub, uint16_t default_type)
{
    uint16_t type = (sub->type != 0) ? sub->type : default_type;

    if (cw_buf_put32(buf, sub->vendor_id) < 0)
        return -1;
    return cw_tlv_puts(buf, type, sub->value);
}

/* FIXME:roachme: File capwap/discovery_response.c has this function as well.  */
static int ac_descriptor_put(cw_buf_t *buf, cw_ac_descriptor_t *desc)
{
    uint8_t tmp[256];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));

    /* 1. Fixed 12-byte AC Descriptor Header */
    if (cw_buf_put16(&sub, desc->stations) < 0)
        return -1;
    if (cw_buf_put16(&sub, desc->limit) < 0)
        return -1;
    if (cw_buf_put16(&sub, desc->active_wtps) < 0)
        return -1;
    if (cw_buf_put16(&sub, desc->max_wtps) < 0)
        return -1;
    if (cw_buf_put8(&sub, desc->security) < 0)
        return -1;
    if (cw_buf_put8(&sub, desc->rmac_field) < 0)
        return -1;
    if (cw_buf_put8(&sub, desc->reserved1) < 0)
        return -1;
    if (cw_buf_put8(&sub, desc->dtls_policy) < 0)
        return -1;

    /* 2. Mandatory Sub-Elements: Hardware (Type 4) & Software (Type 5) Versions */
    if (ac_info_subelem_put(&sub, &desc->hw_version, CW_AC_INFO_HARDWARE_VER) < 0)
        return -1;
    if (ac_info_subelem_put(&sub, &desc->sw_version, CW_AC_INFO_SOFTWARE_VER) < 0)
        return -1;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_AC_DESCRIPTOR, (uint16_t)sub.offset, sub.data);
}

int ac_descriptor_get(cw_buf_t *sub, cw_ac_descriptor_t *desc)
{
    if (cw_buf_remaining(sub) < 12)
        return -1;

    cw_buf_get16(sub, &desc->stations);
    cw_buf_get16(sub, &desc->limit);
    cw_buf_get16(sub, &desc->active_wtps);
    cw_buf_get16(sub, &desc->max_wtps);
    cw_buf_get8(sub, &desc->security);
    cw_buf_get8(sub, &desc->rmac_field);
    cw_buf_get8(sub, &desc->reserved1);
    cw_buf_get8(sub, &desc->dtls_policy);

    /* Parse AC Information sub-elements (4B Vendor ID + 2B Type + 2B Len + Value) */
    while (cw_buf_remaining(sub) >= 8) {
        uint32_t vendor_id;
        uint16_t sub_type, sub_len;

        cw_buf_get32(sub, &vendor_id);
        cw_buf_get16(sub, &sub_type);
        cw_buf_get16(sub, &sub_len);

        if (cw_buf_remaining(sub) < sub_len)
            return -1;

        if (sub_type == CW_AC_INFO_HARDWARE_VER && sub_len < sizeof(desc->hw_version.value)) {
            desc->hw_version.vendor_id = vendor_id;
            desc->hw_version.type      = sub_type;
            cw_buf_get_bytes(sub, desc->hw_version.value, sub_len);
            desc->hw_version.value[sub_len] = '\0';
        } else if (sub_type == CW_AC_INFO_SOFTWARE_VER && sub_len < sizeof(desc->sw_version.value)) {
            desc->sw_version.vendor_id = vendor_id;
            desc->sw_version.type      = sub_type;
            cw_buf_get_bytes(sub, desc->sw_version.value, sub_len);
            desc->sw_version.value[sub_len] = '\0';
        } else {
            sub->offset += sub_len; /* Skip vendor/unknown sub-elements */
        }
    }
    return 0;
}

static int radio_info_put(cw_buf_t *buf, uint8_t radio_id, uint32_t radio_type)
{
    uint8_t tmp[8];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));

    if (cw_buf_put8(&sub, radio_id) < 0)
        return -1;
    if (cw_buf_put32(&sub, radio_type) < 0)
        return -1;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_IEEE80211_WTP_RADIO_INFO,
                            (uint16_t)sub.offset, sub.data);
}

int cw_join_response_put(cw_buf_t *buf, cw_join_response_t *resp)
{
    if (!buf || !resp)
        return -1;

    if (resp->radio_count == 0 || resp->radio_count > CW_MAX_RADIOS)
        return -1;

    /* 1. Result Code (Type 33, 4 bytes) */
    if (cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, resp->result_code) < 0)
        return -1;

    /* 2. AC Descriptor (Type 1) */
    if (ac_descriptor_put(buf, &resp->ac_descriptor) < 0)
        return -1;

    /* 3. AC Name (Type 4) */
    if (cw_tlv_puts(buf, CW_MSG_ELEM_AC_NAME, resp->ac_name) < 0)
        return -1;

    /* 4. ECN Support (Type 53, 1 byte) */
    if (cw_tlv_put8(buf, CW_MSG_ELEM_ECN_SUPPORT, resp->ecn_support) < 0)
        return -1;

    /* 5. CAPWAP Local IPv4 Address (Type 30, 4 bytes per RFC 5415 Sec 4.6.33) */
    if (cw_tlv_put32(buf, CW_MSG_ELEM_CAPWAP_LOCAL_IPV4_ADDR, resp->local_ipv4.ipv4_addr) < 0)
        return -1;

    /* 6. IEEE 802.11 WTP Radio Information (Type 1048, one per radio) */
    for (uint8_t i = 0; i < resp->radio_count; i++) {
        if (radio_info_put(buf, resp->radios[i].radio_id, resp->radios[i].radio_type) < 0)
            return -1;
    }

    return 0;
}

int cw_join_response_get(cw_buf_t *buf, cw_join_response_t *resp)
{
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
            resp->has_result_code = true;
            break;

        case CW_MSG_ELEM_AC_DESCRIPTOR: {
            buf->offset += 4; /* Skip outer Type + Length */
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

        case CW_MSG_ELEM_ECN_SUPPORT:
            if (cw_tlv_get8(buf, &type, &resp->ecn_support) < 0)
                return -1;
            resp->has_ecn_support = true;
            break;

        case CW_MSG_ELEM_CAPWAP_LOCAL_IPV4_ADDR:
            if (cw_tlv_get32(buf, &type, &resp->local_ipv4.ipv4_addr) < 0)
                return -1;
            resp->has_local_ipv4 = true;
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
            /* Skip optional or unknown TLVs safely */
            buf->offset += 4 + len;
            break;
        }
    }

    if (!resp->has_result_code || !resp->has_ac_descriptor ||
        !resp->has_ac_name || !resp->has_ecn_support ||
        !resp->has_local_ipv4 || resp->radio_count == 0) {
        return -1;
    }

    return 0;
}
