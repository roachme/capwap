#include "tlv.h"
#include "msgelem.h"
#include "capwap.h"

int cw_wtp_descriptor_get(cw_buf_t *sub, cw_wtp_descriptor_t *desc)
{
    bool has_hw = false;
    bool has_sw = false;
    bool has_boot = false;
    uint8_t num_encrypt = 0;

    if (!sub || !desc || cw_buf_remaining(sub) < 3)
        return -1;

    cw_buf_get8(sub, &desc->max_radios);
    cw_buf_get8(sub, &desc->radios_in_use);
    cw_buf_get8(sub, &num_encrypt);

    /* Read Encryption Capabilities entries (3 bytes each) */
    if (cw_buf_remaining(sub) < (size_t)num_encrypt * 3)
        return -1;

    for (uint8_t i = 0; i < num_encrypt; i++) {
        uint8_t wbid_raw;
        uint16_t caps;
        cw_buf_get8(sub, &wbid_raw);
        cw_buf_get16(sub, &caps);
        if (i == 0) {
            desc->wbid         = wbid_raw & 0x1F;
            desc->encrypt_caps = caps;
        }
    }

    /* Parse Descriptor Sub-Elements (4B Vendor ID + 2B Type + 2B Len + Value) */
    while (cw_buf_remaining(sub) >= 8) {
        uint32_t vendor_id;
        uint16_t sub_type, sub_len;

        cw_buf_get32(sub, &vendor_id);
        cw_buf_get16(sub, &sub_type);
        cw_buf_get16(sub, &sub_len);

        if (cw_buf_remaining(sub) < sub_len)
            return -1;

        desc->vendor_id = vendor_id;

        if (sub_type == CW_DESC_HARDWARE_VER && sub_len < sizeof(desc->hw_version)) {
            cw_buf_get_bytes(sub, desc->hw_version, sub_len);
            desc->hw_version[sub_len] = '\0';
            has_hw = true;
        } else if (sub_type == CW_DESC_SOFTWARE_VER && sub_len < sizeof(desc->sw_version)) {
            cw_buf_get_bytes(sub, desc->sw_version, sub_len);
            desc->sw_version[sub_len] = '\0';
            has_sw = true;
        } else if (sub_type == CW_DESC_BOOT_VER && sub_len < sizeof(desc->boot_version)) {
            cw_buf_get_bytes(sub, desc->boot_version, sub_len);
            desc->boot_version[sub_len] = '\0';
            desc->has_boot_version = true;
            has_boot = true;
        } else {
            sub->offset += sub_len;
        }
    }

    return (has_hw && has_sw && has_boot) ? 0 : -1;
}

int cw_wtp_board_data_get(cw_buf_t *sub, cw_wtp_board_data_t *bd)
{
    bool has_model = false;
    bool has_serial = false;

    if (!sub || !bd || cw_buf_remaining(sub) < 4)
        return -1;

    /* 1. Raw 32-bit Vendor ID */
    cw_buf_get32(sub, &bd->vendor_id);

    /* 2. Nested Board Info Sub-TLVs */
    while (cw_buf_remaining(sub) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(sub, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_BOARD_MODEL_NUM:
            if (cw_tlv_gets(sub, &type, bd->model_num, sizeof(bd->model_num)) < 0)
                return -1;
            has_model = true;
            break;

        case CW_BOARD_SERIAL_NUM:
            if (cw_tlv_gets(sub, &type, bd->serial_num, sizeof(bd->serial_num)) < 0)
                return -1;
            has_serial = true;
            break;

        case CW_BOARD_ID:
            if (cw_tlv_gets(sub, &type, bd->board_id, sizeof(bd->board_id)) < 0)
                return -1;
            break;

        case CW_BOARD_REVISION:
            if (cw_tlv_gets(sub, &type, bd->board_rev, sizeof(bd->board_rev)) < 0)
                return -1;
            break;

        case CW_BOARD_MAC_ADDR:
            if (cw_tlv_get_bytes(sub, &type, bd->base_mac, CW_MAC_ADDR_LEN) < 0)
                return -1;
            bd->has_base_mac = true;
            break;

        default:
            sub->offset += 4 + len;
            break;
        }
    }

    return (has_model && has_serial) ? 0 : -1;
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

/* Serialize one AC Information Sub-Element (4B Vendor ID + Type/Length TLV). */
static int ac_info_subelem_put(cw_buf_t *buf, const cw_ac_info_subelem_t *sub,
                               uint16_t default_type)
{
    uint16_t type = (sub->type != 0) ? sub->type : default_type;

    if (cw_buf_put32(buf, sub->vendor_id) < 0)
        return -1;
    return cw_tlv_puts(buf, type, (char *)sub->value);
}

/* Serialize a full AC Descriptor element (Type 1), shared by the Discovery and
 * Join Response serializers. `buf` already has the transport/control header
 * written; the AC Descriptor TLV header is added here. */
int ac_descriptor_put(cw_buf_t *buf, const cw_ac_descriptor_t *desc)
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
