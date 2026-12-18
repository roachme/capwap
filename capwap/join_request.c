#include "base.h"
#include "buf.h"
#include "tlv.h"
#include "capwap.h"
#include "join_request.h"
#include "discovery_request.h"

static int board_data_put(cw_buf_t *buf, cw_wtp_board_data_t *bd)
{
    uint8_t tmp[256];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));

    /* 1. Raw 32-bit vendor ID */
    if (cw_buf_put32(&sub, bd->vendor_id) < 0)
        return -1;

    /* 2. Mandatory Sub-Elements: Model number and Serial Number */
    if (cw_tlv_puts(&sub, CW_BOARD_MODEL_NUM, bd->model_num) < 0)
        return -1;
    if (cw_tlv_puts(&sub, CW_BOARD_SERIAL_NUM, bd->serial_num) < 0)
        return -1;

    /* 3. Optional Sub-Elements */
    if (bd->board_id[0] != '\0' && cw_tlv_puts(&sub, CW_BOARD_ID, bd->board_id) < 0)
        return -1;
    if (bd->board_rev[0] != '\0' && cw_tlv_puts(&sub, CW_BOARD_REVISION, bd->board_rev) < 0)
        return -1;
    if (bd->has_base_mac &&
        cw_tlv_put_bytes(&sub, CW_BOARD_MAC_ADDR, CW_MAC_ADDR_LEN, bd->base_mac) < 0)
        return -1;

    /* FIX: Pass sub.data instead of &sub */
    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_WTP_BOARD_DATA, (uint16_t)sub.offset, sub.data);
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

static int desc_subelem_put(cw_buf_t *buf, uint32_t vendor_id, uint16_t type, char *val)
{
    if (cw_buf_put32(buf, vendor_id) < 0)
        return -1;
    return cw_tlv_puts(buf, type, val);
}

static int wtp_descriptor_put(cw_buf_t *buf, cw_wtp_descriptor_t *desc)
{
    uint8_t tmp[256];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));

    /* 1. Fixed Radio and Encryption header */
    if (cw_buf_put8(&sub, desc->max_radios) < 0)
        return -1;
    if (cw_buf_put8(&sub, desc->radios_in_use) < 0)
        return -1;

    /* 1.2 Encryption Capability entry */
    if (cw_buf_put8(&sub, 1) < 0)
        return -1;
    if (cw_buf_put8(&sub, desc->wbid & 0x1F) < 0)
        return -1;
    if (cw_buf_put16(&sub, desc->encrypt_caps) < 0)
        return -1;

    /* 2. Mandatory Sub-Elements: Hardware, Software, AND Boot versions (RFC 5415 Sec 4.6.41) */
    if (desc_subelem_put(&sub, desc->vendor_id, CW_DESC_HARDWARE_VER, desc->hw_version) < 0)
        return -1;
    if (desc_subelem_put(&sub, desc->vendor_id, CW_DESC_SOFTWARE_VER, desc->sw_version) < 0)
        return -1;
    if (desc_subelem_put(&sub, desc->vendor_id, CW_DESC_BOOT_VER, desc->boot_version) < 0)
        return -1;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_WTP_DESCRIPTOR, (uint16_t)sub.offset, sub.data);
}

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

static int radio_info_put(cw_buf_t *buf, cw_80211_radio_info_t *radio)
{
    uint8_t tmp[8];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));

    if (cw_buf_put8(&sub, radio->radio_id) < 0)
        return -1;
    if (cw_buf_put32(&sub, radio->radio_type) < 0)
        return -1;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_IEEE80211_WTP_RADIO_INFO,
                            (uint16_t)sub.offset, sub.data);
}

int cw_join_request_put(cw_buf_t *buf, cw_join_request_t *req)
{
    if (!buf || !req)
        return -1;

    if (req->radio_count == 0 || req->radio_count > CW_MAX_RADIOS)
        return -1;

    if (cw_tlv_puts(buf, CW_MSG_ELEM_LOCATION_DATA, req->location_data) < 0)
        return -1;
    if (board_data_put(buf, &req->board_data) < 0)
        return -1;
    if (wtp_descriptor_put(buf, &req->descriptor) < 0)
        return -1;
    if (cw_tlv_puts(buf, CW_MSG_ELEM_WTP_NAME, req->wtp_name) < 0)
        return -1;
    if (cw_tlv_put_bytes(buf, CW_MSG_ELEM_SESSION_ID, CW_SESSION_ID_LEN, req->session_id) < 0)
        return -1;
    if (cw_tlv_put8(buf, CW_MSG_ELEM_WTP_FRAME_TUNNEL_MODE, req->frame_tunnel_mode) < 0)
        return -1;
    if (cw_tlv_put8(buf, CW_MSG_ELEM_WTP_MAC_TYPE, req->mac_type) < 0)
        return -1;

    for (uint8_t i = 0; i < req->radio_count; i++) {
        if (radio_info_put(buf, &req->radios[i]) < 0)
            return -1;
    }

    return 0;
}

int cw_join_request_get(cw_buf_t *buf, cw_join_request_t *req,
                        capwap_decode_result_t *dr)
{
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
        case CW_MSG_ELEM_LOCATION_DATA:
            if (cw_tlv_gets(buf, &type, req->location_data, sizeof(req->location_data)) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            req->has_location = true;
            break;

        case CW_MSG_ELEM_WTP_BOARD_DATA: {
            buf->offset += 4;
            cw_buf_t sub;
            cw_buf_init(&sub, buf->data + buf->offset, len);
            if (cw_wtp_board_data_get(&sub, &req->board_data) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            buf->offset += len;
            req->has_board_data = true;
            break;
        }

        case CW_MSG_ELEM_WTP_DESCRIPTOR: {
            buf->offset += 4;
            cw_buf_t sub;
            cw_buf_init(&sub, buf->data + buf->offset, len);
            if (cw_wtp_descriptor_get(&sub, &req->descriptor) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            buf->offset += len;
            req->has_descriptor = true;
            break;
        }

        case CW_MSG_ELEM_WTP_NAME:
            if (cw_tlv_gets(buf, &type, req->wtp_name, sizeof(req->wtp_name)) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            req->has_wtp_name = true;
            break;

        case CW_MSG_ELEM_SESSION_ID:
            if (cw_tlv_get_bytes(buf, &type, req->session_id, CW_SESSION_ID_LEN) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            req->has_session_id = true;
            break;

        case CW_MSG_ELEM_WTP_FRAME_TUNNEL_MODE:
            if (cw_tlv_get8(buf, &type, &req->frame_tunnel_mode) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            req->has_tunnel_mode = true;
            break;

        case CW_MSG_ELEM_WTP_MAC_TYPE:
            if (cw_tlv_get8(buf, &type, &req->mac_type) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            req->has_mac_type = true;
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

    if (!req->has_location || !req->has_board_data || !req->has_descriptor ||
        !req->has_wtp_name || !req->has_session_id || !req->has_tunnel_mode ||
        !req->has_mac_type || req->radio_count == 0) {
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
