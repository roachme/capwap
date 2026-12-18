#include "buf.h"
#include "tlv.h"
#include "base.h"
#include "capwap.h"
#include "discovery_request.h"
#include "discovery_response.h"
#include "join_request.h"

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

static int desc_subelem_put(cw_buf_t *buf, uint32_t vendor_id, uint16_t type, char *val)
{
    if (cw_buf_put32(buf, vendor_id) < 0)
        return -1;
    return cw_tlv_puts(buf, type, val);
}

static int board_data_put(cw_buf_t *buf, cw_wtp_board_data_t *bd)
{
    uint8_t tmp[256];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));

    /* 1. Raw 32-bit Vendor ID */
    if (cw_buf_put32(&sub, bd->vendor_id) < 0)
        return -1;

    /* 2. Mandatory Sub-Elements: Model Number & Serial Number */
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

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_WTP_BOARD_DATA, (uint16_t)sub.offset, sub.data);
}

static int wtp_descriptor_put(cw_buf_t *buf, cw_wtp_descriptor_t *desc)
{
    uint8_t tmp[256];
    cw_buf_t sub;

    cw_buf_init(&sub, tmp, sizeof(tmp));

    /* 1. Fixed Radio & Encryption Header */
    if (cw_buf_put8(&sub, desc->max_radios) < 0)
        return -1;
    if (cw_buf_put8(&sub, desc->radios_in_use) < 0)
        return -1;

    /* 1 Encryption Capability entry (3 bytes: WBID + 16-bit Caps) */
    if (cw_buf_put8(&sub, 1) < 0)
        return -1;
    if (cw_buf_put8(&sub, desc->wbid & 0x1F) < 0)
        return -1;
    if (cw_buf_put16(&sub, desc->encrypt_caps) < 0)
        return -1;

    /* 2. Mandatory Sub-Elements: Hardware, Software, and Boot Versions */
    if (desc_subelem_put(&sub, desc->vendor_id, CW_DESC_HARDWARE_VER, desc->hw_version) < 0)
        return -1;
    if (desc_subelem_put(&sub, desc->vendor_id, CW_DESC_SOFTWARE_VER, desc->sw_version) < 0)
        return -1;
    if (desc_subelem_put(&sub, desc->vendor_id, CW_DESC_BOOT_VER, desc->boot_version) < 0)
        return -1;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_WTP_DESCRIPTOR, (uint16_t)sub.offset, sub.data);
}

static int discovery_type_put(cw_buf_t *buf, uint8_t type)
{
     return cw_tlv_put8(buf, CW_MSG_ELEM_DISC_TYPE, type);
}

static int wtp_mac_type_put(cw_buf_t *buf, uint8_t type)
{
    return cw_tlv_put8(buf, CW_MSG_ELEM_WTP_MAC_TYPE, type);
}

static int wtp_vendor_id_put(cw_buf_t *buf, uint32_t vendor_id)
{
    return cw_buf_put32(buf, vendor_id);
}

int cw_wtp_board_data_put(cw_buf_t *buf, char *model, char *serial)
{
    if (cw_tlv_puts(buf, CW_BOARD_MODEL_NUM, model))
        return -1;
    if (cw_tlv_puts(buf, CW_BOARD_SERIAL_NUM, serial))
        return -1;
    return 0;
}

static int wtp_desc_subelem_put(cw_buf_t *buf, uint32_t vendor_id,
                                uint16_t sub_type, char *ver)
{
    if (cw_buf_put32(buf, vendor_id) < 0)
        return -1;
    return cw_tlv_puts(buf, sub_type, ver);
}

int cw_discovery_request_put(cw_buf_t *buf, cw_discovery_req_t *req)
{
    if (!buf || !req)
        return -1;

    if (req->radio_count == 0 || req->radio_count > CW_MAX_RADIOS)
        return -1;

    /* 1. Discovery Type (Type 20) */
    if (cw_tlv_put8(buf, CW_MSG_ELEM_DISC_TYPE, req->discovery_type) < 0)
        return -1;

    /* 2. WTP Board Data (Type 38) */
    if (board_data_put(buf, &req->board_data) < 0)
        return -1;

    /* 3. WTP Descriptor (Type 39) */
    if (wtp_descriptor_put(buf, &req->descriptor) < 0)
        return -1;

    /* 4. WTP Frame Tunnel Mode (Type 41) */
    if (cw_tlv_put8(buf, CW_MSG_ELEM_WTP_FRAME_TUNNEL_MODE, req->frame_tunnel_mode) < 0)
        return -1;

    /* 5. WTP MAC Type (Type 44) */
    if (cw_tlv_put8(buf, CW_MSG_ELEM_WTP_MAC_TYPE, req->mac_type) < 0)
        return -1;

    /* 6. IEEE 802.11 WTP Radio Information (Type 1048, one per radio) */
    for (uint8_t i = 0; i < req->radio_count; i++) {
        if (radio_info_put(buf, &req->radios[i]) < 0)
            return -1;
    }

    return 0;
}

int cw_discovery_request_get(cw_buf_t *buf, cw_discovery_req_t *req,
                             capwap_decode_result_t *dr)
{
    if (!buf || !req)
        return -1;

    memset(req, 0, sizeof(*req));

    /* Decoder outcome; caller may pass NULL to ignore. Defaults to MALFORMED so
     * a well-formed request must explicitly succeed. */
    capwap_decode_result_t out = CAPWAP_DECODE_MALFORMED;

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0) {
            out = CAPWAP_DECODE_MALFORMED;
            goto done;
        }

        switch (type) {
        case CW_MSG_ELEM_DISC_TYPE:
            if (cw_tlv_get8(buf, &type, &req->discovery_type) < 0) {
                out = CAPWAP_DECODE_MALFORMED;
                goto done;
            }
            req->has_discovery_type = true;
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
            /* An element type the AC does not recognize (RFC 5415 §4.5.1.5):
             * remember it and keep scanning so malformed is still detected. */
            out = CAPWAP_DECODE_UNKNOWN;
            buf->offset += 4 + len;
            break;
        }
    }

    if (!req->has_discovery_type || !req->has_board_data ||
        !req->has_descriptor || !req->has_tunnel_mode ||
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
