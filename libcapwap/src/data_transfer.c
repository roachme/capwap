#include <string.h>

#include "data_transfer.h"
#include "buf.h"
#include "tlv.h"
#include "capwap.h"

/* Pack Data Transfer Request (MsgType = 21, WTP -> AC). */
int cw_data_transfer_req_put(cw_buf_t *buf, cw_data_transfer_req_t *req)
{
    uint8_t tmp[4 + CW_DATA_TRANSFER_CHUNK_MAX];
    cw_buf_t sub;

    if (!buf || !req)
        return -1;

    /* 1. Data Transfer Mode (Type 57): 4-byte control word with the low byte
     *    carrying the flags + radio ID (RFC 5415 §8.18.1.1). */
    cw_buf_init(&sub, tmp, sizeof(tmp));
    if (cw_buf_put32(&sub, (uint32_t)(req->dtm_flags) | (uint32_t)(req->dtm_radio_id & CW_DTM_RADIO_ID_MASK)) < 0)
        return -1;
    if (cw_tlv_put_bytes(buf, CW_MSG_ELEM_DATA_TRANSFER_MODE, (uint16_t)sub.offset, sub.data) < 0)
        return -1;

    /* 2. Data Transfer Data (Type 58): dest MAC (6) + socket type (2) + chunks. */
    if (req->has_data) {
        if (req->data_len == 0)
            return -1;
        cw_buf_init(&sub, tmp, sizeof(tmp));
        if (cw_buf_put_bytes(&sub, (void *)req->data_dst, 6) < 0)
            return -1;
        if (cw_buf_put16(&sub, req->data_type) < 0)
            return -1;
        if (cw_buf_remaining(&sub) < req->data_len)
            return -1;
        memcpy(sub.data + sub.offset, req->data, req->data_len);
        sub.offset += req->data_len;
        if (cw_tlv_put_bytes(buf, CW_MSG_ELEM_DATA_TRANSFER_DATA,
                             (uint16_t)sub.offset, sub.data) < 0)
            return -1;
    }

    /* 3. Data Transfer Detail (Type 59), optional. */
    if (req->has_detail) {
        if (cw_tlv_put32(buf, CW_MSG_ELEM_DATA_TRANSFER_DETAIL, req->detail) < 0)
            return -1;
    }

    return 0;
}

int cw_data_transfer_req_get(cw_buf_t *buf, cw_data_transfer_req_t *req)
{
    bool has_mode = false;

    if (!buf || !req)
        return -1;

    memset(req, 0, sizeof(*req));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_MSG_ELEM_DATA_TRANSFER_MODE:
            if (len != 4)
                return -1;
            buf->offset += 4;
            {
                uint32_t mode;
                if (cw_buf_get32(buf, &mode) < 0)
                    return -1;
                req->dtm_flags    = (uint8_t)(mode >> 24);
                req->dtm_radio_id = (uint8_t)(mode & CW_DTM_RADIO_ID_MASK);
            }
            has_mode = true;
            break;

        case CW_MSG_ELEM_DATA_TRANSFER_DATA:
            /* Minimum is dest MAC (6) + socket type (2); remainder is payload. */
            if (len < 8)
                return -1;
            buf->offset += 4;
            if (cw_buf_get_bytes(buf, req->data_dst, 6) < 0)
                return -1;
            if (cw_buf_get16(buf, &req->data_type) < 0)
                return -1;
            req->data_len = (uint16_t)(len - 8);
            if (req->data_len > sizeof(req->data))
                return -1;
            if (cw_buf_get_bytes(buf, req->data, req->data_len) < 0)
                return -1;
            req->has_data = true;
            break;

        case CW_MSG_ELEM_DATA_TRANSFER_DETAIL:
            if (len != 4)
                return -1;
            if (cw_tlv_get32(buf, &type, &req->detail) < 0)
                return -1;
            req->has_detail = true;
            break;

        default:
            buf->offset += 4 + len;
            break;
        }
    }

    if (!has_mode)
        return -1;

    return 0;
}

/* Pack Data Transfer Response (MsgType = 22, AC -> WTP). */
int cw_data_transfer_resp_put(cw_buf_t *buf, cw_data_transfer_resp_t *resp)
{
    if (!buf || !resp)
        return -1;

    return cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, resp->result_code);
}

int cw_data_transfer_resp_get(cw_buf_t *buf, cw_data_transfer_resp_t *resp)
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