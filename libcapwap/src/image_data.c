#include <string.h>

#include "image_data.h"
#include "buf.h"
#include "tlv.h"
#include "capwap.h"

/* Pack Image Data Request (MsgType = 15, WTP -> AC). */
int cw_image_data_req_put(cw_buf_t *buf, cw_image_data_req_t *req)
{
    uint8_t tmp[CW_IMAGE_DATA_CHUNK_MAX + 4];
    cw_buf_t sub;

    if (!buf || !req)
        return -1;
    if (req->data_len == 0 || req->data_len > CW_IMAGE_DATA_CHUNK_MAX)
        return -1;

    /* 1. Image Identifier (Type 25) */
    if (req->image_id[0] == '\0')
        return -1;
    if (cw_tlv_puts(buf, CW_MSG_ELEM_IMAGE_ID, req->image_id) < 0)
        return -1;

    /* 2. Image Data (Type 24): 4-byte offset + payload. */
    cw_buf_init(&sub, tmp, sizeof(tmp));
    if (cw_buf_put32(&sub, req->offset) < 0)
        return -1;
    if (cw_buf_remaining(&sub) < req->data_len)
        return -1;
    memcpy(sub.data + sub.offset, req->data, req->data_len);
    sub.offset += req->data_len;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_IMAGE_DATA, (uint16_t)sub.offset, sub.data);
}

int cw_image_data_req_get(cw_buf_t *buf, cw_image_data_req_t *req)
{
    bool has_id = false, has_data = false;

    if (!buf || !req)
        return -1;

    memset(req, 0, sizeof(*req));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_MSG_ELEM_IMAGE_ID:
            if (cw_tlv_gets(buf, &type, req->image_id, sizeof(req->image_id)) < 0)
                return -1;
            has_id = true;
            break;

        case CW_MSG_ELEM_IMAGE_DATA:
            /* Minimum is the 4-byte offset field; the payload is the remainder. */
            if (len <= 4)
                return -1;
            buf->offset += 4;
            cw_buf_get32(buf, &req->offset);
            req->data_len = (uint16_t)(len - 4);
            if (req->data_len > CW_IMAGE_DATA_CHUNK_MAX)
                return -1;
            if (cw_buf_get_bytes(buf, req->data, req->data_len) < 0)
                return -1;
            has_data = true;
            break;

        default:
            buf->offset += 4 + len;
            break;
        }
    }

    if (!has_id || !has_data)
        return -1;

    return 0;
}

/* Pack Image Data Response (MsgType = 16, AC -> WTP). */
int cw_image_data_resp_put(cw_buf_t *buf, cw_image_data_resp_t *resp)
{
    if (!buf || !resp)
        return -1;

    return cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, resp->result_code);
}

int cw_image_data_resp_get(cw_buf_t *buf, cw_image_data_resp_t *resp)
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