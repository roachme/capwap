#include "../capwap/buf.h"
#include "common.h"
#include "../capwap/tlv.h"
#include "../capwap/base.h"
#include "../capwap/discovery_request.h"
#include "../capwap/discovery_response.h"
#include "../capwap/join_request.h"
#include "../capwap/join_response.h"


/* Backfill Message Element Length after packing TLVs (adds +3 per RFC 5415) */
int cw_ctrl_hdr_patch_len(cw_buf_t *buf, size_t ctrl_hdr_start)
{
    size_t elem_start = ctrl_hdr_start + CW_CTRL_HDR_LEN;
    size_t len_pos    = ctrl_hdr_start + CW_CTRL_LEN_OFFSET;

    if (!buf || !buf->data || buf->offset < elem_start)
        return -1;

    uint16_t total_len = (uint16_t)((buf->offset - elem_start) + CW_CTRL_HDR_TRAIL_LEN);
    buf->data[len_pos]     = (uint8_t)(total_len >> 8);
    buf->data[len_pos + 1] = (uint8_t)(total_len & 0xFF);

    return 0;
}
