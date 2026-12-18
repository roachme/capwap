#include <stdbool.h>
#include "packet.h"

int cw_preamble_put(cw_hdr_t *hdr, bool use_dtls)
{
    hdr->preamble = 0;
    hdr->preamble = use_dtls & 0x0F;
    return 0;
}

/* Pack the 8-byte CAPWAP Transport Header */
int cw_hdr_put(cw_buf_t *buf, cw_hdr_t *hdr)
{
    if (!buf || !hdr || cw_buf_remaining(buf) < CW_HDR_LEN)
        return -1;

    /* Default to 2 words (8 bytes) if caller left hlen as 0 */
    uint8_t hlen = (hdr->hlen < CW_HDR_MIN_WORDS) ? CW_HDR_MIN_WORDS : hdr->hlen;

    /* Byte 0: Version (bits 0-3 = 0) | Type (bits 4-7 = 0) */
    cw_buf_put8(buf, hdr->preamble);

    /* Byte 1: HLEN (5 bits) | upper 3 bits of RID */
    uint8_t b1 = (uint8_t)(((hlen & 0x1F) << 3) | ((hdr->rid >> 2) & 0x07));
    cw_buf_put8(buf, b1);

    /* Byte 2: lower 2 bits of RID | WBID (5 bits) | T flag (1 bit) */
    uint8_t t_flag = (hdr->flags >> 5) & 0x01;
    uint8_t b2 = (uint8_t)(((hdr->rid & 0x03) << 6) | ((hdr->wbid & 0x1F) << 1) | t_flag);
    cw_buf_put8(buf, b2);

    /* Byte 3: F, L, W, M, K flags (5 bits) | 3 reserved bits (0) */
    uint8_t b3 = (uint8_t)((hdr->flags & 0x1F) << 3);
    cw_buf_put8(buf, b3);

    /* Bytes 4-5: Fragment ID */
    cw_buf_put16(buf, hdr->frag_id);

    /* Bytes 6-7: Fragment Offset (13 bits) | Reserved (3 bits = 0) */
    cw_buf_put16(buf, (uint16_t)(hdr->frag_offset << 3));

    return 0;
}

int cw_hdr_get(cw_buf_t *buf, cw_hdr_t *hdr)
{
    if (!buf || !hdr || cw_buf_remaining(buf) < CW_HDR_LEN)
        return -1;

    uint8_t b0, b1, b2, b3;
    uint16_t frag_raw;

    cw_buf_get8(buf, &b0);
    cw_buf_get8(buf, &b1);
    cw_buf_get8(buf, &b2);
    cw_buf_get8(buf, &b3);
    cw_buf_get16(buf, &hdr->frag_id);
    cw_buf_get16(buf, &frag_raw);

    hdr->preamble    = b0;
    hdr->hlen        = (b1 >> 3) & 0x1F;
    hdr->rid         = (uint8_t)(((b1 & 0x07) << 2) | ((b2 >> 6) & 0x03));
    hdr->wbid        = (b2 >> 1) & 0x1F;
    hdr->flags       = (uint8_t)(((b2 & 0x01) << 5) | ((b3 >> 3) & 0x1F));
    hdr->frag_offset = (frag_raw >> 3) & 0x1FFF;

    /* Validate HLEN (minimum 2 words = 8 bytes) and skip optional header fields */
    if (hdr->hlen < CW_HDR_MIN_WORDS)
        return -1;

    size_t extra_bytes = ((size_t)hdr->hlen * CW_HDR_WORD_SIZE) - CW_HDR_LEN;
    if (cw_buf_remaining(buf) < extra_bytes)
        return -1;

    buf->offset += extra_bytes;
    return 0;
}

/* Pack the 8-byte CAPWAP Control Header */
int cw_ctrl_hdr_put(cw_buf_t *buf, cw_ctrl_hdr_t *hdr)
{
    if (!buf || !hdr || cw_buf_remaining(buf) < CW_CTRL_HDR_LEN)
        return -1;

    cw_buf_put32(buf, hdr->msg_type);
    cw_buf_put8(buf, hdr->seq_num);
    cw_buf_put16(buf, hdr->msg_elem_len);
    cw_buf_put8(buf, hdr->flags);

    return 0;
}

int cw_ctrl_hdr_get(cw_buf_t *buf, cw_ctrl_hdr_t *hdr)
{
    if (!buf || !hdr || cw_buf_remaining(buf) < CW_CTRL_HDR_LEN)
        return -1;

    cw_buf_get32(buf, &hdr->msg_type);
    cw_buf_get8(buf, &hdr->seq_num);
    cw_buf_get16(buf, &hdr->msg_elem_len);
    cw_buf_get8(buf, &hdr->flags);

    /* Validate RFC 5415 msg_elem_len (must be >= 3 and fit in remaining buffer) */
    if (hdr->msg_elem_len < CW_CTRL_HDR_TRAIL_LEN)
        return -1;

    size_t tlv_bytes = (size_t)hdr->msg_elem_len - CW_CTRL_HDR_TRAIL_LEN;
    if (cw_buf_remaining(buf) < tlv_bytes)
        return -1;

    /* Clamp buffer capacity strictly to the end of this CAPWAP control message */
    buf->capac = buf->offset + tlv_bytes;
    return 0;
}
