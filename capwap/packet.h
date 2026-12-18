#ifndef CW_PACKET_H
#define CW_PACKET_H

#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#include "buf.h"

#define CW_HDR_LEN              8
#define CW_CTRL_HDR_LEN         8
#define CW_HDR_MIN_WORDS        2   /* 8 bytes / 4 = 2 words */
#define CW_HDR_WORD_SIZE        4   /* CAPWAP measures HLEN in 32-bit (4-byte) words */
#define CW_CTRL_LEN_OFFSET      5   /* 4B msg_type + 1B seq_num */
#define CW_CTRL_HDR_TRAIL_LEN   3   /* RFC 5415 Sec 4.5: bytes following Message Type */

/* 1. CAPWAP Transport Header (8 bytes, RFC 5415 Section 4.3) */
typedef struct cw_hdr {
    uint8_t  preamble;      /* Version (4 bits = 0) | Type (4 bits = 0 for plain CAPWAP) */
    uint8_t  hlen;          /* Header length in 4-byte words (2 = 8 bytes) */
    uint8_t  rid;           /* Radio ID (5 bits, 0 for control) */
    uint8_t  wbid;          /* Wireless Binding ID (5 bits, 1 = IEEE 802.11) */
    uint8_t  flags;         /* T, F, L, W, M, K flags (0 for basic Discovery Request) */
    uint16_t frag_id;       /* Fragment ID (0 if unfragmented) */
    uint16_t frag_offset;   /* 13-bit Fragment Offset + 3 reserved bits (0 if unfragmented) */
} cw_hdr_t;

/* 2. CAPWAP Control Header (8 bytes, RFC 5415 Section 4.5) */
typedef struct cw_ctrl_hdr {
    uint32_t msg_type;      /* Control Message Type (e.g., 1 = Discovery Request) */
    uint8_t  seq_num;       /* Sequence Number (0 - 255) */
    uint16_t msg_elem_len;  /* Length of Message Elements + 3 bytes (Seq Num + Flags) */
    uint8_t  flags;         /* Control Flags (must be 0 per RFC 5415) */
} cw_ctrl_hdr_t;

int cw_preamble_put(cw_hdr_t *hdr, bool use_dtls);
int cw_hdr_put(cw_buf_t *buf, cw_hdr_t *hdr);
int cw_hdr_get(cw_buf_t *buf, cw_hdr_t *hdr);
int cw_ctrl_hdr_put(cw_buf_t *buf, cw_ctrl_hdr_t *hdr);
int cw_ctrl_hdr_get(cw_buf_t *buf, cw_ctrl_hdr_t *hdr);

#endif
