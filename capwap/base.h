#ifndef CAPWAP_BASE_H
#define CAPWAP_BASE_H

#include <stdint.h>
#include <string.h>

#include "buf.h"

/* Decoder outcome for a request message, per RFC 5415 §4.5.1.5.
 * CAPWAP_DECODE_OK        = well-formed and complete (all mandatory elements)
 * CAPWAP_DECODE_MISSING   = missing a mandatory message element (Result 20)
 * CAPWAP_DECODE_UNKNOWN   = contained an unrecognized message element (Result 21)
 * CAPWAP_DECODE_MALFORMED = structurally invalid; discard without responding */
typedef enum capwap_decode_result {
    CAPWAP_DECODE_OK = 0,
    CAPWAP_DECODE_MISSING,
    CAPWAP_DECODE_UNKNOWN,
    CAPWAP_DECODE_MALFORMED,
} capwap_decode_result_t;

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

typedef struct capwap_preamble {
    uint8_t version; /* 4 bits, fixed during parsing */
    uint8_t type;    /* 4 bits, fixed during parsing */
} __attribute__((packed)) capwap_preamble_t;

typedef struct capwap_header {
    capwap_preamble_t preamble;
    uint8_t hlen;
    uint8_t rid;
    uint8_t wbid;
    uint8_t T;
    uint8_t F;
    uint8_t L;
    uint8_t W;
    uint8_t M;
    uint8_t K;
    uint8_t flags;
    uint16_t fragment_id;
    uint16_t fragment_offset; /* 13 bits actually.  */
    uint8_t reserved;
    // optional: Radio MAC Address
    // optional: Wireless Specific Information
    // optional: payload...
} __attribute__((packed)) capwap_header_t;


typedef struct cw_ctrl_header {
    uint32_t type;
    uint8_t seq_num;
    uint16_t len;
    uint8_t flags;
} __attribute__((packed)) cw_ctrl_header_t;


int cw_hdr_put(cw_buf_t *buf, struct cw_hdr *hdr);
int cw_ctrl_hdr_put(cw_buf_t *buf, struct cw_ctrl_hdr *ctrl);
int cw_ctrl_hdr_get(cw_buf_t *buf, cw_ctrl_hdr_t *ctrl);
int cw_hdr_get(cw_buf_t *buf, cw_hdr_t *hdr);

#endif
