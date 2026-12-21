#ifndef CAPWAP_IMAGE_DATA_H
#define CAPWAP_IMAGE_DATA_H

#include <stdint.h>
#include <stdbool.h>

#include "buf.h"
#include "msgelem.h"

/* Maximum image payload carried in a single Image Data element chunk. Per
 * RFC 5415 §8.12 the run is bounded by MTU (CW_PACKET_SIZE less headers/TLV). */
#define CW_IMAGE_DATA_CHUNK_MAX  1200

/* The high bit of the 32-bit Image Data Offset field marks the final block of
 * the image download (LastData flag) in a "Run-Length" Image Data element. */
#define CW_IMAGE_DATA_FLAG_LAST  0x80000000U
#define CW_IMAGE_DATA_OFFSET_MASK 0x7FFFFFFFU

/* 1. Image Data Request (MsgType = 15, WTP -> AC, RFC 5415 §8.12).
 *
 * A WTP uploads a firmware image to the AC in "Run-Length" chunks. The request
 * carries one Image Identifier element (Type 25) naming the image file, plus
 * one or more Image Data elements (Type 24), each holding up to
 * CW_IMAGE_DATA_CHUNK_MAX payload bytes. The final chunk sets the LastData bit
 * in its offset field. */
typedef struct cw_image_data_req {
    /* Image Identifier (Type 25) */
    char image_id[CW_MAX_STR_LEN];

    /* Image Data chunk (Type 24). Offset is the byte offset into the image;
     * the high bit flags the last block. */
    uint32_t  offset;                        /* byte offset + LastData flag */
    uint16_t  data_len;
    uint8_t   data[CW_IMAGE_DATA_CHUNK_MAX];
} cw_image_data_req_t;

/* 2. Image Data Response (MsgType = 16, AC -> WTP) */
typedef struct cw_image_data_resp {
    uint32_t result_code;                    /* Type 33 */
} cw_image_data_resp_t;

int cw_image_data_req_put(cw_buf_t *buf, cw_image_data_req_t *req);
int cw_image_data_req_get(cw_buf_t *buf, cw_image_data_req_t *req);
int cw_image_data_resp_put(cw_buf_t *buf, cw_image_data_resp_t *resp);
int cw_image_data_resp_get(cw_buf_t *buf, cw_image_data_resp_t *resp);

#endif /* CAPWAP_IMAGE_DATA_H */