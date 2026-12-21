#ifndef CAPWAP_DATA_TRANSFER_H
#define CAPWAP_DATA_TRANSFER_H

#include <stdint.h>
#include <stdbool.h>

#include "buf.h"
#include "msgelem.h"

/* RFC 5415 §8.18 defines three Data Transfer elements (57..59) that are not
 * part of the base message-element registry in capwap.h. Their Type IDs are
 * allocated here. */
#define CW_MSG_ELEM_DATA_TRANSFER_MODE    57  /* transfer control flags      */
#define CW_MSG_ELEM_DATA_TRANSFER_DATA    58  /* file data payload           */
#define CW_MSG_ELEM_DATA_TRANSFER_DETAIL  59  /* transfer detail/status      */

/* Maximum payload chunk carried in a Data Transfer Data element (sized for the
 * CAPWAP packet budget, CW_PACKET_SIZE=1400 less headers/TLV overhead). */
#define CW_DATA_TRANSFER_CHUNK_MAX  700

/* Data Transfer Mode control-flags byte (RFC 5415 §8.18.1.1). */
#define CW_DTM_FLAG_MORE_DATA   0x80   /* more data blocks follow          */
#define CW_DTM_FLAG_LAST_RMCA   0x40   /* last datablock for this RMCA     */
#define CW_DTM_FLAG_START_DATA  0x20   /* start of a new data transfer     */
#define CW_DTM_FLAG_STOP_DATA   0x10   /* stop/abort the transfer          */
#define CW_DTM_RADIO_ID_MASK    0x0F   /* low nibble = target radio ID     */

/* 1. Data Transfer Request (MsgType = 21, WTP -> AC, RFC 5415 §8.18).
 *
 * Carries a Data Transfer Mode element (flags + radio ID), an optional
 * Data Transfer Data element (destination MAC/Socket + payload bytes) per
 * block, and an optional Data Transfer Detail element. */
typedef struct cw_data_transfer_req {
    /* Data Transfer Mode (Type 57). */
    uint8_t dtm_flags;                    /* moreData/lastRmca/start/stop bits */
    uint8_t dtm_radio_id;                 /* low 4 bits of the control byte   */

    /* Data Transfer Data (Type 58), optional. */
    bool has_data;
    uint8_t  data_dst[6];                 /* destination MAC (6 bytes)         */
    uint16_t data_type;                   /* socket type                       */
    uint16_t data_len;
    uint8_t  data[CW_DATA_TRANSFER_CHUNK_MAX];  /* payload chunk */

    /* Data Transfer Detail (Type 59), optional. */
    bool has_detail;
    uint32_t detail;                      /* opaque detail value               */
} cw_data_transfer_req_t;

/* 2. Data Transfer Response (MsgType = 22, AC -> WTP) */
typedef struct cw_data_transfer_resp {
    uint32_t result_code;                 /* Type 33 (0 = Success, else Result 22 data-transfer failure) */
} cw_data_transfer_resp_t;

int cw_data_transfer_req_put(cw_buf_t *buf, cw_data_transfer_req_t *req);
int cw_data_transfer_req_get(cw_buf_t *buf, cw_data_transfer_req_t *req);
int cw_data_transfer_resp_put(cw_buf_t *buf, cw_data_transfer_resp_t *resp);
int cw_data_transfer_resp_get(cw_buf_t *buf, cw_data_transfer_resp_t *resp);

#endif /* CAPWAP_DATA_TRANSFER_H */