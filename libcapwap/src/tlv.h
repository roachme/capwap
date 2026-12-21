#ifndef CAPWAP_TLV_H
#define CAPWAP_TLV_H

#include "buf.h"

int cw_tlv_puts(cw_buf_t *buf, uint16_t type, char *val);
int cw_tlv_put8(cw_buf_t *buf, uint16_t type, uint8_t val);
int cw_tlv_put16(cw_buf_t *buf, uint16_t type, uint16_t val);
int cw_tlv_put32(cw_buf_t *buf, uint16_t type, uint32_t val);
int cw_tlv_put_bytes(cw_buf_t *buf, uint16_t type, uint16_t len, void *val);

int cw_tlv_getc(cw_buf_t *buf, uint16_t *type, char val);
//int cw_tlv_gets(cw_buf_t *buf, uint16_t *type, char *val);
int cw_tlv_get8(cw_buf_t *buf, uint16_t *type, uint8_t *val);
int cw_tlv_get16(cw_buf_t *buf, uint16_t *type, uint16_t *val);
int cw_tlv_get32(cw_buf_t *buf, uint16_t *type, uint32_t *val);

/* Peek at the next TLV's Type and Length without advancing buf->offset */
int cw_tlv_peek(cw_buf_t *buf, uint16_t *type, uint16_t *len);

/* Read a raw byte-array TLV (verifies exact expected_len) */
int cw_tlv_get_bytes(cw_buf_t *buf, uint16_t *type, void *out, uint16_t expected_len);

/* Read a variable-length string TLV and null-terminate it safely */
int cw_tlv_gets(cw_buf_t *buf, uint16_t *type, char *out, size_t out_cap);


#endif
