#ifndef CAPWAP_BUF_H
#define CAPWAP_BUF_H

#include <stdint.h>
#include <stdlib.h>

typedef struct cw_buf {
    uint8_t *data;
    size_t capac;
    size_t offset;
} cw_buf_t;


void cw_buf_init(cw_buf_t *buf, uint8_t *data, size_t capac);
size_t cw_buf_remaining(const struct cw_buf *b);

int cw_buf_putc(cw_buf_t *buf, char val);
int cw_buf_puts(cw_buf_t *buf, char *val);
int cw_buf_put8(cw_buf_t *buf, uint8_t val);
int cw_buf_put16(cw_buf_t *buf, uint16_t val);
int cw_buf_put32(cw_buf_t *buf, uint32_t val);

int cw_buf_getc(cw_buf_t *buf, char val);
int cw_buf_gets(cw_buf_t *buf, char *val);
int cw_buf_get8(cw_buf_t *buf, uint8_t *val);
int cw_buf_get16(cw_buf_t *buf, uint16_t *val);
int cw_buf_get32(cw_buf_t *buf, uint32_t *val);

int cw_buf_get_bytes(cw_buf_t *buf, void *out, size_t len);

/* Write a raw byte array into the buffer (must not overlap buf->data). */
int cw_buf_put_bytes(cw_buf_t *buf, void *in, size_t len);

#endif
