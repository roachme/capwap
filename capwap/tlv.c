#include <stdint.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <arpa/inet.h>

#include "tlv.h"
#include "buf.h"

int cw_tlv_put8(cw_buf_t *buf, uint16_t type, uint8_t val)
{
    if (cw_buf_remaining(buf) < 5)
        return -1;

    cw_buf_put16(buf, type);
    cw_buf_put16(buf, sizeof(uint8_t));
    return cw_buf_put8(buf, val);
}

int cw_tlv_put16(cw_buf_t *buf, uint16_t type, uint16_t val)
{
    if (cw_buf_remaining(buf) < 6)
        return -1;

    cw_buf_put16(buf, type);
    cw_buf_put16(buf, sizeof(uint16_t));
    return cw_buf_put16(buf, val);
}

int cw_tlv_put32(cw_buf_t *buf, uint16_t type, uint32_t val)
{
    if (cw_buf_remaining(buf) < 8)
        return -1;

    cw_buf_put16(buf, type);
    cw_buf_put16(buf, sizeof(uint32_t));
    return cw_buf_put32(buf, val);
}

int cw_tlv_put_bytes(cw_buf_t *buf, uint16_t type, uint16_t len, void *val)
{
    const uint8_t *bytes = (const uint8_t *)val;

    if ((!val && len > 0) || cw_buf_remaining(buf) < ((size_t)4 + len))
        return -1;

    cw_buf_put16(buf, type);
    cw_buf_put16(buf, len);
    for (uint16_t i = 0; i < len; ++i)
        cw_buf_put8(buf, bytes[i]);
    return 0;
}

int cw_tlv_puts(cw_buf_t *buf, uint16_t type, char *val)
{
    if (!val)
        return -1;

    size_t val_len = strlen(val);
    if (val_len > UINT16_MAX)
        return -1;

    return cw_tlv_put_bytes(buf, type, (uint16_t)val_len, val);
}

int cw_tlv_get8(cw_buf_t *buf, uint16_t *type, uint8_t *val)
{
    uint16_t len;

    if (!type || !val || cw_buf_remaining(buf) < 5)
        return -1;

    cw_buf_get16(buf, type);
    cw_buf_get16(buf, &len);
    if (len != sizeof(uint8_t))
        return -1;

    return cw_buf_get8(buf, val);
}

int cw_tlv_get16(cw_buf_t *buf, uint16_t *type, uint16_t *val)
{
    uint16_t len;

    if (!type || !val || cw_buf_remaining(buf) < 6)
        return -1;

    cw_buf_get16(buf, type);
    cw_buf_get16(buf, &len);
    if (len != sizeof(uint16_t))
        return -1;

    return cw_buf_get16(buf, val);
}

int cw_tlv_get32(cw_buf_t *buf, uint16_t *type, uint32_t *val)
{
    uint16_t len;

    if (!type || !val || cw_buf_remaining(buf) < 8)
        return -1;

    cw_buf_get16(buf, type);
    cw_buf_get16(buf, &len);
    if (len != sizeof(uint32_t))
        return -1;

    return cw_buf_get32(buf, val);
}

/* Peek at the next TLV's Type and Length without advancing buf->offset */
int cw_tlv_peek(cw_buf_t *buf, uint16_t *type, uint16_t *len)
{
    if (!type || !len || cw_buf_remaining(buf) < 4)
        return -1;

    const uint8_t *p = buf->data + buf->offset;
    *type = ((uint16_t)p[0] << 8) | p[1];
    *len  = ((uint16_t)p[2] << 8) | p[3];

    if (cw_buf_remaining(buf) < ((size_t)4 + *len))
        return -1; /* Truncated TLV payload */

    return 0;
}

/* Read a raw byte-array TLV (verifies exact expected_len) */
int cw_tlv_get_bytes(cw_buf_t *buf, uint16_t *type, void *out, uint16_t expected_len)
{
    uint16_t len;

    if (!type || !out || cw_buf_remaining(buf) < ((size_t)4 + expected_len))
        return -1;

    cw_buf_get16(buf, type);
    cw_buf_get16(buf, &len);
    if (len != expected_len)
        return -1;

    return cw_buf_get_bytes(buf, out, expected_len);
}

/* Read a variable-length string TLV and null-terminate it safely */
int cw_tlv_gets(cw_buf_t *buf, uint16_t *type, char *out, size_t out_cap)
{
    uint16_t len;

    if (!type || !out || out_cap == 0 || cw_buf_remaining(buf) < 4)
        return -1;

    cw_buf_get16(buf, type);
    cw_buf_get16(buf, &len);

    if (cw_buf_remaining(buf) < len || (size_t)len >= out_cap)
        return -1; /* Buffer overflow or truncated packet */

    cw_buf_get_bytes(buf, out, len);
    out[len] = '\0';
    return 0;
}
