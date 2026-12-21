#include <string.h>

#include "buf.h"

void cw_buf_init(cw_buf_t *buf, uint8_t *data, size_t capac)
{
    buf->data = data;
    buf->capac = capac;
    buf->offset = 0;
}

size_t cw_buf_remaining(const struct cw_buf *b)
{
    return (b && b->offset <= b->capac) ? (b->capac - b->offset) : 0;
}

int cw_buf_put8(cw_buf_t *buf, uint8_t val)
{
    if (cw_buf_remaining(buf) < 1)
        return -1;
    buf->data[buf->offset++] = val;
    return 0;
}

int cw_buf_put16(cw_buf_t *buf, uint16_t val)
{
    if (cw_buf_remaining(buf) < 2)
        return -1;
    cw_buf_put8(buf, (uint8_t)(val >> 8));
    cw_buf_put8(buf, (uint8_t)(val & 0xFF));
    return 0;
}

int cw_buf_put32(cw_buf_t *buf, uint32_t val)
{
    if (cw_buf_remaining(buf) < 4)
        return -1;

    cw_buf_put16(buf, (uint16_t)(val >> 16));   /* Upper 16 bits */
    cw_buf_put16(buf, (uint16_t)(val & 0xFFFF)); /* Lower 16 bits */
    return 0;
}

int cw_buf_putc(cw_buf_t *buf, char val)
{
    return cw_buf_put8(buf, (uint8_t)val);
}

int cw_buf_puts(cw_buf_t *buf, char *val)
{
    if (!val)
        return -1;
    return cw_buf_put_bytes(buf, val, strlen(val));
}

int cw_buf_get8(cw_buf_t *buf, uint8_t *val)
{
    if (cw_buf_remaining(buf) < 1)
        return -1;
    *val = buf->data[buf->offset++];
    return 0;
}

int cw_buf_get16(cw_buf_t *buf, uint16_t *val)
{
    uint8_t hi, lo;

    if (cw_buf_remaining(buf) < 2)
        return -1;

    cw_buf_get8(buf, &hi);
    cw_buf_get8(buf, &lo);
    *val = ((uint16_t)hi << 8 | (uint16_t)lo);
    return 0;
}

int cw_buf_get32(cw_buf_t *buf, uint32_t *val)
{
    uint16_t hi, lo;

    if (cw_buf_remaining(buf) < 4)
        return -1;

    cw_buf_get16(buf, &hi);
    cw_buf_get16(buf, &lo);
    *val = ((uint32_t)hi << 16 | (uint32_t)lo);
    return 0;
}

int cw_buf_get_bytes(cw_buf_t *buf, void *out, size_t len)
{
    if ((!out && len > 0) || cw_buf_remaining(buf) < len)
        return -1;

    if (len > 0) {
        memcpy(out, buf->data + buf->offset, len);
        buf->offset += len;
    }
    return 0;
}

int cw_buf_put_bytes(cw_buf_t *buf, void *in, size_t len)
{
    if ((!in && len > 0) || cw_buf_remaining(buf) < len)
        return -1;

    if (len > 0) {
        memcpy(buf->data + buf->offset, in, len);
        buf->offset += len;
    }
    return 0;
}
