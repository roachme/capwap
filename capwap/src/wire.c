#include <string.h>

#include "bytes.h"
#include "capwap/wire.h"

/** @brief Pad4. */
static size_t pad4(size_t n)
{
	return (n + 3) & ~(size_t)3;
}

/** @brief Capwap preamble. */
int capwap_preamble(const uint8_t *buf, size_t len)
{
	if (len < 1)
		return CAPWAP_E_SHORT;
	if (buf[0] >> 4)
		return CAPWAP_E_VERSION;
	return buf[0] & 0x0f;
}

/** @brief Capwap hdr decode. */
int capwap_hdr_decode(const uint8_t *buf, size_t len, struct capwap_hdr *h)
{
	size_t off = CAPWAP_HDR_LEN, end;
	size_t n;

	if (len < CAPWAP_HDR_LEN)
		return CAPWAP_E_SHORT;
	if (buf[0] >> 4)
		return CAPWAP_E_VERSION;
	if ((buf[0] & 0x0f) != CAPWAP_PREAMBLE_CAPWAP)
		return CAPWAP_E_TYPE;

	memset(h, 0, sizeof(*h));
	h->hlen = buf[1] >> 3;
	if (h->hlen < 2)
		return CAPWAP_E_HLEN;
	end = (size_t)h->hlen * 4;
	if (end > len)
		return CAPWAP_E_SHORT;

	h->rid = ((buf[1] & 0x07) << 2) | (buf[2] >> 6);
	h->wbid = (buf[2] >> 1) & 0x1f;
	h->t = buf[2] & 0x01;
	h->f = (buf[3] >> 7) & 0x01;
	h->l = (buf[3] >> 6) & 0x01;
	h->w = (buf[3] >> 5) & 0x01;
	h->m = (buf[3] >> 4) & 0x01;
	h->k = (buf[3] >> 3) & 0x01;
	h->flags = buf[3] & 0x07;
	h->frag_id = get16(buf + 4);
	h->frag_off = get16(buf + 6) >> 3;

	if (h->m) {
		if (off >= end)
			return CAPWAP_E_FIELD;
		n = buf[off];
		if (n > sizeof(h->radio_mac) || off + 1 + n > end)
			return CAPWAP_E_FIELD;
		memcpy(h->radio_mac, buf + off + 1, n);
		h->radio_mac_len = n;
		off += pad4(1 + n);
	}

	if (h->w) {
		if (off >= end)
			return CAPWAP_E_FIELD;
		n = buf[off];
		if (off + 1 + n > end)
			return CAPWAP_E_FIELD;
		h->wsi = buf + off + 1;
		h->wsi_len = n;
		off += pad4(1 + n);
	}

	if (off > end)
		return CAPWAP_E_FIELD;

	return (int)end;
}

/** @brief Hdr size. */
static int hdr_size(const struct capwap_hdr *h)
{
	size_t n = CAPWAP_HDR_LEN;

	if (h->m)
		n += pad4(1 + h->radio_mac_len);
	if (h->w)
		n += pad4(1 + h->wsi_len);
	return (int)n;
}

/** @brief Capwap hdr encode. */
int capwap_hdr_encode(uint8_t *buf, size_t cap, const struct capwap_hdr *h)
{
	size_t n, off = CAPWAP_HDR_LEN;

	if (h->rid > 31 || h->wbid > 31 || h->flags > 7 || h->frag_off > 0x1fff)
		return CAPWAP_E_FIELD;
	if (h->m && h->radio_mac_len > sizeof(h->radio_mac))
		return CAPWAP_E_FIELD;
	if (h->w && h->wsi_len > 255)
		return CAPWAP_E_FIELD;

	n = hdr_size(h);
	if (n / 4 > 31)
		return CAPWAP_E_HLEN;
	if (n > cap)
		return CAPWAP_E_SPACE;

	memset(buf, 0, n);
	buf[0] = CAPWAP_PREAMBLE_CAPWAP;
	buf[1] = (uint8_t)((n / 4) << 3) | (h->rid >> 2);
	buf[2] = (uint8_t)((h->rid & 0x03) << 6) | (h->wbid << 1) | (h->t & 1);
	buf[3] = (uint8_t)(((h->f & 1) << 7) | ((h->l & 1) << 6) |
			   ((h->w & 1) << 5) | ((h->m & 1) << 4) |
			   ((h->k & 1) << 3) | h->flags);
	put16(buf + 4, h->frag_id);
	put16(buf + 6, (uint16_t)(h->frag_off << 3));

	if (h->m) {
		buf[off] = h->radio_mac_len;
		memcpy(buf + off + 1, h->radio_mac, h->radio_mac_len);
		off += pad4(1 + h->radio_mac_len);
	}

	if (h->w) {
		buf[off] = (uint8_t)h->wsi_len;
		if (h->wsi_len)
			memcpy(buf + off + 1, h->wsi, h->wsi_len);
		off += pad4(1 + h->wsi_len);
	}

	return (int)n;
}

/** @brief Capwap ctrl decode. */
int capwap_ctrl_decode(const uint8_t *buf, size_t len, struct capwap_ctrl *c)
{
	if (len < CAPWAP_CTRL_HDR_LEN)
		return CAPWAP_E_SHORT;

	c->msg_type = get32(buf);
	c->seq = buf[4];
	c->elem_len = get16(buf + 5);
	c->flags = buf[7];

	if (c->elem_len != len - CAPWAP_CTRL_HDR_LEN)
		return CAPWAP_E_LENGTH;

	return CAPWAP_CTRL_HDR_LEN;
}

/** @brief Capwap ctrl encode. */
int capwap_ctrl_encode(uint8_t *buf, size_t cap, const struct capwap_ctrl *c)
{
	if (cap < CAPWAP_CTRL_HDR_LEN)
		return CAPWAP_E_SPACE;

	put32(buf, c->msg_type);
	buf[4] = c->seq;
	put16(buf + 5, c->elem_len);
	buf[7] = c->flags;

	return CAPWAP_CTRL_HDR_LEN;
}

/** @brief Capwap elem next. */
int capwap_elem_next(const uint8_t *buf, size_t len, size_t *off,
		     struct capwap_elem *e)
{
	size_t rem;

	if (*off == len)
		return 0;
	rem = len - *off;
	if (rem < CAPWAP_ELEM_HDR_LEN)
		return CAPWAP_E_SHORT;

	e->type = get16(buf + *off);
	e->len = get16(buf + *off + 2);
	if (e->type == 0)
		return CAPWAP_E_FIELD;
	if (e->len > rem - CAPWAP_ELEM_HDR_LEN)
		return CAPWAP_E_LENGTH;

	e->value = buf + *off + CAPWAP_ELEM_HDR_LEN;
	*off += CAPWAP_ELEM_HDR_LEN + e->len;
	return 1;
}

/** @brief Capwap elem put. */
int capwap_elem_put(uint8_t *buf, size_t cap, size_t *off, uint16_t type,
		    const uint8_t *value, uint16_t len)
{
	if (type == 0)
		return CAPWAP_E_FIELD;
	if (cap - *off < (size_t)CAPWAP_ELEM_HDR_LEN + len)
		return CAPWAP_E_SPACE;

	put16(buf + *off, type);
	put16(buf + *off + 2, len);
	if (len)
		memcpy(buf + *off + CAPWAP_ELEM_HDR_LEN, value, len);
	*off += CAPWAP_ELEM_HDR_LEN + len;
	return CAPWAP_OK;
}

/** @brief Capwap elem put result. */
int capwap_elem_put_result(uint8_t *buf, size_t cap, size_t *off,
			   uint32_t code)
{
	uint8_t v[4];

	put32(v, code);
	/** @brief Capwap elem put. */
	return capwap_elem_put(buf, cap, off, CAPWAP_ELEM_RESULT_CODE, v, 4);
}

/** @brief Capwap elem get result. */
int capwap_elem_get_result(const struct capwap_elem *e, uint32_t *code)
{
	if (e->type != CAPWAP_ELEM_RESULT_CODE || e->len != 4)
		return CAPWAP_E_FIELD;
	*code = get32(e->value);
	return CAPWAP_OK;
}
