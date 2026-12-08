#include <string.h>

#include "capwap/frag.h"
#include "capwap/wire.h"

/* Fragment offsets are counted in 8-byte units, and every fragment except the
 * last must be a multiple of 8 bytes. */
#define UNIT	8

/** @brief Capwap frag next. */
int capwap_frag_next(const uint8_t *dgram, size_t len, size_t *off,
		     uint16_t frag_id, size_t mtu, uint8_t *out, size_t cap)
{
	struct capwap_hdr h;
	size_t body, chunk, n;
	int hl, hn;

	hl = capwap_hdr_decode(dgram, len, &h);
	if (hl < 0)
		return hl;
	if (h.f)
		return CAPWAP_E_FIELD;
	body = len - (size_t)hl;
	if (*off >= body)
		return 0;

	if (len <= mtu) {
		if (cap < len)
			return CAPWAP_E_SPACE;
		memcpy(out, dgram, len);
		*off = (size_t)-1;
		return (int)len;
	}

	if (mtu <= (size_t)hl)
		return CAPWAP_E_FIELD;
	chunk = (mtu - (size_t)hl) & ~(size_t)(UNIT - 1);
	if (!chunk)
		return CAPWAP_E_FIELD;

	n = body - *off;
	if (n > chunk)
		n = chunk;
	if ((size_t)hl + n > cap)
		return CAPWAP_E_SPACE;

	h.f = 1;
	h.l = (*off + n == body);
	h.frag_id = frag_id;
	h.frag_off = (uint16_t)(*off / UNIT);
	hn = capwap_hdr_encode(out, cap, &h);
	if (hn != hl)
		return CAPWAP_E_FIELD;
	memcpy(out + hl, dgram + hl + *off, n);
	*off += n;
	return hl + (int)n;
}

/** @brief Reset. */
static void reset(struct capwap_reasm *r)
{
	r->have_hdr = 0;
	r->total = 0;
	memset(r->blocks, 0, sizeof(r->blocks));
}

/** @brief Block set. */
static int block_set(const struct capwap_reasm *r, size_t b)
{
	return (r->blocks[b / 8] >> (b % 8)) & 1;
}

/** @brief Block mark. */
static void block_mark(struct capwap_reasm *r, size_t b)
{
	r->blocks[b / 8] |= (uint8_t)(1u << (b % 8));
}

/** @brief Capwap reasm feed. */
int capwap_reasm_feed(struct capwap_reasm *r, const uint8_t *d, size_t n,
		      const uint8_t **dgram, size_t *dlen)
{
	struct capwap_hdr h, full;
	size_t off, len, b, nblocks;
	int hl, hn;

	hl = capwap_hdr_decode(d, n, &h);
	if (hl < 0)
		return hl;
	if (!h.f) {
		*dgram = d;
		*dlen = n;
		return 1;
	}

	if (!r->active || r->id != h.frag_id) {
		reset(r);
		r->active = 1;
		r->id = h.frag_id;
	}
	if (!r->have_hdr) {
		if ((size_t)hl > CAPWAP_HDR_MAX)
			return CAPWAP_E_FIELD;
		memcpy(r->hdr, d, (size_t)hl);
		r->hlen = (size_t)hl;
		r->have_hdr = 1;
	} else if ((size_t)hl != r->hlen) {
		return CAPWAP_E_FIELD;
	}

	off = (size_t)h.frag_off * UNIT;
	len = n - (size_t)hl;
	if (!len)
		return CAPWAP_E_FIELD;
	if (off + len > CAPWAP_MSG_MAX)
		return CAPWAP_E_LENGTH;
	if (!h.l && len % UNIT)
		return CAPWAP_E_FIELD;

	memcpy(r->body + off, d + hl, len);
	for (b = off / UNIT; b < (off + len + UNIT - 1) / UNIT; b++)
		block_mark(r, b);
	if (h.l) {
		if (r->total && r->total != off + len)
			return CAPWAP_E_FIELD;
		r->total = off + len;
	}
	if (!r->total)
		return 0;

	nblocks = (r->total + UNIT - 1) / UNIT;
	for (b = 0; b < nblocks; b++)
		if (!block_set(r, b))
			return 0;

	/* Complete. Rebuild the header without the fragment fields. */
	if (capwap_hdr_decode(r->hdr, r->hlen, &full) < 0)
		return CAPWAP_E_FIELD;
	full.f = 0;
	full.l = 0;
	full.frag_id = 0;
	full.frag_off = 0;
	hn = capwap_hdr_encode(r->out, sizeof(r->out), &full);
	if (hn < 0)
		return hn;
	memcpy(r->out + hn, r->body, r->total);
	r->active = 0;
	*dgram = r->out;
	*dlen = (size_t)hn + r->total;
	return 1;
}
