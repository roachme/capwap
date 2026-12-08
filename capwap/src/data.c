#include <string.h>

#include "bytes.h"
#include "capwap/data.h"

/** @brief Capwap keepalive encode. */
int capwap_keepalive_encode(uint8_t *buf, size_t cap,
			    const uint8_t session_id[16])
{
	struct capwap_hdr h;
	int n;

	memset(&h, 0, sizeof(h));
	h.k = 1;
	n = capwap_hdr_encode(buf, cap, &h);
	if (n < 0)
		return n;
	if (cap - (size_t)n < 2 + CAPWAP_ELEM_HDR_LEN + 16)
		return CAPWAP_E_SPACE;

	put16(buf + n, CAPWAP_ELEM_HDR_LEN + 16);
	put16(buf + n + 2, CAPWAP_ELEM_SESSION_ID);
	put16(buf + n + 4, 16);
	memcpy(buf + n + 6, session_id, 16);
	return n + 2 + CAPWAP_ELEM_HDR_LEN + 16;
}

/** @brief Capwap keepalive decode. */
int capwap_keepalive_decode(const uint8_t *buf, size_t len,
			    uint8_t session_id[16])
{
	struct capwap_hdr h;
	struct capwap_elem e;
	size_t off = 0, mel;
	int hl, rc, found = 0;

	hl = capwap_hdr_decode(buf, len, &h);
	if (hl < 0)
		return hl;
	if (!h.k)
		return CAPWAP_E_MSG;
	if (len - (size_t)hl < 2)
		return CAPWAP_E_SHORT;
	mel = get16(buf + hl);
	if (len - (size_t)hl - 2 != mel)
		return CAPWAP_E_LENGTH;

	while ((rc = capwap_elem_next(buf + hl + 2, mel, &off, &e)) > 0) {
		if (e.type == CAPWAP_ELEM_SESSION_ID) {
			if (e.len != 16)
				return CAPWAP_E_FIELD;
			memcpy(session_id, e.value, 16);
			found = 1;
		}
	}
	if (rc < 0)
		return rc;
	return found ? CAPWAP_OK : CAPWAP_E_MSG;
}

/** @brief Capwap data encode. */
int capwap_data_encode(uint8_t *buf, size_t cap, uint8_t rid, int native,
		       const uint8_t *frame, size_t flen)
{
	struct capwap_hdr h;
	int n;

	memset(&h, 0, sizeof(h));
	h.rid = rid;
	h.wbid = CAPWAP_WBID_IEEE80211;
	h.t = native ? 1 : 0;
	n = capwap_hdr_encode(buf, cap, &h);
	if (n < 0)
		return n;
	if (cap - (size_t)n < flen)
		return CAPWAP_E_SPACE;
	if (flen)
		memcpy(buf + n, frame, flen);
	return n + (int)flen;
}

/** @brief Capwap data decode. */
int capwap_data_decode(const uint8_t *buf, size_t len, struct capwap_hdr *h,
		       const uint8_t **frame, size_t *flen)
{
	int hl = capwap_hdr_decode(buf, len, h);

	if (hl < 0)
		return hl;
	if (h->k)
		return CAPWAP_E_MSG;
	if (h->f)
		return CAPWAP_E_FIELD;
	if (h->wbid != CAPWAP_WBID_IEEE80211)
		return CAPWAP_E_MSG;
	*frame = buf + hl;
	*flen = len - (size_t)hl;
	return CAPWAP_OK;
}
