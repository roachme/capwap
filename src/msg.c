#include <string.h>

#include "bytes.h"
#include "capwap/msg.h"

#define TRY(x)								\
	do {								\
		int _r = (x);						\
		if (_r < 0)						\
			return _r;					\
	} while (0)

#define MSG_DISCOVERY_REQ_TYPE	CAPWAP_MSG_DISCOVERY_REQ
#define MSG_DISCOVERY_RESP_TYPE	CAPWAP_MSG_DISCOVERY_RESP
#define MSG_JOIN_REQ_TYPE	CAPWAP_MSG_JOIN_REQ
#define MSG_JOIN_RESP_TYPE	CAPWAP_MSG_JOIN_RESP

#define BOARD_MODEL	0
#define BOARD_SERIAL	1

#define DESC_HW		0
#define DESC_SW		1
#define DESC_BOOT	2

#define STR_MAX		1024

#define SEEN_DISC	(1u << 0)
#define SEEN_BOARD	(1u << 1)
#define SEEN_DESC	(1u << 2)
#define SEEN_TUNNEL	(1u << 3)
#define SEEN_MAC	(1u << 4)
#define SEEN_RADIO	(1u << 5)
#define SEEN_NAME	(1u << 6)
#define SEEN_LOC	(1u << 7)
#define SEEN_SESSION	(1u << 8)
#define SEEN_ECN	(1u << 9)
#define SEEN_LOCAL	(1u << 10)
#define SEEN_ACDESC	(1u << 11)
#define SEEN_ACNAME	(1u << 12)
#define SEEN_CTRL	(1u << 13)
#define SEEN_RESULT	(1u << 14)

struct enc {
	uint8_t *buf;
	size_t cap;
	size_t off;
};

static int put(struct enc *e, const void *p, size_t n)
{
	if (e->cap - e->off < n)
		return CAPWAP_E_SPACE;
	if (n)
		memcpy(e->buf + e->off, p, n);
	e->off += n;
	return CAPWAP_OK;
}

static int put_u8(struct enc *e, uint8_t v)
{
	return put(e, &v, 1);
}

static int put_u16(struct enc *e, uint16_t v)
{
	uint8_t b[2];

	put16(b, v);
	return put(e, b, 2);
}

static int put_u32(struct enc *e, uint32_t v)
{
	uint8_t b[4];

	put32(b, v);
	return put(e, b, 4);
}

static int elem_bytes(struct enc *e, uint16_t type, const void *p, size_t n)
{
	if (n > STR_MAX)
		return CAPWAP_E_FIELD;
	return capwap_elem_put(e->buf, e->cap, &e->off, type, p, (uint16_t)n);
}

static int elem_u8(struct enc *e, uint16_t type, uint8_t v)
{
	return elem_bytes(e, type, &v, 1);
}

static int elem_str(struct enc *e, uint16_t type, struct capwap_str s)
{
	if (!s.len)
		return CAPWAP_E_FIELD;
	return elem_bytes(e, type, s.p, s.len);
}

/* Opens a TLV whose length is filled in by tlv_end(). Used for the
 * nested elements that the generic helpers above do not cover. */
static int tlv_begin(struct enc *e, uint16_t type, size_t *start)
{
	*start = e->off;
	TRY(put_u16(e, type));
	return put_u16(e, 0);
}

static int tlv_end(struct enc *e, size_t start)
{
	size_t n = e->off - start - CAPWAP_ELEM_HDR_LEN;

	if (n > 0xffff)
		return CAPWAP_E_FIELD;
	put16(e->buf + start + 2, (uint16_t)n);
	return CAPWAP_OK;
}

static int msg_begin(struct enc *e)
{
	struct capwap_hdr h = {0};
	int n;

	h.wbid = CAPWAP_WBID_IEEE80211;
	n = capwap_hdr_encode(e->buf, e->cap, &h);
	if (n < 0)
		return n;
	if (e->cap - (size_t)n < CAPWAP_CTRL_HDR_LEN)
		return CAPWAP_E_SPACE;
	e->off = (size_t)n + CAPWAP_CTRL_HDR_LEN;
	return CAPWAP_OK;
}

static int msg_end(struct enc *e, uint32_t type, uint8_t seq)
{
	struct capwap_ctrl c = {0};
	size_t elen = e->off - CAPWAP_HDR_LEN - CAPWAP_CTRL_HDR_LEN;

	if (elen > 0xffff)
		return CAPWAP_E_FIELD;
	c.msg_type = type;
	c.seq = seq;
	c.elem_len = (uint16_t)elen;
	TRY(capwap_ctrl_encode(e->buf + CAPWAP_HDR_LEN, e->cap - CAPWAP_HDR_LEN, &c));
	return (int)e->off;
}

static int enc_board(struct enc *e, const struct capwap_wtp *w)
{
	size_t start, sub;

	TRY(tlv_begin(e, CAPWAP_ELEM_WTP_BOARD_DATA, &start));
	TRY(put_u32(e, w->vendor_id));

	TRY(tlv_begin(e, BOARD_MODEL, &sub));
	TRY(put(e, w->model.p, w->model.len));
	TRY(tlv_end(e, sub));

	TRY(tlv_begin(e, BOARD_SERIAL, &sub));
	TRY(put(e, w->serial.p, w->serial.len));
	TRY(tlv_end(e, sub));

	return tlv_end(e, start);
}

static int enc_desc_sub(struct enc *e, uint16_t type, struct capwap_str s)
{
	TRY(put_u32(e, 0));
	TRY(put_u16(e, type));
	TRY(put_u16(e, (uint16_t)s.len));
	return put(e, s.p, s.len);
}

static int enc_descriptor(struct enc *e, const struct capwap_wtp *w)
{
	size_t start;

	TRY(tlv_begin(e, CAPWAP_ELEM_WTP_DESCRIPTOR, &start));
	TRY(put_u8(e, w->max_radios));
	TRY(put_u8(e, w->radios_in_use));
	TRY(put_u8(e, 1));
	TRY(put_u8(e, w->wbid & 0x1f));
	TRY(put_u16(e, w->enc_caps));
	TRY(enc_desc_sub(e, DESC_HW, w->hw_version));
	TRY(enc_desc_sub(e, DESC_SW, w->sw_version));
	TRY(enc_desc_sub(e, DESC_BOOT, w->boot_version));
	return tlv_end(e, start);
}

static int enc_radios(struct enc *e, const struct capwap_radio *r, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		size_t start;

		TRY(tlv_begin(e, CAPWAP_ELEM_80211_RADIO_INFO, &start));
		TRY(put_u8(e, r[i].rid));
		TRY(put_u32(e, r[i].type));
		TRY(tlv_end(e, start));
	}
	return CAPWAP_OK;
}

static int enc_wtp_common(struct enc *e, const struct capwap_wtp *w)
{
	TRY(enc_board(e, w));
	TRY(enc_descriptor(e, w));
	TRY(elem_u8(e, CAPWAP_ELEM_WTP_FRAME_TUNNEL, w->frame_tunnel));
	TRY(elem_u8(e, CAPWAP_ELEM_WTP_MAC_TYPE, w->mac_type));
	return enc_radios(e, w->radios, w->nradios);
}

static int enc_ac_desc(struct enc *e, const struct capwap_ac *a)
{
	uint8_t v[12];

	put16(v, a->stations);
	put16(v + 2, a->station_limit);
	put16(v + 4, a->active_wtps);
	put16(v + 6, a->max_wtps);
	v[8] = a->security;
	v[9] = 0;
	v[10] = 0;
	v[11] = a->dtls_policy;
	return elem_bytes(e, CAPWAP_ELEM_AC_DESCRIPTOR, v, sizeof(v));
}

static int enc_ctrl(struct enc *e, const struct capwap_ac *a)
{
	size_t i;

	if (!a->nctrl)
		return CAPWAP_E_MSG;
	for (i = 0; i < a->nctrl; i++) {
		uint8_t v[6];

		memcpy(v, a->ctrl[i].addr, 4);
		put16(v + 4, a->ctrl[i].wtp_count);
		TRY(elem_bytes(e, CAPWAP_ELEM_CTRL_IPV4, v, sizeof(v)));
	}
	return CAPWAP_OK;
}

int capwap_discovery_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				const struct capwap_wtp *w)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	TRY(elem_u8(&e, CAPWAP_ELEM_DISCOVERY_TYPE, w->discovery_type));
	TRY(enc_wtp_common(&e, w));
	return msg_end(&e, MSG_DISCOVERY_REQ_TYPE, seq);
}

int capwap_join_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
			   const struct capwap_wtp *w)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	TRY(enc_wtp_common(&e, w));
	TRY(elem_str(&e, CAPWAP_ELEM_WTP_NAME, w->name));
	TRY(elem_str(&e, CAPWAP_ELEM_LOCATION_DATA, w->location));
	TRY(elem_bytes(&e, CAPWAP_ELEM_SESSION_ID, w->session_id, 16));
	TRY(elem_u8(&e, CAPWAP_ELEM_ECN_SUPPORT, w->ecn));
	TRY(elem_bytes(&e, CAPWAP_ELEM_LOCAL_IPV4, w->local_ipv4, 4));
	return msg_end(&e, MSG_JOIN_REQ_TYPE, seq);
}

int capwap_discovery_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				 const struct capwap_ac *a)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	TRY(enc_ac_desc(&e, a));
	TRY(elem_str(&e, CAPWAP_ELEM_AC_NAME, a->name));
	TRY(enc_radios(&e, a->radios, a->nradios));
	TRY(enc_ctrl(&e, a));
	return msg_end(&e, MSG_DISCOVERY_RESP_TYPE, seq);
}

int capwap_join_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
			    const struct capwap_ac *a)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	TRY(capwap_elem_put_result(e.buf, e.cap, &e.off, a->result_code));
	TRY(enc_ac_desc(&e, a));
	TRY(elem_str(&e, CAPWAP_ELEM_AC_NAME, a->name));
	TRY(enc_radios(&e, a->radios, a->nradios));
	TRY(elem_u8(&e, CAPWAP_ELEM_ECN_SUPPORT, a->ecn));
	TRY(enc_ctrl(&e, a));
	TRY(elem_bytes(&e, CAPWAP_ELEM_LOCAL_IPV4, a->local_ipv4, 4));
	return msg_end(&e, MSG_JOIN_RESP_TYPE, seq);
}

/* Sub-elements inside WTP Board Data and WTP Descriptor allow type 0,
 * which the generic element walker rejects, so they get their own loop. */
static int sub_next(const uint8_t *p, size_t n, size_t *off, uint16_t *type,
		    uint16_t *len, const uint8_t **val)
{
	if (*off == n)
		return 0;
	if (n - *off < CAPWAP_ELEM_HDR_LEN)
		return CAPWAP_E_SHORT;
	*type = get16(p + *off);
	*len = get16(p + *off + 2);
	if (*len > n - *off - CAPWAP_ELEM_HDR_LEN)
		return CAPWAP_E_LENGTH;
	*val = p + *off + CAPWAP_ELEM_HDR_LEN;
	*off += CAPWAP_ELEM_HDR_LEN + *len;
	return 1;
}

static struct capwap_str str_of(const uint8_t *p, size_t n)
{
	return (struct capwap_str){ p, n };
}

static int dec_board(const struct capwap_elem *e, struct capwap_wtp *w)
{
	const uint8_t *val;
	uint16_t type, len;
	size_t off = 4;
	int r;

	if (e->len < 4)
		return CAPWAP_E_FIELD;
	w->vendor_id = get32(e->value);
	while ((r = sub_next(e->value, e->len, &off, &type, &len, &val)) > 0) {
		if (type == BOARD_MODEL)
			w->model = str_of(val, len);
		else if (type == BOARD_SERIAL)
			w->serial = str_of(val, len);
	}
	return r < 0 ? r : CAPWAP_OK;
}

static int dec_descriptor(const struct capwap_elem *e, struct capwap_wtp *w)
{
	const uint8_t *p = e->value;
	size_t off, n = e->len;

	if (n < 3)
		return CAPWAP_E_FIELD;
	w->max_radios = p[0];
	w->radios_in_use = p[1];
	if (p[2] < 1 || n < 3 + 3 * (size_t)p[2])
		return CAPWAP_E_FIELD;
	w->wbid = p[3] & 0x1f;
	w->enc_caps = get16(p + 4);

	/* Descriptor sub-elements: vendor ID (4), type (2), length (2). */
	off = 3 + 3 * (size_t)p[2];
	while (off < n) {
		uint32_t vendor;
		uint16_t type, len;

		if (n - off < 8)
			return CAPWAP_E_SHORT;
		vendor = get32(p + off);
		type = get16(p + off + 4);
		len = get16(p + off + 6);
		if (len > n - off - 8)
			return CAPWAP_E_LENGTH;
		if (vendor == 0) {
			struct capwap_str s = str_of(p + off + 8, len);

			if (type == DESC_HW)
				w->hw_version = s;
			else if (type == DESC_SW)
				w->sw_version = s;
			else if (type == DESC_BOOT)
				w->boot_version = s;
		}
		off += 8 + len;
	}
	return CAPWAP_OK;
}

static int dec_wtp_elem(const struct capwap_elem *e, struct capwap_wtp *w,
			uint32_t *seen)
{
	int r = CAPWAP_OK;

	switch (e->type) {
	case CAPWAP_ELEM_DISCOVERY_TYPE:
		if (e->len != 1)
			return CAPWAP_E_FIELD;
		w->discovery_type = e->value[0];
		*seen |= SEEN_DISC;
		break;
	case CAPWAP_ELEM_WTP_BOARD_DATA:
		r = dec_board(e, w);
		*seen |= SEEN_BOARD;
		break;
	case CAPWAP_ELEM_WTP_DESCRIPTOR:
		r = dec_descriptor(e, w);
		*seen |= SEEN_DESC;
		break;
	case CAPWAP_ELEM_WTP_FRAME_TUNNEL:
		if (e->len != 1)
			return CAPWAP_E_FIELD;
		w->frame_tunnel = e->value[0];
		*seen |= SEEN_TUNNEL;
		break;
	case CAPWAP_ELEM_WTP_MAC_TYPE:
		if (e->len != 1)
			return CAPWAP_E_FIELD;
		w->mac_type = e->value[0];
		*seen |= SEEN_MAC;
		break;
	case CAPWAP_ELEM_80211_RADIO_INFO:
		if (e->len != 5 || e->value[0] < 1 || e->value[0] > 31)
			return CAPWAP_E_FIELD;
		if (w->nradios == CAPWAP_MAX_RADIOS)
			return CAPWAP_E_FIELD;
		w->radios[w->nradios].rid = e->value[0];
		w->radios[w->nradios].type = e->value[4];
		w->nradios++;
		*seen |= SEEN_RADIO;
		break;
	case CAPWAP_ELEM_WTP_NAME:
		w->name = str_of(e->value, e->len);
		*seen |= SEEN_NAME;
		break;
	case CAPWAP_ELEM_LOCATION_DATA:
		w->location = str_of(e->value, e->len);
		*seen |= SEEN_LOC;
		break;
	case CAPWAP_ELEM_SESSION_ID:
		if (e->len != 16)
			return CAPWAP_E_FIELD;
		memcpy(w->session_id, e->value, 16);
		*seen |= SEEN_SESSION;
		break;
	case CAPWAP_ELEM_ECN_SUPPORT:
		if (e->len != 1)
			return CAPWAP_E_FIELD;
		w->ecn = e->value[0];
		*seen |= SEEN_ECN;
		break;
	case CAPWAP_ELEM_LOCAL_IPV4:
		if (e->len != 4)
			return CAPWAP_E_FIELD;
		memcpy(w->local_ipv4, e->value, 4);
		*seen |= SEEN_LOCAL;
		break;
	default:
		break;
	}
	return r;
}

static int check_wtp(const struct capwap_wtp *w, uint32_t seen, uint32_t need)
{
	if ((seen & need) != need)
		return CAPWAP_E_MSG;
	if ((need & SEEN_BOARD) &&
	    (!w->vendor_id || !w->model.len || !w->serial.len))
		return CAPWAP_E_MSG;
	if ((need & SEEN_DESC) &&
	    (!w->hw_version.len || !w->sw_version.len || !w->boot_version.len))
		return CAPWAP_E_MSG;
	if ((need & SEEN_RADIO) && !w->nradios)
		return CAPWAP_E_MSG;
	if ((need & SEEN_NAME) && !w->name.len)
		return CAPWAP_E_MSG;
	if ((need & SEEN_LOC) && !w->location.len)
		return CAPWAP_E_MSG;
	return CAPWAP_OK;
}

static int dec_ac_elem(const struct capwap_elem *e, struct capwap_ac *a,
		       uint32_t *seen)
{
	const uint8_t *p = e->value;

	switch (e->type) {
	case CAPWAP_ELEM_AC_DESCRIPTOR:
		if (e->len < 12)
			return CAPWAP_E_FIELD;
		a->stations = get16(p);
		a->station_limit = get16(p + 2);
		a->active_wtps = get16(p + 4);
		a->max_wtps = get16(p + 6);
		a->security = p[8];
		a->dtls_policy = p[11];
		*seen |= SEEN_ACDESC;
		break;
	case CAPWAP_ELEM_AC_NAME:
		a->name = str_of(p, e->len);
		*seen |= SEEN_ACNAME;
		break;
	case CAPWAP_ELEM_80211_RADIO_INFO:
		if (e->len != 5 || p[0] < 1 || p[0] > 31)
			return CAPWAP_E_FIELD;
		if (a->nradios == CAPWAP_MAX_RADIOS)
			return CAPWAP_E_FIELD;
		a->radios[a->nradios].rid = p[0];
		a->radios[a->nradios].type = p[4];
		a->nradios++;
		*seen |= SEEN_RADIO;
		break;
	case CAPWAP_ELEM_CTRL_IPV4:
		if (e->len != 6)
			return CAPWAP_E_FIELD;
		if (a->nctrl < CAPWAP_MAX_CTRL_ADDRS) {
			memcpy(a->ctrl[a->nctrl].addr, p, 4);
			a->ctrl[a->nctrl].wtp_count = get16(p + 4);
			a->nctrl++;
		}
		*seen |= SEEN_CTRL;
		break;
	case CAPWAP_ELEM_ECN_SUPPORT:
		if (e->len != 1)
			return CAPWAP_E_FIELD;
		a->ecn = p[0];
		*seen |= SEEN_ECN;
		break;
	case CAPWAP_ELEM_LOCAL_IPV4:
		if (e->len != 4)
			return CAPWAP_E_FIELD;
		memcpy(a->local_ipv4, p, 4);
		*seen |= SEEN_LOCAL;
		break;
	case CAPWAP_ELEM_RESULT_CODE:
		TRY(capwap_elem_get_result(e, &a->result_code));
		*seen |= SEEN_RESULT;
		break;
	default:
		break;
	}
	return CAPWAP_OK;
}

int capwap_msg_parse(const uint8_t *buf, size_t len, struct capwap_ctrl *c,
		     const uint8_t **el, size_t *eln)
{
	struct capwap_hdr h;
	int hl, r;

	hl = capwap_hdr_decode(buf, len, &h);
	if (hl < 0)
		return hl;
	if (h.f)
		return CAPWAP_E_FIELD;
	r = capwap_ctrl_decode(buf + hl, len - hl, c);
	if (r < 0)
		return r;
	*el = buf + hl + CAPWAP_CTRL_HDR_LEN;
	*eln = c->elem_len;
	return CAPWAP_OK;
}

static int ctrl_open(const uint8_t *buf, size_t len, uint32_t want,
		     struct capwap_ctrl *c, const uint8_t **el, size_t *eln)
{
	TRY(capwap_msg_parse(buf, len, c, el, eln));
	if (c->msg_type != want)
		return CAPWAP_E_MSG;
	return CAPWAP_OK;
}

int capwap_echo_req_encode(uint8_t *buf, size_t cap, uint8_t seq)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	return msg_end(&e, CAPWAP_MSG_ECHO_REQ, seq);
}

int capwap_echo_resp_encode(uint8_t *buf, size_t cap, uint8_t seq)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	return msg_end(&e, CAPWAP_MSG_ECHO_RESP, seq);
}

static int walk_wtp(const uint8_t *el, size_t eln, struct capwap_wtp *w,
		    uint32_t *seen)
{
	struct capwap_elem e;
	size_t off = 0;
	int r;

	while ((r = capwap_elem_next(el, eln, &off, &e)) > 0)
		TRY(dec_wtp_elem(&e, w, seen));
	return r;
}

static int walk_ac(const uint8_t *el, size_t eln, struct capwap_ac *a,
		   uint32_t *seen)
{
	struct capwap_elem e;
	size_t off = 0;
	int r;

	while ((r = capwap_elem_next(el, eln, &off, &e)) > 0)
		TRY(dec_ac_elem(&e, a, seen));
	return r;
}

static int wtp_decode(const uint8_t *buf, size_t len, uint32_t want,
		      struct capwap_ctrl *c, struct capwap_wtp *w,
		      uint32_t need)
{
	const uint8_t *el;
	size_t eln;
	uint32_t seen = 0;
	int r;

	TRY(ctrl_open(buf, len, want, c, &el, &eln));
	memset(w, 0, sizeof(*w));
	r = walk_wtp(el, eln, w, &seen);
	if (r < 0)
		return r;
	return check_wtp(w, seen, need);
}

static int ac_decode(const uint8_t *buf, size_t len, uint32_t want,
		     struct capwap_ctrl *c, struct capwap_ac *a,
		     uint32_t need)
{
	const uint8_t *el;
	size_t eln;
	uint32_t seen = 0;
	int r;

	TRY(ctrl_open(buf, len, want, c, &el, &eln));
	memset(a, 0, sizeof(*a));
	r = walk_ac(el, eln, a, &seen);
	if (r < 0)
		return r;
	if ((seen & need) != need)
		return CAPWAP_E_MSG;
	if ((need & SEEN_ACNAME) && !a->name.len)
		return CAPWAP_E_MSG;
	if ((need & SEEN_RADIO) && !a->nradios)
		return CAPWAP_E_MSG;
	return CAPWAP_OK;
}

#define DISC_REQ_NEED	(SEEN_DISC | SEEN_BOARD | SEEN_DESC | SEEN_TUNNEL | \
			 SEEN_MAC | SEEN_RADIO)
#define JOIN_REQ_NEED	(SEEN_BOARD | SEEN_DESC | SEEN_TUNNEL | SEEN_MAC | \
			 SEEN_RADIO | SEEN_NAME | SEEN_LOC | SEEN_SESSION | \
			 SEEN_ECN | SEEN_LOCAL)
#define DISC_RESP_NEED	(SEEN_ACDESC | SEEN_ACNAME | SEEN_RADIO | SEEN_CTRL)
#define JOIN_RESP_NEED	(SEEN_RESULT | SEEN_ACDESC | SEEN_ACNAME | \
			 SEEN_RADIO | SEEN_ECN | SEEN_CTRL | SEEN_LOCAL)

int capwap_discovery_req_decode(const uint8_t *buf, size_t len,
				struct capwap_ctrl *c, struct capwap_wtp *w)
{
	return wtp_decode(buf, len, MSG_DISCOVERY_REQ_TYPE, c, w, DISC_REQ_NEED);
}

int capwap_join_req_decode(const uint8_t *buf, size_t len,
			   struct capwap_ctrl *c, struct capwap_wtp *w)
{
	return wtp_decode(buf, len, MSG_JOIN_REQ_TYPE, c, w, JOIN_REQ_NEED);
}

int capwap_discovery_resp_decode(const uint8_t *buf, size_t len,
				 struct capwap_ctrl *c, struct capwap_ac *a)
{
	return ac_decode(buf, len, MSG_DISCOVERY_RESP_TYPE, c, a, DISC_RESP_NEED);
}

int capwap_join_resp_decode(const uint8_t *buf, size_t len,
			    struct capwap_ctrl *c, struct capwap_ac *a)
{
	return ac_decode(buf, len, MSG_JOIN_RESP_TYPE, c, a, JOIN_RESP_NEED);
}
