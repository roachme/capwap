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
#define SEEN_ADMIN	(1u << 15)
#define SEEN_STATS	(1u << 16)
#define SEEN_REBOOT	(1u << 17)
#define SEEN_TIMERS	(1u << 18)
#define SEEN_DECRYPT	(1u << 19)
#define SEEN_IDLE	(1u << 20)
#define SEEN_FALLBACK	(1u << 21)
#define SEEN_ACLIST	(1u << 22)
#define SEEN_ACINFO	(1u << 23)

/** Internal structure enc. */
struct enc {
/**< Destination buffer for encoded bytes. */
	uint8_t *buf;
/**< Capacity of @p buf in bytes. */
	size_t cap;
/**< Current write offset in @p buf. */
	size_t off;
};

/** @brief Put. */
static int put(struct enc *e, const void *p, size_t n)
{
	if (e->cap - e->off < n)
		return CAPWAP_E_SPACE;
	if (n)
		memcpy(e->buf + e->off, p, n);
	e->off += n;
	return CAPWAP_OK;
}

/** @brief Put u8. */
static int put_u8(struct enc *e, uint8_t v)
{
	/** @brief Put. */
	return put(e, &v, 1);
}

/** @brief Put u16. */
static int put_u16(struct enc *e, uint16_t v)
{
	uint8_t b[2];

	put16(b, v);
	/** @brief Put. */
	return put(e, b, 2);
}

/** @brief Put u32. */
static int put_u32(struct enc *e, uint32_t v)
{
	uint8_t b[4];

	put32(b, v);
	/** @brief Put. */
	return put(e, b, 4);
}

/** @brief Elem bytes. */
static int elem_bytes(struct enc *e, uint16_t type, const void *p, size_t n)
{
	if (n > STR_MAX)
		return CAPWAP_E_FIELD;
	/** @brief Capwap elem put. */
	return capwap_elem_put(e->buf, e->cap, &e->off, type, p, (uint16_t)n);
}

/** @brief Elem u8. */
static int elem_u8(struct enc *e, uint16_t type, uint8_t v)
{
	/** @brief Elem bytes. */
	return elem_bytes(e, type, &v, 1);
}

/** @brief Elem str. */
static int elem_str(struct enc *e, uint16_t type, struct capwap_str s)
{
	if (!s.len)
		return CAPWAP_E_FIELD;
	/** @brief Elem bytes. */
	return elem_bytes(e, type, s.p, s.len);
}

/* Opens a TLV whose length is filled in by tlv_end(). Used for the
 * nested elements that the generic helpers above do not cover. */
/** @brief Tlv begin. */
static int tlv_begin(struct enc *e, uint16_t type, size_t *start)
{
	*start = e->off;
	TRY(put_u16(e, type));
	/** @brief Put u16. */
	return put_u16(e, 0);
}

/** @brief Tlv end. */
static int tlv_end(struct enc *e, size_t start)
{
	size_t n = e->off - start - CAPWAP_ELEM_HDR_LEN;

	if (n > 0xffff)
		return CAPWAP_E_FIELD;
	put16(e->buf + start + 2, (uint16_t)n);
	return CAPWAP_OK;
}

/** @brief Msg begin. */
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

/** @brief Msg end. */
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

/** @brief Enc board. */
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

	/** @brief Tlv end. */
	return tlv_end(e, start);
}

/** @brief Enc desc sub. */
static int enc_desc_sub(struct enc *e, uint16_t type, struct capwap_str s)
{
	TRY(put_u32(e, 0));
	TRY(put_u16(e, type));
	TRY(put_u16(e, (uint16_t)s.len));
	/** @brief Put. */
	return put(e, s.p, s.len);
}

/** @brief Enc descriptor. */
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
	/** @brief Tlv end. */
	return tlv_end(e, start);
}

/** @brief Enc radios. */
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

/** @brief Enc wtp common. */
static int enc_wtp_common(struct enc *e, const struct capwap_wtp *w)
{
	TRY(enc_board(e, w));
	TRY(enc_descriptor(e, w));
	TRY(elem_u8(e, CAPWAP_ELEM_WTP_FRAME_TUNNEL, w->frame_tunnel));
	TRY(elem_u8(e, CAPWAP_ELEM_WTP_MAC_TYPE, w->mac_type));
	/** @brief Enc radios. */
	return enc_radios(e, w->radios, w->nradios);
}

/** @brief Enc ac desc. */
static int enc_ac_desc(struct enc *e, const struct capwap_ac *a)
{
	uint8_t v[12];
	size_t start;

	if (!a->hw_version.len || !a->sw_version.len)
		return CAPWAP_E_MSG;
	put16(v, a->stations);
	put16(v + 2, a->station_limit);
	put16(v + 4, a->active_wtps);
	put16(v + 6, a->max_wtps);
	v[8] = a->security;
	v[9] = CAPWAP_RMAC_NOT_SUPPORTED;
	v[10] = 0;
	v[11] = a->dtls_policy;

	TRY(tlv_begin(e, CAPWAP_ELEM_AC_DESCRIPTOR, &start));
	TRY(put(e, v, sizeof(v)));
	TRY(enc_desc_sub(e, CAPWAP_AC_INFO_HW, a->hw_version));
	TRY(enc_desc_sub(e, CAPWAP_AC_INFO_SW, a->sw_version));
	/** @brief Tlv end. */
	return tlv_end(e, start);
}

/** @brief Enc ctrl. */
static int enc_ctrl(struct enc *e, const struct capwap_ac *a)
{
	size_t i;

	if (!a->nctrl && !a->nctrl6)
		return CAPWAP_E_MSG;
	for (i = 0; i < a->nctrl; i++) {
		uint8_t v[6];

		memcpy(v, a->ctrl[i].addr, 4);
		put16(v + 4, a->ctrl[i].wtp_count);
		TRY(elem_bytes(e, CAPWAP_ELEM_CTRL_IPV4, v, sizeof(v)));
	}
	for (i = 0; i < a->nctrl6; i++) {
		uint8_t v[18];

		memcpy(v, a->ctrl6[i].addr, 16);
		put16(v + 16, a->ctrl6[i].wtp_count);
		TRY(elem_bytes(e, CAPWAP_ELEM_CTRL_IPV6, v, sizeof(v)));
	}
	return CAPWAP_OK;
}

/** @brief Capwap discovery req encode. */
int capwap_discovery_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				const struct capwap_wtp *w)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	TRY(elem_u8(&e, CAPWAP_ELEM_DISCOVERY_TYPE, w->discovery_type));
	TRY(enc_wtp_common(&e, w));
	/** @brief Msg end. */
	return msg_end(&e, MSG_DISCOVERY_REQ_TYPE, seq);
}

/** @brief Capwap join req encode. */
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
	if (w->has_local6)
		TRY(elem_bytes(&e, CAPWAP_ELEM_LOCAL_IPV6, w->local_ipv6, 16));
	/** @brief Msg end. */
	return msg_end(&e, CAPWAP_MSG_JOIN_REQ, seq);
}

/** @brief Capwap discovery resp encode. */
int capwap_discovery_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				 const struct capwap_ac *a)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	TRY(enc_ac_desc(&e, a));
	TRY(elem_str(&e, CAPWAP_ELEM_AC_NAME, a->name));
	TRY(enc_radios(&e, a->radios, a->nradios));
	TRY(enc_ctrl(&e, a));
	/** @brief Msg end. */
	return msg_end(&e, MSG_DISCOVERY_RESP_TYPE, seq);
}

/** @brief Capwap join resp encode. */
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
	if (a->has_local6)
		TRY(elem_bytes(&e, CAPWAP_ELEM_LOCAL_IPV6, a->local_ipv6, 16));
	/** @brief Msg end. */
	return msg_end(&e, MSG_JOIN_RESP_TYPE, seq);
}

/** @brief Capwap config status req encode. */
int capwap_config_status_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				    const struct capwap_cfg_req *r)
{
	struct enc e = { buf, cap, 0 };
	uint8_t v[2];
	size_t i;

	TRY(msg_begin(&e));
	TRY(elem_str(&e, CAPWAP_ELEM_AC_NAME, r->ac_name));
	for (i = 0; i < r->nadmin; i++) {
		uint8_t a[2] = { r->admin[i].rid, r->admin[i].state };

		TRY(elem_bytes(&e, CAPWAP_ELEM_RADIO_ADMIN_STATE, a, 2));
	}
	put16(v, r->stats_timer);
	TRY(elem_bytes(&e, CAPWAP_ELEM_STATS_TIMER, v, 2));
	TRY(elem_bytes(&e, CAPWAP_ELEM_WTP_REBOOT_STATS, r->reboot_stats,
		       CAPWAP_REBOOT_STATS_LEN));
	/** @brief Msg end. */
	return msg_end(&e, CAPWAP_MSG_CONFIG_STATUS_REQ, seq);
}

/** @brief Capwap config status resp encode. */
int capwap_config_status_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				     const struct capwap_cfg_resp *r)
{
	struct enc e = { buf, cap, 0 };
	uint8_t t[2] = { r->discovery_interval, r->echo_interval };
	uint8_t acl[CAPWAP_MAX_CTRL_ADDRS * 4];
	uint8_t i4[4];
	size_t i;

	if (!r->nac || !r->ndecrypt)
		return CAPWAP_E_MSG;

	TRY(msg_begin(&e));
	TRY(elem_bytes(&e, CAPWAP_ELEM_CAPWAP_TIMERS, t, 2));
	for (i = 0; i < r->ndecrypt; i++) {
		uint8_t d[3] = { r->decrypt[i].rid, 0, 0 };

		put16(d + 1, r->decrypt[i].interval);
		TRY(elem_bytes(&e, CAPWAP_ELEM_DECRYPT_PERIOD, d, 3));
	}
	put32(i4, r->idle_timeout);
	TRY(elem_bytes(&e, CAPWAP_ELEM_IDLE_TIMEOUT, i4, 4));
	TRY(elem_u8(&e, CAPWAP_ELEM_WTP_FALLBACK, r->fallback));
	for (i = 0; i < r->nac; i++)
		memcpy(acl + i * 4, r->ac[i].addr, 4);
	TRY(elem_bytes(&e, CAPWAP_ELEM_AC_IPV4_LIST, acl, r->nac * 4));
	/** @brief Msg end. */
	return msg_end(&e, CAPWAP_MSG_CONFIG_STATUS_RESP, seq);
}

/* Sub-elements inside WTP Board Data and WTP Descriptor allow type 0,
 * which the generic element walker rejects, so they get their own loop. */
/** @brief Sub next. */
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

/** @brief Utf8 valid. */
static int utf8_valid(const uint8_t *p, size_t n)
{
	size_t i = 0, k, len;
	uint32_t cp;

	while (i < n) {
		uint8_t c = p[i];

		if (c < 0x80) {
			i++;
			continue;
		}
		if (c >= 0xC2 && c <= 0xDF) {
			len = 2;
			cp = c & 0x1f;
		} else if (c >= 0xE0 && c <= 0xEF) {
			len = 3;
			cp = c & 0x0f;
		} else if (c >= 0xF0 && c <= 0xF4) {
			len = 4;
			cp = c & 0x07;
		} else {
			return 0;
		}
		if (n - i < len)
			return 0;
		for (k = 1; k < len; k++) {
			if ((p[i + k] & 0xC0) != 0x80)
				return 0;
			cp = (cp << 6) | (p[i + k] & 0x3f);
		}
		if ((len == 3 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) ||
		    (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)))
			return 0;
		i += len;
	}
	return 1;
}

/* Stores a UTF-8 string element value, refusing invalid or oversized text. */
/** @brief Str put. */
static int str_put(struct capwap_str *dst, const uint8_t *p, size_t n,
		   size_t max)
{
	if (n > max || !utf8_valid(p, n))
		return CAPWAP_E_FIELD;
	dst->p = p;
	dst->len = n;
	return CAPWAP_OK;
}

/** @brief Dec board. */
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
			TRY(str_put(&w->model, val, len, CAPWAP_TEXT_MAX));
		else if (type == BOARD_SERIAL)
			TRY(str_put(&w->serial, val, len, CAPWAP_TEXT_MAX));
	}
	return r < 0 ? r : CAPWAP_OK;
}

/** @brief Dec descriptor. */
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
			struct capwap_str s;

			TRY(str_put(&s, p + off + 8, len, CAPWAP_TEXT_MAX));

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

/** @brief Dec wtp elem. */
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
		TRY(str_put(&w->name, e->value, e->len, CAPWAP_NAME_MAX));
		*seen |= SEEN_NAME;
		break;
	case CAPWAP_ELEM_LOCATION_DATA:
		TRY(str_put(&w->location, e->value, e->len, CAPWAP_TEXT_MAX));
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
	case CAPWAP_ELEM_LOCAL_IPV6:
		if (e->len != 16)
			return CAPWAP_E_FIELD;
		memcpy(w->local_ipv6, e->value, 16);
		w->has_local6 = 1;
		*seen |= SEEN_LOCAL;
		break;
	default:
		break;
	}
	return r;
}

/** @brief Check wtp. */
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

/** @brief Dec ac desc. */
static int dec_ac_desc(const struct capwap_elem *e, struct capwap_ac *a,
		       uint32_t *seen)
{
	const uint8_t *p = e->value;
	size_t off = 12, n = e->len;
	uint32_t found = 0;

	if (n < 12)
		return CAPWAP_E_FIELD;
	a->stations = get16(p);
	a->station_limit = get16(p + 2);
	a->active_wtps = get16(p + 4);
	a->max_wtps = get16(p + 6);
	a->security = p[8];
	a->dtls_policy = p[11];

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
			struct capwap_str s;

			if (type == CAPWAP_AC_INFO_HW) {
				TRY(str_put(&s, p + off + 8, len, CAPWAP_TEXT_MAX));
				a->hw_version = s;
				found |= 1;
			} else if (type == CAPWAP_AC_INFO_SW) {
				TRY(str_put(&s, p + off + 8, len, CAPWAP_TEXT_MAX));
				a->sw_version = s;
				found |= 2;
			}
		}
		off += 8 + len;
	}
	if (found == 3)
		*seen |= SEEN_ACINFO;
	*seen |= SEEN_ACDESC;
	return CAPWAP_OK;
}

/** @brief Dec ac elem. */
static int dec_ac_elem(const struct capwap_elem *e, struct capwap_ac *a,
		       uint32_t *seen)
{
	const uint8_t *p = e->value;

	switch (e->type) {
	case CAPWAP_ELEM_AC_DESCRIPTOR:
		TRY(dec_ac_desc(e, a, seen));
		break;
	case CAPWAP_ELEM_AC_NAME:
		TRY(str_put(&a->name, p, e->len, CAPWAP_NAME_MAX));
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
	case CAPWAP_ELEM_CTRL_IPV6:
		if (e->len != 18)
			return CAPWAP_E_FIELD;
		if (a->nctrl6 < CAPWAP_MAX_CTRL_ADDRS) {
			memcpy(a->ctrl6[a->nctrl6].addr, p, 16);
			a->ctrl6[a->nctrl6].wtp_count = get16(p + 16);
			a->nctrl6++;
		}
		*seen |= SEEN_CTRL;
		break;
	case CAPWAP_ELEM_LOCAL_IPV6:
		if (e->len != 16)
			return CAPWAP_E_FIELD;
		memcpy(a->local_ipv6, p, 16);
		a->has_local6 = 1;
		*seen |= SEEN_LOCAL;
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

/** @brief Capwap msg parse. */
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

/** @brief Ctrl open. */
static int ctrl_open(const uint8_t *buf, size_t len, uint32_t want,
		     struct capwap_ctrl *c, const uint8_t **el, size_t *eln)
{
	TRY(capwap_msg_parse(buf, len, c, el, eln));
	if (c->msg_type != want)
		return CAPWAP_E_MSG;
	return CAPWAP_OK;
}

/** @brief Capwap echo req encode. */
int capwap_echo_req_encode(uint8_t *buf, size_t cap, uint8_t seq)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	/** @brief Msg end. */
	return msg_end(&e, CAPWAP_MSG_ECHO_REQ, seq);
}

/** @brief Capwap echo resp encode. */
int capwap_echo_resp_encode(uint8_t *buf, size_t cap, uint8_t seq)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	/** @brief Msg end. */
	return msg_end(&e, CAPWAP_MSG_ECHO_RESP, seq);
}

/** @brief Walk wtp. */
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

/** @brief Walk ac. */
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

/** @brief Wtp decode. */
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
	/** @brief Check wtp. */
	return check_wtp(w, seen, need);
}

/** @brief Ac decode. */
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
#define DISC_RESP_NEED	(SEEN_ACDESC | SEEN_ACINFO | SEEN_ACNAME | \
			 SEEN_RADIO | SEEN_CTRL)
#define JOIN_RESP_NEED	(SEEN_RESULT | SEEN_ACDESC | SEEN_ACINFO | \
			 SEEN_ACNAME | SEEN_RADIO | SEEN_ECN | SEEN_CTRL | \
			 SEEN_LOCAL)

/** @brief Capwap discovery req decode. */
int capwap_discovery_req_decode(const uint8_t *buf, size_t len,
				struct capwap_ctrl *c, struct capwap_wtp *w)
{
	/** @brief Wtp decode. */
	return wtp_decode(buf, len, MSG_DISCOVERY_REQ_TYPE, c, w, DISC_REQ_NEED);
}

/** @brief Capwap join req decode. */
int capwap_join_req_decode(const uint8_t *buf, size_t len,
			   struct capwap_ctrl *c, struct capwap_wtp *w)
{
	/** @brief Wtp decode. */
	return wtp_decode(buf, len, MSG_JOIN_REQ_TYPE, c, w, JOIN_REQ_NEED);
}

/** @brief Capwap discovery resp decode. */
int capwap_discovery_resp_decode(const uint8_t *buf, size_t len,
				 struct capwap_ctrl *c, struct capwap_ac *a)
{
	/** @brief Ac decode. */
	return ac_decode(buf, len, MSG_DISCOVERY_RESP_TYPE, c, a, DISC_RESP_NEED);
}

/** @brief Capwap join resp decode. */
int capwap_join_resp_decode(const uint8_t *buf, size_t len,
			    struct capwap_ctrl *c, struct capwap_ac *a)
{
	/** @brief Ac decode. */
	return ac_decode(buf, len, MSG_JOIN_RESP_TYPE, c, a, JOIN_RESP_NEED);
}

/** @brief Dec cfg req elem. */
static int dec_cfg_req_elem(const struct capwap_elem *e,
			    struct capwap_cfg_req *r, uint32_t *seen)
{
	const uint8_t *p = e->value;

	switch (e->type) {
	case CAPWAP_ELEM_AC_NAME:
		TRY(str_put(&r->ac_name, p, e->len, CAPWAP_NAME_MAX));
		*seen |= SEEN_ACNAME;
		break;
	case CAPWAP_ELEM_RADIO_ADMIN_STATE:
		if (e->len != 2 || p[0] < 1 || p[0] > 31)
			return CAPWAP_E_FIELD;
		if (r->nadmin == CAPWAP_MAX_RADIOS)
			return CAPWAP_E_FIELD;
		r->admin[r->nadmin].rid = p[0];
		r->admin[r->nadmin].state = p[1];
		r->nadmin++;
		*seen |= SEEN_ADMIN;
		break;
	case CAPWAP_ELEM_STATS_TIMER:
		if (e->len != 2)
			return CAPWAP_E_FIELD;
		r->stats_timer = get16(p);
		*seen |= SEEN_STATS;
		break;
	case CAPWAP_ELEM_WTP_REBOOT_STATS:
		if (e->len != CAPWAP_REBOOT_STATS_LEN)
			return CAPWAP_E_FIELD;
		memcpy(r->reboot_stats, p, CAPWAP_REBOOT_STATS_LEN);
		*seen |= SEEN_REBOOT;
		break;
	default:
		break;
	}
	return CAPWAP_OK;
}

/** @brief Capwap config status req decode. */
int capwap_config_status_req_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c,
				    struct capwap_cfg_req *r)
{
	const uint8_t *el;
	size_t eln, off = 0;
	struct capwap_elem e;
	uint32_t seen = 0;
	int rc;

	TRY(ctrl_open(buf, len, CAPWAP_MSG_CONFIG_STATUS_REQ, c, &el, &eln));
	memset(r, 0, sizeof(*r));
	while ((rc = capwap_elem_next(el, eln, &off, &e)) > 0)
		TRY(dec_cfg_req_elem(&e, r, &seen));
	if (rc < 0)
		return rc;
	if ((seen & (SEEN_ACNAME | SEEN_ADMIN | SEEN_STATS | SEEN_REBOOT)) !=
	    (SEEN_ACNAME | SEEN_ADMIN | SEEN_STATS | SEEN_REBOOT))
		return CAPWAP_E_MSG;
	return CAPWAP_OK;
}

/** @brief Dec cfg resp elem. */
static int dec_cfg_resp_elem(const struct capwap_elem *e,
			     struct capwap_cfg_resp *r, uint32_t *seen)
{
	const uint8_t *p = e->value;
	size_t i;

	switch (e->type) {
	case CAPWAP_ELEM_CAPWAP_TIMERS:
		if (e->len != 2)
			return CAPWAP_E_FIELD;
		r->discovery_interval = p[0];
		r->echo_interval = p[1];
		*seen |= SEEN_TIMERS;
		break;
	case CAPWAP_ELEM_DECRYPT_PERIOD:
		if (e->len != 3 || p[0] < 1 || p[0] > 31)
			return CAPWAP_E_FIELD;
		if (r->ndecrypt == CAPWAP_MAX_RADIOS)
			return CAPWAP_E_FIELD;
		r->decrypt[r->ndecrypt].rid = p[0];
		r->decrypt[r->ndecrypt].interval = get16(p + 1);
		r->ndecrypt++;
		*seen |= SEEN_DECRYPT;
		break;
	case CAPWAP_ELEM_IDLE_TIMEOUT:
		if (e->len != 4)
			return CAPWAP_E_FIELD;
		r->idle_timeout = get32(p);
		*seen |= SEEN_IDLE;
		break;
	case CAPWAP_ELEM_WTP_FALLBACK:
		if (e->len != 1)
			return CAPWAP_E_FIELD;
		r->fallback = p[0];
		*seen |= SEEN_FALLBACK;
		break;
	case CAPWAP_ELEM_AC_IPV4_LIST:
		if (e->len == 0 || e->len % 4)
			return CAPWAP_E_FIELD;
		for (i = 0; i < e->len / 4 && r->nac < CAPWAP_MAX_CTRL_ADDRS; i++)
			memcpy(r->ac[r->nac++].addr, p + i * 4, 4);
		*seen |= SEEN_ACLIST;
		break;
	default:
		break;
	}
	return CAPWAP_OK;
}

/** @brief Capwap config status resp decode. */
int capwap_config_status_resp_decode(const uint8_t *buf, size_t len,
				     struct capwap_ctrl *c,
				     struct capwap_cfg_resp *r)
{
	const uint8_t *el;
	size_t eln, off = 0;
	struct capwap_elem e;
	uint32_t seen = 0;
	uint32_t need = SEEN_TIMERS | SEEN_DECRYPT | SEEN_IDLE | SEEN_FALLBACK |
			SEEN_ACLIST;
	int rc;

	TRY(ctrl_open(buf, len, CAPWAP_MSG_CONFIG_STATUS_RESP, c, &el, &eln));
	memset(r, 0, sizeof(*r));
	while ((rc = capwap_elem_next(el, eln, &off, &e)) > 0)
		TRY(dec_cfg_resp_elem(&e, r, &seen));
	if (rc < 0)
		return rc;
	if ((seen & need) != need)
		return CAPWAP_E_MSG;
	return CAPWAP_OK;
}

/** @brief Encode result. */
static int encode_result(uint8_t *buf, size_t cap, uint8_t seq, uint32_t type,
			 uint32_t result)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	TRY(capwap_elem_put_result(e.buf, e.cap, &e.off, result));
	/** @brief Msg end. */
	return msg_end(&e, type, seq);
}

/** @brief Encode empty. */
static int encode_empty(uint8_t *buf, size_t cap, uint8_t seq, uint32_t type)
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	/** @brief Msg end. */
	return msg_end(&e, type, seq);
}

/* Decodes a message whose only element is a Result Code. The result is
 * required for the messages that MUST carry one. */
/** @brief Decode result. */
static int decode_result(const uint8_t *buf, size_t len, uint32_t want,
			 struct capwap_ctrl *c, uint32_t *result, int required)
{
	const uint8_t *el;
	size_t eln, off = 0;
	struct capwap_elem e;
	int rc, seen = 0;

	TRY(ctrl_open(buf, len, want, c, &el, &eln));
	*result = CAPWAP_RESULT_SUCCESS;
	while ((rc = capwap_elem_next(el, eln, &off, &e)) > 0) {
		if (e.type == CAPWAP_ELEM_RESULT_CODE) {
			TRY(capwap_elem_get_result(&e, result));
			seen = 1;
		}
	}
	if (rc < 0)
		return rc;
	if (required && !seen)
		return CAPWAP_E_MSG;
	return CAPWAP_OK;
}

/** @brief Decode empty. */
static int decode_empty(const uint8_t *buf, size_t len, uint32_t want,
			struct capwap_ctrl *c)
{
	const uint8_t *el;
	size_t eln;

	/** @brief Ctrl open. */
	return ctrl_open(buf, len, want, c, &el, &eln);
}

/** @brief Capwap config update req encode. */
int capwap_config_update_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				    const struct capwap_cfg_update *u)
{
	struct enc e = { buf, cap, 0 };
	uint8_t t[2] = { u->discovery_interval, u->echo_interval };

	TRY(msg_begin(&e));
	if (u->has_timers)
		TRY(elem_bytes(&e, CAPWAP_ELEM_CAPWAP_TIMERS, t, 2));
	if (u->location.len)
		TRY(elem_str(&e, CAPWAP_ELEM_LOCATION_DATA, u->location));
	/** @brief Msg end. */
	return msg_end(&e, CAPWAP_MSG_CONFIG_UPDATE_REQ, seq);
}

/** @brief Capwap config update req decode. */
int capwap_config_update_req_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c,
				    struct capwap_cfg_update *u)
{
	const uint8_t *el;
	size_t eln, off = 0;
	struct capwap_elem e;
	int rc;

	TRY(ctrl_open(buf, len, CAPWAP_MSG_CONFIG_UPDATE_REQ, c, &el, &eln));
	memset(u, 0, sizeof(*u));
	while ((rc = capwap_elem_next(el, eln, &off, &e)) > 0) {
		if (e.type == CAPWAP_ELEM_CAPWAP_TIMERS) {
			if (e.len != 2)
				return CAPWAP_E_FIELD;
			u->discovery_interval = e.value[0];
			u->echo_interval = e.value[1];
			u->has_timers = 1;
		} else if (e.type == CAPWAP_ELEM_LOCATION_DATA) {
			TRY(str_put(&u->location, e.value, e.len,
				    CAPWAP_TEXT_MAX));
		}
	}
	return rc < 0 ? rc : CAPWAP_OK;
}

/** @brief Capwap config update resp encode. */
int capwap_config_update_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				     uint32_t result)
{
	/** @brief Encode result. */
	return encode_result(buf, cap, seq, CAPWAP_MSG_CONFIG_UPDATE_RESP,
			     result);
}

/** @brief Capwap config update resp decode. */
int capwap_config_update_resp_decode(const uint8_t *buf, size_t len,
				     struct capwap_ctrl *c, uint32_t *result)
{
	/** @brief Decode result. */
	return decode_result(buf, len, CAPWAP_MSG_CONFIG_UPDATE_RESP, c, result,
			     1);
}

/** @brief Capwap clear config req encode. */
int capwap_clear_config_req_encode(uint8_t *buf, size_t cap, uint8_t seq)
{
	/** @brief Encode empty. */
	return encode_empty(buf, cap, seq, CAPWAP_MSG_CLEAR_CONFIG_REQ);
}

/** @brief Capwap clear config req decode. */
int capwap_clear_config_req_decode(const uint8_t *buf, size_t len,
				   struct capwap_ctrl *c)
{
	/** @brief Decode empty. */
	return decode_empty(buf, len, CAPWAP_MSG_CLEAR_CONFIG_REQ, c);
}

/** @brief Capwap clear config resp encode. */
int capwap_clear_config_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				    uint32_t result)
{
	/** @brief Encode result. */
	return encode_result(buf, cap, seq, CAPWAP_MSG_CLEAR_CONFIG_RESP,
			     result);
}

/** @brief Capwap clear config resp decode. */
int capwap_clear_config_resp_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c, uint32_t *result)
{
	/** @brief Decode result. */
	return decode_result(buf, len, CAPWAP_MSG_CLEAR_CONFIG_RESP, c, result,
			     1);
}

/** @brief Capwap reset req encode. */
int capwap_reset_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
			    struct capwap_str image)
{
	struct enc e = { buf, cap, 0 };
	size_t start;

	if (!image.len || image.len > STR_MAX)
		return CAPWAP_E_FIELD;
	TRY(msg_begin(&e));
	TRY(tlv_begin(&e, CAPWAP_ELEM_IMAGE_ID, &start));
	TRY(put_u32(&e, 0));
	TRY(put(&e, image.p, image.len));
	TRY(tlv_end(&e, start));
	/** @brief Msg end. */
	return msg_end(&e, CAPWAP_MSG_RESET_REQ, seq);
}

/** @brief Capwap reset req decode. */
int capwap_reset_req_decode(const uint8_t *buf, size_t len,
			    struct capwap_ctrl *c, struct capwap_str *image)
{
	const uint8_t *el;
	size_t eln, off = 0;
	struct capwap_elem e;
	int rc, seen = 0;

	TRY(ctrl_open(buf, len, CAPWAP_MSG_RESET_REQ, c, &el, &eln));
	while ((rc = capwap_elem_next(el, eln, &off, &e)) > 0) {
		if (e.type != CAPWAP_ELEM_IMAGE_ID)
			continue;
		if (e.len < 5)
			return CAPWAP_E_FIELD;
		TRY(str_put(image, e.value + 4, e.len - 4, CAPWAP_TEXT_MAX));
		seen = 1;
	}
	if (rc < 0)
		return rc;
	return seen ? CAPWAP_OK : CAPWAP_E_MSG;
}

/** @brief Capwap reset resp encode. */
int capwap_reset_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
			     uint32_t result)
{
	/** @brief Encode result. */
	return encode_result(buf, cap, seq, CAPWAP_MSG_RESET_RESP, result);
}

/** @brief Capwap reset resp decode. */
int capwap_reset_resp_decode(const uint8_t *buf, size_t len,
			     struct capwap_ctrl *c, uint32_t *result)
{
	/** @brief Decode result. */
	return decode_result(buf, len, CAPWAP_MSG_RESET_RESP, c, result, 0);
}

/** @brief Capwap wtp event req encode. */
int capwap_wtp_event_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				const uint8_t reboot[CAPWAP_REBOOT_STATS_LEN])
{
	struct enc e = { buf, cap, 0 };

	TRY(msg_begin(&e));
	TRY(elem_bytes(&e, CAPWAP_ELEM_WTP_REBOOT_STATS, reboot,
		       CAPWAP_REBOOT_STATS_LEN));
	/** @brief Msg end. */
	return msg_end(&e, CAPWAP_MSG_WTP_EVENT_REQ, seq);
}

/** @brief Capwap wtp event req decode. */
int capwap_wtp_event_req_decode(const uint8_t *buf, size_t len,
				struct capwap_ctrl *c,
				uint8_t reboot[CAPWAP_REBOOT_STATS_LEN])
{
	const uint8_t *el;
	size_t eln, off = 0;
	struct capwap_elem e;
	int rc, seen = 0;

	TRY(ctrl_open(buf, len, CAPWAP_MSG_WTP_EVENT_REQ, c, &el, &eln));
	while ((rc = capwap_elem_next(el, eln, &off, &e)) > 0) {
		if (e.type != CAPWAP_ELEM_WTP_REBOOT_STATS)
			continue;
		if (e.len != CAPWAP_REBOOT_STATS_LEN)
			return CAPWAP_E_FIELD;
		memcpy(reboot, e.value, CAPWAP_REBOOT_STATS_LEN);
		seen = 1;
	}
	if (rc < 0)
		return rc;
	return seen ? CAPWAP_OK : CAPWAP_E_MSG;
}

/** @brief Capwap wtp event resp encode. */
int capwap_wtp_event_resp_encode(uint8_t *buf, size_t cap, uint8_t seq)
{
	/** @brief Encode empty. */
	return encode_empty(buf, cap, seq, CAPWAP_MSG_WTP_EVENT_RESP);
}

/** @brief Capwap wtp event resp decode. */
int capwap_wtp_event_resp_decode(const uint8_t *buf, size_t len,
				 struct capwap_ctrl *c)
{
	/** @brief Decode empty. */
	return decode_empty(buf, len, CAPWAP_MSG_WTP_EVENT_RESP, c);
}

/** @brief Capwap change state req encode. */
int capwap_change_state_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				   const struct capwap_state_evt *s)
{
	struct enc e = { buf, cap, 0 };
	uint8_t op[3] = { s->rid, s->state, s->cause };

	TRY(msg_begin(&e));
	TRY(elem_bytes(&e, CAPWAP_ELEM_RADIO_OPER_STATE, op, 3));
	TRY(capwap_elem_put_result(e.buf, e.cap, &e.off, s->result));
	/** @brief Msg end. */
	return msg_end(&e, CAPWAP_MSG_CHANGE_STATE_REQ, seq);
}

/** @brief Capwap change state req decode. */
int capwap_change_state_req_decode(const uint8_t *buf, size_t len,
				   struct capwap_ctrl *c,
				   struct capwap_state_evt *s)
{
	const uint8_t *el;
	size_t eln, off = 0;
	struct capwap_elem e;
	int rc, seen = 0, res = 0;

	TRY(ctrl_open(buf, len, CAPWAP_MSG_CHANGE_STATE_REQ, c, &el, &eln));
	memset(s, 0, sizeof(*s));
	while ((rc = capwap_elem_next(el, eln, &off, &e)) > 0) {
		if (e.type == CAPWAP_ELEM_RADIO_OPER_STATE) {
			if (e.len != 3 || e.value[0] < 1 || e.value[0] > 31)
				return CAPWAP_E_FIELD;
			s->rid = e.value[0];
			s->state = e.value[1];
			s->cause = e.value[2];
			seen |= 1;
		} else if (e.type == CAPWAP_ELEM_RESULT_CODE) {
			TRY(capwap_elem_get_result(&e, &s->result));
			res = 1;
		}
	}
	if (rc < 0)
		return rc;
	return seen && res ? CAPWAP_OK : CAPWAP_E_MSG;
}

/** @brief Capwap change state resp encode. */
int capwap_change_state_resp_encode(uint8_t *buf, size_t cap, uint8_t seq)
{
	/** @brief Encode empty. */
	return encode_empty(buf, cap, seq, CAPWAP_MSG_CHANGE_STATE_RESP);
}

/** @brief Capwap change state resp decode. */
int capwap_change_state_resp_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c)
{
	/** @brief Decode empty. */
	return decode_empty(buf, len, CAPWAP_MSG_CHANGE_STATE_RESP, c);
}

/** @brief Station elem. */
static int station_elem(struct enc *e, uint16_t type,
			const struct capwap_station *s)
{
	uint8_t v[8];

	v[0] = s->rid;
	v[1] = 6;
	memcpy(v + 2, s->mac, 6);
	/** @brief Elem bytes. */
	return elem_bytes(e, type, v, sizeof(v));
}

/** @brief Capwap station req encode. */
int capwap_station_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
			      const struct capwap_station_cfg *s)
{
	struct enc e = { buf, cap, 0 };
	size_t i;

	TRY(msg_begin(&e));
	for (i = 0; i < s->nadd; i++)
		TRY(station_elem(&e, CAPWAP_ELEM_ADD_STATION, &s->add[i]));
	for (i = 0; i < s->ndel; i++)
		TRY(station_elem(&e, CAPWAP_ELEM_DEL_STATION, &s->del[i]));
	/** @brief Msg end. */
	return msg_end(&e, CAPWAP_MSG_STATION_CFG_REQ, seq);
}

/** @brief Capwap station req decode. */
int capwap_station_req_decode(const uint8_t *buf, size_t len,
			      struct capwap_ctrl *c,
			      struct capwap_station_cfg *s)
{
	const uint8_t *el;
	size_t eln, off = 0;
	struct capwap_elem e;
	int rc;

	TRY(ctrl_open(buf, len, CAPWAP_MSG_STATION_CFG_REQ, c, &el, &eln));
	memset(s, 0, sizeof(*s));
	while ((rc = capwap_elem_next(el, eln, &off, &e)) > 0) {
		struct capwap_station st;
		int add = e.type == CAPWAP_ELEM_ADD_STATION;

		if (!add && e.type != CAPWAP_ELEM_DEL_STATION)
			continue;
		if (e.len != 8 || e.value[1] != 6 || e.value[0] < 1 ||
		    e.value[0] > 31)
			return CAPWAP_E_FIELD;
		st.rid = e.value[0];
		memcpy(st.mac, e.value + 2, 6);
		if (add) {
			if (s->nadd == CAPWAP_MAX_STATIONS)
				return CAPWAP_E_FIELD;
			s->add[s->nadd++] = st;
		} else {
			if (s->ndel == CAPWAP_MAX_STATIONS)
				return CAPWAP_E_FIELD;
			s->del[s->ndel++] = st;
		}
	}
	return rc < 0 ? rc : CAPWAP_OK;
}

/** @brief Capwap station resp encode. */
int capwap_station_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
			       uint32_t result)
{
	/** @brief Encode result. */
	return encode_result(buf, cap, seq, CAPWAP_MSG_STATION_CFG_RESP, result);
}

/** @brief Capwap station resp decode. */
int capwap_station_resp_decode(const uint8_t *buf, size_t len,
			       struct capwap_ctrl *c, uint32_t *result)
{
	/** @brief Decode result. */
	return decode_result(buf, len, CAPWAP_MSG_STATION_CFG_RESP, c, result,
			     1);
}
