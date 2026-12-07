#include <stdio.h>
#include <string.h>

#include "capwap/wire.h"

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "%s:%d: FAILED: %s\n",		\
				__FILE__, __LINE__, #cond);		\
			failures++;					\
		}							\
	} while (0)

/** @brief Test preamble. */
static void test_preamble(void)
{
	uint8_t capwap[] = { 0x00 };
	uint8_t dtls[] = { 0x01 };
	uint8_t bad[] = { 0x10 };

	CHECK(capwap_preamble(capwap, 1) == CAPWAP_PREAMBLE_CAPWAP);
	CHECK(capwap_preamble(dtls, 1) == CAPWAP_PREAMBLE_DTLS);
	CHECK(capwap_preamble(bad, 1) == CAPWAP_E_VERSION);
	CHECK(capwap_preamble(capwap, 0) == CAPWAP_E_SHORT);
}

/** @brief Test hdr roundtrip. */
static void test_hdr_roundtrip(void)
{
	static const uint8_t mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
	static const uint8_t wsi[3] = { 0xaa, 0xbb, 0xcc };
	struct capwap_hdr in = {0}, out;
	uint8_t buf[64];
	int n;

	in.rid = 17;
	in.wbid = CAPWAP_WBID_IEEE80211;
	in.t = 1;
	in.f = 1;
	in.l = 0;
	in.w = 1;
	in.m = 1;
	in.k = 0;
	in.flags = 5;
	in.frag_id = 0x1234;
	in.frag_off = 0x0abc & 0x1fff;
	in.radio_mac_len = 6;
	memcpy(in.radio_mac, mac, 6);
	in.wsi_len = 3;
	in.wsi = wsi;

	n = capwap_hdr_encode(buf, sizeof(buf), &in);
	/* 8 fixed + pad4(1+6)=8 + pad4(1+3)=4 */
	CHECK(n == 20);
	CHECK(buf[1] >> 3 == 5);

	CHECK(capwap_hdr_decode(buf, n, &out) == n);
	CHECK(out.hlen == 5);
	CHECK(out.rid == 17);
	CHECK(out.wbid == CAPWAP_WBID_IEEE80211);
	CHECK(out.t == 1 && out.f == 1 && out.l == 0);
	CHECK(out.w == 1 && out.m == 1 && out.k == 0);
	CHECK(out.flags == 5);
	CHECK(out.frag_id == 0x1234);
	CHECK(out.frag_off == (0x0abc & 0x1fff));
	CHECK(out.radio_mac_len == 6);
	CHECK(memcmp(out.radio_mac, mac, 6) == 0);
	CHECK(out.wsi_len == 3);
	CHECK(memcmp(out.wsi, wsi, 3) == 0);
}

/** @brief Test hdr minimal. */
static void test_hdr_minimal(void)
{
	struct capwap_hdr in = {0}, out;
	uint8_t buf[16];
	int n;

	in.rid = 31;
	in.wbid = 1;
	n = capwap_hdr_encode(buf, sizeof(buf), &in);
	CHECK(n == 8);
	CHECK(capwap_hdr_decode(buf, n, &out) == 8);
	CHECK(out.rid == 31);
	CHECK(out.m == 0 && out.w == 0);
}

/** @brief Test hdr malformed. */
static void test_hdr_malformed(void)
{
	struct capwap_hdr h;
	uint8_t buf[8] = { 0x00, 0x08, 0x00, 0x00, 0, 0, 0, 0 };

	CHECK(capwap_hdr_decode(buf, 7, &h) == CAPWAP_E_SHORT);

	/* HLEN claims 8 words (32 bytes) but only 8 are present. */
	buf[1] = 8 << 3;
	CHECK(capwap_hdr_decode(buf, 8, &h) == CAPWAP_E_SHORT);

	/* HLEN of 1 is below the minimum header size. */
	buf[1] = 1 << 3;
	CHECK(capwap_hdr_decode(buf, 8, &h) == CAPWAP_E_HLEN);

	/* DTLS preamble is not a CAPWAP header. */
	buf[0] = 0x01;
	buf[1] = 2 << 3;
	CHECK(capwap_hdr_decode(buf, 8, &h) == CAPWAP_E_TYPE);

	/* Radio MAC flag set but the length runs past the header. */
	buf[0] = 0x00;
	buf[1] = 2 << 3;
	buf[3] = 0x10;
	CHECK(capwap_hdr_decode(buf, 8, &h) == CAPWAP_E_FIELD);
}

/** @brief Test ctrl and elems. */
static void test_ctrl_and_elems(void)
{
	uint8_t msg[64];
	uint8_t session[16];
	size_t off = CAPWAP_CTRL_HDR_LEN, eoff = 0;
	struct capwap_ctrl c = {0}, dc;
	struct capwap_elem e;
	uint32_t code = 99;
	int r, n;

	memset(session, 0x5a, sizeof(session));
	CHECK(capwap_elem_put_result(msg, sizeof(msg), &off,
				     CAPWAP_RESULT_SUCCESS) == CAPWAP_OK);
	CHECK(capwap_elem_put(msg, sizeof(msg), &off, CAPWAP_ELEM_SESSION_ID,
			      session, sizeof(session)) == CAPWAP_OK);

	c.msg_type = CAPWAP_MSG_JOIN_RESP;
	c.seq = 7;
	c.elem_len = off - CAPWAP_CTRL_HDR_LEN;
	CHECK(capwap_ctrl_encode(msg, sizeof(msg), &c) == CAPWAP_CTRL_HDR_LEN);
	CHECK(capwap_ctrl_decode(msg, off, &dc) == CAPWAP_CTRL_HDR_LEN);
	CHECK(dc.msg_type == CAPWAP_MSG_JOIN_RESP);
	CHECK(dc.seq == 7);
	CHECK(dc.elem_len == 4 + 4 + 4 + 16);

	off = CAPWAP_CTRL_HDR_LEN;
	r = capwap_elem_next(msg, sizeof(msg), &off, &e);
	CHECK(r == 1);
	CHECK(e.type == CAPWAP_ELEM_RESULT_CODE);
	CHECK(capwap_elem_get_result(&e, &code) == CAPWAP_OK);
	CHECK(code == CAPWAP_RESULT_SUCCESS);

	/* Second element is walked from the offset of the first. */
	eoff = 0;
	n = capwap_elem_next(msg + CAPWAP_CTRL_HDR_LEN, c.elem_len, &eoff, &e);
	CHECK(n == 1);
	n = capwap_elem_next(msg + CAPWAP_CTRL_HDR_LEN, c.elem_len, &eoff, &e);
	CHECK(n == 1);
	CHECK(e.type == CAPWAP_ELEM_SESSION_ID);
	CHECK(e.len == 16);
	CHECK(memcmp(e.value, session, 16) == 0);
	n = capwap_elem_next(msg + CAPWAP_CTRL_HDR_LEN, c.elem_len, &eoff, &e);
	CHECK(n == 0);
}

/** @brief Test ctrl malformed. */
static void test_ctrl_malformed(void)
{
	uint8_t msg[8 + 4 + 2] = {0};
	struct capwap_ctrl c;
	struct capwap_elem e;
	size_t off = 0;

	/* Element length header claims 10 bytes but only 2 are present. */
	msg[8] = 0x00;
	msg[9] = 0x21;
	msg[10] = 0x00;
	msg[11] = 0x0a;
	msg[12] = 0x00;
	msg[13] = 0x00;

	msg[5] = 0x00;
	msg[6] = 0x06;
	CHECK(capwap_ctrl_decode(msg, 7, &c) == CAPWAP_E_SHORT);
	CHECK(capwap_ctrl_decode(msg, 8, &c) == CAPWAP_E_LENGTH);
	CHECK(capwap_ctrl_decode(msg, sizeof(msg), &c) == CAPWAP_CTRL_HDR_LEN);

	/* Element length in header disagrees with buffer size. */
	msg[6] = 0x04;
	CHECK(capwap_ctrl_decode(msg, sizeof(msg), &c) == CAPWAP_E_LENGTH);

	CHECK(capwap_elem_next(msg + 8, 6, &off, &e) == CAPWAP_E_LENGTH);

	off = 0;
	CHECK(capwap_elem_next(msg + 8, 3, &off, &e) == CAPWAP_E_SHORT);
}

/** @brief Main. */
int main(void)
{
	test_preamble();
	test_hdr_roundtrip();
	test_hdr_minimal();
	test_hdr_malformed();
	test_ctrl_and_elems();
	test_ctrl_malformed();

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all wire tests passed\n");
	return 0;
}
