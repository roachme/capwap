#include <stdio.h>
#include <string.h>

#include "capwap/data.h"

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "%s:%d: FAILED: %s\n",		\
				__FILE__, __LINE__, #cond);		\
			failures++;					\
		}							\
	} while (0)

/** @brief Test keepalive. */
static void test_keepalive(void)
{
	uint8_t buf[64], sid[16], out[16];
	int n, i;

	for (i = 0; i < 16; i++)
		sid[i] = (uint8_t)(0x40 + i);
	n = capwap_keepalive_encode(buf, sizeof(buf), sid);
	CHECK(n == 8 + 2 + 4 + 16);
	CHECK(buf[0] == 0x00 && (buf[3] & 0x08));   /* K bit set */
	CHECK(capwap_keepalive_decode(buf, (size_t)n, out) == CAPWAP_OK);
	CHECK(memcmp(out, sid, 16) == 0);

	/* A truncated keep-alive and a wrong element length are refused. */
	CHECK(capwap_keepalive_decode(buf, (size_t)n - 1, out) < 0);
	buf[9] = 0;
	CHECK(capwap_keepalive_decode(buf, (size_t)n, out) < 0);
	CHECK(capwap_keepalive_encode(buf, 20, sid) == CAPWAP_E_SPACE);
}

/** @brief Test data. */
static void test_data(void)
{
	static const uint8_t frame[] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
					 0x02, 0, 0, 0, 0, 0x20,
					 0x88, 0xb5, 'h', 'i' };
	uint8_t buf[128];
	struct capwap_hdr h;
	const uint8_t *f;
	size_t fl;
	int n;

	n = capwap_data_encode(buf, sizeof(buf), 2, 0, frame, sizeof(frame));
	CHECK(n == 8 + (int)sizeof(frame));
	CHECK(capwap_data_decode(buf, (size_t)n, &h, &f, &fl) == CAPWAP_OK);
	CHECK(h.rid == 2 && h.wbid == CAPWAP_WBID_IEEE80211 && h.t == 0);
	CHECK(!h.k);
	CHECK(fl == sizeof(frame) && memcmp(f, frame, fl) == 0);

	/* Native frame format sets the T bit. */
	n = capwap_data_encode(buf, sizeof(buf), 1, 1, frame, sizeof(frame));
	CHECK(capwap_data_decode(buf, (size_t)n, &h, &f, &fl) == CAPWAP_OK);
	CHECK(h.t == 1);

	/* A keep-alive is not a data payload, and the reverse. */
	{
		uint8_t sid[16] = { 0 }, kb[64];
		int kn = capwap_keepalive_encode(kb, sizeof(kb), sid);

		CHECK(capwap_data_decode(kb, (size_t)kn, &h, &f, &fl) ==
		      CAPWAP_E_MSG);
		CHECK(capwap_keepalive_decode(buf, (size_t)n, sid) ==
		      CAPWAP_E_MSG);
	}

	/* Fragments are not supported on the data channel yet. */
	buf[3] |= 0x80;
	CHECK(capwap_data_decode(buf, (size_t)n, &h, &f, &fl) ==
	      CAPWAP_E_FIELD);
}

/** @brief Main. */
int main(void)
{
	test_keepalive();
	test_data();

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all data channel tests passed\n");
	return 0;
}
