#include <stdio.h>
#include <string.h>

#include "capwap/frag.h"
#include "capwap/msg.h"

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "%s:%d: FAILED: %s\n",		\
				__FILE__, __LINE__, #cond);		\
			failures++;					\
		}							\
	} while (0)

static uint8_t big[CAPWAP_MSG_MAX];

/* Builds a Config Status Request with a large AC name, so the datagram is big
 * enough to need fragments. Returns its length. */
/** @brief Build message. */
static int build_message(uint8_t *out, size_t cap, size_t name_len)
{
	struct capwap_cfg_req r;
	size_t i;

	memset(&r, 0, sizeof(r));
	for (i = 0; i < name_len; i++)
		big[i] = (uint8_t)('a' + i % 26);
	r.ac_name = (struct capwap_str){ big, name_len };
	r.admin[0] = (struct capwap_admin){ 1, CAPWAP_ADMIN_ENABLED };
	r.nadmin = 1;
	r.stats_timer = 60;
	memset(r.reboot_stats, 0x5a, sizeof(r.reboot_stats));
	/** @brief Capwap config status req encode. */
	return capwap_config_status_req_encode(out, cap, 9, &r);
}

static uint8_t frags[64][CAPWAP_HDR_MAX + CAPWAP_MSG_MAX];
static size_t flen[64];

/* Splits msg into fragments of at most mtu into frags/flen. Returns the count,
 * or a negative error. */
/** @brief Split. */
static int split(const uint8_t *msg, size_t len, size_t mtu)
{
	size_t off = 0, n = 0;

	for (;;) {
		int l = capwap_frag_next(msg, len, &off, 7, mtu,
					 frags[n], sizeof(frags[n]));
		if (l < 0)
			return l;
		if (l == 0)
			break;
		flen[n++] = (size_t)l;
	}
	return (int)n;
}

/* Feeds fragments to r in the order given. Returns 1 with the reassembled
 * datagram once complete, 0 if not complete, or a negative error. */
/** @brief Feed order. */
static int feed_order(struct capwap_reasm *r, const int *order, size_t nord,
		      const uint8_t **out, size_t *outlen)
{
	size_t i;
	int rc = 0;

	for (i = 0; i < nord; i++) {
		const uint8_t *d;
		size_t dl;

		rc = capwap_reasm_feed(r, frags[order[i]], flen[order[i]],
				       &d, &dl);
		if (rc < 0)
			return rc;
		if (rc == 1) {
			*out = d;
			*outlen = dl;
			return 1;
		}
	}
	return 0;
}

/** @brief Test passthrough. */
static void test_passthrough(void)
{
	uint8_t msg[512];
	int n = build_message(msg, sizeof(msg), 20);
	struct capwap_reasm r;
	const uint8_t *d;
	size_t dl, off = 0;
	uint8_t frag[CAPWAP_HDR_MAX + CAPWAP_MSG_MAX];

	CHECK(n > 0);
	memset(&r, 0, sizeof(r));
	CHECK(capwap_reasm_feed(&r, msg, n, &d, &dl) == 1);
	CHECK(d == msg && dl == (size_t)n);

	/* A message that fits in the MTU is sent once, unchanged. */
	CHECK(capwap_frag_next(msg, n, &off, 1, 1500, frag, sizeof(frag)) == n);
	CHECK(memcmp(frag, msg, n) == 0);
	CHECK(capwap_frag_next(msg, n, &off, 1, 1500, frag, sizeof(frag)) == 0);
}

/** @brief Test roundtrip sizes. */
static void test_roundtrip_sizes(void)
{
	static const size_t mtus[] = { 96, 128, 200, 333, 1200 };
	static const size_t names[] = { 60, 300, 900 };
	size_t a, b, i;

	for (a = 0; a < sizeof(mtus) / sizeof(mtus[0]); a++) {
		for (b = 0; b < sizeof(names) / sizeof(names[0]); b++) {
			uint8_t msg[CAPWAP_MSG_MAX];
			int n = build_message(msg, sizeof(msg), names[b]);
			int count, order[64];
			struct capwap_reasm r;
			const uint8_t *out = NULL;
			size_t outlen = 0;
			int rc;

			CHECK(n > 0);
			count = split(msg, (size_t)n, mtus[a]);
			CHECK(count >= 1);
			if ((size_t)n > mtus[a])
				CHECK(count > 1);

			/* In order. */
			memset(&r, 0, sizeof(r));
			for (i = 0; i < (size_t)count; i++)
				order[i] = (int)i;
			rc = feed_order(&r, order, (size_t)count, &out, &outlen);
			CHECK(rc == 1);
			if (rc == 1) {
				CHECK(outlen == (size_t)n);
				CHECK(memcmp(out, msg, (size_t)n) == 0);
			}
		}
	}
}

/** @brief Test out of order and duplicates. */
static void test_out_of_order_and_duplicates(void)
{
	uint8_t msg[CAPWAP_MSG_MAX];
	int n = build_message(msg, sizeof(msg), 700);
	int count;
	int order[64];
	size_t k = 0, i;
	struct capwap_reasm r;
	const uint8_t *out = NULL;
	size_t outlen = 0;
	int rc;

	CHECK(n > 0);
	count = split(msg, (size_t)n, 200);
	CHECK(count >= 3);

	/* Last fragment first, then the rest in reverse, with duplicates. */
	order[k++] = count - 1;
	for (i = (size_t)count - 1; i-- > 0;) {
		order[k++] = (int)i;
		if (i == 1)
			order[k++] = 1;
	}
	order[k++] = count - 1;

	memset(&r, 0, sizeof(r));
	rc = feed_order(&r, order, k, &out, &outlen);
	CHECK(rc == 1);
	if (rc == 1) {
		CHECK(outlen == (size_t)n);
		CHECK(memcmp(out, msg, (size_t)n) == 0);
	}
}

/** @brief Test incomplete. */
static void test_incomplete(void)
{
	uint8_t msg[CAPWAP_MSG_MAX];
	int n = build_message(msg, sizeof(msg), 700);
	int count;
	int order[64];
	size_t k = 0, i;
	struct capwap_reasm r;
	const uint8_t *out = NULL;
	size_t outlen = 0;
	int rc;

	CHECK(n > 0);
	count = split(msg, (size_t)n, 200);
	CHECK(count >= 3);
	/* Everything except the middle fragment. */
	for (i = 0; i < (size_t)count; i++)
		if (i != (size_t)count / 2)
			order[k++] = (int)i;

	memset(&r, 0, sizeof(r));
	rc = feed_order(&r, order, k, &out, &outlen);
	CHECK(rc == 0);
}

/** @brief Test new id replaces. */
static void test_new_id_replaces(void)
{
	uint8_t msg[CAPWAP_MSG_MAX];
	uint8_t frag[CAPWAP_HDR_MAX + CAPWAP_MSG_MAX];
	int n = build_message(msg, sizeof(msg), 700);
	struct capwap_reasm r;
	const uint8_t *d;
	size_t dl, off = 0;
	int l, rc;

	memset(&r, 0, sizeof(r));
	/* First message: only its first fragment arrives. */
	l = capwap_frag_next(msg, (size_t)n, &off, 1, 200, frag, sizeof(frag));
	CHECK(l > 0);
	CHECK(capwap_reasm_feed(&r, frag, (size_t)l, &d, &dl) == 0);

	/* A complete message with a new Fragment ID replaces it. */
	off = 0;
	for (;;) {
		l = capwap_frag_next(msg, (size_t)n, &off, 2, 200, frag,
				     sizeof(frag));
		CHECK(l >= 0);
		if (l == 0)
			break;
		rc = capwap_reasm_feed(&r, frag, (size_t)l, &d, &dl);
		CHECK(rc >= 0);
		if (rc == 1)
			break;
	}
	CHECK(rc == 1);
	CHECK(dl == (size_t)n);
	CHECK(memcmp(d, msg, (size_t)n) == 0);
}

/** @brief Test malformed. */
static void test_malformed(void)
{
	uint8_t msg[CAPWAP_MSG_MAX];
	uint8_t frag[CAPWAP_HDR_MAX + CAPWAP_MSG_MAX];
	int n = build_message(msg, sizeof(msg), 300);
	struct capwap_reasm r;
	const uint8_t *d;
	size_t dl, off = 0;
	int l;

	memset(&r, 0, sizeof(r));
	l = capwap_frag_next(msg, (size_t)n, &off, 3, 200, frag, sizeof(frag));
	CHECK(l > 0);

	/* A fragment is never allowed to be passed to the frag encoder. */
	CHECK(capwap_frag_next(frag, (size_t)l, &(size_t){ 0 }, 3, 200, msg,
			       sizeof(msg)) < 0);

	/* An MTU too small for the header is refused. */
	off = 0;
	CHECK(capwap_frag_next(msg, (size_t)n, &off, 3, 8, frag, sizeof(frag))
	      < 0);

	/* Output buffer too small. */
	off = 0;
	CHECK(capwap_frag_next(msg, (size_t)n, &off, 3, 200, frag, 10) ==
	      CAPWAP_E_SPACE);

	/* Truncated fragment (no body bytes). */
	CHECK(capwap_reasm_feed(&r, frag, 8, &d, &dl) < 0);
}

/** @brief Main. */
int main(void)
{
	test_passthrough();
	test_roundtrip_sizes();
	test_out_of_order_and_duplicates();
	test_incomplete();
	test_new_id_replaces();
	test_malformed();

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all fragmentation tests passed\n");
	return 0;
}
