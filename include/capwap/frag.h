#ifndef CAPWAP_FRAG_H
#define CAPWAP_FRAG_H

#include <stddef.h>
#include <stdint.h>

/* Largest CAPWAP datagram that can be reassembled, and largest transport
 * header. The header limit is HLEN = 31 words. */
#define CAPWAP_MSG_MAX		4096
#define CAPWAP_HDR_MAX		128

/* Produces the next datagram to send for dgram, split so that no datagram
 * exceeds mtu bytes. Call repeatedly with the same *off, starting at 0. Each
 * call returns the length written to out, 0 once the message is finished, or a
 * negative error. A message that fits in mtu is returned unchanged. Fragments
 * carry the transport header with the F bit set. Only the offset-0 fragment
 * includes the control header. */
int capwap_frag_next(const uint8_t *dgram, size_t len, size_t *off,
		     uint16_t frag_id, size_t mtu, uint8_t *out, size_t cap);

struct capwap_reasm {
	int active;
	uint16_t id;
	int have_hdr;
	size_t hlen;
	size_t total;
	uint8_t hdr[CAPWAP_HDR_MAX];
	uint8_t body[CAPWAP_MSG_MAX];
	uint8_t blocks[CAPWAP_MSG_MAX / 64];
	uint8_t out[CAPWAP_HDR_MAX + CAPWAP_MSG_MAX];
};

/* Feeds one received datagram. An unfragmented datagram is returned as is
 * (returns 1). A fragment returns 1 once the message is complete, with the
 * reassembled datagram in *dgram, or 0 while more fragments are needed. A
 * fragment for a new Fragment ID discards any incomplete message. Returns a
 * negative error for malformed input. */
int capwap_reasm_feed(struct capwap_reasm *r, const uint8_t *d, size_t n,
		      const uint8_t **dgram, size_t *dlen);

#endif
