#ifndef CAPWAP_DATA_H
#define CAPWAP_DATA_H

#include <stddef.h>
#include <stdint.h>

#include "capwap/wire.h"

/* Data Channel Keep-Alive (RFC 5415 4.4.1): a CAPWAP header with the K bit
 * set, then a Message Element Length and a Session ID element. */
/** @brief Capwap keepalive encode. */
int capwap_keepalive_encode(uint8_t *buf, size_t cap,
			    const uint8_t session_id[16]);
/** @brief Capwap keepalive decode. */
int capwap_keepalive_decode(const uint8_t *buf, size_t len,
			    uint8_t session_id[16]);

/* Data Payload (RFC 5415 4.4.2): a CAPWAP header with WBID 1, followed by
 * the frame. native selects the native 802.11 frame format, otherwise the
 * frame is IEEE 802.3. Returns the length written, or a negative error. */
/** @brief Capwap data encode. */
int capwap_data_encode(uint8_t *buf, size_t cap, uint8_t rid, int native,
		       const uint8_t *frame, size_t flen);

/* Parses a Data Payload and points *frame at the frame bytes. */
/** @brief Capwap data decode. */
int capwap_data_decode(const uint8_t *buf, size_t len, struct capwap_hdr *h,
		       const uint8_t **frame, size_t *flen);

#endif
