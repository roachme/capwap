#ifndef CAPWAP_WIRE_H
#define CAPWAP_WIRE_H

#include <stddef.h>
#include <stdint.h>

#define CAPWAP_CTRL_PORT	5246
#define CAPWAP_DATA_PORT	5247

#define CAPWAP_PREAMBLE_CAPWAP	0
#define CAPWAP_PREAMBLE_DTLS	1

#define CAPWAP_WBID_IEEE80211	1

#define CAPWAP_HDR_LEN		8
#define CAPWAP_CTRL_HDR_LEN	8
#define CAPWAP_ELEM_HDR_LEN	4

#define CAPWAP_MSG_DISCOVERY_REQ	1
#define CAPWAP_MSG_DISCOVERY_RESP	2
#define CAPWAP_MSG_JOIN_REQ		3
#define CAPWAP_MSG_JOIN_RESP		4
#define CAPWAP_MSG_CONFIG_STATUS_REQ	5
#define CAPWAP_MSG_CONFIG_STATUS_RESP	6
#define CAPWAP_MSG_CONFIG_UPDATE_REQ	7
#define CAPWAP_MSG_CONFIG_UPDATE_RESP	8
#define CAPWAP_MSG_WTP_EVENT_REQ	9
#define CAPWAP_MSG_WTP_EVENT_RESP	10
#define CAPWAP_MSG_CHANGE_STATE_REQ	11
#define CAPWAP_MSG_CHANGE_STATE_RESP	12
#define CAPWAP_MSG_ECHO_REQ		13
#define CAPWAP_MSG_ECHO_RESP		14
#define CAPWAP_MSG_RESET_REQ		17
#define CAPWAP_MSG_RESET_RESP		18
#define CAPWAP_MSG_CLEAR_CONFIG_REQ	23
#define CAPWAP_MSG_CLEAR_CONFIG_RESP	24
#define CAPWAP_MSG_STATION_CFG_REQ	25
#define CAPWAP_MSG_STATION_CFG_RESP	26

#define CAPWAP_ELEM_RESULT_CODE	33
#define CAPWAP_ELEM_SESSION_ID	35

#define CAPWAP_RESULT_SUCCESS		0
#define CAPWAP_RESULT_JOIN_RESOURCE	4
#define CAPWAP_RESULT_JOIN_BINDING	9

enum capwap_err {
	CAPWAP_OK = 0,
	CAPWAP_E_SHORT = -1,
	CAPWAP_E_VERSION = -2,
	CAPWAP_E_TYPE = -3,
	CAPWAP_E_HLEN = -4,
	CAPWAP_E_FIELD = -5,
	CAPWAP_E_LENGTH = -6,
	CAPWAP_E_SPACE = -7,
	CAPWAP_E_MSG = -8,
};

/** Decoded CAPWAP transport header fields. */
struct capwap_hdr {
	/** Header length in 32-bit words. */
	uint8_t hlen;
	/** Radio identifier. */
	uint8_t rid;
	/** Wireless binding identifier. */
	uint8_t wbid;
	/** Raw transport header flags. */
	uint8_t flags;
	/** Fragment identifier. */
	uint16_t frag_id;
	/** Fragment offset in 8-byte units. */
	uint16_t frag_off;
	/** Decoded T, F, L, W, M, and K flags. */
	int t, f, l, w, m, k;
	/** Length of @p radio_mac, in bytes. */
	uint8_t radio_mac_len;
	/** Optional radio MAC address. */
	uint8_t radio_mac[8];
	/** Length of the wireless-specific information field. */
	size_t wsi_len;
	/** Non-owning pointer to wireless-specific information. */
	const uint8_t *wsi;
};

/** Decoded CAPWAP control header fields. */
struct capwap_ctrl {
	/** CAPWAP message type. */
	uint32_t msg_type;
	/** Message sequence number. */
	uint8_t seq;
	/** Total length of the message elements. */
	uint16_t elem_len;
	/** Control-header flags. */
	uint8_t flags;
};

/** One decoded CAPWAP control element. */
struct capwap_elem {
	/** Element type identifier. */
	uint16_t type;
	/** Element value length in bytes. */
	uint16_t len;
	/** Non-owning pointer to the element value. */
	const uint8_t *value;
};

/* Returns CAPWAP_PREAMBLE_* type, or a negative error. */
/** @brief Capwap preamble. */
int capwap_preamble(const uint8_t *buf, size_t len);

/* Returns the header length in bytes, or a negative error. */
/** @brief Capwap hdr decode. */
int capwap_hdr_decode(const uint8_t *buf, size_t len, struct capwap_hdr *h);

/* Returns the number of bytes written, or a negative error. */
/** @brief Capwap hdr encode. */
int capwap_hdr_encode(uint8_t *buf, size_t cap, const struct capwap_hdr *h);

/* Returns CAPWAP_CTRL_HDR_LEN, or a negative error. Requires that the
 * element length matches the remaining bytes exactly. */
/** @brief Capwap ctrl decode. */
int capwap_ctrl_decode(const uint8_t *buf, size_t len, struct capwap_ctrl *c);

/* Writes the control header using c->elem_len as given. */
/** @brief Capwap ctrl encode. */
int capwap_ctrl_encode(uint8_t *buf, size_t cap, const struct capwap_ctrl *c);

/* Returns 1 if an element was read, 0 at end of buffer, or a negative error. */
/** @brief Capwap elem next. */
int capwap_elem_next(const uint8_t *buf, size_t len, size_t *off,
		     struct capwap_elem *e);

/** @brief Capwap elem put. */
int capwap_elem_put(uint8_t *buf, size_t cap, size_t *off, uint16_t type,
		    const uint8_t *value, uint16_t len);

/** @brief Capwap elem put result. */
int capwap_elem_put_result(uint8_t *buf, size_t cap, size_t *off,
			   uint32_t code);

/** @brief Capwap elem get result. */
int capwap_elem_get_result(const struct capwap_elem *e, uint32_t *code);

#endif
