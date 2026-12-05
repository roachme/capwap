#ifndef CAPWAP_MSG_H
#define CAPWAP_MSG_H

#include <stddef.h>
#include <stdint.h>

#include "capwap/wire.h"

#define CAPWAP_ELEM_AC_DESCRIPTOR	1
#define CAPWAP_ELEM_AC_NAME		4
#define CAPWAP_ELEM_CTRL_IPV4		10
#define CAPWAP_ELEM_DISCOVERY_TYPE	20
#define CAPWAP_ELEM_LOCAL_IPV4		30
#define CAPWAP_ELEM_LOCATION_DATA	28
#define CAPWAP_ELEM_ECN_SUPPORT		53
#define CAPWAP_ELEM_WTP_BOARD_DATA	38
#define CAPWAP_ELEM_WTP_DESCRIPTOR	39
#define CAPWAP_ELEM_WTP_FRAME_TUNNEL	41
#define CAPWAP_ELEM_WTP_MAC_TYPE	44
#define CAPWAP_ELEM_WTP_NAME		45
#define CAPWAP_ELEM_80211_RADIO_INFO	1048

#define CAPWAP_MAX_RADIOS	31
#define CAPWAP_MAX_CTRL_ADDRS	8

#define CAPWAP_DISCOVERY_UNKNOWN	0
#define CAPWAP_DISCOVERY_STATIC		1
#define CAPWAP_DISCOVERY_DHCP		2
#define CAPWAP_DISCOVERY_DNS		3
#define CAPWAP_DISCOVERY_REFERRAL	4

#define CAPWAP_MAC_LOCAL	0
#define CAPWAP_MAC_SPLIT	1
#define CAPWAP_MAC_BOTH		2

#define CAPWAP_TUNNEL_NATIVE	0x08
#define CAPWAP_TUNNEL_DOT3	0x04
#define CAPWAP_TUNNEL_LOCAL	0x02

#define CAPWAP_ECN_LIMITED	0
#define CAPWAP_ECN_FULL		1

#define CAPWAP_RADIO_B		0x01
#define CAPWAP_RADIO_A		0x02
#define CAPWAP_RADIO_G		0x04
#define CAPWAP_RADIO_N		0x08

struct capwap_str {
	const uint8_t *p;
	size_t len;
};

#define CAPWAP_STR(s) ((struct capwap_str){ (const uint8_t *)(s), sizeof(s) - 1 })

struct capwap_radio {
	uint8_t rid;
	uint8_t type;
};

struct capwap_addr4 {
	uint8_t addr[4];
	uint16_t wtp_count;
};

struct capwap_wtp {
	uint8_t discovery_type;
	uint32_t vendor_id;
	struct capwap_str model;
	struct capwap_str serial;
	uint8_t max_radios;
	uint8_t radios_in_use;
	uint8_t wbid;
	uint16_t enc_caps;
	struct capwap_str hw_version;
	struct capwap_str sw_version;
	struct capwap_str boot_version;
	uint8_t frame_tunnel;
	uint8_t mac_type;
	struct capwap_str name;
	struct capwap_str location;
	uint8_t session_id[16];
	uint8_t ecn;
	uint8_t local_ipv4[4];
	struct capwap_radio radios[CAPWAP_MAX_RADIOS];
	size_t nradios;
};

struct capwap_ac {
	uint16_t stations;
	uint16_t station_limit;
	uint16_t active_wtps;
	uint16_t max_wtps;
	uint8_t security;
	uint8_t dtls_policy;
	struct capwap_str name;
	struct capwap_addr4 ctrl[CAPWAP_MAX_CTRL_ADDRS];
	size_t nctrl;
	uint8_t local_ipv4[4];
	uint8_t ecn;
	uint32_t result_code;
	struct capwap_radio radios[CAPWAP_MAX_RADIOS];
	size_t nradios;
};

/* Validates the transport and control headers without checking the message
 * type. Message elements start at el and span *eln bytes. */
int capwap_msg_parse(const uint8_t *buf, size_t len, struct capwap_ctrl *c,
		     const uint8_t **el, size_t *eln);

int capwap_echo_req_encode(uint8_t *buf, size_t cap, uint8_t seq);
int capwap_echo_resp_encode(uint8_t *buf, size_t cap, uint8_t seq);

/* Encoders write a complete CAPWAP datagram (transport header, control
 * header, message elements) and return its length, or a negative error.
 * Decoders take a complete datagram and return CAPWAP_OK or a negative
 * error. Any malformed or incomplete message returns an error. */
int capwap_discovery_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				const struct capwap_wtp *w);
int capwap_discovery_req_decode(const uint8_t *buf, size_t len,
				struct capwap_ctrl *c, struct capwap_wtp *w);

int capwap_discovery_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				 const struct capwap_ac *a);
int capwap_discovery_resp_decode(const uint8_t *buf, size_t len,
				 struct capwap_ctrl *c, struct capwap_ac *a);

int capwap_join_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
			   const struct capwap_wtp *w);
int capwap_join_req_decode(const uint8_t *buf, size_t len,
			   struct capwap_ctrl *c, struct capwap_wtp *w);

int capwap_join_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
			    const struct capwap_ac *a);
int capwap_join_resp_decode(const uint8_t *buf, size_t len,
			    struct capwap_ctrl *c, struct capwap_ac *a);

#endif
