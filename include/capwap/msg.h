#ifndef CAPWAP_MSG_H
#define CAPWAP_MSG_H

#include <stddef.h>
#include <stdint.h>

#include "capwap/wire.h"

#define CAPWAP_ELEM_AC_DESCRIPTOR	1
#define CAPWAP_ELEM_AC_NAME		4
#define CAPWAP_ELEM_CTRL_IPV4		10
#define CAPWAP_ELEM_CTRL_IPV6		11
#define CAPWAP_ELEM_DISCOVERY_TYPE	20
#define CAPWAP_ELEM_LOCAL_IPV4		30
#define CAPWAP_ELEM_LOCAL_IPV6		50
#define CAPWAP_ELEM_LOCATION_DATA	28
#define CAPWAP_ELEM_AC_IPV4_LIST	2
#define CAPWAP_ELEM_AC_IPV6_LIST	3
#define CAPWAP_ELEM_CAPWAP_TIMERS	12
#define CAPWAP_ELEM_DECRYPT_PERIOD	16
#define CAPWAP_ELEM_IDLE_TIMEOUT	23
#define CAPWAP_ELEM_ADD_STATION		8
#define CAPWAP_ELEM_DEL_STATION		18
#define CAPWAP_ELEM_IMAGE_ID		25
#define CAPWAP_ELEM_RADIO_OPER_STATE	32
#define CAPWAP_ELEM_RADIO_ADMIN_STATE	31
#define CAPWAP_ELEM_STATS_TIMER		36
#define CAPWAP_ELEM_WTP_FALLBACK	40
#define CAPWAP_ELEM_WTP_REBOOT_STATS	48
#define CAPWAP_ELEM_ECN_SUPPORT		53
#define CAPWAP_ELEM_WTP_BOARD_DATA	38
#define CAPWAP_ELEM_WTP_DESCRIPTOR	39
#define CAPWAP_ELEM_WTP_FRAME_TUNNEL	41
#define CAPWAP_ELEM_WTP_MAC_TYPE	44
#define CAPWAP_ELEM_WTP_NAME		45
#define CAPWAP_ELEM_80211_RADIO_INFO	1048

#define CAPWAP_MAX_RADIOS	31
#define CAPWAP_MAX_CTRL_ADDRS	8
#define CAPWAP_MAX_STATIONS	8

#define CAPWAP_AC_INFO_HW	4
#define CAPWAP_AC_INFO_SW	5

#define CAPWAP_RMAC_NOT_SUPPORTED	2

#define CAPWAP_NAME_MAX	512
#define CAPWAP_TEXT_MAX	1024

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

#define CAPWAP_ADMIN_ENABLED	1
#define CAPWAP_ADMIN_DISABLED	2

#define CAPWAP_FALLBACK_ENABLED		1
#define CAPWAP_FALLBACK_DISABLED	2

#define CAPWAP_REBOOT_STATS_LEN	15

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

struct capwap_addr6 {
	uint8_t addr[16];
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
	uint8_t local_ipv6[16];
	int has_local6;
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
	struct capwap_addr6 ctrl6[CAPWAP_MAX_CTRL_ADDRS];
	size_t nctrl6;
	uint8_t local_ipv6[16];
	int has_local6;
	struct capwap_str hw_version;
	struct capwap_str sw_version;
	uint8_t ecn;
	uint32_t result_code;
	struct capwap_radio radios[CAPWAP_MAX_RADIOS];
	size_t nradios;
};

struct capwap_admin {
	uint8_t rid;
	uint8_t state;
};

struct capwap_decrypt {
	uint8_t rid;
	uint16_t interval;
};

struct capwap_cfg_req {
	struct capwap_str ac_name;
	struct capwap_admin admin[CAPWAP_MAX_RADIOS];
	size_t nadmin;
	uint16_t stats_timer;
	uint8_t reboot_stats[CAPWAP_REBOOT_STATS_LEN];
};

struct capwap_cfg_update {
	uint8_t discovery_interval;
	uint8_t echo_interval;
	int has_timers;
	struct capwap_str location;
};

struct capwap_station {
	uint8_t rid;
	uint8_t mac[6];
};

struct capwap_station_cfg {
	struct capwap_station add[CAPWAP_MAX_STATIONS];
	size_t nadd;
	struct capwap_station del[CAPWAP_MAX_STATIONS];
	size_t ndel;
};

struct capwap_state_evt {
	uint8_t rid;
	uint8_t state;
	uint8_t cause;
	uint32_t result;
};

struct capwap_cfg_resp {
	uint8_t discovery_interval;
	uint8_t echo_interval;
	struct capwap_decrypt decrypt[CAPWAP_MAX_RADIOS];
	size_t ndecrypt;
	uint32_t idle_timeout;
	uint8_t fallback;
	struct capwap_addr4 ac[CAPWAP_MAX_CTRL_ADDRS];
	size_t nac;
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

int capwap_config_status_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				    const struct capwap_cfg_req *r);
int capwap_config_status_req_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c,
				    struct capwap_cfg_req *r);

int capwap_config_status_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				     const struct capwap_cfg_resp *r);
int capwap_config_status_resp_decode(const uint8_t *buf, size_t len,
				     struct capwap_ctrl *c,
				     struct capwap_cfg_resp *r);

int capwap_config_update_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				    const struct capwap_cfg_update *u);
int capwap_config_update_req_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c,
				    struct capwap_cfg_update *u);

int capwap_config_update_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				     uint32_t result);
int capwap_config_update_resp_decode(const uint8_t *buf, size_t len,
				     struct capwap_ctrl *c, uint32_t *result);

int capwap_clear_config_req_encode(uint8_t *buf, size_t cap, uint8_t seq);
int capwap_clear_config_req_decode(const uint8_t *buf, size_t len,
				   struct capwap_ctrl *c);

int capwap_clear_config_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				    uint32_t result);
int capwap_clear_config_resp_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c, uint32_t *result);

int capwap_reset_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
			    struct capwap_str image);
int capwap_reset_req_decode(const uint8_t *buf, size_t len,
			    struct capwap_ctrl *c, struct capwap_str *image);

int capwap_reset_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
			     uint32_t result);
int capwap_reset_resp_decode(const uint8_t *buf, size_t len,
			     struct capwap_ctrl *c, uint32_t *result);

int capwap_wtp_event_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				const uint8_t reboot[CAPWAP_REBOOT_STATS_LEN]);
int capwap_wtp_event_req_decode(const uint8_t *buf, size_t len,
				struct capwap_ctrl *c,
				uint8_t reboot[CAPWAP_REBOOT_STATS_LEN]);

int capwap_wtp_event_resp_encode(uint8_t *buf, size_t cap, uint8_t seq);
int capwap_wtp_event_resp_decode(const uint8_t *buf, size_t len,
				 struct capwap_ctrl *c);

int capwap_change_state_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				   const struct capwap_state_evt *e);
int capwap_change_state_req_decode(const uint8_t *buf, size_t len,
				   struct capwap_ctrl *c,
				   struct capwap_state_evt *e);

int capwap_change_state_resp_encode(uint8_t *buf, size_t cap, uint8_t seq);
int capwap_change_state_resp_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c);

int capwap_station_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
			     const struct capwap_station_cfg *s);
int capwap_station_req_decode(const uint8_t *buf, size_t len,
			      struct capwap_ctrl *c,
			      struct capwap_station_cfg *s);

int capwap_station_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
			       uint32_t result);
int capwap_station_resp_decode(const uint8_t *buf, size_t len,
			       struct capwap_ctrl *c, uint32_t *result);

#endif
