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

/** A non-owning byte string; @p points to @p len bytes. */
struct capwap_str {
	/**< String data (not owned). */
	const uint8_t *p;
	/**< Number of bytes in @p p. */
	size_t len;
};

#define CAPWAP_STR(s) ((struct capwap_str){ (const uint8_t *)(s), sizeof(s) - 1 })

/** Radio identifier and radio type advertised by a WTP or AC. */
struct capwap_radio {
	/**< Radio identifier. */
	uint8_t rid;
	/**< Radio type. */
	uint8_t type;
};

/** An IPv4 AC address and the number of WTPs using it. */
struct capwap_addr4 {
	/**< IPv4 address in network byte order. */
	uint8_t addr[4];
	/**< Number of WTPs using this address. */
	uint16_t wtp_count;
};

/** An IPv6 AC address and the number of WTPs using it. */
struct capwap_addr6 {
	/**< IPv6 address in network byte order. */
	uint8_t addr[16];
	/**< Number of WTPs using this address. */
	uint16_t wtp_count;
};

/** WTP identity, capabilities, and radio/address information. */
struct capwap_wtp {
	/**< Discovery method. */
	uint8_t discovery_type;
	/**< WTP vendor identifier. */
	uint32_t vendor_id;
	/**< WTP model name. */
	struct capwap_str model;
	/**< WTP serial number. */
	struct capwap_str serial;
	/**< Maximum supported radios. */
	uint8_t max_radios;
	/**< Number of radios currently in use. */
	uint8_t radios_in_use;
	/**< Wireless binding identifier. */
	uint8_t wbid;
	/**< Encryption capabilities. */
	uint16_t enc_caps;
	/**< Hardware version. */
	struct capwap_str hw_version;
	/**< Software version. */
	struct capwap_str sw_version;
	/**< Bootloader version. */
	struct capwap_str boot_version;
	/**< Supported frame tunneling modes. */
	uint8_t frame_tunnel;
	/**< Supported MAC type. */
	uint8_t mac_type;
	/**< WTP name. */
	struct capwap_str name;
	/**< WTP location. */
	struct capwap_str location;
	/**< WTP session identifier. */
	uint8_t session_id[16];
	/**< ECN support mode. */
	uint8_t ecn;
	/**< Local IPv4 address. */
	uint8_t local_ipv4[4];
	/**< Local IPv6 address. */
	uint8_t local_ipv6[16];
	/**< Nonzero when @p local_ipv6 is valid. */
	int has_local6;
	/**< Advertised radios. */
	struct capwap_radio radios[CAPWAP_MAX_RADIOS];
	/**< Number of valid entries in @p radios. */
	size_t nradios;
};

/** AC load, capabilities, addresses, and radio information. */
struct capwap_ac {
	/**< Current station count. */
	uint16_t stations;
	/**< Maximum station count. */
	uint16_t station_limit;
	/**< Current active WTP count. */
	uint16_t active_wtps;
	/**< Maximum WTP count. */
	uint16_t max_wtps;
	/**< Security capability flags. */
	uint8_t security;
	/**< DTLS policy. */
	uint8_t dtls_policy;
	/**< AC name. */
	struct capwap_str name;
	/**< Advertised IPv4 control addresses. */
	struct capwap_addr4 ctrl[CAPWAP_MAX_CTRL_ADDRS];
	/**< Number of valid IPv4 control addresses. */
	size_t nctrl;
	/**< Local IPv4 address. */
	uint8_t local_ipv4[4];
	/**< Advertised IPv6 control addresses. */
	struct capwap_addr6 ctrl6[CAPWAP_MAX_CTRL_ADDRS];
	/**< Number of valid IPv6 control addresses. */
	size_t nctrl6;
	/**< Local IPv6 address. */
	uint8_t local_ipv6[16];
	/**< Nonzero when @p local_ipv6 is valid. */
	int has_local6;
	/**< AC hardware version. */
	struct capwap_str hw_version;
	/**< AC software version. */
	struct capwap_str sw_version;
	/**< ECN support mode. */
	uint8_t ecn;
	/**< Result code. */
	uint32_t result_code;
	/**< Advertised radios. */
	struct capwap_radio radios[CAPWAP_MAX_RADIOS];
	/**< Number of valid entries in @p radios. */
	size_t nradios;
};

/** Administrative state assigned to one radio. */
struct capwap_admin {
	/**< Radio identifier. */
	uint8_t rid;
	/**< Administrative state. */
	uint8_t state;
};

/** Data-encryption settings for one radio. */
struct capwap_decrypt {
	/**< Radio identifier. */
	uint8_t rid;
	/**< Decryption interval in seconds. */
	uint16_t interval;
};

/** WTP configuration-status request data. */
struct capwap_cfg_req {
	/**< Requested AC name. */
	struct capwap_str ac_name;
	/**< Per-radio administrative states. */
	struct capwap_admin admin[CAPWAP_MAX_RADIOS];
	/**< Number of valid entries in @p admin. */
	size_t nadmin;
	/**< Statistics reporting interval. */
	uint16_t stats_timer;
	/**< WTP reboot statistics. */
	uint8_t reboot_stats[CAPWAP_REBOOT_STATS_LEN];
};

/** Configuration updates sent by the AC to a WTP. */
struct capwap_cfg_update {
	/**< Discovery interval. */
	uint8_t discovery_interval;
	/**< Echo interval. */
	uint8_t echo_interval;
	/**< Nonzero when timer values are present. */
	int has_timers;
	/**< Updated WTP location. */
	struct capwap_str location;
};

/** Station MAC address associated with a WTP radio. */
struct capwap_station {
	/**< Radio identifier. */
	uint8_t rid;
	/**< Station MAC address. */
	uint8_t mac[6];
};

/** Station additions and removals carried by a station request. */
struct capwap_station_cfg {
	/**< Stations to add. */
	struct capwap_station add[CAPWAP_MAX_STATIONS];
	/**< Number of valid entries in @p add. */
	size_t nadd;
	/**< Stations to remove. */
	struct capwap_station del[CAPWAP_MAX_STATIONS];
	/**< Number of valid entries in @p del. */
	size_t ndel;
};

/** Radio state transition and its result. */
struct capwap_state_evt {
	/**< Radio identifier. */
	uint8_t rid;
	/**< Requested radio state. */
	uint8_t state;
	/**< State transition cause. */
	uint8_t cause;
	/**< Result code. */
	uint32_t result;
};

/** Configuration values returned by the AC to a WTP. */
struct capwap_cfg_resp {
	/**< Discovery interval. */
	uint8_t discovery_interval;
	/**< Echo interval. */
	uint8_t echo_interval;
	/**< Per-radio decryption settings. */
	struct capwap_decrypt decrypt[CAPWAP_MAX_RADIOS];
	/**< Number of valid entries in @p decrypt. */
	size_t ndecrypt;
	/**< Station idle timeout. */
	uint32_t idle_timeout;
	/**< Fallback mode. */
	uint8_t fallback;
	/**< AC IPv4 control addresses. */
	struct capwap_addr4 ac[CAPWAP_MAX_CTRL_ADDRS];
	/**< Number of valid entries in @p ac. */
	size_t nac;
};

/* Validates the transport and control headers without checking the message
 * type. Message elements start at el and span *eln bytes. */
/** @brief Capwap msg parse. */
int capwap_msg_parse(const uint8_t *buf, size_t len, struct capwap_ctrl *c,
		     const uint8_t **el, size_t *eln);

/** @brief Capwap echo req encode. */
int capwap_echo_req_encode(uint8_t *buf, size_t cap, uint8_t seq);
/** @brief Capwap echo resp encode. */
int capwap_echo_resp_encode(uint8_t *buf, size_t cap, uint8_t seq);

/* Encoders write a complete CAPWAP datagram (transport header, control
 * header, message elements) and return its length, or a negative error.
 * Decoders take a complete datagram and return CAPWAP_OK or a negative
 * error. Any malformed or incomplete message returns an error. */
/** @brief Capwap discovery req encode. */
int capwap_discovery_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				const struct capwap_wtp *w);
/** @brief Capwap discovery req decode. */
int capwap_discovery_req_decode(const uint8_t *buf, size_t len,
				struct capwap_ctrl *c, struct capwap_wtp *w);

/** @brief Capwap discovery resp encode. */
int capwap_discovery_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				 const struct capwap_ac *a);
/** @brief Capwap discovery resp decode. */
int capwap_discovery_resp_decode(const uint8_t *buf, size_t len,
				 struct capwap_ctrl *c, struct capwap_ac *a);

/** @brief Capwap join req encode. */
int capwap_join_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
			   const struct capwap_wtp *w);
/** @brief Capwap join req decode. */
int capwap_join_req_decode(const uint8_t *buf, size_t len,
			   struct capwap_ctrl *c, struct capwap_wtp *w);

/** @brief Capwap join resp encode. */
int capwap_join_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
			    const struct capwap_ac *a);
/** @brief Capwap join resp decode. */
int capwap_join_resp_decode(const uint8_t *buf, size_t len,
			    struct capwap_ctrl *c, struct capwap_ac *a);

/** @brief Capwap config status req encode. */
int capwap_config_status_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				    const struct capwap_cfg_req *r);
/** @brief Capwap config status req decode. */
int capwap_config_status_req_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c,
				    struct capwap_cfg_req *r);

/** @brief Capwap config status resp encode. */
int capwap_config_status_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				     const struct capwap_cfg_resp *r);
/** @brief Capwap config status resp decode. */
int capwap_config_status_resp_decode(const uint8_t *buf, size_t len,
				     struct capwap_ctrl *c,
				     struct capwap_cfg_resp *r);

/** @brief Capwap config update req encode. */
int capwap_config_update_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				    const struct capwap_cfg_update *u);
/** @brief Capwap config update req decode. */
int capwap_config_update_req_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c,
				    struct capwap_cfg_update *u);

/** @brief Capwap config update resp encode. */
int capwap_config_update_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				     uint32_t result);
/** @brief Capwap config update resp decode. */
int capwap_config_update_resp_decode(const uint8_t *buf, size_t len,
				     struct capwap_ctrl *c, uint32_t *result);

/** @brief Capwap clear config req encode. */
int capwap_clear_config_req_encode(uint8_t *buf, size_t cap, uint8_t seq);
/** @brief Capwap clear config req decode. */
int capwap_clear_config_req_decode(const uint8_t *buf, size_t len,
				   struct capwap_ctrl *c);

/** @brief Capwap clear config resp encode. */
int capwap_clear_config_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
				    uint32_t result);
/** @brief Capwap clear config resp decode. */
int capwap_clear_config_resp_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c, uint32_t *result);

/** @brief Capwap reset req encode. */
int capwap_reset_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
			    struct capwap_str image);
/** @brief Capwap reset req decode. */
int capwap_reset_req_decode(const uint8_t *buf, size_t len,
			    struct capwap_ctrl *c, struct capwap_str *image);

/** @brief Capwap reset resp encode. */
int capwap_reset_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
			     uint32_t result);
/** @brief Capwap reset resp decode. */
int capwap_reset_resp_decode(const uint8_t *buf, size_t len,
			     struct capwap_ctrl *c, uint32_t *result);

/** @brief Capwap wtp event req encode. */
int capwap_wtp_event_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				const uint8_t reboot[CAPWAP_REBOOT_STATS_LEN]);
/** @brief Capwap wtp event req decode. */
int capwap_wtp_event_req_decode(const uint8_t *buf, size_t len,
				struct capwap_ctrl *c,
				uint8_t reboot[CAPWAP_REBOOT_STATS_LEN]);

/** @brief Capwap wtp event resp encode. */
int capwap_wtp_event_resp_encode(uint8_t *buf, size_t cap, uint8_t seq);
/** @brief Capwap wtp event resp decode. */
int capwap_wtp_event_resp_decode(const uint8_t *buf, size_t len,
				 struct capwap_ctrl *c);

/** @brief Capwap change state req encode. */
int capwap_change_state_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
				   const struct capwap_state_evt *e);
/** @brief Capwap change state req decode. */
int capwap_change_state_req_decode(const uint8_t *buf, size_t len,
				   struct capwap_ctrl *c,
				   struct capwap_state_evt *e);

/** @brief Capwap change state resp encode. */
int capwap_change_state_resp_encode(uint8_t *buf, size_t cap, uint8_t seq);
/** @brief Capwap change state resp decode. */
int capwap_change_state_resp_decode(const uint8_t *buf, size_t len,
				    struct capwap_ctrl *c);

/** @brief Capwap station req encode. */
int capwap_station_req_encode(uint8_t *buf, size_t cap, uint8_t seq,
			     const struct capwap_station_cfg *s);
/** @brief Capwap station req decode. */
int capwap_station_req_decode(const uint8_t *buf, size_t len,
			      struct capwap_ctrl *c,
			      struct capwap_station_cfg *s);

/** @brief Capwap station resp encode. */
int capwap_station_resp_encode(uint8_t *buf, size_t cap, uint8_t seq,
			       uint32_t result);
/** @brief Capwap station resp decode. */
int capwap_station_resp_decode(const uint8_t *buf, size_t len,
			       struct capwap_ctrl *c, uint32_t *result);

#endif
