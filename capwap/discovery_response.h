#ifndef CAPWAP_DISECOVRY_RESPONSE_H
#define CAPWAP_DISECOVRY_RESPONSE_H

#include "buf.h"
#include "base.h"
#include "join_request.h"

/* AC Descriptor Bitmasks (RFC 5415 Section 4.6.1) */
#define CW_AC_SEC_X509                      0x02
#define CW_AC_SEC_PSK                       0x04
#define CW_AC_RMAC_SUPPORTED                1
#define CW_AC_DTLS_CLEAR_DATA_ENABLED       0x04

/*
      0                   1                   2                   3
      0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     |                AC Information Vendor Identifier               |
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     |      AC Information Type      |     AC Information Length     |
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     |                     AC Information Data...
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
/* AC Information Sub-Element (variable length) */
typedef struct cw_ac_info_subelem {
    uint32_t vendor_id; /* 32-bit IANA Enterprise Number */
    uint16_t type;
    uint16_t length;
    char value[64]; /* Version string (the size is out of sky, not from rfc */
} cw_ac_info_subelem_t;

/*
      0                   1                   2                   3
      0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     |            Stations           |             Limit             |
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     |          Active WTPs          |            Max WTPs           |
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     |    Security   |  R-MAC Field  |   Reserved1   |  DTLS Policy  |
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     |                  AC Information Sub-Element...
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
typedef struct cw_ac_descriptor {
    uint16_t stations;
    uint16_t limit;
    uint16_t active_wtps;
    uint16_t max_wtps;
    uint8_t security;
    uint8_t rmac_field; /* 1 = supported; 2 = not supported */
    uint8_t reserved1; /* must be 0 */
    uint8_t dtls_policy;

    cw_ac_info_subelem_t hw_version;
    cw_ac_info_subelem_t sw_version;
} cw_ac_descriptor_t;

/* AC Information Sub-Element Types */
enum {
    CW_AC_INFO_HARDWARE_VER = 4,
    CW_AC_INFO_SOFTWARE_VER = 5,
};

typedef struct cw_discovery_resp {
    cw_ac_descriptor_t ac_descriptor;               /* Type 1 */
    char               ac_name[CW_MAX_STR_LEN];     /* Type 4 */

    uint8_t            radio_count;
    struct {
        uint8_t  radio_id;
        uint32_t radio_type;
    } radios[CW_MAX_RADIOS];                        /* Type 1048 */

    bool has_ac_descriptor;
    bool has_ac_name;
} cw_discovery_resp_t;

typedef struct cw_discovery_req {
    /* Mandatory Elements (RFC 5415 Section 5.1) */
    uint8_t               discovery_type;       /* Type 20 (0..4) */
    cw_wtp_board_data_t   board_data;           /* Type 38 */
    cw_wtp_descriptor_t   descriptor;           /* Type 39 */
    uint8_t               frame_tunnel_mode;    /* Type 41 (0x02=802.3, 0x04=Native, 0x08=Local Bridge) */
    uint8_t               mac_type;             /* Type 44 (0=Local MAC, 1=Split MAC, 2=Both) */

    /* Mandatory Binding Elements (One per radio, RFC 5416 Section 5.1) */
    uint8_t               radio_count;
    cw_80211_radio_info_t radios[CW_MAX_RADIOS]; /* Type 1048 */

    /* Presence flags for AC-side validation */
    bool has_discovery_type;
    bool has_board_data;
    bool has_descriptor;
    bool has_tunnel_mode;
    bool has_mac_type;
} cw_discovery_req_t;

int cw_discovery_response_put(cw_buf_t *buf);

#endif
