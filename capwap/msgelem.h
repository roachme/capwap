#ifndef CW_MSGELEM_H
#define CW_MSGELEM_H

#include <stdint.h>
#include <stdbool.h>

#include "buf.h"

/* Implementation Buffer Caps */
#define CW_MAX_STR_LEN      64
#define CW_SESSION_ID_LEN   16
#define CW_MAX_RADIOS       31  /* Radio IDs 0..31 (0 is reserved) */
#define CW_MAC_ADDR_LEN     6
#define CW_MAX_AC_LIST      8

enum {
    CW_BOARD_MODEL_NUM = 0,
    CW_BOARD_SERIAL_NUM,
    CW_BOARD_ID,
    CW_BOARD_REVISION,
    CW_BOARD_MAC_ADDR,
};

enum {
    CW_DESC_HARDWARE_VER = 0,
    CW_DESC_SOFTWARE_VER,
    CW_DESC_BOOT_VER,
    CW_DESC_OTHER_SW_VER,
};

/* AC Information Sub-Element Types */
enum {
    CW_AC_INFO_HARDWARE_VER = 4,
    CW_AC_INFO_SOFTWARE_VER = 5,
};

/* CAPWAP Local IPv4 Address (Type 30, RFC 5415, Section 4.6.33 */
typedef struct cw_local_ipv4_addr {
    uint32_t ipv4_addr;
    uint16_t wtp_count; /* Number of WTPs currently using this AC's interface */
} cw_local_ipv4_addr_t;

/* WTP Board Data (Type 38, RFC 5415 Section 4.6.40) */
typedef struct cw_wtp_board_data {
    uint32_t vendor_id;
    char model_num[CW_MAX_STR_LEN];
    char serial_num[CW_MAX_STR_LEN];
    char board_id[CW_MAX_STR_LEN];
    char board_rev[CW_MAX_STR_LEN];
    uint8_t base_mac[CW_MAX_STR_LEN];
    bool has_base_mac;
} cw_wtp_board_data_t;

/* WTP Decriptor (Type 39, RFC 5415 Section 4.6.41) */
typedef struct cw_wtp_descriptor {
    uint8_t max_radios;
    uint8_t radios_in_use;
    uint8_t wbid;
    uint16_t encrypt_caps; /* Encryption capabilities bitmask */
    uint32_t vendor_id;
    char hw_version[CW_MAX_STR_LEN];
    char sw_version[CW_MAX_STR_LEN];
    char boot_version[CW_MAX_STR_LEN];
    bool has_boot_version;
} cw_wtp_descriptor_t;

/* AC Information Sub-Element (variable length) */
typedef struct cw_ac_info_subelem {
    uint32_t vendor_id; /* 32-bit IANA Enterprise Number */
    uint16_t type;
    uint16_t length;
    char value[64]; /* Version string (the size is out of sky, not from rfc */
} cw_ac_info_subelem_t;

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

int cw_wtp_descriptor_get(cw_buf_t *sub, cw_wtp_descriptor_t *desc);
int cw_wtp_board_data_get(cw_buf_t *sub, cw_wtp_board_data_t *bd);

#endif
