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

/* AC Descriptor Bitmasks (RFC 5415 Section 4.6.1) */
#define CW_AC_SEC_X509                      0x02
#define CW_AC_SEC_PSK                       0x04
#define CW_AC_RMAC_SUPPORTED                1
#define CW_AC_DTLS_CLEAR_DATA_ENABLED       0x04

/* Result Code Values (RFC 5415 Section 4.6.35) */
enum {
    CW_RESULT_SUCCESS                           = 0,
    CW_RESULT_FAILURE_AC_LIST_MUST_BE_PRESENT   = 1,
    CW_RESULT_SUCCESS_NAT_DETECTED              = 2,
    CW_RESULT_JOIN_FAILURE_UNSPECIFIED          = 3,
    CW_RESULT_JOIN_FAILURE_RESOURCE_DEPLETION   = 4,
    CW_RESULT_JOIN_FAILURE_UNKNOWN_SOURCE       = 5,
    CW_RESULT_JOIN_FAILURE_INCORRECT_DATA       = 6,
    CW_RESULT_JOIN_FAILURE_SESSION_ID_IN_USE    = 7,
    CW_RESULT_JOIN_FAILURE_WTP_HARDWARE_UNSUP   = 8,
    CW_RESULT_JOIN_FAILURE_BINDING_NOT_SUPPORTED = 9,
    CW_RESULT_RESET_FAILURE_UNABLE_TO_RESET     = 10,
    CW_RESULT_RESET_FAILURE_FIRMWARE_WRITE_ERR  = 11,
    CW_RESULT_CONFIG_FAILURE_SERVICE_ANYHOW     = 12,
    CW_RESULT_CONFIG_FAILURE_SERVICE_NOT_PROVIDED = 13,
    CW_RESULT_IMAGE_DATA_ERR_INVALID_CHECKSUM   = 14,
    CW_RESULT_IMAGE_DATA_ERR_INVALID_LENGTH     = 15,
    CW_RESULT_IMAGE_DATA_ERR_OTHER              = 16,
    CW_RESULT_IMAGE_DATA_ERR_IMAGE_ALREADY      = 17,
    CW_RESULT_MSG_UNEXPECTED_INVALID_STATE      = 18,
    CW_RESULT_MSG_UNEXPECTED_UNRECOGNIZED_REQ   = 19,
    CW_RESULT_FAILURE_MISSING_MANDATORY_ELEM    = 20,
    CW_RESULT_FAILURE_UNRECOGNIZED_ELEM         = 21,
    CW_RESULT_DATA_TRANSFER_ERR_NO_INFO         = 22,
};

/* ECN Support Values (RFC 5415 Section 4.6.52) */
enum {
    CW_ECN_LIMITED_SUPPORT                      = 0,
    CW_ECN_FULL_AND_LIMITED_SUPPORT             = 1,
};

/* Decoder outcome for a request message, per RFC 5415 §4.5.1.5.
 * CAPWAP_DECODE_OK        = well-formed and complete (all mandatory elements)
 * CAPWAP_DECODE_MISSING   = missing a mandatory message element (Result 20)
 * CAPWAP_DECODE_UNKNOWN   = contained an unrecognized message element (Result 21)
 * CAPWAP_DECODE_MALFORMED = structurally invalid; discard without responding */
typedef enum capwap_decode_result {
    CAPWAP_DECODE_OK = 0,
    CAPWAP_DECODE_MISSING,
    CAPWAP_DECODE_UNKNOWN,
    CAPWAP_DECODE_MALFORMED,
} capwap_decode_result_t;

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

int ac_descriptor_get(cw_buf_t *sub, cw_ac_descriptor_t *desc);
int ac_descriptor_put(cw_buf_t *buf, const cw_ac_descriptor_t *desc);

#endif
