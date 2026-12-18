#ifndef CAPWAP_JOIN_REQUEST_H
#define CAPWAP_JOIN_REQUEST_H

#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>

#include "buf.h"
#include "retcode.h"
#include "msgelem.h"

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
/* TODO: move these into another module */
enum {
    CW_ECN_LIMITED_SUPPORT                      = 0,
    CW_ECN_FULL_AND_LIMITED_SUPPORT             = 1,
};

/* IEEE 802.11 WTP Radio Information (Type 1048, RFC 5415 Section 6.25) */
typedef struct cw_80211_radio_info {
    uint8_t radio_id;
    uint32_t radio_type;
} cw_80211_radio_info_t;

/* CAPWAP Join Request (MsgType = 3) */
typedef struct cw_join_request {
    char location_data[CW_MAX_STR_LEN];
    cw_wtp_board_data_t board_data;
    cw_wtp_descriptor_t descriptor;
    char wtp_name[CW_MAX_STR_LEN];
    uint8_t session_id[CW_SESSION_ID_LEN];
    uint8_t frame_tunnel_mode;
    uint8_t mac_type; /* 0=Local MAC, 1=Split MAC, 2=Both */

    uint8_t radio_count;
    cw_80211_radio_info_t radios[CW_MAX_RADIOS];

    /* Presence flags for receiver validation */
    bool has_location;
    bool has_board_data;
    bool has_descriptor;
    bool has_wtp_name;
    bool has_session_id;
    bool has_tunnel_mode;
    bool has_mac_type;
} cw_join_request_t;

int cw_join_request_put(cw_buf_t *buf, cw_join_request_t *req);
int cw_join_request_get(cw_buf_t *buf, cw_join_request_t *req,
                        capwap_decode_result_t *dr);

#endif
