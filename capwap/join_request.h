#ifndef CAPWAP_JOIN_REQUEST_H
#define CAPWAP_JOIN_REQUEST_H

#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>

#include "buf.h"
#include "msgelem.h"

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
