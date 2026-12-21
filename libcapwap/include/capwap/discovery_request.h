#ifndef CAPWAP_DISCOVERY_REQUEST_H
#define CAPWAP_DISCOVERY_REQUEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>

#include "buf.h"
#include "packet.h"
#include "discovery_response.h"
#include "msgelem.h"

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

int cw_discovery_request_put(cw_buf_t *buf, cw_discovery_req_t *req);
int cw_discovery_request_get(cw_buf_t *buf, cw_discovery_req_t *req,
                             capwap_decode_result_t *dr);

#endif
