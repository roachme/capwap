#ifndef CAPWAP_JOIN_RESPONSE_H
#define CAPWAP_JOIN_RESPONSE_H

#include <stdint.h>

#include "discovery_response.h"
#include "join_request.h"

/* CAPWAP Local IPv4 Address (Type 30, RFC 5415, Section 4.6.33 */
typedef struct cw_local_ipv4_addr {
    uint32_t ipv4_addr;
    uint16_t wtp_count; /* Number of WTPs currently using this AC's interface */
} cw_local_ipv4_addr_t;


typedef struct cw_join_response {
    uint32_t result_code; /* Type 33 (0 = Success) */
    cw_ac_descriptor_t ac_descriptor; /* Type 1 */
    char ac_name[CW_MAX_STR_LEN];
    uint8_t ecn_support; /* Type 53 (0 or 1) */
    cw_local_ipv4_addr_t local_ipv4; /* Type 30 (or IPv6 Type 31 ) */

    /* Mandatory Binding Elements (One per radio, RFC 5415 Section 5.4) */
    uint8_t radio_count;
    struct {
        uint8_t radio_id;
        uint32_t radio_type;
    } radios[CW_MAX_RADIOS];

    /* Presence flags for receiver validation */
    bool has_result_code;
    bool has_ac_descriptor;
    bool has_ac_name;
    bool has_ecn_support;
    bool has_local_ipv4;
} cw_join_response_t;

int ac_descriptor_get(cw_buf_t *sub, cw_ac_descriptor_t *desc);
int cw_join_response_put(cw_buf_t *buf, cw_join_response_t *resp);
int cw_join_response_get(cw_buf_t *buf, cw_join_response_t *resp);

#endif
