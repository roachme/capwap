#ifndef CAPWAP_DISECOVRY_RESPONSE_H
#define CAPWAP_DISECOVRY_RESPONSE_H

#include "buf.h"
#include "packet.h"
#include "join_request.h"
#include "msgelem.h"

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

int cw_discovery_response_put(cw_buf_t *buf, uint16_t active_wtps, uint16_t max_wtps);
int cw_discovery_response_get(cw_buf_t *buf, cw_discovery_resp_t *resp);

#endif
