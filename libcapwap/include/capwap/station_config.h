#ifndef CAPWAP_STATION_CONFIG_H
#define CAPWAP_STATION_CONFIG_H

#include <stdint.h>
#include <stdbool.h>

#include "buf.h"
#include "msgelem.h"

#define CW_STATION_MAC_LEN 6

/* Upper bound on Station elements carried in a single Station Configuration
 * Request (stack-friendly cap for the per-message array). */
#define CW_STATION_CONFIG_MAX 16

/* Station (Type 8, RFC 5415 §4.6.8): a 6-octet MAC, a 16-bit VLAN ID, and 3
 * reserved octets (10 bytes fixed). */
typedef struct cw_station_entry {
    uint8_t  mac[CW_STATION_MAC_LEN];
    uint16_t vlan_id;
    uint8_t  reserved[3];
} cw_station_entry_t;

/* 1. Station Configuration Request (MsgType = 25, AC -> WTP, RFC 5415 §5.20).
 *
 * The AC configures per-station parameters on the WTP by sending one or more
 * Station elements followed by a Result Code element. */
typedef struct cw_station_config_req {
    uint8_t station_count;
    cw_station_entry_t stations[CW_STATION_CONFIG_MAX]; /* Type 8, one per station */
    uint32_t result_code;                         /* Type 33 */
} cw_station_config_req_t;

/* 2. Station Configuration Response (MsgType = 26, WTP -> AC) */
typedef struct cw_station_config_resp {
    uint32_t result_code;                         /* Type 33 */
} cw_station_config_resp_t;

int cw_station_config_req_put(cw_buf_t *buf, cw_station_config_req_t *req);
int cw_station_config_req_get(cw_buf_t *buf, cw_station_config_req_t *req);
int cw_station_config_resp_put(cw_buf_t *buf, cw_station_config_resp_t *resp);
int cw_station_config_resp_get(cw_buf_t *buf, cw_station_config_resp_t *resp);

#endif /* CAPWAP_STATION_CONFIG_H */