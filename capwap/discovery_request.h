#ifndef CAPWAP_DISCOVERY_REQUEST_H
#define CAPWAP_DISCOVERY_REQUEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>

#include "buf.h"
#include "base.h"
#include "discovery_response.h"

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

int cw_discovery_request_put(cw_buf_t *buf, cw_discovery_req_t *req);
int cw_discovery_response_get(cw_buf_t *buf, cw_discovery_resp_t *resp);
int cw_wtp_board_data_put(cw_buf_t *buf, char *model, char *serial);
int cw_discovery_request_get(cw_buf_t *buf, cw_discovery_req_t *req,
                             capwap_decode_result_t *dr);

#endif
