#ifndef CAPWAP_CONFIG_STATUS_RESPONSE_H
#define CAPWAP_CONFIG_STATUS_RESPONSE_H

#include "config_status_request.h"

int cw_config_status_resp_put(cw_buf_t *buf, cw_config_status_resp_t *resp);
int cw_config_status_resp_get(cw_buf_t *buf, cw_config_status_resp_t *resp);

#endif
