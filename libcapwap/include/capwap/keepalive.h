#ifndef CAPWAP_KEEPALIVE_H
#define CAPWAP_KEEPALIVE_H

#include "buf.h"
#include "join_request.h"

int cw_data_keepalive_put(cw_buf_t *buf, uint8_t session_id[CW_SESSION_ID_LEN]);

#endif
