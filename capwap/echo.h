#ifndef CW_ECHO_H
#define CW_ECHO_H

#include <stdint.h>
#include "buf.h"

#define CW_CTRL_MSG_ECHO_REQ    13
#define CW_CTRL_MSG_ECHO_RES   14

int cw_echo_req_put(cw_buf_t *buf);
int cw_echo_resp_put(cw_buf_t *buf);

#endif
