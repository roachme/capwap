#ifndef CW_ECHO_H
#define CW_ECHO_H

#include <stdint.h>
#include "buf.h"

int cw_echo_req_put(cw_buf_t *buf);
int cw_echo_resp_put(cw_buf_t *buf);

#endif
