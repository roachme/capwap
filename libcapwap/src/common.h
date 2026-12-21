#ifndef CAPWAP_COMMON_H
#define CAPWAP_COMMON_H

#include "log.h"
#include "../include/capwap/capwap.h"

int cw_ctrl_hdr_patch_len(cw_buf_t *buf, size_t ctrl_hdr_start);

#endif
