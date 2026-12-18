#ifndef CAPWAP_COMMON_H
#define CAPWAP_COMMON_H

#include "../common/log.h"
#include "../common/pcap.h"
#include "../capwap/capwap.h"

int cw_ctrl_hdr_patch_len(cw_buf_t *buf, size_t ctrl_hdr_start);

#endif
