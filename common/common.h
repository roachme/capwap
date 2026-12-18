#ifndef CAPWAP_COMMON_H
#define CAPWAP_COMMON_H

#include "../capwap/buf.h"
#include "../capwap/tlv.h"
#include "../capwap/base.h"
#include "../capwap/discovery_request.h"
#include "../capwap/discovery_response.h"
#include "../capwap/join_request.h"
#include "../capwap/join_response.h"

#define CW_CTRL_HDR_LEN         8
#define CW_CTRL_LEN_OFFSET      5   /* 4B msg_type + 1B seq_num */
#define CW_CTRL_HDR_TRAIL_LEN   3   /* RFC 5415 Sec 4.5: bytes following Message Type */

int cw_ctrl_hdr_patch_len(cw_buf_t *buf, size_t ctrl_hdr_start);

#endif
