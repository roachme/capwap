#ifndef CW_DATA_H
#define CW_DATA_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "buf.h"

#define CW_DATA_PORT        5247
#define CW_HDR_FLAG_T       (1U << 5) /* 0x20: 1 = Native 802.11, 0 = IEEE 802.3 */
#define CW_HDR_FLAG_K       (1U << 0) /* 0x01: 1 = Data Channel Keep-Alive */

int cw_data_keepalive_put(cw_buf_t *buf, uint8_t session_id[16]);
int cw_data_frame_put(cw_buf_t *buf, uint8_t radio_id, bool is_80211,
                      uint8_t *frame, size_t frame_len);

#endif /* CW_DATA_H */
