#include "data.h"
#include "capwap.h"
#include "tlv.h"

#define CW_MSG_ELEM_SESSION_ID  35
#define CW_SESSION_ID_LEN       16

int cw_data_frame_put(cw_buf_t *buf, uint8_t radio_id, bool is_80211,
                      uint8_t *frame, size_t frame_len)
{
    if (!buf || !frame || frame_len == 0)
        return -1;

    cw_hdr_t hdr = {
        .preamble = 0,
        .hlen     = 2,
        .rid      = radio_id,
        .wbid     = 1, /* IEEE 802.11 */
        .flags    = is_80211 ? CW_HDR_FLAG_T : 0, /* K=0, T=1 for 802.11 or T=0 for 802.3 */
    };
    if (cw_hdr_put(buf, &hdr) < 0)
        return -1;

    if (cw_buf_remaining(buf) < frame_len)
        return -1;

    for (size_t i = 0; i < frame_len; i++) {
        cw_buf_put8(buf, frame[i]);
    }
    return 0;
}
