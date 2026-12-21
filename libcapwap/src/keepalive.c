/* NOTE: WTP -> AC (request) / AC -> WTP (reply)
 * WTP initiates both keepalives (data plane keepalive and control plane
 *       keepalive. And AC only responds to them.
 *
 *       Keepalive is used to tell NAT/Firewall to maintain the port open.
 *       That's why there are keepalive for control port as well as for
 *       data port. */

#include <stdint.h>
#include "buf.h"
#include "tlv.h"
#include "packet.h"

#define CW_HDR_FLAG_K           (1U << 0) /* 0x01: Keep-Alive flag */
#define CW_MSG_ELEM_SESSION_ID  35
#define CW_SESSION_ID_LEN       16

int cw_data_keepalive_put(cw_buf_t *buf, uint8_t session_id[CW_SESSION_ID_LEN])
{
    if (!buf || !session_id)
        return -1;

    /* 1. 8-byte CAPWAP Transport Header with K=1 */
    cw_hdr_t hdr = {
        .preamble = 0,
        .hlen     = 2,
        .rid      = 0,
        .wbid     = 1,             /* IEEE 802.11 */
        .flags    = CW_HDR_FLAG_K, /* Set K bit */
    };
    if (cw_hdr_put(buf, &hdr) < 0)
        return -1;

    /* 2. 16-bit Message Element Length: 2B (this field) + 4B (TLV hdr) + 16B (Session ID) = 22 */
    uint16_t msg_elem_len = (uint16_t)(2 + 4 + CW_SESSION_ID_LEN);
    if (cw_buf_put16(buf, msg_elem_len) < 0)
        return -1;

    /* 3. Session ID TLV (Type 35, 16 bytes) */
    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_SESSION_ID, CW_SESSION_ID_LEN, session_id);
}
