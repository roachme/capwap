/* NOTE: Aside from keepalive signal used for NAT/Firewall. Echo request and
 * responses are used to tell AC that WTP is still connected. */

#include "echo.h"
#include "buf.h"

/* Echo Request (MsgType = 13): No mandatory message elements per RFC 5415 Sec 8.7 */
int cw_echo_req_put(cw_buf_t *buf)
{
    if (!buf)
        return -1;

    return 0;
}

/* Echo Response (MsgType = 14): No mandatory message elements per RFC 5415 Sec 8.8 */
int cw_echo_resp_put(cw_buf_t *buf)
{
    if (!buf)
        return -1;

    return 0;
}
