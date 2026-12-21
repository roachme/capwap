#include <string.h>

#include "station_config.h"
#include "buf.h"
#include "tlv.h"
#include "capwap.h"

static int station_put(cw_buf_t *buf, const cw_station_entry_t *st)
{
    uint8_t tmp[11];
    cw_buf_t sub;
    cw_buf_init(&sub, tmp, sizeof(tmp));

    if (cw_buf_put_bytes(&sub, (void *)st->mac, CW_STATION_MAC_LEN) < 0)
        return -1;
    if (cw_buf_put16(&sub, st->vlan_id) < 0)
        return -1;
    if (cw_buf_put_bytes(&sub, (void *)st->reserved, 3) < 0)
        return -1;

    return cw_tlv_put_bytes(buf, CW_MSG_ELEM_STATION, (uint16_t)sub.offset, sub.data);
}

/* Pack Station Configuration Request (MsgType = 25, AC -> WTP). */
int cw_station_config_req_put(cw_buf_t *buf, cw_station_config_req_t *req)
{
    uint8_t i;

    if (!buf || !req)
        return -1;
    if (req->station_count == 0 || req->station_count > CW_STATION_CONFIG_MAX)
        return -1;

    /* 1. Station (Type 8), one per station. */
    for (i = 0; i < req->station_count; i++)
        if (station_put(buf, &req->stations[i]) < 0)
            return -1;

    /* 2. Result Code (Type 33). */
    if (cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, req->result_code) < 0)
        return -1;

    return 0;
}

int cw_station_config_req_get(cw_buf_t *buf, cw_station_config_req_t *req)
{
    if (!buf || !req)
        return -1;

    memset(req, 0, sizeof(*req));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_MSG_ELEM_STATION:
            if (len != 11 || req->station_count >= CW_STATION_CONFIG_MAX)
                return -1;
            buf->offset += 4;
            if (cw_buf_get_bytes(buf, req->stations[req->station_count].mac,
                                 CW_STATION_MAC_LEN) < 0)
                return -1;
            if (cw_buf_get16(buf, &req->stations[req->station_count].vlan_id) < 0)
                return -1;
            if (cw_buf_get_bytes(buf, req->stations[req->station_count].reserved, 3) < 0)
                return -1;
            req->station_count++;
            break;

        case CW_MSG_ELEM_RESULT_CODE:
            if (cw_tlv_get32(buf, &type, &req->result_code) < 0)
                return -1;
            break;

        default:
            buf->offset += 4 + len;
            break;
        }
    }

    return (req->station_count == 0) ? -1 : 0;
}

/* Pack Station Configuration Response (MsgType = 26, WTP -> AC). */
int cw_station_config_resp_put(cw_buf_t *buf, cw_station_config_resp_t *resp)
{
    if (!buf || !resp)
        return -1;

    return cw_tlv_put32(buf, CW_MSG_ELEM_RESULT_CODE, resp->result_code);
}

int cw_station_config_resp_get(cw_buf_t *buf, cw_station_config_resp_t *resp)
{
    bool has_result_code = false;

    if (!buf || !resp)
        return -1;

    memset(resp, 0, sizeof(*resp));

    while (cw_buf_remaining(buf) > 0) {
        uint16_t type, len;
        if (cw_tlv_peek(buf, &type, &len) < 0)
            return -1;

        switch (type) {
        case CW_MSG_ELEM_RESULT_CODE:
            if (cw_tlv_get32(buf, &type, &resp->result_code) < 0)
                return -1;
            has_result_code = true;
            break;

        default:
            buf->offset += 4 + len;
            break;
        }
    }

    return has_result_code ? 0 : -1;
}