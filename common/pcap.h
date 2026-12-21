#ifndef COMMON_PCAP_H
#define COMMON_PCAP_H

#include <stdint.h>
#include "../libcapwap/include/capwap/buf.h"

#define CW_CTRL_UDP_PORT    5246
#define CW_DATA_UDP_PORT    5247

void pcap_save_port(const cw_buf_t *buf, const char *filename, uint16_t dst_port);
void pcap_save(const cw_buf_t *buf, const char *filename);

#endif /* COMMON_PCAP_H */
