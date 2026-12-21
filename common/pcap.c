#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>
#include <pcap.h>

#include "../libcapwap/include/capwap/buf.h"
#include "pcap.h"

/* Minimal Ethernet (14B) + IPv4 (20B) + UDP (8B) = 42 bytes */
struct __attribute__((packed)) eth_ip_udp_hdr {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t eth_type;      /* 0x0800 (IPv4) */

    uint8_t  ver_ihl;       /* 0x45 */
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;           /* 64 */
    uint8_t  protocol;      /* 17 (UDP) */
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;

    uint16_t src_port;
    uint16_t dst_port;      /* 5246 (CAPWAP Control) */
    uint16_t udp_len;
    uint16_t udp_check;
};

static uint16_t ipv4_checksum(const void *data, size_t len)
{
    const uint16_t *p = (const uint16_t *)data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len == 1)
        sum += *(const uint8_t *)p;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)(~sum);
}

void pcap_save_port(const cw_buf_t *buf, const char *filename, uint16_t dst_port)
{
    uint8_t frame[2048];
    size_t hdr_len = sizeof(struct eth_ip_udp_hdr);

    if (!buf || !buf->data || !filename || hdr_len + buf->offset > sizeof(frame))
        return;

    uint16_t udp_len = (uint16_t)(8 + buf->offset);
    uint16_t ip_len  = (uint16_t)(20 + udp_len);

    struct eth_ip_udp_hdr net = {
        .dst_mac   = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
        .src_mac   = {0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
        .eth_type  = htons(0x0800),
        .ver_ihl   = 0x45,
        .tot_len   = htons(ip_len),
        .id        = htons(1),
        .ttl       = 64,
        .protocol  = 17, /* UDP */
        .saddr     = htonl(0xC0A8010A), /* 192.168.1.10 */
        .daddr     = htonl(0xC0A80101), /* 192.168.1.1  */
        .src_port  = htons(50000),
        .dst_port  = htons(dst_port),   /* 5246 (Control) or 5247 (Data) */
        .udp_len   = htons(udp_len),
    };
    net.check = ipv4_checksum(&net.ver_ihl, 20);

    memcpy(frame, &net, hdr_len);
    memcpy(frame + hdr_len, buf->data, buf->offset);

    pcap_t *pd = pcap_open_dead(DLT_EN10MB, 65535);
    if (!pd)
        return;

    pcap_dumper_t *dumper = pcap_dump_open(pd, filename);
    if (!dumper) {
        pcap_close(pd);
        return;
    }

    struct pcap_pkthdr pkthdr = {0};
    gettimeofday(&pkthdr.ts, NULL);
    pkthdr.caplen = (bpf_u_int32)(hdr_len + buf->offset);
    pkthdr.len    = pkthdr.caplen;

    pcap_dump((u_char *)dumper, &pkthdr, frame);

    pcap_dump_close(dumper);
    pcap_close(pd);
}

void pcap_save(const cw_buf_t *buf, const char *filename)
{
    pcap_save_port(buf, filename, CW_CTRL_UDP_PORT);
}
