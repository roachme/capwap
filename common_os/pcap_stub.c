/* libpcap-free stub for the CAPWAP capture-fixture helpers.
 *
 * The full implementation (common/pcap.c) writes *.pcap captures and links
 * against libpcap. It is only consumed by the dead goto_* fixture harness in
 * ac/ac.c and wtp/wtp.c, never by the live state-machine path (which does
 * plain UDP I/O). On targets where libpcap is unavailable — e.g. a musl
 * OpenWrt rootfs — this stub lets the daemon compile and link without libpcap:
 * the fixture helpers become no-ops so the binary is self-contained.
 *
 * Prefer the real common/pcap.c on hosts that have libpcap installed.
 */

#include <stdint.h>

#include "../libcapwap/include/capwap/buf.h"
#include "pcap.h"

#ifdef CW_OPENWRT
void pcap_save_port(const cw_buf_t *buf, const char *filename, uint16_t dst_port)
{
    (void)buf;
    (void)filename;
    (void)dst_port;
}

void pcap_save(const cw_buf_t *buf, const char *filename)
{
    (void)buf;
    (void)filename;
}
#endif /* CW_OPENWRT */