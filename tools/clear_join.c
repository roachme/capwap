#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "capwap/msg.h"

/* Sends a Join Request in clear text to an AC, as a negative test. Prints
 * "reply" if the AC answered and "no reply" otherwise. */
/** @brief Main. */
int main(int argc, char **argv)
{
	struct sockaddr_in ac;
	struct capwap_wtp w;
	struct capwap_ctrl c;
	struct pollfd pfd;
	uint8_t buf[2048];
	int n, fd;

	if (argc != 2) {
		fprintf(stderr, "usage: %s <ac-ipv4>\n", argv[0]);
		return 2;
	}
	memset(&ac, 0, sizeof(ac));
	ac.sin_family = AF_INET;
	ac.sin_port = htons(CAPWAP_CTRL_PORT);
	if (inet_pton(AF_INET, argv[1], &ac.sin_addr) != 1)
		return 2;

	memset(&w, 0, sizeof(w));
	w.vendor_id = 0x0000a0b1;
	w.model = CAPWAP_STR("OPENWRT-TEST");
	w.serial = CAPWAP_STR("SN-CLEAR");
	w.max_radios = 1;
	w.radios_in_use = 1;
	w.wbid = CAPWAP_WBID_IEEE80211;
	w.enc_caps = 0x0001;
	w.hw_version = CAPWAP_STR("1.0");
	w.sw_version = CAPWAP_STR("1.0");
	w.boot_version = CAPWAP_STR("1.0");
	w.frame_tunnel = CAPWAP_TUNNEL_DOT3;
	w.mac_type = CAPWAP_MAC_LOCAL;
	w.name = CAPWAP_STR("wtp-clear");
	w.location = CAPWAP_STR("lab");
	w.ecn = CAPWAP_ECN_LIMITED;
	w.local_ipv4[0] = 127;
	w.local_ipv4[3] = 1;
	w.radios[0] = (struct capwap_radio){ 1, CAPWAP_RADIO_G };
	w.nradios = 1;

	n = capwap_join_req_encode(buf, sizeof(buf), 1, &w);
	if (n < 0)
		return 1;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0 || sendto(fd, buf, (size_t)n, 0,
			     (struct sockaddr *)&ac, sizeof(ac)) < 0)
		return 1;

	pfd.fd = fd;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, 2000) > 0 && (pfd.revents & POLLIN)) {
		n = (int)recv(fd, buf, sizeof(buf), 0);
		if (n > 0 && capwap_ctrl_decode(buf + CAPWAP_HDR_LEN,
						(size_t)n - CAPWAP_HDR_LEN,
						&c) >= 0) {
			printf("reply type %u\n", c.msg_type);
			return 0;
		}
	}
	printf("no reply\n");
	close(fd);
	return 0;
}
