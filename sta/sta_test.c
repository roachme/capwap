#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define FRAME_LEN 60
#define ETHERTYPE 0x88b5

/** @brief Mac parse. */
static int mac_parse(const char *s, uint8_t mac[6])
{
	unsigned v[6];
	char tail;
	int i;

	if (sscanf(s, "%x:%x:%x:%x:%x:%x%c", &v[0], &v[1], &v[2], &v[3],
		   &v[4], &v[5], &tail) != 6)
		return -1;
	for (i = 0; i < 6; i++) {
		if (v[i] > 255)
			return -1;
		mac[i] = (uint8_t)v[i];
	}
	return 0;
}

/** @brief Mac print. */
static void mac_print(const uint8_t mac[6])
{
	printf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2],
	       mac[3], mac[4], mac[5]);
}

/** @brief Make frame. */
static void make_frame(uint8_t frame[FRAME_LEN], const uint8_t src[6],
		       const uint8_t dst[6], uint32_t id)
{
	struct timespec ts;
	size_t i;

	memcpy(frame, dst, 6);
	memcpy(frame + 6, src, 6);
	frame[12] = (uint8_t)(ETHERTYPE >> 8);
	frame[13] = (uint8_t)ETHERTYPE;
	clock_gettime(CLOCK_REALTIME, &ts);
	memcpy(frame + 14, &id, sizeof(id));
	memcpy(frame + 18, &ts, sizeof(ts));
	for (i = 14 + sizeof(id) + sizeof(ts); i < FRAME_LEN; i++)
		frame[i] = (uint8_t)(i ^ id);
}

/** @brief Send frame. */
static int send_frame(const char *peer_ip, const uint8_t src[6],
		      const uint8_t dst[6], uint32_t id)
{
	struct sockaddr_in peer;
	uint8_t frame[FRAME_LEN];
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket");
		return -1;
	}
	memset(&peer, 0, sizeof(peer));
	peer.sin_family = AF_INET;
	peer.sin_port = htons(9000);
	if (inet_pton(AF_INET, peer_ip, &peer.sin_addr) != 1) {
		fprintf(stderr, "invalid peer IPv4 address: %s\n", peer_ip);
		close(fd);
		return -1;
	}
	make_frame(frame, src, dst, id);
	if (sendto(fd, frame, sizeof(frame), 0, (struct sockaddr *)&peer,
		   sizeof(peer)) != (ssize_t)sizeof(frame)) {
		perror("sendto");
		close(fd);
		return -1;
	}
	printf("sent STA frame id=%u src=", id);
	mac_print(src);
	printf(" dst=");
	mac_print(dst);
	printf(" bytes=%u\n", FRAME_LEN);
	close(fd);
	return 0;
}

/** @brief Listen frames. */
static int listen_frames(uint16_t port, unsigned count, unsigned timeout_ms)
{
	struct sockaddr_in local;
	struct pollfd pfd;
	uint8_t buf[2048];
	unsigned received = 0;
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket");
		return 1;
	}
	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = htonl(INADDR_ANY);
	local.sin_port = htons(port);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("bind");
		close(fd);
		return 1;
	}
	pfd.fd = fd;
	pfd.events = POLLIN;
	printf("STA listener ready on UDP %u; waiting for %u frame(s)\n",
	       port, count);
	fflush(stdout);
	while (received < count) {
		int rc = poll(&pfd, 1, (int)timeout_ms);
		ssize_t n;

		if (rc < 0 && errno == EINTR)
			continue;
		if (rc <= 0) {
			printf("STA listener timeout after %u/%u frame(s)\n", received,
			       count);
			close(fd);
			return 1;
		}
		n = recv(fd, buf, sizeof(buf), 0);
		if (n < 14) {
			printf("ignored short frame (%zd bytes)\n", n);
			continue;
		}
		printf("received frame bytes=%zd src=", n);
		mac_print(buf + 6);
		printf(" dst=");
		mac_print(buf);
		printf(" ethertype=0x%02x%02x\n", buf[12], buf[13]);
		received++;
	}
	close(fd);
	return 0;
}

/** @brief Usage. */
static void usage(const char *argv0)
{
	fprintf(stderr,
		"usage:\n"
		"  %s listen [udp-port [count [timeout-ms]]]\n"
		"  %s send <peer-ip> <src-mac> <dst-mac> <frame-id>\n",
		argv0, argv0);
}

/** @brief Main. */
int main(int argc, char **argv)
{
	uint8_t src[6], dst[6];
	char *end;
	unsigned long id;

	if (argc >= 2 && strcmp(argv[1], "listen") == 0) {
		unsigned long port = argc > 2 ? strtoul(argv[2], NULL, 10) : 9000;
		unsigned long count = argc > 3 ? strtoul(argv[3], NULL, 10) : 1;
		unsigned long timeout = argc > 4 ? strtoul(argv[4], NULL, 10) :
			10000;

		if (port == 0 || port > 65535 || count == 0 || timeout == 0) {
			usage(argv[0]);
			return 2;
		}
		/** @brief Listen frames. */
		return listen_frames((uint16_t)port, (unsigned)count,
				     (unsigned)timeout);
	}
	if (argc != 6 || strcmp(argv[1], "send") != 0 ||
	    mac_parse(argv[3], src) < 0 || mac_parse(argv[4], dst) < 0) {
		usage(argv[0]);
		return 2;
	}
	errno = 0;
	id = strtoul(argv[5], &end, 10);
	if (errno || *end || id > UINT32_MAX) {
		fprintf(stderr, "invalid frame id\n");
		return 2;
	}
	/** @brief Send frame. */
	return send_frame(argv[2], src, dst, (uint32_t)id) < 0 ? 1 : 0;
}
