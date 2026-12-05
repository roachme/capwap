#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "capwap/msg.h"
#include "daemon.h"

#define TAG		"ac"
#define BUF_MAX		2048
#define MAX_SESSIONS	64
#define NAME_MAX_LEN	512

struct session {
	int used;
	struct sockaddr_in peer;
	uint8_t session_id[16];
	char name[NAME_MAX_LEN + 1];
	uint64_t last_seen;
};

struct ac {
	int fd;
	uint16_t port;
	uint8_t addr[4];
	const char *name;
	unsigned echo_timeout_ms;
	struct session sessions[MAX_SESSIONS];
	uint8_t tx[BUF_MAX];
};

static unsigned env_uint(const char *name, unsigned def)
{
	const char *v = getenv(name);

	return v ? (unsigned)strtoul(v, NULL, 10) : def;
}

static int load_config(struct ac *a)
{
	const char *addr = getenv("AC_ADDR");

	if (!addr) {
		fprintf(stderr, "AC_ADDR is required (the address WTPs use)\n");
		return -1;
	}
	if (inet_pton(AF_INET, addr, a->addr) != 1) {
		fprintf(stderr, "AC_ADDR must be an IPv4 address\n");
		return -1;
	}
	a->name = getenv("AC_NAME") ? getenv("AC_NAME") : "ac";
	a->port = (uint16_t)env_uint("AC_PORT", CAPWAP_CTRL_PORT);
	a->echo_timeout_ms = env_uint("AC_ECHO_TIMEOUT_MS", 90000);
	return 0;
}

static int same_peer(const struct sockaddr_in *x, const struct sockaddr_in *y)
{
	return x->sin_addr.s_addr == y->sin_addr.s_addr &&
	       x->sin_port == y->sin_port;
}

static struct session *find_session(struct ac *a, const struct sockaddr_in *p)
{
	size_t i;

	for (i = 0; i < MAX_SESSIONS; i++)
		if (a->sessions[i].used && same_peer(&a->sessions[i].peer, p))
			return &a->sessions[i];
	return NULL;
}

static unsigned active_sessions(const struct ac *a)
{
	unsigned n = 0;
	size_t i;

	for (i = 0; i < MAX_SESSIONS; i++)
		if (a->sessions[i].used)
			n++;
	return n;
}

static void fill_ac_info(const struct ac *a, struct capwap_ac *info,
			 const struct capwap_wtp *w)
{
	size_t i;

	memset(info, 0, sizeof(*info));
	info->stations = 0;
	info->station_limit = 255;
	info->active_wtps = (uint16_t)active_sessions(a);
	info->max_wtps = MAX_SESSIONS;
	info->security = 0x01;
	info->dtls_policy = 0;
	info->name = (struct capwap_str){ (const uint8_t *)a->name,
					  strlen(a->name) };
	memcpy(info->ctrl[0].addr, a->addr, 4);
	info->ctrl[0].wtp_count = (uint16_t)active_sessions(a);
	info->nctrl = 1;
	memcpy(info->local_ipv4, a->addr, 4);
	info->ecn = CAPWAP_ECN_LIMITED;
	info->result_code = CAPWAP_RESULT_SUCCESS;

	/* Advertise the WTP's radios, limited to the bindings this AC serves. */
	for (i = 0; i < w->nradios; i++) {
		info->radios[i].rid = w->radios[i].rid;
		info->radios[i].type = w->radios[i].type &
			(CAPWAP_RADIO_N | CAPWAP_RADIO_G | CAPWAP_RADIO_A |
			 CAPWAP_RADIO_B);
	}
	info->nradios = w->nradios;
}

static void send_to(struct ac *a, const struct sockaddr_in *peer, int len)
{
	if (len < 0) {
		logf_(TAG, "failed to encode response: %d", len);
		return;
	}
	sendto(a->fd, a->tx, (size_t)len, 0, (const struct sockaddr *)peer,
	       sizeof(*peer));
}

static void on_discovery(struct ac *a, const struct sockaddr_in *peer,
			 const uint8_t *buf, size_t n, uint8_t seq)
{
	struct capwap_wtp w;
	struct capwap_ctrl c;
	struct capwap_ac info;

	if (capwap_discovery_req_decode(buf, n, &c, &w) < 0) {
		logf_(TAG, "invalid discovery request from %s",
		      inet_ntoa(peer->sin_addr));
		return;
	}
	logf_(TAG, "discovery from serial '%.*s' (%s)", (int)w.serial.len,
	      (const char *)w.serial.p, inet_ntoa(peer->sin_addr));
	fill_ac_info(a, &info, &w);
	send_to(a, peer, capwap_discovery_resp_encode(a->tx, sizeof(a->tx),
						      seq, &info));
}

static void on_join(struct ac *a, const struct sockaddr_in *peer,
		    const uint8_t *buf, size_t n, uint8_t seq, uint64_t now)
{
	struct capwap_wtp w;
	struct capwap_ctrl c;
	struct capwap_ac info;
	struct session *s;
	size_t i;

	if (capwap_join_req_decode(buf, n, &c, &w) < 0) {
		logf_(TAG, "invalid join request from %s, dropped",
		      inet_ntoa(peer->sin_addr));
		return;
	}

	s = find_session(a, peer);
	if (!s) {
		for (i = 0; i < MAX_SESSIONS && !s; i++)
			if (!a->sessions[i].used)
				s = &a->sessions[i];
	}
	if (!s) {
		logf_(TAG, "session table full, join from '%.*s' refused",
		      (int)w.name.len, (const char *)w.name.p);
		return;
	}

	s->used = 1;
	s->peer = *peer;
	memcpy(s->session_id, w.session_id, 16);
	s->last_seen = now;
	memset(s->name, 0, sizeof(s->name));
	memcpy(s->name, w.name.p, w.name.len < NAME_MAX_LEN ? w.name.len
							     : NAME_MAX_LEN);

	logf_(TAG, "joined: WTP '%s' session %02x%02x%02x%02x... (%u active)",
	      s->name, s->session_id[0], s->session_id[1], s->session_id[2],
	      s->session_id[3], active_sessions(a));

	fill_ac_info(a, &info, &w);
	send_to(a, peer, capwap_join_resp_encode(a->tx, sizeof(a->tx), seq,
						 &info));
}

static void on_echo(struct ac *a, const struct sockaddr_in *peer,
		    uint8_t seq, uint64_t now)
{
	struct session *s = find_session(a, peer);

	if (!s) {
		logf_(TAG, "echo from unjoined peer %s ignored",
		      inet_ntoa(peer->sin_addr));
		return;
	}
	s->last_seen = now;
	logf_(TAG, "echo from WTP '%s'", s->name);
	send_to(a, peer, capwap_echo_resp_encode(a->tx, sizeof(a->tx), seq));
}

static void on_message(struct ac *a, const struct sockaddr_in *peer,
		       const uint8_t *buf, size_t n, uint64_t now)
{
	struct capwap_ctrl c;
	const uint8_t *el;
	size_t eln;

	if (capwap_msg_parse(buf, n, &c, &el, &eln) < 0) {
		logf_(TAG, "malformed message from %s dropped",
		      inet_ntoa(peer->sin_addr));
		return;
	}

	switch (c.msg_type) {
	case CAPWAP_MSG_DISCOVERY_REQ:
		on_discovery(a, peer, buf, n, c.seq);
		break;
	case CAPWAP_MSG_JOIN_REQ:
		on_join(a, peer, buf, n, c.seq, now);
		break;
	case CAPWAP_MSG_ECHO_REQ:
		on_echo(a, peer, c.seq, now);
		break;
	default:
		logf_(TAG, "unsupported message type %u from %s", c.msg_type,
		      inet_ntoa(peer->sin_addr));
		break;
	}
}

static void expire_sessions(struct ac *a, uint64_t now)
{
	size_t i;

	for (i = 0; i < MAX_SESSIONS; i++) {
		struct session *s = &a->sessions[i];

		if (s->used && now - s->last_seen > a->echo_timeout_ms) {
			logf_(TAG, "WTP '%s' timed out, session removed",
			      s->name);
			s->used = 0;
		}
	}
}

int main(void)
{
	struct ac a;
	struct sockaddr_in local, peer;
	struct pollfd pfd;
	uint8_t buf[BUF_MAX];

	memset(&a, 0, sizeof(a));
	if (load_config(&a) < 0)
		return 1;

	a.fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (a.fd < 0) {
		perror("ac socket");
		return 1;
	}
	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = htonl(INADDR_ANY);
	local.sin_port = htons(a.port);
	if (bind(a.fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("ac bind");
		return 1;
	}

	logf_(TAG, "AC '%s' listening on %u, advertising %u.%u.%u.%u",
	      a.name, a.port, a.addr[0], a.addr[1], a.addr[2], a.addr[3]);

	pfd.fd = a.fd;
	pfd.events = POLLIN;
	for (;;) {
		socklen_t pl = sizeof(peer);
		ssize_t n;

		if (poll(&pfd, 1, 1000) < 0 && errno != EINTR) {
			perror("poll");
			return 1;
		}
		if (pfd.revents & POLLIN) {
			n = recvfrom(a.fd, buf, sizeof(buf), 0,
				     (struct sockaddr *)&peer, &pl);
			if (n > 0)
				on_message(&a, &peer, buf, (size_t)n, now_ms());
		}
		expire_sessions(&a, now_ms());
	}
}
