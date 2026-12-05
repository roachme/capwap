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

#define TAG		"wtp"
#define BUF_MAX		2048

enum state {
	ST_DISCOVERY,
	ST_JOIN,
	ST_RUN,
};

static const char *state_names[] = { "DISCOVERY", "JOIN", "RUN" };

struct config {
	struct sockaddr_in ac;
	const char *name;
	unsigned echo_ms;
	unsigned retx_ms;
	unsigned silent_ms;
	unsigned max_retx;
};

struct wtp {
	struct config cfg;
	struct capwap_wtp info;
	int fd;
	enum state state;
	uint8_t seq;
	uint8_t session_id[16];
	uint8_t tx[BUF_MAX];
	size_t txlen;
	int pending;
	uint8_t pending_seq;
	unsigned tries;
	uint64_t deadline;
};

static unsigned env_uint(const char *name, unsigned def)
{
	const char *v = getenv(name);

	return v ? (unsigned)strtoul(v, NULL, 10) : def;
}

static int load_config(struct config *c)
{
	const char *host = getenv("WTP_AC");
	const char *name = getenv("WTP_NAME");

	if (!host || !name) {
		fprintf(stderr, "WTP_AC and WTP_NAME are required\n");
		return -1;
	}
	memset(&c->ac, 0, sizeof(c->ac));
	c->ac.sin_family = AF_INET;
	c->ac.sin_port = htons(env_uint("WTP_AC_PORT", CAPWAP_CTRL_PORT));
	if (inet_pton(AF_INET, host, &c->ac.sin_addr) != 1) {
		fprintf(stderr, "WTP_AC must be an IPv4 address\n");
		return -1;
	}
	c->name = name;
	c->echo_ms = env_uint("WTP_ECHO_MS", 30000);
	c->retx_ms = env_uint("WTP_RETX_MS", 3000);
	c->silent_ms = env_uint("WTP_SILENT_MS", 30000);
	c->max_retx = env_uint("WTP_MAX_RETX", 5);
	return 0;
}

static void fill_info(struct wtp *w)
{
	memset(&w->info, 0, sizeof(w->info));
	w->info.discovery_type = CAPWAP_DISCOVERY_STATIC;
	w->info.vendor_id = 0x0000a0b1;
	w->info.model = CAPWAP_STR("OPENWRT-TEST");
	w->info.serial = CAPWAP_STR("SN-0001");
	w->info.max_radios = 2;
	w->info.radios_in_use = 2;
	w->info.wbid = CAPWAP_WBID_IEEE80211;
	w->info.enc_caps = 0x0001;
	w->info.hw_version = CAPWAP_STR("1.0");
	w->info.sw_version = CAPWAP_STR("openwrt-test");
	w->info.boot_version = CAPWAP_STR("1.0");
	w->info.frame_tunnel = CAPWAP_TUNNEL_DOT3;
	w->info.mac_type = CAPWAP_MAC_LOCAL;
	w->info.name = (struct capwap_str){ (const uint8_t *)w->cfg.name,
					    strlen(w->cfg.name) };
	w->info.location = CAPWAP_STR("lab");
	memcpy(w->info.session_id, w->session_id, 16);
	w->info.ecn = CAPWAP_ECN_LIMITED;
	w->info.radios[0] = (struct capwap_radio){ 1, CAPWAP_RADIO_N |
						      CAPWAP_RADIO_G |
						      CAPWAP_RADIO_B };
	w->info.radios[1] = (struct capwap_radio){ 2, CAPWAP_RADIO_A };
	w->info.nradios = 2;
}

static void set_state(struct wtp *w, enum state s)
{
	logf_(TAG, "state %s -> %s", state_names[w->state], state_names[s]);
	w->state = s;
}

static void send_request(struct wtp *w, int len, uint8_t seq)
{
	if (len < 0) {
		logf_(TAG, "failed to encode request: %d", len);
		return;
	}
	w->txlen = (size_t)len;
	w->pending = 1;
	w->pending_seq = seq;
	w->tries = 1;
	w->deadline = now_ms() + w->cfg.retx_ms;
	send(w->fd, w->tx, w->txlen, 0);
}

static void send_discovery(struct wtp *w)
{
	uint8_t seq = w->seq++;

	send_request(w, capwap_discovery_req_encode(w->tx, sizeof(w->tx), seq,
						    &w->info), seq);
}

static void send_join(struct wtp *w)
{
	uint8_t seq = w->seq++;
	struct sockaddr_in local;
	socklen_t sl = sizeof(local);

	if (getsockname(w->fd, (struct sockaddr *)&local, &sl) == 0)
		memcpy(w->info.local_ipv4, &local.sin_addr, 4);
	send_request(w, capwap_join_req_encode(w->tx, sizeof(w->tx), seq,
					       &w->info), seq);
}

static void send_echo(struct wtp *w)
{
	uint8_t seq = w->seq++;

	send_request(w, capwap_echo_req_encode(w->tx, sizeof(w->tx), seq), seq);
}

static void on_timer(struct wtp *w, uint64_t now)
{
	if (now < w->deadline)
		return;

	if (w->pending) {
		if (w->tries < w->cfg.max_retx) {
			w->tries++;
			w->deadline = now + w->cfg.retx_ms;
			logf_(TAG, "retransmit seq %u (try %u)", w->pending_seq,
			      w->tries);
			send(w->fd, w->tx, w->txlen, 0);
			return;
		}
		w->pending = 0;
		logf_(TAG, "no response to seq %u after %u tries",
		      w->pending_seq, w->tries);
		if (w->state == ST_DISCOVERY) {
			w->deadline = now + w->cfg.silent_ms;
			logf_(TAG, "sulking for %u ms", w->cfg.silent_ms);
		} else {
			set_state(w, ST_DISCOVERY);
			w->deadline = now;
		}
		return;
	}

	switch (w->state) {
	case ST_DISCOVERY:
		send_discovery(w);
		break;
	case ST_JOIN:
		send_join(w);
		break;
	case ST_RUN:
		send_echo(w);
		break;
	}
}

static void on_message(struct wtp *w, const uint8_t *buf, size_t n)
{
	struct capwap_ctrl c;
	struct capwap_ac ac;
	const uint8_t *el;
	size_t eln;

	if (capwap_msg_parse(buf, n, &c, &el, &eln) < 0) {
		logf_(TAG, "malformed message dropped");
		return;
	}
	if (!w->pending || c.seq != w->pending_seq)
		return;

	switch (w->state) {
	case ST_DISCOVERY:
		if (c.msg_type != CAPWAP_MSG_DISCOVERY_RESP)
			return;
		if (capwap_discovery_resp_decode(buf, n, &c, &ac) < 0) {
			logf_(TAG, "invalid discovery response");
			return;
		}
		logf_(TAG, "discovery response from AC '%.*s'",
		      (int)ac.name.len, (const char *)ac.name.p);
		w->pending = 0;
		set_state(w, ST_JOIN);
		send_join(w);
		break;
	case ST_JOIN:
		if (c.msg_type != CAPWAP_MSG_JOIN_RESP)
			return;
		if (capwap_join_resp_decode(buf, n, &c, &ac) < 0) {
			logf_(TAG, "invalid join response");
			return;
		}
		w->pending = 0;
		if (ac.result_code != CAPWAP_RESULT_SUCCESS) {
			logf_(TAG, "join rejected, result %u", ac.result_code);
			set_state(w, ST_DISCOVERY);
			w->deadline = now_ms();
			return;
		}
		logf_(TAG, "joined AC '%.*s'", (int)ac.name.len,
		      (const char *)ac.name.p);
		set_state(w, ST_RUN);
		w->deadline = now_ms() + w->cfg.echo_ms;
		break;
	case ST_RUN:
		if (c.msg_type != CAPWAP_MSG_ECHO_RESP)
			return;
		w->pending = 0;
		w->deadline = now_ms() + w->cfg.echo_ms;
		break;
	}
}

static void session_id_random(uint8_t *out)
{
	FILE *f = fopen("/dev/urandom", "rb");

	if (!f || fread(out, 1, 16, f) != 16) {
		logf_(TAG, "cannot read /dev/urandom");
		exit(1);
	}
	fclose(f);
}

int main(void)
{
	struct wtp w;
	uint8_t buf[BUF_MAX];
	struct pollfd pfd;

	memset(&w, 0, sizeof(w));
	if (load_config(&w.cfg) < 0)
		return 1;
	session_id_random(w.session_id);
	fill_info(&w);

	w.fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (w.fd < 0 || connect(w.fd, (struct sockaddr *)&w.cfg.ac,
				sizeof(w.cfg.ac)) < 0) {
		perror("wtp socket");
		return 1;
	}

	w.state = ST_DISCOVERY;
	w.deadline = now_ms();
	logf_(TAG, "starting as '%s', AC %s:%u", w.cfg.name,
	      inet_ntoa(w.cfg.ac.sin_addr), ntohs(w.cfg.ac.sin_port));

	pfd.fd = w.fd;
	pfd.events = POLLIN;
	for (;;) {
		uint64_t now = now_ms();
		int wait = 1000, r;
		ssize_t n;

		on_timer(&w, now);
		now = now_ms();
		if (w.deadline > now && w.deadline - now < (uint64_t)wait)
			wait = (int)(w.deadline - now);
		else if (w.deadline <= now)
			wait = 0;

		r = poll(&pfd, 1, wait);
		if (r < 0 && errno != EINTR) {
			perror("poll");
			return 1;
		}
		if (r <= 0 || !(pfd.revents & POLLIN))
			continue;

		n = recv(w.fd, buf, sizeof(buf), 0);
		if (n < 0) {
			if (errno == ECONNREFUSED)
				logf_(TAG, "AC unreachable");
			continue;
		}
		on_message(&w, buf, (size_t)n);
	}
}
