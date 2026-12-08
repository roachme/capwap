#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "bytes.h"
#include "capwap/data.h"
#include "capwap/frag.h"
#include "capwap/msg.h"
#include "conf.h"
#include "daemon.h"

#define TAG			"ac"
#define BUF_MAX			2048
#define MAX_PEERS		64
#define NAME_MAX_LEN		512
#define JOIN_TIMEOUT_MS		30000
#define ADMIN_RETX_MS_DEFAULT	3000
#define ADMIN_MAX_RETX_DEFAULT	5
#define DEFAULT_CONF		"/etc/capwap/ac.conf"

#define CMD_NONE		0
#define CMD_UPDATE		1
#define CMD_CLEAR		2
#define CMD_RESET		3

static volatile sig_atomic_t g_cmd = CMD_NONE;

/** Internal structure peer. */
struct peer {
/**< Whether this peer slot is occupied. */
	int used;
/**< AC IPv4 address. */
	struct sockaddr_in addr;
/**< Whether the WTP has completed the join sequence. */
	int joined;
/**< Monotonic timestamp when the peer was allocated. */
	uint64_t created;
/**< Monotonic timestamp of the last received packet. */
	uint64_t last_seen;
/**< CAPWAP session identifier assigned to the WTP. */
	uint8_t session_id[16];
/**< AC name advertised during discovery. */
	char name[NAME_MAX_LEN + 1];
/**< Fragment ID for outgoing AC messages. */
	uint16_t frag_id;
/**< Reassembly state for received control fragments. */
	struct capwap_reasm rx;
/**< Whether the WTP data channel is bound. */
	int data_bound;
/**< WTP data-channel address. */
	struct sockaddr_in data_addr;
/**< Whether a request is cached for duplicate handling. */
	int have_req;
/**< Sequence number of the cached request. */
	uint8_t req_seq;
/**< Message type of the cached request. */
	uint32_t req_type;
/**< Cached response for duplicate requests. */
	uint8_t resp[BUF_MAX];
/**< Number of valid bytes in @p resp. */
	size_t resp_len;
/**< Whether an administrative request awaits a response. */
	int admin_pending;
/**< Sequence number of the pending administrative request. */
	uint8_t admin_seq;
/**< Message type of the pending administrative request. */
	uint32_t admin_type;
/**< Serialized pending administrative request. */
	uint8_t admin_buf[BUF_MAX];
/**< Number of valid bytes in @p admin_buf. */
	size_t admin_len;
/**< Number of attempts made for the administrative request. */
	unsigned admin_tries;
/**< Response deadline for the administrative request. */
	uint64_t admin_deadline;
};

/** Internal structure ac. */
struct ac {
/**< CAPWAP control listening socket. */
	int fd;
/**< CAPWAP control port. */
	uint16_t port;
/**< CAPWAP data listening port. */
	uint16_t data_port;
/**< AC IPv4 address. */
	uint8_t addr[4];
/**< AC name advertised during discovery. */
	const char *name;
/**< Maximum number of joined WTPs. */
	unsigned max_wtps;
/**< Echo response timeout in milliseconds. */
	unsigned echo_timeout_ms;
/**< Current echo interval in seconds. */
	unsigned echo_seconds;
/**< Discovery response interval in seconds. */
	unsigned discovery_seconds;
/**< Echo interval to apply after configuration update. */
	unsigned updated_echo_seconds;
/**< Administrative request retransmission interval. */
	unsigned admin_retx_ms;
/**< Maximum administrative request retransmissions. */
	unsigned admin_max_retx;
/**< Next control message sequence number. */
	uint8_t seq;
/**< Maximum CAPWAP datagram size. */
	size_t mtu;
/**< Whether a signal command is being processed. */
	int in_request;
	/* Test-only load override, so discovery selection is deterministic. */
/**< Whether the test load override is enabled. */
	int report_set;
/**< Active WTP count advertised by the test override. */
	uint16_t report_active;
/**< Maximum WTP count advertised by the test override. */
	uint16_t report_max;
/**< CAPWAP data listening socket. */
	int dfd;
/**< Connected WTP peer slots. */
	struct peer peers[MAX_PEERS];
/**< Control transmit buffer. */
	uint8_t tx[BUF_MAX];
};

/** @brief Usage. */
static void usage(const char *prog)
{
	fprintf(stderr, "usage: %s [-c config-file]\n"
		"  -c file  read configuration from file (default: %s, used\n"
		"           when present; otherwise environment variables)\n"
		"  -h       show this help\n", prog, DEFAULT_CONF);
}

/** @brief Load config. */
static int load_config(struct ac *a, const struct capwap_conf *c)
{
	const char *addr = conf_env(c, "AC_ADDR");

	if (!addr) {
		fprintf(stderr, "AC_ADDR is required\n");
		return -1;
	}
	if (inet_pton(AF_INET, addr, a->addr) != 1) {
		fprintf(stderr, "AC_ADDR must be an IPv4 address\n");
		return -1;
	}
	a->name = conf_env(c, "AC_NAME") ? conf_env(c, "AC_NAME") : "ac";
	a->port = (uint16_t)conf_uint(c, "AC_PORT", CAPWAP_CTRL_PORT);
	a->data_port = (uint16_t)conf_uint(c, "AC_DATA_PORT", CAPWAP_DATA_PORT);
	a->max_wtps = conf_uint(c, "AC_MAX_WTPS", MAX_PEERS);
	if (a->max_wtps > MAX_PEERS)
		a->max_wtps = MAX_PEERS;
	a->echo_timeout_ms = conf_uint(c, "AC_ECHO_TIMEOUT_MS", 90000);
	a->echo_seconds = conf_uint(c, "AC_ECHO_SECONDS", 30);
	a->discovery_seconds = conf_uint(c, "AC_DISCOVERY_SECONDS", 5);
	a->updated_echo_seconds = conf_uint(c, "AC_UPDATED_ECHO_SECONDS", 4);
	a->admin_retx_ms = conf_uint(c, "AC_ADMIN_RETX_MS",
				    ADMIN_RETX_MS_DEFAULT);
	a->admin_max_retx = conf_uint(c, "AC_ADMIN_MAX_RETX",
				      ADMIN_MAX_RETX_DEFAULT);
	a->mtu = conf_uint(c, "AC_MTU", 1200);
	if (conf_env(c, "AC_REPORT_ACTIVE") && conf_env(c, "AC_REPORT_MAX")) {
		a->report_set = 1;
		a->report_active = (uint16_t)conf_uint(c, "AC_REPORT_ACTIVE",
						       0);
		a->report_max = (uint16_t)conf_uint(c, "AC_REPORT_MAX", 1);
	}
	return 0;
}

/** @brief Same peer. */
static int same_peer(const struct sockaddr_in *x, const struct sockaddr_in *y)
{
	return x->sin_addr.s_addr == y->sin_addr.s_addr &&
	       x->sin_port == y->sin_port;
}

/** @brief Find peer. */
static struct peer *find_peer(struct ac *a, const struct sockaddr_in *p)
{
	size_t i;

	for (i = 0; i < MAX_PEERS; i++)
		if (a->peers[i].used && same_peer(&a->peers[i].addr, p))
			return &a->peers[i];
	return NULL;
}

/** @brief Alloc peer. */
static struct peer *alloc_peer(struct ac *a, const struct sockaddr_in *addr,
			       uint64_t now)
{
	size_t i;
	struct peer *p = NULL;

	for (i = 0; i < MAX_PEERS && !p; i++)
		if (!a->peers[i].used)
			p = &a->peers[i];
	if (!p)
		return NULL;

	memset(p, 0, sizeof(*p));
	p->used = 1;
	p->addr = *addr;
	p->created = now;
	p->last_seen = now;
	return p;
}

/** @brief Free peer. */
static void free_peer(struct peer *p)
{
	p->used = 0;
}

/** @brief Active wtps. */
static unsigned active_wtps(const struct ac *a)
{
	unsigned n = 0;
	size_t i;

	for (i = 0; i < MAX_PEERS; i++)
		if (a->peers[i].used && a->peers[i].joined)
			n++;
	return n;
}

/** @brief Fill ac info. */
static void fill_ac_info(const struct ac *a, struct capwap_ac *info,
			 const struct capwap_wtp *w)
{
	size_t i;

	memset(info, 0, sizeof(*info));
	info->station_limit = 255;
	info->active_wtps = (uint16_t)active_wtps(a);
	info->max_wtps = (uint16_t)a->max_wtps;
	if (a->report_set) {
		info->active_wtps = a->report_active;
		info->max_wtps = a->report_max;
	}
	info->security = 0x01;
	/* Clear-text data channel supported (C bit). */
	info->dtls_policy = 0x02;
	info->name = (struct capwap_str){ (const uint8_t *)a->name,
					  strlen(a->name) };
	info->hw_version = CAPWAP_STR("ac-hw-1.0");
	info->sw_version = CAPWAP_STR("ac-sw-1.0");
	memcpy(info->ctrl[0].addr, a->addr, 4);
	info->ctrl[0].wtp_count = (uint16_t)active_wtps(a);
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

/* Clear-text reply, used only for discovery. */
/** @brief Send clear. */
static void send_clear(struct ac *a, const struct sockaddr_in *peer, int len)
{
	if (len < 0) {
		logf_(TAG, "failed to encode response: %d", len);
		return;
	}
	sendto(a->fd, a->tx, (size_t)len, 0, (const struct sockaddr *)peer,
	       sizeof(*peer));
}

/* Sends one CAPWAP message to a peer, split into fragments of at most mtu
 * bytes when it does not fit. Returns 0 or -1. */
/** @brief Send msg. */
static int send_msg(struct ac *a, const struct sockaddr_in *to,
		    const uint8_t *msg, size_t len, uint16_t frag_id)
{
	uint8_t frag[CAPWAP_HDR_MAX + CAPWAP_MSG_MAX];
	size_t off = 0;

	for (;;) {
		int n = capwap_frag_next(msg, len, &off, frag_id, a->mtu, frag,
					 sizeof(frag));

		if (n < 0)
			return -1;
		if (n == 0)
			return 0;
		if (sendto(a->fd, frag, (size_t)n, 0,
			   (const struct sockaddr *)to, sizeof(*to)) != n)
			return -1;
	}
}

/** @brief Send secure. */
static void send_secure(struct ac *a, struct peer *p, int len)
{
	if (len < 0) {
		logf_(TAG, "failed to encode response: %d", len);
		return;
	}
	if (a->in_request && (size_t)len <= sizeof(p->resp)) {
		memcpy(p->resp, a->tx, (size_t)len);
		p->resp_len = (size_t)len;
	}
	if (send_msg(a, &p->addr, a->tx, (size_t)len, p->frag_id++) < 0)
		logf_(TAG, "send to '%s' failed", p->name);
}

/** @brief On discovery. */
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
	send_clear(a, peer, capwap_discovery_resp_encode(a->tx, sizeof(a->tx),
							 seq, &info));
}

/** @brief Joined wtps other than @p p that do not use @p name. */
static unsigned joined_excluding(const struct ac *a, const struct peer *p,
				 const char *name)
{
	unsigned n = 0;
	size_t i;

	for (i = 0; i < MAX_PEERS; i++) {
		const struct peer *q = &a->peers[i];

		if (q != p && q->used && q->joined && strcmp(q->name, name) != 0)
			n++;
	}
	return n;
}

/* Returns the Result Code for a Join Request. A WTP that uses a binding
 * other than IEEE 802.11 or arrives when the AC is full is refused. */
/** @brief Join result. */
static uint32_t join_result(const struct ac *a, const struct peer *p,
			    const struct capwap_wtp *w)
{
	char name[NAME_MAX_LEN + 1];
	size_t len = w->name.len < NAME_MAX_LEN ? w->name.len : NAME_MAX_LEN;

	if (w->wbid != CAPWAP_WBID_IEEE80211)
		return CAPWAP_RESULT_JOIN_BINDING;
	memcpy(name, w->name.p, len);
	name[len] = '\0';
	if (joined_excluding(a, p, name) >= a->max_wtps)
		return CAPWAP_RESULT_JOIN_RESOURCE;
	return CAPWAP_RESULT_SUCCESS;
}

/** @brief On join. */
static void on_join(struct ac *a, struct peer *p, const uint8_t *buf,
		    size_t n, uint8_t seq)
{
	struct capwap_wtp w;
	struct capwap_ctrl c;
	struct capwap_ac info;
	uint32_t result;

	if (capwap_join_req_decode(buf, n, &c, &w) < 0) {
		logf_(TAG, "invalid join request from %s, dropped",
		      inet_ntoa(p->addr.sin_addr));
		return;
	}

	if (p->joined && memcmp(p->session_id, w.session_id, 16) == 0) {
		logf_(TAG, "rejoin of '%s' with the same session, refreshed",
		      p->name);
		fill_ac_info(a, &info, &w);
		send_secure(a, p, capwap_join_resp_encode(a->tx, sizeof(a->tx),
							  seq, &info));
		return;
	}

	result = join_result(a, p, &w);
	if (result != CAPWAP_RESULT_SUCCESS) {
		logf_(TAG, "join from %s refused, result %u",
		      inet_ntoa(p->addr.sin_addr), result);
		p->joined = 0;
		fill_ac_info(a, &info, &w);
		info.result_code = result;
		send_secure(a, p, capwap_join_resp_encode(a->tx, sizeof(a->tx),
							  seq, &info));
		return;
	}

	p->joined = 1;
	memcpy(p->session_id, w.session_id, 16);
	memset(p->name, 0, sizeof(p->name));
	memcpy(p->name, w.name.p, w.name.len < NAME_MAX_LEN ? w.name.len
							     : NAME_MAX_LEN);
	p->last_seen = now_ms();

	/* A WTP that restarts comes back from a new address. Its old session
	 * is stale, so it is replaced rather than counted twice. */
	for (size_t i = 0; i < MAX_PEERS; i++) {
		struct peer *q = &a->peers[i];

		if (q != p && q->used && q->joined && strcmp(q->name, p->name) == 0) {
			logf_(TAG, "replacing stale session of '%s'", q->name);
			free_peer(q);
		}
	}

	logf_(TAG, "joined: WTP '%s' session %02x%02x%02x%02x... (%u active)",
	      p->name, p->session_id[0], p->session_id[1], p->session_id[2],
	      p->session_id[3], active_wtps(a));

	fill_ac_info(a, &info, &w);
	send_secure(a, p, capwap_join_resp_encode(a->tx, sizeof(a->tx), seq,
						  &info));
}

/** @brief On echo. */
static void on_echo(struct ac *a, struct peer *p, uint8_t seq, uint64_t now)
{
	if (!p->joined) {
		logf_(TAG, "echo from unjoined peer %s ignored",
		      inet_ntoa(p->addr.sin_addr));
		return;
	}
	p->last_seen = now;
	logf_(TAG, "echo from WTP '%s'", p->name);
	send_secure(a, p, capwap_echo_resp_encode(a->tx, sizeof(a->tx), seq));
}

/** @brief On config. */
static void on_config(struct ac *a, struct peer *p, const uint8_t *buf,
		      size_t n, uint8_t seq)
{
	struct capwap_cfg_req req;
	struct capwap_cfg_resp resp;
	struct capwap_ctrl c;
	size_t i;

	if (!p->joined) {
		logf_(TAG, "configuration from unjoined peer %s ignored",
		      inet_ntoa(p->addr.sin_addr));
		return;
	}
	if (capwap_config_status_req_decode(buf, n, &c, &req) < 0) {
		logf_(TAG, "invalid configuration request from '%s'", p->name);
		return;
	}
	logf_(TAG, "configuration from WTP '%s': %zu radio(s)", p->name,
	      req.nadmin);

	memset(&resp, 0, sizeof(resp));
	resp.discovery_interval = (uint8_t)a->discovery_seconds;
	resp.echo_interval = (uint8_t)a->echo_seconds;
	for (i = 0; i < req.nadmin; i++) {
		resp.decrypt[i].rid = req.admin[i].rid;
		resp.decrypt[i].interval = 30;
	}
	resp.ndecrypt = req.nadmin ? req.nadmin : 1;
	if (!req.nadmin) {
		resp.decrypt[0].rid = 1;
		resp.decrypt[0].interval = 30;
	}
	resp.idle_timeout = 300;
	resp.fallback = CAPWAP_FALLBACK_DISABLED;
	memcpy(resp.ac[0].addr, a->addr, 4);
	resp.nac = 1;

	send_secure(a, p, capwap_config_status_resp_encode(a->tx, sizeof(a->tx),
							   seq, &resp));
}

/** @brief On config update resp. */
static void on_config_update_resp(struct peer *p, const uint8_t *buf,
				  size_t n)
{
	struct capwap_ctrl c;
	uint32_t result;

	if (capwap_config_update_resp_decode(buf, n, &c, &result) < 0) {
		logf_(TAG, "invalid configuration update response from '%s'",
		      p->name);
		return;
	}
	if (p->admin_pending && p->admin_type == CAPWAP_MSG_CONFIG_UPDATE_REQ &&
	    p->admin_seq == c.seq) {
		p->admin_pending = 0;
	} else {
		return;
	}
	logf_(TAG, "configuration update result %u from '%s'", result, p->name);
}

/** @brief On clear config resp. */
static void on_clear_config_resp(struct peer *p, const uint8_t *buf, size_t n)
{
	struct capwap_ctrl c;
	uint32_t result;

	if (capwap_clear_config_resp_decode(buf, n, &c, &result) < 0) {
		logf_(TAG, "invalid clear configuration response from '%s'",
		      p->name);
		return;
	}
	if (p->admin_pending && p->admin_type == CAPWAP_MSG_CLEAR_CONFIG_REQ &&
	    p->admin_seq == c.seq) {
		p->admin_pending = 0;
	} else {
		return;
	}
	logf_(TAG, "clear configuration result %u from '%s'", result, p->name);
}

/** @brief On reset resp. */
static void on_reset_resp(struct peer *p, const uint8_t *buf, size_t n)
{
	struct capwap_ctrl c;
	uint32_t result;

	if (capwap_reset_resp_decode(buf, n, &c, &result) < 0) {
		logf_(TAG, "invalid reset response from '%s'", p->name);
		return;
	}
	if (p->admin_pending && p->admin_type == CAPWAP_MSG_RESET_REQ &&
	    p->admin_seq == c.seq) {
		p->admin_pending = 0;
	} else {
		return;
	}
	logf_(TAG, "reset result %u from '%s'", result, p->name);
}

/** @brief On wtp event. */
static void on_wtp_event(struct ac *a, struct peer *p, const uint8_t *buf,
			 size_t n, uint8_t seq)
{
	struct capwap_ctrl c;
	uint8_t reboot[CAPWAP_REBOOT_STATS_LEN];

	if (capwap_wtp_event_req_decode(buf, n, &c, reboot) < 0) {
		logf_(TAG, "invalid WTP event from '%s'", p->name);
		return;
	}
	logf_(TAG, "WTP event from '%s': reboot count %u", p->name,
	      get16(reboot));
	send_secure(a, p, capwap_wtp_event_resp_encode(a->tx, sizeof(a->tx),
						       seq));
}

/** @brief On station resp. */
static void on_station_resp(struct peer *p, const uint8_t *buf, size_t n)
{
	struct capwap_ctrl c;
	uint32_t result;

	if (capwap_station_resp_decode(buf, n, &c, &result) < 0) {
		logf_(TAG, "invalid station configuration response from '%s'",
		      p->name);
		return;
	}
	logf_(TAG, "station configuration result %u from '%s'", result,
	      p->name);
}

/** @brief On change state. */
static void on_change_state(struct ac *a, struct peer *p, const uint8_t *buf,
			    size_t n, uint8_t seq)
{
	struct capwap_ctrl c;
	struct capwap_state_evt se;
	struct capwap_station_cfg sc;

	if (capwap_change_state_req_decode(buf, n, &c, &se) < 0) {
		logf_(TAG, "invalid change state event from '%s'", p->name);
		return;
	}
	logf_(TAG, "change state from '%s': radio %u %s", p->name, se.rid,
	      se.state == CAPWAP_ADMIN_ENABLED ? "enabled" : "disabled");
	send_secure(a, p, capwap_change_state_resp_encode(a->tx, sizeof(a->tx),
							  seq));

	if (se.state != CAPWAP_ADMIN_ENABLED)
		return;
	memset(&sc, 0, sizeof(sc));
	sc.add[0].rid = se.rid;
	sc.add[0].mac[0] = 0x02;
	sc.add[0].mac[5] = 0x20;
	sc.nadd = 1;
	send_secure(a, p, capwap_station_req_encode(a->tx, sizeof(a->tx),
						    a->seq++, &sc));
	logf_(TAG, "sent station 02:00:00:00:00:20 to '%s' on radio %u",
	      p->name, se.rid);
}

/* Data channel. A keep-alive binds the data channel to a joined session by
 * Session ID, and is echoed back unchanged. Payloads are attributed to the
 * bound source address. */
/** @brief On data. */
static void on_data(struct ac *a, const struct sockaddr_in *from,
		    const uint8_t *buf, size_t n)
{
	uint8_t sid[16];
	struct capwap_hdr h;
	const uint8_t *frame;
	size_t flen, i;
	struct peer *p = NULL;

	if (capwap_keepalive_decode(buf, n, sid) == CAPWAP_OK) {
		for (i = 0; i < MAX_PEERS && !p; i++)
			if (a->peers[i].used && a->peers[i].joined &&
			    memcmp(a->peers[i].session_id, sid, 16) == 0)
				p = &a->peers[i];
		if (!p) {
			logf_(TAG, "keep-alive for an unknown session dropped");
			return;
		}
		if (!p->data_bound || !same_peer(&p->data_addr, from)) {
			logf_(TAG, "data channel bound to '%s'", p->name);
		}
		p->data_bound = 1;
		p->data_addr = *from;
		sendto(a->dfd, buf, n, 0, (const struct sockaddr *)from,
		       sizeof(*from));
		return;
	}

	for (i = 0; i < MAX_PEERS && !p; i++)
		if (a->peers[i].used && a->peers[i].data_bound &&
		    same_peer(&a->peers[i].data_addr, from))
			p = &a->peers[i];
	if (!p) {
		logf_(TAG, "data payload from unbound %s dropped",
		      inet_ntoa(from->sin_addr));
		return;
	}
	if (capwap_data_decode(buf, n, &h, &frame, &flen) < 0 || flen < 14) {
		logf_(TAG, "invalid data payload from '%s' dropped", p->name);
		return;
	}
	logf_(TAG, "data frame from '%s': %zu bytes, dst %02x:%02x:%02x:%02x:"
	      "%02x:%02x, ethertype 0x%02x%02x", p->name, flen, frame[0],
	      frame[1], frame[2], frame[3], frame[4], frame[5], frame[12],
	      frame[13]);
	if (sendto(a->dfd, buf, n, 0, (const struct sockaddr *)from,
		   sizeof(*from)) != (ssize_t)n)
		logf_(TAG, "data frame reflection to '%s' failed", p->name);
	else
		logf_(TAG, "data frame reflected to '%s'", p->name);
}

/* Sends an administrative command to one established WTP. */
/** @brief Send command. */
static void send_command(struct ac *a, struct peer *p, int cmd)
{
	uint8_t seq = a->seq++;
	int len = -1;

	if (cmd == CMD_UPDATE) {
		struct capwap_cfg_update u;

		memset(&u, 0, sizeof(u));
		u.has_timers = 1;
		u.discovery_interval = (uint8_t)a->discovery_seconds;
		u.echo_interval = (uint8_t)a->updated_echo_seconds;
		u.location = CAPWAP_STR("updated-by-ac");
		len = capwap_config_update_req_encode(a->tx, sizeof(a->tx), seq,
						      &u);
		logf_(TAG, "sent configuration update to '%s' (echo %u s)",
		      p->name, a->updated_echo_seconds);
	} else if (cmd == CMD_CLEAR) {
		len = capwap_clear_config_req_encode(a->tx, sizeof(a->tx), seq);
		logf_(TAG, "sent clear configuration to '%s'", p->name);
	} else if (cmd == CMD_RESET) {
		len = capwap_reset_req_encode(a->tx, sizeof(a->tx), seq,
					      CAPWAP_STR("openwrt-2.0"));
		logf_(TAG, "sent reset to '%s'", p->name);
	}
	if (len < 0)
		return;
	if (cmd == CMD_UPDATE)
		p->admin_type = CAPWAP_MSG_CONFIG_UPDATE_REQ;
	else if (cmd == CMD_CLEAR)
		p->admin_type = CAPWAP_MSG_CLEAR_CONFIG_REQ;
	else
		p->admin_type = CAPWAP_MSG_RESET_REQ;
	p->admin_pending = 1;
	p->admin_seq = seq;
	p->admin_len = (size_t)len;
	memcpy(p->admin_buf, a->tx, p->admin_len);
	p->admin_tries = 0;
	p->admin_deadline = now_ms() + a->admin_retx_ms;
	send_secure(a, p, len);
}

/** @brief Dispatch command. */
static void dispatch_command(struct ac *a, int cmd)
{
	size_t i;

	for (i = 0; i < MAX_PEERS; i++) {
		struct peer *p = &a->peers[i];

		if (p->used && p->joined)
			send_command(a, p, cmd);
	}
}

/** @brief On signal. */
static void on_signal(int sig)
{
	if (sig == SIGUSR1)
		g_cmd = CMD_UPDATE;
	else if (sig == SIGUSR2)
		g_cmd = CMD_CLEAR;
	else if (sig == SIGHUP)
		g_cmd = CMD_RESET;
}

/** @brief On secure. */
static void on_secure(struct ac *a, struct peer *p, const uint8_t *buf,
		      size_t n, uint64_t now);

/* Reassembles fragments from a peer and passes complete messages on. */
/** @brief Deliver secure. */
static void deliver_secure(struct ac *a, struct peer *p, const uint8_t *buf,
			   size_t n, uint64_t now)
{
	const uint8_t *dg;
	size_t dl;
	int rc = capwap_reasm_feed(&p->rx, buf, n, &dg, &dl);

	if (rc < 0)
		logf_(TAG, "bad fragment from '%s' dropped: %d", p->name, rc);
	else if (rc == 1)
		on_secure(a, p, dg, dl, now);
}

/* Handles a reassembled CAPWAP control message from a peer. Until a peer
 * joins, only a Join Request is accepted. */
/** @brief On secure. */
static void on_secure(struct ac *a, struct peer *p, const uint8_t *buf,
		      size_t n, uint64_t now)
{
	struct capwap_ctrl c;
	const uint8_t *el;
	size_t eln;

	if (capwap_msg_parse(buf, n, &c, &el, &eln) < 0) {
		logf_(TAG, "malformed message from '%s' dropped", p->name);
		return;
	}
	if (!p->joined && c.msg_type != CAPWAP_MSG_JOIN_REQ) {
		logf_(TAG, "message type %u from unjoined %s dropped",
		      c.msg_type, inet_ntoa(p->addr.sin_addr));
		return;
	}

	/* Odd message types are requests. A retransmitted request, the same
	 * sequence number and type as the last one, is answered from the cache
	 * rather than processed again. */
	if (c.msg_type & 1) {
		if (p->have_req && c.seq == p->req_seq &&
		    c.msg_type == p->req_type && p->resp_len) {
			logf_(TAG, "duplicate request %u from '%s', answered "
			      "from cache", c.seq, p->name);
			send_msg(a, &p->addr, p->resp, p->resp_len,
				 p->frag_id++);
			return;
		}
		p->have_req = 1;
		p->req_seq = c.seq;
		p->req_type = c.msg_type;
		p->resp_len = 0;
		a->in_request = 1;
	}

	switch (c.msg_type) {
	case CAPWAP_MSG_JOIN_REQ:
		on_join(a, p, buf, n, c.seq);
		break;
	case CAPWAP_MSG_ECHO_REQ:
		on_echo(a, p, c.seq, now);
		break;
	case CAPWAP_MSG_CONFIG_STATUS_REQ:
		on_config(a, p, buf, n, c.seq);
		break;
	case CAPWAP_MSG_CONFIG_UPDATE_RESP:
		on_config_update_resp(p, buf, n);
		break;
	case CAPWAP_MSG_CLEAR_CONFIG_RESP:
		on_clear_config_resp(p, buf, n);
		break;
	case CAPWAP_MSG_RESET_RESP:
		on_reset_resp(p, buf, n);
		break;
	case CAPWAP_MSG_WTP_EVENT_REQ:
		on_wtp_event(a, p, buf, n, c.seq);
		break;
	case CAPWAP_MSG_CHANGE_STATE_REQ:
		on_change_state(a, p, buf, n, c.seq);
		break;
	case CAPWAP_MSG_STATION_CFG_RESP:
		on_station_resp(p, buf, n);
		break;
	default:
		logf_(TAG, "unsupported message type %u from '%s'", c.msg_type,
		      p->name);
		break;
	}
	a->in_request = 0;
}

/* Discovery is answered statelessly. Any other control message creates or
 * finds a peer and is reassembled before it is handled. */
/** @brief On control. */
static void on_control(struct ac *a, const struct sockaddr_in *from,
		       const uint8_t *buf, size_t n, uint64_t now)
{
	struct capwap_ctrl c;
	const uint8_t *el;
	size_t eln;
	struct peer *p;

	if (capwap_msg_parse(buf, n, &c, &el, &eln) == CAPWAP_OK &&
	    c.msg_type == CAPWAP_MSG_DISCOVERY_REQ) {
		on_discovery(a, from, buf, n, c.seq);
		return;
	}
	p = find_peer(a, from);
	if (!p) {
		p = alloc_peer(a, from, now);
		if (!p) {
			logf_(TAG, "peer table full, %s refused",
			      inet_ntoa(from->sin_addr));
			return;
		}
	}
	deliver_secure(a, p, buf, n, now);
}

/* Expires peers that have not joined in time and sessions that have gone
 * quiet, and drives administrative request retransmissions. */
/** @brief Tick. */
static void tick(struct ac *a, uint64_t now)
{
	size_t i;

	for (i = 0; i < MAX_PEERS; i++) {
		struct peer *p = &a->peers[i];

		if (!p->used)
			continue;
		if (!p->joined) {
			if (now - p->created > JOIN_TIMEOUT_MS) {
				logf_(TAG, "no join from %s, peer removed",
				      inet_ntoa(p->addr.sin_addr));
				free_peer(p);
			}
		} else if (now - p->last_seen > a->echo_timeout_ms) {
			logf_(TAG, "WTP '%s' timed out, session removed",
			      p->name);
			free_peer(p);
		} else if (p->joined && p->admin_pending &&
			   now >= p->admin_deadline) {
			if (p->admin_tries >= a->admin_max_retx) {
				logf_(TAG, "administrative request %u to '%s' timed out",
				      p->admin_seq, p->name);
				p->admin_pending = 0;
			} else {
				p->admin_tries++;
				p->admin_deadline = now + a->admin_retx_ms;
				logf_(TAG, "retransmit administrative request %u to '%s' "
				      "(try %u)", p->admin_seq, p->name,
				      p->admin_tries);
				send_msg(a, &p->addr, p->admin_buf, p->admin_len,
					 p->frag_id++);
			}
		}
	}
}

/** @brief Main. */
int main(int argc, char **argv)
{
	static struct ac a;
	struct capwap_conf conf;
	const char *path = NULL;
	struct sockaddr_in local, from;
	struct pollfd pfd[2];
	uint8_t buf[BUF_MAX];
	int opt;

	while ((opt = getopt(argc, argv, "c:h")) != -1) {
		switch (opt) {
		case 'c':
			path = optarg;
			break;
		case 'h':
		default:
			usage(argv[0]);
			return opt == 'h' ? 0 : 1;
		}
	}
	log_init();
	memset(&a, 0, sizeof(a));
	memset(&conf, 0, sizeof(conf));
	if (path) {
		int rc = conf_parse(&conf, path);

		if (rc > 0) {
			fprintf(stderr, "%s: cannot open: %s\n", path,
				strerror(errno));
			return 1;
		}
		if (rc < 0)
			return 1;
	} else if (access(DEFAULT_CONF, R_OK) == 0 &&
		   conf_parse(&conf, DEFAULT_CONF) != 0) {
		return 1;
	}
	if (load_config(&a, &conf) < 0)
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

	a.dfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (a.dfd < 0) {
		perror("ac data socket");
		return 1;
	}
	local.sin_port = htons(a.data_port);
	if (bind(a.dfd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("ac data bind");
		return 1;
	}

	logf_(TAG, "AC '%s' listening on %u, advertising %u.%u.%u.%u",
	      a.name, a.port, a.addr[0], a.addr[1], a.addr[2], a.addr[3]);

	signal(SIGUSR1, on_signal);
	signal(SIGUSR2, on_signal);
	signal(SIGHUP, on_signal);

	pfd[0].fd = a.fd;
	pfd[0].events = POLLIN;
	pfd[1].fd = a.dfd;
	pfd[1].events = POLLIN;
	for (;;) {
		socklen_t fl = sizeof(from);
		ssize_t n;

		if (poll(pfd, 2, 200) < 0 && errno != EINTR) {
			perror("poll");
			return 1;
		}
		if (pfd[1].revents & POLLIN) {
			fl = sizeof(from);
			n = recvfrom(a.dfd, buf, sizeof(buf), 0,
				     (struct sockaddr *)&from, &fl);
			if (n > 0)
				on_data(&a, &from, buf, (size_t)n);
		}
		if (pfd[0].revents & POLLIN) {
			n = recvfrom(a.fd, buf, sizeof(buf), 0,
				     (struct sockaddr *)&from, &fl);
			if (n > 0)
				on_control(&a, &from, buf, (size_t)n, now_ms());
		}
		if (g_cmd != CMD_NONE) {
			dispatch_command(&a, g_cmd);
			g_cmd = CMD_NONE;
		}
		tick(&a, now_ms());
	}
}
