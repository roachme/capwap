#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <netinet/in.h>
#include <poll.h>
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

#define TAG		"wtp"
#define BUF_MAX		2048
#define NAME_MAX_LEN	512
#define MAX_ACS		8
#define DEFAULT_CONF	"/etc/capwap/wtp.conf"

enum state {
	ST_DISCOVERY,
	ST_JOIN,
	ST_CONFIGURE,
	ST_RUN,
};

static const char *state_names[] = { "DISCOVERY", "JOIN", "CONFIGURE",
				     "RUN" };

/** Internal structure config. */
struct config {
/**< Configured AC candidate addresses. */
	struct sockaddr_in acs[MAX_ACS];
/**< Number of configured AC candidates. */
	size_t nacs;
/**< Current discovery retry interval in milliseconds. */
	unsigned disc_ms;
/**< Configured WTP name. */
	const char *name;
/**< Echo request interval in milliseconds. */
	unsigned echo_ms;
/**< Control request retransmission interval in milliseconds. */
	unsigned retx_ms;
/**< Time without a response before abandoning the AC. */
	unsigned silent_ms;
/**< Maximum control request retransmissions. */
	unsigned max_retx;
/**< Maximum CAPWAP datagram size. */
	size_t mtu;
/**< Data-channel keep-alive interval in milliseconds. */
	unsigned ka_ms;
/**< Data-channel dead-peer timeout in milliseconds. */
	unsigned ka_dead_ms;
/**< Configured STA endpoint address. */
	struct sockaddr_in sta_addr;
/**< Configured STA endpoint port. */
	uint16_t sta_port;
/**< Maximum discovery attempts. */
	unsigned max_discoveries;
/**< Maximum discovery backoff interval in milliseconds. */
	unsigned max_disc_ms;
/**< Test mode for sending duplicate requests. */
	int dup_requests;
/**< Test mode for dropping one administrative response. */
	int drop_admin_response_once;
};

/** Internal structure candidate. */
struct candidate {
/**< AC socket address. */
	struct sockaddr_in addr;
/**< Configured WTP name. */
	char name[NAME_MAX_LEN + 1];
/**< AC-reported active WTP count. */
	uint32_t active;
/**< AC-reported maximum WTP count. */
	uint32_t max;
};

/** Internal structure wtp. */
struct wtp {
	/**< Member cfg. */
	struct config cfg;
/**< AC candidates discovered by this WTP. */
	struct candidate cands[MAX_ACS];
/**< Number of valid entries in @p cands. */
	size_t ncands;
/**< Whether discovery responses are currently being collected. */
	int collecting;
/**< Discovery collection deadline in monotonic milliseconds. */
	uint64_t collect_until;
/**< Local control socket address. */
	struct sockaddr_in src;
/**< WTP information advertised to the AC. */
	struct capwap_wtp info;
/**< Name of the selected AC. */
	char ac_name[NAME_MAX_LEN + 1];
/**< CAPWAP control socket. */
	int fd;
/**< CAPWAP data socket. */
	int dfd;
/**< STA test socket. */
	int sfd;
/**< Configured STA endpoint address. */
	struct sockaddr_in sta_addr;
/**< Local STA test port. */
	uint16_t sta_bind_port;
/**< Next data-channel keep-alive deadline. */
	uint64_t ka_deadline;
/**< Deadline for the outstanding keep-alive response. */
	uint64_t ka_dead_at;
/**< Whether a data-channel keep-alive is awaiting a response. */
	int ka_outstanding;
/**< Whether the data channel is bound. */
	int data_bound;
/**< Whether a synthetic data frame awaits transmission. */
	int data_frame_pending;
/**< Stations configured on the WTP. */
	struct capwap_station stations[CAPWAP_MAX_STATIONS];
/**< Number of valid entries in @p stations. */
	size_t nstations;
/**< Current WTP state-machine state. */
	enum state state;
/**< Next control message sequence number. */
	uint8_t seq;
/**< CAPWAP session identifier. */
	uint8_t session_id[16];
/**< Control transmit buffer. */
	uint8_t tx[BUF_MAX];
/**< Number of valid bytes in @p tx. */
	size_t txlen;
/**< Whether a control request awaits a response. */
	int pending;
/**< Sequence number of the pending request. */
	uint8_t pending_seq;
/**< Number of attempts made for the pending request. */
	unsigned tries;
/**< Response deadline for the pending request. */
	uint64_t deadline;
/**< CAPWAP message type of the pending request. */
	uint32_t pending_type;
/**< Number of discovery attempts made. */
	unsigned disc_count;
/**< Default echo interval received from the AC. */
	unsigned echo_default;
/**< Number of WTP reboot events reported. */
	unsigned reboots;
/**< Whether a change-state request is pending. */
	int need_change;
/**< Whether a WTP-event request is pending. */
	int need_event;
/**< Fragment ID to assign to the next outgoing message. */
	uint16_t next_frag_id;
/**< Fragment ID of the current outgoing message. */
	uint16_t frag_id;
/**< Reassembly state for received control fragments. */
	struct capwap_reasm rx;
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
static int load_config(struct config *c, const struct capwap_conf *conf)
{
	const char *list = conf_env(conf, "WTP_AC");
	const char *name = conf_env(conf, "WTP_NAME");
	char buf[256];
	char *tok;
	uint16_t port = htons(conf_uint(conf, "WTP_AC_PORT",
					 CAPWAP_CTRL_PORT));

	if (!list || !name) {
		fprintf(stderr, "WTP_AC and WTP_NAME are required\n");
		return -1;
	}
	strncpy(buf, list, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = '\0';
	c->nacs = 0;
	for (tok = strtok(buf, ","); tok && c->nacs < MAX_ACS;
	     tok = strtok(NULL, ",")) {
		struct sockaddr_in *a = &c->acs[c->nacs];

		memset(a, 0, sizeof(*a));
		a->sin_family = AF_INET;
		a->sin_port = port;
		if (inet_pton(AF_INET, tok, &a->sin_addr) != 1) {
			fprintf(stderr, "WTP_AC entries must be IPv4 addresses\n");
			return -1;
		}
		c->nacs++;
	}
	if (!c->nacs) {
		fprintf(stderr, "WTP_AC is empty\n");
		return -1;
	}
	c->name = name;
	c->echo_ms = conf_uint(conf, "WTP_ECHO_MS", 30000);
	c->retx_ms = conf_uint(conf, "WTP_RETX_MS", 3000);
	c->silent_ms = conf_uint(conf, "WTP_SILENT_MS", 30000);
	c->max_retx = conf_uint(conf, "WTP_MAX_RETX", 5);
	c->mtu = conf_uint(conf, "WTP_MTU", 1200);
	c->max_discoveries = conf_uint(conf, "WTP_MAX_DISCOVERIES", 10);
	c->max_disc_ms = conf_uint(conf, "WTP_MAX_DISC_INTERVAL_MS", 20000);
	c->disc_ms = conf_uint(conf, "WTP_DISC_INTERVAL_MS", 5000);
	c->dup_requests = (int)conf_uint(conf, "WTP_DUPLICATE_REQUESTS", 0);
	c->drop_admin_response_once =
		(int)conf_uint(conf, "WTP_DROP_ADMIN_RESPONSE_ONCE", 0);
	c->ka_ms = conf_uint(conf, "WTP_DATA_KEEPALIVE_MS", 30000);
	c->ka_dead_ms = conf_uint(conf, "WTP_DATA_DEAD_MS", 60000);
	memset(&c->sta_addr, 0, sizeof(c->sta_addr));
	c->sta_addr.sin_family = AF_INET;
	c->sta_port = (uint16_t)conf_uint(conf, "WTP_STA_PORT", 9000);
	if (inet_pton(AF_INET, conf_env(conf, "WTP_STA") ?
		      conf_env(conf, "WTP_STA") : "127.0.0.1",
		      &c->sta_addr.sin_addr) != 1) {
		fprintf(stderr, "WTP_STA must be an IPv4 address\n");
		return -1;
	}
	c->sta_addr.sin_port = htons(c->sta_port);
	return 0;
}

/** @brief Fill info. */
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

/** @brief Set state. */
static void set_state(struct wtp *w, enum state s)
{
	logf_(TAG, "state %s -> %s", state_names[w->state], state_names[s]);
	w->state = s;
}

/* Sends one CAPWAP message over the connected control socket, split into
 * fragments of at most mtu bytes when it does not fit. Returns 0 or -1. */
/** @brief Send msg. */
static int send_msg(struct wtp *w, const uint8_t *msg, size_t len,
		    uint16_t frag_id, size_t mtu)
{
	uint8_t frag[CAPWAP_HDR_MAX + CAPWAP_MSG_MAX];
	size_t off = 0;

	for (;;) {
		int n = capwap_frag_next(msg, len, &off, frag_id, mtu, frag,
					 sizeof(frag));

		if (n < 0)
			return -1;
		if (n == 0)
			return 0;
		if (send(w->fd, frag, (size_t)n, 0) != n)
			return -1;
	}
}

/* Sends the pending request. Discovery goes to every configured AC. Once an
 * AC is selected, the control socket is connected to it. */
/** @brief Transmit. */
static void transmit(struct wtp *w)
{
	if (w->state == ST_DISCOVERY) {
		size_t i;

		for (i = 0; i < w->cfg.nacs; i++)
			sendto(w->fd, w->tx, w->txlen, 0,
			       (struct sockaddr *)&w->cfg.acs[i],
			       sizeof(w->cfg.acs[i]));
		return;
	}
	if (send_msg(w, w->tx, w->txlen, w->frag_id, w->cfg.mtu) < 0)
		logf_(TAG, "control send failed");
}

/** @brief Send request. */
static void send_request(struct wtp *w, int len, uint8_t seq, uint64_t now)
{
	if (len < 0) {
		logf_(TAG, "failed to encode request: %d", len);
		return;
	}
	w->txlen = (size_t)len;
	w->pending = 1;
	w->pending_seq = seq;
	w->pending_type = get32(w->tx + CAPWAP_HDR_LEN);
	w->frag_id = w->next_frag_id++;
	w->tries = 1;
	w->deadline = now + w->cfg.retx_ms;
	if (w->cfg.dup_requests) {
		logf_(TAG, "sending seq %u twice (test mode)", seq);
		transmit(w);
	}
	transmit(w);
}

/** @brief Send discovery. */
static void send_discovery(struct wtp *w, uint64_t now)
{
	uint8_t seq = w->seq++;

	send_request(w, capwap_discovery_req_encode(w->tx, sizeof(w->tx), seq,
						    &w->info), seq, now);
}

/** @brief Send join. */
static void send_join(struct wtp *w, uint64_t now)
{
	uint8_t seq = w->seq++;
	struct sockaddr_in local;
	socklen_t sl = sizeof(local);

	if (getsockname(w->fd, (struct sockaddr *)&local, &sl) == 0)
		memcpy(w->info.local_ipv4, &local.sin_addr, 4);
	send_request(w, capwap_join_req_encode(w->tx, sizeof(w->tx), seq,
					       &w->info), seq, now);
}

/** @brief Send config. */
static void send_config(struct wtp *w, uint64_t now)
{
	uint8_t seq = w->seq++;
	struct capwap_cfg_req r;

	memset(&r, 0, sizeof(r));
	r.ac_name = (struct capwap_str){ (const uint8_t *)w->ac_name,
					 strlen(w->ac_name) };
	r.admin[0] = (struct capwap_admin){ 1, CAPWAP_ADMIN_ENABLED };
	r.admin[1] = (struct capwap_admin){ 2, CAPWAP_ADMIN_ENABLED };
	r.nadmin = 2;
	r.stats_timer = 120;
	send_request(w, capwap_config_status_req_encode(w->tx, sizeof(w->tx),
							seq, &r), seq, now);
}

/** @brief Send change state. */
static void send_change_state(struct wtp *w, uint64_t now)
{
	uint8_t seq = w->seq++;
	struct capwap_state_evt se = { 1, CAPWAP_ADMIN_ENABLED, 0,
				       CAPWAP_RESULT_SUCCESS };

	send_request(w, capwap_change_state_req_encode(w->tx, sizeof(w->tx),
						       seq, &se), seq, now);
}

/** @brief Send event. */
static void send_event(struct wtp *w, uint64_t now)
{
	uint8_t seq = w->seq++;
	uint8_t reboot[CAPWAP_REBOOT_STATS_LEN] = { 0 };

	put16(reboot, (uint16_t)w->reboots);
	send_request(w, capwap_wtp_event_req_encode(w->tx, sizeof(w->tx), seq,
						    reboot), seq, now);
}

/** @brief Send echo. */
static void send_echo(struct wtp *w, uint64_t now)
{
	uint8_t seq = w->seq++;

	send_request(w, capwap_echo_req_encode(w->tx, sizeof(w->tx), seq),
		     seq, now);
}

/* Drops the AC association and returns to discovery after delay_ms. */
/** @brief Abandon. */
static void abandon(struct wtp *w, uint64_t now, unsigned delay_ms)
{
	struct sockaddr sa;

	/* Disconnect, so discovery can send to every AC again. */
	memset(&sa, 0, sizeof(sa));
	sa.sa_family = AF_UNSPEC;
	connect(w->fd, &sa, sizeof(sa));
	connect(w->dfd, &sa, sizeof(sa));
	w->ka_outstanding = 0;
	w->data_bound = 0;
	w->pending = 0;
	w->disc_count = 0;
	w->ncands = 0;
	w->collecting = 0;
	set_state(w, ST_DISCOVERY);
	w->deadline = now + delay_ms;
}

/* Discovery follows RFC 5415 section 5.1: up to MaxDiscoveries requests,
 * each sent a random interval after the last, then SilentInterval. */
/** @brief Load score. */
static uint64_t load_score(const struct candidate *c)
{
	return c->max ? (uint64_t)c->active * 10000 / c->max : UINT64_MAX;
}

/* Connects to the least loaded AC that answered. */
/** @brief Select ac. */
static void select_ac(struct wtp *w, uint64_t now)
{
	size_t i, best = 0;
	const struct candidate *cd;
	struct sockaddr_in data;

	w->collecting = 0;
	for (i = 1; i < w->ncands; i++)
		if (load_score(&w->cands[i]) < load_score(&w->cands[best]))
			best = i;
	cd = &w->cands[best];
	logf_(TAG, "selected AC '%s' (load %u/%u)", cd->name, cd->active,
	      cd->max);
	if (connect(w->fd, (const struct sockaddr *)&cd->addr,
		    sizeof(cd->addr)) < 0) {
		logf_(TAG, "cannot connect to AC '%s'", cd->name);
		abandon(w, now, w->cfg.silent_ms);
		return;
	}
	data = cd->addr;
	data.sin_port = htons(CAPWAP_DATA_PORT);
	if (connect(w->dfd, (const struct sockaddr *)&data, sizeof(data)) < 0) {
		logf_(TAG, "cannot open the data channel to '%s'", cd->name);
		abandon(w, now, w->cfg.silent_ms);
		return;
	}
	memcpy(w->ac_name, cd->name, sizeof(w->ac_name));
	w->ncands = 0;
	w->disc_count = 0;
	w->pending = 0;
	set_state(w, ST_JOIN);
	send_join(w, now);
}

/** @brief Discovery timer. */
static void discovery_timer(struct wtp *w, uint64_t now)
{
	unsigned span;

	if (w->collecting) {
		if (now >= w->collect_until)
			select_ac(w, now);
		return;
	}
	if (now < w->deadline)
		return;
	w->pending = 0;
	if (w->disc_count >= w->cfg.max_discoveries) {
		w->disc_count = 0;
		w->deadline = now + w->cfg.silent_ms;
		logf_(TAG, "%u discoveries unanswered, silent for %u ms",
		      w->cfg.max_discoveries, w->cfg.silent_ms);
		return;
	}
	send_discovery(w, now);
	w->disc_count++;
	span = w->cfg.max_disc_ms > w->cfg.retx_ms ?
	       w->cfg.max_disc_ms - w->cfg.retx_ms : 0;
	w->deadline = now + w->cfg.retx_ms +
		      (span ? (unsigned)rand() % span : 0);
}

/** @brief Fmt mac. */
static void fmt_mac(char out[18], const uint8_t m[6])
{
	snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2],
		 m[3], m[4], m[5]);
}

/* Data channel timers (RFC 5415 4.4.1). Returns 1 if the session was torn
 * down. */
/** @brief Data timer. */
static int data_timer(struct wtp *w, uint64_t now)
{
	uint8_t pkt[256];
	int n;

	if (w->ka_outstanding && now >= w->ka_dead_at) {
		logf_(TAG, "data channel dead, tearing down the session");
		abandon(w, now, 0);
		return 1;
	}
	if (w->data_frame_pending)
		w->data_frame_pending = 0;
	if (now >= w->ka_deadline) {
		n = capwap_keepalive_encode(pkt, sizeof(pkt), w->session_id);
		if (n > 0)
			send(w->dfd, pkt, (size_t)n, 0);
		if (!w->ka_outstanding)
			w->ka_dead_at = now + w->cfg.ka_dead_ms;
		w->ka_outstanding = 1;
		w->ka_deadline = now + w->cfg.ka_ms;
	}
	return 0;
}

/** @brief On timer. */
static void on_timer(struct wtp *w, uint64_t now)
{
	if (w->state == ST_DISCOVERY) {
		discovery_timer(w, now);
		return;
	}
	if (w->state == ST_RUN && data_timer(w, now))
		return;
	if (now < w->deadline)
		return;

	if (w->pending) {
		if (w->tries < w->cfg.max_retx) {
			w->tries++;
			w->deadline = now + w->cfg.retx_ms;
			logf_(TAG, "retransmit seq %u (try %u)", w->pending_seq,
			      w->tries);
			transmit(w);
			return;
		}
		w->pending = 0;
		logf_(TAG, "no response to seq %u after %u tries",
		      w->pending_seq, w->tries);
		if (w->state == ST_DISCOVERY) {
			w->deadline = now + w->cfg.silent_ms;
			logf_(TAG, "sulking for %u ms", w->cfg.silent_ms);
		} else {
			logf_(TAG, "AC lost");
			abandon(w, now, 0);
		}
		return;
	}

	switch (w->state) {
	case ST_DISCOVERY:
		send_discovery(w, now);
		break;
	case ST_RUN:
		if (w->need_change) {
			w->need_change = 0;
			send_change_state(w, now);
		} else if (w->need_event) {
			w->need_event = 0;
			send_event(w, now);
		} else {
			send_echo(w, now);
		}
		break;
	default:
		break;
	}
}

/** @brief Handle config update. */
static void handle_config_update(struct wtp *w, const uint8_t *buf, size_t n,
				 uint8_t seq, uint64_t now);
/** @brief Handle station cfg. */
static void handle_station_cfg(struct wtp *w, const uint8_t *buf, size_t n,
			       uint8_t seq);
/** @brief Deliver. */
static void deliver(struct wtp *w, const uint8_t *buf, size_t n, uint64_t now);
/** @brief Handle clear config. */
static void handle_clear_config(struct wtp *w, uint8_t seq);
/** @brief Handle reset. */
static void handle_reset(struct wtp *w, const uint8_t *buf, size_t n,
			 uint8_t seq, uint64_t now);

/* Records a discovery reply, keyed by the AC's address. The first reply
 * starts the DiscoveryInterval window. */
/** @brief Add candidate. */
static void add_candidate(struct wtp *w, const struct capwap_ac *ac,
			  uint64_t now)
{
	struct candidate *cd;
	size_t i, len;

	for (i = 0; i < w->ncands; i++)
		if (w->cands[i].addr.sin_addr.s_addr == w->src.sin_addr.s_addr &&
		    w->cands[i].addr.sin_port == w->src.sin_port)
			return;
	if (w->ncands == MAX_ACS)
		return;

	cd = &w->cands[w->ncands++];
	cd->addr = w->src;
	len = ac->name.len < NAME_MAX_LEN ? ac->name.len : NAME_MAX_LEN;
	memcpy(cd->name, ac->name.p, len);
	cd->name[len] = '\0';
	cd->active = ac->active_wtps;
	cd->max = ac->max_wtps;
	logf_(TAG, "discovery reply from '%s' (%s): load %u/%u", cd->name,
	      inet_ntoa(cd->addr.sin_addr), cd->active, cd->max);

	if (!w->collecting) {
		w->collecting = 1;
		w->collect_until = now + w->cfg.disc_ms;
		logf_(TAG, "collecting replies for %u ms", w->cfg.disc_ms);
	}
}

/** @brief On message. */
static void on_message(struct wtp *w, const uint8_t *buf, size_t n,
		       uint64_t now)
{
	struct capwap_ctrl c;
	struct capwap_ac ac;
	const uint8_t *el;
	size_t eln;

	if (capwap_msg_parse(buf, n, &c, &el, &eln) < 0) {
		logf_(TAG, "malformed message dropped");
		return;
	}
	if (w->state == ST_RUN && c.msg_type == CAPWAP_MSG_CONFIG_UPDATE_REQ) {
		handle_config_update(w, buf, n, c.seq, now);
		return;
	}
	if (w->state == ST_RUN && c.msg_type == CAPWAP_MSG_CLEAR_CONFIG_REQ) {
		handle_clear_config(w, c.seq);
		return;
	}
	if (w->state == ST_RUN && c.msg_type == CAPWAP_MSG_RESET_REQ) {
		handle_reset(w, buf, n, c.seq, now);
		return;
	}
	if (w->state == ST_RUN && c.msg_type == CAPWAP_MSG_STATION_CFG_REQ) {
		handle_station_cfg(w, buf, n, c.seq);
		return;
	}
	if (!w->pending || c.seq != w->pending_seq ||
	    c.msg_type != w->pending_type + 1)
		return;

	switch (w->state) {
	case ST_DISCOVERY:
		if (c.msg_type != CAPWAP_MSG_DISCOVERY_RESP)
			return;
		if (capwap_discovery_resp_decode(buf, n, &c, &ac) < 0) {
			logf_(TAG, "invalid discovery response");
			return;
		}
		add_candidate(w, &ac, now);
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
			abandon(w, now, w->cfg.silent_ms);
			return;
		}
		logf_(TAG, "joined AC '%.*s'", (int)ac.name.len,
		      (const char *)ac.name.p);
		set_state(w, ST_CONFIGURE);
		send_config(w, now);
		break;
	case ST_CONFIGURE: {
		struct capwap_cfg_resp r;

		if (c.msg_type != CAPWAP_MSG_CONFIG_STATUS_RESP)
			return;
		if (capwap_config_status_resp_decode(buf, n, &c, &r) < 0) {
			logf_(TAG, "invalid configuration response");
			return;
		}
		w->pending = 0;
		if (r.echo_interval) {
			w->cfg.echo_ms = (unsigned)r.echo_interval * 1000;
			logf_(TAG, "AC set echo interval to %u s",
			      r.echo_interval);
		}
		set_state(w, ST_RUN);
		w->need_change = 1;
		w->need_event = 1;
		w->data_frame_pending = 1;
		w->ka_deadline = now;
		w->deadline = now;
		break;
	}
	case ST_RUN:
		w->pending = 0;
		w->deadline = (w->need_change || w->need_event) ? now
						: now + w->cfg.echo_ms;
		break;
	default:
		break;
	}
}

/* Sends a response to an AC request. Uses its own buffer, so a pending
 * request in w->tx is never overwritten. */
/** @brief Send response. */
static void send_response(struct wtp *w, const uint8_t *out, int len)
{
	struct capwap_ctrl c;
	const uint8_t *el;
	size_t eln;

	if (len < 0) {
		logf_(TAG, "failed to encode response: %d", len);
		return;
	}
	if (w->cfg.drop_admin_response_once &&
	    capwap_msg_parse(out, (size_t)len, &c, &el, &eln) == CAPWAP_OK &&
	    (c.msg_type == CAPWAP_MSG_CONFIG_UPDATE_RESP ||
	     c.msg_type == CAPWAP_MSG_CLEAR_CONFIG_RESP ||
	     c.msg_type == CAPWAP_MSG_RESET_RESP)) {
		w->cfg.drop_admin_response_once = 0;
		logf_(TAG, "test: dropped administrative response %u", c.msg_type);
		return;
	}
	if (send_msg(w, out, (size_t)len, w->next_frag_id++, w->cfg.mtu) < 0)
		logf_(TAG, "control send failed");
}

/** @brief Handle config update. */
static void handle_config_update(struct wtp *w, const uint8_t *buf, size_t n,
				 uint8_t seq, uint64_t now)
{
	struct capwap_cfg_update u;
	struct capwap_ctrl c;
	uint8_t out[BUF_MAX];

	if (capwap_config_update_req_decode(buf, n, &c, &u) < 0) {
		logf_(TAG, "invalid configuration update");
		return;
	}
	if (u.has_timers && u.echo_interval) {
		w->cfg.echo_ms = (unsigned)u.echo_interval * 1000;
		w->deadline = now + w->cfg.echo_ms;
		logf_(TAG, "configuration update: echo interval %u s",
		      u.echo_interval);
	}
	if (u.location.len)
		logf_(TAG, "configuration update: location '%.*s'",
		      (int)u.location.len, (const char *)u.location.p);
	send_response(w, out, capwap_config_update_resp_encode(out, sizeof(out),
							       seq, 0));
}

/** @brief Handle clear config. */
static void handle_clear_config(struct wtp *w, uint8_t seq)
{
	uint8_t out[BUF_MAX];

	w->cfg.echo_ms = w->echo_default;
	logf_(TAG, "configuration cleared, echo interval back to %u ms",
	      w->cfg.echo_ms);
	send_response(w, out, capwap_clear_config_resp_encode(out, sizeof(out),
							      seq, 0));
}

/** @brief Handle reset. */
static void handle_reset(struct wtp *w, const uint8_t *buf, size_t n,
			 uint8_t seq, uint64_t now)
{
	struct capwap_ctrl c;
	struct capwap_str image;
	uint8_t out[BUF_MAX];

	if (capwap_reset_req_decode(buf, n, &c, &image) < 0) {
		logf_(TAG, "invalid reset request");
		return;
	}
	logf_(TAG, "reset requested, image '%.*s'", (int)image.len,
	      (const char *)image.p);
	send_response(w, out, capwap_reset_resp_encode(out, sizeof(out), seq, 0));
	w->reboots++;
	logf_(TAG, "rebooting (simulated), reboot count %u", w->reboots);
	abandon(w, now, 0);
}

/* Reassembles fragments and passes complete messages to on_message. */
/** @brief Deliver. */
static void deliver(struct wtp *w, const uint8_t *buf, size_t n, uint64_t now)
{
	const uint8_t *dg;
	size_t dl;
	int rc = capwap_reasm_feed(&w->rx, buf, n, &dg, &dl);

	if (rc < 0)
		logf_(TAG, "bad fragment dropped: %d", rc);
	else if (rc == 1)
		on_message(w, dg, dl, now);
}

/** @brief Handle station cfg. */
static void handle_station_cfg(struct wtp *w, const uint8_t *buf, size_t n,
			       uint8_t seq)
{
	struct capwap_ctrl c;
	struct capwap_station_cfg cfg;
	uint8_t out[BUF_MAX];
	char mac[18];
	size_t i, k;

	if (capwap_station_req_decode(buf, n, &c, &cfg) < 0) {
		logf_(TAG, "invalid station configuration");
		return;
	}
	for (i = 0; i < cfg.nadd; i++) {
		struct capwap_station *st = &cfg.add[i];

		for (k = 0; k < w->nstations; k++)
			if (memcmp(w->stations[k].mac, st->mac, 6) == 0)
				break;
		if (k == w->nstations && w->nstations < CAPWAP_MAX_STATIONS)
			w->stations[w->nstations++] = *st;
		fmt_mac(mac, st->mac);
		logf_(TAG, "station %s added on radio %u", mac, st->rid);
	}
	for (i = 0; i < cfg.ndel; i++) {
		fmt_mac(mac, cfg.del[i].mac);
		for (k = 0; k < w->nstations; k++)
			if (memcmp(w->stations[k].mac, cfg.del[i].mac, 6) == 0) {
				w->stations[k] = w->stations[--w->nstations];
				break;
			}
		logf_(TAG, "station %s removed", mac);
	}
	send_response(w, out, capwap_station_resp_encode(out, sizeof(out), seq,
							 0));
}

/* Data channel payloads are not forwarded yet. Keep-alive echoes from the
 * AC confirm that the data channel is bound to our session. */
/** @brief On data. */
static void on_data(struct wtp *w, const uint8_t *buf, size_t n)
{
	uint8_t sid[16];
	struct capwap_hdr h;
	const uint8_t *frame;
	size_t flen;

	if (capwap_keepalive_decode(buf, n, sid) == CAPWAP_OK) {
		if (memcmp(sid, w->session_id, 16) == 0) {
			w->ka_outstanding = 0;
			w->data_bound = 1;
			logf_(TAG, "data keepalive acknowledged");
		}
		return;
	}
	if (capwap_data_decode(buf, n, &h, &frame, &flen) < 0 || flen < 14) {
		logf_(TAG, "invalid data frame from AC");
		return;
	}
	if (sendto(w->sfd, frame, flen, 0, (struct sockaddr *)&w->cfg.sta_addr,
		   sizeof(w->cfg.sta_addr)) != (ssize_t)flen) {
		logf_(TAG, "STA frame delivery failed");
		return;
	}
	logf_(TAG, "STA frame received from AC: %zu bytes, dst %02x:%02x:%02x:%02x:%02x:%02x",
	      flen, frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]);
}

/** @brief On sta frame. */
static void on_sta_frame(struct wtp *w, const uint8_t *frame, size_t flen)
{
	uint8_t pkt[BUF_MAX];
	int n;

	if (flen < 14 || flen > sizeof(pkt) - CAPWAP_HDR_LEN) {
		logf_(TAG, "invalid STA frame (%zu bytes)", flen);
		return;
	}
	if (!w->data_bound) {
		logf_(TAG, "STA frame dropped before data channel binding");
		return;
	}
	n = capwap_data_encode(pkt, sizeof(pkt), 1, 0, frame, flen);
	if (n < 0 || send(w->dfd, pkt, (size_t)n, 0) != n) {
		logf_(TAG, "STA frame send to AC failed");
		return;
	}
	logf_(TAG, "STA frame sent to AC: %zu bytes, dst %02x:%02x:%02x:%02x:%02x:%02x",
	      flen, frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]);
}

/** @brief On datagram. */
static void on_datagram(struct wtp *w, const uint8_t *buf, size_t n,
			uint64_t now)
{
	if (n == 0)
		return;
	if (w->state == ST_DISCOVERY)
		on_message(w, buf, n, now);
	else
		deliver(w, buf, n, now);
}

/** @brief Session id random. */
static void session_id_random(uint8_t *out)
{
	FILE *f = fopen("/dev/urandom", "rb");

	if (!f || fread(out, 1, 16, f) != 16) {
		logf_(TAG, "cannot read /dev/urandom");
		exit(1);
	}
	fclose(f);
}

/** @brief Main. */
int main(int argc, char **argv)
{
	struct wtp w;
	struct capwap_conf conf;
	const char *path = NULL;
	uint8_t buf[BUF_MAX];
	struct pollfd pfd[3];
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
	memset(&w, 0, sizeof(w));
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
	if (load_config(&w.cfg, &conf) < 0)
		return 1;
	session_id_random(w.session_id);
	fill_info(&w);

	w.fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (w.fd < 0) {
		perror("wtp socket");
		return 1;
	}

	w.state = ST_DISCOVERY;
	w.echo_default = w.cfg.echo_ms;
	srand((unsigned)(now_ms() ^ (uint64_t)getpid()));
	w.deadline = now_ms();
	logf_(TAG, "starting as '%s', %zu AC(s) configured", w.cfg.name,
	      w.cfg.nacs);

	w.dfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (w.dfd < 0) {
		perror("wtp data socket");
		return 1;
	}
	w.sfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (w.sfd < 0) {
		perror("wtp STA socket");
		return 1;
	}
	{
		struct sockaddr_in sta_local;

		memset(&sta_local, 0, sizeof(sta_local));
		sta_local.sin_family = AF_INET;
		sta_local.sin_addr.s_addr = htonl(INADDR_ANY);
		sta_local.sin_port = htons(w.cfg.sta_port);
		if (bind(w.sfd, (struct sockaddr *)&sta_local, sizeof(sta_local)) < 0) {
			perror("wtp STA bind");
			return 1;
		}
	}

	pfd[0].fd = w.fd;
	pfd[0].events = POLLIN;
	pfd[1].fd = w.dfd;
	pfd[1].events = POLLIN;
	pfd[2].fd = w.sfd;
	pfd[2].events = POLLIN;
	for (;;) {
		uint64_t now = now_ms();
		int wait = 1000, r;
		ssize_t n;
		struct sockaddr_in from;
		socklen_t from_len;

		on_timer(&w, now);
		now = now_ms();
		if (w.deadline > now && w.deadline - now < (uint64_t)wait)
			wait = (int)(w.deadline - now);
		else if (w.deadline <= now)
			wait = 0;
		if (w.state == ST_RUN && w.ka_deadline > now &&
		    w.ka_deadline - now < (uint64_t)wait)
			wait = (int)(w.ka_deadline - now);
		else if (w.state == ST_RUN && w.ka_deadline <= now)
			wait = 0;
		if (w.collecting && w.collect_until > now &&
		    w.collect_until - now < (uint64_t)wait)
			wait = (int)(w.collect_until - now);
		else if (w.collecting && w.collect_until <= now)
			wait = 0;

		r = poll(pfd, 3, wait);
		if (r < 0 && errno != EINTR) {
			perror("poll");
			return 1;
		}
		if (r <= 0)
			continue;
		if (pfd[1].revents & POLLIN) {
			n = recv(w.dfd, buf, sizeof(buf), 0);
			if (n > 0)
				on_data(&w, buf, (size_t)n);
		}
		if (pfd[2].revents & POLLIN) {
			n = recv(w.sfd, buf, sizeof(buf), 0);
			if (n > 0)
				on_sta_frame(&w, buf, (size_t)n);
		}
		if (!(pfd[0].revents & POLLIN))
			continue;

		from_len = sizeof(from);
		n = recvfrom(w.fd, buf, sizeof(buf), 0,
			     (struct sockaddr *)&from, &from_len);
		if (n < 0) {
			if (errno == ECONNREFUSED)
				logf_(TAG, "AC unreachable");
			continue;
		}
		w.src = from;
		on_datagram(&w, buf, (size_t)n, now_ms());
	}
}
