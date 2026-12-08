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

#include "bytes.h"
#include "capwap/data.h"
#include "capwap/frag.h"
#include "capwap/msg.h"
#include "daemon.h"
#include "dtls.h"

#define TAG		"wtp"
#define BUF_MAX		2048
#define DTLS_TICK_MS	200
#define NAME_MAX_LEN	512
#define MAX_ACS		8

enum state {
	ST_DISCOVERY,
	ST_DTLS,
	ST_JOIN,
	ST_CONFIGURE,
	ST_RUN,
};

static const char *state_names[] = { "DISCOVERY", "DTLS", "JOIN", "CONFIGURE",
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
/**< DTLS pre-shared-key identity. */
	uint8_t psk_id[64];
/**< Length of the DTLS identity in bytes. */
	size_t psk_id_len;
/**< DTLS pre-shared key. */
	uint8_t psk[DTLS_PSK_MAX];
/**< Length of the pre-shared key in bytes. */
	size_t psk_len;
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
/**< Configured UE endpoint address. */
	struct sockaddr_in ue_addr;
/**< Configured UE endpoint port. */
	uint16_t ue_port;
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
/**< DTLS context owned by the WTP. */
	struct dtls_ctx dctx;
/**< DTLS control association. */
	struct dtls_conn dconn;
/**< Whether the DTLS association is established. */
	int dconn_up;
/**< Name of the selected AC. */
	char ac_name[NAME_MAX_LEN + 1];
/**< DTLS handshake deadline in monotonic milliseconds. */
	uint64_t hs_deadline;
/**< CAPWAP control socket. */
	int fd;
/**< CAPWAP data socket. */
	int dfd;
/**< UE test socket. */
	int ufd;
/**< Configured UE endpoint address. */
	struct sockaddr_in ue_addr;
/**< Local UE test port. */
	uint16_t ue_bind_port;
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

/** @brief Env uint. */
static unsigned env_uint(const char *name, unsigned def)
{
	const char *v = getenv(name);

	return v ? (unsigned)strtoul(v, NULL, 10) : def;
}

/** @brief Load config. */
static int load_config(struct config *c)
{
	const char *list = getenv("WTP_AC");
	const char *name = getenv("WTP_NAME");
	const char *id = getenv("CAPWAP_PSK_ID");
	const char *key = getenv("CAPWAP_PSK");
	char buf[256];
	char *tok;
	uint16_t port = htons(env_uint("WTP_AC_PORT", CAPWAP_CTRL_PORT));
	int n;

	if (!list || !name || !id || !key) {
		fprintf(stderr, "WTP_AC, WTP_NAME, CAPWAP_PSK_ID and CAPWAP_PSK "
			"are required\n");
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
	if (strlen(id) > sizeof(c->psk_id)) {
		fprintf(stderr, "CAPWAP_PSK_ID is too long\n");
		return -1;
	}
	memcpy(c->psk_id, id, strlen(id));
	c->psk_id_len = strlen(id);
	n = parse_hex(key, c->psk, DTLS_PSK_MAX);
	if (n <= 0) {
		fprintf(stderr, "CAPWAP_PSK must be hex\n");
		return -1;
	}
	c->psk_len = (size_t)n;
	c->name = name;
	c->echo_ms = env_uint("WTP_ECHO_MS", 30000);
	c->retx_ms = env_uint("WTP_RETX_MS", 3000);
	c->silent_ms = env_uint("WTP_SILENT_MS", 30000);
	c->max_retx = env_uint("WTP_MAX_RETX", 5);
	c->mtu = env_uint("WTP_MTU", 1200);
	c->max_discoveries = env_uint("WTP_MAX_DISCOVERIES", 10);
	c->max_disc_ms = env_uint("WTP_MAX_DISC_INTERVAL_MS", 20000);
	c->disc_ms = env_uint("WTP_DISC_INTERVAL_MS", 5000);
	c->dup_requests = env_uint("WTP_DUPLICATE_REQUESTS", 0);
	c->drop_admin_response_once = env_uint("WTP_DROP_ADMIN_RESPONSE_ONCE", 0);
	c->ka_ms = env_uint("WTP_DATA_KEEPALIVE_MS", 30000);
	c->ka_dead_ms = env_uint("WTP_DATA_DEAD_MS", 60000);
	memset(&c->ue_addr, 0, sizeof(c->ue_addr));
	c->ue_addr.sin_family = AF_INET;
	c->ue_port = (uint16_t)env_uint("WTP_UE_PORT", 9000);
	if (inet_pton(AF_INET, getenv("WTP_UE") ? getenv("WTP_UE") :
			"127.0.0.1", &c->ue_addr.sin_addr) != 1) {
		fprintf(stderr, "WTP_UE must be an IPv4 address\n");
		return -1;
	}
	c->ue_addr.sin_port = htons(c->ue_port);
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

/* Sends the pending request. Discovery is clear text. Everything after it
 * travels over DTLS. */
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
	if (dtls_conn_send_msg(&w->dconn, w->tx, w->txlen, w->frag_id,
			       w->cfg.mtu) < 0)
		logf_(TAG, "DTLS write failed");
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

/* Drops the DTLS association and returns to discovery after delay_ms. */
/** @brief Abandon. */
static void abandon(struct wtp *w, uint64_t now, unsigned delay_ms)
{
	struct sockaddr sa;

	if (w->dconn_up) {
		dtls_conn_free(&w->dconn);
		w->dconn_up = 0;
	}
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

/** @brief Step handshake. */
static void step_handshake(struct wtp *w, uint64_t now)
{
	int r = dtls_conn_handshake(&w->dconn);

	if (r == 0) {
		logf_(TAG, "DTLS session established");
		set_state(w, ST_JOIN);
		send_join(w, now);
		return;
	}
	if (r < 0) {
		logf_(TAG, "DTLS handshake failed: -0x%04x", -r);
		abandon(w, now, w->cfg.silent_ms);
		return;
	}
	if (now >= w->hs_deadline) {
		logf_(TAG, "DTLS handshake timed out");
		abandon(w, now, w->cfg.silent_ms);
	}
}

/** @brief Begin dtls. */
static void begin_dtls(struct wtp *w, uint64_t now)
{
	int r;

	w->pending = 0;
	set_state(w, ST_DTLS);
	r = dtls_conn_client(&w->dconn, &w->dctx, w->fd);
	if (r) {
		logf_(TAG, "DTLS setup failed: -0x%04x", -r);
		abandon(w, now, w->cfg.silent_ms);
		return;
	}
	w->dconn_up = 1;
	w->hs_deadline = now + (uint64_t)w->cfg.retx_ms * (w->cfg.max_retx + 1);
	step_handshake(w, now);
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
	begin_dtls(w, now);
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
	if (w->state == ST_DTLS) {
		step_handshake(w, now);
		return;
	}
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
	if (dtls_conn_send_msg(&w->dconn, out, (size_t)len, w->next_frag_id++,
			       w->cfg.mtu) < 0)
		logf_(TAG, "DTLS write failed");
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
	if (sendto(w->ufd, frame, flen, 0, (struct sockaddr *)&w->cfg.ue_addr,
		   sizeof(w->cfg.ue_addr)) != (ssize_t)flen) {
		logf_(TAG, "UE frame delivery failed");
		return;
	}
	logf_(TAG, "UE frame received from AC: %zu bytes, dst %02x:%02x:%02x:%02x:%02x:%02x",
	      flen, frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]);
}

/** @brief On ue frame. */
static void on_ue_frame(struct wtp *w, const uint8_t *frame, size_t flen)
{
	uint8_t pkt[BUF_MAX];
	int n;

	if (flen < 14 || flen > sizeof(pkt) - CAPWAP_HDR_LEN) {
		logf_(TAG, "invalid UE frame (%zu bytes)", flen);
		return;
	}
	if (!w->data_bound) {
		logf_(TAG, "UE frame dropped before data channel binding");
		return;
	}
	n = capwap_data_encode(pkt, sizeof(pkt), 1, 0, frame, flen);
	if (n < 0 || send(w->dfd, pkt, (size_t)n, 0) != n) {
		logf_(TAG, "UE frame send to AC failed");
		return;
	}
	logf_(TAG, "UE frame sent to AC: %zu bytes, dst %02x:%02x:%02x:%02x:%02x:%02x",
	      flen, frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]);
}

/** @brief On datagram. */
static void on_datagram(struct wtp *w, const uint8_t *buf, size_t n,
			uint64_t now)
{
	uint8_t plain[BUF_MAX];
	int r;

	if (n == 0)
		return;

	if (buf[0] == CAPWAP_DTLS_PREAMBLE) {
		if (n <= CAPWAP_DTLS_HDR_LEN || !w->dconn_up)
			return;
		if (w->state != ST_DTLS && w->state != ST_JOIN &&
		    w->state != ST_CONFIGURE && w->state != ST_RUN)
			return;
		dtls_conn_feed(&w->dconn, buf + CAPWAP_DTLS_HDR_LEN,
			       n - CAPWAP_DTLS_HDR_LEN);
		if (w->state == ST_DTLS) {
			step_handshake(w, now);
			return;
		}
		/* A message can tear the connection down (reset), so check it
		 * is still up before every read. */
		while (w->dconn_up &&
		       (r = dtls_conn_read(&w->dconn, plain, sizeof(plain))) > 0)
			deliver(w, plain, (size_t)r, now);
		if (w->dconn_up && r < 0) {
			logf_(TAG, "DTLS error: -0x%04x", -r);
			abandon(w, now, w->cfg.silent_ms);
		}
		return;
	}

	if (w->state == ST_DISCOVERY)
		on_message(w, buf, n, now);
	else
		logf_(TAG, "clear-text message ignored in state %s",
		      state_names[w->state]);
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
int main(void)
{
	struct wtp w;
	uint8_t buf[BUF_MAX];
	struct pollfd pfd[3];

	log_init();
	memset(&w, 0, sizeof(w));
	if (load_config(&w.cfg) < 0)
		return 1;
	if (dtls_ctx_init(&w.dctx, w.cfg.psk_id, w.cfg.psk_id_len, w.cfg.psk,
			  w.cfg.psk_len)) {
		fprintf(stderr, "DTLS initialisation failed\n");
		return 1;
	}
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
	w.ufd = socket(AF_INET, SOCK_DGRAM, 0);
	if (w.ufd < 0) {
		perror("wtp UE socket");
		return 1;
	}
	{
		struct sockaddr_in ue_local;

		memset(&ue_local, 0, sizeof(ue_local));
		ue_local.sin_family = AF_INET;
		ue_local.sin_addr.s_addr = htonl(INADDR_ANY);
		ue_local.sin_port = htons(w.cfg.ue_port);
		if (bind(w.ufd, (struct sockaddr *)&ue_local, sizeof(ue_local)) < 0) {
			perror("wtp UE bind");
			return 1;
		}
	}

	pfd[0].fd = w.fd;
	pfd[0].events = POLLIN;
	pfd[1].fd = w.dfd;
	pfd[1].events = POLLIN;
	pfd[2].fd = w.ufd;
	pfd[2].events = POLLIN;
	for (;;) {
		uint64_t now = now_ms();
		int wait = 1000, r;
		ssize_t n;
		struct sockaddr_in from;
		socklen_t from_len;

		on_timer(&w, now);
		now = now_ms();
		if (w.state == ST_DTLS)
			wait = DTLS_TICK_MS;
		else if (w.deadline > now && w.deadline - now < (uint64_t)wait)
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
			n = recv(w.ufd, buf, sizeof(buf), 0);
			if (n > 0)
				on_ue_frame(&w, buf, (size_t)n);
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
