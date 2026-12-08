#include <stdio.h>
#include <string.h>

#include "capwap/msg.h"

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "%s:%d: FAILED: %s\n",		\
				__FILE__, __LINE__, #cond);		\
			failures++;					\
		}							\
	} while (0)

/** @brief Str is. */
static int str_is(struct capwap_str s, const char *lit)
{
	return s.len == strlen(lit) && memcmp(s.p, lit, s.len) == 0;
}

/** @brief Fill wtp. */
static void fill_wtp(struct capwap_wtp *w)
{
	memset(w, 0, sizeof(*w));
	w->discovery_type = CAPWAP_DISCOVERY_STATIC;
	w->vendor_id = 0x0000a0b1;
	w->model = CAPWAP_STR("AP-TEST-1");
	w->serial = CAPWAP_STR("SN123456");
	w->max_radios = 2;
	w->radios_in_use = 2;
	w->wbid = CAPWAP_WBID_IEEE80211;
	w->enc_caps = 0x0001;
	w->hw_version = CAPWAP_STR("1.0");
	w->sw_version = CAPWAP_STR("23.03");
	w->boot_version = CAPWAP_STR("1.2");
	w->frame_tunnel = CAPWAP_TUNNEL_DOT3;
	w->mac_type = CAPWAP_MAC_LOCAL;
	w->name = CAPWAP_STR("wtp-openwrt-1");
	w->location = CAPWAP_STR("lab");
	memset(w->session_id, 0x11, sizeof(w->session_id));
	w->ecn = CAPWAP_ECN_LIMITED;
	w->local_ipv4[0] = 192;
	w->local_ipv4[1] = 168;
	w->local_ipv4[2] = 1;
	w->local_ipv4[3] = 10;
	w->radios[0].rid = 1;
	w->radios[0].type = CAPWAP_RADIO_N | CAPWAP_RADIO_G | CAPWAP_RADIO_B;
	w->radios[1].rid = 2;
	w->radios[1].type = CAPWAP_RADIO_A;
	w->nradios = 2;
}

/** @brief Fill ac. */
static void fill_ac(struct capwap_ac *a)
{
	memset(a, 0, sizeof(*a));
	a->stations = 5;
	a->station_limit = 100;
	a->active_wtps = 3;
	a->max_wtps = 50;
	a->security = 0x01;
	a->dtls_policy = 1;
	a->name = CAPWAP_STR("ac-vm");
	a->hw_version = CAPWAP_STR("hw-3");
	a->sw_version = CAPWAP_STR("sw-2.1");
	memcpy(a->ctrl[0].addr, "\xc0\xa8\x01\x01", 4);
	a->ctrl[0].wtp_count = 3;
	memcpy(a->ctrl[1].addr, "\x0a\x00\x00\x01", 4);
	a->ctrl[1].wtp_count = 7;
	a->nctrl = 2;
	memcpy(a->local_ipv4, "\xc0\xa8\x01\x01", 4);
	a->ecn = CAPWAP_ECN_FULL;
	a->result_code = CAPWAP_RESULT_SUCCESS;
	a->radios[0].rid = 1;
	a->radios[0].type = CAPWAP_RADIO_G;
	a->nradios = 1;
}

/** @brief Check wtp eq. */
static void check_wtp_eq(const struct capwap_wtp *w, const struct capwap_wtp *o)
{
	size_t i;

	CHECK(o->vendor_id == w->vendor_id);
	CHECK(str_is(o->model, "AP-TEST-1"));
	CHECK(str_is(o->serial, "SN123456"));
	CHECK(o->max_radios == 2 && o->radios_in_use == 2);
	CHECK(o->wbid == CAPWAP_WBID_IEEE80211);
	CHECK(o->enc_caps == 0x0001);
	CHECK(str_is(o->hw_version, "1.0"));
	CHECK(str_is(o->sw_version, "23.03"));
	CHECK(str_is(o->boot_version, "1.2"));
	CHECK(o->frame_tunnel == CAPWAP_TUNNEL_DOT3);
	CHECK(o->mac_type == CAPWAP_MAC_LOCAL);
	CHECK(str_is(o->name, "wtp-openwrt-1"));
	CHECK(str_is(o->location, "lab"));
	CHECK(memcmp(o->session_id, w->session_id, 16) == 0);
	CHECK(o->ecn == CAPWAP_ECN_LIMITED);
	CHECK(memcmp(o->local_ipv4, w->local_ipv4, 4) == 0);
	CHECK(o->nradios == w->nradios);
	for (i = 0; i < o->nradios && i < w->nradios; i++) {
		CHECK(o->radios[i].rid == w->radios[i].rid);
		CHECK(o->radios[i].type == w->radios[i].type);
	}
}

/** @brief Check ac eq. */
static void check_ac_eq(const struct capwap_ac *a, const struct capwap_ac *o)
{
	CHECK(o->stations == 5 && o->station_limit == 100);
	CHECK(o->active_wtps == 3 && o->max_wtps == 50);
	CHECK(o->security == 0x01 && o->dtls_policy == 1);
	CHECK(str_is(o->name, "ac-vm"));
	CHECK(o->nctrl == a->nctrl);
	CHECK(memcmp(o->ctrl[0].addr, a->ctrl[0].addr, 4) == 0);
	CHECK(o->ctrl[0].wtp_count == 3);
	CHECK(memcmp(o->ctrl[1].addr, a->ctrl[1].addr, 4) == 0);
	CHECK(o->ctrl[1].wtp_count == 7);
	CHECK(memcmp(o->local_ipv4, a->local_ipv4, 4) == 0);
	CHECK(o->ecn == CAPWAP_ECN_FULL);
	CHECK(o->result_code == CAPWAP_RESULT_SUCCESS);
	CHECK(o->nradios == 1);
	CHECK(o->radios[0].rid == 1 && o->radios[0].type == CAPWAP_RADIO_G);
}

/** @brief Test discovery req. */
static void test_discovery_req(void)
{
	uint8_t buf[1024];
	struct capwap_wtp w, o;
	struct capwap_ctrl c;
	int n;

	fill_wtp(&w);
	n = capwap_discovery_req_encode(buf, sizeof(buf), 9, &w);
	CHECK(n > 16);
	CHECK(capwap_discovery_req_decode(buf, n, &c, &o) == CAPWAP_OK);
	CHECK(c.msg_type == CAPWAP_MSG_DISCOVERY_REQ);
	CHECK(c.seq == 9);
	CHECK(o.discovery_type == CAPWAP_DISCOVERY_STATIC);
	CHECK(o.vendor_id == w.vendor_id);
	CHECK(str_is(o.model, "AP-TEST-1"));
	CHECK(str_is(o.serial, "SN123456"));
	CHECK(str_is(o.sw_version, "23.03"));
	CHECK(o.frame_tunnel == CAPWAP_TUNNEL_DOT3);
	CHECK(o.mac_type == CAPWAP_MAC_LOCAL);
	CHECK(o.nradios == 2);
	CHECK(o.name.len == 0);
	CHECK(o.location.len == 0);
}

/** @brief Test discovery resp. */
static void test_discovery_resp(void)
{
	uint8_t buf[1024];
	struct capwap_ac a, o;
	struct capwap_ctrl c;
	int n;

	fill_ac(&a);
	n = capwap_discovery_resp_encode(buf, sizeof(buf), 4, &a);
	CHECK(n > 16);
	CHECK(capwap_discovery_resp_decode(buf, n, &c, &o) == CAPWAP_OK);
	CHECK(c.msg_type == CAPWAP_MSG_DISCOVERY_RESP);
	CHECK(c.seq == 4);
	CHECK(o.stations == 5 && o.nctrl == 2);
	CHECK(str_is(o.name, "ac-vm"));
	CHECK(o.nradios == 1);
}

/** @brief Test join req. */
static void test_join_req(void)
{
	uint8_t buf[1024];
	struct capwap_wtp w, o;
	struct capwap_ctrl c;
	int n;

	fill_wtp(&w);
	n = capwap_join_req_encode(buf, sizeof(buf), 21, &w);
	CHECK(n > 16);
	CHECK(capwap_join_req_decode(buf, n, &c, &o) == CAPWAP_OK);
	CHECK(c.msg_type == CAPWAP_MSG_JOIN_REQ);
	CHECK(c.seq == 21);
	check_wtp_eq(&w, &o);
}

/** @brief Test join resp. */
static void test_join_resp(void)
{
	uint8_t buf[1024];
	struct capwap_ac a, o;
	struct capwap_ctrl c;
	int n;

	fill_ac(&a);
	n = capwap_join_resp_encode(buf, sizeof(buf), 22, &a);
	CHECK(n > 16);
	CHECK(capwap_join_resp_decode(buf, n, &c, &o) == CAPWAP_OK);
	CHECK(c.msg_type == CAPWAP_MSG_JOIN_RESP);
	CHECK(c.seq == 22);
	check_ac_eq(&a, &o);
	CHECK(o.result_code == CAPWAP_RESULT_SUCCESS);

	a.result_code = CAPWAP_RESULT_JOIN_RESOURCE;
	n = capwap_join_resp_encode(buf, sizeof(buf), 23, &a);
	CHECK(capwap_join_resp_decode(buf, n, &c, &o) == CAPWAP_OK);
	CHECK(o.result_code == CAPWAP_RESULT_JOIN_RESOURCE);
	CHECK(str_is(o.name, "ac-vm"));

	a.result_code = CAPWAP_RESULT_JOIN_BINDING;
	n = capwap_join_resp_encode(buf, sizeof(buf), 24, &a);
	CHECK(capwap_join_resp_decode(buf, n, &c, &o) == CAPWAP_OK);
	CHECK(o.result_code == CAPWAP_RESULT_JOIN_BINDING);
}

/** @brief Test wrong type. */
static void test_wrong_type(void)
{
	uint8_t buf[1024];
	struct capwap_wtp w, o;
	struct capwap_ac a, ao;
	struct capwap_ctrl c;
	int n;

	fill_wtp(&w);
	fill_ac(&a);
	n = capwap_join_req_encode(buf, sizeof(buf), 1, &w);
	CHECK(capwap_discovery_req_decode(buf, n, &c, &o) == CAPWAP_E_MSG);
	CHECK(capwap_join_resp_decode(buf, n, &c, &ao) == CAPWAP_E_MSG);

	n = capwap_join_resp_encode(buf, sizeof(buf), 1, &a);
	CHECK(capwap_join_req_decode(buf, n, &c, &o) == CAPWAP_E_MSG);
}

/** @brief Test missing mandatory. */
static void test_missing_mandatory(void)
{
	uint8_t buf[1024];
	struct capwap_wtp w, o;
	struct capwap_ctrl c;
	int n;

	fill_wtp(&w);
	w.nradios = 0;
	n = capwap_discovery_req_encode(buf, sizeof(buf), 1, &w);
	CHECK(n > 0);
	CHECK(capwap_discovery_req_decode(buf, n, &c, &o) == CAPWAP_E_MSG);

	fill_wtp(&w);
	w.vendor_id = 0;
	n = capwap_discovery_req_encode(buf, sizeof(buf), 1, &w);
	CHECK(n > 0);
	CHECK(capwap_discovery_req_decode(buf, n, &c, &o) == CAPWAP_E_MSG);
}

/** @brief Test truncated. */
static void test_truncated(void)
{
	uint8_t buf[1024];
	struct capwap_wtp w, o;
	struct capwap_ctrl c;
	int n;

	fill_wtp(&w);
	n = capwap_join_req_encode(buf, sizeof(buf), 1, &w);
	CHECK(capwap_join_req_decode(buf, n - 1, &c, &o) < 0);
	CHECK(capwap_join_req_decode(buf, 4, &c, &o) < 0);
}

/** @brief Test small buffer. */
static void test_small_buffer(void)
{
	uint8_t buf[64];
	struct capwap_wtp w;
	struct capwap_ac a;

	fill_wtp(&w);
	fill_ac(&a);
	CHECK(capwap_join_req_encode(buf, 10, 1, &w) == CAPWAP_E_SPACE);
	CHECK(capwap_discovery_resp_encode(buf, 20, 1, &a) == CAPWAP_E_SPACE);
}

/** @brief Test config. */
static void test_config(void)
{
	uint8_t buf[1024];
	struct capwap_cfg_req rq, orq;
	struct capwap_cfg_resp rs, ors;
	struct capwap_ctrl c;
	int n;

	memset(&rq, 0, sizeof(rq));
	rq.ac_name = CAPWAP_STR("ac-vm");
	rq.admin[0] = (struct capwap_admin){ 1, CAPWAP_ADMIN_ENABLED };
	rq.admin[1] = (struct capwap_admin){ 2, CAPWAP_ADMIN_DISABLED };
	rq.nadmin = 2;
	rq.stats_timer = 120;
	memset(rq.reboot_stats, 0x3c, sizeof(rq.reboot_stats));

	n = capwap_config_status_req_encode(buf, sizeof(buf), 30, &rq);
	CHECK(n > 0);
	CHECK(capwap_config_status_req_decode(buf, n, &c, &orq) == CAPWAP_OK);
	CHECK(c.msg_type == CAPWAP_MSG_CONFIG_STATUS_REQ);
	CHECK(c.seq == 30);
	CHECK(str_is(orq.ac_name, "ac-vm"));
	CHECK(orq.nadmin == 2);
	CHECK(orq.admin[1].rid == 2 && orq.admin[1].state == CAPWAP_ADMIN_DISABLED);
	CHECK(orq.stats_timer == 120);
	CHECK(memcmp(orq.reboot_stats, rq.reboot_stats, 15) == 0);

	memset(&rs, 0, sizeof(rs));
	rs.discovery_interval = 5;
	rs.echo_interval = 7;
	rs.decrypt[0] = (struct capwap_decrypt){ 1, 300 };
	rs.ndecrypt = 1;
	rs.idle_timeout = 600;
	rs.fallback = CAPWAP_FALLBACK_DISABLED;
	memcpy(rs.ac[0].addr, "\xc0\xa8\x01\x01", 4);
	memcpy(rs.ac[1].addr, "\x0a\x00\x00\x01", 4);
	rs.nac = 2;

	n = capwap_config_status_resp_encode(buf, sizeof(buf), 31, &rs);
	CHECK(n > 0);
	CHECK(capwap_config_status_resp_decode(buf, n, &c, &ors) == CAPWAP_OK);
	CHECK(c.msg_type == CAPWAP_MSG_CONFIG_STATUS_RESP);
	CHECK(ors.discovery_interval == 5 && ors.echo_interval == 7);
	CHECK(ors.ndecrypt == 1 && ors.decrypt[0].rid == 1);
	CHECK(ors.decrypt[0].interval == 300);
	CHECK(ors.idle_timeout == 600);
	CHECK(ors.fallback == CAPWAP_FALLBACK_DISABLED);
	CHECK(ors.nac == 2);
	CHECK(memcmp(ors.ac[1].addr, "\x0a\x00\x00\x01", 4) == 0);

	/* A request without the reboot statistics is malformed. */
	rq.nadmin = 0;
	n = capwap_config_status_req_encode(buf, sizeof(buf), 32, &rq);
	CHECK(n > 0);
	CHECK(capwap_config_status_req_decode(buf, n - 1, &c, &orq) < 0);
	CHECK(capwap_config_status_req_decode(buf, n, &c, &orq) == CAPWAP_E_MSG);

	/* A response with no AC address is refused at encode time. */
	rs.nac = 0;
	CHECK(capwap_config_status_resp_encode(buf, sizeof(buf), 33, &rs) ==
	      CAPWAP_E_MSG);
}

/** @brief Test stage4 msgs. */
static void test_stage4_msgs(void)
{
	uint8_t buf[1024];
	struct capwap_ctrl c;
	struct capwap_cfg_update u, ou;
	struct capwap_state_evt se, ose;
	struct capwap_str img, oimg;
	uint8_t reboot[CAPWAP_REBOOT_STATS_LEN], oreboot[CAPWAP_REBOOT_STATS_LEN];
	uint32_t res;
	int n;

	memset(&u, 0, sizeof(u));
	u.has_timers = 1;
	u.discovery_interval = 9;
	u.echo_interval = 4;
	u.location = CAPWAP_STR("kitchen");
	n = capwap_config_update_req_encode(buf, sizeof(buf), 40, &u);
	CHECK(n > 0);
	CHECK(capwap_config_update_req_decode(buf, n, &c, &ou) == CAPWAP_OK);
	CHECK(c.msg_type == CAPWAP_MSG_CONFIG_UPDATE_REQ);
	CHECK(ou.has_timers && ou.echo_interval == 4 && ou.discovery_interval == 9);
	CHECK(str_is(ou.location, "kitchen"));

	/* An empty update is valid: every element is optional. */
	memset(&u, 0, sizeof(u));
	n = capwap_config_update_req_encode(buf, sizeof(buf), 41, &u);
	CHECK(capwap_config_update_req_decode(buf, n, &c, &ou) == CAPWAP_OK);
	CHECK(!ou.has_timers);

	n = capwap_config_update_resp_encode(buf, sizeof(buf), 40, 0);
	CHECK(capwap_config_update_resp_decode(buf, n, &c, &res) == CAPWAP_OK);
	CHECK(res == CAPWAP_RESULT_SUCCESS);

	n = capwap_clear_config_req_encode(buf, sizeof(buf), 42);
	CHECK(capwap_clear_config_req_decode(buf, n, &c) == CAPWAP_OK);
	CHECK(c.msg_type == CAPWAP_MSG_CLEAR_CONFIG_REQ);

	n = capwap_clear_config_resp_encode(buf, sizeof(buf), 42, 7);
	CHECK(capwap_clear_config_resp_decode(buf, n, &c, &res) == CAPWAP_OK);
	CHECK(res == 7);

	img = CAPWAP_STR("openwrt-2.0");
	n = capwap_reset_req_encode(buf, sizeof(buf), 43, img);
	CHECK(capwap_reset_req_decode(buf, n, &c, &oimg) == CAPWAP_OK);
	CHECK(str_is(oimg, "openwrt-2.0"));

	n = capwap_reset_resp_encode(buf, sizeof(buf), 43, 0);
	CHECK(capwap_reset_resp_decode(buf, n, &c, &res) == CAPWAP_OK);

	memset(reboot, 0x21, sizeof(reboot));
	n = capwap_wtp_event_req_encode(buf, sizeof(buf), 44, reboot);
	CHECK(capwap_wtp_event_req_decode(buf, n, &c, oreboot) == CAPWAP_OK);
	CHECK(c.msg_type == CAPWAP_MSG_WTP_EVENT_REQ);
	CHECK(memcmp(oreboot, reboot, sizeof(reboot)) == 0);

	n = capwap_wtp_event_resp_encode(buf, sizeof(buf), 44);
	CHECK(capwap_wtp_event_resp_decode(buf, n, &c) == CAPWAP_OK);

	memset(&se, 0, sizeof(se));
	se.rid = 2;
	se.state = CAPWAP_ADMIN_ENABLED;
	se.cause = 0;
	se.result = CAPWAP_RESULT_SUCCESS;
	n = capwap_change_state_req_encode(buf, sizeof(buf), 45, &se);
	CHECK(capwap_change_state_req_decode(buf, n, &c, &ose) == CAPWAP_OK);
	CHECK(ose.rid == 2 && ose.state == CAPWAP_ADMIN_ENABLED);

	n = capwap_change_state_resp_encode(buf, sizeof(buf), 45);
	CHECK(capwap_change_state_resp_decode(buf, n, &c) == CAPWAP_OK);

	/* Required elements missing: a clear-config response without a result,
	 * and a reset request without an image identifier. */
	n = capwap_clear_config_req_encode(buf, sizeof(buf), 46);
	CHECK(capwap_clear_config_resp_decode(buf, n, &c, &res) == CAPWAP_E_MSG);
	CHECK(capwap_reset_req_decode(buf, n, &c, &oimg) == CAPWAP_E_MSG);
	CHECK(capwap_wtp_event_req_decode(buf, n, &c, oreboot) == CAPWAP_E_MSG);
	CHECK(capwap_change_state_req_decode(buf, n, &c, &ose) == CAPWAP_E_MSG);
}

/** @brief Test stage5 msgs. */
static void test_stage5_msgs(void)
{
	uint8_t buf[1024];
	struct capwap_wtp w, ow;
	struct capwap_ac a, oa;
	struct capwap_ctrl c;
	int n, i;

	/* IPv6 local address in the Join Request, with the IPv4 one kept. */
	fill_wtp(&w);
	w.has_local6 = 1;
	for (i = 0; i < 16; i++)
		w.local_ipv6[i] = (uint8_t)(0xf0 + i);
	n = capwap_join_req_encode(buf, sizeof(buf), 50, &w);
	CHECK(n > 0);
	CHECK(capwap_join_req_decode(buf, n, &c, &ow) == CAPWAP_OK);
	CHECK(ow.has_local6);
	CHECK(memcmp(ow.local_ipv6, w.local_ipv6, 16) == 0);

	/* IPv6-only control addresses satisfy the Discovery Response rule. */
	fill_ac(&a);
	a.nctrl = 0;
	a.ctrl6[0].wtp_count = 4;
	for (i = 0; i < 16; i++)
		a.ctrl6[0].addr[i] = (uint8_t)(0x20 + i);
	a.nctrl6 = 1;
	n = capwap_discovery_resp_encode(buf, sizeof(buf), 51, &a);
	CHECK(n > 0);
	CHECK(capwap_discovery_resp_decode(buf, n, &c, &oa) == CAPWAP_OK);
	CHECK(oa.nctrl6 == 1 && oa.ctrl6[0].wtp_count == 4);
	CHECK(memcmp(oa.ctrl6[0].addr, a.ctrl6[0].addr, 16) == 0);
	CHECK(str_is(oa.hw_version, "hw-3"));
	CHECK(str_is(oa.sw_version, "sw-2.1"));

	/* The AC Descriptor must carry both version sub-elements. */
	a.hw_version = (struct capwap_str){ NULL, 0 };
	CHECK(capwap_discovery_resp_encode(buf, sizeof(buf), 52, &a) ==
	      CAPWAP_E_MSG);
	fill_ac(&a);

	/* UTF-8 in text elements. A multi-byte name is accepted. */
	fill_wtp(&w);
	w.name = CAPWAP_STR("caf\xc3\xa9");
	n = capwap_join_req_encode(buf, sizeof(buf), 53, &w);
	CHECK(capwap_join_req_decode(buf, n, &c, &ow) == CAPWAP_OK);
	CHECK(str_is(ow.name, "caf\xc3\xa9"));

	/* Invalid UTF-8 is refused: a bad continuation byte, an overlong
	 * encoding, and a surrogate. */
	w.name = CAPWAP_STR("bad\xc3\x28");
	n = capwap_join_req_encode(buf, sizeof(buf), 54, &w);
	CHECK(capwap_join_req_decode(buf, n, &c, &ow) == CAPWAP_E_FIELD);
	w.name = CAPWAP_STR("over\xc0\xaf");
	n = capwap_join_req_encode(buf, sizeof(buf), 55, &w);
	CHECK(capwap_join_req_decode(buf, n, &c, &ow) == CAPWAP_E_FIELD);
	w.name = CAPWAP_STR("sur\xed\xa0\x80");
	n = capwap_join_req_encode(buf, sizeof(buf), 56, &w);
	CHECK(capwap_join_req_decode(buf, n, &c, &ow) == CAPWAP_E_FIELD);

	/* Names are capped at 512 bytes. */
	{
		static uint8_t big[600];

		memset(big, 'a', sizeof(big));
		w.name = (struct capwap_str){ big, sizeof(big) };
		n = capwap_join_req_encode(buf, sizeof(buf), 57, &w);
		CHECK(capwap_join_req_decode(buf, n, &c, &ow) == CAPWAP_E_FIELD);
	}
}

/** @brief Test station msgs. */
static void test_station_msgs(void)
{
	uint8_t buf[512];
	struct capwap_ctrl c;
	struct capwap_station_cfg s, os;
	uint32_t res;
	int n;

	memset(&s, 0, sizeof(s));
	s.add[0] = (struct capwap_station){ 1, { 2, 0, 0, 0, 0, 0x20 } };
	s.nadd = 1;
	s.del[0] = (struct capwap_station){ 2, { 2, 0, 0, 0, 0, 0x21 } };
	s.ndel = 1;
	n = capwap_station_req_encode(buf, sizeof(buf), 60, &s);
	CHECK(n > 0);
	CHECK(capwap_station_req_decode(buf, n, &c, &os) == CAPWAP_OK);
	CHECK(c.msg_type == CAPWAP_MSG_STATION_CFG_REQ);
	CHECK(os.nadd == 1 && os.add[0].rid == 1);
	CHECK(memcmp(os.add[0].mac, s.add[0].mac, 6) == 0);
	CHECK(os.ndel == 1 && os.del[0].rid == 2);
	CHECK(memcmp(os.del[0].mac, s.del[0].mac, 6) == 0);

	/* An empty station request is valid. */
	memset(&s, 0, sizeof(s));
	n = capwap_station_req_encode(buf, sizeof(buf), 61, &s);
	CHECK(capwap_station_req_decode(buf, n, &c, &os) == CAPWAP_OK);

	n = capwap_station_resp_encode(buf, sizeof(buf), 60, 0);
	CHECK(capwap_station_resp_decode(buf, n, &c, &res) == CAPWAP_OK);
	CHECK(res == CAPWAP_RESULT_SUCCESS);
	CHECK(c.msg_type == CAPWAP_MSG_STATION_CFG_RESP);

	/* A response without a Result Code is malformed. */
	n = capwap_clear_config_req_encode(buf, sizeof(buf), 62);
	CHECK(capwap_station_resp_decode(buf, n, &c, &res) == CAPWAP_E_MSG);
}

/** @brief Main. */
int main(void)
{
	test_station_msgs();
	test_stage5_msgs();
	test_stage4_msgs();
	test_config();
	test_discovery_req();
	test_discovery_resp();
	test_join_req();
	test_join_resp();
	test_wrong_type();
	test_missing_mandatory();
	test_truncated();
	test_small_buffer();

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all message tests passed\n");
	return 0;
}
