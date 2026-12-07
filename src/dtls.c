#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include "dtls.h"

/** @brief Psk callback. */
static int psk_callback(void *p, mbedtls_ssl_context *ssl,
			const unsigned char *name, size_t name_len)
{
	struct dtls_ctx *c = p;

	if (name_len != c->identity_len ||
	    memcmp(name, c->identity, name_len) != 0)
		return -1;
	/** @brief Mbedtls ssl set hs psk. */
	return mbedtls_ssl_set_hs_psk(ssl, c->psk, c->psk_len);
}

/** @brief Transport id. */
static void transport_id(const struct sockaddr_in *peer, uint8_t out[6])
{
	memcpy(out, &peer->sin_addr, 4);
	memcpy(out + 4, &peer->sin_port, 2);
}

/** @brief Bio send. */
static int bio_send(void *p, const unsigned char *buf, size_t len)
{
	struct dtls_conn *d = p;
	uint8_t hdr[CAPWAP_DTLS_HDR_LEN] = { CAPWAP_DTLS_PREAMBLE, 0, 0, 0 };
	struct iovec iov[2] = {
		{ hdr, sizeof(hdr) },
		{ (void *)buf, len },
	};
	struct msghdr m;

	memset(&m, 0, sizeof(m));
	m.msg_iov = iov;
	m.msg_iovlen = 2;
	if (d->is_server) {
		m.msg_name = &d->peer;
		m.msg_namelen = sizeof(d->peer);
	}
	if (sendmsg(d->fd, &m, 0) < 0) {
		/* A refused datagram means the peer is down for now, and the
		 * handshake timers will retry. Anything else is fatal. */
		if (errno == ECONNREFUSED || errno == EAGAIN)
			return MBEDTLS_ERR_SSL_WANT_WRITE;
		return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
	}
	return (int)len;
}

/** @brief Bio recv. */
static int bio_recv(void *p, unsigned char *buf, size_t len)
{
	struct dtls_conn *d = p;
	size_t n;

	if (d->in_len == 0)
		return MBEDTLS_ERR_SSL_WANT_READ;
	n = d->in_len < len ? d->in_len : len;
	memcpy(buf, d->in, n);
	d->in_len = 0;
	return (int)n;
}

/** @brief Conf common. */
static int conf_common(mbedtls_ssl_config *conf, int endpoint,
		       struct dtls_ctx *c)
{
	int r = mbedtls_ssl_config_defaults(conf, endpoint,
					    MBEDTLS_SSL_TRANSPORT_DATAGRAM,
					    MBEDTLS_SSL_PRESET_DEFAULT);

	if (r)
		return r;
	mbedtls_ssl_conf_min_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_2);
	mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_NONE);
	mbedtls_ssl_conf_rng(conf, mbedtls_ctr_drbg_random, &c->drbg);
	return 0;
}

/** @brief Dtls ctx init. */
int dtls_ctx_init(struct dtls_ctx *c, const uint8_t *identity,
		  size_t identity_len, const uint8_t *psk, size_t psk_len)
{
	static const char pers[] = "capwap";
	int r;

	if (identity_len > sizeof(c->identity) || psk_len > DTLS_PSK_MAX)
		return MBEDTLS_ERR_SSL_BAD_INPUT_DATA;

	memset(c, 0, sizeof(*c));
	memcpy(c->identity, identity, identity_len);
	c->identity_len = identity_len;
	memcpy(c->psk, psk, psk_len);
	c->psk_len = psk_len;

	mbedtls_entropy_init(&c->entropy);
	mbedtls_ctr_drbg_init(&c->drbg);
	mbedtls_ssl_config_init(&c->client_conf);
	mbedtls_ssl_config_init(&c->server_conf);
	mbedtls_ssl_cookie_init(&c->cookie);

	r = mbedtls_ctr_drbg_seed(&c->drbg, mbedtls_entropy_func, &c->entropy,
				  (const uint8_t *)pers, sizeof(pers) - 1);
	if (r)
		goto fail;
	r = mbedtls_ssl_cookie_setup(&c->cookie, mbedtls_ctr_drbg_random,
				     &c->drbg);
	if (r)
		goto fail;

	r = conf_common(&c->client_conf, MBEDTLS_SSL_IS_CLIENT, c);
	if (r)
		goto fail;
	r = mbedtls_ssl_conf_psk(&c->client_conf, c->psk, c->psk_len,
				 c->identity, c->identity_len);
	if (r)
		goto fail;

	r = conf_common(&c->server_conf, MBEDTLS_SSL_IS_SERVER, c);
	if (r)
		goto fail;
	mbedtls_ssl_conf_psk_cb(&c->server_conf, psk_callback, c);
	mbedtls_ssl_conf_dtls_cookies(&c->server_conf, mbedtls_ssl_cookie_write,
				      mbedtls_ssl_cookie_check, &c->cookie);
	return 0;

fail:
	dtls_ctx_free(c);
	return r;
}

/** @brief Dtls ctx free. */
void dtls_ctx_free(struct dtls_ctx *c)
{
	mbedtls_ssl_cookie_free(&c->cookie);
	mbedtls_ssl_config_free(&c->server_conf);
	mbedtls_ssl_config_free(&c->client_conf);
	mbedtls_ctr_drbg_free(&c->drbg);
	mbedtls_entropy_free(&c->entropy);
}

/** @brief Conn init. */
static int conn_init(struct dtls_conn *d, struct dtls_ctx *c, int fd,
		     int is_server, const struct sockaddr_in *peer)
{
	uint8_t id[6];
	int r;

	memset(d, 0, sizeof(*d));
	d->ctx = c;
	d->fd = fd;
	d->is_server = is_server;
	if (peer)
		d->peer = *peer;

	mbedtls_ssl_init(&d->ssl);
	r = mbedtls_ssl_setup(&d->ssl, is_server ? &c->server_conf
						 : &c->client_conf);
	if (r)
		return r;
	if (is_server) {
		transport_id(peer, id);
		r = mbedtls_ssl_set_client_transport_id(&d->ssl, id, sizeof(id));
		if (r)
			return r;
	}
	mbedtls_ssl_set_bio(&d->ssl, d, bio_send, bio_recv, NULL);
	mbedtls_ssl_set_timer_cb(&d->ssl, &d->timer, mbedtls_timing_set_delay,
				 mbedtls_timing_get_delay);
	return 0;
}

/** @brief Dtls conn client. */
int dtls_conn_client(struct dtls_conn *d, struct dtls_ctx *c, int fd)
{
	/** @brief Conn init. */
	return conn_init(d, c, fd, 0, NULL);
}

/** @brief Dtls conn server. */
int dtls_conn_server(struct dtls_conn *d, struct dtls_ctx *c, int fd,
		     const struct sockaddr_in *peer)
{
	/** @brief Conn init. */
	return conn_init(d, c, fd, 1, peer);
}

/** @brief Dtls conn free. */
void dtls_conn_free(struct dtls_conn *d)
{
	mbedtls_ssl_free(&d->ssl);
}

/** @brief Dtls conn feed. */
void dtls_conn_feed(struct dtls_conn *d, const uint8_t *rec, size_t n)
{
	if (d->in_len || n > sizeof(d->in))
		return;
	memcpy(d->in, rec, n);
	d->in_len = n;
}

/** @brief Dtls conn handshake. */
int dtls_conn_handshake(struct dtls_conn *d)
{
	uint8_t id[6];
	int r = mbedtls_ssl_handshake(&d->ssl);

	if (r == 0)
		return 0;
	if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE)
		return 1;
	if (d->is_server && (r == MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED ||
			     r == MBEDTLS_ERR_SSL_CLIENT_RECONNECT)) {
		/* The cookie exchange is in progress (HelloVerifyRequest sent),
		 * or the cookie check failed. Either way the context restarts and
		 * waits for the next ClientHello. */
		mbedtls_ssl_session_reset(&d->ssl);
		transport_id(&d->peer, id);
		mbedtls_ssl_set_client_transport_id(&d->ssl, id, sizeof(id));
		return 1;
	}
	return r;
}

/** @brief Dtls conn write. */
int dtls_conn_write(struct dtls_conn *d, const uint8_t *buf, size_t n)
{
	int r = mbedtls_ssl_write(&d->ssl, buf, n);

	if (r == MBEDTLS_ERR_SSL_WANT_WRITE)
		return 0;
	return r;
}

/** @brief Dtls conn read. */
int dtls_conn_read(struct dtls_conn *d, uint8_t *buf, size_t cap)
{
	int r = mbedtls_ssl_read(&d->ssl, buf, cap);

	if (r == MBEDTLS_ERR_SSL_WANT_READ)
		return 0;
	return r;
}

/** @brief Dtls conn send msg. */
int dtls_conn_send_msg(struct dtls_conn *d, const uint8_t *dgram, size_t len,
		       uint16_t frag_id, size_t mtu)
{
	uint8_t frag[CAPWAP_HDR_MAX + CAPWAP_MSG_MAX];
	size_t off = 0;

	for (;;) {
		int n = capwap_frag_next(dgram, len, &off, frag_id, mtu, frag,
					 sizeof(frag));
		int r;

		if (n < 0)
			return n;
		if (n == 0)
			return 0;
		r = dtls_conn_write(d, frag, (size_t)n);
		if (r < 0)
			return r;
	}
}
