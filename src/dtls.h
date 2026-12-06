#ifndef CAPWAP_DTLS_H
#define CAPWAP_DTLS_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>

#include "capwap/frag.h"
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_cookie.h>
#include <mbedtls/timing.h>

/* CAPWAP DTLS header: preamble type 1 followed by three reserved bytes. */
#define CAPWAP_DTLS_HDR_LEN	4
#define CAPWAP_DTLS_PREAMBLE	0x01

#define DTLS_IN_MAX	2048
#define DTLS_PSK_MAX	64

/* Process-wide TLS configuration, shared by every connection of one daemon. */
struct dtls_ctx {
	mbedtls_entropy_context entropy;
	mbedtls_ctr_drbg_context drbg;
	mbedtls_ssl_config client_conf;
	mbedtls_ssl_config server_conf;
	mbedtls_ssl_cookie_ctx cookie;
	uint8_t identity[64];
	size_t identity_len;
	uint8_t psk[DTLS_PSK_MAX];
	size_t psk_len;
};

/* One DTLS association. Input is pushed in by the caller one datagram at a
 * time, and output goes straight to the socket. */
struct dtls_conn {
	mbedtls_ssl_context ssl;
	mbedtls_timing_delay_context timer;
	struct dtls_ctx *ctx;
	int fd;
	int is_server;
	struct sockaddr_in peer;
	uint8_t in[DTLS_IN_MAX];
	size_t in_len;
};

/* Returns 0 on success, or a negative mbedTLS error. */
int dtls_ctx_init(struct dtls_ctx *c, const uint8_t *identity,
		  size_t identity_len, const uint8_t *psk, size_t psk_len);
void dtls_ctx_free(struct dtls_ctx *c);

/* Connected UDP socket fd. */
int dtls_conn_client(struct dtls_conn *d, struct dtls_ctx *c, int fd);

/* Unconnected socket fd, used for one peer. */
int dtls_conn_server(struct dtls_conn *d, struct dtls_ctx *c, int fd,
		     const struct sockaddr_in *peer);
void dtls_conn_free(struct dtls_conn *d);

/* Queues one received datagram. It is the CAPWAP datagram minus the four-byte
 * CAPWAP DTLS header. If a datagram is already queued, the new one is dropped
 * and DTLS retransmission recovers it. */
void dtls_conn_feed(struct dtls_conn *d, const uint8_t *rec, size_t n);

/* Returns 0 when the handshake is complete, 1 when it needs more input, or a
 * negative mbedTLS error. Must be called periodically while in progress so
 * that retransmissions fire. */
int dtls_conn_handshake(struct dtls_conn *d);

/* Sends one CAPWAP message, split into fragments of at most mtu bytes if it
 * does not fit. Each fragment is one DTLS record. Returns 0 or a negative
 * error. */
int dtls_conn_send_msg(struct dtls_conn *d, const uint8_t *dgram, size_t len,
		       uint16_t frag_id, size_t mtu);

/* Returns the number of bytes sent, or a negative error. */
int dtls_conn_write(struct dtls_conn *d, const uint8_t *buf, size_t n);

/* Returns the number of bytes read, 0 if nothing is queued, or a negative
 * error. */
int dtls_conn_read(struct dtls_conn *d, uint8_t *buf, size_t cap);

#endif
