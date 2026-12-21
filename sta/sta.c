/* sta.c - CAPWAP data-path station simulator (WTP-side only).
 *
 * A wireless station that lives behind a WTP and reaches a peer station behind
 * another WTP "across" the CAPWAP data channel, via a single AC:
 *
 *   sta1 -> [tap-sta1|brA|tap-wtp1] -> wtp1 --tunnel--> ac --tunnel--> wtp2
 *         -> [tap-wtp2|brB|tap-sta2] -> sta2 -> (pongs back) -> ... -> sta1
 *
 * The station attaches to its own dedicated TAP (tap-staN) via TUNSETIFF, which
 * a Linux bridge links to its WTP's TAP, so sta and the daemon share the WTP
 * side without competing for the same TUNSETIFF fd. MAC addresses and role are
 * configurable so the same binary drives any station in the chain.
 *
 * Roles:
 *   --ping   (sta1): inject a marked frame to --peer-mac, then await a MAC-
 *                    swapped pong (--peer-mac -> --mac) returning down the
 *                    chain. Infinite loop, or one-shot with --count.
 *   --pong   (sta2): continuously reflect incoming marked frames back by
 *                    swapping src/dst MACs, so the pinger gets its round trip.
 *
 * Usage:
 *   sta --wtp IFACE --mac A:.. --peer-mac B:.. [--ping [--period-ms P]] [--count N] [--timeout-ms T]
 *   sta --wtp IFACE --mac A:.. --pong
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <poll.h>
#include <time.h>

#include <net/if.h>

#include "tap.h"

#define ETH_ALEN 6
#define MARKER_ETHERTYPE 0x88B5 /* distinctive EtherType to spot our frames */

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Parse "aa:bb:cc:dd:ee:ff" into a 6-byte MAC. Returns 0 on success. */
static int parse_mac(const char *s, uint8_t out[ETH_ALEN])
{
    for (int i = 0; i < ETH_ALEN; i++) {
        unsigned v;
        if (sscanf(s, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
        if (i < ETH_ALEN - 1 && s[2] == ':')
            s += 3;
        else if (i < ETH_ALEN - 1)
            return -1;
    }
    return 0;
}

static void fmt_mac(const uint8_t m[ETH_ALEN], char *out)
{
    sprintf(out, "%02x:%02x:%02x:%02x:%02x:%02x",
            m[0], m[1], m[2], m[3], m[4], m[5]);
}

/* Build a marked frame: dst(6) src(6) ethertype(2) marker(2=iter,dir) payload. */
static size_t build_frame(uint8_t *out, size_t cap, int iter, int dir,
                          const uint8_t dst[ETH_ALEN], const uint8_t src[ETH_ALEN],
                          const char *payload, size_t plen)
{
    (void)cap;
    memcpy(out, dst, ETH_ALEN);
    memcpy(out + ETH_ALEN, src, ETH_ALEN);
    out[12] = (uint8_t)(MARKER_ETHERTYPE >> 8);
    out[13] = (uint8_t)(MARKER_ETHERTYPE & 0xFF);
    out[14] = (uint8_t)iter;          /* iteration tag */
    out[15] = (uint8_t)dir;           /* 1 = outbound, 2 = pong/return */
    size_t off = 16;
    if (plen) {
        memcpy(out + off, payload, plen);
        off += plen;
    }
    return off;
}

static int frame_matches(const uint8_t *f, size_t len, int iter, int dir,
                         const uint8_t dst[ETH_ALEN], const uint8_t src[ETH_ALEN])
{
    if (len < 16)
        return 0;
    if (f[12] != (uint8_t)(MARKER_ETHERTYPE >> 8) ||
        f[13] != (uint8_t)(MARKER_ETHERTYPE & 0xFF))
        return 0;
    if (f[14] != (uint8_t)iter || f[15] != (uint8_t)dir)
        return 0;
    if (dst && memcmp(f, dst, ETH_ALEN) != 0)
        return 0;
    if (src && memcmp(f + 6, src, ETH_ALEN) != 0)
        return 0;
    return 1;
}

/* Wait up to timeout_ms for a pong frame (dst=our MAC, src=peer, iter,dir=2)
 * on `fd`, draining other frames. Returns 1 on match, 0 on timeout. */
static int await_pong(int fd, int iter, const uint8_t my_mac[ETH_ALEN],
                      const uint8_t peer_mac[ETH_ALEN], int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    int64_t deadline = now_ms() + timeout_ms;
    while (now_ms() < deadline) {
        int pr = poll(&pfd, 1, (int)(deadline - now_ms()));
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            return 0;
        }
        if (pr == 0)
            continue;
        uint8_t buf[2048];
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0)
            continue;
        if (frame_matches(buf, (size_t)n, iter, 2, my_mac, peer_mac))
            return 1;
        /* not ours, drop and keep waiting */
    }
    return 0;
}

/* sta1 ping role: inject dst=peer/src=me (iter, dir=1), await the pong
 * dst=me/src=peer (iter, dir=2). Returns 1 on success, 0 on timeout. */
static int do_round(int tap_fd, int iter,
                    const uint8_t my_mac[ETH_ALEN], const uint8_t peer_mac[ETH_ALEN],
                    int timeout_ms)
{
    const char payload[] = "sta-roundtrip";
    uint8_t frame[64];
    size_t flen = build_frame(frame, sizeof(frame), iter, 1,
                              peer_mac, my_mac, payload, strlen(payload));
    if (write(tap_fd, frame, flen) != (ssize_t)flen) {
        perror("sta: inject to WTP-side TAP");
        return 0;
    }
    if (!await_pong(tap_fd, iter, my_mac, peer_mac, timeout_ms)) {
        printf("sta: ROUND-TRIP FAIL (iter %d): pong did not return via WTP TAP\n", iter);
        return 0;
    }
    return 1;
}

/* sta2 pong role: continuously read marked outbound frames (dir=1) from the
 * peer, swap src/dst so they read as a reply from this station, mark dir=2,
 * and write them back down the chain. Loop forever. */
static int pong_loop(int tap_fd, const uint8_t my_mac[ETH_ALEN])
{
    struct pollfd pfd = { .fd = tap_fd, .events = POLLIN };
    uint8_t frame[2048];
    for (;;) {
        int pr = poll(&pfd, 1, 1000);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            perror("sta: poll");
            return 1;
        }
        if (pr == 0 || !(pfd.revents & POLLIN))
            continue;
        ssize_t n = read(tap_fd, frame, sizeof(frame));
        if (n < 16)
            continue;
        if (frame[12] != (uint8_t)(MARKER_ETHERTYPE >> 8) ||
            frame[13] != (uint8_t)(MARKER_ETHERTYPE & 0xFF))
            continue;                      /* not one of ours */
        if (frame[15] != 1)
            continue;                      /* only answer outbound frames */
        /* Route the reply back to the sender (dst=new src, src=this station). */
        uint8_t orig_src[ETH_ALEN];
        memcpy(orig_src, frame + 6, ETH_ALEN);   /* the pinger's MAC */
        memcpy(frame + 0, orig_src, ETH_ALEN);   /* dst = original sender */
        memcpy(frame + 6, my_mac, ETH_ALEN);     /* src = this station */
        frame[15] = 2;                            /* mark as pong/return */
        if (write(tap_fd, frame, (size_t)n) != n) {
            perror("sta: pong write to WTP-side TAP");
            continue;
        }
        printf("sta: ponged %zd bytes (iter %d)\n", n, frame[14]);
        fflush(stdout);
    }
}

static void usage(void)
{
    fprintf(stderr,
        "usage: sta --wtp IFACE --mac M --peer-mac P\n"
        "          [--ping [--period-ms MS]] [--count N] [--timeout-ms T]\n"
        "       sta --wtp IFACE --mac M --pong\n"
        "  M/P are colon-separated MACs, e.g. 02:00:00:00:00:11\n");
}

int main(int argc, char **argv)
{
    const char *wtp_if = NULL;
    const char *mac_s = NULL, *peer_mac_s = NULL;
    int ping_mode = 0, pong_mode = 0, count = 1, timeout_ms = 3000, period_ms = 1000;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--wtp") && i + 1 < argc) wtp_if = argv[++i];
        else if (!strcmp(argv[i], "--mac") && i + 1 < argc) mac_s = argv[++i];
        else if (!strcmp(argv[i], "--peer-mac") && i + 1 < argc) peer_mac_s = argv[++i];
        else if (!strcmp(argv[i], "--count") && i + 1 < argc) count = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--timeout-ms") && i + 1 < argc) timeout_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--ping")) ping_mode = 1;
        else if (!strcmp(argv[i], "--pong")) pong_mode = 1;
        else if (!strcmp(argv[i], "--period-ms") && i + 1 < argc) period_ms = atoi(argv[++i]);
        else { usage(); return 2; }
    }
    if (!wtp_if || !mac_s) { usage(); return 2; }

    uint8_t my_mac[ETH_ALEN], peer_mac[ETH_ALEN];
    if (parse_mac(mac_s, my_mac) != 0) { fprintf(stderr, "sta: bad --mac\n"); return 2; }

    char mybuf[24] = {0};
    fmt_mac(my_mac, mybuf);

    if (ping_mode && !peer_mac_s) { usage(); return 2; }
    if (pong_mode && ping_mode) { usage(); return 2; }

    char ifname[IFNAMSIZ];
    int tap_fd = tap_open(wtp_if, ifname, sizeof(ifname));
    if (tap_fd < 0) {
        fprintf(stderr, "sta: cannot open WTP-side TAP %s\n", wtp_if);
        return 1;
    }
    printf("sta: opened '%s' as %s\n", ifname, mybuf);

    if (pong_mode) {
        printf("sta: pong role on '%s' as %s (Ctrl-C to stop)\n", ifname, mybuf);
        fflush(stdout);
        int rc = pong_loop(tap_fd, my_mac);
        close(tap_fd);
        return rc;
    }

    if (parse_mac(peer_mac_s, peer_mac) != 0) {
        fprintf(stderr, "sta: bad --peer-mac\n");
        return 2;
    }
    char peerbuf[24] = {0};
    fmt_mac(peer_mac, peerbuf);

    if (ping_mode) {
        printf("sta: ping role on '%s' %s -> %s every %d ms (Ctrl-C to stop)\n",
               ifname, mybuf, peerbuf, period_ms);
        int64_t iter = 0;
        for (;;) {
            iter++;
            if (do_round(tap_fd, (int)iter, my_mac, peer_mac, timeout_ms))
                printf("sta: ping ok (iter %lld)\n", (long long)iter);
            else
                printf("sta: PING FAIL (iter %lld)\n", (long long)iter);
            fflush(stdout);
            if (period_ms > 0) {
                struct timespec ts = { .tv_sec = period_ms / 1000,
                                       .tv_nsec = (period_ms % 1000) * 1000000L };
                nanosleep(&ts, NULL);
            }
        }
    }

    printf("sta: WTP-side TAP '%s', %d round trips\n", ifname, count);
    int ok = 1;
    for (int it = 1; it <= count && ok; it++) {
        if (do_round(tap_fd, it, my_mac, peer_mac, timeout_ms))
            printf("sta: round ok (iter %d)\n", it);
        else { ok = 0; break; }
    }

    close(tap_fd);
    printf(ok ? "sta: RESULT PASS\n" : "sta: RESULT FAIL\n");
    return ok ? 0 : 1;
}