/* echod.c - AC-side wired echo peer for the CAPWAP data path.
 *
 * A tiny Ethernet "host" behind the AC's TAP: it reads any frame the AC
 * forwards to the wired side (tap-ac, uplink from a station) and immediately
 * writes the same frame back into tap-ac. The AC's downlink forwarding then
 * tunnels it back to the WTP, so a station on the WTP side gets a real round
 * trip across the data channel. Purely an echo: it never opens the WTP side
 * and never crafts frames of its own.
 *
 * The interface is accessed through TUNSETIFF on its own dedicated TAP
 * (tap-echo), which a Linux bridge links to the AC's TAP, so the echo host
 * shares the AC side without competing for the daemon's TUNSETIFF fd.
 *
 * Usage:
 *   echod --ac <iface>
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <poll.h>

#include <net/if.h>

#include "tap.h"

#define ECHO_MAX_FRAME 4096

int main(int argc, char **argv)
{
    const char *ac_if = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--ac") && i + 1 < argc) ac_if = argv[++i];
        else {
            fprintf(stderr, "usage: echod --ac IFACE\n");
            return 2;
        }
    }
    if (!ac_if) {
        fprintf(stderr, "echod: --ac interface is required\n");
        return 2;
    }

    char ifname[IFNAMSIZ];
    int tap_fd = tap_open(ac_if, ifname, sizeof(ifname));
    if (tap_fd < 0) {
        fprintf(stderr, "echod: cannot open AC-side TAP %s\n", ac_if);
        return 1;
    }

    printf("echod: echoing frames on '%s' (Ctrl-C to stop)\n", ac_if);
    fflush(stdout);

    struct pollfd pfd = { .fd = tap_fd, .events = POLLIN };
    for (;;) {
        int pr = poll(&pfd, 1, 1000);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            perror("echod: poll");
            break;
        }
        if (pr == 0 || !(pfd.revents & POLLIN))
            continue;

        uint8_t frame[ECHO_MAX_FRAME];
        ssize_t n = read(tap_fd, frame, sizeof(frame));
        if (n <= 0)
            continue;
        if (write(tap_fd, frame, (size_t)n) != n) {
            perror("echod: echo write");
            continue;
        }
        printf("echod: echoed %zd bytes\n", n);
        fflush(stdout);
    }
    return 0;
}