#ifndef COMMON_TAP_H
#define COMMON_TAP_H

#include <stdint.h>
#include <stddef.h>

/* Open a Linux TAP device so the daemon can inject/read raw Ethernet frames.
 * `name` is the requested interface name (or NULL to let the kernel choose).
 * Returns a non-negative fd on success, or -1 if TAP is unavailable (e.g. the
 * host lacks /dev/net/tun or CAP_NET_ADMIN). The fd is set non-blocking so it
 * can share the daemon's poll/select loop. On success `*ifname_out` is filled
 * with the actual interface name (must hold IFNAMSIZ bytes). */
int tap_open(const char *name, char *ifname_out, size_t ifname_len);

#endif /* COMMON_TAP_H */