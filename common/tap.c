#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/if_tun.h>

#include "tap.h"

int tap_open(const char *name, char *ifname_out, size_t ifname_len)
{
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        perror("tap: open /dev/net/tun");
        return -1;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));

    /* Persist=0 keeps the device torn down when the daemon exits. */
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    if (name)
        strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);

    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        perror("tap: TUNSETIFF");
        close(fd);
        return -1;
    }

    if (ifname_out && ifname_len > 0) {
        strncpy(ifname_out, ifr.ifr_name, ifname_len - 1);
        ifname_out[ifname_len - 1] = '\0';
    }

    /* Non-blocking so a single poll/select loop can service the tap and the
     * UDP sockets without blocking on a full read. */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        perror("tap: fcntl O_NONBLOCK");
        close(fd);
        return -1;
    }

    if (ifname_out)
        fprintf(stderr, "tap: opened %s\n", ifname_out);
    return fd;
}