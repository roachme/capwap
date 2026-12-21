/*
 * acctl - local CLI for the CAPWAP AC daemon.
 *
 * Connects to the AC's management Unix-domain socket (CW_AC_MGMT_SOCK, default
 * /tmp/capwap-ac.sock), asks for the current status, and prints the AC state,
 * the number of attached WTPs, and each WTP's live protocol state.
 *
 * Usage:
 *   acctl status [--json]      print current AC / WTP status
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>

#ifndef AC_MGMT_SOCK_DEFAULT
#define AC_MGMT_SOCK_DEFAULT "/tmp/capwap-ac.sock"
#endif

#define REQ_STATUS "STATUS\n"
#define RESP_MAX   8192

/* Try the daemon's management socket. If the primary ($CW_AC_MGMT_SOCK or the
 * default /tmp path) is unreachable, fall back to build/capwap-ac.sock, which
 * is where the compose stand (Dockerfile.ac + host bind-mount of ./build)
 * exposes the containerized daemon's socket to the host. Returns 0 and fills
 * `resp` on success, -1 if no candidate was reachable. */
static int mgmt_query(const char *req, char *resp, size_t resp_len)
{
    const char *candidates[3];
    int nc = 0;

    const char *env = getenv("CW_AC_MGMT_SOCK");
    if (env && *env)
        candidates[nc++] = env;
    candidates[nc++] = AC_MGMT_SOCK_DEFAULT;
    if (nc < 3)
        candidates[nc++] = "build/capwap-ac.sock";

    for (int ci = 0; ci < nc; ci++) {
        const char *path = candidates[ci];

        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            fprintf(stderr, "acctl: socket: %s\n", strerror(errno));
            return -1;
        }

        struct sockaddr_un sa;
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        strncpy(sa.sun_path, path, sizeof(sa.sun_path) - 1);

        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
            close(fd);
            continue; /* try next candidate */
        }

        if (write(fd, req, strlen(req)) < 0) {
            fprintf(stderr, "acctl: write: %s\n", strerror(errno));
            close(fd);
            return -1;
        }

        ssize_t n = read(fd, resp, resp_len - 1);
        close(fd);
        if (n < 0) {
            fprintf(stderr, "acctl: read: %s\n", strerror(errno));
            return -1;
        }
        if (n == 0) {
            fprintf(stderr, "acctl: AC closed the connection without a response\n");
            return -1;
        }
        resp[n] = '\0';
        return 0;
    }

    fprintf(stderr,
            "acctl: could not reach the AC management socket. Tried:\n");
    for (int ci = 0; ci < nc; ci++)
        fprintf(stderr, "  - %s\n", candidates[ci]);
    fprintf(stderr,
            "Is the AC daemon running? (host: ./build/acd; compose: make up)\n");
    return -1;
}

/* Fields of the text protocol returned by the daemon. */
typedef struct {
    const char *key;
    const char *value;
} kv_t;

/* Parse the daemon's line-oriented response. `WTP-DETAIL` values are stored as
 * raw "name|state|ip:port" strings; the caller splits them on '|'. */
static size_t parse_response(char *resp, kv_t *out, size_t out_n)
{
    size_t count = 0;
    char *line = resp;
    while (*line && count < out_n) {
        char *nl = strchr(line, '\n');
        char *end = nl ? nl : line + strlen(line);
        char *eq = memchr(line, '=', (size_t)(end - line));
        if (eq) {
            out[count].key   = line;
            out[count].value = eq + 1;
            *eq = '\0';
            if (nl)
                *nl = '\0'; /* end the value line */
            count++;
        }
        if (!nl)
            break;
        line = nl + 1;
    }
    return count;
}

static void print_status_text(const kv_t *rows, size_t n)
{
    const char *ac_name = "(unknown)";
    int max_wtps = 0, attached = 0;

    for (size_t i = 0; i < n; i++) {
        if (strcmp(rows[i].key, "AC-NAME") == 0)      ac_name  = rows[i].value;
        else if (strcmp(rows[i].key, "MAX-WTPS") == 0)    max_wtps = atoi(rows[i].value);
        else if (strcmp(rows[i].key, "ATTACHED-WTPS") == 0) attached = atoi(rows[i].value);
    }

    printf("AC:                 %s\n", ac_name);
    printf("Attached WTPs:      %d/%d\n", attached, max_wtps);
    printf("\n");
    printf("%-24s %-16s %s\n", "WTP NAME", "STATE", "ADDRESS");
    printf("%-24s %-16s %s\n", "--------", "-----", "-------");

    int shown = 0;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(rows[i].key, "WTP-DETAIL") != 0)
            continue;
        /* Split value: name|state|ip:port */
        const char *name = rows[i].value;
        const char *s1 = strchr(name, '|');
        const char *state, *addr;
        if (!s1) continue;
        state = s1 + 1;
        const char *s2 = strchr(state, '|');
        if (!s2) continue;
        addr = s2 + 1;

        char name_buf[64], state_buf[32];
        size_t nl = (size_t)(s1 - name);
        if (nl >= sizeof(name_buf)) nl = sizeof(name_buf) - 1;
        memcpy(name_buf, name, nl);
        name_buf[nl] = '\0';
        size_t sl = (size_t)(s2 - state);
        if (sl >= sizeof(state_buf)) sl = sizeof(state_buf) - 1;
        memcpy(state_buf, state, sl);
        state_buf[sl] = '\0';

        printf("%-24s %-16s %s\n", name_buf, state_buf, addr);
        shown++;
    }
    if (shown == 0)
        printf("(no WTP sessions attached)\n");
}

static void print_status_json(const kv_t *rows, size_t n)
{
    const char *ac_name = "(unknown)";
    int max_wtps = 0, attached = 0;

    for (size_t i = 0; i < n; i++) {
        if (strcmp(rows[i].key, "AC-NAME") == 0)      ac_name  = rows[i].value;
        else if (strcmp(rows[i].key, "MAX-WTPS") == 0)    max_wtps = atoi(rows[i].value);
        else if (strcmp(rows[i].key, "ATTACHED-WTPS") == 0) attached = atoi(rows[i].value);
    }

    printf("{\n");
    printf("  \"ac_name\": \"%s\",\n", ac_name);
    printf("  \"max_wtps\": %d,\n", max_wtps);
    printf("  \"attached_wtps\": %d,\n", attached);
    printf("  \"wtps\": [\n");
    int first = 1;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(rows[i].key, "WTP-DETAIL") != 0)
            continue;
        const char *name = rows[i].value;
        const char *s1 = strchr(name, '|');
        if (!s1) continue;
        const char *state = s1 + 1;
        const char *s2 = strchr(state, '|');
        if (!s2) continue;
        char name_buf[64], state_buf[32];
        size_t nl = (size_t)(s1 - name);
        if (nl >= sizeof(name_buf)) nl = sizeof(name_buf) - 1;
        memcpy(name_buf, name, nl); name_buf[nl] = '\0';
        size_t sl = (size_t)(s2 - state);
        if (sl >= sizeof(state_buf)) sl = sizeof(state_buf) - 1;
        memcpy(state_buf, state, sl); state_buf[sl] = '\0';

        printf("%s    { \"name\": \"%s\", \"state\": \"%s\", \"address\": \"%s\" }",
               first ? "" : ",\n", name_buf, state_buf, s2 + 1);
        first = 0;
    }
    printf("\n  ]\n");
    printf("}\n");
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s status [--json]\n"
            "       %s status --sock <path>\n"
            "\n"
            "Connect to the AC daemon's management socket and print its current\n"
            "state, the number of attached WTPs, and each WTP's state.\n"
            "\n"
            "Options:\n"
            "  --sock <path>   management socket path (default: $CW_AC_MGMT_SOCK\n"
            "                  or /tmp/capwap-ac.sock)\n"
            "  --json          machine-readable JSON output\n",
            prog, prog);
}

int main(int argc, char **argv)
{
    int want_json = 0;
    const char *sock = NULL;

    /* Global --sock can appear before the subcommand. */
    int i = 1;
    while (i < argc && argv[i][0] == '-' && strcmp(argv[i], "--") != 0) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--sock") == 0) {
            fprintf(stderr, "acctl: --sock requires a path\n");
            return 2;
        } else {
            break;
        }
    }

    if (i >= argc) {
        usage(argv[0]);
        return 2;
    }

    const char *cmd = argv[i++];
    if (strcmp(cmd, "status") != 0) {
        fprintf(stderr, "acctl: unknown command '%s'\n", cmd);
        usage(argv[0]);
        return 2;
    }
    for (; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0)
            want_json = 1;
        else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock = argv[i + 1];
            i++;
        } else {
            fprintf(stderr, "acctl: unknown option '%s'\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    if (sock)
        setenv("CW_AC_MGMT_SOCK", sock, 1);

    char resp[RESP_MAX];
    if (mgmt_query(REQ_STATUS, resp, sizeof(resp)) != 0)
        return 1;

    kv_t rows[128];
    size_t n = parse_response(resp, rows, sizeof(rows) / sizeof(rows[0]));

    if (want_json)
        print_status_json(rows, n);
    else
        print_status_text(rows, n);

    return 0;
}