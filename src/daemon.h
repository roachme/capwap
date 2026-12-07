#ifndef CAPWAP_DAEMON_H
#define CAPWAP_DAEMON_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/** @brief Hexval. */
static inline int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* Decodes a hex string into out. Returns the byte count, or -1 on error. */
/** @brief Parse hex. */
static inline int parse_hex(const char *s, uint8_t *out, size_t max)
{
	size_t i, n = strlen(s);

	if (n % 2 || n / 2 > max)
		return -1;
	for (i = 0; i < n; i += 2) {
		int hi = hexval(s[i]), lo = hexval(s[i + 1]);

		if (hi < 0 || lo < 0)
			return -1;
		out[i / 2] = (uint8_t)(hi << 4 | lo);
	}
	return (int)(n / 2);
}

/** @brief Now ms. */
static inline uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/** @brief Log init. */
static inline void log_init(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	setvbuf(stderr, NULL, _IOLBF, 0);
}

/** @brief Logf. */
static inline void logf_(const char *tag, const char *fmt, ...)
{
	va_list ap;
	struct timespec ts;
	struct tm tm;
	char timestamp[32];

	if (clock_gettime(CLOCK_REALTIME, &ts) == 0 &&
	    gmtime_r(&ts.tv_sec, &tm) != NULL) {
		strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%S", &tm);
		fprintf(stdout, "%s.%03ldZ [%s:%ld] ", timestamp,
			(long)(ts.tv_nsec / 1000000), tag, (long)getpid());
	} else {
		fprintf(stdout, "[unknown-time] [%s:%ld] ", tag, (long)getpid());
	}
	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fputc('\n', stdout);
}

#endif
