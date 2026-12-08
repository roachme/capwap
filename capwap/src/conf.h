#ifndef CAPWAP_CONF_H
#define CAPWAP_CONF_H

#include <stddef.h>

/** Maximum number of key=value entries in one configuration file. */
#define CAPWAP_CONF_MAX		64
/** Maximum key length, not counting the trailing NUL. */
#define CAPWAP_CONF_KEY_MAX	63
/** Maximum value length, not counting the trailing NUL. */
#define CAPWAP_CONF_VAL_MAX	1023

/** One configuration entry. */
struct capwap_conf_entry {
	char key[CAPWAP_CONF_KEY_MAX + 1];
	char val[CAPWAP_CONF_VAL_MAX + 1];
};

/** Parsed configuration file: an ordered list of key=value entries. */
struct capwap_conf {
	struct capwap_conf_entry e[CAPWAP_CONF_MAX];
	size_t n;
};

/* Parses path into c. Each line is "key = value"; blank lines and lines whose
 * first non-space character is '#' are skipped. Returns 0 on success, 1 if
 * the file cannot be opened (no message printed), or -1 on a malformed line
 * (a "path:line: ..." message is printed). */
/** @brief Conf parse. */
int conf_parse(struct capwap_conf *c, const char *path);

/* Returns the value of name from the file store, or NULL if absent. */
/** @brief Conf get. */
const char *conf_get(const struct capwap_conf *c, const char *name);

/* Returns the value of name from the file store, else from the environment,
 * else NULL. */
/** @brief Conf env. */
const char *conf_env(const struct capwap_conf *c, const char *name);

/* File/env value of name parsed as an unsigned number, else def. */
/** @brief Conf uint. */
unsigned conf_uint(const struct capwap_conf *c, const char *name,
		   unsigned def);

#endif