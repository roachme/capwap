#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "conf.h"

#define LINE_MAX 2048

/** @brief Skip spaces. */
static const char *skip_spaces(const char *p)
{
	while (*p == ' ' || *p == '\t')
		p++;
	return p;
}

/** @brief Rtrim. */
static void rtrim(char *s)
{
	size_t n = strlen(s);

	while (n && (s[n - 1] == ' ' || s[n - 1] == '\t'))
		s[--n] = '\0';
}

/** @brief Conf parse. */
int conf_parse(struct capwap_conf *c, const char *path)
{
	FILE *f = fopen(path, "r");
	char line[LINE_MAX];
	unsigned lineno = 0;

	if (!f)
		return 1;
	while (fgets(line, sizeof(line), f)) {
		char *key, *eq, *val, *p;
		size_t klen, i;

		lineno++;
		if (strlen(line) == sizeof(line) - 1 &&
		    line[sizeof(line) - 2] != '\n') {
			fprintf(stderr, "%s:%u: line too long\n", path, lineno);
			fclose(f);
			return -1;
		}
		line[strcspn(line, "\r\n")] = '\0';
		key = (char *)skip_spaces(line);
		if (*key == '\0' || *key == '#')
			continue;
		eq = strchr(key, '=');
		if (!eq) {
			fprintf(stderr, "%s:%u: missing '='\n", path, lineno);
			fclose(f);
			return -1;
		}
		*eq = '\0';
		rtrim(key);
		if (*key == '\0') {
			fprintf(stderr, "%s:%u: empty key\n", path, lineno);
			fclose(f);
			return -1;
		}
		klen = strlen(key);
		if (klen > CAPWAP_CONF_KEY_MAX) {
			fprintf(stderr, "%s:%u: key too long\n", path, lineno);
			fclose(f);
			return -1;
		}
		for (p = key; *p; p++) {
			if (isalnum((unsigned char)*p) || *p == '_')
				continue;
			fprintf(stderr, "%s:%u: invalid key '%s'\n", path,
				lineno, key);
			fclose(f);
			return -1;
		}
		val = (char *)skip_spaces(eq + 1);
		rtrim(val);
		if (strlen(val) > CAPWAP_CONF_VAL_MAX) {
			fprintf(stderr, "%s:%u: value too long\n", path,
				lineno);
			fclose(f);
			return -1;
		}
		for (i = 0; i < c->n; i++) {
			if (strcmp(c->e[i].key, key) == 0) {
				fprintf(stderr, "%s:%u: duplicate key '%s'\n",
					path, lineno, key);
				fclose(f);
				return -1;
			}
		}
		if (c->n >= CAPWAP_CONF_MAX) {
			fprintf(stderr, "%s:%u: too many entries\n", path,
				lineno);
			fclose(f);
			return -1;
		}
		strcpy(c->e[c->n].key, key);
		strcpy(c->e[c->n].val, val);
		c->n++;
	}
	fclose(f);
	return 0;
}

/** @brief Conf get. */
const char *conf_get(const struct capwap_conf *c, const char *name)
{
	size_t i;

	for (i = 0; i < c->n; i++)
		if (strcmp(c->e[i].key, name) == 0)
			return c->e[i].val;
	return NULL;
}

/** @brief Conf env. */
const char *conf_env(const struct capwap_conf *c, const char *name)
{
	const char *v = conf_get(c, name);

	return v ? v : getenv(name);
}

/** @brief Conf uint. */
unsigned conf_uint(const struct capwap_conf *c, const char *name,
		   unsigned def)
{
	const char *v = conf_env(c, name);

	return v ? (unsigned)strtoul(v, NULL, 10) : def;
}