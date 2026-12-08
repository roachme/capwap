#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "conf.h"

static int failures;

#define CHECK(cond)							\
	do {								\
		if (!(cond)) {						\
			fprintf(stderr, "%s:%d: FAILED: %s\n",		\
				__FILE__, __LINE__, #cond);		\
			failures++;					\
		}							\
	} while (0)

/* Writes content to a fresh temporary file and returns its path in out.
 * Caller must unlink() it. */
/** @brief Write file. */
static void write_file(char *out, size_t cap, const char *content)
{
	char tmpl[] = "/tmp/capwap-conf-XXXXXX";
	int fd = mkstemp(tmpl);
	ssize_t n;

	CHECK(fd >= 0);
	n = write(fd, content, strlen(content));
	CHECK(n == (ssize_t)strlen(content));
	close(fd);
	CHECK(strlen(tmpl) < cap);
	strcpy(out, tmpl);
}

/** @brief Test basic. */
static void test_basic(void)
{
	struct capwap_conf c;
	char path[64];
	int rc;

	write_file(path, sizeof(path),
		   "# comment\n"
		   "\n"
		   "   # indented comment\n"
		   "AC_NAME = ac\n"
		   "AC_PORT=5246\n"
		   "AC_MTU =  160  \n"
		   "AC_EMPTY =\n"
		   "WTP_AC = 172.28.0.10,172.28.0.11\r\n");
	memset(&c, 0, sizeof(c));
	rc = conf_parse(&c, path);
	CHECK(rc == 0);
	CHECK(c.n == 5);
	CHECK(strcmp(conf_get(&c, "AC_NAME"), "ac") == 0);
	CHECK(strcmp(conf_get(&c, "AC_PORT"), "5246") == 0);
	CHECK(strcmp(conf_get(&c, "AC_MTU"), "160") == 0);
	CHECK(strcmp(conf_get(&c, "AC_EMPTY"), "") == 0);
	CHECK(strcmp(conf_get(&c, "WTP_AC"),
		     "172.28.0.10,172.28.0.11") == 0);
	/* Untrimmed keys and unknown names. */
	CHECK(conf_get(&c, " AC_NAME") == NULL);
	CHECK(conf_get(&c, "NOPE") == NULL);
	unlink(path);
}

/** @brief Test missing file. */
static void test_missing_file(void)
{
	struct capwap_conf c;

	memset(&c, 0, sizeof(c));
	CHECK(conf_parse(&c, "/nonexistent/capwap.conf") == 1);
	CHECK(c.n == 0);
}

/** @brief Test malformed. */
static void test_malformed(void)
{
	struct capwap_conf c;
	char path[64];

	/* No '='. */
	write_file(path, sizeof(path), "AC_NAME ac\n");
	memset(&c, 0, sizeof(c));
	CHECK(conf_parse(&c, path) == -1);
	unlink(path);

	/* Empty key. */
	write_file(path, sizeof(path), " = ac\n");
	memset(&c, 0, sizeof(c));
	CHECK(conf_parse(&c, path) == -1);
	unlink(path);

	/* Invalid key characters. */
	write_file(path, sizeof(path), "AC-NAME = ac\n");
	memset(&c, 0, sizeof(c));
	CHECK(conf_parse(&c, path) == -1);
	unlink(path);

	/* Duplicate key. */
	write_file(path, sizeof(path), "AC_NAME = a\nAC_NAME = b\n");
	memset(&c, 0, sizeof(c));
	CHECK(conf_parse(&c, path) == -1);
	unlink(path);

	/* Key too long. */
	{
		char key[CAPWAP_CONF_KEY_MAX + 2], bad[96];

		memset(key, 'a', sizeof(key) - 1);
		key[sizeof(key) - 1] = '\0';
		snprintf(bad, sizeof(bad), "%s = v\n", key);
		write_file(path, sizeof(path), bad);
		memset(&c, 0, sizeof(c));
		CHECK(conf_parse(&c, path) == -1);
		unlink(path);
	}

	/* Value too long. */
	{
		char val[CAPWAP_CONF_VAL_MAX + 2], bad[1100];

		memset(val, 'b', sizeof(val) - 1);
		val[sizeof(val) - 1] = '\0';
		snprintf(bad, sizeof(bad), "K = %s\n", val);
		write_file(path, sizeof(path), bad);
		memset(&c, 0, sizeof(c));
		CHECK(conf_parse(&c, path) == -1);
		unlink(path);
	}

	/* Line too long. */
	{
		char bad[2100];

		memset(bad, 'c', sizeof(bad) - 2);
		bad[sizeof(bad) - 2] = '\n';
		bad[sizeof(bad) - 1] = '\0';
		write_file(path, sizeof(path), bad);
		memset(&c, 0, sizeof(c));
		CHECK(conf_parse(&c, path) == -1);
		unlink(path);
	}

	/* Too many entries. */
	{
		FILE *f;
		int i;

		write_file(path, sizeof(path), "");
		f = fopen(path, "w");
		CHECK(f != NULL);
		for (i = 0; i < CAPWAP_CONF_MAX + 1; i++)
			fprintf(f, "KEY%03d = %d\n", i, i);
		fclose(f);
		memset(&c, 0, sizeof(c));
		CHECK(conf_parse(&c, path) == -1);
		unlink(path);
	}
}

/** @brief Test env fallback. */
static void test_env_fallback(void)
{
	struct capwap_conf c;
	char path[64];
	const char *old;

	unsetenv("CAPWAP_TEST_CONF");
	write_file(path, sizeof(path), "CAPWAP_TEST_CONF = from-file\n");
	memset(&c, 0, sizeof(c));
	CHECK(conf_parse(&c, path) == 0);
	CHECK(strcmp(conf_env(&c, "CAPWAP_TEST_CONF"), "from-file") == 0);
	unlink(path);

	old = getenv("CAPWAP_TEST_CONF");
	setenv("CAPWAP_TEST_CONF", "from-env", 1);
	memset(&c, 0, sizeof(c));
	CHECK(strcmp(conf_env(&c, "CAPWAP_TEST_CONF"), "from-env") == 0);
	CHECK(conf_env(&c, "CAPWAP_TEST_MISSING") == NULL);
	CHECK(conf_get(&c, "CAPWAP_TEST_CONF") == NULL);
	if (old)
		setenv("CAPWAP_TEST_CONF", old, 1);
	else
		unsetenv("CAPWAP_TEST_CONF");
}

/** @brief Test uint. */
static void test_uint(void)
{
	struct capwap_conf c;
	char path[64];

	unsetenv("CAPWAP_TEST_UINT");
	write_file(path, sizeof(path),
		   "CAPWAP_TEST_UINT = 42\n"
		   "CAPWAP_TEST_ZERO = 0\n");
	memset(&c, 0, sizeof(c));
	CHECK(conf_parse(&c, path) == 0);
	CHECK(conf_uint(&c, "CAPWAP_TEST_UINT", 7) == 42);
	CHECK(conf_uint(&c, "CAPWAP_TEST_ZERO", 7) == 0);
	CHECK(conf_uint(&c, "CAPWAP_TEST_UINT2", 7) == 7);
	CHECK(conf_uint(&c, "CAPWAP_TEST_MISSING", 9) == 9);
	unlink(path);
}

/** @brief Main. */
int main(void)
{
	test_basic();
	test_missing_file();
	test_malformed();
	test_env_fallback();
	test_uint();

	if (failures) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("all configuration tests passed\n");
	return 0;
}