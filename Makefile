CC ?= cc
AR ?= ar
CFLAGS += -std=c99 -Wall -Wextra -Werror -Icapwap/include -Icapwap/src -g

LIB := build/libcapwap.a
TESTS := build/test_wire build/test_msg build/test_frag build/test_data \
	 build/test_conf
DAEMONS := build/ac build/wtp
TOOLS := build/sta_test

LIB_OBJS := build/wire.o build/msg.o build/frag.o build/data.o build/conf.o
HDRS := $(wildcard capwap/include/capwap/*.h)

all: $(LIB) $(DAEMONS) $(TOOLS)

build:
	mkdir -p build

build/%.o: capwap/src/%.c capwap/src/bytes.h $(HDRS) | build
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(LIB_OBJS)
	$(AR) rcs $@ $^

build/ac: ac/ac.c capwap/src/daemon.h $(LIB) | build
	$(CC) $(CFLAGS) $< $(LIB) -o $@

build/wtp: wtp/wtp.c capwap/src/daemon.h $(LIB) | build
	$(CC) $(CFLAGS) $< $(LIB) -o $@

build/sta_test: sta/sta_test.c | build
	$(CC) $(CFLAGS) $< -o $@

build/test_%: capwap/tests/test_%.c $(LIB) | build
	$(CC) $(CFLAGS) -fsanitize=address,undefined $< $(LIB) -o $@

test: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done

clean:
	rm -rf build

re: clean all


.PHONY: all test clean