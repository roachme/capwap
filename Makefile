CC ?= cc
AR ?= ar
CFLAGS += -std=c99 -Wall -Wextra -Werror -Iinclude -Isrc -g

LIB := build/libcapwap.a
TESTS := build/test_wire build/test_msg
DAEMONS := build/ac build/wtp

LIB_OBJS := build/wire.o build/msg.o

all: $(LIB) $(DAEMONS)

build:
	mkdir -p build

build/%.o: src/%.c src/bytes.h | build
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(LIB_OBJS)
	$(AR) rcs $@ $^

build/ac: src/ac.c src/daemon.h $(LIB) | build
	$(CC) $(CFLAGS) $< $(LIB) -o $@

build/wtp: src/wtp.c src/daemon.h $(LIB) | build
	$(CC) $(CFLAGS) $< $(LIB) -o $@

build/test_%: tests/test_%.c $(LIB) | build
	$(CC) $(CFLAGS) -fsanitize=address,undefined $< $(LIB) -o $@

test: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done

clean:
	rm -rf build

.PHONY: all test clean
