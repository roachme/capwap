CC ?= cc
AR ?= ar
CFLAGS += -std=c99 -Wall -Wextra -Werror -Iinclude -Isrc -g

LIB := build/libcapwap.a
TESTS := build/test_wire build/test_msg build/test_frag build/test_data
DAEMONS := build/ac build/wtp
TOOLS := build/ue_test

LIB_OBJS := build/wire.o build/msg.o build/frag.o build/data.o

all: $(LIB) $(DAEMONS) $(TOOLS)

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

build/ue_test: tools/ue_test.c | build
	$(CC) $(CFLAGS) $< -o $@

build/test_%: tests/test_%.c $(LIB) | build
	$(CC) $(CFLAGS) -fsanitize=address,undefined $< $(LIB) -o $@

test: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done

clean:
	rm -rf build

re: clean all


.PHONY: all test clean
