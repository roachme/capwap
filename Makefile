CC ?= cc
AR ?= ar
CFLAGS += -std=c99 -Wall -Wextra -Werror -Iinclude -Isrc -g

LIB := build/libcapwap.a
TESTS := build/test_wire build/test_msg

LIB_OBJS := build/wire.o build/msg.o

all: $(LIB)

build:
	mkdir -p build

build/%.o: src/%.c src/bytes.h | build
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(LIB_OBJS)
	$(AR) rcs $@ $^

build/test_%: tests/test_%.c $(LIB)
	$(CC) $(CFLAGS) -fsanitize=address,undefined $< $(LIB) -o $@

test: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done

clean:
	rm -rf build

.PHONY: all test clean
