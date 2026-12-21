-include ../../version.mk

CC=gcc
MAKE=make
BUILD_DIR ?= $(abspath $(CURDIR)/../..)/build
PROGRAM=acctl

# The CLI is standalone: it talks to the running daemon over a Unix-domain
# socket (an out-of-band management channel), so it links no CAPWAP libs.
SRCS=$(wildcard *.c)
OBJS=$(patsubst %.c, %.o, $(SRCS))
CFLAGS=-Wall -fbounds-check -Wpedantic -Wextra -DCW_AC_MGMT_SOCK_DEFAULT=\"/tmp/capwap-ac.sock\"
LFLAGS=

%.o: %.c
	$(CC) -c -o $@ $< $(CFLAGS)

$(PROGRAM): $(OBJS)
	$(CC) -o $(BUILD_DIR)/$@ $^ $(LFLAGS)

clean:
	rm -f $(OBJS) $(BUILD_DIR)/$(PROGRAM)