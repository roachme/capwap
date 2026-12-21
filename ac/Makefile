-include ../version.mk

CC=gcc
MAKE=make
BUILD_TYPE ?= debug
BUILD_DIR ?= $(CURDIR)/build
PROGRAM=acd
LIBCAPWAP=$(BUILD_DIR)/libcapwap.a
LIBCOMMON_OS=$(BUILD_DIR)/libcommon_os.a

DEPS=$(wildcard src/*.h common_os/*.h)
SRCS=$(wildcard src/*.c common_os/*.c)
OBJS=$(patsubst %.c, %.o, $(SRCS))
#LFLAGS=-lconfig
CFLAGS=-I ../libcapwap/src -I ../libcapwap/include/capwap -Wall -fbounds-check -Wpedantic -Wextra

%.o: %.c $(DEPS)
	$(CC) -c -o $@ $< $(CFLAGS) -DVERSION=\"$(VERSION)\" -DPWDFILE=\"$(PWDFILE)\"

$(PROGRAM): $(OBJS)
	echo $(OBJS)
	$(CC) -o $(BUILD_DIR)/$@ $^ $(LFLAGS) $(LIBCAPWAP) $(LIBCOMMON_OS)
