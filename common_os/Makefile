-include ../version.mk

CC=gcc
MAKE=make
BUILD_TYPE ?= debug
BUILD_DIR ?= $(CURDIR)/build
LIBRARY=libcommon_os.a
ARFLAGS ?= rcs

#DEPS=$(wildcard include/capwap)
SRCS=$(wildcard *.c)
OBJS=$(patsubst %.c, %.o, $(SRCS))
LFLAGS=-lconfig
CFLAGS=-I include/capwap -Wall -fbounds-check -Wpedantic -Wextra

%.o: %.c $(DEPS)
	$(CC) -c -o $@ $< $(CFLAGS)

$(LIBRARY): $(OBJS)
	$(AR) $(ARFLAGS) $(BUILD_DIR)/$@ $^
