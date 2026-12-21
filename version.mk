# Single-source version definitions for C Makefiles
CAPWAP_ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
CAPWAP_VERSION := $(strip $(shell cat $(CAPWAP_ROOT)VERSION 2>/dev/null || echo 0.0.0))
CAPWAP_GIT_REV := $(strip $(shell git -C $(CAPWAP_ROOT) rev-parse --short HEAD 2>/dev/null || echo nogit))

CFLAGS += -DCAPWAP_VERSION=\"$(CAPWAP_VERSION)\" -DCAPWAP_GIT_REV=\"$(CAPWAP_GIT_REV)\"
