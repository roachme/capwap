-include version.mk

export BUILD_DIR := $(CURDIR)/build

.PHONY: ac wtp sta echod all up down logs status clean-stack
all: ac wtp sta echod

test:
	$(MAKE) -C wtp

build: init ac wtp sta echod

init:
	mkdir -p build

libcapwap: init
	$(MAKE) -C libcapwap

common_os: init
	$(MAKE) -C common_os

ac: libcapwap common_os
	gcc common_os/pcap.c common_os/tap.c libcapwap/src/*.c ac/daemon/ac.c -o build/acd -I libcapwap/include/capwap -I libcapwap/src -lpcap

wtp: libcapwap common_os
	$(MAKE) -C wtp

sta: init
	gcc common_os/tap.c tests/e2e/sta/sta.c -o build/sta -I common_os

echod: init
	gcc common_os/tap.c tests/e2e/sta/echod.c -o build/echod -I common_os

# --- Stand driver (docker compose from the repo root) ----------------------
COMPOSE = docker compose -f tests/e2e/docker/compose.yml

## up: build images and start the whole ac + wtp + sta stand
up: build
	$(COMPOSE) up -d --build

## down: stop and remove the stand containers
down:
	$(COMPOSE) down

## status: show container states
status:
	$(COMPOSE) ps -a

## logs: tail logs; optionally target a component, e.g. make logs C=sta1
logs:
	$(COMPOSE) logs --tail=50 $(C)

## clean-stack: down, then remove leftover bridges/TAPs on the host netns
clean-stack:
	$(COMPOSE) down -v --remove-orphans
	@for d in $$(sed -n 's/^WTP[12]_\(BRIDGE\|TAP\|STA_TAP\)=//p' .env); do ip link del "$$d" 2>/dev/null || true; done
	@for d in brA brB tap-sta1 tap-wtp1 tap-sta2 tap-wtp2; do ip link del "$$d" 2>/dev/null || true; done
