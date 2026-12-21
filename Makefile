.PHONY: ac wtp sta echod all up down logs status clean-stack
all: ac wtp sta echod

build: init ac wtp sta echod

init:
	mkdir -p build

ac: init
	gcc common/*.c ac/daemon/*.c capwap/*.c -o build/acd -I capwap -lpcap

wtp: init
	gcc common/*.c wtp/*.c capwap/*.c -o build/wtp -I capwap -lpcap

sta: init
	gcc common/tap.c sta/sta.c -o build/sta -I common

echod: init
	gcc common/tap.c sta/echod.c -o build/echod -I common

# --- Stand driver (docker compose from the repo root) ----------------------
COMPOSE = docker compose -f compose.yml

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
