#!/usr/bin/env bash
# End-to-end test: one WTP, two ACs, in Docker. Checks multi-AC discovery and
# selection, join and configuration, administrative commands, and failover to
# the second AC.
set -euo pipefail

cd "$(dirname "$0")/../docker"
COMPOSE=(docker compose -f compose.yml)

cleanup() {
	"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

logs_of() {
	"${COMPOSE[@]}" logs --no-color "$1" 2>/dev/null || true
}

has_log() {
	local out
	out=$(logs_of "$1")
	grep -qF -- "$2" <<<"$out"
}

count_log() {
	local out
	out=$(logs_of "$1")
	grep -cF -- "$2" <<<"$out" || true
}

wait_until() {
	local timeout=$1 i
	shift
	for ((i = 0; i < timeout; i++)); do
		if "$@"; then
			return 0
		fi
		sleep 1
	done
	return 1
}

expect() {
	local svc=$1 pat=$2 timeout=$3
	if wait_until "$timeout" has_log "$svc" "$pat"; then
		echo "PASS: $svc: $pat"
	else
		echo "FAIL: $svc never logged '$pat'" >&2
		"${COMPOSE[@]}" logs --no-color >&2 || true
		exit 1
	fi
}

fail() {
	echo "FAIL: $*" >&2
	"${COMPOSE[@]}" logs --no-color >&2 || true
	exit 1
}

echo "== building and starting stack"
"${COMPOSE[@]}" up -d --build

echo "== phase 1: discovery picks the least loaded AC, then initial sync"
expect sta1 "STA listener ready on UDP 9000" 15
expect sta2 "sent STA frame id=1 src=02:00:00:00:00:02 dst=02:00:00:00:00:01 bytes=60" 20
expect wtp "STA frame sent to AC: 60 bytes, dst 02:00:00:00:00:01" 20
expect ac "data frame from 'wtp-docker': 60 bytes, dst 02:00:00:00:00:01, ethertype 0x88b5" 20
expect ac "data frame reflected to 'wtp-docker'" 20
expect wtp "STA frame received from AC: 60 bytes, dst 02:00:00:00:00:01" 20
expect sta1 "received frame bytes=60 src=02:00:00:00:00:02 dst=02:00:00:00:00:01 ethertype=0x88b5" 20
expect wtp "discovery reply from 'ac-alt'" 40
expect wtp "discovery reply from 'ac-docker'" 40
expect wtp "selected AC 'ac-docker' (load 1/10)" 40
expect wtp "state DISCOVERY -> JOIN" 30
expect wtp "state JOIN -> CONFIGURE" 30
expect ac "configuration from WTP 'wtp-docker'" 10
expect wtp "AC set echo interval to 2 s" 10
expect wtp "state CONFIGURE -> RUN" 30
expect wtp "data keepalive acknowledged" 15
expect ac "data channel bound to 'wtp-docker'" 15
expect ac "sent station 02:00:00:00:00:20 to 'wtp-docker' on radio 1" 15
expect wtp "station 02:00:00:00:00:20 added on radio 1" 15
expect ac "station configuration result 0 from 'wtp-docker'" 15
expect ac "change state from 'wtp-docker': radio 1 enabled" 10
expect ac "WTP event from 'wtp-docker': reboot count 0" 10
expect ac "joined: WTP 'wtp-docker'" 10
expect ac "echo from WTP 'wtp-docker'" 15
expect ac "duplicate request" 15
expect ac "answered from cache" 15
if has_log ac-alt "joined: WTP"; then
	fail "the more loaded AC took the WTP"
fi
echo "PASS: the more loaded AC (ac-alt) did not take the WTP"

echo "== phase 2: administrative commands on the running WTP"
"${COMPOSE[@]}" kill -s USR1 ac >/dev/null
expect wtp "configuration update: echo interval 4 s" 15
expect wtp "test: dropped administrative response 8" 10
expect ac "retransmit administrative request" 10
expect ac "configuration update result 0 from 'wtp-docker'" 10

"${COMPOSE[@]}" kill -s USR2 ac >/dev/null
expect wtp "configuration cleared" 15
expect ac "clear configuration result 0 from 'wtp-docker'" 10

rejoins_before=$(count_log wtp "state CONFIGURE -> RUN")
"${COMPOSE[@]}" kill -s HUP ac >/dev/null
expect wtp "reset requested, image 'openwrt-2.0'" 15
expect ac "reset result 0 from 'wtp-docker'" 10
rejoined_after_reset() {
	[ "$(count_log wtp "state CONFIGURE -> RUN")" -gt "$rejoins_before" ]
}
if ! wait_until 40 rejoined_after_reset; then
	fail "WTP did not rejoin after reset"
fi
echo "PASS: wtp: rejoined after reset"
expect ac "WTP event from 'wtp-docker': reboot count 1" 15
echo "PASS: update, clear and reset all completed; WTP rebooted and rejoined"

echo "== phase 3: AC outage, failover to the second AC"
"${COMPOSE[@]}" stop ac >/dev/null
expect wtp "state RUN -> DISCOVERY" 40
expect wtp "selected AC 'ac-alt' (load 8/10)" 60
expect ac-alt "joined: WTP 'wtp-docker'" 30
expect ac-alt "data channel bound to 'wtp-docker'" 30
echo "PASS: wtp failed over to ac-alt, data channel rebound"

"${COMPOSE[@]}" start ac >/dev/null
expect ac "AC 'ac-docker' listening" 20
echo "PASS: ac restarted and is available again"

echo "ALL PASSED"
