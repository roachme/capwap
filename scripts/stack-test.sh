#!/usr/bin/env bash
# End-to-end test: one WTP, two ACs, in Docker. Checks multi-AC discovery and
# selection, DTLS sync, administrative commands, failover to the second AC,
# the wrong-PSK and clear-text negative cases.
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
expect ue1 "UE listener ready on UDP 9000" 15
expect ue2 "sent UE frame id=1 src=02:00:00:00:00:02 dst=02:00:00:00:00:01 bytes=60" 20
expect wtp "UE frame sent to AC: 60 bytes, dst 02:00:00:00:00:01" 20
expect ac "data frame from 'wtp-docker': 60 bytes, dst 02:00:00:00:00:01, ethertype 0x88b5" 20
expect ac "data frame reflected to 'wtp-docker'" 20
expect wtp "UE frame received from AC: 60 bytes, dst 02:00:00:00:00:01" 20
expect ue1 "received frame bytes=60 src=02:00:00:00:00:02 dst=02:00:00:00:00:01 ethertype=0x88b5" 20
expect wtp "discovery reply from 'ac-alt'" 40
expect wtp "discovery reply from 'ac-docker'" 40
expect wtp "selected AC 'ac-docker' (load 1/10)" 40
expect wtp "state DISCOVERY -> DTLS" 30
expect wtp "DTLS session established" 30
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
expect ac "DTLS established with" 10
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

echo "== phase 4: wrong PSK must not join"
# A one-off WTP that timed out keeps running and holds the fixed address.
remove_one_offs() {
	docker ps -aq --filter "name=capwap-wtp-run-" | xargs -r docker rm -f >/dev/null
}
"${COMPOSE[@]}" stop wtp >/dev/null
remove_one_offs
# Only the first AC is offered, so the outcome does not depend on which AC
# answers discovery first.
bad_out=$(timeout 25 "${COMPOSE[@]}" run -T --rm --no-deps \
	-e WTP_AC=172.28.0.10 -e CAPWAP_PSK=ffffffffffffffffffffffffffffffff \
	wtp 2>&1 || true)
if grep -qF -- "-> RUN" <<<"$bad_out"; then
	echo "FAIL: WTP with wrong PSK reached RUN" >&2
	echo "$bad_out" >&2
	exit 1
fi
remove_one_offs
if ! grep -qF "DTLS handshake with" <<<"$(logs_of ac)"; then
	echo "FAIL: AC logged no DTLS failure for the wrong PSK" >&2
	echo "$bad_out" >&2
	exit 1
fi
echo "PASS: wrong PSK never reaches RUN, AC logged the DTLS failure"

echo "== phase 5: clear-text join must be rejected"
remove_one_offs
join_out=$("${COMPOSE[@]}" run -T --rm --no-deps wtp \
	/usr/local/bin/clear_join 172.28.0.10 2>/dev/null || true)
if ! grep -qF "no reply" <<<"$join_out"; then
	echo "FAIL: AC answered a clear-text join: $join_out" >&2
	exit 1
fi
if ! has_log ac "clear-text message type 3 from 172.28.0.20 rejected"; then
	fail "AC did not log the rejected clear-text join"
fi
echo "PASS: clear-text join rejected, no reply"

echo "ALL PASSED"
