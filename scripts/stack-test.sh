#!/usr/bin/env bash
# End-to-end test: AC and WTP in Docker, checking that they sync, and that the
# WTP recovers after the AC restarts.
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

echo "== building and starting stack"
"${COMPOSE[@]}" up -d --build

echo "== phase 1: initial sync"
expect wtp "state DISCOVERY -> DTLS" 30
expect wtp "DTLS session established" 30
expect wtp "state JOIN -> CONFIGURE" 30
expect ac "configuration from WTP 'wtp-docker'" 10
expect wtp "AC set echo interval to 2 s" 10
expect wtp "state CONFIGURE -> RUN" 30
expect ac "change state from 'wtp-docker': radio 1 enabled" 10
expect ac "WTP event from 'wtp-docker': reboot count 0" 10
expect ac "DTLS established with" 10
expect ac "joined: WTP 'wtp-docker'" 10
expect ac "echo from WTP 'wtp-docker'" 15
expect ac "duplicate request" 15
expect ac "answered from cache" 15

echo "== phase 2: AC outage"
"${COMPOSE[@]}" stop ac >/dev/null
expect wtp "state RUN -> DISCOVERY" 40

echo "== phase 3: resync after AC restart"
before=$(count_log wtp "state CONFIGURE -> RUN")
rejoined() {
	[ "$(count_log wtp "state CONFIGURE -> RUN")" -gt "$before" ]
}
"${COMPOSE[@]}" start ac >/dev/null
if ! wait_until 40 rejoined; then
	echo "FAIL: WTP did not rejoin after AC restart" >&2
	"${COMPOSE[@]}" logs --no-color >&2 || true
	exit 1
fi
echo "PASS: wtp rejoined after AC restart"
expect ac "joined: WTP 'wtp-docker'" 10

echo "== phase 4: administrative commands on a running WTP"
"${COMPOSE[@]}" kill -s USR1 ac >/dev/null
expect wtp "configuration update: echo interval 4 s" 15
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
	echo "FAIL: WTP did not rejoin after reset" >&2
	"${COMPOSE[@]}" logs --no-color wtp >&2 || true
	exit 1
fi
echo "PASS: wtp: rejoined after reset"
expect ac "WTP event from 'wtp-docker': reboot count 1" 15
echo "PASS: update, clear and reset all completed; WTP rebooted and rejoined"

echo "== phase 5: wrong PSK must not join"
"${COMPOSE[@]}" stop wtp >/dev/null
bad_out=$(timeout 25 "${COMPOSE[@]}" run --rm --no-deps \
	-e CAPWAP_PSK=ffffffffffffffffffffffffffffffff wtp 2>&1 || true)
if grep -qF "-> RUN" <<<"$bad_out"; then
	echo "FAIL: WTP with wrong PSK reached RUN" >&2
	echo "$bad_out" >&2
	exit 1
fi
if ! grep -qF "DTLS handshake with" <<<"$(logs_of ac)"; then
	echo "FAIL: AC logged no DTLS failure for the wrong PSK" >&2
	exit 1
fi
echo "PASS: wrong PSK never reaches RUN, AC logged the DTLS failure"

echo "== phase 6: clear-text join must be rejected"
# A timed-out one-off WTP keeps running and would hold the fixed address.
docker ps -aq --filter "name=capwap-wtp-run-" | xargs -r docker rm -f >/dev/null
join_out=$("${COMPOSE[@]}" run -T --rm --no-deps wtp \
	/usr/local/bin/clear_join 172.28.0.10 2>/dev/null || true)
if ! grep -qF "no reply" <<<"$join_out"; then
	echo "FAIL: AC answered a clear-text join: $join_out" >&2
	exit 1
fi
if ! has_log ac "clear-text message type 3 from 172.28.0.20 rejected"; then
	echo "FAIL: AC did not log the rejected clear-text join" >&2
	"${COMPOSE[@]}" logs --no-color ac >&2 || true
	exit 1
fi
echo "PASS: clear-text join rejected, no reply"

echo "ALL PASSED"
