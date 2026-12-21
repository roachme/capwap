#!/bin/sh
# sta entrypoint: run a station on one leg of the two-WTP CAPWAP chain.
#
#   STA_ROLE=ping  (sta1): the pinger. Sends a marked frame to the peer station
#                          behind the other WTP and verifies its MAC-swapped
#                          pong returns through the AC.
#   STA_ROLE=pong  (sta2): the ponger. Continuously reflects incoming marked
#                          frames back with src/dst swapped, giving sta1 its
#                          round trip.
#
#   STA_WTP_TAP      this station's TAP (default tap-sta)
#   STA_WTP_BRIDGE   bridge joining it to its WTP (default br0)
#   STA_WTP_DAEMON   the WTP-side TAP on the same bridge (default tap-wtp)
#   STA_MAC          this station's MAC (default 02:00:00:00:00:11)
#   STA_PEER_MAC     the peer station's MAC (default 02:00:00:00:00:22)
set -e

ROLE="${STA_ROLE:-ping}"
STA_TAP="${STA_WTP_TAP:-tap-sta}"
BRIDGE="${STA_WTP_BRIDGE:-br0}"
DAEMON_TAP="${STA_WTP_DAEMON:-tap-wtp}"
MAC="${STA_MAC:-02:00:00:00:00:11}"
PEER_MAC="${STA_PEER_MAC:-02:00:00:00:00:22}"

PERIOD_MS="${STA_PING_PERIOD_MS:-1000}"
ATTEMPTS="${STA_ATTEMPTS:-5}"
RETRY_MS="${STA_RETRY_MS:-4000}"

# Ensure the bridge and TAPs exist (idempotent; usually set up by the WTP).
/bridge-up.sh "$BRIDGE" "$DAEMON_TAP" "$STA_TAP"

case "$ROLE" in
    pong)
        echo "[sta] pong role on '$STA_TAP' as $MAC"
        exec /usr/sbin/sta --wtp "$STA_TAP" --mac "$MAC" --pong
        ;;
    *)
        echo "[sta] ping role on '$STA_TAP' $MAC <-> $PEER_MAC every ${PERIOD_MS}ms"
        # One-shot path honors STA_PING=0; default pings forever.
        if [ "${STA_PING:-1}" = "1" ]; then
            sleep "${STA_PING_START_DELAY:-4}"
            exec /usr/sbin/sta --wtp "$STA_TAP" --mac "$MAC" --peer-mac "$PEER_MAC" \
                --ping --period-ms "$PERIOD_MS" --timeout-ms "${STA_TIMEOUT_MS:-6000}"
        fi
        i=1; RC=1
        while [ "$i" -le "$ATTEMPTS" ]; do
            echo "[sta] attempt $i/$ATTEMPTS"
            if /usr/sbin/sta --wtp "$STA_TAP" --mac "$MAC" --peer-mac "$PEER_MAC" \
                --count "${STA_COUNT:-1}" --timeout-ms "${STA_TIMEOUT_MS:-6000}"; then
                RC=0; break
            fi
            i=$((i + 1))
            [ "$i" -le "$ATTEMPTS" ] && sleep "$((RETRY_MS / 1000))"
        done
        [ "$RC" -eq 0 ] && echo "[sta] PASS" || echo "[sta] FAIL after $ATTEMPTS attempts"
        exit "$RC"
        ;;
esac