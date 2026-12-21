#!/bin/sh
# wtp entrypoint: ensure the WTP-side TAP exists/UP and is bridged to its
# station's TAP, then start the WTP daemon.
#
#   CW_WTP_TAP     this WTP's TAP  (default tap-wtp)
#   CW_WTP_BRIDGE  bridge it joins (default br0)
#   CW_WTP_STA_TAP station-side TAP on the same bridge (default tap-sta)
set -e
WTP_TAP="${CW_WTP_TAP:-tap-wtp}"
BRIDGE="${CW_WTP_BRIDGE:-br0}"
STA_TAP="${CW_WTP_STA_TAP:-tap-sta}"
/bridge-up.sh "$BRIDGE" "$WTP_TAP" "$STA_TAP"
exec /usr/sbin/wtp