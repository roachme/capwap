#!/bin/sh
# acd entrypoint: start the CAPWAP Access Controller daemon.
#
# In the two-WTP chain the AC forwards frames directly between WTPs (inter-WTP
# steering), so no wired TAP is required. Set CW_AC_TAP to also bridge data to
# a wired-side TAP if desired.
set -e
exec /usr/sbin/acd