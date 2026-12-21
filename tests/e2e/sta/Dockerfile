# sta - CAPWAP data-path station simulator + AC-side echo peer.
# The station lives behind the WTP (tap-wtp); echod is the wired peer behind
# the AC (tap-ac) that echoes frames back so the station gets a round trip.
# Runs on the host/ shared network namespace so both share the TAP devices
# that acd/wtp created. Requires NET_ADMIN for TAP access.
FROM debian:trixie

RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 \
    && rm -rf /var/lib/apt/lists/*

# Built on the host by `make sta echod`.  NOTE: build context is the repo root.
COPY tests/e2e/sta/entrypoint.sh /entrypoint.sh
COPY tests/e2e/docker/tap-up.sh /tap-up.sh
COPY tests/e2e/docker/bridge-up.sh /bridge-up.sh
COPY build/sta /usr/sbin/sta
COPY build/echod /usr/sbin/echod
RUN chmod 0755 /tap-up.sh /bridge-up.sh /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]