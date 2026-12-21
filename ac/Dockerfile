# acd - CAPWAP Access Controller daemon.
# Runs on the host/ shared network namespace so it shares TAP devices with
# wtp and sta. Requires NET_ADMIN + /dev/net/tun to bridge to a TAP.
FROM debian:trixie

RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

# Built on the host by `make ac`.  NOTE: build context is the repo root.
COPY ac/entrypoint.sh /entrypoint.sh
COPY docker/tap-up.sh /tap-up.sh
COPY docker/bridge-up.sh /bridge-up.sh
COPY build/acd /usr/sbin/acd
RUN chmod 0755 /tap-up.sh /bridge-up.sh /entrypoint.sh

# 5246 = control, 5247 = data
EXPOSE 5246/udp 5247/udp

ENTRYPOINT ["/entrypoint.sh"]