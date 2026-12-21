#!/bin/sh
# setup-wifi - configure and bring up the CAPWAP OpenWrt wireless access points.
#
# Runs inside the capwap/openwrt-wifi container (--network=host). It:
#   1. Installs /etc/config/wireless from the bundled UCI config (2 SSIDs on
#      a single mac80211 radio = the host's wireless NIC passed into the
#      container's shared kernel/physical device).
#   2. (Re)configures netifd so the AP/bridge is up.
#   3. Starts `wifi` (ucode), which drives hostapd to broadcast both SSIDs.
#   4. Prints iwinfo verification and the process state.
#
# NOTE: because the container shares the host network namespace (--network=host),
# starting this reclaims the host's Wi-Fi NIC and moves it into AP mode, which
# drops the host's own Wi-Fi client connection. That is intentional here.
set -e

WIRELESS_CONF="/etc/config/wireless"

echo "[wifi] installing wireless config (2 SSIDs)"
cp "${WIRELESS_CONF_ASSET:-/usr/share/openwrt-wifi/wireless.luci-config}" "$WIRELESS_CONF"
chmod 0644 "$WIRELESS_CONF"

echo "[wifi] configuring 'lan' bridge for client connectivity"
uci -q delete network.lan 2>/dev/null || true
uci set network.lan=interface
uci set network.lan.proto='static'
uci set network.lan.ipaddr='192.168.200.1'
uci set network.lan.netmask='255.255.255.0'
uci commit network

echo "[wifi] (re)starting wireless via ucode wifi script"
wifi up

echo "[wifi] wireless config summary"
uci show wireless

echo "[wifi] iwinfo verification (AP per SSID)"
iwinfo 2>/dev/null

echo "[wifi] netifd+hostapd processes"
ps 2>/dev/null | grep -E "hostapd|netifd" | grep -v grep

echo "[wifi] done. Connected devices later join the broadcast SSIDs."