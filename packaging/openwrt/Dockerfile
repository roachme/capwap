FROM openwrt/rootfs:latest

RUN mkdir -p /var/lock /var/run /var/run/hostapd /tmp /etc/config

RUN apk add --no-cache \
    iw \
    iwinfo \
    wifi-scripts \
    netifd \
    hostapd \
    wpa-supplicant \
    ucode-mod-nl80211 \
    ubus \
    ubusd \
    ubox

RUN if [ -f /usr/share/ucode/iwinfo.uc ]; then \
        sed -i "s/for (let k, v in interfaces)/for (let k, v in (interfaces ?? []))/g" /usr/share/ucode/iwinfo.uc && \
        sed -i "s/iface\.mode = iftypes\[iface\.iftype\]/if (!iface) continue; iface.mode = iftypes[iface.iftype]/g" /usr/share/ucode/iwinfo.uc; \
    fi

RUN printf "net.ipv6.conf.all.disable_ipv6=1\nnet.ipv6.conf.default.disable_ipv6=1\n" >> /etc/sysctl.conf

RUN cat << 'EOF' > /entrypoint.sh
#!/bin/sh

sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1 || true

cat << 'NETEOF' > /etc/config/network
config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config device
	option name 'br-lan'
	option type 'bridge'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.99.1'
	option netmask '255.255.255.0'
NETEOF

ubusd &
sleep 1
/bin/board_detect 2>/dev/null || true
netifd &
sleep 1
ubus call network reload
sleep 1

wifi config > /etc/config/wireless 2>/dev/null || true

idx=1
for radio in $(uci show wireless 2>/dev/null | grep "=wifi-device" | cut -d'.' -f2 | cut -d'=' -f1); do
    path=$(uci -q get wireless.${radio}.path)
    case "$path" in
        *mac80211_hwsim*)
            chan=$((idx * 5 + 1))
            ssid="OpenWrt-AP-${idx}"
            uci set wireless.${radio}.band='2g'
            uci set wireless.${radio}.channel="$chan"
            uci set wireless.${radio}.htmode='HT20'
            uci set wireless.${radio}.disabled='0'
            uci set wireless.default_${radio}.ssid="$ssid"
            uci set wireless.default_${radio}.encryption='none'
            uci set wireless.default_${radio}.disabled='0'

            # Resolve the wlanX interface name for this hwsim phy and start hostapd directly
            phy_name=$(basename /sys/devices/${path}/ieee80211/phy* 2>/dev/null)
            ifname=$(iw dev | awk -v phy="${phy_name#phy}" '$1=="phy#"phy {f=1} f && $1=="Interface" {print $2; exit}')
            if [ -n "$ifname" ]; then
                cat << HAPDEOF > /var/run/hostapd-${ifname}.conf
driver=nl80211
interface=${ifname}
ssid=${ssid}
hw_mode=g
channel=${chan}
ieee80211n=1
ctrl_interface=/var/run/hostapd
HAPDEOF
                hostapd -B /var/run/hostapd-${ifname}.conf
            fi
            idx=$((idx + 1))
            ;;
        *)
            uci delete wireless.${radio} 2>/dev/null || true
            uci delete wireless.default_${radio} 2>/dev/null || true
            ;;
    esac
done

uci commit wireless
sleep 1

exec "$@"
EOF

RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
CMD ["/bin/sh"]

