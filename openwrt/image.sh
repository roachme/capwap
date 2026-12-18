# Run on my laptop
sudo modprobe mac80211_hwsim radios=1

docker run -dit --name openwrt --cap-add=NET_ADMIN openwrt/rootfs:latest /sbin/init
