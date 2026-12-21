#!/usr/bin/env bash
set -e

IMAGE_NAME="openwrt-wifi-tools"
CONTAINER_NAME="openwrt-wifi"

echo "[1/3] Building Docker image: ${IMAGE_NAME}..."
docker build -t "${IMAGE_NAME}" .

# Optional: Load virtual Wi-Fi radios on the Linux host if you have no physical Wi-Fi card
# Uncomment the line below to create 2 virtual radios (phy0, phy1) on the host:
# sudo modprobe mac80211_hwsim radios=2

echo "[2/3] Removing any existing container named ${CONTAINER_NAME}..."
docker rm -f "${CONTAINER_NAME}" 2>/dev/null || true

echo "[3/3] Starting container with host networking and netlink privileges..."
# --network=host and --privileged (or --cap-add=NET_ADMIN) are required so `iw` and `iwinfo`
# can communicate with the Linux kernel's cfg80211/nl80211 subsystem.
docker run -it \
    --name "${CONTAINER_NAME}" \
    --network=host \
    --privileged \
    "${IMAGE_NAME}"
