#!/usr/bin/env bash
set -e

echo "Memuat modul mac80211_hwsim (5 radio virtual)..."
sudo modprobe -r mac80211_hwsim 2>/dev/null || true
sudo modprobe mac80211_hwsim radios=5
sleep 1

echo "Menyiapkan interface monitor mon0, mon1, mon2..."
for i in 0 1 2; do
    WLAN_IF="wlan${i}"
    MON_IF="mon${i}"
    sudo ip link set "${WLAN_IF}" down
    sudo iw dev "${WLAN_IF}" interface add "${MON_IF}" type monitor
    sudo ip link set "${MON_IF}" up
    echo "  ${MON_IF} aktif di ${WLAN_IF}"
done

echo "Interface sisa: wlan3 (klien normal) dan wlan4 (simulasi penyerang)."
echo "Setup selesai."
