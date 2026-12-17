#!/usr/bin/env bash
set -e

echo "Menghapus interface monitor dan modul mac80211_hwsim..."
for i in 0 1 2; do
    MON_IF="mon${i}"
    sudo iw dev "${MON_IF}" del 2>/dev/null || true
done

sudo modprobe -r mac80211_hwsim 2>/dev/null || true
echo "Cleanup selesai."
