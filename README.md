# openwrt-wids-forensic-poc

Repo ini isinya mini PoC yang saya bikin buat seleksi Study Group FORESTY Lab 2026/2027 (Jalur Level 2 - Network Security & Digital Forensics).

Fokusnya untuk menguji prototipe deteksi serangan Wi-Fi 802.11 (Deauth Flood & Evil Twin) di sisi Access Point (OpenWrt) sekaligus otomatis nge-freeze buffer RAM jadi bukti `.pcap` ber-hash SHA-256 pas serangan terdeteksi.

- **Nama:** M. Hermanu Arsya Ramadhan
- **Prodi:** S1 Informatika, Telkom University

---

## Struktur Folder

- `agent/` - Kode Go (`ap_agent.go`) buat baca management frame 802.11, ngitung fitur per window 2 detik, klasifikasi ringan, sama nyimpen ring buffer di RAM 30 detik.
- `collector/` - Kode Go (`collector.go`) buat nerima alert dari tiap AP, nyocokin kalo minimal 2 AP deteksi serangan yang sama, nebak zona penyerang dari RSSI, terus verifikasi hash SHA-256 file `.pcap` yang masuk.
- `dataset/` - Skrip Python buat bikin dataset sintetis (`.csv` sama `.pcap` Radiotap) biar bisa langsung dites tanpa harus nyerang Wi-Fi beneran.
- `model/` - Skrip `train_decision_tree.py` buat ngelatih model Decision Tree ringan (`max_depth=4`) dan nyimpen rule-nya ke `dt_rules.json`.
- `scripts/` - Skrip bash (`setup_hwsim.sh` & `cleanup_hwsim.sh`) buat bikin interface Wi-Fi virtual pakai modul kernel `mac80211_hwsim` di Linux.

---

## Cara Jalanin

### 1. Training Model Decision Tree (Python)
Pastikan `scikit-learn` udah keinstal, terus jalanin:
```bash
cd model
python train_decision_tree.py