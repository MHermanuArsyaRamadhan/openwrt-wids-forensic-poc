import csv
import os
import random
import struct
import time


def build_radiotap_80211_frame(frame_subtype, src_mac, bssid_mac, ssid, rssi_dbm):
    rssi_byte = struct.pack("b", max(-100, min(-10, int(rssi_dbm))))
    radiotap = struct.pack("<BBHI", 0, 0, 12, 0x00000020) + rssi_byte + b"\x00\x00\x00"

    fc = (frame_subtype << 4) | 0x00
    dst_mac = b"\xff\xff\xff\xff\xff\xff"
    header_80211 = struct.pack("<HH", fc, 0) + dst_mac + src_mac + bssid_mac + struct.pack("<H", 0)

    if frame_subtype == 8:
        ssid_bytes = ssid.encode("utf-8")
        fixed_params = struct.pack("<QHH", int(time.time() * 1e6), 100, 0x0411)
        ssid_ie = struct.pack("BB", 0, len(ssid_bytes)) + ssid_bytes
        body = fixed_params + ssid_ie
    else:
        body = struct.pack("<H", 7)

    return radiotap + header_80211 + body


def generate_pcap(pcap_path):
    random.seed(2026)
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)

    legit_bssid = b"\x02\x11\x22\x33\x44\x01"
    rogue_bssid = b"\x02\x99\x88\x77\x66\x55"
    attacker_mac = b"\x02\xaa\xbb\xcc\xdd\xee"
    ssid_name = "CAMPUS-LAB-NET"

    base_ts = 1797292800
    packets = []

    for sec in range(6):
        for b in range(10):
            ts_sec = base_ts + sec
            ts_usec = b * 100000
            raw = build_radiotap_80211_frame(8, legit_bssid, legit_bssid, ssid_name, random.randint(-62, -56))
            packets.append((ts_sec, ts_usec, raw))
        if sec == 3:
            raw = build_radiotap_80211_frame(12, legit_bssid, legit_bssid, ssid_name, -60)
            packets.append((base_ts + sec, 500000, raw))

    for sec in range(6, 12):
        for b in range(10):
            raw = build_radiotap_80211_frame(8, legit_bssid, legit_bssid, ssid_name, random.randint(-62, -56))
            packets.append((base_ts + sec, b * 100000, raw))
        for d in range(60):
            raw = build_radiotap_80211_frame(12, attacker_mac, legit_bssid, ssid_name, random.randint(-46, -40))
            packets.append((base_ts + sec, d * 15000, raw))

    for sec in range(12, 18):
        for b in range(10):
            raw_legit = build_radiotap_80211_frame(8, legit_bssid, legit_bssid, ssid_name, random.randint(-63, -58))
            packets.append((base_ts + sec, b * 90000, raw_legit))
            raw_rogue = build_radiotap_80211_frame(8, rogue_bssid, rogue_bssid, ssid_name, random.randint(-42, -37))
            packets.append((base_ts + sec, b * 90000 + 20000, raw_rogue))

    with open(pcap_path, "wb") as f:
        f.write(global_hdr)
        for ts_sec, ts_usec, raw in packets:
            pkt_hdr = struct.pack("<IIII", ts_sec, ts_usec, len(raw), len(raw))
            f.write(pkt_hdr + raw)

    print(f"PCAP dibuat: {pcap_path} ({len(packets)} frame)")


def generate_csv(csv_path, num_rows=360):
    random.seed(2026)
    aps = ["AP-1", "AP-2", "AP-3"]
    per_class = num_rows // 3
    labels = (["Normal"] * per_class) + (["Deauth_Flood"] * per_class) + (["Evil_Twin"] * per_class)
    random.shuffle(labels)

    rows = []
    for i, label in enumerate(labels):
        ap_id = random.choice(aps)
        if label == "Normal":
            deauth_count = random.choices([0, 1, 2, 4, 8], weights=[68, 20, 7, 3, 2])[0]
            disassoc_count = random.choices([0, 1, 2], weights=[85, 12, 3])[0]
            beacon_count = random.randint(18, 22)
            unique_bssid = 1
            rssi_mean = round(random.uniform(-72.0, -40.0), 2)
            rssi_std = round(random.uniform(0.8, 2.8), 2)
        elif label == "Deauth_Flood":
            deauth_count = random.randint(25, 160)
            disassoc_count = random.randint(5, 40)
            beacon_count = random.randint(16, 22)
            unique_bssid = 1
            rssi_mean = round(random.uniform(-68.0, -38.0), 2)
            rssi_std = round(random.uniform(2.5, 6.2), 2)
        else:
            deauth_count = random.randint(0, 6)
            disassoc_count = random.randint(0, 2)
            beacon_count = random.randint(34, 48)
            unique_bssid = 2
            rssi_mean = round(random.uniform(-65.0, -35.0), 2)
            rssi_std = round(random.uniform(4.5, 9.8), 2)

        rows.append([
            i + 1,
            ap_id,
            deauth_count,
            disassoc_count,
            beacon_count,
            unique_bssid,
            rssi_mean,
            rssi_std,
            label,
        ])

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "window_id",
            "ap_id",
            "deauth_count",
            "disassoc_count",
            "beacon_count",
            "unique_bssid_for_ssid",
            "rssi_mean_dbm",
            "rssi_std_dbm",
            "label",
        ])
        writer.writerows(rows)

    print(f"CSV dibuat: {csv_path} ({len(rows)} baris)")


if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.abspath(__file__))
    generate_csv(os.path.join(base_dir, "awid3_synthetic_windows.csv"))
    generate_pcap(os.path.join(base_dir, "sample_multi_ap_capture.pcap"))
