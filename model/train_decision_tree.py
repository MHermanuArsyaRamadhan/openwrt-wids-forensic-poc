import csv
import json
import math
import os
import time
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier, export_text


FEATURE_COLS = [
    "deauth_count",
    "disassoc_count",
    "beacon_count",
    "unique_bssid_for_ssid",
    "rssi_mean_dbm",
    "rssi_std_dbm",
]


def load_dataset(csv_path):
    X = []
    y = []
    with open(csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            features = [float(row[col]) for col in FEATURE_COLS]
            X.append(features)
            y.append(row["label"])
    return X, y


def derive_thresholds(clf, X_train, y_train):
    normal_rows = [row for row, lbl in zip(X_train, y_train) if lbl == "Normal"]
    deauth_rows = [row for row, lbl in zip(X_train, y_train) if lbl == "Deauth_Flood"]
    evil_rows = [row for row, lbl in zip(X_train, y_train) if lbl == "Evil_Twin"]

    deauth_thr = int((max(r[0] for r in normal_rows) + min(r[0] for r in deauth_rows)) // 2)
    disassoc_thr = int((max(r[1] for r in normal_rows) + min(r[1] for r in deauth_rows)) // 2)
    bssid_thr = int(max(r[3] for r in normal_rows)) + 1
    beacon_thr = int((max(r[2] for r in normal_rows) + min(r[2] for r in evil_rows)) // 2)

    tree = clf.tree_
    for node_id in range(tree.node_count):
        feat_idx = tree.feature[node_id]
        if feat_idx < 0:
            continue
        thr = int(math.ceil(tree.threshold[node_id]))
        feat_name = FEATURE_COLS[feat_idx]
        if feat_name == "deauth_count":
            deauth_thr = thr
        elif feat_name == "disassoc_count":
            disassoc_thr = thr
        elif feat_name == "unique_bssid_for_ssid":
            bssid_thr = thr
        elif feat_name == "beacon_count":
            beacon_thr = thr

    return {
        "deauth_flood_min_count": deauth_thr,
        "disassoc_flood_min_count": disassoc_thr,
        "evil_twin_min_unique_bssid": bssid_thr,
        "evil_twin_min_beacon_rate": beacon_thr,
    }


def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    csv_path = os.path.join(base_dir, "..", "dataset", "awid3_synthetic_windows.csv")
    X, y = load_dataset(csv_path)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, random_state=2026, stratify=y
    )

    clf = DecisionTreeClassifier(max_depth=4, random_state=2026)
    clf.fit(X_train, y_train)

    t0 = time.perf_counter()
    y_pred = clf.predict(X_test)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    per_sample_us = (elapsed_ms * 1000.0) / len(X_test)

    print("Hasil evaluasi Decision Tree (max_depth=4):")
    print(classification_report(y_test, y_pred, digits=4))

    labels = ["Normal", "Deauth_Flood", "Evil_Twin"]
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    tn = cm[0][0]
    fp = sum(cm[0]) - tn
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    print(f"FPR (Normal -> Attack): {fpr:.4f}")
    print(f"Rata-rata latensi: {per_sample_us:.2f} us/window\n")

    print("Aturan pohon :")
    print(export_text(clf, feature_names=FEATURE_COLS))

    thresholds = derive_thresholds(clf, X_train, y_train)

    rules_payload = {
        "model_type": "DecisionTreeClassifier",
        "max_depth": 4,
        "window_seconds": 2,
        "rolling_buffer_seconds": 30,
        "features": FEATURE_COLS,
        "thresholds": thresholds,
        "evaluation_summary": {
            "test_samples": len(X_test),
            "false_positive_rate": round(fpr, 4),
            "avg_inference_latency_us": round(per_sample_us, 2),
        },
    }

    out_json = os.path.join(base_dir, "dt_rules.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(rules_payload, f, indent=2)

    print(f"Rules disimpan ke {out_json}")


if __name__ == "__main__":
    main()
