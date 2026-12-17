package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type SuspectedAlert struct {
	APID          string  `json:"ap_id"`
	AttackType    string  `json:"attack_type"`
	TargetBSSID   string  `json:"target_bssid"`
	AttackerMAC   string  `json:"attacker_mac"`
	SSID          string  `json:"ssid"`
	RSSIDBm       float64 `json:"rssi_dbm"`
	DeauthCount   int     `json:"deauth_count"`
	DisassocCount int     `json:"disassoc_count"`
	BeaconCount   int     `json:"beacon_count"`
	UniqueBSSID   int     `json:"unique_bssid"`
	TimestampUTC  string  `json:"timestamp_utc"`
	ReceivedAt    time.Time
}

type CorrelationResponse struct {
	Confirmed       bool    `json:"confirmed"`
	CorrelatedAPs   int     `json:"correlated_aps"`
	EstimatedZone   string  `json:"estimated_zone"`
	StrongestAP     string  `json:"strongest_ap"`
	StrongestRSSI   float64 `json:"strongest_rssi"`
	CorrelationNote string  `json:"correlation_note"`
}

type EvidenceSubmission struct {
	APID           string  `json:"ap_id"`
	AttackType     string  `json:"attack_type"`
	TargetBSSID    string  `json:"target_bssid"`
	AttackerMAC    string  `json:"attacker_mac"`
	EstimatedZone  string  `json:"estimated_zone"`
	TimestampUTC   string  `json:"timestamp_utc"`
	PacketCount    int     `json:"packet_count"`
	SHA256Expected string  `json:"sha256_expected"`
	PcapFilename   string  `json:"pcap_filename"`
	PcapBase64     string  `json:"pcap_base64"`
	RSSIDBm        float64 `json:"rssi_dbm"`
}

type ForensicRecord struct {
	EvidenceID     string `json:"evidence_id"`
	APID           string `json:"ap_id"`
	AttackType     string `json:"attack_type"`
	TargetBSSID    string `json:"target_bssid"`
	AttackerMAC    string `json:"attacker_mac"`
	EstimatedZone  string `json:"estimated_zone"`
	TimestampUTC   string `json:"timestamp_utc"`
	PacketCount    int    `json:"packet_count"`
	SHA256Expected string `json:"sha256_expected"`
	SHA256Actual   string `json:"sha256_actual"`
	HashVerified   bool   `json:"hash_verified"`
	SavedPcapPath  string `json:"saved_pcap_path"`
}

var (
	stateMutex      sync.Mutex
	recentAlerts    []SuspectedAlert
	forensicRecords []ForensicRecord
	evidenceDir     string
)

func handleAlert(w http.ResponseWriter, r *http.Request) {
	var body []byte
	var err error
	var incoming SuspectedAlert
	var now time.Time
	var filtered []SuspectedAlert
	var seenAP map[string]float64
	var i int
	var a SuspectedAlert
	var strongestAP string
	var strongestRSSI float64
	var apName string
	var rssiVal float64
	var exists bool
	var resp CorrelationResponse

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err = io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	err = json.Unmarshal(body, &incoming)
	if err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	now = time.Now().UTC()
	incoming.ReceivedAt = now

	stateMutex.Lock()
	filtered = make([]SuspectedAlert, 0)
	for i = 0; i < len(recentAlerts); i++ {
		a = recentAlerts[i]
		if now.Sub(a.ReceivedAt) <= 10*time.Second {
			filtered = append(filtered, a)
		}
	}
	filtered = append(filtered, incoming)
	recentAlerts = filtered

	seenAP = make(map[string]float64)
	for i = 0; i < len(recentAlerts); i++ {
		a = recentAlerts[i]
		if a.AttackType == incoming.AttackType && (a.TargetBSSID == incoming.TargetBSSID || a.AttackerMAC == incoming.AttackerMAC) {
			rssiVal, exists = seenAP[a.APID]
			if !exists || a.RSSIDBm > rssiVal {
				seenAP[a.APID] = a.RSSIDBm
			}
		}
	}

	strongestAP = incoming.APID
	strongestRSSI = incoming.RSSIDBm
	for apName, rssiVal = range seenAP {
		if rssiVal > strongestRSSI {
			strongestRSSI = rssiVal
			strongestAP = apName
		}
	}
	stateMutex.Unlock()

	resp.CorrelatedAPs = len(seenAP)
	resp.StrongestAP = strongestAP
	resp.StrongestRSSI = strongestRSSI
	resp.EstimatedZone = fmt.Sprintf("Zona-%s (RSSI %.1f dBm)", strongestAP, strongestRSSI)

	if len(seenAP) >= 2 {
		resp.Confirmed = true
		resp.CorrelationNote = fmt.Sprintf("Terkonfirmasi oleh %d AP untuk %s", len(seenAP), incoming.AttackType)
		fmt.Printf("[CONFIRMED ALERT] %s | Target=%s | Attacker=%s | CorrelatedAPs=%d | EstimasiLokasi=%s\n",
			incoming.AttackType, incoming.TargetBSSID, incoming.AttackerMAC, len(seenAP), resp.EstimatedZone)
	} else {
		resp.Confirmed = false
		resp.CorrelationNote = "Menunggu konfirmasi minimal 2 AP"
		fmt.Printf("[SUSPECTED ALERT] AP=%s | %s | Target=%s | RSSI=%.1f dBm\n",
			incoming.APID, incoming.AttackType, incoming.TargetBSSID, incoming.RSSIDBm)
	}

	w.Header().Set("Content-Type", "application/json")
	err = json.NewEncoder(w).Encode(resp)
	if err != nil {
		fmt.Printf("Gagal tulis respons alert: %v\n", err)
	}
}

func handleEvidence(w http.ResponseWriter, r *http.Request) {
	var body []byte
	var err error
	var sub EvidenceSubmission
	var pcapBytes []byte
	var sum [32]byte
	var actualHash string
	var matched bool
	var outPath string
	var metaPath string
	var metaBytes []byte
	var rec ForensicRecord

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err = io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	err = json.Unmarshal(body, &sub)
	if err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	pcapBytes, err = base64.StdEncoding.DecodeString(sub.PcapBase64)
	if err != nil {
		http.Error(w, "invalid base64 pcap", http.StatusBadRequest)
		return
	}

	sum = sha256.Sum256(pcapBytes)
	actualHash = hex.EncodeToString(sum[:])
	matched = actualHash == sub.SHA256Expected

	outPath = filepath.Join(evidenceDir, filepath.Base(sub.PcapFilename))
	err = os.WriteFile(outPath, pcapBytes, 0644)
	if err != nil {
		http.Error(w, "failed saving pcap", http.StatusInternalServerError)
		return
	}

	rec.EvidenceID = fmt.Sprintf("EV-%d", time.Now().UTC().UnixNano())
	rec.APID = sub.APID
	rec.AttackType = sub.AttackType
	rec.TargetBSSID = sub.TargetBSSID
	rec.AttackerMAC = sub.AttackerMAC
	rec.EstimatedZone = sub.EstimatedZone
	rec.TimestampUTC = sub.TimestampUTC
	rec.PacketCount = sub.PacketCount
	rec.SHA256Expected = sub.SHA256Expected
	rec.SHA256Actual = actualHash
	rec.HashVerified = matched
	rec.SavedPcapPath = outPath

	metaPath = outPath + ".custody.json"
	metaBytes, err = json.MarshalIndent(rec, "", "  ")
	if err != nil {
		fmt.Printf("Gagal encode metadata %s: %v\n", metaPath, err)
	} else {
		err = os.WriteFile(metaPath, metaBytes, 0644)
		if err != nil {
			fmt.Printf("Gagal simpan metadata %s: %v\n", metaPath, err)
		}
	}

	stateMutex.Lock()
	forensicRecords = append(forensicRecords, rec)
	stateMutex.Unlock()

	fmt.Printf("[FORENSIC EVIDENCE] File=%s | Paket=%d | SHA256_Match=%v | Hash=%s\n",
		outPath, sub.PacketCount, matched, actualHash)

	w.Header().Set("Content-Type", "application/json")
	err = json.NewEncoder(w).Encode(rec)
	if err != nil {
		fmt.Printf("Gagal tulis respons evidence: %v\n", err)
	}
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	var summary map[string]interface{}
	var err error

	stateMutex.Lock()
	summary = make(map[string]interface{})
	summary["status"] = "active"
	summary["active_alert_buffer"] = len(recentAlerts)
	summary["preserved_evidence_count"] = len(forensicRecords)
	summary["forensic_records"] = forensicRecords
	stateMutex.Unlock()

	w.Header().Set("Content-Type", "application/json")
	err = json.NewEncoder(w).Encode(summary)
	if err != nil {
		fmt.Printf("Gagal tulis respons status: %v\n", err)
	}
}

func main() {
	var listenAddr string
	var outDir string
	var err error

	flag.StringVar(&listenAddr, "listen", ":8080", "Alamat listen HTTP Central Collector")
	flag.StringVar(&outDir, "evidence-dir", "./evidence_store", "Folder penyimpanan bukti PCAP dan metadata")
	flag.Parse()

	evidenceDir = outDir
	err = os.MkdirAll(evidenceDir, 0755)
	if err != nil {
		fmt.Printf("Gagal buat folder evidence: %v\n", err)
		os.Exit(1)
	}

	recentAlerts = make([]SuspectedAlert, 0)
	forensicRecords = make([]ForensicRecord, 0)

	http.HandleFunc("/alert", handleAlert)
	http.HandleFunc("/evidence", handleEvidence)
	http.HandleFunc("/status", handleStatus)

	fmt.Printf("Collector aktif di %s (folder bukti: %s)\n", listenAddr, evidenceDir)
	err = http.ListenAndServe(listenAddr, nil)
	if err != nil {
		fmt.Printf("Server berhenti: %v\n", err)
		os.Exit(1)
	}
}
