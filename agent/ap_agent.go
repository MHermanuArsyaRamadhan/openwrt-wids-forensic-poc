package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

type CapturedPacket struct {
	Timestamp   time.Time
	RawBytes    []byte
	FrameType   uint8
	Subtype     uint8
	SrcMAC      string
	BSSID       string
	SSID        string
	RSSIDBm     float64
	HasRadiotap bool
}

type WindowFeatures struct {
	DeauthCount   int
	DisassocCount int
	BeaconCount   int
	UniqueBSSID   int
	RSSIMean      float64
	RSSIStd       float64
	TargetBSSID   string
	AttackerMAC   string
	SSID          string
}

type DTRules struct {
	WindowSeconds        int `json:"window_seconds"`
	RollingBufferSeconds int `json:"rolling_buffer_seconds"`
	Thresholds           struct {
		DeauthFloodMinCount    int `json:"deauth_flood_min_count"`
		DisassocFloodMinCount  int `json:"disassoc_flood_min_count"`
		EvilTwinMinUniqueBSSID int `json:"evil_twin_min_unique_bssid"`
		EvilTwinMinBeaconRate  int `json:"evil_twin_min_beacon_rate"`
	} `json:"thresholds"`
}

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

type RollingBuffer struct {
	mu      sync.Mutex
	maxAge  time.Duration
	packets []CapturedPacket
}

func (rb *RollingBuffer) Add(pkt CapturedPacket) {
	var cutoff time.Time
	var kept []CapturedPacket
	var i int

	rb.mu.Lock()
	defer rb.mu.Unlock()

	rb.packets = append(rb.packets, pkt)
	cutoff = pkt.Timestamp.Add(-rb.maxAge)
	kept = make([]CapturedPacket, 0, len(rb.packets))
	for i = 0; i < len(rb.packets); i++ {
		if !rb.packets[i].Timestamp.Before(cutoff) {
			kept = append(kept, rb.packets[i])
		}
	}
	rb.packets = kept
}

func (rb *RollingBuffer) Snapshot() []CapturedPacket {
	var copySlice []CapturedPacket

	rb.mu.Lock()
	defer rb.mu.Unlock()

	copySlice = make([]CapturedPacket, len(rb.packets))
	copy(copySlice, rb.packets)
	return copySlice
}

func formatMAC(b []byte) string {
	if len(b) < 6 {
		return "00:00:00:00:00:00"
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func parseRadiotapAnd80211(raw []byte, ts time.Time, rssiOffset float64) (CapturedPacket, bool) {
	var pkt CapturedPacket
	var rtLen uint16
	var present uint32
	var extPresent uint32
	var offset int
	var rssiRaw int8
	var dot11 []byte
	var fc uint16
	var fType uint8
	var fSubtype uint8
	var iePos int
	var ieID uint8
	var ieLen int

	pkt.Timestamp = ts
	pkt.RawBytes = raw
	pkt.RSSIDBm = -60.0 + rssiOffset

	if len(raw) < 36 {
		return pkt, false
	}

	rtLen = binary.LittleEndian.Uint16(raw[2:4])
	if rtLen < 8 || int(rtLen)+24 > len(raw) {
		return pkt, false
	}

	pkt.HasRadiotap = true
	present = binary.LittleEndian.Uint32(raw[4:8])
	offset = 8
	extPresent = present
	for (extPresent&0x80000000) != 0 && offset+4 <= int(rtLen) {
		extPresent = binary.LittleEndian.Uint32(raw[offset : offset+4])
		offset = offset + 4
	}

	if (present & 0x00000020) != 0 {
		if (present & 0x00000001) != 0 {
			if offset%8 != 0 {
				offset = offset + (8 - (offset % 8))
			}
			offset = offset + 8
		}
		if (present & 0x00000002) != 0 {
			offset = offset + 1
		}
		if (present & 0x00000004) != 0 {
			offset = offset + 1
		}
		if (present & 0x00000008) != 0 {
			if offset%2 != 0 {
				offset = offset + 1
			}
			offset = offset + 4
		}
		if (present & 0x00000010) != 0 {
			if offset%2 != 0 {
				offset = offset + 1
			}
			offset = offset + 2
		}
		if offset < int(rtLen) {
			rssiRaw = int8(raw[offset])
			pkt.RSSIDBm = float64(rssiRaw) + rssiOffset
		}
	}

	dot11 = raw[rtLen:]
	fc = binary.LittleEndian.Uint16(dot11[0:2])
	fType = uint8((fc >> 2) & 0x03)
	fSubtype = uint8((fc >> 4) & 0x0F)

	if fType != 0 {
		return pkt, false
	}

	pkt.FrameType = fType
	pkt.Subtype = fSubtype
	pkt.SrcMAC = formatMAC(dot11[10:16])
	pkt.BSSID = formatMAC(dot11[16:22])

	if fSubtype == 8 && len(dot11) > 38 {
		iePos = 36
		for iePos+2 <= len(dot11) {
			ieID = dot11[iePos]
			ieLen = int(dot11[iePos+1])
			if iePos+2+ieLen > len(dot11) {
				break
			}
			if ieID == 0 && ieLen > 0 {
				pkt.SSID = string(dot11[iePos+2 : iePos+2+ieLen])
				break
			}
			iePos = iePos + 2 + ieLen
		}
	}

	return pkt, true
}

func extractWindowFeatures(pkts []CapturedPacket) WindowFeatures {
	var feat WindowFeatures
	var bssidSet map[string]bool
	var i int
	var p CapturedPacket
	var sumRSSI float64
	var diff float64
	var sqSum float64
	var lastSSID string

	bssidSet = make(map[string]bool)
	for i = 0; i < len(pkts); i++ {
		p = pkts[i]
		sumRSSI = sumRSSI + p.RSSIDBm
		if p.Subtype == 12 {
			feat.DeauthCount = feat.DeauthCount + 1
			feat.AttackerMAC = p.SrcMAC
			feat.TargetBSSID = p.BSSID
		} else if p.Subtype == 10 {
			feat.DisassocCount = feat.DisassocCount + 1
			feat.AttackerMAC = p.SrcMAC
			feat.TargetBSSID = p.BSSID
		} else if p.Subtype == 8 {
			feat.BeaconCount = feat.BeaconCount + 1
			if p.SSID != "" {
				lastSSID = p.SSID
			}
			bssidSet[p.BSSID] = true
			if len(bssidSet) > 1 {
				feat.TargetBSSID = p.BSSID
				feat.AttackerMAC = p.SrcMAC
			} else if feat.TargetBSSID == "" {
				feat.TargetBSSID = p.BSSID
			}
		}
	}

	feat.SSID = lastSSID
	feat.UniqueBSSID = len(bssidSet)
	if len(pkts) > 0 {
		feat.RSSIMean = sumRSSI / float64(len(pkts))
		for i = 0; i < len(pkts); i++ {
			diff = pkts[i].RSSIDBm - feat.RSSIMean
			sqSum = sqSum + (diff * diff)
		}
		feat.RSSIStd = math.Sqrt(sqSum / float64(len(pkts)))
	}

	if feat.AttackerMAC == "" {
		feat.AttackerMAC = feat.TargetBSSID
	}

	return feat
}

func classifyWindow(feat WindowFeatures, rules DTRules) string {
	if feat.DeauthCount >= rules.Thresholds.DeauthFloodMinCount || feat.DisassocCount >= rules.Thresholds.DisassocFloodMinCount {
		return "Deauth_Flood"
	}
	if feat.UniqueBSSID >= rules.Thresholds.EvilTwinMinUniqueBSSID && feat.BeaconCount >= rules.Thresholds.EvilTwinMinBeaconRate {
		return "Evil_Twin"
	}
	return "Normal"
}

func buildPcapBytes(pkts []CapturedPacket) []byte {
	var buf bytes.Buffer
	var globalHdr [24]byte
	var pktHdr [16]byte
	var i int
	var p CapturedPacket
	var sec uint32
	var usec uint32
	var plen uint32

	binary.LittleEndian.PutUint32(globalHdr[0:4], 0xA1B2C3D4)
	binary.LittleEndian.PutUint16(globalHdr[4:6], 2)
	binary.LittleEndian.PutUint16(globalHdr[6:8], 4)
	binary.LittleEndian.PutUint32(globalHdr[16:20], 65535)
	binary.LittleEndian.PutUint32(globalHdr[20:24], 127)
	buf.Write(globalHdr[:])

	for i = 0; i < len(pkts); i++ {
		p = pkts[i]
		sec = uint32(p.Timestamp.Unix())
		usec = uint32(p.Timestamp.Nanosecond() / 1000)
		plen = uint32(len(p.RawBytes))
		binary.LittleEndian.PutUint32(pktHdr[0:4], sec)
		binary.LittleEndian.PutUint32(pktHdr[4:8], usec)
		binary.LittleEndian.PutUint32(pktHdr[8:12], plen)
		binary.LittleEndian.PutUint32(pktHdr[12:16], plen)
		buf.Write(pktHdr[:])
		buf.Write(p.RawBytes)
	}

	return buf.Bytes()
}

func sendAlertToCollector(collectorURL string, alert SuspectedAlert) (CorrelationResponse, error) {
	var corr CorrelationResponse
	var payload []byte
	var err error
	var resp *http.Response
	var respBytes []byte

	payload, err = json.Marshal(alert)
	if err != nil {
		return corr, err
	}

	resp, err = http.Post(collectorURL+"/alert", "application/json", bytes.NewReader(payload))
	if err != nil {
		return corr, err
	}
	defer resp.Body.Close()

	respBytes, err = io.ReadAll(resp.Body)
	if err != nil {
		return corr, err
	}

	err = json.Unmarshal(respBytes, &corr)
	return corr, err
}

func uploadEvidenceToCollector(collectorURL string, sub EvidenceSubmission) error {
	var payload []byte
	var err error
	var resp *http.Response

	payload, err = json.Marshal(sub)
	if err != nil {
		return err
	}

	resp, err = http.Post(collectorURL+"/evidence", "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

func preserveAndSendEvidence(apID string, collectorURL string, localOutDir string, attackType string, feat WindowFeatures, corr CorrelationResponse, snap []CapturedPacket) {
	var pcapData []byte
	var sum [32]byte
	var shaHex string
	var tsUTC string
	var fileName string
	var localPath string
	var sub EvidenceSubmission
	var err error

	pcapData = buildPcapBytes(snap)
	sum = sha256.Sum256(pcapData)
	shaHex = hex.EncodeToString(sum[:])
	tsUTC = time.Now().UTC().Format(time.RFC3339)
	fileName = fmt.Sprintf("evidence_%s_%s_%d.pcap", apID, attackType, time.Now().UTC().Unix())

	if localOutDir != "" {
		err = os.MkdirAll(localOutDir, 0755)
		if err != nil {
			fmt.Printf("[%s] Gagal buat folder lokal %s: %v\n", apID, localOutDir, err)
		} else {
			localPath = filepath.Join(localOutDir, fileName)
			err = os.WriteFile(localPath, pcapData, 0644)
			if err != nil {
				fmt.Printf("[%s] Gagal simpan salinan lokal %s: %v\n", apID, localPath, err)
			}
		}
	}

	sub.APID = apID
	sub.AttackType = attackType
	sub.TargetBSSID = feat.TargetBSSID
	sub.AttackerMAC = feat.AttackerMAC
	sub.EstimatedZone = corr.EstimatedZone
	sub.TimestampUTC = tsUTC
	sub.PacketCount = len(snap)
	sub.SHA256Expected = shaHex
	sub.PcapFilename = fileName
	sub.PcapBase64 = base64.StdEncoding.EncodeToString(pcapData)
	sub.RSSIDBm = feat.RSSIMean

	fmt.Printf("[%s] FREEZE BUFFER -> %s (%d paket) | SHA-256: %s\n", apID, fileName, len(snap), shaHex)

	err = uploadEvidenceToCollector(collectorURL, sub)
	if err != nil {
		fmt.Printf("[%s] Gagal kirim bukti ke collector: %v\n", apID, err)
	} else {
		fmt.Printf("[%s] Bukti PCAP + SHA-256 terkirim ke collector (%s)\n", apID, corr.EstimatedZone)
	}
}

func readPcapStream(r io.Reader, apID string, rssiOffset float64, collectorURL string, localOutDir string, rules DTRules) {
	var globalHdr [24]byte
	var pktHdr [16]byte
	var err error
	var tsSec uint32
	var tsUsec uint32
	var inclLen uint32
	var raw []byte
	var ts time.Time
	var pkt CapturedPacket
	var ok bool
	var rb RollingBuffer
	var winStart time.Time
	var winPkts []CapturedPacket
	var feat WindowFeatures
	var label string
	var alert SuspectedAlert
	var corr CorrelationResponse
	var preservedTypes map[string]bool

	_, err = io.ReadFull(r, globalHdr[:])
	if err != nil {
		fmt.Printf("[%s] Gagal baca header PCAP: %v\n", apID, err)
		return
	}

	rb.maxAge = time.Duration(rules.RollingBufferSeconds) * time.Second
	preservedTypes = make(map[string]bool)

	for {
		_, err = io.ReadFull(r, pktHdr[:])
		if err != nil {
			break
		}
		tsSec = binary.LittleEndian.Uint32(pktHdr[0:4])
		tsUsec = binary.LittleEndian.Uint32(pktHdr[4:8])
		inclLen = binary.LittleEndian.Uint32(pktHdr[8:12])
		if inclLen > 65535 {
			break
		}
		raw = make([]byte, inclLen)
		_, err = io.ReadFull(r, raw)
		if err != nil {
			break
		}

		ts = time.Unix(int64(tsSec), int64(tsUsec)*1000).UTC()
		pkt, ok = parseRadiotapAnd80211(raw, ts, rssiOffset)
		if !ok {
			continue
		}

		rb.Add(pkt)
		if winStart.IsZero() {
			winStart = ts
		}

		if ts.Sub(winStart) >= time.Duration(rules.WindowSeconds)*time.Second {
			feat = extractWindowFeatures(winPkts)
			label = classifyWindow(feat, rules)
			fmt.Printf("[%s] Window %s | Deauth=%d Disassoc=%d Beacon=%d BSSID=%d RSSI=%.1f dBm -> Kelas: %s\n",
				apID, winStart.Format("15:04:05"), feat.DeauthCount, feat.DisassocCount, feat.BeaconCount, feat.UniqueBSSID, feat.RSSIMean, label)

			if label != "Normal" {
				alert.APID = apID
				alert.AttackType = label
				alert.TargetBSSID = feat.TargetBSSID
				alert.AttackerMAC = feat.AttackerMAC
				alert.SSID = feat.SSID
				alert.RSSIDBm = feat.RSSIMean
				alert.DeauthCount = feat.DeauthCount
				alert.DisassocCount = feat.DisassocCount
				alert.BeaconCount = feat.BeaconCount
				alert.UniqueBSSID = feat.UniqueBSSID
				alert.TimestampUTC = ts.Format(time.RFC3339)

				corr, err = sendAlertToCollector(collectorURL, alert)
				if err == nil && corr.Confirmed && !preservedTypes[label] {
					preservedTypes[label] = true
					preserveAndSendEvidence(apID, collectorURL, localOutDir, label, feat, corr, rb.Snapshot())
				}
			}

			winStart = ts
			winPkts = make([]CapturedPacket, 0)
		}
		winPkts = append(winPkts, pkt)
	}

	if len(winPkts) > 0 {
		feat = extractWindowFeatures(winPkts)
		label = classifyWindow(feat, rules)
		if label != "Normal" {
			alert.APID = apID
			alert.AttackType = label
			alert.TargetBSSID = feat.TargetBSSID
			alert.AttackerMAC = feat.AttackerMAC
			alert.SSID = feat.SSID
			alert.RSSIDBm = feat.RSSIMean
			alert.DeauthCount = feat.DeauthCount
			alert.DisassocCount = feat.DisassocCount
			alert.BeaconCount = feat.BeaconCount
			alert.UniqueBSSID = feat.UniqueBSSID
			alert.TimestampUTC = time.Now().UTC().Format(time.RFC3339)

			corr, err = sendAlertToCollector(collectorURL, alert)
			if err == nil && corr.Confirmed && !preservedTypes[label] {
				preservedTypes[label] = true
				preserveAndSendEvidence(apID, collectorURL, localOutDir, label, feat, corr, rb.Snapshot())
			}
		}
	}
}

func loadRules(path string) DTRules {
	var rules DTRules
	var data []byte
	var err error

	rules.WindowSeconds = 2
	rules.RollingBufferSeconds = 30
	rules.Thresholds.DeauthFloodMinCount = 17
	rules.Thresholds.DisassocFloodMinCount = 4
	rules.Thresholds.EvilTwinMinUniqueBSSID = 2
	rules.Thresholds.EvilTwinMinBeaconRate = 28

	data, err = os.ReadFile(path)
	if err != nil {
		fmt.Printf("File %s tidak ditemukan, pakai aturan default.\n", path)
		return rules
	}
	err = json.Unmarshal(data, &rules)
	if err != nil {
		fmt.Printf("Gagal parse %s, pakai aturan default: %v\n", path, err)
	}
	return rules
}

func main() {
	var apID string
	var mode string
	var iface string
	var pcapPath string
	var collectorURL string
	var rulesPath string
	var localOutDir string
	var rssiOffset float64
	var demoMultiAP bool
	var rules DTRules
	var f *os.File
	var err error
	var cmd *exec.Cmd
	var stdout io.ReadCloser
	var apNames []string
	var offsets []float64
	var i int

	flag.StringVar(&apID, "ap-id", "AP-1", "ID Access Point sensor")
	flag.StringVar(&mode, "mode", "pcap", "Mode: pcap atau live")
	flag.StringVar(&iface, "iface", "mon0", "Interface monitor untuk mode live")
	flag.StringVar(&pcapPath, "pcap", "../dataset/sample_multi_ap_capture.pcap", "Path file PCAP untuk mode pcap")
	flag.StringVar(&collectorURL, "collector", "http://127.0.0.1:8080", "URL Central Collector")
	flag.StringVar(&rulesPath, "rules", "../model/dt_rules.json", "Path file aturan Decision Tree")
	flag.StringVar(&localOutDir, "out-dir", "./ap_local_evidence", "Folder lokal salinan PCAP bukti")
	flag.Float64Var(&rssiOffset, "rssi-offset", 0.0, "Offset simulasi redaman RSSI (dBm)")
	flag.BoolVar(&demoMultiAP, "demo-multi-ap", false, "Simulasi 3 AP sekaligus (AP-1, AP-2, AP-3) pada mode pcap")
	flag.Parse()

	rules = loadRules(rulesPath)

	if mode == "live" {
		fmt.Printf("[%s] Mulai capture live di interface %s\n", apID, iface)
		cmd = exec.Command("tcpdump", "-i", iface, "-U", "-w", "-")
		stdout, err = cmd.StdoutPipe()
		if err != nil {
			fmt.Printf("Gagal membuka pipe tcpdump: %v\n", err)
			os.Exit(1)
		}
		err = cmd.Start()
		if err != nil {
			fmt.Printf("Gagal menjalankan tcpdump: %v\n", err)
			os.Exit(1)
		}
		readPcapStream(stdout, apID, rssiOffset, collectorURL, localOutDir, rules)
		err = cmd.Wait()
		if err != nil {
			fmt.Printf("Proses tcpdump berhenti dengan error: %v\n", err)
		}
		return
	}

	if demoMultiAP {
		apNames = []string{"AP-1", "AP-2", "AP-3"}
		offsets = []float64{2.0, -8.0, -16.0}
		for i = 0; i < len(apNames); i++ {
			f, err = os.Open(pcapPath)
			if err != nil {
				fmt.Printf("Gagal buka PCAP %s: %v\n", pcapPath, err)
				os.Exit(1)
			}
			readPcapStream(f, apNames[i], offsets[i], collectorURL, localOutDir, rules)
			f.Close()
		}
		return
	}

	f, err = os.Open(pcapPath)
	if err != nil {
		fmt.Printf("Gagal buka PCAP %s: %v\n", pcapPath, err)
		os.Exit(1)
	}
	defer f.Close()
	readPcapStream(f, apID, rssiOffset, collectorURL, localOutDir, rules)
}
