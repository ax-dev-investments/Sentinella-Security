package network

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"sentinella/internal/models"
	"sentinella/internal/response"
)

type AlertCallback func(alert models.Alert)

type knownDeviceMeta struct {
	MAC        string    `json:"mac"`
	OwnerLabel string    `json:"owner_label"`
	Trusted    bool      `json:"trusted"`
	FirstSeen  time.Time `json:"first_seen"`
}

type Scanner struct {
	mu           sync.RWMutex
	devices      map[string]*models.NetworkDevice // keyed by MAC (or IP if MAC unavailable)
	known        map[string]knownDeviceMeta
	knownFile    string
	lastScan     time.Time
	scanning     bool
	onAlert      AlertCallback
	stopCh       chan struct{}
	baselineDone bool
}

var scanPorts = []struct {
	Port    int
	Service string
	Risky   bool
	Note    string
}{
	{21, "FTP", true, "Protocolo sin cifrado (FTP abierto)"},
	{22, "SSH", false, "Acceso remoto SSH"},
	{23, "Telnet", true, "ALTO RIESGO: Telnet sin cifrado expuesto"},
	{53, "DNS", false, "Servidor DNS (típico de Router)"},
	{80, "HTTP", false, "Interfaz Web"},
	{139, "NetBIOS", false, "Compartición de red Windows"},
	{443, "HTTPS", false, "Interfaz Web Segura"},
	{445, "SMB", true, "Carpetas compartidas Windows (SMB) expuestas en LAN"},
	{554, "RTSP", true, "Transmisión de Cámara IP (verificar contraseña)"},
	{1883, "MQTT", false, "Protocolo de domótica / IoT"},
	{3389, "RDP", true, "Escritorio Remoto Windows expuesto en LAN"},
	{5000, "UPnP/Web", false, "Servicio web o NAS/UPnP"},
	{5555, "ADB", true, "Depuración Android por WiFi (ADB) abierta"},
	{8008, "Chromecast", false, "Google Cast / Smart TV"},
	{8080, "HTTP-Alt", false, "Panel administrativo o servicio web"},
	{8443, "HTTPS-Alt", false, "Panel administrativo seguro"},
	{9100, "Printer", false, "Impresora de red"},
	{62078, "iOS-Sync", false, "Dispositivo Apple (iPhone/iPad)"},
}

var ouiVendors = map[string]string{
	"00:0C:29": "VMware",
	"00:50:56": "VMware",
	"00:15:5D": "Microsoft Hyper-V",
	"00:1A:11": "Google",
	"3C:5A:B4": "Google",
	"F4:F5:D8": "Google Nest/Cast",
	"54:60:09": "Google",
	"DC:A6:32": "Raspberry Pi",
	"B8:27:EB": "Raspberry Pi",
	"E4:5F:01": "Raspberry Pi",
	"24:0A:C4": "Espressif (IoT/ESP32)",
	"30:AE:A4": "Espressif (IoT/ESP32)",
	"84:CC:A8": "Espressif (IoT/Smart Home)",
	"A4:CF:12": "Espressif (IoT/Smart Home)",
	"C8:C9:A3": "Espressif (IoT)",
	"50:02:91": "Espressif (IoT)",
	"18:FE:34": "Espressif (IoT)",
	"00:17:88": "Philips Hue",
	"EC:B5:FA": "Philips Hue",
	"50:C7:BF": "TP-Link",
	"AC:84:C6": "TP-Link",
	"C0:25:E9": "TP-Link",
	"98:DA:C4": "TP-Link",
	"B0:BE:76": "TP-Link",
	"14:CC:20": "TP-Link",
	"00:1E:58": "D-Link",
	"28:10:7B": "D-Link",
	"C0:56:27": "Linksys",
	"00:14:BF": "Linksys",
	"A0:40:A0": "Netgear",
	"28:C6:8E": "Netgear",
	"04:D9:F5": "ASUS",
	"2C:FD:A1": "ASUS",
	"1C:87:2C": "ASUS",
	"78:8A:20": "Ubiquiti",
	"FC:EC:DA": "Ubiquiti",
	"24:5A:4C": "Ubiquiti",
	"00:1B:63": "Apple",
	"3C:15:C2": "Apple",
	"A4:83:E7": "Apple",
	"F0:18:98": "Apple",
	"AC:BC:32": "Apple",
	"D0:81:7A": "Apple",
	"28:CF:E9": "Apple",
	"88:66:A5": "Apple",
	"00:16:32": "Samsung",
	"34:23:BA": "Samsung",
	"5C:3C:27": "Samsung",
	"8C:77:12": "Samsung",
	"CC:07:AB": "Samsung",
	"BC:72:B1": "Samsung",
	"F4:7B:5E": "Samsung",
	"28:6C:07": "Xiaomi",
	"64:B4:73": "Xiaomi",
	"78:11:DC": "Xiaomi",
	"F8:A4:5F": "Xiaomi",
	"50:64:2B": "Xiaomi",
	"7C:1C:68": "Xiaomi",
	"00:E0:FC": "Huawei / Honor",
	"28:31:52": "Huawei / Honor",
	"48:46:FB": "Huawei / Honor",
	"70:8C:B6": "Huawei / Honor",
	"88:E3:AB": "Huawei / Honor",
	"C4:07:2F": "Honor",
	"40:B0:76": "Amazon (Echo/FireTV)",
	"74:C2:46": "Amazon (Echo/FireTV)",
	"F0:F0:A4": "Amazon (Echo/FireTV)",
	"B4:7C:9C": "Amazon",
	"AC:63:BE": "Amazon",
	"B0:A7:37": "Roku",
	"D8:31:34": "Roku",
	"00:E0:4C": "Realtek",
	"00:1B:21": "Intel",
	"3C:97:0E": "Intel",
	"A4:4C:C8": "Dell",
	"3C:D9:2B": "HP",
	"00:17:A4": "HP",
	"00:21:CC": "Lenovo",
	"00:1D:BA": "Sony",
	"AC:9B:0A": "Sony",
	"A8:23:FE": "LG Electronics",
	"00:1C:62": "LG Electronics",
	"44:19:B6": "Hikvision (Cámara IP)",
	"C0:56:E3": "Hikvision (Cámara IP)",
	"3C:EF:8C": "Dahua (Cámara IP)",
	"A0:BD:1D": "Dahua (Cámara IP)",
	"00:26:5A": "D-Link",
	"74:DA:38": "Edimax",
	"B8:AE:ED": "Elitegroup / PC",
}

func NewScanner(dataDir string, onAlert AlertCallback) *Scanner {
	s := &Scanner{
		devices:   make(map[string]*models.NetworkDevice),
		known:     make(map[string]knownDeviceMeta),
		knownFile: filepath.Join(dataDir, "known_devices.json"),
		onAlert:   onAlert,
		stopCh:    make(chan struct{}),
	}
	s.loadKnown()
	return s
}

func (s *Scanner) Start(intervalMinutes int) {
	if intervalMinutes < 1 {
		intervalMinutes = 5
	}
	// Initial scan in background
	go func() {
		s.ScanNow()
		s.mu.Lock()
		s.baselineDone = true
		s.mu.Unlock()

		ticker := time.NewTicker(time.Duration(intervalMinutes) * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.ScanNow()
			case <-s.stopCh:
				return
			}
		}
	}()
}

func (s *Scanner) Stop() {
	close(s.stopCh)
}

func (s *Scanner) LastScan() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastScan
}

func (s *Scanner) IsScanning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.scanning
}

func (s *Scanner) GetDevices() []models.NetworkDevice {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.NetworkDevice, 0, len(s.devices))
	for _, d := range s.devices {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		if out[i].IsGateway != out[j].IsGateway {
			return out[i].IsGateway
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func (s *Scanner) UpdateDeviceMeta(mac, ownerLabel string, trusted bool) error {
	mac = strings.ToUpper(strings.TrimSpace(mac))
	if mac == "" {
		return fmt.Errorf("MAC vacía")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	meta := s.known[mac]
	meta.MAC = mac
	meta.OwnerLabel = strings.TrimSpace(ownerLabel)
	meta.Trusted = trusted
	if meta.FirstSeen.IsZero() {
		meta.FirstSeen = time.Now()
	}
	s.known[mac] = meta

	if dev, ok := s.devices[mac]; ok {
		dev.OwnerLabel = meta.OwnerLabel
		dev.Trusted = meta.Trusted
	}
	return s.saveKnownLocked()
}

// ScanNow performs a fast concurrent LAN & IoT discovery + security port check.
func (s *Scanner) ScanNow() []models.NetworkDevice {
	s.mu.Lock()
	if s.scanning {
		s.mu.Unlock()
		return s.GetDevices()
	}
	s.scanning = true
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.scanning = false
		s.lastScan = time.Now()
		s.mu.Unlock()
	}()

	localIP, localMAC, subnetPrefix := detectPrimarySubnet()
	if subnetPrefix != "" {
		// Fast parallel sweep to wake up ARP entries across the /24 subnet
		sweepSubnet(subnetPrefix)
	}

	arpEntries := readARPTable()

	// Ensure localhost is always present
	if localIP != "" {
		if _, ok := arpEntries[localIP]; !ok && localMAC != "" {
			arpEntries[localIP] = localMAC
		}
	}

	// Mark existing devices offline until confirmed
	s.mu.Lock()
	for _, d := range s.devices {
		d.Online = false
	}
	s.mu.Unlock()

	var wg sync.WaitGroup
	sem := make(chan struct{}, 24) // limit concurrent port scans

	for ip, mac := range arpEntries {
		if !isPrivateIPv4(ip) {
			continue
		}
		// Skip broadcast/multicast MACs
		if strings.HasPrefix(mac, "FF:FF:FF") || strings.HasPrefix(mac, "01:00:5E") || strings.HasPrefix(mac, "33:33:") {
			continue
		}

		wg.Add(1)
		go func(ip, mac string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			hostname := lookupHostname(ip)
			openPorts, latency := scanDevicePorts(ip)
			vendor := lookupVendor(mac)
			isGateway := strings.HasSuffix(ip, ".1") || strings.HasSuffix(ip, ".254")
			isLocal := ip == localIP
			devType := classifyDevice(vendor, hostname, openPorts, isGateway, isLocal)
			riskLevel, riskNotes := evaluateDeviceRisk(openPorts, isLocal)

			now := time.Now()

			s.mu.Lock()
			meta, wasKnown := s.known[mac]
			isNewUnknown := !wasKnown && s.baselineDone && !isLocal

			if !wasKnown {
				meta = knownDeviceMeta{
					MAC:        mac,
					OwnerLabel: "",
					Trusted:    isLocal || isGateway,
					FirstSeen:  now,
				}
				if isLocal {
					meta.OwnerLabel = "Este Equipo (Local)"
				} else if isGateway {
					meta.OwnerLabel = "Router Principal"
				}
				s.known[mac] = meta
				_ = s.saveKnownLocked()
			}

			dev := &models.NetworkDevice{
				IP:          ip,
				MAC:         mac,
				Vendor:      vendor,
				Hostname:    hostname,
				DeviceType:  devType,
				OwnerLabel:  meta.OwnerLabel,
				Trusted:     meta.Trusted,
				Online:      true,
				IsGateway:   isGateway,
				IsLocalHost: isLocal,
				OpenPorts:   openPorts,
				RiskLevel:   riskLevel,
				RiskNotes:   riskNotes,
				FirstSeen:   meta.FirstSeen,
				LastSeen:    now,
				LatencyMs:   latency,
			}
			s.devices[mac] = dev
			s.mu.Unlock()

			if isNewUnknown && s.onAlert != nil {
				alert := models.Alert{
					ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
					Timestamp:   now,
					Category:    "IOT",
					Severity:    models.SeverityMedium,
					Title:       fmt.Sprintf("Nuevo dispositivo en tu red: %s (%s)", ip, vendor),
					Description: fmt.Sprintf("MAC: %s | Tipo: %s | Host: %s", mac, devType, hostname),
					Score:       55,
					RemoteIP:    ip,
					DeviceMAC:   mac,
				}
				s.onAlert(alert)
				response.SendToast("Sentinella — Nuevo dispositivo en red", fmt.Sprintf("%s (%s) conectado al router", ip, vendor))
			} else if riskLevel == models.SeverityHigh && !isLocal && s.baselineDone && s.onAlert != nil {
				alert := models.Alert{
					ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
					Timestamp:   now,
					Category:    "IOT",
					Severity:    models.SeverityHigh,
					Title:       fmt.Sprintf("Dispositivo con puertos riesgosos: %s (%s)", ip, devType),
					Description: strings.Join(riskNotes, " | "),
					Score:       75,
					RemoteIP:    ip,
					DeviceMAC:   mac,
				}
				s.onAlert(alert)
			}
		}(ip, mac)
	}

	wg.Wait()
	return s.GetDevices()
}

func detectPrimarySubnet() (string, string, string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", "", ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		lower := strings.ToLower(iface.Name)
		if strings.Contains(lower, "virtual") || strings.Contains(lower, "vmware") ||
			strings.Contains(lower, "vethernet") || strings.Contains(lower, "wsl") ||
			strings.Contains(lower, "loopback") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || !isPrivateIPv4(ip4.String()) {
				continue
			}
			mac := strings.ToUpper(iface.HardwareAddr.String())
			prefix := fmt.Sprintf("%d.%d.%d.", ip4[0], ip4[1], ip4[2])
			return ip4.String(), mac, prefix
		}
	}
	return "", "", ""
}

func sweepSubnet(prefix string) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	for i := 1; i <= 254; i++ {
		ip := fmt.Sprintf("%s%d", prefix, i)
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// Quick TCP dial triggers Windows ARP resolution even if port is closed/refused
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(target, "80"), 180*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				return
			}
			conn2, err2 := net.DialTimeout("tcp", net.JoinHostPort(target, "445"), 180*time.Millisecond)
			if err2 == nil {
				_ = conn2.Close()
			}
		}(ip)
	}
	wg.Wait()
}

func readARPTable() map[string]string {
	res := make(map[string]string)
	cmd := exec.Command("arp", "-a")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return res
	}
	re := regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})`)
	matches := re.FindAllStringSubmatch(string(out), -1)
	for _, m := range matches {
		ip := m[1]
		mac := strings.ToUpper(strings.ReplaceAll(m[2], "-", ":"))
		res[ip] = mac
	}
	return res
}

func scanDevicePorts(ip string) ([]models.PortInfo, int64) {
	var open []models.PortInfo
	var mu sync.Mutex
	var wg sync.WaitGroup
	var minLatency int64 = -1

	for _, p := range scanPorts {
		wg.Add(1)
		go func(port int, service string, risky bool, note string) {
			defer wg.Done()
			start := time.Now()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)), 260*time.Millisecond)
			if err == nil {
				lat := time.Since(start).Milliseconds()
				_ = conn.Close()
				mu.Lock()
				open = append(open, models.PortInfo{
					Port:    port,
					Service: service,
					Risky:   risky,
					Note:    note,
				})
				if minLatency == -1 || lat < minLatency {
					minLatency = lat
				}
				mu.Unlock()
			}
		}(p.Port, p.Service, p.Risky, p.Note)
	}
	wg.Wait()
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	if minLatency < 0 {
		minLatency = 1
	}
	return open, minLatency
}

func lookupHostname(ip string) string {
	names, err := net.LookupAddr(ip)
	if err != nil || len(names) == 0 {
		return "Desconocido"
	}
	return strings.TrimSuffix(names[0], ".")
}

func lookupVendor(mac string) string {
	if len(mac) < 8 {
		return "Desconocido"
	}
	prefix := strings.ToUpper(mac[:8])
	if v, ok := ouiVendors[prefix]; ok {
		return v
	}
	// Detect locally administered (randomized) MAC addresses common on modern iOS/Android
	if len(mac) >= 2 {
		secondHex := mac[1]
		if secondHex == '2' || secondHex == '6' || secondHex == 'A' || secondHex == 'E' {
			return "MAC Privada / Aleatoria (Celular/Tablet)"
		}
	}
	return "Fabricante Desconocido"
}

func classifyDevice(vendor, hostname string, ports []models.PortInfo, isGateway, isLocal bool) string {
	if isLocal {
		return "PC Local (Windows)"
	}
	if isGateway {
		return "Router / Gateway"
	}
	lv := strings.ToLower(vendor)
	lh := strings.ToLower(hostname)

	for _, p := range ports {
		switch p.Port {
		case 62078:
			return "iPhone / iPad"
		case 554:
			return "Cámara IP"
		case 9100:
			return "Impresora de Red"
		case 8008:
			return "Smart TV / Chromecast"
		case 3389, 445:
			return "PC / Servidor Windows"
		case 5555:
			return "Android (ADB activo)"
		}
	}

	switch {
	case strings.Contains(lv, "espressif") || strings.Contains(lv, "philips"):
		return "Dispositivo IoT / Smart Home"
	case strings.Contains(lv, "hikvision") || strings.Contains(lv, "dahua"):
		return "Cámara IP / Seguridad"
	case strings.Contains(lv, "roku") || strings.Contains(lv, "lg") || strings.Contains(lv, "sony"):
		return "Smart TV / Multimedia"
	case strings.Contains(lv, "amazon"):
		return "Amazon Echo / Fire TV"
	case strings.Contains(lv, "apple") || strings.Contains(lh, "iphone") || strings.Contains(lh, "ipad"):
		return "Dispositivo Apple"
	case strings.Contains(lv, "samsung") || strings.Contains(lv, "xiaomi") || strings.Contains(lv, "honor") || strings.Contains(lv, "huawei") || strings.Contains(lv, "aleatoria"):
		return "Smartphone / Tablet"
	case strings.Contains(lv, "tp-link") || strings.Contains(lv, "asus") || strings.Contains(lv, "netgear") || strings.Contains(lv, "ubiquiti") || strings.Contains(lv, "linksys"):
		return "Router / Repetidor WiFi"
	case strings.Contains(lv, "intel") || strings.Contains(lv, "realtek") || strings.Contains(lv, "dell") || strings.Contains(lv, "hp") || strings.Contains(lv, "lenovo"):
		return "Computadora / Laptop"
	default:
		return "Dispositivo de Red"
	}
}

func evaluateDeviceRisk(ports []models.PortInfo, isLocal bool) (models.Severity, []string) {
	if isLocal {
		return models.SeverityInfo, nil
	}
	var notes []string
	high := false
	med := false
	for _, p := range ports {
		if !p.Risky {
			continue
		}
		notes = append(notes, fmt.Sprintf("Puerto %d (%s): %s", p.Port, p.Service, p.Note))
		if p.Port == 23 || p.Port == 5555 || p.Port == 21 {
			high = true
		} else {
			med = true
		}
	}
	if high {
		return models.SeverityHigh, notes
	}
	if med {
		return models.SeverityMedium, notes
	}
	return models.SeverityInfo, nil
}

func isPrivateIPv4(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4[0] == 10 {
		return true
	}
	if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
		return true
	}
	if ip4[0] == 192 && ip4[1] == 168 {
		return true
	}
	return false
}

func (s *Scanner) loadKnown() {
	data, err := os.ReadFile(s.knownFile)
	if err != nil {
		return
	}
	var list []knownDeviceMeta
	if err := json.Unmarshal(data, &list); err == nil {
		for _, m := range list {
			s.known[strings.ToUpper(m.MAC)] = m
		}
	}
}

func (s *Scanner) saveKnownLocked() error {
	list := make([]knownDeviceMeta, 0, len(s.known))
	for _, m := range s.known {
		list = append(list, m)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.knownFile, data, 0600)
}
