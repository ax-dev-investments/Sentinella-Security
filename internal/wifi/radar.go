package wifi

import (
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"sentinella/internal/models"
	"sentinella/internal/response"
)

type AlertCallback func(alert models.Alert)

type Radar struct {
	mu              sync.RWMutex
	status          models.WiFiStatus
	knownBSSIDs     map[string]string // bssid -> ssid
	knownGatewayIP  string
	knownGatewayMAC string
	wasConnected    bool
	disconnectTimes []time.Time
	alertedKeys     map[string]time.Time
	onAlert         AlertCallback
	stopCh          chan struct{}
}

var wifiOUI = map[string]string{
	"50:C7:BF": "TP-Link", "AC:84:C6": "TP-Link", "C0:25:E9": "TP-Link", "98:DA:C4": "TP-Link", "B0:BE:76": "TP-Link", "14:CC:20": "TP-Link",
	"04:D9:F5": "ASUS", "2C:FD:A1": "ASUS", "1C:87:2C": "ASUS",
	"78:8A:20": "Ubiquiti", "FC:EC:DA": "Ubiquiti", "24:5A:4C": "Ubiquiti",
	"A0:40:A0": "Netgear", "28:C6:8E": "Netgear",
	"00:1E:58": "D-Link", "28:10:7B": "D-Link",
	"C0:56:27": "Linksys", "00:14:BF": "Linksys",
	"00:E0:FC": "Huawei", "28:31:52": "Huawei", "48:46:FB": "Huawei", "70:8C:B6": "Huawei",
	"28:6C:07": "Xiaomi", "64:B4:73": "Xiaomi", "78:11:DC": "Xiaomi",
	"24:0A:C4": "Espressif (ESP32 - Posible Deauther/IoT)", "30:AE:A4": "Espressif (ESP32)", "84:CC:A8": "Espressif (ESP8266/IoT)",
	"A4:CF:12": "Espressif (ESP8266/IoT)", "18:FE:34": "Espressif (ESP8266/IoT)",
	"00:1B:63": "Apple", "A4:83:E7": "Apple", "F0:18:98": "Apple",
	"00:16:32": "Samsung", "34:23:BA": "Samsung", "5C:3C:27": "Samsung",
	"F4:F5:D8": "Google Nest/WiFi", "54:60:09": "Google",
	"E8:9F:80": "ZTE / Router ISP", "00:19:C6": "ZTE / Router ISP",
	"00:25:9C": "Cisco-Linksys", "CC:2D:E0": "MikroTik", "4C:5E:0C": "MikroTik",
}

func NewRadar(onAlert AlertCallback) *Radar {
	return &Radar{
		status: models.WiFiStatus{
			ARPStatus:  "SAFE",
			ARPMessage: "Tabla ARP limpia y consistente",
			Networks:   []models.WiFiNetwork{},
		},
		knownBSSIDs: make(map[string]string),
		alertedKeys: make(map[string]time.Time),
		onAlert:     onAlert,
		stopCh:      make(chan struct{}),
	}
}

func (r *Radar) Start() {
	go func() {
		r.ScanNow()
		ticker := time.NewTicker(12 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				r.ScanNow()
			case <-r.stopCh:
				return
			}
		}
	}()
}

func (r *Radar) Stop() {
	close(r.stopCh)
}

func (r *Radar) GetStatus() models.WiFiStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := r.status
	cp.Networks = append([]models.WiFiNetwork(nil), r.status.Networks...)
	return cp
}

// ScanNow inspects active WiFi interface, nearby BSSIDs (Evil Twin / Rogue AP), Deauth patterns, and ARP MITM.
func (r *Radar) ScanNow() models.WiFiStatus {
	r.mu.Lock()
	if r.status.Scanning {
		r.mu.Unlock()
		return r.GetStatus()
	}
	r.status.Scanning = true
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		r.status.Scanning = false
		r.status.LastScan = time.Now()
		r.mu.Unlock()
	}()

	// 1. Always run ARP Spoofing / MITM Check (works even without WLAN Location permissions)
	r.checkARPSpoofing()

	// 2. Query active WiFi interface
	ifaceOut, permErr := runNetsh("wlan", "show", "interfaces")
	if permErr != "" {
		r.mu.Lock()
		r.status.PermissionError = permErr
		r.mu.Unlock()
		return r.GetStatus()
	}

	iface := parseInterface(ifaceOut)

	// 3. Detect rapid disconnections (possible WiFi Deauth attack)
	r.detectDeauth(iface.Connected, iface.SSID)

	// 4. Scan nearby WiFi networks (BSSIDs)
	netOut, permErr2 := runNetsh("wlan", "show", "networks", "mode=bssid")
	if permErr2 != "" {
		r.mu.Lock()
		r.status.PermissionError = permErr2
		r.mu.Unlock()
		return r.GetStatus()
	}

	networks := parseNetworks(netOut, iface.BSSID)
	r.analyzeThreats(iface, networks)

	r.mu.Lock()
	r.status.PermissionError = ""
	r.status.InterfaceName = iface.Name
	r.status.State = iface.State
	r.status.ConnectedSSID = iface.SSID
	r.status.ConnectedBSSID = iface.BSSID
	r.status.Signal = iface.Signal
	r.status.Channel = iface.Channel
	r.status.Auth = iface.Auth
	r.status.Networks = networks
	r.mu.Unlock()

	return r.GetStatus()
}

type parsedInterface struct {
	Name      string
	State     string
	Connected bool
	SSID      string
	BSSID     string
	Signal    int
	Channel   string
	Auth      string
}

func runNetsh(args ...string) (string, string) {
	cmd := exec.Command("netsh", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, _ := cmd.CombinedOutput()
	text := string(out)
	lower := strings.ToLower(text)

	if strings.Contains(lower, "permiso de ubicaci") ||
		strings.Contains(lower, "location permission") ||
		strings.Contains(lower, "ms-settings:privacy-location") ||
		strings.Contains(lower, "requiere elevaci") ||
		strings.Contains(lower, "requires elevation") ||
		strings.Contains(lower, "error 5") {
		return "", "Windows 11 requiere activar el permiso de Ubicación o ejecutar Sentinella como Administrador para escanear redes WiFi cercanas."
	}
	return text, ""
}

func parseInterface(out string) parsedInterface {
	var p parsedInterface
	lines := strings.Split(out, "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])

		switch {
		case key == "nombre" || key == "name":
			p.Name = val
		case key == "estado" || key == "state":
			p.State = val
			lv := strings.ToLower(val)
			p.Connected = strings.Contains(lv, "conectado") && !strings.Contains(lv, "desconectado") ||
				(strings.Contains(lv, "connected") && !strings.Contains(lv, "disconnected"))
		case key == "ssid":
			p.SSID = val
		case key == "bssid" || strings.HasPrefix(key, "ap bssid"):
			p.BSSID = strings.ToUpper(val)
		case strings.Contains(key, "se") && strings.Contains(key, "al") || key == "signal":
			p.Signal = parsePercent(val)
		case key == "canal" || key == "channel":
			p.Channel = val
		case strings.HasPrefix(key, "autenticaci") || key == "authentication":
			p.Auth = val
		}
	}
	return p
}

func parseNetworks(out string, connectedBSSID string) []models.WiFiNetwork {
	var result []models.WiFiNetwork
	lines := strings.Split(out, "\n")

	var curSSID, curAuth, curEnc string
	var curNet *models.WiFiNetwork

	flush := func() {
		if curNet != nil && curNet.BSSID != "" {
			curNet.LastSeen = time.Now()
			if connectedBSSID != "" && strings.EqualFold(curNet.BSSID, connectedBSSID) {
				curNet.Connected = true
			}
			curNet.Vendor = lookupWiFiVendor(curNet.BSSID)
			result = append(result, *curNet)
		}
		curNet = nil
	}

	ssidRe := regexp.MustCompile(`(?i)^SSID\s+\d+\s*:\s*(.*)$`)
	bssidRe := regexp.MustCompile(`(?i)^BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})$`)

	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if m := ssidRe.FindStringSubmatch(line); m != nil {
			flush()
			curSSID = strings.TrimSpace(m[1])
			if curSSID == "" {
				curSSID = "(Red Oculta)"
			}
			curAuth = ""
			curEnc = ""
			continue
		}
		if m := bssidRe.FindStringSubmatch(line); m != nil {
			flush()
			curNet = &models.WiFiNetwork{
				SSID:       curSSID,
				BSSID:      strings.ToUpper(strings.TrimSpace(m[1])),
				Auth:       curAuth,
				Encryption: curEnc,
				RiskLevel:  models.SeverityInfo,
			}
			continue
		}

		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])

		if curNet == nil {
			if strings.HasPrefix(key, "autenticaci") || key == "authentication" {
				curAuth = val
			} else if key == "cifrado" || key == "encryption" {
				curEnc = val
			}
		} else {
			switch {
			case (strings.Contains(key, "se") && strings.Contains(key, "al")) || key == "signal":
				curNet.Signal = parsePercent(val)
			case key == "canal" || key == "channel":
				curNet.Channel = val
			case strings.Contains(key, "radio"):
				curNet.RadioType = val
			}
		}
	}
	flush()

	sort.Slice(result, func(i, j int) bool {
		if result[i].Connected != result[j].Connected {
			return result[i].Connected
		}
		return result[i].Signal > result[j].Signal
	})
	return result
}

func (r *Radar) analyzeThreats(iface parsedInterface, networks []models.WiFiNetwork) {
	for i := range networks {
		n := &networks[i]
		lAuth := strings.ToLower(n.Auth)
		lEnc := strings.ToLower(n.Encryption)

		// 1. Evil Twin Detection: Same SSID as our connected network, different BSSID!
		if iface.Connected && iface.SSID != "" && n.SSID == iface.SSID && iface.BSSID != "" && !strings.EqualFold(n.BSSID, iface.BSSID) {
			isOpen := strings.Contains(lAuth, "abierta") || strings.Contains(lAuth, "open") || strings.Contains(lEnc, "ningun") || strings.Contains(lEnc, "none")
			n.IsEvilTwin = true
			if isOpen {
				n.RiskLevel = models.SeverityCritical
				n.RiskNotes = append(n.RiskNotes, "POSIBLE EVIL TWIN: Copia ABIERTA (sin clave) con el mismo nombre de tu WiFi")
				r.emitOnce("EVILTWIN_OPEN:"+n.BSSID, 5*time.Minute, models.Alert{
					ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
					Timestamp:   time.Now(),
					Category:    "WIFI",
					Severity:    models.SeverityCritical,
					Title:       fmt.Sprintf("POSIBLE ATAQUE EVIL TWIN contra '%s'", n.SSID),
					Description: fmt.Sprintf("Se detectó un AP abierto sin contraseña clonando tu WiFi (BSSID: %s, Señal: %d%%, Canal: %s)", n.BSSID, n.Signal, n.Channel),
					Score:       95,
					DeviceMAC:   n.BSSID,
				})
			} else if n.Signal >= 75 {
				n.RiskLevel = models.SeverityMedium
				n.RiskNotes = append(n.RiskNotes, "BSSID diferente con el mismo SSID de tu red (puede ser repetidor Mesh o Evil Twin)")
			}
		}

		// 2. Weak / Open WiFi or Espressif Rogue AP nearby
		if strings.Contains(lAuth, "abierta") || strings.Contains(lAuth, "open") {
			if n.RiskLevel == models.SeverityInfo {
				n.RiskLevel = models.SeverityMedium
			}
			n.RiskNotes = append(n.RiskNotes, "Red WiFi abierta sin cifrado")
			if n.Signal >= 85 && !n.IsEvilTwin {
				n.RiskNotes = append(n.RiskNotes, "Señal muy fuerte cercana: posible punto de acceso falso (Rogue AP)")
			}
		} else if strings.Contains(lAuth, "wep") {
			if n.RiskLevel == models.SeverityInfo {
				n.RiskLevel = models.SeverityMedium
			}
			n.RiskNotes = append(n.RiskNotes, "Cifrado WEP obsoleto y vulnerable")
		}

		if strings.Contains(strings.ToLower(n.Vendor), "espressif") && n.Signal >= 70 {
			if n.RiskLevel == models.SeverityInfo {
				n.RiskLevel = models.SeverityMedium
			}
			n.RiskNotes = append(n.RiskNotes, "Chip ESP8266/ESP32 cercano (IoT o posible WiFi Deauther/Evil Portal)")
		}
	}
}

func (r *Radar) detectDeauth(connected bool, ssid string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	// Keep only disconnects from the last 90 seconds
	var recent []time.Time
	for _, t := range r.disconnectTimes {
		if now.Sub(t) <= 90*time.Second {
			recent = append(recent, t)
		}
	}

	if r.wasConnected && !connected {
		recent = append(recent, now)
	}
	r.disconnectTimes = recent
	r.wasConnected = connected
	r.status.DeauthCount = len(recent)

	if len(recent) >= 2 {
		go r.emitOnce("DEAUTH_FLOOD", 3*time.Minute, models.Alert{
			ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
			Timestamp:   now,
			Category:    "WIFI",
			Severity:    models.SeverityHigh,
			Title:       "Posible ataque WiFi Deauth detectado",
			Description: fmt.Sprintf("Tu conexión WiFi sufrió %d desconexiones repentinas en menos de 90 segundos (comportamiento típico de WiFi Deauther / aireplay-ng).", len(recent)),
			Score:       80,
		})
	}
}

func (r *Radar) checkARPSpoofing() {
	cmd := exec.Command("arp", "-a")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return
	}

	re := regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})`)
	matches := re.FindAllStringSubmatch(string(out), -1)

	macToIPs := make(map[string][]string)
	var gwIP, gwMAC string

	for _, m := range matches {
		ip := m[1]
		mac := strings.ToUpper(strings.ReplaceAll(m[2], "-", ":"))
		if strings.HasPrefix(mac, "FF:FF:FF") || strings.HasPrefix(mac, "01:00:5E") || strings.HasPrefix(mac, "33:33:") {
			continue
		}
		if strings.HasSuffix(ip, ".1") || strings.HasSuffix(ip, ".254") {
			if gwIP == "" && (strings.HasPrefix(ip, "192.168.") || strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "172.")) {
				gwIP = ip
				gwMAC = mac
			}
		}
		macToIPs[mac] = append(macToIPs[mac], ip)
	}

	r.mu.Lock()
	arpStatus := "SAFE"
	arpMsg := "Sin señales de ARP Spoofing / MITM"

	// Check 1: Did Gateway MAC suddenly change?
	if gwIP != "" && gwMAC != "" {
		if r.knownGatewayIP == gwIP && r.knownGatewayMAC != "" && r.knownGatewayMAC != gwMAC {
			arpStatus = "MITM_ALERT"
			arpMsg = fmt.Sprintf("¡CAMBIO DE MAC EN EL ROUTER (%s)! Antes: %s -> Ahora: %s", gwIP, r.knownGatewayMAC, gwMAC)
			go r.emitOnce("ARP_GW_CHANGE:"+gwMAC, 5*time.Minute, models.Alert{
				ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
				Timestamp:   time.Now(),
				Category:    "WIFI",
				Severity:    models.SeverityCritical,
				Title:       "POSIBLE ATAQUE MITM (ARP Spoofing en el Router)",
				Description: arpMsg,
				Score:       95,
				RemoteIP:    gwIP,
				DeviceMAC:   gwMAC,
			})
		}
		r.knownGatewayIP = gwIP
		r.knownGatewayMAC = gwMAC
		r.status.GatewayIP = gwIP
		r.status.GatewayMAC = gwMAC
	}

	// Check 2: Are two private IPs claiming the exact same MAC as the gateway?
	if gwMAC != "" && len(macToIPs[gwMAC]) > 1 {
		// Filter out duplicate interface listings of the same IP
		uniq := make(map[string]bool)
		var ips []string
		for _, ip := range macToIPs[gwMAC] {
			if !uniq[ip] {
				uniq[ip] = true
				ips = append(ips, ip)
			}
		}
		if len(ips) > 1 {
			arpStatus = "MITM_ALERT"
			arpMsg = fmt.Sprintf("Múltiples IPs (%s) comparten la MAC del router (%s) — posible ARP Spoofing", strings.Join(ips, ", "), gwMAC)
			go r.emitOnce("ARP_DUP_GW:"+gwMAC, 5*time.Minute, models.Alert{
				ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
				Timestamp:   time.Now(),
				Category:    "WIFI",
				Severity:    models.SeverityHigh,
				Title:       "Conflicto ARP sospechoso con el Router (Posible MITM)",
				Description: arpMsg,
				Score:       82,
				RemoteIP:    gwIP,
				DeviceMAC:   gwMAC,
			})
		}
	}

	r.status.ARPStatus = arpStatus
	r.status.ARPMessage = arpMsg
	r.mu.Unlock()
}

func (r *Radar) emitOnce(key string, cooldown time.Duration, alert models.Alert) {
	r.mu.Lock()
	if last, ok := r.alertedKeys[key]; ok && time.Since(last) < cooldown {
		r.mu.Unlock()
		return
	}
	r.alertedKeys[key] = time.Now()
	r.mu.Unlock()

	if r.onAlert != nil {
		r.onAlert(alert)
	}
	if alert.Severity == models.SeverityHigh || alert.Severity == models.SeverityCritical {
		response.SendToast("Sentinella WiFi — "+string(alert.Severity), alert.Title)
	}
}

func parsePercent(val string) int {
	val = strings.TrimSpace(strings.TrimSuffix(val, "%"))
	n, _ := strconv.Atoi(val)
	return n
}

func lookupWiFiVendor(mac string) string {
	if len(mac) < 8 {
		return "Desconocido"
	}
	if v, ok := wifiOUI[strings.ToUpper(mac[:8])]; ok {
		return v
	}
	return "Fabricante Desconocido"
}
