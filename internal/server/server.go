package server

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"sentinella/internal/ai"
	"sentinella/internal/config"
	"sentinella/internal/models"
	"sentinella/internal/monitor"
	"sentinella/internal/network"
	"sentinella/internal/response"
	"sentinella/internal/shields"
	"sentinella/internal/soc"
	"sentinella/internal/wifi"
)

type Server struct {
	sysMon    *monitor.SystemMonitor
	netScan   *network.Scanner
	wifiRadar *wifi.Radar
	ransom    *shields.RansomwareShield
	usb       *shields.USBGuard
	privacy   *shields.PrivacyGuard
	integrity *shields.IntegrityAuditor
	council   *soc.Council
	startTime time.Time
	webFS     embed.FS

	alertMu sync.RWMutex
	alerts  []models.Alert
}

func New(
	sysMon *monitor.SystemMonitor,
	netScan *network.Scanner,
	wifiRadar *wifi.Radar,
	ransom *shields.RansomwareShield,
	usb *shields.USBGuard,
	privacy *shields.PrivacyGuard,
	integrity *shields.IntegrityAuditor,
	council *soc.Council,
	webFS embed.FS,
) *Server {
	return &Server{
		sysMon:    sysMon,
		netScan:   netScan,
		wifiRadar: wifiRadar,
		ransom:    ransom,
		usb:       usb,
		privacy:   privacy,
		integrity: integrity,
		council:   council,
		startTime: time.Now(),
		webFS:     webFS,
		alerts:    make([]models.Alert, 0, 100),
	}
}

func (s *Server) AddAlert(a models.Alert) {
	s.alertMu.Lock()
	defer s.alertMu.Unlock()
	s.alerts = append([]models.Alert{a}, s.alerts...)
	if len(s.alerts) > 250 {
		s.alerts = s.alerts[:250]
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// API endpoints
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/alerts", s.handleAlerts)
	mux.HandleFunc("/api/alerts/resolve", s.handleResolveAlert)
	mux.HandleFunc("/api/alerts/analyze", s.handleAnalyzeAlert)
	mux.HandleFunc("/api/processes", s.handleProcesses)
	mux.HandleFunc("/api/connections", s.handleConnections)
	mux.HandleFunc("/api/persistence", s.handlePersistence)
	mux.HandleFunc("/api/network/devices", s.handleNetworkDevices)
	mux.HandleFunc("/api/network/scan", s.handleNetworkScan)
	mux.HandleFunc("/api/network/device", s.handleUpdateDevice)
	mux.HandleFunc("/api/wifi/status", s.handleWiFiStatus)
	mux.HandleFunc("/api/wifi/scan", s.handleWiFiScan)
	mux.HandleFunc("/api/wifi/open-location-settings", s.handleOpenLocationSettings)
	mux.HandleFunc("/api/shields/status", s.handleShieldsStatus)
	mux.HandleFunc("/api/shields/reset-canaries", s.handleResetCanaries)
	mux.HandleFunc("/api/shields/audit", s.handleRunAudit)
	mux.HandleFunc("/api/shields/autostart", s.handleAutoStart)
	mux.HandleFunc("/api/ip/reputation", s.handleIPReputation)
	mux.HandleFunc("/api/soc/cases", s.handleSOCCases)
	mux.HandleFunc("/api/soc/override", s.handleSOCOverride)
	mux.HandleFunc("/api/actions/kill", s.handleKillProcess)
	mux.HandleFunc("/api/actions/block-ip", s.handleBlockIP)
	mux.HandleFunc("/api/actions/unblock-ip", s.handleUnblockIP)
	mux.HandleFunc("/api/actions/quarantine", s.handleQuarantine)
	mux.HandleFunc("/api/actions/restore", s.handleRestoreQuarantine)
	mux.HandleFunc("/api/actions/trust", s.handleTrustProcess)
	mux.HandleFunc("/api/quarantine", s.handleListQuarantine)
	mux.HandleFunc("/api/ai/analyze", s.handleCustomAIAnalyze)
	mux.HandleFunc("/api/config", s.handleConfig)

	// Static embedded dashboard
	sub, err := fs.Sub(s.webFS, "web")
	if err == nil {
		mux.Handle("/", http.FileServer(http.FS(sub)))
	}

	return corsMiddleware(mux)
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	procs := s.sysMon.GetProcesses()
	conns := s.sysMon.GetConnections()
	devs := s.netScan.GetDevices()

	s.alertMu.RLock()
	activeAlerts := 0
	highest := models.SeverityInfo
	for _, a := range s.alerts {
		if !a.Resolved {
			activeAlerts++
			if a.Severity == models.SeverityCritical {
				highest = models.SeverityCritical
			} else if a.Severity == models.SeverityHigh && highest != models.SeverityCritical {
				highest = models.SeverityHigh
			} else if a.Severity == models.SeverityMedium && highest == models.SeverityInfo {
				highest = models.SeverityMedium
			}
		}
	}
	s.alertMu.RUnlock()

	secStatus := "PROTECTED"
	if highest == models.SeverityCritical || highest == models.SeverityHigh {
		secStatus = "DANGER"
	} else if highest == models.SeverityMedium {
		secStatus = "WARNING"
	}

	onlineCount := 0
	for _, d := range devs {
		if d.Online {
			onlineCount++
		}
	}

	cfg := config.Get()
	writeJSON(w, 200, models.SystemStats{
		Hostname:          s.sysMon.Hostname(),
		CurrentUser:       s.sysMon.CurrentUser(),
		UptimeSeconds:     int64(time.Since(s.startTime).Seconds()),
		AgentMemoryMB:     float64(mem.Alloc) / 1024.0 / 1024.0,
		Goroutines:        runtime.NumGoroutine(),
		TotalProcesses:    len(procs),
		ActiveConnections: len(conns),
		NetworkDevices:    onlineCount,
		ActiveAlerts:      activeAlerts,
		SecurityStatus:    secStatus,
		LastNetworkScan:   s.netScan.LastScan(),
		AIProvider:        cfg.AIProvider,
	})
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	s.alertMu.RLock()
	out := make([]models.Alert, len(s.alerts))
	copy(out, s.alerts)
	s.alertMu.RUnlock()
	writeJSON(w, 200, out)
}

func (s *Server) handleResolveAlert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
		return
	}
	s.alertMu.Lock()
	for i := range s.alerts {
		if s.alerts[i].ID == req.ID {
			s.alerts[i].Resolved = true
			if req.Action != "" {
				s.alerts[i].ActionTaken = req.Action
			} else {
				s.alerts[i].ActionTaken = "Descartada por usuario"
			}
			break
		}
	}
	s.alertMu.Unlock()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleAnalyzeAlert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
		return
	}

	s.alertMu.RLock()
	var target *models.Alert
	for i := range s.alerts {
		if s.alerts[i].ID == req.ID {
			cp := s.alerts[i]
			target = &cp
			break
		}
	}
	s.alertMu.RUnlock()

	if target == nil {
		writeJSON(w, 404, map[string]string{"error": "Alerta no encontrada"})
		return
	}

	prompt := fmt.Sprintf("Alerta: %s\nCategoría: %s\nSeveridad: %s (Score %d/100)\nDetalle: %s\nProceso: %s (PID %d)\nRuta: %s\nComando: %s\nIP Remota: %s:%d\nMAC: %s",
		target.Title, target.Category, target.Severity, target.Score, target.Description,
		target.ProcessName, target.PID, target.ExePath, target.CommandLine, target.RemoteIP, target.RemotePort, target.DeviceMAC)

	analysis, engine, err := ai.DeepAnalyze(prompt)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}

	s.alertMu.Lock()
	for i := range s.alerts {
		if s.alerts[i].ID == req.ID {
			s.alerts[i].AIAnalysis = analysis
			break
		}
	}
	s.alertMu.Unlock()

	writeJSON(w, 200, map[string]string{
		"analysis": analysis,
		"engine":   engine,
	})
}

func (s *Server) handleCustomAIAnalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		Context string `json:"context"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Context) == "" {
		writeJSON(w, 400, map[string]string{"error": "Contexto vacío"})
		return
	}
	analysis, engine, err := ai.DeepAnalyze(req.Context)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]string{
		"analysis": analysis,
		"engine":   engine,
	})
}

func (s *Server) handleProcesses(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.sysMon.GetProcesses())
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.sysMon.GetConnections())
}

func (s *Server) handlePersistence(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.sysMon.GetPersistence())
}

func (s *Server) handleNetworkDevices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"scanning":  s.netScan.IsScanning(),
		"last_scan": s.netScan.LastScan(),
		"devices":   s.netScan.GetDevices(),
	})
}

func (s *Server) handleNetworkScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	go s.netScan.ScanNow()
	writeJSON(w, 200, map[string]any{"ok": true, "message": "Escaneo de red iniciado"})
}

func (s *Server) handleUpdateDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		MAC        string `json:"mac"`
		OwnerLabel string `json:"owner_label"`
		Trusted    bool   `json:"trusted"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
		return
	}
	if err := s.netScan.UpdateDeviceMeta(req.MAC, req.OwnerLabel, req.Trusted); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleWiFiStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.wifiRadar.GetStatus())
}

func (s *Server) handleWiFiScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	go s.wifiRadar.ScanNow()
	writeJSON(w, 200, map[string]any{"ok": true, "message": "Escaneo WiFi iniciado"})
}

func (s *Server) handleOpenLocationSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", "ms-settings:privacy-location").Start()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleShieldsStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"ransomware": s.ransom.GetStatus(),
		"usb":        s.usb.GetDrives(),
		"privacy":    s.privacy.GetStatus(),
		"integrity":  s.integrity.GetReport(),
	})
}

func (s *Server) handleResetCanaries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	s.ransom.ResetCanaries()
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleRunAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	rep := s.integrity.RunAudit(false)
	writeJSON(w, 200, rep)
}

func (s *Server) handleAutoStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
		return
	}
	if err := shields.SetAutoStart(req.Enabled); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true, "enabled": req.Enabled})
}

func (s *Server) handleIPReputation(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		writeJSON(w, 400, map[string]string{"error": "Parámetro ip requerido"})
		return
	}
	writeJSON(w, 200, shields.LookupIP(ip))
}

func (s *Server) handleSOCCases(w http.ResponseWriter, r *http.Request) {
	cases, stats := s.council.GetCases()
	writeJSON(w, 200, map[string]any{
		"stats": stats,
		"cases": cases,
	})
}

func (s *Server) handleSOCOverride(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		ID     string         `json:"id"`
		Status soc.CaseStatus `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
		return
	}
	if err := s.council.OverrideStatus(req.ID, req.Status); err != nil {
		writeJSON(w, 404, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleKillProcess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		PID uint32 `json:"pid"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
		return
	}
	if err := response.KillProcess(req.PID); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": fmt.Sprintf("Proceso PID %d terminado", req.PID)})
}

func (s *Server) handleBlockIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
		return
	}
	if err := response.BlockIP(req.IP); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": "IP bloqueada en Firewall de Windows"})
}

func (s *Server) handleUnblockIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
		return
	}
	if err := response.UnblockIP(req.IP); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": "IP desbloqueada"})
}

func (s *Server) handleQuarantine(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
		return
	}
	item, err := response.QuarantineFile(req.Path, req.Reason)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, item)
}

func (s *Server) handleRestoreQuarantine(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
		return
	}
	if err := response.RestoreQuarantine(req.ID); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleListQuarantine(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, response.ListQuarantine())
}

func (s *Server) handleTrustProcess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST requerido"})
		return
	}
	var req struct {
		Target string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Target) == "" {
		writeJSON(w, 400, map[string]string{"error": "Target requerido"})
		return
	}
	_ = config.Update(func(c *config.Config) {
		for _, t := range c.TrustedProcesses {
			if t == req.Target {
				return
			}
		}
		c.TrustedProcesses = append(c.TrustedProcesses, req.Target)
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg := config.Get()
		// Mask API key partially for UI display
		if len(cfg.GeminiAPIKey) > 8 {
			cfg.GeminiAPIKey = cfg.GeminiAPIKey[:4] + "••••••••" + cfg.GeminiAPIKey[len(cfg.GeminiAPIKey)-4:]
		}
		writeJSON(w, 200, cfg)
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			AIProvider          string `json:"ai_provider"`
			GeminiAPIKey        string `json:"gemini_api_key"`
			GeminiModel         string `json:"gemini_model"`
			OllamaURL           string `json:"ollama_url"`
			OllamaModel         string `json:"ollama_model"`
			WindowsToastEnabled *bool  `json:"windows_toast_enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "JSON inválido"})
			return
		}
		err := config.Update(func(c *config.Config) {
			if req.AIProvider != "" {
				c.AIProvider = req.AIProvider
			}
			if req.GeminiAPIKey != "" && !strings.Contains(req.GeminiAPIKey, "••••") {
				c.GeminiAPIKey = strings.TrimSpace(req.GeminiAPIKey)
			}
			if req.GeminiModel != "" {
				c.GeminiModel = strings.TrimSpace(req.GeminiModel)
			}
			if req.OllamaURL != "" {
				c.OllamaURL = strings.TrimSpace(req.OllamaURL)
			}
			if req.OllamaModel != "" {
				c.OllamaModel = strings.TrimSpace(req.OllamaModel)
			}
			if req.WindowsToastEnabled != nil {
				c.WindowsToastEnabled = *req.WindowsToastEnabled
			}
		})
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
		return
	}
	writeJSON(w, 405, map[string]string{"error": "Método no permitido"})
}
