package shields

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"sentinella/internal/models"
)

type HostEntry struct {
	IP     string `json:"ip"`
	Domain string `json:"domain"`
	Risky  bool   `json:"risky"`
	Reason string `json:"reason,omitempty"`
}

type SuspiciousTask struct {
	Name   string `json:"name"`
	Action string `json:"action"`
	Risky  bool   `json:"risky"`
}

type IntegrityReport struct {
	CheckedAt       time.Time        `json:"checked_at"`
	HostsEntries    []HostEntry      `json:"hosts_entries"`
	HostsClean      bool             `json:"hosts_clean"`
	DefenderActive  bool             `json:"defender_active"`
	DefenderNote    string           `json:"defender_note"`
	SuspiciousTasks []SuspiciousTask `json:"suspicious_tasks"`
	AutoStart       bool             `json:"auto_start"`
}

type IntegrityAuditor struct {
	mu           sync.RWMutex
	report       IntegrityReport
	lastHostsRaw string
	onAlert      AlertCallback
	stopCh       chan struct{}
}

var sensitiveDomains = []string{
	"microsoft", "windowsupdate", "defender", "google", "paypal", "bank", "banco",
	"binance", "coinbase", "whatsapp", "facebook", "instagram", "icloud", "apple",
	"virustotal", "kaspersky", "malwarebytes", "avast", "bitdefender",
}

func NewIntegrityAuditor(onAlert AlertCallback) *IntegrityAuditor {
	return &IntegrityAuditor{
		onAlert: onAlert,
		stopCh:  make(chan struct{}),
	}
}

func (a *IntegrityAuditor) Start() {
	go func() {
		a.RunAudit(true)
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				a.RunAudit(false)
			case <-a.stopCh:
				return
			}
		}
	}()
}

func (a *IntegrityAuditor) Stop() {
	close(a.stopCh)
}

func (a *IntegrityAuditor) GetReport() IntegrityReport {
	a.mu.RLock()
	defer a.mu.RUnlock()
	cp := a.report
	cp.AutoStart = IsAutoStartEnabled()
	return cp
}

func (a *IntegrityAuditor) RunAudit(baseline bool) IntegrityReport {
	entries, raw, hostsClean := inspectHostsFile()
	defActive, defNote := checkDefenderStatus()
	tasks := auditScheduledTasks()

	a.mu.Lock()
	if !baseline && a.lastHostsRaw != "" && raw != a.lastHostsRaw {
		alert := models.Alert{
			ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
			Timestamp:   time.Now(),
			Category:    "INTEGRITY",
			Severity:    models.SeverityHigh,
			Title:       "El archivo hosts de Windows fue modificado",
			Description: "Se detectó un cambio en C:\\Windows\\System32\\drivers\\etc\\hosts (posible redirección DNS/phishing).",
			Score:       75,
		}
		if a.onAlert != nil {
			go a.onAlert(alert)
		}
	}
	a.lastHostsRaw = raw
	a.report = IntegrityReport{
		CheckedAt:       time.Now(),
		HostsEntries:    entries,
		HostsClean:      hostsClean,
		DefenderActive:  defActive,
		DefenderNote:    defNote,
		SuspiciousTasks: tasks,
		AutoStart:       IsAutoStartEnabled(),
	}
	cp := a.report
	a.mu.Unlock()
	return cp
}

func inspectHostsFile() ([]HostEntry, string, bool) {
	data, err := os.ReadFile(`C:\Windows\System32\drivers\etc\hosts`)
	if err != nil {
		return []HostEntry{}, "", true
	}
	raw := string(data)
	var entries []HostEntry
	clean := true

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		domain := fields[1]
		lowerDom := strings.ToLower(domain)
		risky := false
		reason := ""

		if ip != "127.0.0.1" && ip != "::1" && ip != "0.0.0.0" {
			risky = true
			reason = "Redirección hacia IP externa: " + ip
		}
		for _, sd := range sensitiveDomains {
			if strings.Contains(lowerDom, sd) {
				risky = true
				reason = "Dominio sensible/seguridad redirigido en archivo hosts"
				break
			}
		}
		if risky {
			clean = false
		}
		entries = append(entries, HostEntry{
			IP:     ip,
			Domain: domain,
			Risky:  risky,
			Reason: reason,
		})
	}
	return entries, raw, clean
}

func checkDefenderStatus() (bool, string) {
	cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
		"(Get-MpComputerStatus).RealTimeProtectionEnabled")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return false, "No se pudo consultar Windows Defender"
	}
	val := strings.TrimSpace(strings.ToLower(string(out)))
	if val == "true" {
		return true, "Protección en tiempo real de Windows Defender activa"
	}
	return false, "Protección en tiempo real de Windows Defender desactivada o gestionada por otro AV"
}

func auditScheduledTasks() []SuspiciousTask {
	cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
		`Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft*' -and $_.State -ne 'Disabled' } | ForEach-Object { $a = ($_.Actions | Select-Object -First 1); if ($a.Execute) { "$($_.TaskName)|$($a.Execute) $($a.Arguments)" } }`)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return []SuspiciousTask{}
	}
	var res []SuspiciousTask
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) < 2 {
			continue
		}
		name, action := parts[0], strings.TrimSpace(parts[1])
		la := strings.ToLower(action)
		risky := strings.Contains(la, "powershell") || strings.Contains(la, "mshta") ||
			strings.Contains(la, "wscript") || strings.Contains(la, `\temp\`) ||
			strings.Contains(la, `\users\public\`) || strings.Contains(la, "-enc")
		if risky || len(res) < 12 {
			res = append(res, SuspiciousTask{
				Name:   name,
				Action: action,
				Risky:  risky,
			})
		}
	}
	return res
}

// IsAutoStartEnabled checks if SentinellaSecurity is registered in HKCU Run key.
func IsAutoStartEnabled() bool {
	cmd := exec.Command("reg", "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", "SentinellaSecurity")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

// SetAutoStart enables or disables Sentinella automatic startup with Windows.
func SetAutoStart(enable bool) error {
	if enable {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		cmd := exec.Command("reg", "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
			"/v", "SentinellaSecurity", "/t", "REG_SZ", "/d", fmt.Sprintf(`"%s"`, exe), "/f")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		return cmd.Run()
	}
	cmd := exec.Command("reg", "delete", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
		"/v", "SentinellaSecurity", "/f")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
	return nil
}
