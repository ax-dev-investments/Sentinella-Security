package shields

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sentinella/internal/models"
	"sentinella/internal/response"
)

const canaryFilename = ".sentinella_guard_canary.txt"
const canaryContent = "SENTINELLA_SECURITY_ANTI_RANSOMWARE_CANARY_DO_NOT_MODIFY_7F9A2C"

type AlertCallback func(alert models.Alert)

type CanaryStatus struct {
	Folder string `json:"folder"`
	Path   string `json:"path"`
	Status string `json:"status"` // PROTECTED, COMPROMISED, MISSING
}

type RansomwareShield struct {
	mu       sync.RWMutex
	canaries []CanaryStatus
	alerted  map[string]time.Time
	onAlert  AlertCallback
	stopCh   chan struct{}
}

func NewRansomwareShield(onAlert AlertCallback) *RansomwareShield {
	return &RansomwareShield{
		alerted: make(map[string]time.Time),
		onAlert: onAlert,
		stopCh:  make(chan struct{}),
	}
}

func (r *RansomwareShield) Start() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	folders := []string{"Desktop", "Documents", "Downloads"}
	r.mu.Lock()
	for _, f := range folders {
		dir := filepath.Join(home, f)
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			p := filepath.Join(dir, canaryFilename)
			if err := os.WriteFile(p, []byte(canaryContent), 0644); err != nil {
				// Folder is likely protected by Windows Controlled Folder Access or OneDrive
				r.canaries = append(r.canaries, CanaryStatus{
					Folder: f,
					Path:   p,
					Status: "OS_PROTECTED",
				})
				continue
			}
			r.canaries = append(r.canaries, CanaryStatus{
				Folder: f,
				Path:   p,
				Status: "PROTECTED",
			})
		}
	}
	r.mu.Unlock()

	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				r.checkCanaries()
			case <-r.stopCh:
				return
			}
		}
	}()
}

func (r *RansomwareShield) Stop() {
	close(r.stopCh)
}

func (r *RansomwareShield) GetStatus() []CanaryStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CanaryStatus, len(r.canaries))
	copy(out, r.canaries)
	return out
}

func (r *RansomwareShield) ResetCanaries() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.canaries {
		if err := os.WriteFile(r.canaries[i].Path, []byte(canaryContent), 0644); err == nil {
			r.canaries[i].Status = "PROTECTED"
		}
	}
}

func (r *RansomwareShield) checkCanaries() {
	r.mu.Lock()
	defer r.mu.Unlock()

	for i := range r.canaries {
		c := &r.canaries[i]
		if c.Status == "OS_PROTECTED" {
			continue
		}
		data, err := os.ReadFile(c.Path)
		if err != nil {
			// Check if a renamed/encrypted version appeared in the same folder
			dir := filepath.Dir(c.Path)
			entries, _ := os.ReadDir(dir)
			renamed := ""
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), canaryFilename) && e.Name() != canaryFilename {
					renamed = e.Name()
					break
				}
			}
			c.Status = "MISSING"
			if renamed != "" {
				c.Status = "COMPROMISED"
				r.fireAlert(c.Folder, c.Path, fmt.Sprintf("Archivo trampa en %s (%s) fue cifrado/renombrado a %s — Riesgo CRÍTICO: comportamiento típico de Ransomware cifrando tus archivos.", c.Folder, c.Path, renamed))
			} else {
				r.fireAlert(c.Folder, c.Path, fmt.Sprintf("Archivo trampa en %s (%s) fue eliminado inesperadamente — Riesgo: un proceso borró el archivo señuelo (verifica si no lo borraste tú o un limpiador).", c.Folder, c.Path))
			}
			continue
		}
		if !bytes.Equal(data, []byte(canaryContent)) {
			c.Status = "COMPROMISED"
			r.fireAlert(c.Folder, c.Path, fmt.Sprintf("Archivo trampa en %s (%s) fue alterado/cifrado — Riesgo CRÍTICO: posible Ransomware modificando archivos en tus carpetas.", c.Folder, c.Path))
		} else {
			c.Status = "PROTECTED"
		}
	}
}

func (r *RansomwareShield) fireAlert(key, filePath, msg string) {
	if last, ok := r.alerted[key]; ok && time.Since(last) < 2*time.Minute {
		return
	}
	r.alerted[key] = time.Now()
	alert := models.Alert{
		ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
		Timestamp:   time.Now(),
		Category:    "RANSOMWARE",
		Severity:    models.SeverityCritical,
		Title:       "ALERTA ANTI-RANSOMWARE (" + key + ")",
		Description: msg,
		ExePath:     filePath,
		Score:       98,
	}
	if r.onAlert != nil {
		go r.onAlert(alert)
	}
	response.SendToast("Sentinella — ALERTA RANSOMWARE", msg)
}
