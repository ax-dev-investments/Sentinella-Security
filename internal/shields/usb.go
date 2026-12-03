package shields

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"sentinella/internal/models"
	"sentinella/internal/response"
)

var (
	k32                  = syscall.NewLazyDLL("kernel32.dll")
	procGetLogicalDrives = k32.NewProc("GetLogicalDrives")
	procGetDriveTypeW    = k32.NewProc("GetDriveTypeW")
)

const driveRemovable = 2

type USBDrive struct {
	Letter          string    `json:"letter"`
	DetectedAt      time.Time `json:"detected_at"`
	SuspiciousFiles []string  `json:"suspicious_files"`
	Safe            bool      `json:"safe"`
}

type USBGuard struct {
	mu      sync.RWMutex
	drives  map[string]USBDrive
	onAlert AlertCallback
	stopCh  chan struct{}
	ready   bool
}

func NewUSBGuard(onAlert AlertCallback) *USBGuard {
	return &USBGuard{
		drives:  make(map[string]USBDrive),
		onAlert: onAlert,
		stopCh:  make(chan struct{}),
	}
}

func (u *USBGuard) Start() {
	u.scanDrives(true)
	u.ready = true

	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				u.scanDrives(false)
			case <-u.stopCh:
				return
			}
		}
	}()
}

func (u *USBGuard) Stop() {
	close(u.stopCh)
}

func (u *USBGuard) GetDrives() []USBDrive {
	u.mu.RLock()
	defer u.mu.RUnlock()
	out := make([]USBDrive, 0, len(u.drives))
	for _, d := range u.drives {
		out = append(out, d)
	}
	return out
}

func (u *USBGuard) scanDrives(baseline bool) {
	mask, _, _ := procGetLogicalDrives.Call()
	current := make(map[string]bool)

	for i := 0; i < 26; i++ {
		if (mask & (1 << uint(i))) == 0 {
			continue
		}
		letter := fmt.Sprintf("%c:\\", 'A'+i)
		ptr, _ := syscall.UTF16PtrFromString(letter)
		dtype, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(ptr)))
		if dtype == driveRemovable {
			current[letter] = true
			u.mu.RLock()
			_, known := u.drives[letter]
			u.mu.RUnlock()
			if !known {
				susp := inspectUSBRoot(letter)
				drv := USBDrive{
					Letter:          letter,
					DetectedAt:      time.Now(),
					SuspiciousFiles: susp,
					Safe:            len(susp) == 0,
				}
				u.mu.Lock()
				u.drives[letter] = drv
				u.mu.Unlock()

				if !baseline {
					sev := models.SeverityLow
					score := 25
					title := fmt.Sprintf("Dispositivo USB conectado: %s", letter)
					desc := "Escaneo rápido de raíz limpio."
					if len(susp) > 0 {
						sev = models.SeverityHigh
						score = 78
						title = fmt.Sprintf("USB con archivos sospechosos: %s", letter)
						desc = "Archivos detectados en raíz: " + strings.Join(susp, ", ")
					}
					alert := models.Alert{
						ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
						Timestamp:   time.Now(),
						Category:    "USB",
						Severity:    sev,
						Title:       title,
						Description: desc,
						Score:       score,
					}
					if u.onAlert != nil {
						go u.onAlert(alert)
					}
					response.SendToast("Sentinella — Guardia USB", title)
				}
			}
		}
	}

	u.mu.Lock()
	for letter := range u.drives {
		if !current[letter] {
			delete(u.drives, letter)
		}
	}
	u.mu.Unlock()
}

func inspectUSBRoot(root string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var susp []string
	badExts := map[string]bool{
		".exe": true, ".bat": true, ".vbs": true, ".ps1": true,
		".scr": true, ".pif": true, ".cmd": true, ".hta": true, ".lnk": true,
	}
	for _, e := range entries {
		name := strings.ToLower(e.Name())
		if name == "autorun.inf" {
			susp = append(susp, e.Name()+" (Autorun)")
			continue
		}
		ext := filepath.Ext(name)
		if badExts[ext] {
			susp = append(susp, e.Name())
		}
	}
	return susp
}
