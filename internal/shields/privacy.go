package shields

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"sentinella/internal/models"
	"sentinella/internal/response"
)

var (
	adv32               = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW   = adv32.NewProc("RegOpenKeyExW")
	procRegEnumKeyExW   = adv32.NewProc("RegEnumKeyExW")
	procRegQueryValueEx = adv32.NewProc("RegQueryValueExW")
	procRegCloseKey     = adv32.NewProc("RegCloseKey")

	user32                         = syscall.NewLazyDLL("user32.dll")
	procGetClipboardSequenceNumber = user32.NewProc("GetClipboardSequenceNumber")
	procGetClipboardOwner          = user32.NewProc("GetClipboardOwner")
	procGetWindowThreadProcessId   = user32.NewProc("GetWindowThreadProcessId")
)

const (
	hkcu    = 0x80000001
	keyRead = 0x20019
)

type PrivacyStatus struct {
	CameraActiveApps []string  `json:"camera_active_apps"`
	MicActiveApps    []string  `json:"mic_active_apps"`
	ClipboardChanges int       `json:"clipboard_changes"`
	LastClipEvent    time.Time `json:"last_clip_event"`
}

type PrivacyGuard struct {
	mu           sync.RWMutex
	status       PrivacyStatus
	lastCamApps  map[string]bool
	lastMicApps  map[string]bool
	lastClipSeq  uint32
	clipBurst    []time.Time
	onAlert      AlertCallback
	stopCh       chan struct{}
}

func NewPrivacyGuard(onAlert AlertCallback) *PrivacyGuard {
	seq, _, _ := procGetClipboardSequenceNumber.Call()
	return &PrivacyGuard{
		status: PrivacyStatus{
			CameraActiveApps: []string{},
			MicActiveApps:    []string{},
		},
		lastCamApps: make(map[string]bool),
		lastMicApps: make(map[string]bool),
		lastClipSeq: uint32(seq),
		onAlert:     onAlert,
		stopCh:      make(chan struct{}),
	}
}

func (p *PrivacyGuard) Start() {
	p.checkDevices(true)
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				p.checkDevices(false)
				p.checkClipboard()
			case <-p.stopCh:
				return
			}
		}
	}()
}

func (p *PrivacyGuard) Stop() {
	close(p.stopCh)
}

func (p *PrivacyGuard) GetStatus() PrivacyStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cp := p.status
	cp.CameraActiveApps = append([]string(nil), p.status.CameraActiveApps...)
	cp.MicActiveApps = append([]string(nil), p.status.MicActiveApps...)
	return cp
}

func (p *PrivacyGuard) checkDevices(baseline bool) {
	camApps := findActiveConsentApps(`Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam`)
	micApps := findActiveConsentApps(`Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone`)

	p.mu.Lock()
	p.status.CameraActiveApps = camApps
	p.status.MicActiveApps = micApps

	if !baseline {
		for _, app := range camApps {
			if !p.lastCamApps[app] {
				a := models.Alert{
					ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
					Timestamp:   time.Now(),
					Category:    "PRIVACY",
					Severity:    models.SeverityMedium,
					Title:       fmt.Sprintf("Cámara activada por: %s", app),
					Description: "Sentinella detectó que esta aplicación encendió tu cámara web.",
					Score:       45,
					ProcessName: app,
				}
				if p.onAlert != nil {
					go p.onAlert(a)
				}
				response.SendToast("Sentinella — Cámara Activa", app+" encendió tu cámara")
			}
		}
		for _, app := range micApps {
			if !p.lastMicApps[app] {
				a := models.Alert{
					ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
					Timestamp:   time.Now(),
					Category:    "PRIVACY",
					Severity:    models.SeverityLow,
					Title:       fmt.Sprintf("Micrófono activado por: %s", app),
					Description: "Sentinella detectó acceso activo al micrófono.",
					Score:       25,
					ProcessName: app,
				}
				if p.onAlert != nil {
					go p.onAlert(a)
				}
			}
		}
	}

	p.lastCamApps = make(map[string]bool)
	for _, a := range camApps {
		p.lastCamApps[a] = true
	}
	p.lastMicApps = make(map[string]bool)
	for _, a := range micApps {
		p.lastMicApps[a] = true
	}
	p.mu.Unlock()
}

func (p *PrivacyGuard) checkClipboard() {
	seqPtr, _, _ := procGetClipboardSequenceNumber.Call()
	seq := uint32(seqPtr)

	p.mu.Lock()
	defer p.mu.Unlock()
	if seq == p.lastClipSeq {
		return
	}
	diff := int(seq - p.lastClipSeq)
	p.lastClipSeq = seq
	now := time.Now()
	p.status.ClipboardChanges += diff
	p.status.LastClipEvent = now

	var recent []time.Time
	for _, t := range p.clipBurst {
		if now.Sub(t) <= 18*time.Second {
			recent = append(recent, t)
		}
	}
	// Count 1 burst event per polling interval (a single screenshot bumps sequence by 3-4)
	recent = append(recent, now)
	p.clipBurst = recent

	// Only alert if clipboard is hammered continuously across >= 6 distinct intervals in 18s
	if len(recent) >= 6 {
		p.clipBurst = nil
		var ownerPID uint32
		hwnd, _, _ := procGetClipboardOwner.Call()
		if hwnd != 0 {
			procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&ownerPID)))
		}
		a := models.Alert{
			ID:          fmt.Sprintf("ALT-%d", now.UnixNano()),
			Timestamp:   now,
			Category:    "PRIVACY",
			Severity:    models.SeverityMedium,
			Title:       "Actividad anómala continua en el Portapapeles (Posible Clipper)",
			Description: fmt.Sprintf("Se detectaron cambios automáticos continuos en el portapapeles (PID propietario: %d). Riesgo: un clipper puede alterar contraseñas o direcciones copiadas.", ownerPID),
			PID:         ownerPID,
			Score:       55,
		}
		if p.onAlert != nil {
			go p.onAlert(a)
		}
	}
}

func findActiveConsentApps(basePath string) []string {
	var active []string
	checkSubkeys(basePath, &active)
	checkSubkeys(basePath+`\NonPackaged`, &active)
	return active
}

func checkSubkeys(path string, out *[]string) {
	subPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	var hKey uintptr
	if ret, _, _ := procRegOpenKeyExW.Call(hkcu, uintptr(unsafe.Pointer(subPtr)), 0, keyRead, uintptr(unsafe.Pointer(&hKey))); ret != 0 {
		return
	}
	defer procRegCloseKey.Call(hKey)

	for i := uint32(0); i < 200; i++ {
		nameBuf := make([]uint16, 256)
		nameLen := uint32(len(nameBuf))
		r, _, _ := procRegEnumKeyExW.Call(hKey, uintptr(i), uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)), 0, 0, 0, 0)
		if r != 0 {
			break
		}
		subName := syscall.UTF16ToString(nameBuf[:nameLen])
		if subName == "NonPackaged" {
			continue
		}
		fullSub := path + `\` + subName
		if isConsentKeyActive(fullSub) {
			clean := strings.ReplaceAll(subName, "#", `\`)
			parts := strings.Split(clean, `\`)
			*out = append(*out, parts[len(parts)-1])
		}
	}
}

func isConsentKeyActive(subPath string) bool {
	subPtr, err := syscall.UTF16PtrFromString(subPath)
	if err != nil {
		return false
	}
	var hKey uintptr
	if ret, _, _ := procRegOpenKeyExW.Call(hkcu, uintptr(unsafe.Pointer(subPtr)), 0, keyRead, uintptr(unsafe.Pointer(&hKey))); ret != 0 {
		return false
	}
	defer procRegCloseKey.Call(hKey)

	startVal, ok1 := readRegQword(hKey, "LastUsedTimeStart")
	stopVal, ok2 := readRegQword(hKey, "LastUsedTimeStop")
	return ok1 && ok2 && startVal > 0 && stopVal == 0
}

func readRegQword(hKey uintptr, name string) (uint64, bool) {
	namePtr, _ := syscall.UTF16PtrFromString(name)
	var valType uint32
	var buf [8]byte
	size := uint32(len(buf))
	r, _, _ := procRegQueryValueEx.Call(hKey, uintptr(unsafe.Pointer(namePtr)), 0, uintptr(unsafe.Pointer(&valType)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 || size != 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(buf[:]), true
}
