package response

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"sentinella/internal/config"
	"sentinella/internal/models"
)

var (
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess      = kernel32.NewProc("OpenProcess")
	procTerminateProcess = kernel32.NewProc("TerminateProcess")
	procCloseHandle      = kernel32.NewProc("CloseHandle")

	quarantineMu   sync.Mutex
	quarantineDir  string
	quarantineFile string

	toastMu   sync.Mutex
	lastToast time.Time
)

const processTerminate = 0x0001

func Init(dataDir string) error {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	quarantineDir = filepath.Join(dataDir, "quarantine")
	quarantineFile = filepath.Join(quarantineDir, "index.json")
	return os.MkdirAll(quarantineDir, 0755)
}

// SendToast triggers a native Windows notification asynchronously (rate-limited to avoid spam).
func SendToast(title, message string) {
	if !config.Get().WindowsToastEnabled {
		return
	}
	toastMu.Lock()
	if time.Since(lastToast) < 4*time.Second {
		toastMu.Unlock()
		return
	}
	lastToast = time.Now()
	toastMu.Unlock()

	go func() {
		cleanTitle := sanitizePS(title)
		cleanMsg := sanitizePS(message)
		script := fmt.Sprintf(`
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast><visual><binding template="ToastText02"><text id="1">%s</text><text id="2">%s</text></binding></visual></toast>')
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Sentinella Security')
$notifier.Show($toast)
`, cleanTitle, cleanMsg)
		cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = cmd.Run()
	}()
}

func sanitizePS(s string) string {
	s = strings.ReplaceAll(s, "'", "")
	s = strings.ReplaceAll(s, "\"", "")
	s = strings.ReplaceAll(s, "<", "")
	s = strings.ReplaceAll(s, ">", "")
	s = strings.ReplaceAll(s, "&", "y")
	if len(s) > 140 {
		s = s[:140] + "..."
	}
	return s
}

// KillProcess terminates a Windows process by PID.
func KillProcess(pid uint32) error {
	if pid <= 4 {
		return fmt.Errorf("no se permite terminar procesos críticos del kernel (PID %d)", pid)
	}
	h, _, err := procOpenProcess.Call(uintptr(processTerminate), 0, uintptr(pid))
	if h == 0 {
		return fmt.Errorf("no se pudo abrir el proceso %d (requiere permisos de administrador si es del sistema): %v", pid, err)
	}
	defer procCloseHandle.Call(h)

	r, _, err := procTerminateProcess.Call(h, 1)
	if r == 0 {
		return fmt.Errorf("no se pudo terminar el proceso %d: %v", pid, err)
	}
	return nil
}

// BlockIP adds inbound and outbound Windows Firewall rules to block a remote IP.
func BlockIP(ip string) error {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || parsed.IsLoopback() {
		return fmt.Errorf("IP inválida o protegida: %s", ip)
	}
	ruleBase := "Sentinella_Block_" + strings.ReplaceAll(parsed.String(), ":", "_")

	for _, dir := range []string{"out", "in"} {
		cmd := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			"name="+ruleBase+"_"+dir,
			"dir="+dir,
			"action=block",
			"remoteip="+parsed.String(),
		)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("error aplicando regla Firewall (ejecuta Sentinella como Administrador): %s", strings.TrimSpace(string(out)))
		}
	}

	_ = config.Update(func(c *config.Config) {
		for _, existing := range c.BlockedIPs {
			if existing == parsed.String() {
				return
			}
		}
		c.BlockedIPs = append(c.BlockedIPs, parsed.String())
	})
	return nil
}

// UnblockIP removes Windows Firewall rules created by Sentinella for an IP.
func UnblockIP(ip string) error {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return fmt.Errorf("IP inválida: %s", ip)
	}
	ruleBase := "Sentinella_Block_" + strings.ReplaceAll(parsed.String(), ":", "_")
	for _, dir := range []string{"out", "in"} {
		cmd := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleBase+"_"+dir)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = cmd.Run()
	}

	_ = config.Update(func(c *config.Config) {
		var next []string
		for _, existing := range c.BlockedIPs {
			if existing != parsed.String() {
				next = append(next, existing)
			}
		}
		c.BlockedIPs = next
	})
	return nil
}

// QuarantineFile isolates a suspicious file into data/quarantine/.
func QuarantineFile(filePath, reason string) (*models.QuarantineItem, error) {
	if filePath == "" {
		return nil, fmt.Errorf("ruta de archivo vacía")
	}
	lower := strings.ToLower(filePath)
	if strings.HasPrefix(lower, `c:\windows\system32\`) || strings.HasPrefix(lower, `c:\windows\syswow64\`) {
		return nil, fmt.Errorf("protección activa: no se permite mover archivos del núcleo de Windows a cuarentena")
	}

	quarantineMu.Lock()
	defer quarantineMu.Unlock()

	if _, err := os.Stat(filePath); err != nil {
		return nil, fmt.Errorf("archivo no encontrado: %v", err)
	}

	id := fmt.Sprintf("Q-%d", time.Now().UnixNano())
	destName := id + "_" + filepath.Base(filePath) + ".quarantined"
	destPath := filepath.Join(quarantineDir, destName)

	if err := os.Rename(filePath, destPath); err != nil {
		return nil, fmt.Errorf("no se pudo mover el archivo (puede estar en uso, termina el proceso primero): %v", err)
	}

	item := models.QuarantineItem{
		ID:             id,
		OriginalPath:   filePath,
		QuarantinePath: destPath,
		Reason:         reason,
		Timestamp:      time.Now(),
	}

	items := loadQuarantineLocked()
	items = append([]models.QuarantineItem{item}, items...)
	_ = saveQuarantineLocked(items)
	return &item, nil
}

// ListQuarantine returns all quarantined files.
func ListQuarantine() []models.QuarantineItem {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	return loadQuarantineLocked()
}

// RestoreQuarantine moves a quarantined file back to its original location.
func RestoreQuarantine(id string) error {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()

	items := loadQuarantineLocked()
	var remaining []models.QuarantineItem
	found := false

	for _, item := range items {
		if item.ID == id {
			found = true
			if err := os.Rename(item.QuarantinePath, item.OriginalPath); err != nil {
				return fmt.Errorf("error restaurando archivo: %v", err)
			}
		} else {
			remaining = append(remaining, item)
		}
	}
	if !found {
		return fmt.Errorf("elemento de cuarentena no encontrado")
	}
	return saveQuarantineLocked(remaining)
}

func loadQuarantineLocked() []models.QuarantineItem {
	data, err := os.ReadFile(quarantineFile)
	if err != nil {
		return []models.QuarantineItem{}
	}
	var items []models.QuarantineItem
	_ = json.Unmarshal(data, &items)
	return items
}

func saveQuarantineLocked(items []models.QuarantineItem) error {
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(quarantineFile, data, 0600)
}
