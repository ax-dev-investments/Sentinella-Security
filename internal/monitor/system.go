package monitor

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"sentinella/internal/ai"
	"sentinella/internal/models"
	"sentinella/internal/response"
)

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procCreateToolhelp32Snapshot   = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW            = kernel32.NewProc("Process32FirstW")
	procProcess32NextW             = kernel32.NewProc("Process32NextW")
	procOpenProcess                = kernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle                = kernel32.NewProc("CloseHandle")

	iphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")

	advapi32           = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW  = advapi32.NewProc("RegOpenKeyExW")
	procRegEnumValueW  = advapi32.NewProc("RegEnumValueW")
	procRegCloseKey    = advapi32.NewProc("RegCloseKey")
)

const (
	th32csSnapProcess              = 0x00000002
	processQueryLimitedInformation = 0x1000
	afInet                         = 2
	tcpTableOwnerPidAll            = 5

	hkeyCurrentUser  = 0x80000001
	hkeyLocalMachine = 0x80000002
	keyQueryValue    = 0x0001
	keyEnumSubKeys   = 0x0008
	keyRead          = 0x20019
)

type processEntry32W struct {
	Size              uint32
	Usage             uint32
	ProcessID         uint32
	DefaultHeapID     uintptr
	ModuleID          uint32
	Threads           uint32
	ParentProcessID   uint32
	PriClassBase      int32
	Flags             uint32
	ExeFile           [260]uint16
}

type mibTcpRowOwnerPid struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

var tcpStates = map[uint32]string{
	1:  "CLOSED",
	2:  "LISTEN",
	3:  "SYN_SENT",
	4:  "SYN_RCVD",
	5:  "ESTABLISHED",
	6:  "FIN_WAIT1",
	7:  "FIN_WAIT2",
	8:  "CLOSE_WAIT",
	9:  "CLOSING",
	10: "LAST_ACK",
	11: "TIME_WAIT",
	12: "DELETE_TCB",
}

var lolbinNames = map[string]bool{
	"powershell.exe": true,
	"pwsh.exe":       true,
	"cmd.exe":        true,
	"wscript.exe":    true,
	"cscript.exe":    true,
	"mshta.exe":      true,
	"certutil.exe":   true,
	"regsvr32.exe":   true,
	"bitsadmin.exe":  true,
	"wmic.exe":       true,
	"rundll32.exe":   true,
	"vssadmin.exe":   true,
}

type AlertCallback func(alert models.Alert)

type SystemMonitor struct {
	mu           sync.RWMutex
	processes    map[uint32]*models.ProcessInfo
	connections  []models.ConnectionInfo
	persistence  map[string]models.PersistenceItem
	alertedKeys  map[string]time.Time
	onAlert      AlertCallback
	currentUser  string
	hostname     string
	stopCh       chan struct{}
	initialized  bool
}

func NewSystemMonitor(onAlert AlertCallback) *SystemMonitor {
	host, _ := os.Hostname()
	usr := "LocalUser"
	if u, err := user.Current(); err == nil {
		usr = u.Username
	}
	return &SystemMonitor{
		processes:   make(map[uint32]*models.ProcessInfo),
		persistence: make(map[string]models.PersistenceItem),
		alertedKeys: make(map[string]time.Time),
		onAlert:     onAlert,
		currentUser: usr,
		hostname:    host,
		stopCh:      make(chan struct{}),
	}
}

func (m *SystemMonitor) Start() {
	// Initial baseline scan
	m.scanProcesses()
	m.scanConnections()
	m.scanPersistence(true)
	m.initialized = true

	// Fast low-overhead process & connection ticker (every 2.5s -> <0.2% CPU)
	go func() {
		procTicker := time.NewTicker(2500 * time.Millisecond)
		persTicker := time.NewTicker(15 * time.Second)
		defer procTicker.Stop()
		defer persTicker.Stop()

		for {
			select {
			case <-procTicker.C:
				m.scanProcesses()
				m.scanConnections()
			case <-persTicker.C:
				m.scanPersistence(false)
			case <-m.stopCh:
				return
			}
		}
	}()
}

func (m *SystemMonitor) Stop() {
	close(m.stopCh)
}

func (m *SystemMonitor) GetProcesses() []models.ProcessInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	list := make([]models.ProcessInfo, 0, len(m.processes))
	for _, p := range m.processes {
		list = append(list, *p)
	}
	return list
}

func (m *SystemMonitor) GetConnections() []models.ConnectionInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.ConnectionInfo, len(m.connections))
	copy(out, m.connections)
	return out
}

func (m *SystemMonitor) GetPersistence() []models.PersistenceItem {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.PersistenceItem, 0, len(m.persistence))
	for _, item := range m.persistence {
		out = append(out, item)
	}
	return out
}

func (m *SystemMonitor) Hostname() string    { return m.hostname }
func (m *SystemMonitor) CurrentUser() string { return m.currentUser }

func (m *SystemMonitor) scanProcesses() {
	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == uintptr(syscall.InvalidHandle) || snap == 0 {
		return
	}
	defer procCloseHandle.Call(snap)

	var entry processEntry32W
	entry.Size = uint32(unsafe.Sizeof(entry))

	ret, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	if ret == 0 {
		return
	}

	seen := make(map[uint32]bool)
	var newProcs []*models.ProcessInfo

	m.mu.Lock()
	for {
		pid := entry.ProcessID
		seen[pid] = true

		if _, exists := m.processes[pid]; !exists {
			name := syscall.UTF16ToString(entry.ExeFile[:])
			exePath := queryProcessPath(pid)
			p := &models.ProcessInfo{
				PID:       pid,
				PPID:      entry.ParentProcessID,
				Name:      name,
				ExePath:   exePath,
				Username:  m.currentUser,
				FirstSeen: time.Now(),
			}
			m.processes[pid] = p
			newProcs = append(newProcs, p)
		}

		ret, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&entry)))
		if ret == 0 {
			break
		}
	}

	// Remove exited processes
	for pid := range m.processes {
		if !seen[pid] {
			delete(m.processes, pid)
		}
	}
	m.mu.Unlock()

	// Analyze newly discovered processes outside lock
	myPID := uint32(os.Getpid())
	for _, p := range newProcs {
		if p.PID == myPID || p.PPID == myPID || m.isAntigravityDescendant(p.PPID) {
			m.mu.Lock()
			p.Trusted = true
			m.mu.Unlock()
			continue
		}
		lowerName := strings.ToLower(p.Name)
		// Only fetch command line for newly spawned LOLBins/shells after initial baseline
		if m.initialized && lolbinNames[lowerName] {
			p.CommandLine = queryCommandLine(p.PID)
		}
		score, reasons := ai.AnalyzeProcess(p)
		m.mu.Lock()
		p.RiskScore = score
		p.RiskReasons = reasons
		m.mu.Unlock()

		if score >= 35 {
			alertKey := fmt.Sprintf("PROC:%d:%s", p.PID, p.Name)
			if m.shouldAlert(alertKey, 5*time.Minute) {
				sev := ai.SeverityFromScore(score)
				alert := models.Alert{
					ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
					Timestamp:   time.Now(),
					Category:    "PROCESS",
					Severity:    sev,
					Title:       fmt.Sprintf("Proceso sospechoso detectado: %s (PID %d)", p.Name, p.PID),
					Description: strings.Join(reasons, " | "),
					Score:       score,
					PID:         p.PID,
					ProcessName: p.Name,
					ExePath:     p.ExePath,
					CommandLine: p.CommandLine,
				}
				m.emitAlert(alert)
			}
		}
	}
}

func (m *SystemMonitor) scanConnections() {
	var size uint32
	procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPidAll, 0)
	if size == 0 {
		return
	}

	buf := make([]byte, size)
	ret, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		tcpTableOwnerPidAll,
		0,
	)
	if ret != 0 {
		return
	}

	numEntries := binary.LittleEndian.Uint32(buf[:4])
	rowSize := unsafe.Sizeof(mibTcpRowOwnerPid{})
	conns := make([]models.ConnectionInfo, 0, numEntries)

	m.mu.RLock()
	procMap := make(map[uint32]string, len(m.processes))
	for pid, p := range m.processes {
		procMap[pid] = p.Name
	}
	m.mu.RUnlock()

	for i := uint32(0); i < numEntries; i++ {
		offset := 4 + uintptr(i)*rowSize
		if offset+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibTcpRowOwnerPid)(unsafe.Pointer(&buf[offset]))
		stateName := tcpStates[row.State]
		if stateName == "" {
			stateName = fmt.Sprintf("STATE_%d", row.State)
		}

		localIP := uint32ToIP(row.LocalAddr)
		remoteIP := uint32ToIP(row.RemoteAddr)
		localPort := ntohs(uint16(row.LocalPort))
		remotePort := ntohs(uint16(row.RemotePort))
		if row.State == 2 { // LISTEN
			remoteIP = "0.0.0.0"
			remotePort = 0
		}

		procName := procMap[row.OwningPid]
		if procName == "" {
			procName = fmt.Sprintf("PID_%d", row.OwningPid)
		}

		ci := models.ConnectionInfo{
			Protocol:    "TCP",
			LocalIP:     localIP,
			LocalPort:   localPort,
			RemoteIP:    remoteIP,
			RemotePort:  remotePort,
			State:       stateName,
			PID:         row.OwningPid,
			ProcessName: procName,
			Username:    m.currentUser,
		}

		score, reason := ai.AnalyzeConnection(&ci)
		ci.RiskScore = score
		ci.RiskReason = reason

		if score >= 50 && stateName == "ESTABLISHED" {
			alertKey := fmt.Sprintf("CONN:%d:%s:%d", ci.PID, ci.RemoteIP, ci.RemotePort)
			if m.shouldAlert(alertKey, 10*time.Minute) {
				alert := models.Alert{
					ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
					Timestamp:   time.Now(),
					Category:    "NETWORK",
					Severity:    ai.SeverityFromScore(score),
					Title:       fmt.Sprintf("Conexión sospechosa: %s -> %s:%d", ci.ProcessName, ci.RemoteIP, ci.RemotePort),
					Description: reason,
					Score:       score,
					PID:         ci.PID,
					ProcessName: ci.ProcessName,
					RemoteIP:    ci.RemoteIP,
					RemotePort:  ci.RemotePort,
				}
				m.emitAlert(alert)
			}
		}

		conns = append(conns, ci)
	}

	m.mu.Lock()
	m.connections = conns
	m.mu.Unlock()
}

func (m *SystemMonitor) scanPersistence(baseline bool) {
	keys := []struct {
		Root uintptr
		Path string
		Label string
	}{
		{hkeyCurrentUser, `Software\Microsoft\Windows\CurrentVersion\Run`, `HKCU\...\Run`},
		{hkeyLocalMachine, `Software\Microsoft\Windows\CurrentVersion\Run`, `HKLM\...\Run`},
	}

	current := make(map[string]models.PersistenceItem)
	for _, k := range keys {
		vals := readRegistryStrings(k.Root, k.Path)
		for name, val := range vals {
			lower := strings.ToLower(val)
			risky := strings.Contains(lower, `\temp\`) ||
				strings.Contains(lower, `\users\public\`) ||
				strings.Contains(lower, "powershell") ||
				strings.Contains(lower, "mshta") ||
				strings.Contains(lower, "wscript")
			keyID := k.Label + "::" + name
			current[keyID] = models.PersistenceItem{
				Location: k.Label,
				Name:     name,
				Value:    val,
				Risky:    risky,
			}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if !baseline {
		for id, item := range current {
			if prev, exists := m.persistence[id]; !exists || prev.Value != item.Value {
				sev := models.SeverityMedium
				score := 55
				if item.Risky {
					sev = models.SeverityHigh
					score = 80
				}
				alert := models.Alert{
					ID:          fmt.Sprintf("ALT-%d", time.Now().UnixNano()),
					Timestamp:   time.Now(),
					Category:    "PERSISTENCE",
					Severity:    sev,
					Title:       fmt.Sprintf("Nuevo programa en inicio de Windows: %s", item.Name),
					Description: fmt.Sprintf("Ubicación: %s | Comando: %s", item.Location, item.Value),
					Score:       score,
					CommandLine: item.Value,
				}
				go m.emitAlert(alert)
			}
		}
	}
	m.persistence = current
}

func (m *SystemMonitor) isAntigravityDescendant(ppid uint32) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cur := ppid
	for depth := 0; depth < 4 && cur > 4; depth++ {
		parent, ok := m.processes[cur]
		if !ok {
			return false
		}
		ln := strings.ToLower(parent.Name)
		lp := strings.ToLower(parent.ExePath)
		if ln == "antigravity.exe" || ln == "language_server_windows_x64.exe" ||
			strings.Contains(lp, `\programs\antigravity\`) || strings.Contains(lp, `\.gemini\antigravity\`) {
			return true
		}
		cur = parent.PPID
	}
	return false
}

func (m *SystemMonitor) shouldAlert(key string, cooldown time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if last, ok := m.alertedKeys[key]; ok && time.Since(last) < cooldown {
		return false
	}
	m.alertedKeys[key] = time.Now()
	return true
}

func (m *SystemMonitor) emitAlert(alert models.Alert) {
	if m.onAlert != nil {
		m.onAlert(alert)
	}
	if alert.Severity == models.SeverityHigh || alert.Severity == models.SeverityCritical {
		response.SendToast("Sentinella Security — "+string(alert.Severity), alert.Title)
	}
}

func queryProcessPath(pid uint32) string {
	if pid <= 4 {
		return ""
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer procCloseHandle.Call(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	ret, _, _ := procQueryFullProcessImageNameW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if ret == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

func queryCommandLine(pid uint32) string {
	cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
		fmt.Sprintf("(Get-CimInstance Win32_Process -Filter 'ProcessId=%d').CommandLine", pid))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func readRegistryStrings(root uintptr, subkey string) map[string]string {
	result := make(map[string]string)
	subkeyPtr, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return result
	}
	var hKey uintptr
	ret, _, _ := procRegOpenKeyExW.Call(root, uintptr(unsafe.Pointer(subkeyPtr)), 0, keyRead, uintptr(unsafe.Pointer(&hKey)))
	if ret != 0 {
		return result
	}
	defer procRegCloseKey.Call(hKey)

	for idx := uint32(0); idx < 256; idx++ {
		nameBuf := make([]uint16, 256)
		nameLen := uint32(len(nameBuf))
		dataBuf := make([]byte, 2048)
		dataLen := uint32(len(dataBuf))
		var valType uint32

		r, _, _ := procRegEnumValueW.Call(
			hKey,
			uintptr(idx),
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(unsafe.Pointer(&nameLen)),
			0,
			uintptr(unsafe.Pointer(&valType)),
			uintptr(unsafe.Pointer(&dataBuf[0])),
			uintptr(unsafe.Pointer(&dataLen)),
		)
		if r != 0 {
			break
		}
		if (valType == 1 || valType == 2) && dataLen >= 2 { // REG_SZ or REG_EXPAND_SZ
			u16 := make([]uint16, dataLen/2)
			for i := 0; i < len(u16); i++ {
				u16[i] = binary.LittleEndian.Uint16(dataBuf[i*2 : i*2+2])
			}
			result[syscall.UTF16ToString(nameBuf[:nameLen])] = syscall.UTF16ToString(u16)
		}
	}
	return result
}

func uint32ToIP(addr uint32) string {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, addr)
	return net.IP(b).String()
}

func ntohs(p uint16) uint16 {
	return (p>>8)&0xff | (p<<8)&0xff00
}
