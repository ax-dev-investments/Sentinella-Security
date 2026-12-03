package soc

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"sentinella/internal/ai"
	"sentinella/internal/config"
	"sentinella/internal/models"
	"sentinella/internal/response"
	"sentinella/internal/shields"
)

type CaseStatus string

const (
	StatusInvestigating CaseStatus = "INVESTIGATING"
	StatusEscalated     CaseStatus = "ESCALATED"
	StatusDismissed     CaseStatus = "DISMISSED"
)

type AgentVote struct {
	Agent      string    `json:"agent"`
	Verdict    string    `json:"verdict"` // THREAT, SUSPICIOUS, BENIGN
	Confidence int       `json:"confidence"`
	Summary    string    `json:"summary"`
	Timestamp  time.Time `json:"timestamp"`
}

type SecurityCase struct {
	ID               string       `json:"id"`
	Key              string       `json:"key"`
	CreatedAt        time.Time    `json:"created_at"`
	UpdatedAt        time.Time    `json:"updated_at"`
	Status           CaseStatus   `json:"status"`
	Alert            models.Alert `json:"alert"`
	Occurrences      int          `json:"occurrences"`
	FinalScore       int          `json:"final_score"`
	ConsensusReason  string       `json:"consensus_reason"`
	DigitalSignature string       `json:"digital_signature,omitempty"`
	Votes            []AgentVote  `json:"votes"`
	Timeline         []string     `json:"timeline"`
}

type CouncilStats struct {
	TotalCases    int `json:"total_cases"`
	Investigating int `json:"investigating"`
	Escalated     int `json:"escalated"`
	Dismissed     int `json:"dismissed"`
}

type EscalateCallback func(alert models.Alert)

type Council struct {
	mu         sync.RWMutex
	cases      []*SecurityCase
	activeKeys map[string]*SecurityCase
	onEscalate EscalateCallback
}

var (
	k32             = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess = k32.NewProc("OpenProcess")
	procCloseHandle = k32.NewProc("CloseHandle")
)

var trustedSigners = []string{
	"microsoft", "google", "adobe", "apple", "whatsapp", "meta platforms",
	"nvidia", "intel", "amd", "discord", "valve", "github", "jetbrains",
	"mozilla", "brave", "logitech", "realtek", "hp inc", "dell", "lenovo",
}

func NewCouncil(onEscalate EscalateCallback) *Council {
	return &Council{
		cases:      make([]*SecurityCase, 0, 100),
		activeKeys: make(map[string]*SecurityCase),
		onEscalate: onEscalate,
	}
}

// Submit receives a raw suspicion from any Sentinella sensor and assigns it to the 3-agent SOC council.
func (c *Council) Submit(alert models.Alert) {
	key := buildCaseKey(alert)
	now := time.Now()

	c.mu.Lock()
	if existing, ok := c.activeKeys[key]; ok && now.Sub(existing.UpdatedAt) < 10*time.Minute {
		existing.Occurrences++
		existing.UpdatedAt = now
		existing.Timeline = append(existing.Timeline, fmt.Sprintf("[%s] Sospecha repetida (#%d): %s", now.Format("15:04:05"), existing.Occurrences, alert.Title))
		c.mu.Unlock()
		return
	}

	sc := &SecurityCase{
		ID:          fmt.Sprintf("SOC-%d", now.UnixNano()),
		Key:         key,
		CreatedAt:   now,
		UpdatedAt:   now,
		Status:      StatusInvestigating,
		Alert:       alert,
		Occurrences: 1,
		FinalScore:  alert.Score,
		Votes:       []AgentVote{},
		Timeline: []string{
			fmt.Sprintf("[%s] Sospecha recibida (%s, score inicial %d/100): %s", now.Format("15:04:05"), alert.Category, alert.Score, alert.Title),
		},
	}
	c.cases = append([]*SecurityCase{sc}, c.cases...)
	if len(c.cases) > 150 {
		c.cases = c.cases[:150]
	}
	c.activeKeys[key] = sc
	c.mu.Unlock()

	go c.investigateCase(sc)
}

func (c *Council) GetCases() ([]SecurityCase, CouncilStats) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]SecurityCase, 0, len(c.cases))
	var stats CouncilStats
	stats.TotalCases = len(c.cases)

	for _, sc := range c.cases {
		cp := *sc
		cp.Votes = append([]AgentVote(nil), sc.Votes...)
		cp.Timeline = append([]string(nil), sc.Timeline...)
		out = append(out, cp)
		switch sc.Status {
		case StatusInvestigating:
			stats.Investigating++
		case StatusEscalated:
			stats.Escalated++
		case StatusDismissed:
			stats.Dismissed++
		}
	}
	return out, stats
}

func (c *Council) OverrideStatus(caseID string, status CaseStatus) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, sc := range c.cases {
		if sc.ID == caseID {
			sc.Status = status
			sc.UpdatedAt = time.Now()
			sc.Timeline = append(sc.Timeline, fmt.Sprintf("[%s] Estado ajustado manualmente por el usuario a %s", time.Now().Format("15:04:05"), status))
			return nil
		}
	}
	return fmt.Errorf("caso SOC no encontrado")
}

func (c *Council) investigateCase(sc *SecurityCase) {
	// --- AGENTE 1: INVESTIGADOR DE EVIDENCIA ---
	invVote, sig := runInvestigator(sc.Alert)
	c.appendVote(sc, invVote, sig, fmt.Sprintf("🕵️ Investigador completó análisis (%s, %d%%)", invVote.Verdict, invVote.Confidence))

	// --- AGENTE 3: ESCÉPTICO (FILTRO DE FALSOS POSITIVOS) ---
	skepVote := runSkeptic(sc.Alert, sig)
	c.appendVote(sc, skepVote, "", fmt.Sprintf("⚖️ Escéptico evaluó legitimidad (%s, %d%%)", skepVote.Verdict, skepVote.Confidence))

	// --- AGENTE 2: RASTREADOR EN EL TIEMPO ---
	// Fast-track critical attacks (>= 90) without waiting; otherwise observe for 12 seconds
	fastTrack := sc.Alert.Score >= 90
	if !fastTrack {
		c.appendTimeline(sc, "⏱️ Rastreador observando evolución durante 12 segundos antes de decidir...")
		time.Sleep(12 * time.Second)
	}
	c.mu.RLock()
	occ := sc.Occurrences
	c.mu.RUnlock()
	trackVote := runTracker(sc.Alert, occ, fastTrack)
	c.appendVote(sc, trackVote, "", fmt.Sprintf("⏱️ Rastreador finalizó seguimiento (%s, %d ocurrencias)", trackVote.Verdict, occ))

	// --- ÁRBITRO DE CONSENSO ---
	finalScore, decision, reason, aiVote := runArbiter(sc.Alert, invVote, trackVote, skepVote, sig, occ)
	if aiVote != nil {
		c.appendVote(sc, *aiVote, "", "🧠 Árbitro IA emitió voto de desempate")
	}

	c.mu.Lock()
	sc.FinalScore = finalScore
	sc.Status = decision
	sc.ConsensusReason = reason
	sc.UpdatedAt = time.Now()
	sc.Timeline = append(sc.Timeline, fmt.Sprintf("[%s] Consenso final: %s (Score %d/100) — %s", time.Now().Format("15:04:05"), decision, finalScore, reason))
	escalatedAlert := sc.Alert
	escalatedAlert.Score = finalScore
	escalatedAlert.Severity = ai.SeverityFromScore(finalScore)
	escalatedAlert.Description = fmt.Sprintf("%s | Consenso SOC: %s", sc.Alert.Description, reason)
	c.mu.Unlock()

	if decision == StatusEscalated {
		if c.onEscalate != nil {
			c.onEscalate(escalatedAlert)
		}
		if escalatedAlert.Severity == models.SeverityHigh || escalatedAlert.Severity == models.SeverityCritical {
			response.SendToast("Sentinella SOC — Amenaza Confirmada", escalatedAlert.Title)
		}
	}
}

func runInvestigator(a models.Alert) (AgentVote, string) {
	var notes []string
	verdict := "SUSPICIOUS"
	conf := a.Score
	sig := ""

	if a.ExePath != "" {
		if _, err := os.Stat(a.ExePath); err == nil {
			sig = checkAuthenticodeSigner(a.ExePath)
			if sig != "" {
				notes = append(notes, "Firma digital: "+sig)
			} else {
				notes = append(notes, "Ejecutable SIN firma digital verificada")
				conf += 15
			}
		}
	}

	if a.RemoteIP != "" {
		rep := shields.LookupIP(a.RemoteIP)
		notes = append(notes, fmt.Sprintf("IP %s (%s, %s, Riesgo %s)", a.RemoteIP, rep.Country, rep.ISP, rep.Risk))
		if rep.Risk == "HIGH" {
			conf += 20
		}
	}

	if a.Category == "RANSOMWARE" || (a.Category == "WIFI" && a.Score >= 80) {
		verdict = "THREAT"
		notes = append(notes, "Indicador de ataque de alto impacto")
	} else if conf >= 70 {
		verdict = "THREAT"
	} else if conf < 35 {
		verdict = "BENIGN"
	}

	if conf > 100 {
		conf = 100
	}
	if len(notes) == 0 {
		notes = append(notes, fmt.Sprintf("Evidencia técnica inicial: %s (score %d/100)", a.Category, a.Score))
	}

	return AgentVote{
		Agent:      "🕵️ Investigador",
		Verdict:    verdict,
		Confidence: conf,
		Summary:    strings.Join(notes, " • "),
		Timestamp:  time.Now(),
	}, sig
}

func runSkeptic(a models.Alert, signer string) AgentVote {
	lowerSig := strings.ToLower(signer)
	lowerPath := strings.ToLower(a.ExePath)

	for _, ts := range trustedSigners {
		if lowerSig != "" && strings.Contains(lowerSig, ts) {
			return AgentVote{
				Agent:      "⚖️ Escéptico",
				Verdict:    "BENIGN",
				Confidence: 85,
				Summary:    fmt.Sprintf("Archivo firmado válidamente por fabricante confiable (%s). Probable falso positivo.", signer),
				Timestamp:  time.Now(),
			}
		}
	}

	if strings.HasPrefix(lowerPath, `c:\program files\`) || strings.HasPrefix(lowerPath, `c:\windows\system32\`) {
		if a.CommandLine == "" && a.Score < 75 {
			return AgentVote{
				Agent:      "⚖️ Escéptico",
				Verdict:    "BENIGN",
				Confidence: 65,
				Summary:    "Ubicado en carpeta protegida del sistema/Program Files sin línea de comandos maliciosa.",
				Timestamp:  time.Now(),
			}
		}
	}

	if a.Category == "PRIVACY" && a.Score <= 55 {
		return AgentVote{
			Agent:      "⚖️ Escéptico",
			Verdict:    "BENIGN",
			Confidence: 60,
			Summary:    "Evento de privacidad/portapapeles que podría ser acción legítima del usuario (videollamada, capturas o copiar/pegar).",
			Timestamp:  time.Now(),
		}
	}

	if a.Category == "USB" && a.Score < 40 {
		return AgentVote{
			Agent:      "⚖️ Escéptico",
			Verdict:    "BENIGN",
			Confidence: 75,
			Summary:    "Unidad USB sin archivos ejecutables ni scripts sospechosos en raíz.",
			Timestamp:  time.Now(),
		}
	}

	return AgentVote{
		Agent:      "⚖️ Escéptico",
		Verdict:    "SUSPICIOUS",
		Confidence: 40,
		Summary:    "No se encontraron pruebas claras de legitimidad que descarten la sospecha.",
		Timestamp:  time.Now(),
	}
}

func runTracker(a models.Alert, occurrences int, fastTrack bool) AgentVote {
	if fastTrack {
		return AgentVote{
			Agent:      "⏱️ Rastreador",
			Verdict:    "THREAT",
			Confidence: 92,
			Summary:    "Vía rápida activada por severidad crítica: requiere atención inmediata sin esperar.",
			Timestamp:  time.Now(),
		}
	}

	var notes []string
	verdict := "SUSPICIOUS"
	conf := 50

	if occurrences >= 2 {
		verdict = "THREAT"
		conf = 80
		notes = append(notes, fmt.Sprintf("Comportamiento persistente: se repitió %d veces durante el seguimiento", occurrences))
	} else {
		notes = append(notes, "Ocurrió una sola vez durante la ventana de seguimiento")
		conf = 35
		verdict = "BENIGN"
	}

	if a.PID > 4 {
		if isProcessAlive(a.PID) {
			notes = append(notes, fmt.Sprintf("El proceso PID %d sigue activo en memoria", a.PID))
			if a.Score >= 55 {
				verdict = "SUSPICIOUS"
				conf = 65
			}
		} else {
			notes = append(notes, fmt.Sprintf("El proceso PID %d ya terminó por sí solo", a.PID))
		}
	}

	return AgentVote{
		Agent:      "⏱️ Rastreador",
		Verdict:    verdict,
		Confidence: conf,
		Summary:    strings.Join(notes, " • "),
		Timestamp:  time.Now(),
	}
}

func runArbiter(a models.Alert, inv, track, skep AgentVote, sig string, occ int) (int, CaseStatus, string, *AgentVote) {
	score := a.Score

	// Adjust score based on agent consensus
	if inv.Verdict == "THREAT" {
		score += 10
	} else if inv.Verdict == "BENIGN" {
		score -= 20
	}

	if track.Verdict == "THREAT" {
		score += 15
	} else if track.Verdict == "BENIGN" && occ == 1 {
		score -= 12
	}

	if skep.Verdict == "BENIGN" {
		score -= int(float64(skep.Confidence) * 0.45)
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	var aiVote *AgentVote
	// If ambiguous (35-70) and cloud/local LLM is configured, consult AI Arbiter for tie-breaking
	cfg := config.Get()
	if score >= 35 && score <= 70 && (cfg.AIProvider == "gemini" || cfg.AIProvider == "ollama") {
		prompt := fmt.Sprintf("Eres el Árbitro SOC. Decide en 2 líneas si esto es AMENAZA o DESCARTABLE.\nEvento: %s\nDetalle: %s\nFirma: %s\nInvestigador: %s\nRastreador: %s\nEscéptico: %s",
			a.Title, a.Description, sig, inv.Summary, track.Summary, skep.Summary)
		if res, engine, err := ai.DeepAnalyze(prompt); err == nil {
			v := "SUSPICIOUS"
			lower := strings.ToLower(res)
			if strings.Contains(lower, "descartable") || strings.Contains(lower, "legítim") || strings.Contains(lower, "falso positivo") {
				v = "BENIGN"
				score -= 20
			} else if strings.Contains(lower, "amenaza") || strings.Contains(lower, "crític") || strings.Contains(lower, "malicios") {
				v = "THREAT"
				score += 15
			}
			aiVote = &AgentVote{
				Agent:      "🧠 Árbitro (" + engine + ")",
				Verdict:    v,
				Confidence: 75,
				Summary:    res,
				Timestamp:  time.Now(),
			}
		}
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	if score >= 55 {
		return score, StatusEscalated, fmt.Sprintf("Consenso de riesgo real (%d/100): escalado al usuario para revisión o contención.", score), aiVote
	}
	return score, StatusDismissed, fmt.Sprintf("Descartado automáticamente (%d/100): los agentes determinaron bajo riesgo o actividad legítima.", score), aiVote
}

func (c *Council) appendVote(sc *SecurityCase, v AgentVote, sig string, logLine string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sc.Votes = append(sc.Votes, v)
	if sig != "" {
		sc.DigitalSignature = sig
	}
	sc.UpdatedAt = time.Now()
	sc.Timeline = append(sc.Timeline, fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), logLine))
}

func (c *Council) appendTimeline(sc *SecurityCase, logLine string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sc.UpdatedAt = time.Now()
	sc.Timeline = append(sc.Timeline, fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), logLine))
}

func buildCaseKey(a models.Alert) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s", a.Category, a.ProcessName, a.ExePath, a.RemoteIP, a.DeviceMAC)
}

func isProcessAlive(pid uint32) bool {
	h, _, _ := procOpenProcess.Call(0x1000, 0, uintptr(pid))
	if h == 0 {
		return false
	}
	procCloseHandle.Call(h)
	return true
}

func checkAuthenticodeSigner(path string) string {
	clean := strings.ReplaceAll(path, "'", "''")
	cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
		fmt.Sprintf("$s = Get-AuthenticodeSignature '%s' -ErrorAction SilentlyContinue; if ($s -and $s.Status -eq 'Valid') { $s.SignerCertificate.Subject }", clean))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	subj := strings.TrimSpace(string(out))
	if subj == "" {
		return ""
	}
	// Extract CN=... for readability
	for _, part := range strings.Split(subj, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "CN=") {
			return strings.TrimPrefix(part, "CN=")
		}
	}
	return subj
}
