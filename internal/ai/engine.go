package ai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sentinella/internal/config"
	"sentinella/internal/models"
)

var offensiveTools = map[string]string{
	"mimikatz.exe":   "Herramienta conocida de extracción de credenciales en memoria (Mimikatz)",
	"nmap.exe":       "Escáner de red y puertos ofensivo/auditoría (Nmap)",
	"masscan.exe":    "Escáner masivo de puertos a alta velocidad (Masscan)",
	"nc.exe":         "Netcat: herramienta de shells inversas y transferencia de red",
	"ncat.exe":       "Ncat: utilidad de red usada frecuentemente para shells inversas",
	"netcat.exe":     "Netcat: posible shell inversa o túnel de red",
	"hydra.exe":      "Herramienta de ataques de fuerza bruta (Hydra)",
	"procdump.exe":   "Volcado de memoria de procesos (usado a veces para volcar LSASS)",
	"psexec.exe":     "Ejecución remota de procesos (PsExec - movimiento lateral)",
	"psexec64.exe":   "Ejecución remota de procesos (PsExec64 - movimiento lateral)",
	"rubeus.exe":     "Herramienta de ataque a Kerberos (Rubeus)",
	"sharphound.exe": "Recolección de Active Directory (BloodHound/SharpHound)",
	"chisel.exe":     "Túnel TCP/UDP sobre HTTP (posible pivoteo de red)",
	"frpc.exe":       "Cliente de proxy inverso (posible exposición de red interna)",
	"ngrok.exe":      "Túnel hacia internet que expone servicios locales",
	"lazagne.exe":    "Herramienta de recuperación/robo de contraseñas locales",
	"meterpreter":    "Payload de explotación remota (Metasploit)",
	"cobaltstrike":   "Framework de comando y control (Cobalt Strike)",
}

var suspiciousCmdPatterns = []struct {
	Pattern string
	Score   int
	Reason  string
}{
	{"-encodedcommand", 45, "PowerShell ejecutando comando codificado en Base64 (técnica común de ofuscación)"},
	{" -enc ", 45, "PowerShell con parámetro -enc (comando ofuscado)"},
	{"downloadstring", 40, "Descarga y ejecución de script directamente en memoria (fileless)"},
	{"invoke-expression", 35, "Ejecución dinámica de código en PowerShell (IEX)"},
	{"iex(", 35, "Ejecución dinámica de código en PowerShell (IEX)"},
	{"-executionpolicy bypass", 25, "Intento de evadir la política de ejecución de scripts de Windows"},
	{"-ep bypass", 25, "Intento de evadir la política de ejecución de scripts"},
	{"-windowstyle hidden", 30, "Ejecución oculta sin ventana visible"},
	{"-w hidden", 30, "Ejecución oculta sin ventana visible"},
	{"vssadmin delete shadows", 90, "ALERTA RANSOMWARE: Intento de borrar copias de seguridad (Volume Shadow Copies)"},
	{"wbadmin delete catalog", 85, "ALERTA RANSOMWARE: Intento de eliminar catálogo de copias de seguridad"},
	{"bcdedit /set {default} recoveryenabled no", 85, "ALERTA RANSOMWARE: Desactivación de recuperación de Windows"},
	{"certutil -urlcache", 55, "Uso de certutil (LOLBin) para descargar archivos remotos"},
	{"certutil.exe -urlcache", 55, "Uso de certutil (LOLBin) para descargar archivos remotos"},
	{"bitsadmin /transfer", 45, "Uso de bitsadmin para descargar carga útil en segundo plano"},
	{"mshta http", 65, "Ejecución remota de payload HTA vía mshta.exe"},
	{"regsvr32 /s /n /u", 60, "Técnica Squiblydoo (regsvr32) para evadir AppLocker/antivirus"},
	{"sekurlsa::", 95, "Comando directo de extracción de credenciales de Mimikatz"},
	{"lsass", 35, "Interacción sospechosa con el proceso de credenciales LSASS"},
	{"add-mppreference -exclusion", 75, "Intento de añadir exclusión en Windows Defender"},
}

var suspiciousPorts = map[uint16]string{
	4444:  "Puerto clásico de Metasploit / shell inversa",
	4445:  "Puerto frecuente de shell inversa / C2",
	1337:  "Puerto frecuente de backdoors y herramientas ofensivas",
	31337: "Puerto clásico de troyanos / backdoors",
	6667:  "Puerto IRC (usado históricamente por botnets)",
	9001:  "Puerto común de nodo Tor / túnel C2",
	9050:  "Proxy Tor SOCKS activo",
	5555:  "Puerto ADB / posible acceso remoto expuesto",
}

var devTrustedPathFragments = []string{
	`\appdata\local\programs\antigravity\`,
	`\.gemini\antigravity\`,
	`\program files\go\`,
	`\program files\nodejs\`,
	`\program files\git\`,
	`\program files\android\`,
	`\go-build`,
}

var devTrustedNames = map[string]bool{
	"sentinella.exe":               true,
	"antigravity.exe":              true,
	"language_server_windows_x64.exe": true,
	"go.exe":                       true,
	"gofmt.exe":                    true,
	"git.exe":                      true,
	"gh.exe":                       true,
	"adb.exe":                      true,
}

// AnalyzeProcess runs fast local heuristics (Tier 1 & 2, ~0ms) on a process.
func AnalyzeProcess(p *models.ProcessInfo) (int, []string) {
	myPID := uint32(os.Getpid())
	if p.PID == myPID || p.PPID == myPID {
		p.Trusted = true
		return 0, nil
	}

	if config.IsTrustedProcess(p.Name) || (p.ExePath != "" && config.IsTrustedProcess(p.ExePath)) {
		p.Trusted = true
		return 0, nil
	}

	lowerName := strings.ToLower(p.Name)
	lowerPath := strings.ToLower(p.ExePath)
	lowerCmd := strings.ToLower(p.CommandLine)

	// Automatically trust Antigravity IDE, its agents/workspace, Sentinella itself, and standard dev toolchains
	if devTrustedNames[lowerName] {
		p.Trusted = true
		return 0, nil
	}
	for _, frag := range devTrustedPathFragments {
		if (lowerPath != "" && strings.Contains(lowerPath, frag)) ||
			(lowerCmd != "" && strings.Contains(lowerCmd, `\.gemini\antigravity\`)) {
			p.Trusted = true
			return 0, nil
		}
	}

	score := 0
	var reasons []string

	// 1. Check known offensive/recon tools (exact match for .exe names to avoid false positives like *Sync.exe matching nc.exe)
	for tool, desc := range offensiveTools {
		if strings.HasSuffix(tool, ".exe") {
			if lowerName == tool {
				score += 70
				reasons = append(reasons, desc)
				break
			}
		} else if strings.Contains(lowerName, tool) {
			score += 70
			reasons = append(reasons, desc)
			break
		}
	}

	// 2. Check suspicious command-line patterns (LOLBins / Ransomware / Obfuscation)
	if lowerCmd != "" {
		for _, pat := range suspiciousCmdPatterns {
			if strings.Contains(lowerCmd, pat.Pattern) {
				score += pat.Score
				reasons = append(reasons, pat.Reason)
			}
		}
	}

	// 3. Check suspicious execution paths
	if lowerPath != "" {
		if strings.Contains(lowerPath, `\appdata\local\temp\`) ||
			strings.Contains(lowerPath, `\windows\temp\`) {
			score += 30
			reasons = append(reasons, "Ejecutable corriendo desde una carpeta temporal (Temp)")
		} else if strings.Contains(lowerPath, `\users\public\`) {
			score += 35
			reasons = append(reasons, "Ejecutable corriendo desde C:\\Users\\Public (ubicación frecuente de malware)")
		} else if strings.Contains(lowerPath, `\$recycle.bin\`) {
			score += 65
			reasons = append(reasons, "Ejecutable corriendo desde la Papelera de Reciclaje")
		}

		// Double extension trick (e.g. factura.pdf.exe)
		base := filepath.Base(lowerPath)
		if strings.HasSuffix(base, ".pdf.exe") || strings.HasSuffix(base, ".doc.exe") ||
			strings.HasSuffix(base, ".docx.exe") || strings.HasSuffix(base, ".jpg.exe") {
			score += 80
			reasons = append(reasons, "Posible engaño de doble extensión (.pdf.exe / .doc.exe)")
		}

		// Check Shannon entropy only if already slightly suspicious to keep CPU near 0%
		if score >= 25 {
			if ent, err := fileEntropy(p.ExePath); err == nil && ent > 7.35 {
				score += 20
				reasons = append(reasons, fmt.Sprintf("Entropía muy alta (%.2f/8.0): ejecutable posiblemente empaquetado u ofuscado", ent))
			}
		}
	}

	if score > 100 {
		score = 100
	}
	return score, reasons
}

// AnalyzeConnection evaluates an active network connection locally.
func AnalyzeConnection(c *models.ConnectionInfo) (int, string) {
	if c.RemoteIP == "" || c.RemoteIP == "0.0.0.0" || c.RemoteIP == "127.0.0.1" || c.RemoteIP == "::1" {
		return 0, ""
	}
	if reason, ok := suspiciousPorts[c.RemotePort]; ok {
		return 65, fmt.Sprintf("Conexión saliente al puerto %d: %s", c.RemotePort, reason)
	}
	return 0, ""
}

// SeverityFromScore maps 0-100 risk score to Severity.
func SeverityFromScore(score int) models.Severity {
	switch {
	case score >= 80:
		return models.SeverityCritical
	case score >= 60:
		return models.SeverityHigh
	case score >= 35:
		return models.SeverityMedium
	case score >= 15:
		return models.SeverityLow
	default:
		return models.SeverityInfo
	}
}

// DeepAnalyze runs Tier 3 AI analysis (Gemini, Ollama, or detailed local heuristic report) on demand.
func DeepAnalyze(prompt string) (string, string, error) {
	cfg := config.Get()

	switch strings.ToLower(cfg.AIProvider) {
	case "gemini":
		if cfg.GeminiAPIKey != "" {
			res, err := callGemini(cfg.GeminiAPIKey, cfg.GeminiModel, prompt)
			if err == nil {
				return res, "Gemini (" + cfg.GeminiModel + ")", nil
			}
			// Fallback to local heuristic report if Gemini fails
			return localAIReport(prompt, fmt.Sprintf("Nota: Gemini no respondió (%v). Usando análisis local.\n\n", err)), "Heurística Local (Fallback)", nil
		}
	case "ollama":
		res, err := callOllama(cfg.OllamaURL, cfg.OllamaModel, prompt)
		if err == nil {
			return res, "Ollama (" + cfg.OllamaModel + ")", nil
		}
		return localAIReport(prompt, fmt.Sprintf("Nota: Ollama no disponible en %s (%v). Usando análisis local.\n\n", cfg.OllamaURL, err)), "Heurística Local (Fallback)", nil
	}

	return localAIReport(prompt, ""), "Motor Heurístico Sentinella", nil
}

func callGemini(apiKey, model, prompt string) (string, error) {
	url := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s", model, apiKey)
	systemPrompt := "Eres Sentinella AI, un analista experto en ciberseguridad para Windows y redes domésticas. Responde SIEMPRE en español, de forma concisa y estructurada en 3 puntos: 1) Qué es y nivel de riesgo real, 2) Por qué podría ser malicioso o legítimo, 3) Acción recomendada concreta."

	payload := map[string]any{
		"contents": []map[string]any{
			{
				"parts": []map[string]string{
					{"text": systemPrompt + "\n\nDatos a analizar:\n" + prompt},
				},
			},
		},
	}
	body, _ := json.Marshal(payload)

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(respBytes))
	}

	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("respuesta vacía de Gemini")
	}
	return parsed.Candidates[0].Content.Parts[0].Text, nil
}

func callOllama(baseURL, model, prompt string) (string, error) {
	url := strings.TrimRight(baseURL, "/") + "/api/generate"
	systemPrompt := "Eres Sentinella AI, analista de ciberseguridad. Responde en español en 3 puntos breves: 1) Diagnóstico y riesgo, 2) Explicación, 3) Acción recomendada."

	payload := map[string]any{
		"model":  model,
		"prompt": systemPrompt + "\n\n" + prompt,
		"stream": false,
	}
	body, _ := json.Marshal(payload)

	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Response string `json:"response"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", err
	}
	return parsed.Response, nil
}

func localAIReport(contextText, prefix string) string {
	lower := strings.ToLower(contextText)
	var findings []string
	recommendation := "Monitorear la actividad. Si reconoces el programa o dispositivo, puedes marcarlo como confiable."

	if strings.Contains(lower, "vssadmin") || strings.Contains(lower, "ransomware") {
		findings = append(findings, "Comportamiento crítico compatible con Ransomware intentando destruir copias de seguridad.")
		recommendation = "ACCIÓN INMEDIATA: Terminar el proceso y enviar el ejecutable a cuarentena ahora mismo."
	}
	if strings.Contains(lower, "encodedcommand") || strings.Contains(lower, "-enc") || strings.Contains(lower, "downloadstring") {
		findings = append(findings, "Script ofuscado o descarga directa en memoria (técnica fileless para evadir antivirus).")
		recommendation = "Verificar si tú lanzaste este script. Si no lo reconoces, terminar el proceso de inmediato."
	}
	if strings.Contains(lower, "mimikatz") || strings.Contains(lower, "lsass") {
		findings = append(findings, "Posible intento de robo de credenciales del sistema.")
		recommendation = "Terminar el proceso, poner en cuarentena el binario y cambiar contraseñas críticas."
	}
	if strings.Contains(lower, "temp") || strings.Contains(lower, "users\\public") {
		findings = append(findings, "Ejecución desde una ruta temporal o pública, habitual en instaladores no verificados o droppers.")
		recommendation = "Si no estás instalando software legítimo en este momento, termina el proceso y ponlo en cuarentena."
	}
	if strings.Contains(lower, "telnet") || strings.Contains(lower, "puerto 23") || strings.Contains(lower, "554") || strings.Contains(lower, "445") {
		findings = append(findings, "Dispositivo en red local exponiendo puertos de alto riesgo (Telnet, SMB o cámara RTSP).")
		recommendation = "Cambiar contraseñas por defecto del dispositivo, desactivar Telnet/UPnP en el router y aislar dispositivos IoT."
	}
	if strings.Contains(lower, "desconocido") || strings.Contains(lower, "nuevo dispositivo") {
		findings = append(findings, "Se detectó una dirección MAC nueva que no estaba registrada en tu red local.")
		recommendation = "Comprobar si es un teléfono/equipo tuyo o de un visitante; si no, cambiar la clave WiFi o bloquear su MAC en el router."
	}
	if strings.Contains(lower, "evil twin") || strings.Contains(lower, "deauth") || strings.Contains(lower, "arp spoofing") || strings.Contains(lower, "mitm") {
		findings = append(findings, "Señal de ataque inalámbrico activo (Evil Twin, desautenticación WiFi o suplantación ARP/MITM).")
		recommendation = "Desconectarte de redes WiFi abiertas o duplicadas, usar VPN si es urgente, y verificar la MAC real de tu router."
	}

	if len(findings) == 0 {
		findings = append(findings, "Actividad inusual detectada por las reglas heurísticas locales de Sentinella.")
	}

	return fmt.Sprintf(
		"%s**1) Diagnóstico Local:**\n- %s\n\n**2) Acción Recomendada:**\n- %s\n\n*Tip: Puedes activar Gemini API o Ollama en la pestaña Configuración IA para análisis semántico avanzado.*",
		prefix,
		strings.Join(findings, "\n- "),
		recommendation,
	)
}

func fileEntropy(path string) (float64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	// Sample up to first 64KB to stay ultra-fast
	buf := make([]byte, 65536)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}

	var counts [256]float64
	for _, b := range buf[:n] {
		counts[b]++
	}
	total := float64(n)
	entropy := 0.0
	for _, c := range counts {
		if c > 0 {
			p := c / total
			entropy -= p * math.Log2(p)
		}
	}
	return entropy, nil
}
