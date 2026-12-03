package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

type Config struct {
	Port                int      `json:"port"`
	AIProvider          string   `json:"ai_provider"` // "heuristic", "gemini", "ollama"
	GeminiAPIKey        string   `json:"gemini_api_key"`
	GeminiModel         string   `json:"gemini_model"`
	OllamaURL           string   `json:"ollama_url"`
	OllamaModel         string   `json:"ollama_model"`
	WindowsToastEnabled bool     `json:"windows_toast_enabled"`
	AutoScanIntervalMin int      `json:"auto_scan_interval_min"`
	TrustedProcesses    []string `json:"trusted_processes"`
	BlockedIPs          []string `json:"blocked_ips"`
}

var (
	mu         sync.RWMutex
	cfg        *Config
	configPath string
)

func DefaultConfig() *Config {
	return &Config{
		Port:                3095,
		AIProvider:          "heuristic",
		GeminiAPIKey:        "",
		GeminiModel:         "gemini-2.5-flash",
		OllamaURL:           "http://localhost:11434",
		OllamaModel:         "llama3.2",
		WindowsToastEnabled: true,
		AutoScanIntervalMin: 5,
		TrustedProcesses:    []string{},
		BlockedIPs:          []string{},
	}
}

func Load(dataDir string) (*Config, error) {
	mu.Lock()
	defer mu.Unlock()

	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return nil, err
	}
	configPath = filepath.Join(dataDir, "config.json")
	cfg = DefaultConfig()

	data, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			_ = saveLocked()
			return cloneLocked(), nil
		}
		return nil, err
	}

	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if cfg.Port == 0 {
		cfg.Port = 3095
	}
	if cfg.GeminiModel == "" {
		cfg.GeminiModel = "gemini-2.5-flash"
	}
	if cfg.OllamaURL == "" {
		cfg.OllamaURL = "http://localhost:11434"
	}
	if cfg.OllamaModel == "" {
		cfg.OllamaModel = "llama3.2"
	}
	if cfg.AIProvider == "" {
		cfg.AIProvider = "heuristic"
	}
	return cloneLocked(), nil
}

func Get() *Config {
	mu.RLock()
	defer mu.RUnlock()
	if cfg == nil {
		return DefaultConfig()
	}
	return cloneLocked()
}

func Update(fn func(c *Config)) error {
	mu.Lock()
	defer mu.Unlock()
	if cfg == nil {
		cfg = DefaultConfig()
	}
	fn(cfg)
	return saveLocked()
}

func IsTrustedProcess(nameOrPath string) bool {
	mu.RLock()
	defer mu.RUnlock()
	if cfg == nil {
		return false
	}
	for _, t := range cfg.TrustedProcesses {
		if t == nameOrPath {
			return true
		}
	}
	return false
}

func cloneLocked() *Config {
	cp := *cfg
	cp.TrustedProcesses = append([]string(nil), cfg.TrustedProcesses...)
	cp.BlockedIPs = append([]string(nil), cfg.BlockedIPs...)
	return &cp
}

func saveLocked() error {
	if configPath == "" {
		return nil
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(configPath, data, 0600)
}
