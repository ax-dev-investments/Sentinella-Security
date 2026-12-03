package models

import "time"

type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

type Alert struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	Category    string    `json:"category"` // PROCESS, NETWORK, PERSISTENCE, IOT, FILE
	Severity    Severity  `json:"severity"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Score       int       `json:"score"` // 0-100
	PID         uint32    `json:"pid,omitempty"`
	ProcessName string    `json:"process_name,omitempty"`
	ExePath     string    `json:"exe_path,omitempty"`
	CommandLine string    `json:"command_line,omitempty"`
	RemoteIP    string    `json:"remote_ip,omitempty"`
	RemotePort  uint16    `json:"remote_port,omitempty"`
	DeviceMAC   string    `json:"device_mac,omitempty"`
	AIAnalysis  string    `json:"ai_analysis,omitempty"`
	Resolved    bool      `json:"resolved"`
	ActionTaken string    `json:"action_taken,omitempty"`
}

type ProcessInfo struct {
	PID         uint32    `json:"pid"`
	PPID        uint32    `json:"ppid"`
	Name        string    `json:"name"`
	ExePath     string    `json:"exe_path"`
	CommandLine string    `json:"command_line"`
	Username    string    `json:"username"`
	FirstSeen   time.Time `json:"first_seen"`
	RiskScore   int       `json:"risk_score"`
	RiskReasons []string  `json:"risk_reasons,omitempty"`
	Trusted     bool      `json:"trusted"`
}

type ConnectionInfo struct {
	Protocol    string `json:"protocol"`
	LocalIP     string `json:"local_ip"`
	LocalPort   uint16 `json:"local_port"`
	RemoteIP    string `json:"remote_ip"`
	RemotePort  uint16 `json:"remote_port"`
	State       string `json:"state"`
	PID         uint32 `json:"pid"`
	ProcessName string `json:"process_name"`
	Username    string `json:"username,omitempty"`
	RiskScore   int    `json:"risk_score"`
	RiskReason  string `json:"risk_reason,omitempty"`
}

type NetworkDevice struct {
	IP           string    `json:"ip"`
	MAC          string    `json:"mac"`
	Vendor       string    `json:"vendor"`
	Hostname     string    `json:"hostname"`
	DeviceType   string    `json:"device_type"`
	OwnerLabel   string    `json:"owner_label"`
	Trusted      bool      `json:"trusted"`
	Online       bool      `json:"online"`
	IsGateway    bool      `json:"is_gateway"`
	IsLocalHost  bool      `json:"is_local_host"`
	OpenPorts    []PortInfo `json:"open_ports"`
	RiskLevel    Severity  `json:"risk_level"`
	RiskNotes    []string  `json:"risk_notes,omitempty"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	LatencyMs    int64     `json:"latency_ms"`
}

type PortInfo struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Risky   bool   `json:"risky"`
	Note    string `json:"note,omitempty"`
}

type QuarantineItem struct {
	ID             string    `json:"id"`
	OriginalPath   string    `json:"original_path"`
	QuarantinePath string    `json:"quarantine_path"`
	Reason         string    `json:"reason"`
	Timestamp      time.Time `json:"timestamp"`
}

type PersistenceItem struct {
	Location string `json:"location"`
	Name     string `json:"name"`
	Value    string `json:"value"`
	Risky    bool   `json:"risky"`
}

type SystemStats struct {
	Hostname          string    `json:"hostname"`
	CurrentUser       string    `json:"current_user"`
	UptimeSeconds     int64     `json:"uptime_seconds"`
	AgentMemoryMB     float64   `json:"agent_memory_mb"`
	Goroutines        int       `json:"goroutines"`
	TotalProcesses    int       `json:"total_processes"`
	ActiveConnections int       `json:"active_connections"`
	NetworkDevices    int       `json:"network_devices"`
	ActiveAlerts      int       `json:"active_alerts"`
	SecurityStatus    string    `json:"security_status"` // PROTECTED, WARNING, DANGER
	LastNetworkScan   time.Time `json:"last_network_scan"`
	AIProvider        string    `json:"ai_provider"`
}

type WiFiNetwork struct {
	SSID       string    `json:"ssid"`
	BSSID      string    `json:"bssid"`
	Vendor     string    `json:"vendor"`
	Signal     int       `json:"signal"`
	Channel    string    `json:"channel"`
	Auth       string    `json:"auth"`
	Encryption string    `json:"encryption"`
	RadioType  string    `json:"radio_type"`
	Connected  bool      `json:"connected"`
	IsEvilTwin bool      `json:"is_evil_twin"`
	RiskLevel  Severity  `json:"risk_level"`
	RiskNotes  []string  `json:"risk_notes,omitempty"`
	LastSeen   time.Time `json:"last_seen"`
}

type WiFiStatus struct {
	InterfaceName   string        `json:"interface_name"`
	State           string        `json:"state"`
	ConnectedSSID   string        `json:"connected_ssid"`
	ConnectedBSSID  string        `json:"connected_bssid"`
	Signal          int           `json:"signal"`
	Channel         string        `json:"channel"`
	Auth            string        `json:"auth"`
	GatewayIP       string        `json:"gateway_ip"`
	GatewayMAC      string        `json:"gateway_mac"`
	ARPStatus       string        `json:"arp_status"` // SAFE, MITM_ALERT
	ARPMessage      string        `json:"arp_message"`
	DeauthCount     int           `json:"deauth_count"`
	PermissionError string        `json:"permission_error,omitempty"`
	Scanning        bool          `json:"scanning"`
	LastScan        time.Time     `json:"last_scan"`
	Networks        []WiFiNetwork `json:"networks"`
}
