package shields

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

type IPReputation struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
	ISP     string `json:"isp"`
	Org     string `json:"org"`
	Proxy   bool   `json:"proxy"`
	Hosting bool   `json:"hosting"`
	Risk    string `json:"risk"` // LOW, MEDIUM, HIGH
	Note    string `json:"note"`
}

var (
	repMu    sync.RWMutex
	repCache = make(map[string]IPReputation)
)

// LookupIP returns cached geolocation and risk reputation for an external IP.
func LookupIP(ipStr string) IPReputation {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return IPReputation{IP: ipStr, Country: "Inválida", Risk: "LOW"}
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return IPReputation{IP: ipStr, Country: "Red Local (LAN)", ISP: "Privada", Risk: "LOW", Note: "Dirección interna"}
	}

	repMu.RLock()
	if cached, ok := repCache[ipStr]; ok {
		repMu.RUnlock()
		return cached
	}
	repMu.RUnlock()

	client := &http.Client{Timeout: 5 * time.Second}
	url := fmt.Sprintf("http://ip-api.com/json/%s?fields=status,country,isp,org,proxy,hosting", ipStr)
	resp, err := client.Get(url)
	if err != nil {
		return IPReputation{IP: ipStr, Country: "Sin conexión", Risk: "LOW", Note: "No se pudo consultar GeoIP"}
	}
	defer resp.Body.Close()

	var raw struct {
		Status  string `json:"status"`
		Country string `json:"country"`
		ISP     string `json:"isp"`
		Org     string `json:"org"`
		Proxy   bool   `json:"proxy"`
		Hosting bool   `json:"hosting"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil || raw.Status != "success" {
		return IPReputation{IP: ipStr, Country: "Desconocido", Risk: "LOW"}
	}

	risk := "LOW"
	note := "Tráfico externo estándar"
	if raw.Proxy {
		risk = "HIGH"
		note = "IP identificada como Proxy / VPN / Nodo anónimo"
	} else if raw.Hosting {
		risk = "MEDIUM"
		note = "Servidor VPS / Datacenter (verificar si es legítimo)"
	}

	res := IPReputation{
		IP:      ipStr,
		Country: raw.Country,
		ISP:     raw.ISP,
		Org:     raw.Org,
		Proxy:   raw.Proxy,
		Hosting: raw.Hosting,
		Risk:    risk,
		Note:    note,
	}

	repMu.Lock()
	if len(repCache) > 500 {
		repCache = make(map[string]IPReputation)
	}
	repCache[ipStr] = res
	repMu.Unlock()

	return res
}
