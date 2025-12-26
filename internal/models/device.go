package models

import "time"

// Device represents a discovered network device
type Device struct {
	IP           string    `json:"ip"`
	IPv6         string    `json:"ipv6,omitempty"`
	MAC          string    `json:"mac,omitempty"`
	Vendor       string    `json:"vendor,omitempty"`       // MAC vendor (Apple, Logitech, etc.)
	Hostname     string    `json:"hostname,omitempty"`     // mDNS/Bonjour name
	BonjourName  string    `json:"bonjour_name,omitempty"` // Service instance name
	Services     []string  `json:"services,omitempty"`     // Discovered services (_hap, _airplay, etc.)
	Ports        []int     `json:"ports,omitempty"`        // Open ports (22, 80, 443, etc.)
	Model        string    `json:"model,omitempty"`        // Device model if discoverable
	Subnet       string    `json:"subnet"`
	Source       string    `json:"source"`        // "arp", "mdns", "agent", "manual", "tailscale"
	DiscoveredBy string    `json:"discovered_by"` // hostname of scanner that found this
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	IsTailscale  bool      `json:"is_tailscale"`
	Notes        string    `json:"notes,omitempty"`
}

// DeviceReport is sent by scanners/agents to the server
type DeviceReport struct {
	Devices    []Device `json:"devices"`
	ReporterID string   `json:"reporter_id"` // hostname of the reporter
}
