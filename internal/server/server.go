package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/citi94/scantail/internal/models"
)

// Vendor cache - persisted to file in data directory
var vendorCache = make(map[string]string)
var vendorCacheMu sync.RWMutex
var vendorCacheFile string

// Default data directory - can be overridden
var DataDir = "/var/lib/scantail"

// Server holds the device database and HTTP handlers
type Server struct {
	devices         map[string]*models.Device // keyed by IP
	mu              sync.RWMutex
	port            int
	dataFile        string
	lastTrigger     time.Time // last time a scan was triggered
	lastPortTrigger time.Time // last time a port scan was triggered
	triggerMu       sync.RWMutex
}

// New creates a new server instance
func New(port int) *Server {
	s := &Server{
		devices:  make(map[string]*models.Device),
		port:     port,
		dataFile: filepath.Join(DataDir, "devices.json"),
	}

	// Initialize vendor cache file path
	vendorCacheFile = filepath.Join(DataDir, "vendor-cache.json")
	loadVendorCache()
	if len(vendorCache) > 0 {
		log.Printf("Loaded %d vendor cache entries from %s", len(vendorCache), vendorCacheFile)
	}

	// Load existing data
	if err := s.load(); err != nil {
		log.Printf("Note: Could not load existing data: %v", err)
	} else if len(s.devices) > 0 {
		log.Printf("Loaded %d devices from %s", len(s.devices), s.dataFile)
	}

	return s
}

// Run starts the HTTP server
func (s *Server) Run() error {
	mux := http.NewServeMux()

	// API endpoints
	mux.HandleFunc("/api/devices", s.handleDevices)
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/trigger", s.handleTrigger)

	// Web UI
	mux.HandleFunc("/", s.handleUI)

	addr := fmt.Sprintf(":%d", s.port)
	log.Printf("Starting scantail server on %s", addr)
	log.Printf("Data file: %s", s.dataFile)
	return http.ListenAndServe(addr, s.withTailscaleCheck(mux))
}

// handleTrigger handles scan trigger requests
func (s *Server) handleTrigger(w http.ResponseWriter, r *http.Request) {
	// Check for port scan trigger via query param
	scanPorts := r.URL.Query().Get("ports") == "true"

	switch r.Method {
	case http.MethodPost:
		s.triggerMu.Lock()
		if scanPorts {
			s.lastPortTrigger = time.Now()
			log.Printf("Port scan triggered via web UI")
		} else {
			s.lastTrigger = time.Now()
			log.Printf("Scan triggered via web UI")
		}
		s.triggerMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "triggered"})
	case http.MethodGet:
		// Check if trigger is pending (used by scanners to poll)
		s.triggerMu.RLock()
		trigger := s.lastTrigger
		portTrigger := s.lastPortTrigger
		s.triggerMu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"triggered":      !trigger.IsZero() && time.Since(trigger) < 30*time.Second,
			"port_triggered": !portTrigger.IsZero() && time.Since(portTrigger) < 30*time.Second,
			"since":          time.Since(trigger).Seconds(),
		})
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// load reads devices from the data file
func (s *Server) load() error {
	data, err := os.ReadFile(s.dataFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // No data file yet, that's OK
		}
		return err
	}

	var devices []models.Device
	if err := json.Unmarshal(data, &devices); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range devices {
		dev := d // copy
		s.devices[d.IP] = &dev
	}
	return nil
}

// save writes devices to the data file
func (s *Server) save() error {
	s.mu.RLock()
	devices := make([]models.Device, 0, len(s.devices))
	for _, d := range s.devices {
		devices = append(devices, *d)
	}
	s.mu.RUnlock()

	data, err := json.MarshalIndent(devices, "", "  ")
	if err != nil {
		return err
	}

	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(s.dataFile), 0755); err != nil {
		return err
	}

	return os.WriteFile(s.dataFile, data, 0644)
}

// withTailscaleCheck wraps handler to only allow Tailscale IPs
func (s *Server) withTailscaleCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract client IP
		clientIP := r.RemoteAddr
		if colonIdx := strings.LastIndex(clientIP, ":"); colonIdx != -1 {
			clientIP = clientIP[:colonIdx]
		}
		clientIP = strings.Trim(clientIP, "[]") // Handle IPv6

		// Allow localhost for local testing
		if clientIP == "127.0.0.1" || clientIP == "::1" {
			next.ServeHTTP(w, r)
			return
		}

		// Check if it's a Tailscale IP (100.x.x.x range)
		ip := net.ParseIP(clientIP)
		if ip == nil {
			http.Error(w, "Invalid IP", http.StatusForbidden)
			return
		}

		// Tailscale uses 100.64.0.0/10 (CGNAT range)
		tailscaleNet := &net.IPNet{
			IP:   net.ParseIP("100.64.0.0"),
			Mask: net.CIDRMask(10, 32),
		}

		if !tailscaleNet.Contains(ip) {
			log.Printf("Rejected connection from non-Tailscale IP: %s", clientIP)
			http.Error(w, "Forbidden: Tailscale only", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.listDevices(w, r)
	case http.MethodPost:
		s.reportDevices(w, r)
	case http.MethodDelete:
		s.deleteDevice(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	// Optional subnet filter
	subnetFilter := r.URL.Query().Get("subnet")

	devices := make([]models.Device, 0, len(s.devices))
	for _, d := range s.devices {
		if subnetFilter != "" && d.Subnet != subnetFilter {
			continue
		}
		devices = append(devices, *d)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(devices)
}

func (s *Server) reportDevices(w http.ResponseWriter, r *http.Request) {
	var report models.DeviceReport
	if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	s.mu.Lock()

	now := time.Now()
	for _, d := range report.Devices {
		existing, exists := s.devices[d.IP]
		if exists {
			// Update existing device
			existing.LastSeen = now
			existing.DiscoveredBy = report.ReporterID
			if d.Hostname != "" {
				existing.Hostname = d.Hostname
			}
			if d.MAC != "" {
				existing.MAC = d.MAC
			}
			if d.Vendor != "" {
				existing.Vendor = d.Vendor
			}
			if d.IPv6 != "" {
				existing.IPv6 = d.IPv6
			}
			if len(d.Services) > 0 {
				existing.Services = d.Services
			}
			if len(d.Ports) > 0 {
				existing.Ports = d.Ports
			}
		} else {
			// New device
			d.FirstSeen = now
			d.LastSeen = now
			d.DiscoveredBy = report.ReporterID
			s.devices[d.IP] = &d
		}
	}
	s.mu.Unlock()

	// Enrich devices with vendor info (non-blocking)
	go s.enrichVendors()

	// Save to disk (non-blocking)
	go func() {
		if err := s.save(); err != nil {
			log.Printf("Warning: Could not save devices: %v", err)
		}
	}()

	log.Printf("Received %d devices from %s", len(report.Devices), report.ReporterID)
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]int{"received": len(report.Devices)})
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		http.Error(w, "Missing ip parameter", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.devices[ip]; !exists {
		http.Error(w, "Device not found", http.StatusNotFound)
		return
	}

	delete(s.devices, ip)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	s.mu.RLock()
	deviceCount := len(s.devices)
	s.mu.RUnlock()

	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Scantail</title>
    <style>
        * { box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            margin: 0; padding: 20px;
            background: linear-gradient(135deg, #0f0f1a 0%%, #1a1a2e 100%%);
            color: #e0e0e0;
            min-height: 100vh;
        }
        .container { max-width: 1400px; margin: 0 auto; }
        header {
            display: flex; align-items: center; gap: 20px;
            margin-bottom: 20px; flex-wrap: wrap;
        }
        h1 {
            margin: 0; font-size: 1.8em;
            background: linear-gradient(90deg, #00d9ff, #00ff88);
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
            display: flex; align-items: center; gap: 10px;
        }
        .stats {
            display: flex; gap: 15px;
            background: rgba(255,255,255,0.05);
            padding: 8px 16px; border-radius: 20px;
        }
        .stat { font-size: 0.9em; }
        .stat strong { color: #00d9ff; }
        .controls {
            display: flex; gap: 10px; flex-wrap: wrap;
            margin-bottom: 15px; align-items: center;
        }
        input[type="text"] {
            padding: 10px 16px; width: 250px;
            background: rgba(255,255,255,0.08);
            border: 1px solid rgba(255,255,255,0.1);
            color: #fff; border-radius: 8px;
            transition: all 0.2s;
        }
        input[type="text"]:focus {
            outline: none; border-color: #00d9ff;
            background: rgba(255,255,255,0.12);
        }
        button {
            padding: 10px 18px;
            background: linear-gradient(135deg, #00d9ff, #0099cc);
            color: #000; font-weight: 600;
            border: none; border-radius: 8px;
            cursor: pointer; transition: all 0.2s;
        }
        button:hover { transform: translateY(-1px); box-shadow: 0 4px 12px rgba(0,217,255,0.3); }
        button:disabled { background: #444; color: #888; transform: none; box-shadow: none; }
        button.secondary { background: rgba(255,255,255,0.1); color: #fff; }
        button.secondary:hover { background: rgba(255,255,255,0.2); }
        .subnet-tabs {
            display: flex; gap: 8px; margin-bottom: 15px; flex-wrap: wrap;
        }
        .subnet-tab {
            padding: 8px 16px; background: rgba(255,255,255,0.08);
            border: 1px solid rgba(255,255,255,0.1);
            border-radius: 20px; cursor: pointer;
            font-size: 0.85em; transition: all 0.2s;
        }
        .subnet-tab:hover { background: rgba(255,255,255,0.15); }
        .subnet-tab.active {
            background: linear-gradient(135deg, #00d9ff, #0099cc);
            color: #000; font-weight: 600; border-color: transparent;
        }
        .status { color: #00d9ff; font-size: 0.9em; margin-left: 10px; }
        table {
            width: 100%%; border-collapse: collapse;
            background: rgba(255,255,255,0.03);
            border-radius: 12px; overflow: hidden;
        }
        th {
            padding: 14px 12px; text-align: left;
            background: rgba(0,217,255,0.1);
            color: #00d9ff; font-weight: 600; font-size: 0.85em;
            text-transform: uppercase; letter-spacing: 0.5px;
            border-bottom: 2px solid rgba(0,217,255,0.2);
        }
        td {
            padding: 12px; border-bottom: 1px solid rgba(255,255,255,0.05);
            font-size: 0.9em;
        }
        tr:hover { background: rgba(0,217,255,0.05); }
        tr.stale { opacity: 0.5; }
        .device-name {
            font-weight: 500; color: #fff;
            max-width: 200px; overflow: hidden; text-overflow: ellipsis;
        }
        .device-name small {
            display: block; color: #888; font-weight: 400;
            font-size: 0.85em; margin-top: 2px;
        }
        .ip { font-family: 'SF Mono', Monaco, monospace; color: #00ff88; }
        .ip small { display: block; color: #666; font-size: 0.8em; margin-top: 2px; }
        .mac { font-family: 'SF Mono', Monaco, monospace; color: #888; font-size: 0.85em; }
        .services-wrap { position: relative; }
        .services-full {
            display: none; position: absolute; left: 0; top: 100%%;
            background: #1a1a2e; border: 1px solid #333; border-radius: 8px;
            padding: 8px; z-index: 100; min-width: 150px;
            box-shadow: 0 4px 12px rgba(0,0,0,0.5);
        }
        .services-wrap:hover .services-full { display: block; }
        .vendor { color: #aaa; max-width: 150px; overflow: hidden; text-overflow: ellipsis; }
        .badge {
            display: inline-block; padding: 3px 8px;
            background: rgba(0,217,255,0.15); color: #00d9ff;
            border-radius: 4px; font-size: 0.75em; margin: 1px;
            font-family: 'SF Mono', Monaco, monospace;
        }
        .badge.port { background: rgba(0,255,136,0.15); color: #00ff88; }
        .badge.service { background: rgba(255,170,0,0.15); color: #ffaa00; }
        .time { color: #666; font-size: 0.85em; }
        @media (max-width: 900px) {
            .hide-mobile { display: none; }
            input[type="text"] { width: 100%%; }
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>Scantail</h1>
            <div class="stats">
                <span class="stat"><strong id="device-count">%d</strong> devices</span>
                <span class="stat" id="subnet-stats"></span>
            </div>
        </header>
        <div class="controls">
            <input type="text" id="filter" placeholder="Filter devices..." onkeyup="filterDevices()">
            <button class="secondary" onclick="loadDevices()">Refresh</button>
            <button id="scan-btn" onclick="triggerScan(false)">Scan Now</button>
            <button id="port-btn" onclick="triggerScan(true)">Scan Ports</button>
            <span class="status" id="scan-status"></span>
        </div>
        <div class="subnet-tabs" id="subnet-tabs"></div>
        <table>
            <thead>
                <tr>
                    <th>Device</th>
                    <th>IP Address</th>
                    <th>Vendor</th>
                    <th>MAC</th>
                    <th>Ports</th>
                    <th class="hide-mobile">Services</th>
                    <th class="hide-mobile">Last Seen</th>
                </tr>
            </thead>
            <tbody id="device-list">
                <tr><td colspan="7" style="text-align:center;padding:40px;color:#666">Loading...</td></tr>
            </tbody>
        </table>
    </div>
    <script>
        let allDevices = [];
        let activeSubnet = 'all';

        const portNames = {22:'SSH',80:'HTTP',443:'HTTPS',445:'SMB',548:'AFP',5900:'VNC',8080:'HTTP',3389:'RDP',5000:'UPnP',8384:'Sync',9090:'Web'};

        function ipToNum(ip) {
            return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
        }

        function getDeviceName(d) {
            if (d.bonjour_name && !d.bonjour_name.includes('\\')) return d.bonjour_name;
            if (d.hostname) return d.hostname.replace('.local', '');
            return null;
        }

        function formatService(svc) {
            return svc.replace(/^_/, '').replace(/\._tcp$|\._udp$/, '');
        }

        async function loadDevices() {
            const resp = await fetch('/api/devices');
            allDevices = await resp.json();
            updateSubnetTabs();
            renderDevices();
        }

        function updateSubnetTabs() {
            const subnets = {};
            allDevices.forEach(d => {
                subnets[d.subnet] = (subnets[d.subnet] || 0) + 1;
            });
            const tabs = document.getElementById('subnet-tabs');
            tabs.innerHTML = '<div class="subnet-tab' + (activeSubnet === 'all' ? ' active' : '') + '" onclick="setSubnet(\'all\')">All (' + allDevices.length + ')</div>' +
                Object.entries(subnets).sort().map(([subnet, count]) =>
                    '<div class="subnet-tab' + (activeSubnet === subnet ? ' active' : '') + '" onclick="setSubnet(\'' + subnet + '\')">' + subnet + ' (' + count + ')</div>'
                ).join('');
            document.getElementById('subnet-stats').textContent = Object.keys(subnets).length + ' subnets';
        }

        function setSubnet(subnet) {
            activeSubnet = subnet;
            updateSubnetTabs();
            renderDevices();
        }

        function renderDevices() {
            const filter = document.getElementById('filter').value.toLowerCase();
            let devices = allDevices
                .filter(d => activeSubnet === 'all' || d.subnet === activeSubnet)
                .filter(d => d.mac !== 'ff:ff:ff:ff:ff:ff') // Filter broadcast MAC
                .filter(d => !filter || JSON.stringify(d).toLowerCase().includes(filter))
                .sort((a, b) => ipToNum(a.ip) - ipToNum(b.ip));

            const tbody = document.getElementById('device-list');
            document.getElementById('device-count').textContent = devices.length;

            if (devices.length === 0) {
                tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;padding:40px;color:#666">No devices found</td></tr>';
                return;
            }

            tbody.innerHTML = devices.map(d => {
                const name = getDeviceName(d);
                const lastSeen = new Date(d.last_seen);
                const stale = (Date.now() - lastSeen) > 3600000;
                const ports = d.ports && d.ports.length > 0
                    ? d.ports.map(p => '<span class="badge port">' + (portNames[p] || p) + '</span>').join('')
                    : '<span style="color:#444">-</span>';

                // Services with hover to show all
                let servicesHtml = '<span style="color:#444">-</span>';
                if (d.services && d.services.length > 0) {
                    const shown = d.services.slice(0,3).map(s => '<span class="badge service">' + formatService(s) + '</span>').join('');
                    if (d.services.length > 3) {
                        const allServices = d.services.map(s => '<span class="badge service">' + formatService(s) + '</span>').join(' ');
                        servicesHtml = '<div class="services-wrap">' + shown + '<span class="badge">+' + (d.services.length-3) + '</span><div class="services-full">' + allServices + '</div></div>';
                    } else {
                        servicesHtml = shown;
                    }
                }

                const ipCell = d.ipv6 ? d.ip + '<small>' + d.ipv6 + '</small>' : d.ip;
                const timeAgo = stale ? lastSeen.toLocaleDateString() : lastSeen.toLocaleTimeString();

                return '<tr class="' + (stale ? 'stale' : '') + '">' +
                    '<td class="device-name">' + (name || '<span style="color:#666">Unknown</span>') + (name && d.hostname ? '<small>' + d.hostname + '</small>' : '') + '</td>' +
                    '<td class="ip">' + ipCell + '</td>' +
                    '<td class="vendor" title="' + (d.vendor || '') + '">' + (d.vendor || '-') + '</td>' +
                    '<td class="mac">' + (d.mac || '-') + '</td>' +
                    '<td>' + ports + '</td>' +
                    '<td class="hide-mobile">' + servicesHtml + '</td>' +
                    '<td class="hide-mobile time">' + timeAgo + '</td>' +
                    '</tr>';
            }).join('');
        }

        function filterDevices() { renderDevices(); }

        async function triggerScan(withPorts) {
            const scanBtn = document.getElementById('scan-btn');
            const portBtn = document.getElementById('port-btn');
            const status = document.getElementById('scan-status');
            scanBtn.disabled = true;
            portBtn.disabled = true;
            const url = withPorts ? '/api/trigger?ports=true' : '/api/trigger';
            status.textContent = withPorts ? 'Scanning ports...' : 'Scanning...';
            try {
                await fetch(url, { method: 'POST' });
                const iterations = withPorts ? 12 : 6;
                for (let i = 0; i < iterations; i++) {
                    await new Promise(r => setTimeout(r, 5000));
                    await loadDevices();
                }
                status.textContent = '';
            } catch (e) {
                status.textContent = 'Error: ' + e.message;
            }
            scanBtn.disabled = false;
            portBtn.disabled = false;
        }

        loadDevices();
        setInterval(loadDevices, 30000);
    </script>
</body>
</html>`, deviceCount)
}

// loadVendorCache loads the vendor cache from disk
func loadVendorCache() {
	if vendorCacheFile == "" {
		return
	}
	data, err := os.ReadFile(vendorCacheFile)
	if err != nil {
		return
	}
	vendorCacheMu.Lock()
	defer vendorCacheMu.Unlock()
	json.Unmarshal(data, &vendorCache)
}

// saveVendorCache saves the vendor cache to disk
func saveVendorCache() {
	if vendorCacheFile == "" {
		return
	}
	vendorCacheMu.RLock()
	defer vendorCacheMu.RUnlock()
	data, _ := json.MarshalIndent(vendorCache, "", "  ")
	os.WriteFile(vendorCacheFile, data, 0644)
}

// isLocallyAdministeredMAC checks if a MAC address is locally administered (random/private)
// The second hex digit being 2, 6, A, or E indicates a locally administered address
func isLocallyAdministeredMAC(mac string) bool {
	parts := strings.Split(strings.ToLower(mac), ":")
	if len(parts) < 1 {
		return false
	}
	// Normalize first byte
	first := parts[0]
	if len(first) == 1 {
		first = "0" + first
	}
	if len(first) != 2 {
		return false
	}
	// Check second nibble - if bit 1 is set, it's locally administered
	secondNibble := first[1]
	return secondNibble == '2' || secondNibble == '6' || secondNibble == 'a' || secondNibble == 'e'
}

// Vendor lookup result types
const (
	vendorFound      = "found"
	vendorNotFound   = "not_found"   // 404 - MAC not in database, cache this
	vendorRateLimit  = "rate_limit"  // 429 - try again later, don't cache
	vendorError      = "error"       // other errors, don't cache
	vendorPrivateMAC = "private_mac" // locally administered, mark as such
)

// lookupMACVendor looks up vendor - checks cache first, then API
// Returns (vendor, status)
func lookupMACVendor(mac string) (string, string) {
	// Normalize MAC for cache key
	parts := strings.Split(strings.ToLower(mac), ":")
	if len(parts) < 3 {
		return "", vendorError
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	oui := strings.Join(parts[:3], ":") // Just use OUI (first 3 bytes)

	// Check if locally administered MAC (random/private)
	if isLocallyAdministeredMAC(mac) {
		return "(Private MAC)", vendorPrivateMAC
	}

	// Check cache first
	vendorCacheMu.RLock()
	if vendor, ok := vendorCache[oui]; ok {
		vendorCacheMu.RUnlock()
		return vendor, vendorFound // Cache hit
	}
	vendorCacheMu.RUnlock()

	// Not in cache, try API
	apiKey := os.Getenv("MACVENDORS_API_KEY")
	if apiKey == "" {
		return "", vendorError
	}

	vendor, status := lookupMACVendorAPI(strings.Join(parts, ":"), apiKey)

	// Cache successful lookups and confirmed not-found results
	if status == vendorFound || status == vendorNotFound {
		vendorCacheMu.Lock()
		if status == vendorFound {
			vendorCache[oui] = vendor
		} else {
			vendorCache[oui] = "(Unknown)" // Cache not-found so we don't keep querying
		}
		vendorCacheMu.Unlock()
		saveVendorCache()
	}
	// Don't cache rate limits or errors - we'll retry later

	return vendor, status
}

// lookupMACVendorAPI uses macvendors.com API (plaintext response)
// Returns (vendor, status)
func lookupMACVendorAPI(mac, apiKey string) (string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Normalize MAC - ensure each byte is 2 digits (e.g., "2" -> "02")
	parts := strings.Split(mac, ":")
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	normalizedMAC := strings.Join(parts, ":")

	url := fmt.Sprintf("https://api.macvendors.com/v1/lookup/%s", normalizedMAC)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", vendorError
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "text/plain")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", vendorError
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case 200:
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return "", vendorError
		}
		return strings.TrimSpace(string(body)), vendorFound
	case 404:
		return "", vendorNotFound // MAC not in database
	case 429:
		log.Printf("MAC vendor API rate limited")
		return "", vendorRateLimit
	default:
		return "", vendorError
	}
}

// enrichVendors looks up vendors for devices that don't have one
func (s *Server) enrichVendors() {
	s.mu.RLock()
	// Collect devices needing vendor lookup
	var needsLookup []*models.Device
	for _, d := range s.devices {
		if d.MAC != "" && d.Vendor == "" {
			needsLookup = append(needsLookup, d)
		}
	}
	s.mu.RUnlock()

	if len(needsLookup) == 0 {
		return
	}

	log.Printf("Looking up vendors for %d devices...", len(needsLookup))
	apiCalls := 0
	delay := 500 * time.Millisecond // Start with 2 req/sec

	for i := 0; i < len(needsLookup); i++ {
		d := needsLookup[i]
		vendor, status := lookupMACVendor(d.MAC)

		// Update device vendor based on result
		if vendor != "" {
			s.mu.Lock()
			if dev, ok := s.devices[d.IP]; ok {
				dev.Vendor = vendor
			}
			s.mu.Unlock()
		}

		// Handle different statuses
		switch status {
		case vendorFound, vendorNotFound:
			apiCalls++
			time.Sleep(delay)
		case vendorRateLimit:
			// Back off and retry same device
			log.Printf("Rate limited, backing off for 5 seconds...")
			time.Sleep(5 * time.Second)
			delay = 1 * time.Second // Slow down to 1 req/sec after rate limit
			i--                     // Retry this device
		case vendorPrivateMAC:
			// No API call needed, already handled
		case vendorError:
			// Brief pause before continuing
			time.Sleep(100 * time.Millisecond)
		}
	}
	if apiCalls > 0 {
		log.Printf("Made %d API calls for vendor lookup", apiCalls)
		// Save after enrichment
		go s.save()
	}
}
