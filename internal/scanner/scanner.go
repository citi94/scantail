package scanner

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/citi94/scantail/internal/models"
)

// Verbose controls debug logging
var Verbose bool

// maxConcurrentProcesses limits how many dns-sd/avahi processes run at once
// to prevent pty exhaustion on the system
const maxConcurrentProcesses = 5

// processSemaphore limits concurrent subprocess spawning
var processSemaphore = make(chan struct{}, maxConcurrentProcesses)

// Common ports to scan for services
var commonPorts = []int{
	22,   // SSH
	80,   // HTTP
	443,  // HTTPS
	445,  // SMB
	548,  // AFP
	5900, // VNC
	8080, // HTTP alt
	8443, // HTTPS alt
	3389, // RDP
	5000, // UPnP / Synology
	8384, // Syncthing
	9090, // Prometheus / various
}

// isFilteredAddress returns true if the IP or MAC should be filtered out
func isFilteredAddress(ip, mac string) bool {
	// Filter broadcast MAC
	if mac == "ff:ff:ff:ff:ff:ff" {
		return true
	}
	// Filter network address (.0) and broadcast (.255)
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		if parts[3] == "0" || parts[3] == "255" {
			return true
		}
	}
	return false
}

// scanPorts checks common ports on a device and returns open ones
func scanPorts(ip string) []int {
	var openPorts []int
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, port := range commonPorts {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			address := fmt.Sprintf("%s:%d", ip, p)
			conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond)
			if err == nil {
				conn.Close()
				mu.Lock()
				openPorts = append(openPorts, p)
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()

	return openPorts
}

// Scanner discovers devices on the local network
type Scanner struct {
	subnet string
}

// New creates a new scanner for a subnet
func New(subnet string) *Scanner {
	return &Scanner{subnet: subnet}
}

// Scan discovers devices using multiple methods
func (s *Scanner) Scan() ([]models.Device, error) {
	devices := make(map[string]*models.Device)

	// Method 1: ARP table (IPv4 + MAC)
	arpDevices, err := s.scanARP()
	if err == nil {
		for _, d := range arpDevices {
			devices[d.IP] = &d
		}
	}

	// Method 2: IPv6 neighbor table
	ipv6Map := s.scanIPv6Neighbors()

	// Method 3: mDNS (adds hostnames and services)
	mdnsDevices, err := s.scanMDNS()
	if err == nil {
		for _, d := range mdnsDevices {
			if existing, ok := devices[d.IP]; ok {
				// Merge mDNS info
				if d.Hostname != "" {
					existing.Hostname = d.Hostname
				}
				if d.BonjourName != "" {
					existing.BonjourName = d.BonjourName
				}
				if len(d.Services) > 0 {
					existing.Services = append(existing.Services, d.Services...)
				}
			} else {
				devices[d.IP] = &d
			}
		}
	}

	// Convert map to slice, filtering bad addresses
	result := make([]models.Device, 0, len(devices))
	for _, d := range devices {
		// Filter out network/broadcast addresses
		if isFilteredAddress(d.IP, d.MAC) {
			if Verbose {
				log.Printf("[filter] skipping %s (network/broadcast)", d.IP)
			}
			continue
		}

		d.Subnet = s.subnet
		// Add IPv6 if we found it
		if ipv6, ok := ipv6Map[d.MAC]; ok {
			d.IPv6 = ipv6
		}
		result = append(result, *d)
	}

	return result, nil
}

// ScanWithPorts discovers devices and scans ports on each one
func (s *Scanner) ScanWithPorts() ([]models.Device, error) {
	devices, err := s.Scan()
	if err != nil {
		return nil, err
	}

	if len(devices) == 0 {
		return devices, nil
	}

	log.Printf("Scanning ports on %d devices...", len(devices))
	var wg sync.WaitGroup
	var mu sync.Mutex

	for i := range devices {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ports := scanPorts(devices[idx].IP)
			if len(ports) > 0 {
				mu.Lock()
				devices[idx].Ports = ports
				mu.Unlock()
				if Verbose {
					log.Printf("[ports] %s: %v", devices[idx].IP, ports)
				}
			}
		}(i)
	}
	wg.Wait()

	return devices, nil
}

// scanIPv6Neighbors gets IPv6 addresses from the neighbor table
func (s *Scanner) scanIPv6Neighbors() map[string]string {
	result := make(map[string]string) // MAC -> IPv6

	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command("ndp", "-an")
	} else {
		cmd = exec.Command("ip", "-6", "neigh", "show")
	}

	output, err := cmd.Output()
	if err != nil {
		return result
	}

	// Parse output to extract MAC -> IPv6 mappings
	macPattern := regexp.MustCompile(`([0-9a-fA-F]{1,2}:[0-9a-fA-F]{1,2}:[0-9a-fA-F]{1,2}:[0-9a-fA-F]{1,2}:[0-9a-fA-F]{1,2}:[0-9a-fA-F]{1,2})`)
	ipv6Pattern := regexp.MustCompile(`([0-9a-fA-F:]{3,39})`)

	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		line := scanner.Text()
		macMatch := macPattern.FindString(line)
		ipv6Matches := ipv6Pattern.FindAllString(line, -1)

		if macMatch != "" && len(ipv6Matches) > 0 {
			// Find a valid IPv6 (not the MAC which also matches)
			for _, ip := range ipv6Matches {
				if strings.Contains(ip, "::") || (len(ip) > 10 && !strings.Contains(ip, "-")) {
					// Skip link-local addresses for cleaner output
					if !strings.HasPrefix(strings.ToLower(ip), "fe80") {
						mac := strings.ToLower(macMatch)
						result[mac] = ip
					}
					break
				}
			}
		}
	}

	return result
}

// scanARP reads the ARP table to find devices
func (s *Scanner) scanARP() ([]models.Device, error) {
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.Command("arp", "-a")
		if Verbose {
			log.Printf("[arp] using macOS arp -a")
		}
	} else {
		// Linux: try arp-scan first (better discovery), fall back to ip neigh
		if _, err := exec.LookPath("arp-scan"); err == nil {
			if Verbose {
				log.Printf("[arp] found arp-scan, attempting active scan")
			}
			// Use retry=3 and timeout=1000ms for better discovery
			cmd = exec.Command("sudo", "arp-scan", "-l", "-q", "--retry=3", "--timeout=1000")
			output, err := cmd.Output()
			if err == nil {
				devices, parseErr := parseArpScanOutput(string(output), s.subnet)
				if parseErr == nil {
					if Verbose {
						log.Printf("[arp] arp-scan found %d devices", len(devices))
					}
					return devices, nil
				}
				log.Printf("[arp] arp-scan parse error: %v", parseErr)
			} else {
				// Log why arp-scan failed so we can diagnose
				log.Printf("[arp] arp-scan failed: %v (check sudo permissions)", err)
			}
		} else if Verbose {
			log.Printf("[arp] arp-scan not found, using passive ip neigh")
		}
		// Fallback to ip neigh
		cmd = exec.Command("ip", "neigh", "show")
		if Verbose {
			log.Printf("[arp] falling back to ip neigh show")
		}
	}

	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("arp command failed: %w", err)
	}

	devices, err := parseARPOutput(string(output), s.subnet, runtime.GOOS)
	if Verbose && err == nil {
		log.Printf("[arp] found %d devices via %s", len(devices), cmd.Args[0])
	}
	return devices, err
}

// parseArpScanOutput parses arp-scan output
func parseArpScanOutput(output, subnet string) ([]models.Device, error) {
	var devices []models.Device

	_, cidr, err := net.ParseCIDR(subnet)
	if err != nil {
		return nil, err
	}

	// arp-scan format: IP\tMAC\tVendor
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}

		ipStr := strings.TrimSpace(parts[0])
		mac := strings.TrimSpace(parts[1])

		ip := net.ParseIP(ipStr)
		if ip == nil || !cidr.Contains(ip) {
			continue
		}

		// Skip broadcast address
		if strings.HasSuffix(ipStr, ".255") {
			continue
		}

		devices = append(devices, models.Device{
			IP:     ipStr,
			MAC:    strings.ToLower(mac),
			Source: "arp-scan",
		})
	}

	return devices, nil
}

// parseARPOutput extracts IP and MAC from arp command output
func parseARPOutput(output, subnet, goos string) ([]models.Device, error) {
	var devices []models.Device

	// Parse the subnet to check membership
	_, cidr, err := net.ParseCIDR(subnet)
	if err != nil {
		return nil, err
	}

	// macOS format: hostname (IP) at MAC on interface [ifscope ...]
	// Note: macOS may abbreviate MAC bytes (e.g., 74:24:9f:2:7f:c8 instead of 74:24:9f:02:7f:c8)
	// Linux ip neigh format: IP dev interface lladdr MAC STATE
	macPattern := regexp.MustCompile(`([0-9a-fA-F]{1,2}:[0-9a-fA-F]{1,2}:[0-9a-fA-F]{1,2}:[0-9a-fA-F]{1,2}:[0-9a-fA-F]{1,2}:[0-9a-fA-F]{1,2})`)
	// Match IP in parentheses (macOS) or standalone (Linux)
	ipPattern := regexp.MustCompile(`\(?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\)?`)

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()

		// Skip incomplete/failed entries
		if strings.Contains(line, "incomplete") || strings.Contains(line, "(incomplete)") {
			continue
		}
		if goos == "linux" && (strings.Contains(line, "FAILED") || !strings.Contains(line, "lladdr")) {
			continue
		}

		ipMatches := ipPattern.FindStringSubmatch(line)
		macMatch := macPattern.FindString(line)

		if len(ipMatches) < 2 || macMatch == "" {
			continue
		}
		ipStr := ipMatches[1] // Get the captured group (IP without parentheses)

		ip := net.ParseIP(ipStr)
		if ip == nil || !cidr.Contains(ip) {
			continue
		}

		// Skip broadcast address
		if strings.HasSuffix(ipStr, ".255") {
			continue
		}

		// Normalize MAC address
		mac := strings.ToLower(strings.ReplaceAll(macMatch, "-", ":"))

		devices = append(devices, models.Device{
			IP:     ipStr,
			MAC:    mac,
			Source: "arp",
		})
	}

	return devices, nil
}

// mDNS service types to browse - common ones that reveal device names
var mdnsServices = []string{
	"_hap._tcp",            // HomeKit accessories
	"_homekit._tcp",        // HomeKit
	"_smb._tcp",            // File sharing
	"_afpovertcp._tcp",     // AFP file sharing
	"_airplay._tcp",        // AirPlay (Apple TV, speakers)
	"_raop._tcp",           // AirPlay audio
	"_rfb._tcp",            // VNC/Screen sharing
	"_ssh._tcp",            // SSH
	"_http._tcp",           // Web servers
	"_https._tcp",          // Secure web
	"_printer._tcp",        // Printers
	"_ipp._tcp",            // Internet Printing Protocol
	"_pdl-datastream._tcp", // PDL printers
	"_scanner._tcp",        // Scanners
	"_companion-link._tcp", // Apple Companion
	"_googlecast._tcp",     // Chromecast
	"_spotify-connect._tcp", // Spotify devices
	"_sonos._tcp",          // Sonos speakers
	"_daap._tcp",           // iTunes/DAAP
	"_device-info._tcp",    // Device info
	"_meshcop._udp",        // Thread border routers
	"_matter._tcp",         // Matter devices
	"_sleep-proxy._udp",    // Sleep proxy
}

// scanMDNS uses mDNS/Bonjour to find devices with hostnames
func (s *Scanner) scanMDNS() ([]models.Device, error) {
	if runtime.GOOS == "darwin" {
		return s.scanMDNSDarwin()
	}

	return s.scanMDNSLinux()
}

// scanMDNSLinux uses avahi-browse to discover devices
func (s *Scanner) scanMDNSLinux() ([]models.Device, error) {
	// Check if avahi-browse is available
	if _, err := exec.LookPath("avahi-browse"); err != nil {
		log.Printf("[mdns] avahi-browse not found: %v", err)
		return nil, fmt.Errorf("avahi-browse not installed")
	}

	type deviceInfo struct {
		hostname    string
		bonjourName string
		services    []string
	}

	deviceMap := make(map[string]*deviceInfo) // IP -> info
	var mu sync.Mutex
	var successCount, failCount int
	var countMu sync.Mutex

	// Browse all services in parallel
	var wg sync.WaitGroup
	for _, service := range mdnsServices {
		wg.Add(1)
		go func(svc string) {
			defer wg.Done()

			// Acquire semaphore to limit concurrent processes
			processSemaphore <- struct{}{}
			defer func() { <-processSemaphore }()

			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()

			cmd := exec.CommandContext(ctx, "avahi-browse", "-rpt", svc)
			output, err := cmd.Output()

			// Ensure process is killed if still running
			if cmd.Process != nil {
				cmd.Process.Kill()
			}

			// Track success/failure for diagnostics
			countMu.Lock()
			if err != nil {
				failCount++
				if Verbose {
					if ctx.Err() != nil {
						log.Printf("[mdns] avahi-browse %s: timed out", svc)
					} else {
						log.Printf("[mdns] avahi-browse %s: %v", svc, err)
					}
				}
			} else {
				successCount++
				if Verbose && len(output) > 0 {
					// Count devices found by this service
					lines := 0
					for _, line := range strings.Split(string(output), "\n") {
						if strings.HasPrefix(line, "=") {
							lines++
						}
					}
					if lines > 0 {
						log.Printf("[mdns] avahi-browse %s: found %d responses", svc, lines)
					}
				}
			}
			countMu.Unlock()

			// Parse output
			scanner := bufio.NewScanner(strings.NewReader(string(output)))
			for scanner.Scan() {
				line := scanner.Text()
				if !strings.HasPrefix(line, "=") {
					continue
				}

				parts := strings.Split(line, ";")
				if len(parts) < 8 {
					continue
				}

				// Skip IPv6
				if parts[2] != "IPv4" {
					continue
				}

				bonjourName := parts[3]
				hostname := parts[6]
				ip := parts[7]

				// Skip link-local
				if strings.HasPrefix(ip, "169.254.") {
					continue
				}

				parsedIP := net.ParseIP(ip)
				if parsedIP == nil || parsedIP.To4() == nil {
					continue
				}

				// Decode escaped characters
				bonjourName = strings.ReplaceAll(bonjourName, "\\032", " ")
				bonjourName = strings.ReplaceAll(bonjourName, "\\226\\128\\153", "'")
				bonjourName = strings.ReplaceAll(bonjourName, "\\039", "'")

				mu.Lock()
				if _, ok := deviceMap[ip]; !ok {
					deviceMap[ip] = &deviceInfo{
						hostname:    hostname,
						bonjourName: bonjourName,
						services:    []string{svc},
					}
				} else {
					// Add service if not already tracked
					found := false
					for _, s := range deviceMap[ip].services {
						if s == svc {
							found = true
							break
						}
					}
					if !found {
						deviceMap[ip].services = append(deviceMap[ip].services, svc)
					}
				}
				mu.Unlock()
			}
		}(service)
	}
	wg.Wait()

	// Log summary
	if Verbose {
		log.Printf("[mdns] avahi-browse: %d services succeeded, %d failed, found %d devices",
			successCount, failCount, len(deviceMap))
	}

	// Convert to devices
	var devices []models.Device
	for ip, info := range deviceMap {
		devices = append(devices, models.Device{
			IP:          ip,
			Hostname:    info.hostname,
			BonjourName: info.bonjourName,
			Services:    info.services,
			Source:      "mdns",
		})
	}

	return devices, nil
}

// scanMDNSDarwin scans for Bonjour services on macOS
func (s *Scanner) scanMDNSDarwin() ([]models.Device, error) {
	// deviceInfo tracks all info about a device by its hostname.local
	type deviceInfo struct {
		hostname    string   // e.g., "Garage.local"
		bonjourName string   // e.g., "Garage" (instance name)
		services    []string // e.g., ["_airplay._tcp", "_raop._tcp"]
	}

	deviceMap := make(map[string]*deviceInfo) // hostname.local -> info
	var mu sync.Mutex

	// Browse all services in parallel
	var wg sync.WaitGroup
	for _, service := range mdnsServices {
		wg.Add(1)
		go func(svc string) {
			defer wg.Done()
			instances := browseService(svc, 2*time.Second)
			mu.Lock()
			for _, inst := range instances {
				if inst.hostname == "" {
					continue
				}
				h := strings.TrimSuffix(inst.hostname, ".")
				if _, ok := deviceMap[h]; !ok {
					deviceMap[h] = &deviceInfo{
						hostname:    h,
						bonjourName: inst.name,
						services:    []string{svc},
					}
				} else {
					// Add service if not already tracked
					found := false
					for _, s := range deviceMap[h].services {
						if s == svc {
							found = true
							break
						}
					}
					if !found {
						deviceMap[h].services = append(deviceMap[h].services, svc)
					}
				}
			}
			mu.Unlock()
		}(service)
	}
	wg.Wait()

	// Resolve each hostname to get its IP (in parallel)
	type result struct {
		ip   string
		info *deviceInfo
	}
	results := make(chan result, len(deviceMap))
	var wg2 sync.WaitGroup

	for _, info := range deviceMap {
		wg2.Add(1)
		go func(di *deviceInfo) {
			defer wg2.Done()
			ip := resolveHostname(di.hostname, 2*time.Second)
			if ip != "" {
				results <- result{ip: ip, info: di}
			}
		}(info)
	}

	go func() {
		wg2.Wait()
		close(results)
	}()

	var devices []models.Device
	// Get local hostname to skip self
	localHostname, _ := os.Hostname()

	for r := range results {
		// Skip empty, loopback, link-local, and 0.0.0.0
		if r.ip == "" || r.ip == "0.0.0.0" || strings.HasPrefix(r.ip, "127.") || strings.HasPrefix(r.ip, "169.254.") {
			continue
		}
		// Skip self (this machine)
		if localHostname != "" && strings.HasPrefix(strings.ToLower(r.info.hostname), strings.ToLower(localHostname)) {
			continue
		}
		devices = append(devices, models.Device{
			IP:          r.ip,
			Hostname:    r.info.hostname,
			BonjourName: r.info.bonjourName,
			Services:    r.info.services,
			Source:      "mdns",
		})
	}

	return devices, nil
}

type serviceInstance struct {
	name     string // e.g., "Garage"
	hostname string // e.g., "Garage.local."
}

// browseService browses for a service type and returns instances found
func browseService(service string, timeout time.Duration) []serviceInstance {
	// Acquire semaphore to limit concurrent processes
	processSemaphore <- struct{}{}
	defer func() { <-processSemaphore }()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "dns-sd", "-B", service, "local.")
	output, _ := cmd.Output()

	// Ensure process is killed if still running
	if cmd.Process != nil {
		cmd.Process.Kill()
	}

	var instances []serviceInstance
	seen := make(map[string]bool)

	// Parse: Timestamp  A/R  Flags  if  Domain  Service Type  Instance Name
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "Add") && strings.Contains(line, "local.") {
			// Extract instance name (last field after service type)
			parts := strings.Fields(line)
			if len(parts) >= 7 {
				// Instance name may have spaces, so join from position 6 onwards
				name := strings.Join(parts[6:], " ")
				if name != "" && !seen[name] {
					seen[name] = true
					// We need to resolve this instance to get its hostname
					hostname := resolveInstance(name, service, timeout)
					instances = append(instances, serviceInstance{
						name:     name,
						hostname: hostname,
					})
				}
			}
		}
	}

	return instances
}

// resolveInstance resolves a service instance to get its hostname
func resolveInstance(name, service string, timeout time.Duration) string {
	// Acquire semaphore to limit concurrent processes
	processSemaphore <- struct{}{}
	defer func() { <-processSemaphore }()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "dns-sd", "-L", name, service, "local.")
	output, _ := cmd.Output()

	// Ensure process is killed if still running
	if cmd.Process != nil {
		cmd.Process.Kill()
	}

	// Parse: ... can be reached at hostname.local.:port ...
	re := regexp.MustCompile(`can be reached at ([^\s:]+)`)
	matches := re.FindStringSubmatch(string(output))
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}

// resolveHostname resolves a .local hostname to an IP
func resolveHostname(hostname string, timeout time.Duration) string {
	// Acquire semaphore to limit concurrent processes
	processSemaphore <- struct{}{}
	defer func() { <-processSemaphore }()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "dns-sd", "-G", "v4", hostname)
	output, _ := cmd.Output()

	// Ensure process is killed if still running
	if cmd.Process != nil {
		cmd.Process.Kill()
	}

	// Parse: Timestamp  A/R  Flags  IF  Hostname  Address  TTL
	ipPattern := regexp.MustCompile(`(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`)
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, hostname) || strings.Contains(line, "Add") {
			matches := ipPattern.FindString(line)
			if matches != "" {
				return matches
			}
		}
	}
	return ""
}


// GetLocalSubnet returns the local subnet in CIDR notation
func GetLocalSubnet() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}

	for _, iface := range ifaces {
		// Skip loopback and down interfaces
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}

			ip := ipnet.IP.To4()
			if ip == nil {
				continue // Skip IPv6
			}

			// Skip Tailscale IPs (100.64.0.0/10)
			if ip[0] == 100 && ip[1] >= 64 && ip[1] < 128 {
				continue
			}

			// Skip link-local (169.254.x.x)
			if ip[0] == 169 && ip[1] == 254 {
				continue
			}

			// Skip localhost
			if ip[0] == 127 {
				continue
			}

			// Return the subnet
			ones, _ := ipnet.Mask.Size()
			return fmt.Sprintf("%s/%d", ip.Mask(ipnet.Mask).String(), ones), nil
		}
	}

	return "", fmt.Errorf("no suitable network interface found")
}
