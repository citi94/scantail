package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/citi94/scantail/internal/client"
	"github.com/citi94/scantail/internal/models"
	"github.com/citi94/scantail/internal/scanner"
	"github.com/citi94/scantail/internal/server"
	"github.com/citi94/scantail/internal/tailscale"
)

const (
	defaultPort = 8787
)

// These can be overridden via environment variables
var (
	defaultServer  = getEnvOrDefault("SCANTAIL_SERVER", "")
	defaultTailnet = getEnvOrDefault("SCANTAIL_TAILNET", "")
	knownSubnets   = getKnownSubnets()
)

func getEnvOrDefault(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func getKnownSubnets() []string {
	if val := os.Getenv("SCANTAIL_SUBNETS"); val != "" {
		return strings.Split(val, ",")
	}
	// Default: common private subnets
	return []string{
		"192.168.0.0/24",
		"192.168.1.0/24",
		"10.0.0.0/24",
	}
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "serve":
		cmdServe(os.Args[2:])
	case "list":
		cmdList(os.Args[2:])
	case "scan":
		cmdScan(os.Args[2:])
	case "agent":
		cmdAgent(os.Args[2:])
	case "check":
		cmdCheck(os.Args[2:])
	case "install":
		cmdInstall(os.Args[2:])
	case "version":
		fmt.Println("scantail v0.1.0")
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`scantail - Unified device discovery across Tailscale subnets

Usage:
  scantail <command> [options]

Commands:
  serve    Run the central server (on Mac Mini)
  list     List all discovered devices
  scan     Scan local network and report to server
  agent    Report self to server (lightweight mode)
  check    Verify scanner dependencies are installed
  install  Install service (scanner or server)
  version  Show version

Examples:
  scantail serve --port 8787
  scantail list
  scantail list --subnet 192.168.1.0/24
  scantail scan --once
  scantail scan --once -v          # verbose mode
  scantail check                   # verify tools
  sudo scantail install scanner    # install scanner service
  sudo scantail install server     # install server service
  scantail agent`)
}

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := fs.Int("port", defaultPort, "Port to listen on")
	dataDir := fs.String("data-dir", "/var/lib/scantail", "Directory for persistent data")
	fs.Parse(args)

	// Override data directory if specified
	server.DataDir = *dataDir

	srv := server.New(*port)
	if err := srv.Run(); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}

func cmdList(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	serverURL := fs.String("server", defaultServer, "Server URL")
	subnet := fs.String("subnet", "", "Filter by subnet")
	stale := fs.Duration("stale", 0, "Show only devices not seen for this duration")
	jsonOutput := fs.Bool("json", false, "Output as JSON")
	fs.Parse(args)

	// Check Tailscale connection
	if !tailscale.IsConnected() {
		fmt.Fprintln(os.Stderr, "Warning: Tailscale not connected")
	}

	c := client.New(*serverURL)

	// Check server health
	if err := c.Health(); err != nil {
		log.Fatalf("Cannot reach server: %v", err)
	}

	devices, err := c.ListDevices(*subnet)
	if err != nil {
		log.Fatalf("Failed to list devices: %v", err)
	}

	// Filter stale if requested
	if *stale > 0 {
		cutoff := time.Now().Add(-*stale)
		var filtered []struct{ d interface{} }
		for i := range devices {
			if devices[i].LastSeen.Before(cutoff) {
				filtered = append(filtered, struct{ d interface{} }{devices[i]})
			}
		}
	}

	// Sort by IP
	sort.Slice(devices, func(i, j int) bool {
		return devices[i].IP < devices[j].IP
	})

	if *jsonOutput {
		// JSON output
		for _, d := range devices {
			fmt.Printf("%s\t%s\t%s\n", d.IP, d.Hostname, d.MAC)
		}
		return
	}

	// Table output
	if len(devices) == 0 {
		fmt.Println("No devices found")
		return
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "IP\tHOSTNAME\tVENDOR\tMAC\tLAST SEEN")
	fmt.Fprintln(w, "--\t--------\t------\t---\t---------")

	for _, d := range devices {
		hostname := d.Hostname
		if hostname == "" {
			hostname = "-"
		}
		vendor := d.Vendor
		if vendor == "" {
			vendor = "-"
		}
		mac := d.MAC
		if mac == "" {
			mac = "-"
		}

		age := time.Since(d.LastSeen)
		var lastSeen string
		if age < time.Minute {
			lastSeen = "just now"
		} else if age < time.Hour {
			lastSeen = fmt.Sprintf("%dm ago", int(age.Minutes()))
		} else if age < 24*time.Hour {
			lastSeen = fmt.Sprintf("%dh ago", int(age.Hours()))
		} else {
			lastSeen = d.LastSeen.Format("Jan 2 15:04")
		}

		// Add indicator for Tailscale devices
		if d.IsTailscale {
			hostname = "🔷 " + hostname
		}

		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			d.IP, hostname, vendor, mac, lastSeen)
	}
	w.Flush()

	fmt.Printf("\nTotal: %d devices\n", len(devices))
}

func cmdScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	serverURL := fs.String("server", defaultServer, "Server URL")
	interval := fs.Duration("interval", 5*time.Minute, "Scan interval (0 for one-shot)")
	once := fs.Bool("once", false, "Run once and exit")
	verbose := fs.Bool("v", false, "Verbose output (show discovery details)")
	fs.Parse(args)

	// Set verbose flag on scanner
	scanner.Verbose = *verbose

	// Check Tailscale
	if !checkTailscale() {
		os.Exit(1)
	}

	// Check if we're on a known subnet
	onKnown, subnet := tailscale.IsOnKnownSubnet(knownSubnets)
	if !onKnown {
		localSubnet, _ := scanner.GetLocalSubnet()
		fmt.Fprintf(os.Stderr, "Warning: Local subnet %s is not in known subnets list\n", localSubnet)
		fmt.Fprintln(os.Stderr, "Known subnets:", strings.Join(knownSubnets, ", "))
		fmt.Fprintln(os.Stderr, "Skipping scan to avoid scanning unknown networks (e.g., coffee shop)")
		os.Exit(0)
	}

	c := client.New(*serverURL)
	hostname, _ := tailscale.GetHostname()
	if hostname == "" {
		hostname, _ = os.Hostname()
	}

	runScan := func(withPorts bool) {
		s := scanner.New(subnet)
		var devices []models.Device
		var err error

		if withPorts {
			log.Printf("Scanning subnet %s with port scan...", subnet)
			devices, err = s.ScanWithPorts()
		} else {
			log.Printf("Scanning subnet %s...", subnet)
			devices, err = s.Scan()
		}

		if err != nil {
			log.Printf("Scan error: %v", err)
			return
		}

		log.Printf("Found %d devices", len(devices))

		if err := c.ReportDevices(devices, hostname); err != nil {
			log.Printf("Failed to report: %v", err)
			return
		}

		log.Printf("Reported to server")
	}

	// Run once
	runScan(false)

	if *once || *interval == 0 {
		return
	}

	// Run continuously with trigger polling
	ticker := time.NewTicker(*interval)
	triggerCheck := time.NewTicker(5 * time.Second) // Check for triggers every 5s
	defer ticker.Stop()
	defer triggerCheck.Stop()

	log.Printf("Scanning every %v (also checking for triggers)", *interval)
	for {
		select {
		case <-ticker.C:
			runScan(false)
		case <-triggerCheck.C:
			status, _ := c.CheckTrigger()
			if status.PortTriggered {
				log.Printf("Port scan triggered by web UI")
				runScan(true)
			} else if status.Triggered {
				log.Printf("Scan triggered by web UI")
				runScan(false)
			}
		}
	}
}

func cmdAgent(args []string) {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	serverURL := fs.String("server", defaultServer, "Server URL")
	interval := fs.Duration("interval", 5*time.Minute, "Report interval (0 for one-shot)")
	fs.Parse(args)

	// Check Tailscale
	if !checkTailscale() {
		os.Exit(1)
	}

	c := client.New(*serverURL)
	hostname, _ := tailscale.GetHostname()
	if hostname == "" {
		hostname, _ = os.Hostname()
	}

	runReport := func() {
		// Get our own Tailscale IPs
		ips, err := tailscale.GetLocalIPs()
		if err != nil || len(ips) == 0 {
			log.Printf("Could not get Tailscale IPs: %v", err)
			return
		}

		// Get local subnet
		localSubnet, _ := scanner.GetLocalSubnet()

		var devices []models.Device

		for _, ip := range ips {
			devices = append(devices, models.Device{
				IP:          ip,
				Hostname:    hostname,
				Subnet:      "tailscale",
				Source:      "agent",
				IsTailscale: true,
			})
		}

		// Also report our local IP if on known subnet
		if localSubnet != "" {
			// Get our actual local IP
			ifaces, _ := scanner.GetLocalSubnet()
			if ifaces != "" {
				devices = append(devices, models.Device{
					IP:          strings.Split(ifaces, "/")[0],
					Hostname:    hostname,
					Subnet:      localSubnet,
					Source:      "agent",
					IsTailscale: false,
				})
			}
		}

		log.Printf("Reporting self: %s (%d IPs)", hostname, len(devices))
		if err := c.ReportDevices(devices, hostname); err != nil {
			log.Printf("Failed to report: %v", err)
		}
	}

	runReport()

	if *interval == 0 {
		return
	}

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	for range ticker.C {
		runReport()
	}
}

func checkTailscale() bool {
	if !tailscale.IsConnected() {
		fmt.Fprintln(os.Stderr, "Error: Tailscale is not connected")
		return false
	}

	if !tailscale.IsOnTailnet(defaultTailnet) {
		tailnet, _ := tailscale.GetTailnet()
		fmt.Fprintf(os.Stderr, "Error: Connected to wrong tailnet: %s (expected %s)\n", tailnet, defaultTailnet)
		return false
	}

	return true
}

func cmdCheck(args []string) {
	fmt.Printf("Platform: %s/%s\n\n", runtime.GOOS, runtime.GOARCH)

	allOk := true

	// Check Tailscale
	fmt.Print("Tailscale: ")
	if tailscale.IsConnected() {
		tailnet, _ := tailscale.GetTailnet()
		fmt.Printf("✓ connected to %s\n", tailnet)
	} else {
		fmt.Println("✗ not connected")
		allOk = false
	}

	// Check local subnet
	fmt.Print("Local subnet: ")
	subnet, err := scanner.GetLocalSubnet()
	if err != nil {
		fmt.Printf("✗ %v\n", err)
		allOk = false
	} else {
		fmt.Printf("✓ %s\n", subnet)
	}

	// Check ARP tools
	if runtime.GOOS == "darwin" {
		fmt.Print("ARP (arp -a): ")
		if _, err := exec.LookPath("arp"); err == nil {
			fmt.Println("✓ available")
		} else {
			fmt.Println("✗ not found")
			allOk = false
		}
	} else {
		// Linux
		fmt.Print("ARP (arp-scan): ")
		if _, err := exec.LookPath("arp-scan"); err == nil {
			// Check if sudo works without password
			cmd := exec.Command("sudo", "-n", "arp-scan", "--version")
			if err := cmd.Run(); err == nil {
				fmt.Println("✓ available with passwordless sudo")
			} else {
				fmt.Println("⚠ found but needs passwordless sudo")
				fmt.Println("  Fix: Add to /etc/sudoers.d/scantail:")
				fmt.Println("       yourusername ALL=(ALL) NOPASSWD: /usr/bin/arp-scan")
				allOk = false
			}
		} else {
			fmt.Println("✗ not found (install: sudo apt install arp-scan)")
			allOk = false
		}

		fmt.Print("ARP fallback (ip neigh): ")
		if _, err := exec.LookPath("ip"); err == nil {
			fmt.Println("✓ available")
		} else {
			fmt.Println("✗ not found")
			allOk = false
		}
	}

	// Check mDNS tools
	if runtime.GOOS == "darwin" {
		fmt.Print("mDNS (dns-sd): ")
		if _, err := exec.LookPath("dns-sd"); err == nil {
			fmt.Println("✓ available")
		} else {
			fmt.Println("✗ not found")
			allOk = false
		}
	} else {
		fmt.Print("mDNS (avahi-browse): ")
		if _, err := exec.LookPath("avahi-browse"); err == nil {
			fmt.Println("✓ available")
		} else {
			fmt.Println("✗ not found (install: sudo apt install avahi-utils)")
			allOk = false
		}
	}

	// Check vendor API key
	fmt.Print("MAC vendor API key: ")
	if os.Getenv("MACVENDORS_API_KEY") != "" {
		fmt.Println("✓ set")
	} else {
		fmt.Println("⚠ not set (vendor lookups disabled)")
		fmt.Println("  Get free key at: https://macvendors.com/api")
	}

	fmt.Println()
	if allOk {
		fmt.Println("All checks passed! Scanner is ready.")
	} else {
		fmt.Println("Some checks failed. Fix the issues above for best results.")
		os.Exit(1)
	}
}

func cmdInstall(args []string) {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	serverURL := fs.String("server", "", "Server URL for scanner to report to (required for scanner)")
	fs.Parse(args)

	remaining := fs.Args()
	if len(remaining) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: scantail install --server URL scanner")
		fmt.Fprintln(os.Stderr, "       scantail install server")
		os.Exit(1)
	}

	component := remaining[0]
	if component != "scanner" && component != "server" {
		fmt.Fprintf(os.Stderr, "Unknown component: %s (use 'scanner' or 'server')\n", component)
		os.Exit(1)
	}

	// Require server URL for scanner
	if component == "scanner" && *serverURL == "" {
		fmt.Fprintln(os.Stderr, "Error: --server URL is required when installing scanner")
		fmt.Fprintln(os.Stderr, "Example: scantail install --server https://my-server.tailnet.ts.net scanner")
		os.Exit(1)
	}

	// Check if running as root
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "Error: install command requires root privileges (use sudo)")
		os.Exit(1)
	}

	// Store server URL for use in service templates
	installServerURL := *serverURL

	// Copy binary to /usr/local/bin
	exePath, err := os.Executable()
	if err != nil {
		log.Fatalf("Could not find executable path: %v", err)
	}

	destPath := "/usr/local/bin/scantail"
	fmt.Printf("Copying %s to %s...\n", exePath, destPath)

	input, err := os.ReadFile(exePath)
	if err != nil {
		log.Fatalf("Could not read executable: %v", err)
	}

	if err := os.WriteFile(destPath, input, 0755); err != nil {
		log.Fatalf("Could not write to %s: %v", destPath, err)
	}

	// Install service file
	if runtime.GOOS == "darwin" {
		installLaunchdService(component, installServerURL)
	} else {
		installSystemdService(component, installServerURL)
	}

	fmt.Println("Installation complete!")
}

func installSystemdService(component, serverURL string) {
	var serviceFile string
	if component == "scanner" {
		serviceFile = fmt.Sprintf(`[Unit]
Description=Scantail Network Scanner
After=network.target tailscaled.service
Wants=tailscaled.service

[Service]
Type=simple
ExecStart=/usr/local/bin/scantail scan --server %s
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
`, serverURL)
	} else {
		serviceFile = `[Unit]
Description=Scantail Server
After=network.target tailscaled.service
Wants=tailscaled.service

[Service]
Type=simple
ExecStart=/usr/local/bin/scantail serve --port 8787 --data-dir /var/lib/scantail
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
`
	}

	servicePath := fmt.Sprintf("/etc/systemd/system/scantail-%s.service", component)
	fmt.Printf("Installing service file to %s...\n", servicePath)

	if err := os.WriteFile(servicePath, []byte(serviceFile), 0644); err != nil {
		log.Fatalf("Could not write service file: %v", err)
	}

	// Create data directory for server
	if component == "server" {
		os.MkdirAll("/var/lib/scantail", 0755)
	}

	// Enable and start service
	fmt.Println("Enabling and starting service...")
	cmd := exec.Command("systemctl", "daemon-reload")
	cmd.Run()

	cmd = exec.Command("systemctl", "enable", fmt.Sprintf("scantail-%s", component))
	cmd.Run()

	cmd = exec.Command("systemctl", "start", fmt.Sprintf("scantail-%s", component))
	if err := cmd.Run(); err != nil {
		fmt.Printf("Warning: Could not start service: %v\n", err)
		fmt.Printf("Start manually with: sudo systemctl start scantail-%s\n", component)
	}

	fmt.Printf("\nService installed. Check status with: systemctl status scantail-%s\n", component)
}

func installLaunchdService(component, serverURL string) {
	var plistContent string
	if component == "scanner" {
		plistContent = fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.scantail.scanner</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/scantail</string>
        <string>scan</string>
        <string>--server</string>
        <string>%s</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/scantail-scanner.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/scantail-scanner.log</string>
</dict>
</plist>
`, serverURL)
	} else {
		plistContent = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.scantail.server</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/scantail</string>
        <string>serve</string>
        <string>--port</string>
        <string>8787</string>
        <string>--data-dir</string>
        <string>/var/lib/scantail</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/scantail-server.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/scantail-server.log</string>
</dict>
</plist>
`
	}

	plistPath := fmt.Sprintf("/Library/LaunchDaemons/com.scantail.%s.plist", component)
	fmt.Printf("Installing launch daemon to %s...\n", plistPath)

	if err := os.WriteFile(plistPath, []byte(plistContent), 0644); err != nil {
		log.Fatalf("Could not write plist file: %v", err)
	}

	// Create data directory for server
	if component == "server" {
		os.MkdirAll("/var/lib/scantail", 0755)
	}

	// Load the service
	fmt.Println("Loading service...")
	cmd := exec.Command("launchctl", "load", plistPath)
	if err := cmd.Run(); err != nil {
		fmt.Printf("Warning: Could not load service: %v\n", err)
		fmt.Printf("Load manually with: sudo launchctl load %s\n", plistPath)
	}

	fmt.Printf("\nService installed. Check with: sudo launchctl list | grep scantail\n")
}
