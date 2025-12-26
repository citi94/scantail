# Scantail Development Guide

## Project Structure

```
scantail/
├── cmd/scantail/
│   └── main.go           # CLI entry point, all commands
├── internal/
│   ├── client/
│   │   └── client.go     # HTTP client for API calls
│   ├── models/
│   │   └── device.go     # Device struct and types
│   ├── scanner/
│   │   └── scanner.go    # Network discovery (ARP, mDNS, ports)
│   ├── server/
│   │   └── server.go     # HTTP server, storage, web UI
│   └── tailscale/
│       └── tailscale.go  # Tailscale status checks
├── services/
│   ├── launchd/          # macOS service templates
│   └── systemd/          # Linux service templates
├── docs/
│   ├── INSTALL.md
│   └── DEVELOPMENT.md
├── install.sh            # One-command installer
├── go.mod
├── go.sum
└── README.md
```

## Building

### Quick Build

```bash
go build -o scantail ./cmd/scantail/
```

### Build All Platforms

```bash
# macOS Intel
GOOS=darwin GOARCH=amd64 go build -o dist/scantail-darwin-amd64 ./cmd/scantail/

# macOS Apple Silicon
GOOS=darwin GOARCH=arm64 go build -o dist/scantail-darwin-arm64 ./cmd/scantail/

# Linux AMD64
GOOS=linux GOARCH=amd64 go build -o dist/scantail-linux-amd64 ./cmd/scantail/

# Linux ARM64
GOOS=linux GOARCH=arm64 go build -o dist/scantail-linux-arm64 ./cmd/scantail/
```

## Testing

### Local Development

```bash
# Terminal 1: Run server
./scantail serve --port 8787

# Terminal 2: Run a scan
./scantail scan --once --server http://127.0.0.1:8787 -v

# Terminal 3: View results
./scantail list --server http://127.0.0.1:8787
# Or open http://127.0.0.1:8787 in browser
```

## Key Components

### Scanner (`internal/scanner/scanner.go`)

The scanner discovers devices using three methods:

1. **ARP Scanning** - Gets IP and MAC addresses
   - macOS: `arp -a`
   - Linux: `arp-scan -l` (preferred) or `ip neigh show`

2. **mDNS/Bonjour Discovery** - Gets hostnames and services
   - macOS: `dns-sd -B` and `dns-sd -L`
   - Linux: `avahi-browse -rpt`

3. **Port Scanning** - Checks common service ports
   - TCP connect with 200ms timeout
   - Parallel scanning with goroutines

Key functions:
- `Scan()` - Basic discovery (ARP + mDNS)
- `ScanWithPorts()` - Discovery + port scanning
- `scanPorts()` - Parallel TCP port checker

### Server (`internal/server/server.go`)

The server provides:

1. **REST API** - Device reporting and querying
2. **Web UI** - Embedded HTML/JS dashboard
3. **MAC Vendor Lookup** - API calls to macvendors.com with caching
4. **Scan Triggers** - Web UI can trigger scans on all scanners

Key functions:
- `handleDevices()` - GET/POST device data
- `handleTrigger()` - Trigger scans (with port scan option)
- `enrichVendors()` - Background MAC vendor lookup
- `handleUI()` - Serves embedded web dashboard

### Web UI

The web UI is embedded in `server.go` as a Go template. Features:
- Subnet tabs for filtering
- Real-time search
- IPv6 display under IPv4
- Services with hover to expand
- Port badges with friendly names

### Models (`internal/models/device.go`)

```go
type Device struct {
    IP          string    `json:"ip"`
    MAC         string    `json:"mac"`
    Hostname    string    `json:"hostname"`
    BonjourName string    `json:"bonjour_name"`
    Vendor      string    `json:"vendor"`
    IPv6        string    `json:"ipv6"`
    Services    []string  `json:"services"`
    Ports       []int     `json:"ports"`
    Subnet      string    `json:"subnet"`
    FirstSeen   time.Time `json:"first_seen"`
    LastSeen    time.Time `json:"last_seen"`
    // ...
}
```

## Adding Features

### New Service Type (mDNS)

Add to `mdnsServices` in `scanner.go`:

```go
var mdnsServices = []string{
    "_hap._tcp",        // HomeKit
    "_your_service._tcp",  // Add new service
    // ...
}
```

### New Port to Scan

Add to `commonPorts` in `scanner.go`:

```go
var commonPorts = []int{
    22,   // SSH
    1234, // Your new port
    // ...
}
```

Update `portNames` in `server.go` for the web UI:

```javascript
const portNames = {22:'SSH', 1234:'YourService', ...};
```

### New API Endpoint

Add handler in `server.go`:

```go
func (s *Server) Run() error {
    mux := http.NewServeMux()
    mux.HandleFunc("/api/your-endpoint", s.handleYourEndpoint)
    // ...
}

func (s *Server) handleYourEndpoint(w http.ResponseWriter, r *http.Request) {
    // Implementation
}
```

## Environment Variables

| Variable | Description |
|----------|-------------|
| `MACVENDORS_API_KEY` | API key for MAC vendor lookup (optional) |
| `SCANTAIL_SERVER` | Default server URL for CLI commands |
| `SCANTAIL_SUBNETS` | Comma-separated known subnets |

## Release Process

1. Update version in `main.go`
2. Test on all platforms
3. Tag release: `git tag v0.x.0`
4. Push tag: `git push origin v0.x.0`
5. GitHub Actions builds and publishes binaries

## Troubleshooting Development

### mDNS Takes Too Long

mDNS discovery has timeouts (2-8 seconds). For faster testing:

```go
// In scanner.go, reduce timeout temporarily
instances := browseService(svc, 500*time.Millisecond)
```

### Can't See Devices on Linux

Ensure `arp-scan` has passwordless sudo:

```bash
echo "$USER ALL=(ALL) NOPASSWD: /usr/bin/arp-scan" | sudo tee /etc/sudoers.d/arp-scan
```

### Vendor Lookup Not Working

Check the API key is set and not rate-limited:

```bash
curl -H "Authorization: Bearer YOUR_KEY" https://api.macvendors.com/v1/lookup/00:11:22:33:44:55
```
