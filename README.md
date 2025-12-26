# Scantail

Unified network device discovery across Tailscale-connected subnets.

## The Problem

When you have multiple LANs connected via Tailscale subnet routing, LAN scanners only see IP addresses - not device names. mDNS doesn't cross subnets, so you can't tell which IP is your printer vs your NAS.

## The Solution

Scantail runs scanners at each site that discover devices via ARP + mDNS + port scanning, reporting to a central server accessible from anywhere on your Tailscale network.

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│   scanner-1     │     │   scanner-2     │     │  your-server    │
│  192.168.1.0/24 │     │  192.168.2.0/24 │     │ (server+scanner)│
└────────┬────────┘     └────────┬────────┘     └────────┬────────┘
         │                       │                       │
         └───────────────────────┼───────────────────────┘
                                 │ Tailscale
                                 ▼
                    ┌─────────────────────────┐
                    │ https://your-server...  │
                    │    Scantail Web UI      │
                    └─────────────────────────┘
```

## Features

- **Multi-subnet discovery** - Scanners on different networks report to central server
- **Device identification** - MAC addresses, hostnames, Bonjour names, vendor lookup
- **IPv6 support** - Discovers both IPv4 and IPv6 addresses
- **Service discovery** - Finds Bonjour/mDNS services (AirPlay, HomeKit, printers, etc.)
- **Port scanning** - On-demand scanning for SSH, HTTP, SMB, VNC, and more
- **Web UI** - Clean dashboard with subnet filtering and search
- **Tailscale-only access** - Server only accepts connections from your tailnet

## Quick Start

### Install Scanner (one command)

```bash
curl -fsSL https://raw.githubusercontent.com/citi94/scantail/main/install.sh | bash
```

The installer will prompt for your server URL.

### Manual Installation

```bash
# Clone and build
git clone https://github.com/citi94/scantail.git
cd scantail
go build -o scantail ./cmd/scantail/

# Install as server (on your always-on machine)
sudo ./scantail install server

# Install as scanner (on other machines)
sudo ./scantail install --server https://your-server.your-tailnet.ts.net scanner
```

## Web UI

Access the dashboard at your server's Tailscale URL (e.g., `https://your-server.your-tailnet.ts.net`)

Features:
- Filter devices by subnet (tabs)
- Search across all fields
- View IPv6 addresses, services, open ports
- Trigger manual scans
- On-demand port scanning

## CLI Commands

```bash
# List all discovered devices
scantail list --server https://your-server.ts.net

# Filter by subnet
scantail list --server https://your-server.ts.net --subnet 192.168.1.0/24

# One-time scan with verbose output
scantail scan --server https://your-server.ts.net --once -v

# Check dependencies
scantail check

# Start server manually
scantail serve --port 8787
```

## Configuration

### Environment Variables

| Variable | Description |
|----------|-------------|
| `SCANTAIL_SERVER` | Default server URL for scan/list commands |
| `SCANTAIL_SUBNETS` | Comma-separated list of known subnets |
| `MACVENDORS_API_KEY` | API key for MAC vendor lookup |

### MAC Vendor Lookup

To enable manufacturer identification, get a free API key from [macvendors.com](https://macvendors.com/api) and set it in the server's environment.

Results are cached in `/var/lib/scantail/vendor-cache.json`.

### Tailscale Serve (HTTPS)

For clean URLs without port numbers, use Tailscale Serve on your server:

```bash
tailscale serve --bg 8787
```

This makes the server available at `https://your-server.your-tailnet.ts.net` (no port needed).

## Requirements

### macOS
- Tailscale connected
- `arp` (built-in)
- `dns-sd` (built-in)

### Linux
- Tailscale connected
- `arp-scan` (recommended) - install with `sudo apt install arp-scan`
- `avahi-utils` for mDNS - install with `sudo apt install avahi-utils`

Run `scantail check` to verify all dependencies.

## API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/devices` | GET | List all devices. Optional: `?subnet=192.168.1.0/24` |
| `/api/devices` | POST | Report devices from scanner |
| `/api/trigger` | POST | Trigger scan. Optional: `?ports=true` for port scan |
| `/api/health` | GET | Health check |
| `/` | GET | Web UI |

## Safety Features

- **Tailscale verification** - Checks connection before scanning
- **Known subnet protection** - Won't scan unknown networks (coffee shop protection)
- **Tailnet-only access** - Server rejects non-Tailscale IPs

## Development

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for building from source.

## License

MIT
