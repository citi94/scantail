# Scantail Installation Guide

## Prerequisites

- **Tailscale** installed and connected to your tailnet
- **Go 1.21+** (only if building from source)

## Quick Install (Scanner)

On any Mac or Linux machine with Tailscale:

```bash
curl -fsSL https://raw.githubusercontent.com/citi94/scantail/main/install.sh | bash
```

The installer will:
1. Download the appropriate binary for your platform
2. Prompt for your server URL
3. Install a system service
4. Start scanning automatically

## Server Setup

The server should run on an always-on machine (e.g., Mac Mini, home server, Raspberry Pi).

### 1. Install the Server

```bash
# Download and install
curl -fsSL https://raw.githubusercontent.com/citi94/scantail/main/install.sh | bash -s -- server
```

Or manually:
```bash
sudo ./scantail install server
```

### 2. Configure MAC Vendor Lookup (Optional)

Get a free API key from [macvendors.com](https://macvendors.com/api) to enable manufacturer identification.

**macOS** - Edit the plist:
```bash
sudo nano /Library/LaunchDaemons/com.scantail.server.plist
```

Update the EnvironmentVariables section:
```xml
<key>EnvironmentVariables</key>
<dict>
    <key>MACVENDORS_API_KEY</key>
    <string>your-api-key-here</string>
</dict>
```

**Linux** - Edit the service:
```bash
sudo systemctl edit scantail-server
```

Add:
```ini
[Service]
Environment=MACVENDORS_API_KEY=your-api-key-here
```

Then restart:
```bash
# macOS
sudo launchctl kickstart -k system/com.scantail.server

# Linux
sudo systemctl restart scantail-server
```

### 3. Set Up Tailscale Serve (HTTPS)

For clean URLs without port numbers:

```bash
tailscale serve --bg 8787
```

Now access your server at `https://your-server.your-tailnet.ts.net`

**Note:** First time requires enabling HTTPS in Tailscale admin console.

## Scanner Setup

Scanners discover devices on their local network and report to the server.

### Install on macOS

```bash
curl -fsSL https://raw.githubusercontent.com/citi94/scantail/main/install.sh | bash
```

### Install on Linux

```bash
# Install dependencies first
sudo apt update
sudo apt install arp-scan avahi-utils

# Then install scantail
curl -fsSL https://raw.githubusercontent.com/citi94/scantail/main/install.sh | bash
```

### Specify Server URL Directly

```bash
curl -fsSL .../install.sh | bash -s -- scanner --server https://your-server.ts.net
```

## Manual Installation

### Build from Source

```bash
git clone https://github.com/citi94/scantail.git
cd scantail
go build -o scantail ./cmd/scantail/
```

### Cross-Compile

```bash
# Linux AMD64
GOOS=linux GOARCH=amd64 go build -o scantail-linux-amd64 ./cmd/scantail/

# Linux ARM64 (Raspberry Pi 4, etc.)
GOOS=linux GOARCH=arm64 go build -o scantail-linux-arm64 ./cmd/scantail/

# macOS Intel
GOOS=darwin GOARCH=amd64 go build -o scantail-darwin-amd64 ./cmd/scantail/

# macOS Apple Silicon
GOOS=darwin GOARCH=arm64 go build -o scantail-darwin-arm64 ./cmd/scantail/
```

### Install Service Manually

```bash
# Copy binary
sudo cp scantail /usr/local/bin/

# Install server
sudo scantail install server

# Or install scanner (requires server URL)
sudo scantail install --server https://your-server.ts.net scanner
```

## Verification

### Check Dependencies

```bash
scantail check
```

Expected output:
```
Platform: darwin/amd64

Tailscale: ✓ connected to your-tailnet.ts.net
Local subnet: ✓ 192.168.1.0/24
ARP (arp -a): ✓ available
mDNS (dns-sd): ✓ available
MAC vendor API key: ⚠ not set (vendor lookups disabled)

All checks passed! Scanner is ready.
```

### Check Service Status

**macOS:**
```bash
sudo launchctl list | grep scantail
tail -f /var/log/scantail-scanner.log
```

**Linux:**
```bash
systemctl status scantail-scanner
journalctl -u scantail-scanner -f
```

### Test Scanning

```bash
# Run a manual scan
scantail scan --server https://your-server.ts.net --once -v
```

## Uninstall

**macOS:**
```bash
sudo launchctl unload /Library/LaunchDaemons/com.scantail.scanner.plist
sudo rm /Library/LaunchDaemons/com.scantail.scanner.plist
sudo rm /usr/local/bin/scantail
```

**Linux:**
```bash
sudo systemctl stop scantail-scanner
sudo systemctl disable scantail-scanner
sudo rm /etc/systemd/system/scantail-scanner.service
sudo rm /usr/local/bin/scantail
sudo systemctl daemon-reload
```

## Troubleshooting

### "Tailscale is not connected"

Ensure Tailscale is running:
```bash
tailscale status
```

### "Server unreachable"

1. Check the server is running: `curl https://your-server.ts.net/api/health`
2. Verify Tailscale connectivity: `tailscale ping your-server`
3. Check firewall allows port 8787

### "No devices found"

On Linux, ensure `arp-scan` has passwordless sudo:
```bash
echo "$USER ALL=(ALL) NOPASSWD: /usr/bin/arp-scan" | sudo tee /etc/sudoers.d/arp-scan
```

### macOS Firewall

Add scantail to firewall allowlist:
1. System Settings → Network → Firewall → Options
2. Click + and add `/usr/local/bin/scantail`
3. Set to "Allow incoming connections"
