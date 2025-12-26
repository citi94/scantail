#!/bin/bash
set -e

# Scantail Installer
# Usage: curl -fsSL https://raw.githubusercontent.com/citi94/scantail/main/install.sh | bash
#        curl -fsSL ... | bash -s -- server              # Install server instead
#        curl -fsSL ... | bash -s -- scanner --server URL  # Custom server URL

REPO="citi94/scantail"
INSTALL_DIR="/usr/local/bin"
COMPONENT="scanner"
SERVER_URL=""

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        server)
            COMPONENT="server"
            shift
            ;;
        scanner)
            COMPONENT="scanner"
            shift
            ;;
        --server)
            SERVER_URL="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

# Prompt for server URL if installing scanner and not specified
prompt_server_url() {
    if [[ "$COMPONENT" == "scanner" && -z "$SERVER_URL" ]]; then
        echo ""
        echo "No server URL specified."
        echo ""

        # Try to suggest based on tailnet
        TAILNET=$(tailscale status --json 2>/dev/null | grep -o '"MagicDNSSuffix":"[^"]*' | cut -d'"' -f4)
        if [[ -n "$TAILNET" ]]; then
            echo "Your tailnet is: $TAILNET"
            echo "Example: https://your-server-name.$TAILNET"
            echo ""
        fi

        read -p "Enter the scantail server URL: " SERVER_URL

        if [[ -z "$SERVER_URL" ]]; then
            error "Server URL is required for scanner installation"
        fi
    fi
}

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

info() { echo -e "${GREEN}==>${NC} $1"; }
warn() { echo -e "${YELLOW}Warning:${NC} $1"; }
error() { echo -e "${RED}Error:${NC} $1"; exit 1; }

# Detect platform
detect_platform() {
    OS=$(uname -s | tr '[:upper:]' '[:lower:]')
    ARCH=$(uname -m)

    case $ARCH in
        x86_64)  ARCH="amd64" ;;
        aarch64) ARCH="arm64" ;;
        arm64)   ARCH="arm64" ;;
        *)       error "Unsupported architecture: $ARCH" ;;
    esac

    case $OS in
        darwin) OS="darwin" ;;
        linux)  OS="linux" ;;
        *)      error "Unsupported OS: $OS" ;;
    esac

    PLATFORM="${OS}-${ARCH}"
    info "Detected platform: $PLATFORM"
}

# Check prerequisites
check_prerequisites() {
    info "Checking prerequisites..."

    # Check Tailscale
    if ! command -v tailscale &> /dev/null; then
        error "Tailscale is not installed. Install it from https://tailscale.com/download"
    fi

    if ! tailscale status &> /dev/null; then
        error "Tailscale is not running or not connected"
    fi

    info "Tailscale: connected"

    # Check Linux dependencies
    if [[ "$OS" == "linux" ]]; then
        if ! command -v arp-scan &> /dev/null; then
            warn "arp-scan not found. Install with: sudo apt install arp-scan"
        fi
        if ! command -v avahi-browse &> /dev/null; then
            warn "avahi-browse not found. Install with: sudo apt install avahi-utils"
        fi
    fi
}

# Download binary
download_binary() {
    info "Downloading scantail for $PLATFORM..."

    # Get latest release URL
    RELEASE_URL="https://github.com/${REPO}/releases/latest/download/scantail-${PLATFORM}"

    # Try to download from releases
    if curl -fsSL --head "$RELEASE_URL" &> /dev/null; then
        curl -fsSL "$RELEASE_URL" -o /tmp/scantail
    else
        # Fallback: build from source
        warn "No pre-built binary found. Building from source..."
        build_from_source
        return
    fi

    chmod +x /tmp/scantail
    info "Downloaded successfully"
}

# Build from source (fallback)
build_from_source() {
    if ! command -v go &> /dev/null; then
        error "Go is not installed and no pre-built binary available. Install Go from https://go.dev/dl/"
    fi

    info "Building from source..."
    TMPDIR=$(mktemp -d)
    git clone --depth 1 "https://github.com/${REPO}.git" "$TMPDIR/scantail"
    cd "$TMPDIR/scantail"
    go build -o /tmp/scantail ./cmd/scantail/
    cd - > /dev/null
    rm -rf "$TMPDIR"
    chmod +x /tmp/scantail
    info "Built successfully"
}

# Install binary
install_binary() {
    info "Installing to $INSTALL_DIR/scantail..."

    if [[ -w "$INSTALL_DIR" ]]; then
        mv /tmp/scantail "$INSTALL_DIR/scantail"
    else
        sudo mv /tmp/scantail "$INSTALL_DIR/scantail"
    fi

    info "Binary installed"
}

# Install service
install_service() {
    info "Installing $COMPONENT service..."

    # Build install command
    INSTALL_CMD="$INSTALL_DIR/scantail install $COMPONENT"

    if [[ -n "$SERVER_URL" && "$COMPONENT" == "scanner" ]]; then
        INSTALL_CMD="$INSTALL_CMD --server $SERVER_URL"
    fi

    # Run install (needs sudo for system service)
    if sudo $INSTALL_CMD; then
        info "Service installed and started"
    else
        error "Failed to install service"
    fi
}

# Setup Tailscale Serve (for server only)
setup_tailscale_serve() {
    if [[ "$COMPONENT" != "server" ]]; then
        return
    fi

    info "Setting up Tailscale Serve for HTTPS access..."

    if tailscale serve --bg 8787 2>/dev/null; then
        HOSTNAME=$(tailscale status --json | grep -o '"Self":{"[^"]*' | cut -d'"' -f4 || hostname)
        info "Server available at: https://${HOSTNAME}"
    else
        warn "Could not set up Tailscale Serve. You may need to enable it in your Tailscale admin console."
        warn "Visit the URL shown when running: tailscale serve --bg 8787"
    fi
}

# Main
main() {
    echo ""
    echo "╔═══════════════════════════════════════╗"
    echo "║       Scantail Installer              ║"
    echo "╚═══════════════════════════════════════╝"
    echo ""

    detect_platform
    check_prerequisites
    prompt_server_url
    download_binary
    install_binary
    install_service

    if [[ "$COMPONENT" == "server" ]]; then
        setup_tailscale_serve
    fi

    echo ""
    info "Installation complete!"
    echo ""

    if [[ "$COMPONENT" == "scanner" ]]; then
        echo "Scanner is now running and will report to the server every 5 minutes."
        echo "Check status with:"
        if [[ "$OS" == "darwin" ]]; then
            echo "  sudo launchctl list | grep scantail"
            echo "  tail -f /var/log/scantail-scanner.log"
        else
            echo "  systemctl status scantail-scanner"
            echo "  journalctl -u scantail-scanner -f"
        fi
    else
        echo "Server is now running."
        TAILNET_SUFFIX=$(tailscale status --json 2>/dev/null | grep -o '"MagicDNSSuffix":"[^"]*' | cut -d'"' -f4 || echo 'your-tailnet.ts.net')
        echo "Access the web UI at: https://$(hostname).$TAILNET_SUFFIX"
        echo ""
        echo "Optional: To enable MAC vendor lookup (manufacturer names):"
        echo "  1. Get a free API key from https://macvendors.com/api"
        echo "  2. Set MACVENDORS_API_KEY in the service environment"
        echo "  See docs/INSTALL.md for details."
    fi
    echo ""
}

main
