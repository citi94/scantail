package tailscale

import (
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
)

// Status represents the output of `tailscale status --json`
type Status struct {
	BackendState string `json:"BackendState"`
	Self         struct {
		TailscaleIPs []string `json:"TailscaleIPs"`
		HostName     string   `json:"HostName"`
	} `json:"Self"`
	CurrentTailnet struct {
		Name           string `json:"Name"`
		MagicDNSSuffix string `json:"MagicDNSSuffix"`
	} `json:"CurrentTailnet"`
	Peer map[string]struct {
		HostName     string   `json:"HostName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
		Online       bool     `json:"Online"`
	} `json:"Peer"`
}

// GetStatus returns the current Tailscale status
func GetStatus() (*Status, error) {
	cmd := exec.Command("tailscale", "status", "--json")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("tailscale status failed: %w", err)
	}

	var status Status
	if err := json.Unmarshal(output, &status); err != nil {
		return nil, fmt.Errorf("failed to parse tailscale status: %w", err)
	}

	return &status, nil
}

// IsConnected checks if Tailscale is connected
func IsConnected() bool {
	status, err := GetStatus()
	if err != nil {
		return false
	}
	return status.BackendState == "Running"
}

// GetTailnet returns the current tailnet name
func GetTailnet() (string, error) {
	status, err := GetStatus()
	if err != nil {
		return "", err
	}
	return status.CurrentTailnet.Name, nil
}

// IsOnTailnet checks if we're connected to a specific tailnet
func IsOnTailnet(expectedTailnet string) bool {
	status, err := GetStatus()
	if err != nil {
		return false
	}
	// Check both the Name and MagicDNSSuffix
	name := status.CurrentTailnet.Name
	suffix := status.CurrentTailnet.MagicDNSSuffix
	return strings.Contains(name, expectedTailnet) ||
	       strings.Contains(suffix, expectedTailnet) ||
	       name == expectedTailnet ||
	       suffix == expectedTailnet
}

// GetHostname returns this machine's Tailscale hostname
func GetHostname() (string, error) {
	status, err := GetStatus()
	if err != nil {
		return "", err
	}
	return status.Self.HostName, nil
}

// GetLocalIPs returns this machine's Tailscale IPs
func GetLocalIPs() ([]string, error) {
	status, err := GetStatus()
	if err != nil {
		return nil, err
	}
	return status.Self.TailscaleIPs, nil
}

// GetOnlinePeers returns a list of online Tailscale peers
func GetOnlinePeers() ([]struct {
	Hostname string
	IPs      []string
}, error) {
	status, err := GetStatus()
	if err != nil {
		return nil, err
	}

	var peers []struct {
		Hostname string
		IPs      []string
	}

	for _, peer := range status.Peer {
		if peer.Online {
			peers = append(peers, struct {
				Hostname string
				IPs      []string
			}{
				Hostname: peer.HostName,
				IPs:      peer.TailscaleIPs,
			})
		}
	}

	return peers, nil
}

// IsOnKnownSubnet checks if any local IP is in the known subnets
func IsOnKnownSubnet(knownSubnets []string) (bool, string) {
	// Get local non-Tailscale IPs
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, ""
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

			// Check against known subnets
			for _, subnet := range knownSubnets {
				_, cidr, err := net.ParseCIDR(subnet)
				if err != nil {
					continue
				}
				if cidr.Contains(ip) {
					return true, subnet
				}
			}
		}
	}

	return false, ""
}
