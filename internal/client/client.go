package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/citi94/scantail/internal/models"
)

// Client is an API client for the scantail server
type Client struct {
	baseURL    string
	httpClient *http.Client
}

// New creates a new client
func New(serverURL string) *Client {
	return &Client{
		baseURL: serverURL,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// Health checks if the server is reachable
func (c *Client) Health() error {
	resp, err := c.httpClient.Get(c.baseURL + "/api/health")
	if err != nil {
		return fmt.Errorf("server unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned status %d", resp.StatusCode)
	}

	return nil
}

// ListDevices retrieves all devices from the server
func (c *Client) ListDevices(subnet string) ([]models.Device, error) {
	u, _ := url.Parse(c.baseURL + "/api/devices")
	if subnet != "" {
		q := u.Query()
		q.Set("subnet", subnet)
		u.RawQuery = q.Encode()
	}

	resp, err := c.httpClient.Get(u.String())
	if err != nil {
		return nil, fmt.Errorf("failed to fetch devices: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("server error: %s", string(body))
	}

	var devices []models.Device
	if err := json.NewDecoder(resp.Body).Decode(&devices); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return devices, nil
}

// ReportDevices sends discovered devices to the server
func (c *Client) ReportDevices(devices []models.Device, reporterID string) error {
	report := models.DeviceReport{
		Devices:    devices,
		ReporterID: reporterID,
	}

	body, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("failed to marshal report: %w", err)
	}

	resp, err := c.httpClient.Post(c.baseURL+"/api/devices", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to report devices: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("server error: %s", string(respBody))
	}

	return nil
}

// DeleteDevice removes a device from the server
func (c *Client) DeleteDevice(ip string) error {
	req, err := http.NewRequest(http.MethodDelete, c.baseURL+"/api/devices?ip="+url.QueryEscape(ip), nil)
	if err != nil {
		return err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to delete device: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned status %d", resp.StatusCode)
	}

	return nil
}

// TriggerStatus holds the trigger state from the server
type TriggerStatus struct {
	Triggered     bool `json:"triggered"`
	PortTriggered bool `json:"port_triggered"`
}

// CheckTrigger checks if a scan has been triggered
func (c *Client) CheckTrigger() (TriggerStatus, error) {
	resp, err := c.httpClient.Get(c.baseURL + "/api/trigger")
	if err != nil {
		return TriggerStatus{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return TriggerStatus{}, nil
	}

	var result TriggerStatus
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return TriggerStatus{}, err
	}

	return result, nil
}
