// Package gateway is the on-premises Eclipse Gateway: camera ingest, health, device ACL,
// pairing, end-to-end WebRTC sessions, encrypted recording and the outbound cloud link.
package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// CameraConfig describes one camera. Credentials are referenced, never embedded.
type CameraConfig struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Host      string `json:"host"`
	RTSPPort  int    `json:"rtsp_port"`
	ONVIFPort int    `json:"onvif_port"`
	MainPath  string `json:"main_path"`
	SubPath   string `json:"sub_path"`
	Username  string `json:"username,omitempty"`
	// PasswordSecret names a file in the secrets directory (e.g. "camera_password").
	PasswordSecret string `json:"password_secret,omitempty"`
	Vendor         string `json:"vendor,omitempty"`
	Model          string `json:"model,omitempty"`
	ONVIFHost      string `json:"onvif_host,omitempty"` // defaults to Host
	Enabled        bool   `json:"enabled"`
	Record         bool   `json:"record"`
	RecordStream   string `json:"record_stream,omitempty"` // "sub" (default) | "main"
	MotionEvents   bool   `json:"motion_events"`
	Synthetic      bool   `json:"synthetic,omitempty"`
	Group          string `json:"group,omitempty"`
}

// Config is the gateway configuration (JSON file + environment overrides).
type Config struct {
	DataDir         string         `json:"data_dir"`
	KeysDir         string         `json:"keys_dir"`
	RecordingsDir   string         `json:"recordings_dir"`
	SecretsDir      string         `json:"secrets_dir"`
	CloudURL        string         `json:"cloud_url"` // ws(s)://host/ws/gateway
	ICEUDPPort      int            `json:"ice_udp_port"`
	ICEPublicIPs    []string       `json:"ice_public_ips"`            // advertised host candidate IPs (NAT 1:1)
	ICEBindIP       string         `json:"ice_bind_ip"`               // bind the ICE UDP port to this IP (e.g. 127.0.0.1 on a dev host)
	TURNURLs        []string       `json:"turn_urls"`                 // override TURN URLs received from the cloud (credentials kept)
	MaxMainPerDev   int            `json:"max_main_per_device"`       // 0 = default (4); main streams per device (grids use sub)
	AllowPrivateICE bool           `json:"allow_private_ice_servers"` // labs only: accept cloud ICE URLs in private ranges
	STUNURLs        []string       `json:"stun_urls"`                 // override STUN URLs; when TURN is overridden and this is empty, cloud STUN entries are dropped
	LocalAPIAddr    string         `json:"local_api_addr"`
	SegmentSeconds  int            `json:"segment_seconds"`
	RetentionHours  int            `json:"retention_hours"`
	RetentionMB     int            `json:"retention_mb_per_camera"`
	MaxSessions     int            `json:"max_sessions"`
	SessionMaxMin   int            `json:"session_max_minutes"`
	HealthInterval  int            `json:"health_interval_seconds"`
	Cameras         []CameraConfig `json:"cameras"`
}

var reCamID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// LoadConfig reads the JSON config file and applies ECLIPSE_* environment overrides.
func LoadConfig(path string) (*Config, error) {
	c := &Config{
		DataDir: "/data", KeysDir: "/keys", RecordingsDir: "/recordings", SecretsDir: "/run/secrets",
		ICEUDPPort: 18555, LocalAPIAddr: "127.0.0.1:18081", SegmentSeconds: 60, RetentionHours: 72,
		RetentionMB: 2048, MaxSessions: 64, SessionMaxMin: 60, HealthInterval: 30,
	}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, c); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
	}
	envStr := func(k string, dst *string) {
		if v := os.Getenv(k); v != "" {
			*dst = v
		}
	}
	envInt := func(k string, dst *int) {
		if v := os.Getenv(k); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				*dst = n
			}
		}
	}
	envStr("ECLIPSE_CLOUD_URL", &c.CloudURL)
	envStr("ECLIPSE_DATA_DIR", &c.DataDir)
	envStr("ECLIPSE_KEYS_DIR", &c.KeysDir)
	envStr("ECLIPSE_RECORDINGS_DIR", &c.RecordingsDir)
	envStr("ECLIPSE_SECRETS_DIR", &c.SecretsDir)
	envStr("ECLIPSE_LOCAL_API_ADDR", &c.LocalAPIAddr)
	envStr("ECLIPSE_ICE_BIND_IP", &c.ICEBindIP)
	if v := os.Getenv("ECLIPSE_MAX_MAIN_PER_DEVICE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 64 {
			c.MaxMainPerDev = n
		}
	}
	if os.Getenv("ECLIPSE_ALLOW_PRIVATE_ICE") == "1" {
		c.AllowPrivateICE = true
	}
	if v := os.Getenv("ECLIPSE_STUN_URLS"); v != "" {
		c.STUNURLs = strings.Split(v, ",")
	}
	if v := os.Getenv("ECLIPSE_TURN_URLS"); v != "" {
		c.TURNURLs = strings.Split(v, ",")
	}
	envInt("ECLIPSE_ICE_UDP_PORT", &c.ICEUDPPort)
	envInt("ECLIPSE_SEGMENT_SECONDS", &c.SegmentSeconds)
	envInt("ECLIPSE_MAX_SESSIONS", &c.MaxSessions)
	if v := os.Getenv("ECLIPSE_ICE_PUBLIC_IPS"); v != "" {
		c.ICEPublicIPs = nil
		for _, ip := range strings.Split(v, ",") {
			if ip = strings.TrimSpace(ip); ip != "" {
				c.ICEPublicIPs = append(c.ICEPublicIPs, ip)
			}
		}
	}
	return c, c.Validate()
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	seen := map[string]bool{}
	for i := range c.Cameras {
		cam := &c.Cameras[i]
		if !reCamID.MatchString(cam.ID) {
			return fmt.Errorf("camera %d: invalid id %q", i, cam.ID)
		}
		if seen[cam.ID] {
			return fmt.Errorf("camera %s: duplicate id", cam.ID)
		}
		seen[cam.ID] = true
		if cam.Host == "" {
			return fmt.Errorf("camera %s: host required", cam.ID)
		}
		if cam.RTSPPort == 0 {
			cam.RTSPPort = 554
		}
		if cam.MainPath == "" {
			cam.MainPath = "/stream1"
		}
		if cam.SubPath == "" {
			cam.SubPath = "/stream2"
		}
		if cam.RecordStream == "" {
			cam.RecordStream = "sub"
		}
		if cam.Name == "" {
			cam.Name = cam.ID
		}
		if strings.ContainsAny(cam.Username, "@/:") {
			return fmt.Errorf("camera %s: invalid username", cam.ID)
		}
		if cam.PasswordSecret != "" && (strings.Contains(cam.PasswordSecret, "..") || strings.ContainsAny(cam.PasswordSecret, `/\`)) {
			return fmt.Errorf("camera %s: invalid password_secret name", cam.ID)
		}
	}
	for _, ip := range c.ICEPublicIPs {
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("ice_public_ips: invalid %q", ip)
		}
	}
	if c.SegmentSeconds < 5 {
		return errors.New("segment_seconds must be >= 5")
	}
	return nil
}

// Camera finds a camera by ID.
func (c *Config) Camera(id string) (*CameraConfig, bool) {
	for i := range c.Cameras {
		if c.Cameras[i].ID == id {
			return &c.Cameras[i], true
		}
	}
	return nil, false
}

// ReadSecret reads a secret file and trims a trailing newline.
func (c *Config) ReadSecret(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	b, err := os.ReadFile(filepath.Join(c.SecretsDir, name))
	if err != nil {
		// Allow environment-provided secrets for development: ECLIPSE_SECRET_<NAME>.
		env := "ECLIPSE_SECRET_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
		if v := os.Getenv(env); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("secret %q not available", name)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// StreamURL builds an RTSP URL with credentials. The result must never be logged.
func (c *Config) StreamURL(cam *CameraConfig, stream string) (string, error) {
	path := cam.SubPath
	if stream == "main" {
		path = cam.MainPath
	}
	u := &url.URL{Scheme: "rtsp", Host: net.JoinHostPort(cam.Host, strconv.Itoa(cam.RTSPPort)), Path: path}
	if cam.Username != "" {
		pw, err := c.ReadSecret(cam.PasswordSecret)
		if err != nil {
			return "", err
		}
		u.User = url.UserPassword(cam.Username, pw)
	}
	return u.String(), nil
}

// SessionMax returns the maximum lifetime of one viewing session.
func (c *Config) SessionMax() time.Duration { return time.Duration(c.SessionMaxMin) * time.Minute }

// ONVIFAddr returns the host used for ONVIF.
func (c *CameraConfig) ONVIFAddr() string {
	if c.ONVIFHost != "" {
		return c.ONVIFHost
	}
	return c.Host
}

// MainPerDevice is the cap on concurrent live main-stream sessions per device.
func (c *Config) MainPerDevice() int {
	if c.MaxMainPerDev > 0 {
		return c.MaxMainPerDev
	}
	return 4
}
