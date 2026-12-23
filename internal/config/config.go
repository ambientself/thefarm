// Package config loads thefarm's YAML configuration.
package config

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// S3Config configures the blob store. Endpoint and credentials fall back to
// the standard AWS environment/config chain (AWS_ENDPOINT_URL, AWS_CA_BUNDLE,
// AWS_SHARED_CREDENTIALS_FILE, ...), so local emulators (AWS Emulator, Floci,
// MinIO) need no thefarm-specific settings beyond use_path_style.
type S3Config struct {
	Bucket       string `yaml:"bucket"`
	Region       string `yaml:"region"`
	Endpoint     string `yaml:"endpoint"`       // optional override; else SDK env/default chain
	UsePathStyle bool   `yaml:"use_path_style"` // required by local emulators
	CreateBucket bool   `yaml:"create_bucket"`  // dev convenience: create bucket at startup
	Prefix       string `yaml:"prefix"`         // object key prefix, default "cas/"
}

// TLSConfig enables HTTPS serving when both files are set (in-cluster, these
// are typically a cert-manager Certificate's secret mounted into the pod).
type TLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// Enabled reports whether TLS serving is configured.
func (t TLSConfig) Enabled() bool { return t.CertFile != "" && t.KeyFile != "" }

// ByteSize is a byte count that unmarshals from a plain integer or a string
// with a binary unit suffix: "512MB", "10GiB", "1.5TB" (KB/MB/... and
// KiB/MiB/... are both 1024-based).
type ByteSize int64

// UnmarshalYAML implements yaml.Unmarshaler.
func (b *ByteSize) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	n, err := ParseByteSize(raw)
	if err != nil {
		return err
	}
	*b = n
	return nil
}

// ParseByteSize parses "123", "512MB", "10GiB", "1.5TB".
func ParseByteSize(s string) (ByteSize, error) {
	s = strings.TrimSpace(s)
	units := []struct {
		suffix string
		mult   float64
	}{
		{"TiB", 1 << 40}, {"TB", 1 << 40}, {"T", 1 << 40},
		{"GiB", 1 << 30}, {"GB", 1 << 30}, {"G", 1 << 30},
		{"MiB", 1 << 20}, {"MB", 1 << 20}, {"M", 1 << 20},
		{"KiB", 1 << 10}, {"KB", 1 << 10}, {"K", 1 << 10},
		{"B", 1},
	}
	mult := 1.0
	num := s
	for _, u := range units {
		if strings.HasSuffix(strings.ToUpper(s), strings.ToUpper(u.suffix)) {
			mult = u.mult
			num = strings.TrimSpace(s[:len(s)-len(u.suffix)])
			break
		}
	}
	f, err := strconv.ParseFloat(num, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("invalid byte size %q", s)
	}
	return ByteSize(f * mult), nil
}

// GCConfig bounds the blob cache. A zero MaxBytes disables GC.
type GCConfig struct {
	MaxBytes ByteSize      `yaml:"max_bytes"` // evict LRU blobs above this total
	Interval time.Duration `yaml:"interval"`  // sweep cadence (default 15m)
	MinAge   time.Duration `yaml:"min_age"`   // never evict blobs accessed this recently (default 5m)
}

// VulnScanConfig drives the OSV.dev vulnerability scan over the inventory.
// Enabled defaults to true; it is the only outbound call the farm makes that
// no client asked for, so it can be turned off entirely.
type VulnScanConfig struct {
	Enabled  *bool         `yaml:"enabled"`  // default true
	Interval time.Duration `yaml:"interval"` // sweep cadence (default 1h)
	Rescan   time.Duration `yaml:"rescan"`   // re-check versions this often (default 24h)
	OSVURL   string        `yaml:"osv_url"`  // default https://api.osv.dev (test override)

	// Images controls SBOM extraction from cached OCI layers (default true):
	// the packages inside an image are inventoried and scanned like any
	// other, and vulns: policy rules then gate image pulls too.
	Images *bool `yaml:"images"`
	// MaxLayerBytes caps the decompressed bytes read per layer during
	// extraction (default 2GiB); larger layers skip their platform.
	MaxLayerBytes ByteSize `yaml:"max_layer_bytes"`
}

// On reports whether scanning is enabled.
func (v VulnScanConfig) On() bool { return v.Enabled == nil || *v.Enabled }

// AuthConfig guards the farm. When Token is set, /api/v1 and /mcp require
// it; with production: true, so do the proxy endpoints and /metrics. Only
// /healthz is always open. The value is environment-expanded
// (${THEFARM_TOKEN}), so the secret stays out of the file.
type AuthConfig struct {
	Token string `yaml:"token"`
	// AdminNetworks lists the client CIDRs that may reach /metrics and the
	// UI. Default: loopback and private ranges, so neither is served to a
	// public address even when the farm itself is exposed.
	AdminNetworks []string `yaml:"admin_networks"`
}

// DefaultAdminNetworks keeps /metrics and the UI off public networks.
var DefaultAdminNetworks = []string{
	"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
}

// UpstreamConfig configures one upstream host key. In YAML it is either a
// bare string (a base-URL override, the pre-M6 form) or a mapping with url
// and credentials. Username/password values are environment-expanded
// (${DOCKERHUB_TOKEN}), so secrets stay out of the config file.
type UpstreamConfig struct {
	URL      string `yaml:"url"`      // optional base URL override
	Username string `yaml:"username"` // optional; enables upstream auth
	Password string `yaml:"password"`
}

// UnmarshalYAML implements yaml.Unmarshaler, accepting a scalar or a mapping.
func (u *UpstreamConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		return value.Decode(&u.URL)
	}
	type plain UpstreamConfig
	return value.Decode((*plain)(u))
}

// Config is the top-level configuration.
type Config struct {
	Listen      string                    `yaml:"listen"`
	ExternalURL string                    `yaml:"external_url"` // base URL clients reach us at (index rewriting)
	DBPath      string                    `yaml:"db_path"`
	PolicyPath  string                    `yaml:"policy_path"`
	S3          S3Config                  `yaml:"s3"`
	TLS         TLSConfig                 `yaml:"tls"`
	Auth        AuthConfig                `yaml:"auth"`
	Upstreams   map[string]UpstreamConfig `yaml:"upstreams"` // host key -> override/credentials
	GC          GCConfig                  `yaml:"gc"`
	VulnScan    VulnScanConfig            `yaml:"vulnscan"`
	TagTTL      time.Duration             `yaml:"tag_ttl"` // freshness window for mutable refs (tags)

	// Production requires auth.token on every endpoint except /healthz,
	// proxies included, and refuses upstream dials to non-public addresses
	// (loopback, private, link-local: cloud metadata) unless the host has
	// an upstreams: entry.
	Production bool `yaml:"production"`

	// Offline runs the farm air-gapped, typically over an imported bundle:
	// cached pointers never expire, upstreams are never dialed (misses fail
	// fast with a clear error), and the OSV scanner stays off.
	Offline bool `yaml:"offline"`
}

// Default returns the built-in defaults.
func Default() *Config {
	return &Config{
		Listen: ":5050",
		DBPath: "data/thefarm.db",
		TagTTL: 5 * time.Minute,
		S3:     S3Config{Bucket: "thefarm", Prefix: "cas/"},
		Auth:   AuthConfig{AdminNetworks: DefaultAdminNetworks},
	}
}

// Load reads YAML from path, applying defaults. An empty path returns defaults.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.S3.Prefix == "" {
		cfg.S3.Prefix = "cas/"
	}
	if cfg.S3.Bucket == "" {
		return nil, fmt.Errorf("config: s3.bucket is required")
	}
	if cfg.TagTTL <= 0 {
		cfg.TagTTL = 5 * time.Minute
	}
	if cfg.GC.Interval <= 0 {
		cfg.GC.Interval = 15 * time.Minute
	}
	if cfg.GC.MinAge <= 0 {
		cfg.GC.MinAge = 5 * time.Minute
	}
	if cfg.VulnScan.Interval <= 0 {
		cfg.VulnScan.Interval = time.Hour
	}
	if cfg.VulnScan.Rescan <= 0 {
		cfg.VulnScan.Rescan = 24 * time.Hour
	}
	if cfg.VulnScan.OSVURL == "" {
		cfg.VulnScan.OSVURL = "https://api.osv.dev"
	}
	cfg.Auth.Token = os.ExpandEnv(cfg.Auth.Token)
	if cfg.Production && cfg.Auth.Token == "" {
		return nil, fmt.Errorf("config: production: true requires auth.token")
	}
	if len(cfg.Auth.AdminNetworks) == 0 {
		cfg.Auth.AdminNetworks = DefaultAdminNetworks
	}
	for _, n := range cfg.Auth.AdminNetworks {
		if _, err := netip.ParsePrefix(n); err != nil {
			return nil, fmt.Errorf("config: auth.admin_networks: %w", err)
		}
	}
	for host, up := range cfg.Upstreams {
		up.Username = os.ExpandEnv(up.Username)
		up.Password = os.ExpandEnv(up.Password)
		cfg.Upstreams[host] = up
	}
	return cfg, nil
}
