// Package config loads thefarm's YAML configuration.
package config

import (
	"bytes"
	"fmt"
	"os"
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

// Config is the top-level configuration.
type Config struct {
	Listen      string            `yaml:"listen"`
	ExternalURL string            `yaml:"external_url"` // base URL clients reach us at (index rewriting)
	DBPath      string            `yaml:"db_path"`
	PolicyPath  string            `yaml:"policy_path"`
	S3          S3Config          `yaml:"s3"`
	TLS         TLSConfig         `yaml:"tls"`
	Upstreams   map[string]string `yaml:"upstreams"` // host key -> base URL override
	TagTTL      time.Duration     `yaml:"tag_ttl"`   // freshness window for mutable refs (tags)
}

// Default returns the built-in defaults.
func Default() *Config {
	return &Config{
		Listen:     ":5000",
		DBPath:     "data/thefarm.db",
		TagTTL:     5 * time.Minute,
		S3:         S3Config{Bucket: "thefarm", Prefix: "cas/"},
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
	return cfg, nil
}
