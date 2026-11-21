package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseByteSize(t *testing.T) {
	cases := map[string]ByteSize{
		"123":    123,
		"1KB":    1 << 10,
		"512MiB": 512 << 20,
		"10GB":   10 << 30,
		"1.5TB":  ByteSize(1.5 * (1 << 40)),
		"2g":     2 << 30,
		"100B":   100,
	}
	for in, want := range cases {
		got, err := ParseByteSize(in)
		if err != nil || got != want {
			t.Errorf("ParseByteSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "GB", "-1MB", "ten"} {
		if _, err := ParseByteSize(bad); err == nil {
			t.Errorf("ParseByteSize(%q) should fail", bad)
		}
	}
}

func TestLoadUpstreamsAndGC(t *testing.T) {
	t.Setenv("TEST_HUB_TOKEN", "sekrit")
	dir := t.TempDir()
	path := filepath.Join(dir, "thefarm.yaml")
	os.WriteFile(path, []byte(`
s3: { bucket: thefarm }
gc:
  max_bytes: 10GiB
  interval: 30m
upstreams:
  internal.example.com: https://mirror.example.com   # pre-M6 scalar form
  docker.io:
    username: rb
    password: ${TEST_HUB_TOKEN}
`), 0o644)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GC.MaxBytes != 10<<30 || cfg.GC.Interval != 30*time.Minute {
		t.Fatalf("gc config: %+v", cfg.GC)
	}
	if cfg.GC.MinAge != 5*time.Minute {
		t.Fatalf("min_age default: %v", cfg.GC.MinAge)
	}
	if u := cfg.Upstreams["internal.example.com"]; u.URL != "https://mirror.example.com" || u.Username != "" {
		t.Fatalf("scalar upstream: %+v", u)
	}
	if u := cfg.Upstreams["docker.io"]; u.Username != "rb" || u.Password != "sekrit" {
		t.Fatalf("credential upstream: %+v", u)
	}
}

func TestLoadGCDisabledByDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "thefarm.yaml")
	os.WriteFile(path, []byte("s3: { bucket: thefarm }\n"), 0o644)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GC.MaxBytes != 0 {
		t.Fatalf("gc should be off by default, got %d", cfg.GC.MaxBytes)
	}
}
