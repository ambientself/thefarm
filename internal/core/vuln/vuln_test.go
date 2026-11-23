package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core/meta"
)

// fakeOSV serves querybatch and per-id advisory lookups for two advisories:
// lodash@4.17.20 (GHSA-TEST-LODASH, high via database_specific) and
// golang.org/x/text@0.3.7 (GO-TEST-TEXT, critical via CVSS vector only).
type fakeOSV struct {
	srv       *httptest.Server
	batches   atomic.Int64
	fetches   atomic.Int64
	versions  []string // versions seen in queries, in order
	versionMu chan struct{}
}

func newFakeOSV(t *testing.T) *fakeOSV {
	f := &fakeOSV{versionMu: make(chan struct{}, 1)}
	f.versionMu <- struct{}{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		f.batches.Add(1)
		var in struct {
			Queries []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("bad querybatch body: %v", err)
		}
		type hit struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		}
		var results []map[string][]hit
		<-f.versionMu
		for _, q := range in.Queries {
			f.versions = append(f.versions, q.Package.Ecosystem+"/"+q.Package.Name+"@"+q.Version)
			switch {
			case q.Package.Ecosystem == "npm" && q.Package.Name == "lodash" && q.Version == "4.17.20":
				// A GHSA and an ecosystem advisory for the same CVE, as OSV
				// returns in practice; the farm must not double-count them.
				results = append(results, map[string][]hit{"vulns": {
					{ID: "GHSA-TEST-LODASH", Modified: "2024-01-01T00:00:00Z"},
					{ID: "PYSEC-STYLE-DUP", Modified: "2024-01-01T00:00:00Z"},
				}})
			case q.Package.Ecosystem == "Go" && q.Package.Name == "golang.org/x/text" && q.Version == "0.3.7":
				results = append(results, map[string][]hit{"vulns": {{ID: "GO-TEST-TEXT", Modified: "2024-02-02T00:00:00Z"}}})
			default:
				results = append(results, map[string][]hit{})
			}
		}
		f.versionMu <- struct{}{}
		json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.fetches.Add(1)
		switch r.PathValue("id") {
		case "PYSEC-STYLE-DUP":
			fmt.Fprint(w, `{
				"id": "PYSEC-STYLE-DUP",
				"summary": "Command injection in lodash (ecosystem record)",
				"aliases": ["CVE-2021-23337", "GHSA-TEST-LODASH"],
				"modified": "2024-01-01T00:00:00Z"
			}`)
		case "GHSA-TEST-LODASH":
			fmt.Fprint(w, `{
				"id": "GHSA-TEST-LODASH",
				"summary": "Command injection in lodash",
				"aliases": ["CVE-2021-23337", "PYSEC-STYLE-DUP"],
				"modified": "2024-01-01T00:00:00Z",
				"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"}],
				"database_specific": {"severity": "HIGH"},
				"affected": [{
					"package": {"ecosystem": "npm", "name": "lodash"},
					"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]
				}]
			}`)
		case "GO-TEST-TEXT":
			fmt.Fprint(w, `{
				"id": "GO-TEST-TEXT",
				"summary": "Denial of service in x/text",
				"aliases": ["CVE-2022-99999"],
				"modified": "2024-02-02T00:00:00Z",
				"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
				"affected": [{
					"package": {"ecosystem": "Go", "name": "golang.org/x/text"},
					"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.3.8"}]}]
				}]
			}`)
		default:
			http.NotFound(w, r)
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func seedVersion(t *testing.T, db *meta.DB, typ, upstream, name, version string) int64 {
	t.Helper()
	ctx := context.Background()
	artID, err := db.UpsertArtifact(ctx, typ, upstream, name)
	if err != nil {
		t.Fatal(err)
	}
	verID, err := db.UpsertVersion(ctx, artID, version, "sha256:"+name, 100)
	if err != nil {
		t.Fatal(err)
	}
	return verID
}

func TestSweep(t *testing.T) {
	ctx := context.Background()
	db, err := meta.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seedVersion(t, db, "npm", "registry.npmjs.org", "lodash", "4.17.20")
	seedVersion(t, db, "npm", "registry.npmjs.org", "left-pad", "1.3.0")
	seedVersion(t, db, "gomod", "proxy.golang.org", "golang.org/x/text", "v0.3.7")
	seedVersion(t, db, "oci", "docker.io", "library/alpine", "3.20") // never scanned

	fake := newFakeOSV(t)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	s := New(db, log, config.VulnScanConfig{OSVURL: fake.srv.URL, Rescan: time.Second})

	scanned, found, err := s.Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if scanned != 3 || found != 2 {
		t.Fatalf("sweep: scanned=%d found=%d", scanned, found)
	}
	// The gomod version was queried with the "v" prefix stripped; oci skipped.
	joined := strings.Join(fake.versions, " ")
	if !strings.Contains(joined, "Go/golang.org/x/text@0.3.7") {
		t.Fatalf("gomod v prefix not stripped: %v", fake.versions)
	}
	if strings.Contains(joined, "alpine") {
		t.Fatalf("oci version was queried: %v", fake.versions)
	}

	// Findings: critical (CVSS 9.8, no database_specific) sorts first, then
	// high (database_specific wins over its 7.5 vector).
	findings, err := db.ListVulnFindings(ctx, "", "", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings: %+v", findings)
	}
	first, second := findings[0], findings[1]
	if first.VulnID != "GO-TEST-TEXT" || first.Severity != "critical" || first.FixedVersion != "0.3.8" {
		t.Fatalf("first finding: %+v", first)
	}
	if second.VulnID != "GHSA-TEST-LODASH" || second.Severity != "high" ||
		second.FixedVersion != "4.17.21" || !strings.Contains(second.Aliases, "CVE-2021-23337") {
		t.Fatalf("second finding: %+v", second)
	}

	// Filters.
	if out, _ := db.ListVulnFindings(ctx, "npm", "", "", 100); len(out) != 1 || out[0].Name != "lodash" {
		t.Fatalf("type filter: %+v", out)
	}
	if out, _ := db.ListVulnFindings(ctx, "", "critical", "", 100); len(out) != 1 || out[0].Severity != "critical" {
		t.Fatalf("severity filter: %+v", out)
	}
	if out, _ := db.ListVulnFindings(ctx, "", "", "CVE-2021", 100); len(out) != 1 || out[0].VulnID != "GHSA-TEST-LODASH" {
		t.Fatalf("query filter: %+v", out)
	}
	counts, err := db.VulnSeverityCounts(ctx)
	if err != nil || counts["critical"] != 1 || counts["high"] != 1 {
		t.Fatalf("severity counts: %v (%v)", counts, err)
	}

	// A second sweep right away finds nothing due: everything was just scanned.
	batches := fake.batches.Load()
	if scanned, _, err := s.Sweep(ctx); err != nil || scanned != 0 {
		t.Fatalf("fresh resweep: scanned=%d err=%v", scanned, err)
	}
	if fake.batches.Load() != batches {
		t.Fatal("fresh resweep still queried OSV")
	}

	// After the rescan window passes, versions are due again — and the
	// advisory, unchanged upstream, is refetched only once per sweep.
	time.Sleep(2100 * time.Millisecond) // > rescan + 1s (scan times have second granularity)
	fetches := fake.fetches.Load()
	if scanned, _, err := s.Sweep(ctx); err != nil || scanned != 3 {
		t.Fatalf("rescan: scanned=%d err=%v", scanned, err)
	}
	if got := fake.fetches.Load() - fetches; got != 3 {
		t.Fatalf("rescan fetched %d advisory records, want 3 (one per id)", got)
	}
}

func TestSweepOSVDown(t *testing.T) {
	ctx := context.Background()
	db, err := meta.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seedVersion(t, db, "npm", "registry.npmjs.org", "lodash", "4.17.20")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer srv.Close()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	s := New(db, log, config.VulnScanConfig{OSVURL: srv.URL})
	if _, _, err := s.Sweep(ctx); err == nil {
		t.Fatal("sweep should surface OSV failure")
	}
	// The version stays due: nothing was marked scanned.
	refs, err := db.VersionsToScan(ctx, ScannableTypes(), time.Now().Unix(), 10)
	if err != nil || len(refs) != 1 {
		t.Fatalf("version not still due: %v (%v)", refs, err)
	}
}

func TestWorstVuln(t *testing.T) {
	ctx := context.Background()
	db, err := meta.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	seedVersion(t, db, "npm", "registry.npmjs.org", "lodash", "4.17.20")
	seedVersion(t, db, "gomod", "proxy.golang.org", "golang.org/x/text", "v0.3.7")

	fake := newFakeOSV(t)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	s := New(db, log, config.VulnScanConfig{OSVURL: fake.srv.URL})
	if _, _, err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}

	sev, id, scanned, err := db.WorstVuln(ctx, "gomod", "proxy.golang.org", "golang.org/x/text", "v0.3.7")
	if err != nil || sev != "critical" || id != "GO-TEST-TEXT" || !scanned {
		t.Fatalf("worst vuln: %s %s scanned=%v err=%v", sev, id, scanned, err)
	}
	sev, id, scanned, err = db.WorstVuln(ctx, "npm", "registry.npmjs.org", "lodash", "4.17.20")
	if err != nil || sev != "high" || id != "GHSA-TEST-LODASH" || !scanned {
		t.Fatalf("worst vuln lodash: %s %s scanned=%v err=%v", sev, id, scanned, err)
	}
	// Never-seen version: no findings, not scanned.
	sev, _, scanned, err = db.WorstVuln(ctx, "npm", "registry.npmjs.org", "lodash", "9.9.9")
	if err != nil || sev != "" || scanned {
		t.Fatalf("unseen version: sev=%q scanned=%v err=%v", sev, scanned, err)
	}
}

func TestKickTriggersSweep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := meta.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	fake := newFakeOSV(t)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	s := New(db, log, config.VulnScanConfig{OSVURL: fake.srv.URL, Interval: time.Hour})
	s.kickDelay = 10 * time.Millisecond
	db.SetVersionHook(s.Kick)
	go s.Run(ctx) // initial sweep sees an empty inventory

	time.Sleep(50 * time.Millisecond)
	seedVersion(t, db, "npm", "registry.npmjs.org", "lodash", "4.17.20") // fires the hook

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if out, _ := db.ListVulnFindings(ctx, "", "", "", 10); len(out) == 1 {
			return // scanned well before the hour interval
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("kick did not trigger a sweep within 3s")
}
