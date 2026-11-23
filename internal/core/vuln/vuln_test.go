package vuln

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/cas"
	"github.com/ambientself/thefarm/internal/core/meta"
)

// fakeOSV serves querybatch and per-id advisory lookups for a handful of
// advisories: lodash@4.17.20 (GHSA-TEST-LODASH, high via database_specific),
// golang.org/x/text@0.3.7 (GO-TEST-TEXT, critical via CVSS vector only),
// busybox in Alpine, openssl in Rocky Linux (an rpm ecosystem), and the Go
// stdlib at any version (a module from a Go binary's build info).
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
			case q.Package.Ecosystem == "Alpine:v3.20" && q.Package.Name == "busybox" && q.Version == "1.36.1-r29":
				results = append(results, map[string][]hit{"vulns": {{ID: "CVE-TEST-BUSYBOX", Modified: "2024-03-03T00:00:00Z"}}})
			case q.Package.Ecosystem == "Rocky Linux:9" && q.Package.Name == "openssl" && q.Version == "1:3.0.7-1.el9":
				// Keyed on the source package name (the installed rpm is the
				// openssl-libs subpackage), with the epoch in the EVR.
				results = append(results, map[string][]hit{"vulns": {{ID: "RLSA-TEST-OPENSSL", Modified: "2024-04-04T00:00:00Z"}}})
			case q.Package.Ecosystem == "Go" && q.Package.Name == "stdlib":
				// Any version: the toolchain that built the test binary.
				results = append(results, map[string][]hit{"vulns": {{ID: "GO-TEST-STDLIB", Modified: "2024-05-05T00:00:00Z"}}})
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
		case "CVE-TEST-BUSYBOX":
			fmt.Fprint(w, `{
				"id": "CVE-TEST-BUSYBOX",
				"summary": "Heap overflow in busybox awk",
				"modified": "2024-03-03T00:00:00Z",
				"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
				"affected": [{
					"package": {"ecosystem": "Alpine:v3.20", "name": "busybox"},
					"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.36.1-r30"}]}]
				}]
			}`)
		case "RLSA-TEST-OPENSSL":
			fmt.Fprint(w, `{
				"id": "RLSA-TEST-OPENSSL",
				"summary": "Buffer overflow in openssl",
				"modified": "2024-04-04T00:00:00Z",
				"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
				"affected": [{
					"package": {"ecosystem": "Rocky Linux:9", "name": "openssl"},
					"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-2.el9"}]}]
				}]
			}`)
		case "GO-TEST-STDLIB":
			fmt.Fprint(w, `{
				"id": "GO-TEST-STDLIB",
				"summary": "Panic in net/http",
				"modified": "2024-05-05T00:00:00Z",
				"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"}],
				"affected": [{
					"package": {"ecosystem": "Go", "name": "stdlib"},
					"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.99.0"}]}]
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
	s := New(db, nil, log, config.VulnScanConfig{OSVURL: fake.srv.URL, Rescan: time.Second})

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
	s := New(db, nil, log, config.VulnScanConfig{OSVURL: srv.URL})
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
	s := New(db, nil, log, config.VulnScanConfig{OSVURL: fake.srv.URL})
	if _, _, err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}

	sev, id, scanned, err := db.WorstVuln(ctx, "gomod", "proxy.golang.org", "golang.org/x/text", "v0.3.7", nil)
	if err != nil || sev != "critical" || id != "GO-TEST-TEXT" || !scanned {
		t.Fatalf("worst vuln: %s %s scanned=%v err=%v", sev, id, scanned, err)
	}
	sev, id, scanned, err = db.WorstVuln(ctx, "npm", "registry.npmjs.org", "lodash", "4.17.20", nil)
	if err != nil || sev != "high" || id != "GHSA-TEST-LODASH" || !scanned {
		t.Fatalf("worst vuln lodash: %s %s scanned=%v err=%v", sev, id, scanned, err)
	}
	// Never-seen version: no findings, not scanned.
	sev, _, scanned, err = db.WorstVuln(ctx, "npm", "registry.npmjs.org", "lodash", "9.9.9", nil)
	if err != nil || sev != "" || scanned {
		t.Fatalf("unseen version: sev=%q scanned=%v err=%v", sev, scanned, err)
	}

	// Exemptions: ignoring the advisory by id (case-insensitive) or by one
	// of its CVE aliases drops the finding; the version stays "scanned".
	for _, ig := range []string{"ghsa-test-lodash", "CVE-2021-23337"} {
		sev, id, scanned, err := db.WorstVuln(ctx, "npm", "registry.npmjs.org", "lodash", "4.17.20", []string{ig})
		if err != nil || sev != "" || id != "" || !scanned {
			t.Fatalf("ignore %q: sev=%q id=%q scanned=%v err=%v", ig, sev, id, scanned, err)
		}
	}
	// Ignoring an unrelated advisory changes nothing.
	sev, id, _, err = db.WorstVuln(ctx, "npm", "registry.npmjs.org", "lodash", "4.17.20", []string{"CVE-0000-0000"})
	if err != nil || sev != "high" || id != "GHSA-TEST-LODASH" {
		t.Fatalf("unrelated ignore: sev=%q id=%q err=%v", sev, id, err)
	}
}

// imageFixture caches a one-layer alpine-style image in a memstore and seeds
// its inventory row, returning (layer digest, manifest digest, version id).
func imageFixture(t *testing.T, db *meta.DB, store core.Store, tag string, withLayer bool) (digest.Digest, digest.Digest, int64) {
	t.Helper()
	ctx := context.Background()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range [][2]string{
		{"etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n"},
		{"lib/apk/db/installed", "P:busybox\nV:1.36.1-r29\n\nP:zlib\nV:1.3.1-r1\n"},
		{"usr/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA", "Name: requests\nVersion: 2.31.0\n"},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: e[0], Mode: 0o644, Size: int64(len(e[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(e[1]))
	}
	tw.Close()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(buf.Bytes())
	zw.Close()
	layerDigest := digest.FromBytes(gz.Bytes())
	if withLayer {
		if _, _, err := store.Put(ctx, bytes.NewReader(gz.Bytes()), ""); err != nil {
			t.Fatal(err)
		}
	}
	manifest := fmt.Sprintf(`{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":%q,"size":%d}]}`,
		layerDigest, gz.Len())
	manifestDigest, _, err := store.Put(ctx, strings.NewReader(manifest), "")
	if err != nil {
		t.Fatal(err)
	}
	artID, err := db.UpsertArtifact(ctx, "oci", "docker.io", "library/alpine")
	if err != nil {
		t.Fatal(err)
	}
	verID, err := db.UpsertVersion(ctx, artID, tag, manifestDigest.String(), int64(len(manifest)))
	if err != nil {
		t.Fatal(err)
	}
	// What the adapter's linkChildren records for the manifest's children.
	if err := db.LinkVersionBlob(ctx, verID, layerDigest.String()); err != nil {
		t.Fatal(err)
	}
	return layerDigest, manifestDigest, verID
}

func TestSweepImages(t *testing.T) {
	ctx := context.Background()
	db, err := meta.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := cas.NewMem()
	_, manifestDigest, verID := imageFixture(t, db, store, "3.20", true)

	fake := newFakeOSV(t)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	s := New(db, store, log, config.VulnScanConfig{OSVURL: fake.srv.URL})

	scanned, found, err := s.Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if scanned != 1 || found != 1 {
		t.Fatalf("sweep: scanned=%d found=%d", scanned, found)
	}
	// The SBOM landed: OS packages under the distro ecosystem plus the
	// Python package, each queried against OSV.
	pkgs, err := db.ImagePackages(ctx, verID)
	if err != nil || len(pkgs) != 3 {
		t.Fatalf("image packages: %+v (%v)", pkgs, err)
	}
	joined := strings.Join(fake.versions, " ")
	for _, want := range []string{"Alpine:v3.20/busybox@1.36.1-r29", "Alpine:v3.20/zlib@1.3.1-r1", "PyPI/requests@2.31.0"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("OSV did not see %s: %v", want, fake.versions)
		}
	}
	ext, ok, err := db.ImageExtractState(ctx, verID)
	if err != nil || !ok || ext.Status != "complete" || ext.PackageCount != 3 {
		t.Fatalf("extract state: %+v ok=%v err=%v", ext, ok, err)
	}
	// The finding is attributed to the package inside the image.
	findings, err := db.ListVulnFindings(ctx, "oci", "", "", 10)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings: %+v (%v)", findings, err)
	}
	f := findings[0]
	if f.VulnID != "CVE-TEST-BUSYBOX" || f.Package != "busybox" || f.Severity != "critical" ||
		f.FixedVersion != "1.36.1-r30" || f.Name != "library/alpine" {
		t.Fatalf("finding: %+v", f)
	}

	// Policy lookups hit the same findings by tag and by digest.
	if sev, id, scanned, err := db.WorstVuln(ctx, "oci", "docker.io", "library/alpine", "3.20", nil); err != nil ||
		sev != "critical" || id != "CVE-TEST-BUSYBOX" || !scanned {
		t.Fatalf("worst by tag: %s %s scanned=%v err=%v", sev, id, scanned, err)
	}
	if sev, _, scanned, err := db.WorstVuln(ctx, "oci", "docker.io", "library/alpine", manifestDigest.String(), nil); err != nil ||
		sev != "critical" || !scanned {
		t.Fatalf("worst by digest: %s scanned=%v err=%v", sev, scanned, err)
	}

	// Unchanged image: nothing due, no further OSV traffic.
	batches := fake.batches.Load()
	if scanned, _, err := s.Sweep(ctx); err != nil || scanned != 0 {
		t.Fatalf("resweep: scanned=%d err=%v", scanned, err)
	}
	if fake.batches.Load() != batches {
		t.Fatal("resweep queried OSV for an unchanged image")
	}
}

func TestSweepImageMissingLayer(t *testing.T) {
	ctx := context.Background()
	db, err := meta.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := cas.NewMem()
	layerDigest, _, verID := imageFixture(t, db, store, "3.20", false) // layer NOT cached

	fake := newFakeOSV(t)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	s := New(db, store, log, config.VulnScanConfig{OSVURL: fake.srv.URL})

	// The image is marked scanned (fail-open) with the gap recorded.
	if scanned, found, err := s.Sweep(ctx); err != nil || scanned != 1 || found != 0 {
		t.Fatalf("sweep: scanned=%d found=%d err=%v", scanned, found, err)
	}
	ext, ok, err := db.ImageExtractState(ctx, verID)
	if err != nil || !ok || ext.Status != "missing-layers" {
		t.Fatalf("extract state: %+v ok=%v err=%v", ext, ok, err)
	}
	if pkgs, _ := db.ImagePackages(ctx, verID); len(pkgs) != 0 {
		t.Fatalf("packages from an unextractable image: %+v", pkgs)
	}

	// The layer arrives (a client pulled it): the blob hook re-arms the scan
	// and the next sweep extracts fully.
	var gz bytes.Buffer // rebuild the same layer bytes
	func() {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, e := range [][2]string{
			{"etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n"},
			{"lib/apk/db/installed", "P:busybox\nV:1.36.1-r29\n\nP:zlib\nV:1.3.1-r1\n"},
			{"usr/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA", "Name: requests\nVersion: 2.31.0\n"},
		} {
			tw.WriteHeader(&tar.Header{Name: e[0], Mode: 0o644, Size: int64(len(e[1])), Typeflag: tar.TypeReg})
			tw.Write([]byte(e[1]))
		}
		tw.Close()
		zw := gzip.NewWriter(&gz)
		zw.Write(buf.Bytes())
		zw.Close()
	}()
	if _, _, err := store.Put(ctx, bytes.NewReader(gz.Bytes()), layerDigest); err != nil {
		t.Fatal(err)
	}
	if err := db.InvalidateScansForBlob(ctx, layerDigest.String()); err != nil {
		t.Fatal(err)
	}
	if scanned, found, err := s.Sweep(ctx); err != nil || scanned != 1 || found != 1 {
		t.Fatalf("resweep after layer arrival: scanned=%d found=%d err=%v", scanned, found, err)
	}
	if ext, _, _ := db.ImageExtractState(ctx, verID); ext.Status != "complete" || ext.PackageCount != 3 {
		t.Fatalf("extract state after layer arrival: %+v", ext)
	}
}

// rpmTestHeader builds a minimal rpm header blob (big-endian index entries +
// data), mirroring the fuller builder in the image package's tests.
func rpmTestHeader(name, version, release, sourcerpm string, epoch int) []byte {
	type ent struct{ Tag, Typ, Off, Cnt uint32 }
	var ents []ent
	var data []byte
	if epoch >= 0 {
		ents = append(ents, ent{1003, 4, uint32(len(data)), 1}) // RPMTAG_EPOCH, INT32
		data = binary.BigEndian.AppendUint32(data, uint32(epoch))
	}
	addStr := func(tag uint32, s string) {
		ents = append(ents, ent{tag, 6, uint32(len(data)), 1}) // STRING
		data = append(data, s...)
		data = append(data, 0)
	}
	addStr(1000, name)      // RPMTAG_NAME
	addStr(1001, version)   // RPMTAG_VERSION
	addStr(1002, release)   // RPMTAG_RELEASE
	addStr(1044, sourcerpm) // RPMTAG_SOURCERPM
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, uint32(len(ents)))
	binary.Write(&buf, binary.BigEndian, uint32(len(data)))
	for _, e := range ents {
		binary.Write(&buf, binary.BigEndian, e)
	}
	buf.Write(data)
	return buf.Bytes()
}

// rpmTestNDB wraps header blobs in rpm's ndb container (Packages.db).
func rpmTestNDB(blobs [][]byte) []byte {
	le := binary.LittleEndian
	buf := make([]byte, 4096) // header + 254 slots fill one slot page
	le.PutUint32(buf[0:], 'R'|'p'<<8|'m'<<16|'P'<<24)
	le.PutUint32(buf[12:], 1) // one slot page
	for off := 32; off+16 <= 4096; off += 16 {
		le.PutUint32(buf[off:], 'S'|'l'<<8|'o'<<16|'t'<<24)
	}
	for i, blob := range blobs {
		blk := len(buf) / 16
		slot := 32 + i*16
		le.PutUint32(buf[slot+4:], uint32(i+1))
		le.PutUint32(buf[slot+8:], uint32(blk))
		le.PutUint32(buf[slot+12:], uint32((16+len(blob)+15)/16))
		hdr := make([]byte, 16)
		le.PutUint32(hdr[0:], 'B'|'l'<<8|'b'<<16|'S'<<24)
		le.PutUint32(hdr[4:], uint32(i+1))
		le.PutUint32(hdr[12:], uint32(len(blob)))
		buf = append(buf, hdr...)
		buf = append(buf, blob...)
		if pad := (16 - len(buf)%16) % 16; pad > 0 {
			buf = append(buf, make([]byte, pad)...)
		}
	}
	return buf
}

// TestSweepImageRpmAndGo runs the whole pipeline over a Rocky Linux-style
// image carrying an rpm database and a Go binary (the test executable):
// extraction, OSV queries under the rpm ecosystem and Go, and findings
// attributed to the packages inside the image.
func TestSweepImageRpmAndGo(t *testing.T) {
	ctx := context.Background()
	db, err := meta.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := cas.NewMem()

	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatal(err)
	}
	rpmdb := rpmTestNDB([][]byte{
		// The installed rpm is the openssl-libs subpackage; the advisory is
		// keyed on its source package openssl.
		rpmTestHeader("openssl-libs", "3.0.7", "1.el9", "openssl-3.0.7-1.el9.src.rpm", 1),
	})
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range []struct {
		name string
		data []byte
		mode int64
	}{
		{"etc/os-release", []byte("ID=\"rocky\"\nVERSION_ID=\"9.3\"\n"), 0o644},
		{"var/lib/rpm/Packages.db", rpmdb, 0o644},
		{"app/server", exe, 0o755},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write(e.data)
	}
	tw.Close()
	layerDigest, _, err := store.Put(ctx, bytes.NewReader(buf.Bytes()), "")
	if err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf(`{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":%d}]}`,
		layerDigest, buf.Len())
	manifestDigest, _, err := store.Put(ctx, strings.NewReader(manifest), "")
	if err != nil {
		t.Fatal(err)
	}
	artID, err := db.UpsertArtifact(ctx, "oci", "registry.example.com", "apps/server")
	if err != nil {
		t.Fatal(err)
	}
	verID, err := db.UpsertVersion(ctx, artID, "1.0", manifestDigest.String(), int64(len(manifest)))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.LinkVersionBlob(ctx, verID, layerDigest.String()); err != nil {
		t.Fatal(err)
	}

	fake := newFakeOSV(t)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	s := New(db, store, log, config.VulnScanConfig{OSVURL: fake.srv.URL})

	scanned, found, err := s.Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if scanned != 1 || found != 2 {
		t.Fatalf("sweep: scanned=%d found=%d", scanned, found)
	}
	// The subpackage was queried under its own name and its source package's,
	// EVR epoch included; the Go binary yielded a stdlib query at the
	// toolchain version.
	joined := strings.Join(fake.versions, " ")
	goVersion := strings.TrimPrefix(runtime.Version(), "go")
	for _, want := range []string{
		"Rocky Linux:9/openssl-libs@1:3.0.7-1.el9",
		"Rocky Linux:9/openssl@1:3.0.7-1.el9",
		"Go/stdlib@" + goVersion,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("OSV did not see %s: %v", want, fake.versions)
		}
	}
	ext, ok, err := db.ImageExtractState(ctx, verID)
	if err != nil || !ok || ext.Status != "complete" || ext.PackageCount < 3 {
		t.Fatalf("extract state: %+v ok=%v err=%v", ext, ok, err)
	}
	// Both findings land on the image, attributed to the package inside it.
	findings, err := db.ListVulnFindings(ctx, "oci", "", "", 10)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings: %+v (%v)", findings, err)
	}
	byID := map[string]meta.VulnFinding{}
	for _, f := range findings {
		byID[f.VulnID] = f
	}
	if f := byID["RLSA-TEST-OPENSSL"]; f.Package != "openssl" || f.FixedVersion != "1:3.0.7-2.el9" {
		t.Fatalf("rpm finding: %+v", f)
	}
	if f := byID["GO-TEST-STDLIB"]; f.Package != "stdlib" || f.FixedVersion != "1.99.0" {
		t.Fatalf("go finding: %+v", f)
	}
	// vulns: policy sees them (WorstVuln is what gating consults).
	if sev, _, scanned, err := db.WorstVuln(ctx, "oci", "registry.example.com", "apps/server", "1.0", nil); err != nil ||
		sev == "" || !scanned {
		t.Fatalf("worst vuln: %q scanned=%v err=%v", sev, scanned, err)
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
	s := New(db, nil, log, config.VulnScanConfig{OSVURL: fake.srv.URL, Interval: time.Hour})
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
