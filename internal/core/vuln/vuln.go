// Package vuln scans the inventory against the OSV.dev vulnerability
// database. The inventory already names exactly what a scan needs —
// (ecosystem, name, version) for every package the cluster pulled — so no
// agents, lockfiles, or SBOMs are involved. Findings are report-only: they
// never block a pull.
//
// Container images, Helm charts, and generic artifacts are not scanned: they
// have no package-level identity without SBOM extraction (a later milestone).
package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core/meta"
	"github.com/ambientself/thefarm/internal/metrics"
)

// ecosystems maps thefarm artifact types to OSV ecosystem names.
var ecosystems = map[string]string{
	"npm":    "npm",
	"pypi":   "PyPI",
	"gomod":  "Go",
	"crates": "crates.io",
}

// ScannableTypes returns the artifact types the scanner covers.
func ScannableTypes() []string {
	return []string{"npm", "pypi", "gomod", "crates"}
}

// osvVersion maps an inventory version to the form OSV expects. Go advisories
// use bare semver (osv-scanner strips the module "v" prefix the same way).
func osvVersion(typ, v string) string {
	if typ == "gomod" {
		return strings.TrimPrefix(v, "v")
	}
	return v
}

const batchSize = 500

// Scanner periodically checks inventory versions against OSV.
type Scanner struct {
	db        *meta.DB
	log       *slog.Logger
	client    *http.Client
	baseURL   string
	interval  time.Duration
	rescan    time.Duration
	kick      chan struct{}
	kickDelay time.Duration // settle time after a kick before sweeping
}

// New builds a scanner from config, applying defaults for zero values.
func New(db *meta.DB, log *slog.Logger, cfg config.VulnScanConfig) *Scanner {
	s := &Scanner{
		db:        db,
		log:       log,
		client:    &http.Client{Timeout: 30 * time.Second},
		baseURL:   strings.TrimSuffix(cfg.OSVURL, "/"),
		interval:  cfg.Interval,
		rescan:    cfg.Rescan,
		kick:      make(chan struct{}, 1),
		kickDelay: 2 * time.Second,
	}
	if s.baseURL == "" {
		s.baseURL = "https://api.osv.dev"
	}
	if s.interval <= 0 {
		s.interval = time.Hour
	}
	if s.rescan <= 0 {
		s.rescan = 24 * time.Hour
	}
	return s
}

// Kick asks for a sweep soon (non-blocking; kicks coalesce). The version
// hook calls it on every upsert so a newly pulled version is scanned within
// seconds instead of waiting out the interval — that is what keeps the
// fail-open window of vulns: policy rules to roughly one pull.
func (s *Scanner) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Run sweeps once at startup and then on the configured interval — or sooner
// when kicked — until ctx is done. Rescans on the cadence matter: advisories
// are published for versions the farm served long ago.
func (s *Scanner) Run(ctx context.Context) {
	s.log.Info("vuln scanner running", "osv", s.baseURL, "interval", s.interval, "rescan", s.rescan)
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		if n, found, err := s.Sweep(ctx); err != nil {
			s.log.Error("vuln sweep failed", "err", err)
		} else if n > 0 {
			s.log.Info("vuln sweep done", "versions", n, "findings", found)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
			// Let the burst of upserts from one install settle, absorbing
			// further kicks, then sweep once for all of them.
			settle := time.After(s.kickDelay)
		drain:
			for {
				select {
				case <-ctx.Done():
					return
				case <-s.kick:
				case <-settle:
					break drain
				}
			}
		}
	}
}

// Sweep scans every version due for a (re)scan, returning how many versions
// were checked and how many findings they currently have. OSV failures skip
// the affected versions (they stay due) without aborting the sweep.
func (s *Scanner) Sweep(ctx context.Context) (scanned, findings int64, err error) {
	cutoff := time.Now().Add(-s.rescan).Unix()
	records := map[string]*osvRecord{} // sweep-local advisory memo
	for {
		refs, err := s.db.VersionsToScan(ctx, ScannableTypes(), cutoff, batchSize)
		if err != nil {
			return scanned, findings, err
		}
		if len(refs) == 0 {
			break
		}
		hits, err := s.queryBatch(ctx, refs)
		if err != nil {
			// Whole batch failed (OSV unreachable); versions stay unscanned.
			metrics.VulnOSVErrors.Inc()
			return scanned, findings, err
		}
		progress := false
		for i, ref := range refs {
			recs := []*osvRecord{}
			ok := true
			for _, hit := range hits[i] {
				rec := s.record(ctx, records, hit.ID)
				if rec == nil {
					ok = false // fetch failed; leave this version due for rescan
					break
				}
				recs = append(recs, rec)
			}
			if !ok {
				continue
			}
			vv := []meta.VersionVuln{}
			for _, rec := range dedupeAliases(recs) {
				vv = append(vv, meta.VersionVuln{
					VulnID:       rec.ID,
					FixedVersion: fixedVersion(rec, ecosystems[ref.Type], ref.Name),
				})
			}
			if err := s.db.SetVersionVulns(ctx, ref.VersionID, vv); err != nil {
				return scanned, findings, err
			}
			progress = true
			scanned++
			findings += int64(len(vv))
			metrics.VulnScannedVersions.Inc()
			if len(vv) > 0 {
				s.log.Warn("vulnerable version in inventory",
					"type", ref.Type, "name", ref.Name, "version", ref.Version, "vulns", len(vv))
			}
		}
		if !progress {
			break // every version in the batch failed; don't spin
		}
	}
	s.updateGauges(ctx)
	return scanned, findings, nil
}

func (s *Scanner) updateGauges(ctx context.Context) {
	counts, err := s.db.VulnSeverityCounts(ctx)
	if err != nil {
		return
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "unknown"} {
		metrics.VulnFindings.WithLabelValues(sev).Set(float64(counts[sev]))
	}
}

// --- OSV API ---

type osvHit struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

// queryBatch asks OSV about each ref, returning hits aligned with refs.
func (s *Scanner) queryBatch(ctx context.Context, refs []meta.VersionRef) ([][]osvHit, error) {
	type pkg struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}
	type query struct {
		Package pkg    `json:"package"`
		Version string `json:"version"`
	}
	var body struct {
		Queries []query `json:"queries"`
	}
	for _, r := range refs {
		body.Queries = append(body.Queries, query{
			Package: pkg{Name: r.Name, Ecosystem: ecosystems[r.Type]},
			Version: osvVersion(r.Type, r.Version),
		})
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL+"/v1/querybatch", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv querybatch: %s", resp.Status)
	}
	var out struct {
		Results []struct {
			Vulns         []osvHit `json:"vulns"`
			NextPageToken string   `json:"next_page_token"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if len(out.Results) != len(refs) {
		return nil, fmt.Errorf("osv querybatch: %d results for %d queries", len(out.Results), len(refs))
	}
	hits := make([][]osvHit, len(refs))
	for i, r := range out.Results {
		hits[i] = r.Vulns
		if r.NextPageToken != "" {
			s.log.Warn("osv returned paginated vulns for a version query; extra pages ignored",
				"name", refs[i].Name, "version", refs[i].Version)
		}
	}
	return hits, nil
}

// osvRecord is the subset of an OSV advisory the farm stores.
type osvRecord struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Aliases  []string `json:"aliases"`
	Modified string   `json:"modified"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced"`
				Fixed      string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// record returns the advisory, via the sweep memo, fetching and upserting it
// when it is new or changed. nil means the fetch failed (already counted).
func (s *Scanner) record(ctx context.Context, memo map[string]*osvRecord, id string) *osvRecord {
	if rec, seen := memo[id]; seen {
		return rec // may be nil: a fetch that already failed this sweep
	}
	rec, err := s.fetchVuln(ctx, id)
	if err != nil {
		s.log.Warn("osv fetch failed", "id", id, "err", err)
		metrics.VulnOSVErrors.Inc()
		memo[id] = nil
		return nil
	}
	memo[id] = rec
	stored, known, err := s.db.VulnModified(ctx, id)
	if err == nil && (!known || stored != rec.Modified) {
		sev, score := severity(rec)
		if err := s.db.UpsertVuln(ctx, meta.VulnRecord{
			ID:        rec.ID,
			Aliases:   strings.Join(rec.Aliases, ","),
			Summary:   rec.Summary,
			Severity:  sev,
			CVSSScore: score,
			Modified:  rec.Modified,
		}); err != nil {
			s.log.Warn("store advisory failed", "id", id, "err", err)
		}
	}
	return rec
}

func (s *Scanner) fetchVuln(ctx context.Context, id string) (*osvRecord, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+"/v1/vulns/"+id, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv vulns/%s: %s", id, resp.Status)
	}
	var rec osvRecord
	if err := json.NewDecoder(resp.Body).Decode(&rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// severity derives (bucket, cvss score) for an advisory: the GHSA-style
// database_specific severity when present, else a bucket computed from the
// best CVSS vector.
func severity(rec *osvRecord) (string, float64) {
	score := 0.0
	for _, sv := range rec.Severity {
		if s := cvssScore(sv.Score); s > score {
			score = s
		}
	}
	if ds := strings.ToLower(rec.DatabaseSpecific.Severity); ds != "" {
		if ds == "moderate" {
			ds = "medium"
		}
		switch ds {
		case "critical", "high", "medium", "low":
			return ds, score
		}
	}
	switch {
	case score >= 9:
		return "critical", score
	case score >= 7:
		return "high", score
	case score >= 4:
		return "medium", score
	case score > 0:
		return "low", score
	}
	return "unknown", score
}

// cvssScore computes the base score of a CVSS vector string (0 if unparseable).
func cvssScore(vector string) float64 {
	switch {
	case strings.HasPrefix(vector, "CVSS:4.0"):
		if v, err := gocvss40.ParseVector(vector); err == nil {
			return v.Score()
		}
	case strings.HasPrefix(vector, "CVSS:3.1"):
		if v, err := gocvss31.ParseVector(vector); err == nil {
			return v.BaseScore()
		}
	case strings.HasPrefix(vector, "CVSS:3.0"):
		if v, err := gocvss30.ParseVector(vector); err == nil {
			return v.BaseScore()
		}
	case strings.HasPrefix(vector, "AV:"):
		if v, err := gocvss20.ParseVector(vector); err == nil {
			return v.BaseScore()
		}
	}
	return 0
}

// dedupeAliases drops advisories that alias another advisory in the same
// result set: OSV often returns a GHSA and an ecosystem record (PYSEC-...,
// GO-...) for the same CVE, which would double-count findings. GHSA records
// win (they carry severity); ties break on the lower id.
func dedupeAliases(recs []*osvRecord) []*osvRecord {
	rank := func(id string) int {
		if strings.HasPrefix(id, "GHSA-") {
			return 0
		}
		return 1
	}
	prefer := func(a, b *osvRecord) bool { // keep a over b
		if ra, rb := rank(a.ID), rank(b.ID); ra != rb {
			return ra < rb
		}
		return a.ID < b.ID
	}
	out := make([]*osvRecord, 0, len(recs))
	for _, rec := range recs {
		dup := false
		for _, other := range recs {
			if other.ID == rec.ID {
				continue
			}
			for _, al := range other.Aliases {
				if al == rec.ID && prefer(other, rec) {
					dup = true
				}
			}
		}
		if !dup {
			out = append(out, rec)
		}
	}
	return out
}

// fixedVersion is a best-effort "upgrade to" hint: the first fixed event in
// the affected entry matching this package.
func fixedVersion(rec *osvRecord, ecosystem, name string) string {
	for _, a := range rec.Affected {
		if a.Package.Ecosystem != ecosystem || a.Package.Name != name {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					return e.Fixed
				}
			}
		}
	}
	return ""
}
