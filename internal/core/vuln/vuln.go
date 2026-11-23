// Package vuln scans the inventory against the OSV.dev vulnerability
// database. For package types the inventory already names exactly what a
// scan needs — (ecosystem, name, version) for every package the cluster
// pulled. Container images are scanned through the internal/core/image
// extractor: the packages inside cached layers, attributed back to the
// image's version row so vulns: policy rules gate images like anything else.
// Helm charts and generic artifacts have no package identity and are not
// scanned.
package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"

	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/config"
	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/image"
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

// imageBatch bounds how many images one sweep iteration extracts; layer
// unpacking is far heavier than a package query.
const imageBatch = 25

// extractorVersion is folded into the layer hash: bumping it forces
// re-extraction of every image after a parser upgrade.
// 2: rpm package databases and Go binary build info.
const extractorVersion = "2"

// Scanner periodically checks inventory versions against OSV.
type Scanner struct {
	db        *meta.DB
	store     core.Store // nil disables image scanning
	log       *slog.Logger
	client    *http.Client
	baseURL   string
	interval  time.Duration
	rescan    time.Duration
	kick      chan struct{}
	kickDelay time.Duration // settle time after a kick before sweeping
	limits    image.Limits
}

// New builds a scanner from config, applying defaults for zero values.
// store may be nil (or cfg.Images false) to skip image SBOM extraction.
func New(db *meta.DB, store core.Store, log *slog.Logger, cfg config.VulnScanConfig) *Scanner {
	if cfg.Images != nil && !*cfg.Images {
		store = nil
	}
	s := &Scanner{
		db:        db,
		store:     store,
		log:       log,
		client:    &http.Client{Timeout: 30 * time.Second},
		baseURL:   strings.TrimSuffix(cfg.OSVURL, "/"),
		interval:  cfg.Interval,
		rescan:    cfg.Rescan,
		kick:      make(chan struct{}, 1),
		kickDelay: 2 * time.Second,
		limits:    image.Limits{MaxLayerBytes: int64(cfg.MaxLayerBytes)},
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
		queries := make([]osvQuery, len(refs))
		for i, r := range refs {
			queries[i] = osvQuery{
				Ecosystem: ecosystems[r.Type], Name: r.Name, Version: osvVersion(r.Type, r.Version),
			}
		}
		hits, err := s.osvQueries(ctx, queries)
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
	is, ifound, err := s.sweepImages(ctx, cutoff, records)
	scanned += is
	findings += ifound
	s.updateGauges(ctx)
	return scanned, findings, err
}

// sweepImages scans every OCI image version due for a (re)scan: extract (or
// reuse) the package inventory from its cached layers, query OSV per package,
// and attribute findings back to the image's version row. Images whose layers
// are not all cached are still marked scanned (fail-open, like any unscanned
// version) with the extraction status recorded; new content arriving for the
// version invalidates the scan state, so they are retried promptly.
func (s *Scanner) sweepImages(ctx context.Context, cutoff int64, records map[string]*osvRecord) (scanned, findings int64, err error) {
	if s.store == nil {
		return 0, 0, nil
	}
	for {
		refs, err := s.db.ImageVersionsToScan(ctx, cutoff, imageBatch)
		if err != nil {
			return scanned, findings, err
		}
		if len(refs) == 0 {
			return scanned, findings, nil
		}
		progress := false
		for _, ref := range refs {
			n, ok, err := s.scanImage(ctx, ref, records)
			if err != nil {
				metrics.VulnOSVErrors.Inc()
				return scanned, findings, err // OSV unreachable; stop the sweep
			}
			if !ok {
				continue // advisory fetch failed; image stays due
			}
			progress = true
			scanned++
			findings += n
			metrics.VulnScannedVersions.Inc()
		}
		if !progress {
			return scanned, findings, nil
		}
	}
}

// scanImage handles one image version. ok=false means an advisory fetch
// failed and the image should stay due; err means OSV itself is unreachable.
func (s *Scanner) scanImage(ctx context.Context, ref meta.VersionRef, records map[string]*osvRecord) (int64, bool, error) {
	pkgs, err := s.imagePackages(ctx, ref)
	if err != nil {
		return 0, false, err
	}
	queries := make([]osvQuery, len(pkgs))
	for i, p := range pkgs {
		queries[i] = osvQuery{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}
	}
	hits, err := s.osvQueries(ctx, queries)
	if err != nil {
		return 0, false, err
	}
	var vv []meta.VersionVuln
	for i, p := range pkgs {
		recs := []*osvRecord{}
		for _, hit := range hits[i] {
			rec := s.record(ctx, records, hit.ID)
			if rec == nil {
				return 0, false, nil
			}
			recs = append(recs, rec)
		}
		for _, rec := range dedupeAliases(recs) {
			vv = append(vv, meta.VersionVuln{
				VulnID:       rec.ID,
				FixedVersion: fixedVersion(rec, p.Ecosystem, p.Name),
				Package:      p.Name,
			})
		}
	}
	if err := s.db.SetVersionVulns(ctx, ref.VersionID, vv); err != nil {
		return 0, false, err
	}
	if len(vv) > 0 {
		s.log.Warn("vulnerable image in inventory",
			"name", ref.Name, "version", ref.Version, "digest", ref.Digest, "vulns", len(vv))
	}
	return int64(len(vv)), true, nil
}

// imagePackages returns the package inventory for an image version, reusing
// the stored extraction when the resolved layer set is unchanged. It records
// the extraction outcome either way. On extraction failure it falls back to
// whatever packages were stored before (better stale than blind, e.g. after
// GC evicted a layer).
func (s *Scanner) imagePackages(ctx context.Context, ref meta.VersionRef) ([]meta.ImagePackage, error) {
	d, err := digest.Parse(ref.Digest)
	if err != nil {
		s.recordExtract(ctx, ref.VersionID, "", "error", fmt.Sprintf("bad manifest digest %q", ref.Digest), 0)
		return s.db.ImagePackages(ctx, ref.VersionID)
	}
	status, detail := "complete", ""
	var platforms []image.Platform
	missing := 0
	if ok, herr := s.store.Has(ctx, d); herr != nil {
		return nil, herr
	} else if !ok {
		status, detail = "missing-layers", "manifest not cached"
	} else if platforms, missing, err = image.Resolve(ctx, s.store, d); err != nil {
		status, detail = "error", err.Error()
	}
	if status != "complete" {
		s.recordExtract(ctx, ref.VersionID, "", status, detail, 0)
		return s.db.ImagePackages(ctx, ref.VersionID)
	}
	hash := layerHash(platforms)
	if prev, ok, err := s.db.ImageExtractState(ctx, ref.VersionID); err == nil && ok &&
		prev.LayerHash == hash && prev.Status == "complete" {
		return s.db.ImagePackages(ctx, ref.VersionID) // unchanged; reuse
	}
	res := image.Extract(ctx, s.store, platforms, s.limits)
	detail = strings.Join(res.Notes, "; ")
	switch {
	case res.Extracted == 0:
		s.recordExtract(ctx, ref.VersionID, hash, "missing-layers", detail, 0)
		return s.db.ImagePackages(ctx, ref.VersionID)
	case missing > 0 || res.Skipped > 0:
		status = "partial"
	}
	pkgs := make([]meta.ImagePackage, len(res.Packages))
	for i, p := range res.Packages {
		pkgs[i] = meta.ImagePackage{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}
	}
	if err := s.db.SetImagePackages(ctx, ref.VersionID, pkgs); err != nil {
		return nil, err
	}
	s.recordExtract(ctx, ref.VersionID, hash, status, detail, len(pkgs))
	s.log.Info("image packages extracted",
		"name", ref.Name, "version", ref.Version, "packages", len(pkgs), "status", status)
	return pkgs, nil
}

func (s *Scanner) recordExtract(ctx context.Context, versionID int64, hash, status, detail string, n int) {
	metrics.ImageExtracts.WithLabelValues(status).Inc()
	if err := s.db.UpsertImageExtract(ctx, meta.ImageExtract{
		VersionID: versionID, LayerHash: hash, Status: status, Detail: detail, PackageCount: n,
	}); err != nil {
		s.log.Warn("record image extract failed", "version_id", versionID, "err", err)
	}
}

// layerHash fingerprints the resolved platform set so an unchanged image is
// not unpacked twice. extractorVersion is folded in to invalidate on parser
// upgrades.
func layerHash(platforms []image.Platform) string {
	var parts []string
	for _, p := range platforms {
		parts = append(parts, p.ManifestDigest.String())
		for _, l := range p.Layers {
			parts = append(parts, l.Digest.String())
		}
	}
	sort.Strings(parts)
	return digest.FromString(extractorVersion + "\n" + strings.Join(parts, "\n")).String()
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

// osvQuery is one (package, version) question for OSV.
type osvQuery struct {
	Ecosystem string
	Name      string
	Version   string
}

// osvQueries asks OSV about each query, chunking into querybatch calls of at
// most batchSize, returning hits aligned with queries.
func (s *Scanner) osvQueries(ctx context.Context, queries []osvQuery) ([][]osvHit, error) {
	hits := make([][]osvHit, 0, len(queries))
	for start := 0; start < len(queries); start += batchSize {
		end := min(start+batchSize, len(queries))
		h, err := s.postQueryBatch(ctx, queries[start:end])
		if err != nil {
			return nil, err
		}
		hits = append(hits, h...)
	}
	return hits, nil
}

func (s *Scanner) postQueryBatch(ctx context.Context, queries []osvQuery) ([][]osvHit, error) {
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
	for _, q := range queries {
		body.Queries = append(body.Queries, query{
			Package: pkg{Name: q.Name, Ecosystem: q.Ecosystem},
			Version: q.Version,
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
	if len(out.Results) != len(queries) {
		return nil, fmt.Errorf("osv querybatch: %d results for %d queries", len(out.Results), len(queries))
	}
	hits := make([][]osvHit, len(queries))
	for i, r := range out.Results {
		hits[i] = r.Vulns
		if r.NextPageToken != "" {
			s.log.Warn("osv returned paginated vulns for a version query; extra pages ignored",
				"name", queries[i].Name, "version", queries[i].Version)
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
