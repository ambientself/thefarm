package meta

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// --- vulnerability scanning ---

// VersionRef identifies one inventory version for the scanner. Digest is
// filled only by ImageVersionsToScan, where it keys the cached manifest.
type VersionRef struct {
	VersionID int64
	Type      string
	Upstream  string
	Name      string
	Version   string
	Digest    string
}

// VersionsToScan returns up to limit versions of the given artifact types that
// have never been scanned or were last scanned before cutoff, least-recently
// scanned first. Versionless rows (by-digest-only entries) are skipped — there
// is nothing to query an advisory database with.
func (d *DB) VersionsToScan(ctx context.Context, types []string, cutoff int64, limit int) ([]VersionRef, error) {
	if len(types) == 0 {
		return nil, nil
	}
	ph := strings.Repeat("?,", len(types))
	args := make([]any, 0, len(types)+2)
	for _, t := range types {
		args = append(args, t)
	}
	args = append(args, cutoff, limit)
	rows, err := d.sql.QueryContext(ctx, fmt.Sprintf(`
		SELECT v.id, a.type, a.upstream, a.name, v.version
		FROM versions v
		JOIN artifacts a ON a.id = v.artifact_id
		LEFT JOIN scan_state s ON s.version_id = v.id
		WHERE a.type IN (%s) AND v.version != ''
		  AND (s.version_id IS NULL OR s.scanned_at < ?)
		ORDER BY COALESCE(s.scanned_at, 0) ASC LIMIT ?`, ph[:len(ph)-1]), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VersionRef
	for rows.Next() {
		var r VersionRef
		if err := rows.Scan(&r.VersionID, &r.Type, &r.Upstream, &r.Name, &r.Version); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// VulnRecord is one cached advisory.
type VulnRecord struct {
	ID        string
	Aliases   string // comma-joined
	Summary   string
	Severity  string // critical/high/medium/low/unknown
	CVSSScore float64
	Modified  string // OSV modified timestamp
}

// UpsertVuln stores or refreshes an advisory.
func (d *DB) UpsertVuln(ctx context.Context, v VulnRecord) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(ctx, `
		INSERT INTO vulns(id, aliases, summary, severity, cvss_score, modified, fetched_at)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  aliases=excluded.aliases, summary=excluded.summary, severity=excluded.severity,
		  cvss_score=excluded.cvss_score, modified=excluded.modified, fetched_at=excluded.fetched_at`,
		v.ID, v.Aliases, v.Summary, v.Severity, v.CVSSScore, v.Modified, now())
	return err
}

// VulnModified returns the stored modified timestamp for an advisory id;
// ok is false when the advisory is unknown.
func (d *DB) VulnModified(ctx context.Context, id string) (string, bool, error) {
	var m string
	err := d.sql.QueryRowContext(ctx, `SELECT modified FROM vulns WHERE id=?`, id).Scan(&m)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return m, err == nil, err
}

// VersionVuln is one finding to record against a version. Package names the
// package inside an image the finding belongs to; empty for artifact types
// whose version is the package itself.
type VersionVuln struct {
	VulnID       string
	FixedVersion string
	Package      string
}

// SetVersionVulns atomically replaces a version's findings and marks it
// scanned, so a clean version is remembered as checked too.
func (d *DB) SetVersionVulns(ctx context.Context, versionID int64, findings []VersionVuln) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM version_vulns WHERE version_id=?`, versionID); err != nil {
		return err
	}
	for _, f := range findings {
		// OR IGNORE: inside one image the same advisory can hit two
		// packages; the row is per (version, vuln), first one wins.
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO version_vulns(version_id, vuln_id, fixed_version, package) VALUES(?,?,?,?)`,
			versionID, f.VulnID, f.FixedVersion, f.Package); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO scan_state(version_id, scanned_at) VALUES(?,?)
		ON CONFLICT(version_id) DO UPDATE SET scanned_at=excluded.scanned_at`,
		versionID, now()); err != nil {
		return err
	}
	return tx.Commit()
}

// VulnFinding is one report row: an advisory affecting an inventory version.
type VulnFinding struct {
	Type         string  `json:"type"`
	Upstream     string  `json:"upstream"`
	Name         string  `json:"name"`
	Version      string  `json:"version"`
	Package      string  `json:"package,omitempty"`
	VulnID       string  `json:"vuln_id"`
	Aliases      string  `json:"aliases,omitempty"`
	Severity     string  `json:"severity"`
	CVSSScore    float64 `json:"cvss_score,omitempty"`
	Summary      string  `json:"summary,omitempty"`
	FixedVersion string  `json:"fixed_version,omitempty"`
}

const severityRank = `CASE w.severity
	WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END`

// ListVulnFindings returns findings, most severe first. typ filters by
// artifact type, minSeverity drops findings below that bucket, and q
// substring-matches name, upstream, version, advisory id, and aliases.
func (d *DB) ListVulnFindings(ctx context.Context, typ, minSeverity, q string, limit int) ([]VulnFinding, error) {
	minRank := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}[minSeverity]
	rows, err := d.sql.QueryContext(ctx, `
		SELECT a.type, a.upstream, a.name, v.version, vv.package, w.id, w.aliases, w.severity, w.cvss_score, w.summary, vv.fixed_version
		FROM version_vulns vv
		JOIN versions v ON v.id = vv.version_id
		JOIN artifacts a ON a.id = v.artifact_id
		JOIN vulns w ON w.id = vv.vuln_id
		WHERE (?1 = '' OR a.type = ?1)
		  AND `+severityRank+` >= ?2
		  AND (?3 = '' OR a.name LIKE '%'||?3||'%' OR a.upstream LIKE '%'||?3||'%'
		       OR v.version LIKE '%'||?3||'%' OR w.id LIKE '%'||?3||'%' OR w.aliases LIKE '%'||?3||'%')
		ORDER BY `+severityRank+` DESC, w.cvss_score DESC, a.name ASC, v.version ASC
		LIMIT ?4`, typ, minRank, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VulnFinding{}
	for rows.Next() {
		var f VulnFinding
		if err := rows.Scan(&f.Type, &f.Upstream, &f.Name, &f.Version, &f.Package, &f.VulnID, &f.Aliases,
			&f.Severity, &f.CVSSScore, &f.Summary, &f.FixedVersion); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// versionMatch matches a request's version string against a version row:
// the version itself (tags, package versions), the row's own digest (OCI
// index/manifest-by-digest pulls), or any blob linked to the row (a platform
// manifest pulled by digest resolves to its tag's version row).
const versionMatch = `(v.version=?4 OR (?4 != '' AND (v.digest=?4 OR EXISTS(
	SELECT 1 FROM version_blobs vb WHERE vb.version_id=v.id AND vb.blob_digest=?4))))`

// WorstVuln implements core.VulnLookup: the highest-severity finding for a
// (type, upstream, name, version), and whether that version was ever scanned.
// version may also be an OCI digest; see versionMatch. Findings whose id or
// alias appears in ignore (case-insensitive) are skipped, so an exempted
// worst finding falls through to the next-worst one.
func (d *DB) WorstVuln(ctx context.Context, typ, upstream, name, version string, ignore []string) (severity, vulnID string, scanned bool, err error) {
	err = d.sql.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM scan_state s
			JOIN versions v ON v.id = s.version_id
			JOIN artifacts a ON a.id = v.artifact_id
			WHERE a.type=?1 AND a.upstream=?2 AND a.name=?3 AND `+versionMatch+`)`,
		typ, upstream, name, version).Scan(&scanned)
	if err != nil {
		return "", "", false, err
	}
	q := `
		SELECT w.severity, w.id
		FROM version_vulns vv
		JOIN versions v ON v.id = vv.version_id
		JOIN artifacts a ON a.id = v.artifact_id
		JOIN vulns w ON w.id = vv.vuln_id
		WHERE a.type=?1 AND a.upstream=?2 AND a.name=?3 AND ` + versionMatch
	args := []any{typ, upstream, name, version}
	for _, ig := range ignore {
		// Unnumbered placeholders continue after ?4. Aliases are stored
		// comma-joined, so the alias check is a delimited substring match.
		q += `
		  AND NOT (UPPER(w.id) = UPPER(?) OR instr(UPPER(','||w.aliases||','), UPPER(','||?||',')) > 0)`
		args = append(args, ig, ig)
	}
	q += `
		ORDER BY ` + severityRank + ` DESC, w.cvss_score DESC LIMIT 1`
	err = d.sql.QueryRowContext(ctx, q, args...).Scan(&severity, &vulnID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", scanned, nil
	}
	return severity, vulnID, scanned, err
}

// VulnSeverityCounts returns the number of findings per severity bucket.
func (d *DB) VulnSeverityCounts(ctx context.Context) (map[string]int64, error) {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT w.severity, COUNT(*) FROM version_vulns vv JOIN vulns w ON w.id = vv.vuln_id
		GROUP BY w.severity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var sev string
		var n int64
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		out[sev] = n
	}
	return out, rows.Err()
}
