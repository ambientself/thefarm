package meta

import (
	"context"
	"database/sql"
	"errors"
)

// --- image SBOMs (packages extracted from cached OCI layers) ---

// ImageVersionsToScan returns up to limit OCI image versions that have never
// been scanned or were last scanned before cutoff, least-recently scanned
// first. Unlike VersionsToScan it keeps versionless rows (by-digest pulls)
// and carries the manifest digest, which is what the extractor reads.
func (d *DB) ImageVersionsToScan(ctx context.Context, cutoff int64, limit int) ([]VersionRef, error) {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT v.id, a.type, a.upstream, a.name, v.version, v.digest
		FROM versions v
		JOIN artifacts a ON a.id = v.artifact_id
		LEFT JOIN scan_state s ON s.version_id = v.id
		WHERE a.type = 'oci' AND v.digest != ''
		  AND (s.version_id IS NULL OR s.scanned_at < ?)
		ORDER BY COALESCE(s.scanned_at, 0) ASC LIMIT ?`, cutoff, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VersionRef
	for rows.Next() {
		var r VersionRef
		if err := rows.Scan(&r.VersionID, &r.Type, &r.Upstream, &r.Name, &r.Version, &r.Digest); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ImagePackage is one installed package found inside an image version.
type ImagePackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// SetImagePackages atomically replaces an image version's extracted packages.
func (d *DB) SetImagePackages(ctx context.Context, versionID int64, pkgs []ImagePackage) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM image_packages WHERE version_id=?`, versionID); err != nil {
		return err
	}
	for _, p := range pkgs {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO image_packages(version_id, ecosystem, name, version) VALUES(?,?,?,?)`,
			versionID, p.Ecosystem, p.Name, p.Version); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ImagePackages returns an image version's extracted packages.
func (d *DB) ImagePackages(ctx context.Context, versionID int64) ([]ImagePackage, error) {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT ecosystem, name, version FROM image_packages
		WHERE version_id=? ORDER BY ecosystem, name, version`, versionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ImagePackage{}
	for rows.Next() {
		var p ImagePackage
		if err := rows.Scan(&p.Ecosystem, &p.Name, &p.Version); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ImageVersionID resolves an image version row by tag or digest — the same
// matching WorstVuln uses (tag, the row's own digest, or a linked blob such
// as a platform manifest). The newest matching row wins.
func (d *DB) ImageVersionID(ctx context.Context, upstream, name, version string) (int64, bool, error) {
	var id int64
	err := d.sql.QueryRowContext(ctx, `
		SELECT v.id FROM versions v
		JOIN artifacts a ON a.id = v.artifact_id
		WHERE a.type='oci' AND a.upstream=?1 AND a.name=?2
		  AND (v.version=?3 OR v.digest=?3 OR EXISTS(
			SELECT 1 FROM version_blobs vb WHERE vb.version_id=v.id AND vb.blob_digest=?3))
		ORDER BY v.id DESC LIMIT 1`, upstream, name, version).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

// ImageExtract records the outcome of one SBOM extraction for a version.
type ImageExtract struct {
	VersionID    int64  `json:"-"`
	LayerHash    string `json:"-"`
	Status       string `json:"status"` // complete/partial/missing-layers/error
	Detail       string `json:"detail,omitempty"`
	PackageCount int    `json:"package_count"`
	ExtractedAt  int64  `json:"extracted_at"`
}

// UpsertImageExtract stores the latest extraction outcome for a version.
func (d *DB) UpsertImageExtract(ctx context.Context, e ImageExtract) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(ctx, `
		INSERT INTO image_extracts(version_id, layer_hash, status, detail, package_count, extracted_at)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(version_id) DO UPDATE SET
		  layer_hash=excluded.layer_hash, status=excluded.status, detail=excluded.detail,
		  package_count=excluded.package_count, extracted_at=excluded.extracted_at`,
		e.VersionID, e.LayerHash, e.Status, e.Detail, e.PackageCount, now())
	return err
}

// ImageExtractState returns the stored extraction outcome for a version;
// ok is false when the version was never extracted.
func (d *DB) ImageExtractState(ctx context.Context, versionID int64) (ImageExtract, bool, error) {
	var e ImageExtract
	e.VersionID = versionID
	err := d.sql.QueryRowContext(ctx, `
		SELECT layer_hash, status, detail, package_count, extracted_at
		FROM image_extracts WHERE version_id=?`, versionID).
		Scan(&e.LayerHash, &e.Status, &e.Detail, &e.PackageCount, &e.ExtractedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return e, false, nil
	}
	return e, err == nil, err
}

// InvalidateScansForBlob forgets the scans of every version a blob is linked
// to. The OCI adapter calls it when a cold layer lands in the CAS: an image
// scanned while that layer was missing can now be extracted fully.
func (d *DB) InvalidateScansForBlob(ctx context.Context, dgst string) error {
	d.mu.Lock()
	hook := d.versionHook
	res, err := d.sql.ExecContext(ctx, `DELETE FROM scan_state WHERE version_id IN
		(SELECT version_id FROM version_blobs WHERE blob_digest=?)`, dgst)
	d.mu.Unlock()
	if err == nil && hook != nil {
		if n, _ := res.RowsAffected(); n > 0 {
			hook()
		}
	}
	return err
}

// InvalidateScan forgets that a version was scanned, so the next sweep picks
// it up again. The OCI adapter calls it when new content arrives for an
// existing version (a layer lands in the CAS, a platform manifest is linked).
func (d *DB) InvalidateScan(ctx context.Context, versionID int64) error {
	d.mu.Lock()
	hook := d.versionHook
	_, err := d.sql.ExecContext(ctx, `DELETE FROM scan_state WHERE version_id=?`, versionID)
	d.mu.Unlock()
	if err == nil && hook != nil {
		hook()
	}
	return err
}
