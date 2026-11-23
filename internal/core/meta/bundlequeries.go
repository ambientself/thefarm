package meta

import (
	"context"
)

// --- air-gap export iterators ---
//
// The bundle exporter walks every table it ships through these callbacks.
// Rows are keyed by natural keys (type, upstream, name, version, digest),
// never by row ids: ids are farm-local and do not survive an import.

// VersionKey is the natural key of one inventory version.
type VersionKey struct {
	Type     string `json:"type"`
	Upstream string `json:"upstream"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Digest   string `json:"digest"`
}

// BlobRow is one blobs-table row for export.
type BlobRow struct {
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	MediaType string `json:"media_type,omitempty"`
}

// ForEachBlob streams every blobs-table row.
func (d *DB) ForEachBlob(ctx context.Context, fn func(BlobRow) error) error {
	rows, err := d.sql.QueryContext(ctx, `SELECT digest, size, media_type FROM blobs ORDER BY digest`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var b BlobRow
		if err := rows.Scan(&b.Digest, &b.Size, &b.MediaType); err != nil {
			return err
		}
		if err := fn(b); err != nil {
			return err
		}
	}
	return rows.Err()
}

// VersionExport is one version with its scan outcome and findings.
type VersionExport struct {
	VersionKey
	Size     int64         `json:"size"`
	Scanned  bool          `json:"scanned"`
	Findings []VersionVuln `json:"findings,omitempty"`
}

// ForEachVersionExport streams every version with its findings.
func (d *DB) ForEachVersionExport(ctx context.Context, fn func(VersionExport) error) error {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT v.id, a.type, a.upstream, a.name, v.version, v.digest, v.size,
		       EXISTS(SELECT 1 FROM scan_state s WHERE s.version_id = v.id)
		FROM versions v JOIN artifacts a ON a.id = v.artifact_id
		ORDER BY v.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type pending struct {
		id int64
		ve VersionExport
	}
	var all []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.ve.Type, &p.ve.Upstream, &p.ve.Name,
			&p.ve.Version, &p.ve.Digest, &p.ve.Size, &p.ve.Scanned); err != nil {
			return err
		}
		all = append(all, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range all {
		frows, err := d.sql.QueryContext(ctx, `
			SELECT vuln_id, fixed_version, package FROM version_vulns
			WHERE version_id=? ORDER BY vuln_id`, p.id)
		if err != nil {
			return err
		}
		for frows.Next() {
			var f VersionVuln
			if err := frows.Scan(&f.VulnID, &f.FixedVersion, &f.Package); err != nil {
				frows.Close()
				return err
			}
			p.ve.Findings = append(p.ve.Findings, f)
		}
		if err := frows.Err(); err != nil {
			frows.Close()
			return err
		}
		frows.Close()
		if err := fn(p.ve); err != nil {
			return err
		}
	}
	return nil
}

// VersionBlobExport links one version (by natural key) to one blob.
type VersionBlobExport struct {
	Version    VersionKey `json:"version"`
	BlobDigest string     `json:"blob_digest"`
}

// ForEachVersionBlob streams every version→blob link.
func (d *DB) ForEachVersionBlob(ctx context.Context, fn func(VersionBlobExport) error) error {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT a.type, a.upstream, a.name, v.version, v.digest, vb.blob_digest
		FROM version_blobs vb
		JOIN versions v ON v.id = vb.version_id
		JOIN artifacts a ON a.id = v.artifact_id
		ORDER BY vb.version_id, vb.blob_digest`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e VersionBlobExport
		if err := rows.Scan(&e.Version.Type, &e.Version.Upstream, &e.Version.Name,
			&e.Version.Version, &e.Version.Digest, &e.BlobDigest); err != nil {
			return err
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return rows.Err()
}

// PointerExport is one pointer-cache row with its version's natural key
// (nil for versionless pointers such as gomod sumdb paths).
type PointerExport struct {
	CacheKey     string      `json:"cache_key"`
	BlobDigest   string      `json:"blob_digest"`
	ETag         string      `json:"etag,omitempty"`
	LastModified string      `json:"last_modified,omitempty"`
	ContentType  string      `json:"content_type,omitempty"`
	FetchedAt    int64       `json:"fetched_at"`
	TTLSeconds   int64       `json:"ttl_seconds"`
	Version      *VersionKey `json:"version,omitempty"`
}

// ForEachPointerExport streams every pointer-cache row.
func (d *DB) ForEachPointerExport(ctx context.Context, fn func(PointerExport) error) error {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT p.cache_key, p.blob_digest, p.etag, p.last_modified, p.content_type,
		       p.fetched_at, p.ttl_seconds,
		       COALESCE(a.type,''), COALESCE(a.upstream,''), COALESCE(a.name,''),
		       COALESCE(v.version,''), COALESCE(v.digest,''), COALESCE(v.id, 0)
		FROM pointer_cache p
		LEFT JOIN versions v ON v.id = p.version_id
		LEFT JOIN artifacts a ON a.id = v.artifact_id
		ORDER BY p.cache_key`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e PointerExport
		var vk VersionKey
		var vid int64
		if err := rows.Scan(&e.CacheKey, &e.BlobDigest, &e.ETag, &e.LastModified, &e.ContentType,
			&e.FetchedAt, &e.TTLSeconds,
			&vk.Type, &vk.Upstream, &vk.Name, &vk.Version, &vk.Digest, &vid); err != nil {
			return err
		}
		if vid != 0 {
			e.Version = &vk
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ForEachVuln streams the advisory catalog.
func (d *DB) ForEachVuln(ctx context.Context, fn func(VulnRecord) error) error {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT id, aliases, summary, severity, cvss_score, modified FROM vulns ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v VulnRecord
		if err := rows.Scan(&v.ID, &v.Aliases, &v.Summary, &v.Severity, &v.CVSSScore, &v.Modified); err != nil {
			return err
		}
		if err := fn(v); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ImageExportRow is one image version's SBOM: extraction state + packages.
type ImageExportRow struct {
	Version   VersionKey     `json:"version"`
	LayerHash string         `json:"layer_hash"`
	Status    string         `json:"status"`
	Detail    string         `json:"detail,omitempty"`
	Packages  []ImagePackage `json:"packages,omitempty"`
}

// ForEachImageExport streams every extracted image SBOM.
func (d *DB) ForEachImageExport(ctx context.Context, fn func(ImageExportRow) error) error {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT e.version_id, a.type, a.upstream, a.name, v.version, v.digest,
		       e.layer_hash, e.status, e.detail
		FROM image_extracts e
		JOIN versions v ON v.id = e.version_id
		JOIN artifacts a ON a.id = v.artifact_id
		ORDER BY e.version_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type pending struct {
		id  int64
		row ImageExportRow
	}
	var all []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.row.Version.Type, &p.row.Version.Upstream, &p.row.Version.Name,
			&p.row.Version.Version, &p.row.Version.Digest,
			&p.row.LayerHash, &p.row.Status, &p.row.Detail); err != nil {
			return err
		}
		all = append(all, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range all {
		pkgs, err := d.ImagePackages(ctx, p.id)
		if err != nil {
			return err
		}
		if len(pkgs) > 0 {
			p.row.Packages = pkgs
		}
		if err := fn(p.row); err != nil {
			return err
		}
	}
	return nil
}
