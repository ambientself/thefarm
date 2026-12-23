package meta

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

func now() int64 { return time.Now().Unix() }

// --- artifacts & versions ---

// UpsertArtifact returns the id of the (type, upstream, name) artifact,
// creating it if new.
func (d *DB) UpsertArtifact(ctx context.Context, typ, upstream, name string) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var id int64
	err := d.sql.QueryRowContext(ctx, `
		INSERT INTO artifacts(type, upstream, name, first_seen) VALUES(?,?,?,?)
		ON CONFLICT(type, upstream, name) DO UPDATE SET name=excluded.name
		RETURNING id`, typ, upstream, name, now()).Scan(&id)
	return id, err
}

// UpsertVersion returns the id of the (artifact, version, digest) row.
func (d *DB) UpsertVersion(ctx context.Context, artifactID int64, version, dgst string, size int64) (int64, error) {
	d.mu.Lock()
	hook := d.versionHook
	t := now()
	var id int64
	err := d.sql.QueryRowContext(ctx, `
		INSERT INTO versions(artifact_id, version, digest, size, first_seen, last_pulled) VALUES(?,?,?,?,?,?)
		ON CONFLICT(artifact_id, version, digest) DO UPDATE SET size=excluded.size
		RETURNING id`, artifactID, version, dgst, size, t, t).Scan(&id)
	d.mu.Unlock()
	if err == nil && hook != nil {
		hook() // must be non-blocking (the vuln scanner's Kick is)
	}
	return id, err
}

// SetVersionHook registers a non-blocking callback fired after every version
// upsert — the seam that lets new versions nudge the vulnerability scanner
// without the adapters knowing about it. Call before serving starts.
func (d *DB) SetVersionHook(fn func()) {
	d.mu.Lock()
	d.versionHook = fn
	d.mu.Unlock()
}

// --- blobs ---

// RecordBlob upserts a blob row, bumping last_accessed. Size/media type are
// only overwritten when the new values are non-zero.
func (d *DB) RecordBlob(ctx context.Context, dgst string, size int64, mediaType string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := now()
	_, err := d.sql.ExecContext(ctx, `
		INSERT INTO blobs(digest, size, media_type, first_seen, last_accessed) VALUES(?,?,?,?,?)
		ON CONFLICT(digest) DO UPDATE SET
		  size = CASE WHEN excluded.size > 0 THEN excluded.size ELSE blobs.size END,
		  media_type = CASE WHEN excluded.media_type != '' THEN excluded.media_type ELSE blobs.media_type END,
		  last_accessed = excluded.last_accessed`,
		dgst, size, mediaType, t, t)
	return err
}

// BlobMediaType returns the stored media type for a digest ("" if unknown).
func (d *DB) BlobMediaType(ctx context.Context, dgst string) (string, error) {
	var mt string
	err := d.sql.QueryRowContext(ctx, `SELECT media_type FROM blobs WHERE digest=?`, dgst).Scan(&mt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return mt, err
}

// LinkVersionBlob marks a blob as referenced by an allowed version.
func (d *DB) LinkVersionBlob(ctx context.Context, versionID int64, dgst string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(ctx,
		`INSERT OR IGNORE INTO version_blobs(version_id, blob_digest) VALUES(?,?)`, versionID, dgst)
	return err
}

// VersionForBlob returns a version id that references the digest, either via
// version_blobs or as a version's own digest. ok is false when none does.
func (d *DB) VersionForBlob(ctx context.Context, dgst string) (int64, bool, error) {
	var id int64
	err := d.sql.QueryRowContext(ctx,
		`SELECT version_id FROM version_blobs WHERE blob_digest=? LIMIT 1`, dgst).Scan(&id)
	if err == nil {
		return id, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	err = d.sql.QueryRowContext(ctx, `SELECT id FROM versions WHERE digest=? LIMIT 1`, dgst).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// ReferencingVersions returns up to limit versions of the (typ, upstream,
// name) artifact that reference dgst, either via version_blobs or as their
// own digest, newest first. It walks only that artifact's versions, probing
// the version_blobs primary key for each, so a base layer shared by
// thousands of tags elsewhere costs nothing extra here.
func (d *DB) ReferencingVersions(ctx context.Context, typ, upstream, name, dgst string, limit int) ([]VersionRef, error) {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT v.id, v.version, v.digest FROM versions v
		WHERE v.artifact_id = (SELECT id FROM artifacts WHERE type=?1 AND upstream=?2 AND name=?3)
		  AND (v.digest=?4 OR EXISTS (
		    SELECT 1 FROM version_blobs vb WHERE vb.version_id=v.id AND vb.blob_digest=?4))
		ORDER BY v.id DESC LIMIT ?5`, typ, upstream, name, dgst, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VersionRef
	for rows.Next() {
		v := VersionRef{Type: typ, Upstream: upstream, Name: name}
		if err := rows.Scan(&v.VersionID, &v.Version, &v.Digest); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// BlobAllowed reports whether the digest is referenced by any known version.
func (d *DB) BlobAllowed(ctx context.Context, dgst string) (bool, error) {
	_, ok, err := d.VersionForBlob(ctx, dgst)
	return ok, err
}

// --- pointer cache ---

// Pointer is one mutable name -> content mapping with freshness metadata.
type Pointer struct {
	CacheKey     string
	BlobDigest   string
	ETag         string
	LastModified string
	ContentType  string
	VersionID    int64
	FetchedAt    int64
	TTLSeconds   int64
}

// Fresh reports whether the pointer is within its TTL.
func (p *Pointer) Fresh() bool {
	return time.Now().Unix() < p.FetchedAt+p.TTLSeconds
}

// GetPointer returns the pointer for key, or nil when absent.
func (d *DB) GetPointer(ctx context.Context, key string) (*Pointer, error) {
	p := Pointer{CacheKey: key}
	err := d.sql.QueryRowContext(ctx, `
		SELECT blob_digest, etag, last_modified, content_type, version_id, fetched_at, ttl_seconds
		FROM pointer_cache WHERE cache_key=?`, key).
		Scan(&p.BlobDigest, &p.ETag, &p.LastModified, &p.ContentType, &p.VersionID, &p.FetchedAt, &p.TTLSeconds)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// PutPointer upserts a pointer.
func (d *DB) PutPointer(ctx context.Context, p Pointer) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(ctx, `
		INSERT INTO pointer_cache(cache_key, blob_digest, etag, last_modified, content_type, version_id, fetched_at, ttl_seconds)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(cache_key) DO UPDATE SET
		  blob_digest=excluded.blob_digest, etag=excluded.etag, last_modified=excluded.last_modified,
		  content_type=excluded.content_type, version_id=excluded.version_id,
		  fetched_at=excluded.fetched_at, ttl_seconds=excluded.ttl_seconds`,
		p.CacheKey, p.BlobDigest, p.ETag, p.LastModified, p.ContentType, p.VersionID, p.FetchedAt, p.TTLSeconds)
	return err
}

// DeletePointer removes a pointer (dangling after store loss, or evicted).
func (d *DB) DeletePointer(ctx context.Context, key string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(ctx, `DELETE FROM pointer_cache WHERE cache_key=?`, key)
	return err
}

// TouchPointer refreshes a pointer's fetch time after a 304 revalidation.
func (d *DB) TouchPointer(ctx context.Context, key string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.sql.ExecContext(ctx,
		`UPDATE pointer_cache SET fetched_at=? WHERE cache_key=?`, now(), key)
	return err
}

// --- garbage collection ---

// BlobUsage returns the total size and count of tracked blobs.
func (d *DB) BlobUsage(ctx context.Context) (bytes, count int64, err error) {
	err = d.sql.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(size),0), COUNT(*) FROM blobs`).Scan(&bytes, &count)
	return bytes, count, err
}

// BlobLRU describes one eviction candidate.
type BlobLRU struct {
	Digest       string
	Size         int64
	LastAccessed int64
}

// LRUBlobs returns up to limit blobs ordered least-recently-accessed first,
// skipping blobs accessed after cutoff (don't race in-flight pulls).
func (d *DB) LRUBlobs(ctx context.Context, cutoff int64, limit int) ([]BlobLRU, error) {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT digest, size, last_accessed FROM blobs
		WHERE last_accessed < ? ORDER BY last_accessed ASC LIMIT ?`, cutoff, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BlobLRU
	for rows.Next() {
		var b BlobLRU
		if err := rows.Scan(&b.Digest, &b.Size, &b.LastAccessed); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ForgetBlob removes a blob's cache metadata after eviction: its row and any
// pointers that resolve to it. Inventory rows (artifacts, versions) and
// version_blobs links are kept — the links remain the allow-gate that lets an
// evicted blob be refetched by digest on the next pull.
func (d *DB) ForgetBlob(ctx context.Context, dgst string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`DELETE FROM pointer_cache WHERE blob_digest=?`,
		`DELETE FROM blobs WHERE digest=?`,
	} {
		if _, err := tx.ExecContext(ctx, q, dgst); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- events (written by the inventory batcher) ---

// PullRow is one pull event as stored.
type PullRow struct {
	At         int64  `json:"at"`
	VersionID  int64  `json:"version_id,omitempty"`
	BlobDigest string `json:"blob_digest,omitempty"`
	CacheHit   bool   `json:"cache_hit"`
	ClientIP   string `json:"client_ip,omitempty"`
	ClientPod  string `json:"client_pod,omitempty"`
	ClientNS   string `json:"client_ns,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
}

// DecisionRow is one policy decision as stored.
type DecisionRow struct {
	At           int64  `json:"at"`
	Allowed      bool   `json:"allowed"`
	RuleID       string `json:"rule_id,omitempty"`
	Reason       string `json:"reason,omitempty"`
	ArtifactType string `json:"artifact_type"`
	Upstream     string `json:"upstream"`
	Name         string `json:"name"`
	Version      string `json:"version,omitempty"`
	ClientIP     string `json:"client_ip,omitempty"`
	ClientNS     string `json:"client_ns,omitempty"`
}

// InsertEvents writes pulls and decisions in one transaction, bumping version
// pull counters and blob access times for each pull.
func (d *DB) InsertEvents(ctx context.Context, pulls []PullRow, decisions []DecisionRow) error {
	if len(pulls) == 0 && len(decisions) == 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, p := range pulls {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO pulls(at, version_id, blob_digest, cache_hit, client_ip, client_pod, client_ns, user_agent)
			VALUES(?,?,?,?,?,?,?,?)`,
			p.At, nullableID(p.VersionID), p.BlobDigest, p.CacheHit, p.ClientIP, p.ClientPod, p.ClientNS, p.UserAgent); err != nil {
			return err
		}
		if p.VersionID != 0 {
			if _, err := tx.ExecContext(ctx,
				`UPDATE versions SET pull_count=pull_count+1, last_pulled=? WHERE id=?`, p.At, p.VersionID); err != nil {
				return err
			}
		}
		if p.BlobDigest != "" {
			if _, err := tx.ExecContext(ctx,
				`UPDATE blobs SET last_accessed=? WHERE digest=?`, p.At, p.BlobDigest); err != nil {
				return err
			}
		}
	}
	for _, dr := range decisions {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO policy_decisions(at, allowed, rule_id, reason, artifact_type, upstream, name, version, client_ip, client_ns)
			VALUES(?,?,?,?,?,?,?,?,?,?)`,
			dr.At, dr.Allowed, dr.RuleID, dr.Reason, dr.ArtifactType, dr.Upstream, dr.Name, dr.Version, dr.ClientIP, dr.ClientNS); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func nullableID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

// --- API queries ---

// VersionSummary is one inventory row: an artifact version with stats.
type VersionSummary struct {
	Type      string `json:"type"`
	Upstream  string `json:"upstream"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Digest    string `json:"digest,omitempty"`
	Size      int64  `json:"size"`
	FirstSeen int64  `json:"first_seen"`
	LastPull  int64  `json:"last_pulled"`
	PullCount int64  `json:"pull_count"`
}

// ListVersions returns inventory rows, newest activity first. typ filters by
// artifact type; q substring-matches name, upstream, and version (both
// optional, empty = no filter).
func (d *DB) ListVersions(ctx context.Context, typ, q string, limit int) ([]VersionSummary, error) {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT a.type, a.upstream, a.name, v.version, v.digest, v.size, v.first_seen, v.last_pulled, v.pull_count
		FROM versions v JOIN artifacts a ON a.id = v.artifact_id
		WHERE (?1 = '' OR a.type = ?1)
		  AND (?2 = '' OR a.name LIKE '%'||?2||'%' OR a.upstream LIKE '%'||?2||'%' OR v.version LIKE '%'||?2||'%')
		ORDER BY v.last_pulled DESC LIMIT ?3`, typ, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VersionSummary{}
	for rows.Next() {
		var v VersionSummary
		if err := rows.Scan(&v.Type, &v.Upstream, &v.Name, &v.Version, &v.Digest, &v.Size, &v.FirstSeen, &v.LastPull, &v.PullCount); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ArtifactCounts returns the number of distinct artifacts per type.
func (d *DB) ArtifactCounts(ctx context.Context) (map[string]int64, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT type, COUNT(*) FROM artifacts GROUP BY type`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var typ string
		var n int64
		if err := rows.Scan(&typ, &n); err != nil {
			return nil, err
		}
		out[typ] = n
	}
	return out, rows.Err()
}

// ListPulls returns recent pull events, newest first.
func (d *DB) ListPulls(ctx context.Context, limit int) ([]PullRow, error) {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT at, COALESCE(version_id, 0), blob_digest, cache_hit, client_ip, client_pod, client_ns, user_agent
		FROM pulls ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PullRow{}
	for rows.Next() {
		var p PullRow
		if err := rows.Scan(&p.At, &p.VersionID, &p.BlobDigest, &p.CacheHit, &p.ClientIP, &p.ClientPod, &p.ClientNS, &p.UserAgent); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListDecisions returns recent policy decisions, newest first.
func (d *DB) ListDecisions(ctx context.Context, limit int) ([]DecisionRow, error) {
	rows, err := d.sql.QueryContext(ctx, `
		SELECT at, allowed, rule_id, reason, artifact_type, upstream, name, version, client_ip, client_ns
		FROM policy_decisions ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DecisionRow{}
	for rows.Next() {
		var r DecisionRow
		if err := rows.Scan(&r.At, &r.Allowed, &r.RuleID, &r.Reason, &r.ArtifactType, &r.Upstream, &r.Name, &r.Version, &r.ClientIP, &r.ClientNS); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
