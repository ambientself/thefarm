// Package bundle moves a farm across an air gap: Export streams the CAS and
// the serving metadata (inventory, pointers, advisories, image SBOMs) into a
// zstd-compressed tar, and Import merges such a bundle into another farm.
//
// Row ids never travel — every record is keyed by natural keys and re-resolved
// on import — so bundles move between farms freely, and importing is
// idempotent: existing blobs are skipped, metadata goes through the normal
// upserts. Local history (pulls, policy decisions, counters) stays local.
//
// Blobs are laid out as blobs/sha256/<hex> and imported with their digest as
// the expected digest, so the CAS verifies every byte against the name: a
// tampered or truncated bundle fails the import loudly.
package bundle

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
)

// Format is the bundle format version in bundle.json.
const Format = 1

// Stats counts what an export or import handled.
type Stats struct {
	Versions     int64 `json:"versions"`
	Blobs        int64 `json:"blobs"`         // blob bytes written/read
	BlobBytes    int64 `json:"blob_bytes"`    // total blob payload
	BlobsMissing int64 `json:"blobs_missing"` // export: rows whose content is not in the CAS
	BlobsSkipped int64 `json:"blobs_skipped"` // import: already present
	Pointers     int64 `json:"pointers"`
	Vulns        int64 `json:"vulns"`
	Images       int64 `json:"images"`
	Links        int64 `json:"links"`
}

type header struct {
	Format    int    `json:"format"`
	CreatedAt int64  `json:"created_at"`
	Tool      string `json:"tool"`
}

// Export writes the whole farm as a bundle to w.
func Export(ctx context.Context, db *meta.DB, store core.Store, w io.Writer, log *slog.Logger) (Stats, error) {
	var st Stats
	zw, err := zstd.NewWriter(w)
	if err != nil {
		return st, err
	}
	tw := tar.NewWriter(zw)

	hb, _ := json.Marshal(header{Format: Format, CreatedAt: time.Now().Unix(), Tool: "thefarm"})
	if err := writeFile(tw, "bundle.json", hb); err != nil {
		return st, err
	}

	// Metadata first, blobs after: import is then a single pass.
	var blobs []meta.BlobRow
	if err := jsonlFile(tw, "meta/blobs.jsonl", func(emit func(any) error) error {
		return db.ForEachBlob(ctx, func(b meta.BlobRow) error {
			blobs = append(blobs, b)
			return emit(b)
		})
	}); err != nil {
		return st, err
	}
	// Advisories before versions: findings reference them (FK).
	if err := jsonlFile(tw, "meta/vulns.jsonl", func(emit func(any) error) error {
		return db.ForEachVuln(ctx, func(v meta.VulnRecord) error {
			st.Vulns++
			return emit(v)
		})
	}); err != nil {
		return st, err
	}
	if err := jsonlFile(tw, "meta/versions.jsonl", func(emit func(any) error) error {
		return db.ForEachVersionExport(ctx, func(v meta.VersionExport) error {
			st.Versions++
			return emit(v)
		})
	}); err != nil {
		return st, err
	}
	if err := jsonlFile(tw, "meta/version_blobs.jsonl", func(emit func(any) error) error {
		return db.ForEachVersionBlob(ctx, func(l meta.VersionBlobExport) error {
			st.Links++
			return emit(l)
		})
	}); err != nil {
		return st, err
	}
	if err := jsonlFile(tw, "meta/pointers.jsonl", func(emit func(any) error) error {
		return db.ForEachPointerExport(ctx, func(p meta.PointerExport) error {
			st.Pointers++
			return emit(p)
		})
	}); err != nil {
		return st, err
	}
	if err := jsonlFile(tw, "meta/images.jsonl", func(emit func(any) error) error {
		return db.ForEachImageExport(ctx, func(r meta.ImageExportRow) error {
			st.Images++
			return emit(r)
		})
	}); err != nil {
		return st, err
	}

	for _, b := range blobs {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		d, err := digest.Parse(b.Digest)
		if err != nil {
			continue
		}
		rc, size, err := store.Get(ctx, d)
		if err != nil {
			if errors.Is(err, core.ErrNotFound) {
				// Known but not cached (linked-but-never-pulled layer, GC
				// eviction): the metadata row travels, the bytes cannot.
				st.BlobsMissing++
				continue
			}
			return st, fmt.Errorf("read blob %s: %w", b.Digest, err)
		}
		hdr := &tar.Header{Name: blobPath(d), Mode: 0o644, Size: size, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			rc.Close()
			return st, err
		}
		if _, err := io.Copy(tw, rc); err != nil {
			rc.Close()
			return st, fmt.Errorf("export blob %s: %w", b.Digest, err)
		}
		rc.Close()
		st.Blobs++
		st.BlobBytes += size
		if st.Blobs%500 == 0 {
			log.Info("export progress", "blobs", st.Blobs, "bytes", st.BlobBytes)
		}
	}

	if err := tw.Close(); err != nil {
		return st, err
	}
	return st, zw.Close()
}

// Import merges a bundle from r into the farm. Metadata goes through the
// normal upserts; blobs are verified against their digest as they land.
func Import(ctx context.Context, db *meta.DB, store core.Store, r io.Reader, log *slog.Logger) (Stats, error) {
	var st Stats
	br := bufio.NewReaderSize(r, 32<<10)
	if magic, err := br.Peek(4); err == nil && bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		zr, err := zstd.NewReader(br)
		if err != nil {
			return st, err
		}
		defer zr.Close()
		return importTar(ctx, db, store, tar.NewReader(zr.IOReadCloser()), log, &st)
	}
	return importTar(ctx, db, store, tar.NewReader(br), log, &st)
}

func importTar(ctx context.Context, db *meta.DB, store core.Store, tr *tar.Reader, log *slog.Logger, st *Stats) (Stats, error) {
	// Natural version key -> local version id, filled while importing
	// meta/versions.jsonl and consulted by every dependent record.
	vids := map[meta.VersionKey]int64{}
	sawHeader := false
	for {
		if err := ctx.Err(); err != nil {
			return *st, err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return *st, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		switch {
		case name == "bundle.json":
			var h header
			if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&h); err != nil {
				return *st, fmt.Errorf("bundle.json: %w", err)
			}
			if h.Format != Format {
				return *st, fmt.Errorf("unsupported bundle format %d (this build reads %d)", h.Format, Format)
			}
			sawHeader = true
		case strings.HasPrefix(name, "meta/"):
			if !sawHeader {
				return *st, fmt.Errorf("%s before bundle.json; not a thefarm bundle?", name)
			}
			if err := importMeta(ctx, db, name, tr, vids, st); err != nil {
				return *st, fmt.Errorf("%s: %w", name, err)
			}
		case strings.HasPrefix(name, "blobs/"):
			if !sawHeader {
				return *st, fmt.Errorf("%s before bundle.json; not a thefarm bundle?", name)
			}
			d, err := digestFromPath(name)
			if err != nil {
				return *st, err
			}
			if ok, err := store.Has(ctx, d); err != nil {
				return *st, err
			} else if ok {
				st.BlobsSkipped++
				continue
			}
			// The expected digest comes from the path; the store verifies
			// the bytes against it and refuses a mismatch.
			if _, _, err := store.Put(ctx, io.LimitReader(tr, hdr.Size), d); err != nil {
				return *st, fmt.Errorf("blob %s: %w", d, err)
			}
			st.Blobs++
			st.BlobBytes += hdr.Size
			if st.Blobs%500 == 0 {
				log.Info("import progress", "blobs", st.Blobs, "bytes", st.BlobBytes)
			}
		}
	}
	if !sawHeader {
		return *st, fmt.Errorf("no bundle.json found; not a thefarm bundle")
	}
	return *st, nil
}

func importMeta(ctx context.Context, db *meta.DB, name string, r io.Reader, vids map[meta.VersionKey]int64, st *Stats) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	resolve := func(k meta.VersionKey) (int64, error) {
		if id, ok := vids[k]; ok {
			return id, nil
		}
		// A dependent record for a version this bundle did not carry (should
		// not happen in well-formed bundles): create the row from its key.
		artID, err := db.UpsertArtifact(ctx, k.Type, k.Upstream, k.Name)
		if err != nil {
			return 0, err
		}
		id, err := db.UpsertVersion(ctx, artID, k.Version, k.Digest, 0)
		if err != nil {
			return 0, err
		}
		vids[k] = id
		return id, nil
	}
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		switch name {
		case "meta/blobs.jsonl":
			var b meta.BlobRow
			if err := json.Unmarshal(line, &b); err != nil {
				return err
			}
			if err := db.RecordBlob(ctx, b.Digest, b.Size, b.MediaType); err != nil {
				return err
			}
		case "meta/versions.jsonl":
			var v meta.VersionExport
			if err := json.Unmarshal(line, &v); err != nil {
				return err
			}
			artID, err := db.UpsertArtifact(ctx, v.Type, v.Upstream, v.Name)
			if err != nil {
				return err
			}
			id, err := db.UpsertVersion(ctx, artID, v.Version, v.Digest, v.Size)
			if err != nil {
				return err
			}
			vids[v.VersionKey] = id
			if v.Scanned {
				// Also marks the version scanned, so imported findings gate
				// policy on the target exactly as they did on the source.
				if err := db.SetVersionVulns(ctx, id, v.Findings); err != nil {
					return err
				}
			}
			st.Versions++
		case "meta/version_blobs.jsonl":
			var l meta.VersionBlobExport
			if err := json.Unmarshal(line, &l); err != nil {
				return err
			}
			id, err := resolve(l.Version)
			if err != nil {
				return err
			}
			if err := db.LinkVersionBlob(ctx, id, l.BlobDigest); err != nil {
				return err
			}
			st.Links++
		case "meta/pointers.jsonl":
			var p meta.PointerExport
			if err := json.Unmarshal(line, &p); err != nil {
				return err
			}
			var vid int64
			if p.Version != nil {
				id, err := resolve(*p.Version)
				if err != nil {
					return err
				}
				vid = id
			}
			if err := db.PutPointer(ctx, meta.Pointer{
				CacheKey: p.CacheKey, BlobDigest: p.BlobDigest, ETag: p.ETag,
				LastModified: p.LastModified, ContentType: p.ContentType,
				VersionID: vid, FetchedAt: p.FetchedAt, TTLSeconds: p.TTLSeconds,
			}); err != nil {
				return err
			}
			st.Pointers++
		case "meta/vulns.jsonl":
			var v meta.VulnRecord
			if err := json.Unmarshal(line, &v); err != nil {
				return err
			}
			if err := db.UpsertVuln(ctx, v); err != nil {
				return err
			}
			st.Vulns++
		case "meta/images.jsonl":
			var im meta.ImageExportRow
			if err := json.Unmarshal(line, &im); err != nil {
				return err
			}
			id, err := resolve(im.Version)
			if err != nil {
				return err
			}
			if err := db.SetImagePackages(ctx, id, im.Packages); err != nil {
				return err
			}
			if err := db.UpsertImageExtract(ctx, meta.ImageExtract{
				VersionID: id, LayerHash: im.LayerHash, Status: im.Status,
				Detail: im.Detail, PackageCount: len(im.Packages),
			}); err != nil {
				return err
			}
			st.Images++
		}
	}
	return sc.Err()
}

func blobPath(d digest.Digest) string {
	return "blobs/" + string(d.Algorithm()) + "/" + d.Encoded()
}

func digestFromPath(name string) (digest.Digest, error) {
	rest := strings.TrimPrefix(name, "blobs/")
	alg, hex, ok := strings.Cut(rest, "/")
	if !ok {
		return "", fmt.Errorf("bad blob path %q", name)
	}
	d := digest.Digest(alg + ":" + hex)
	if err := d.Validate(); err != nil {
		return "", fmt.Errorf("bad blob path %q: %w", name, err)
	}
	return d, nil
}

// writeFile adds one complete file to the tar.
func writeFile(tw *tar.Writer, name string, b []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err := tw.Write(b)
	return err
}

// jsonlFile buffers one JSONL metadata file and adds it to the tar (tar
// needs sizes up front; metadata is small next to blobs).
func jsonlFile(tw *tar.Writer, name string, fill func(emit func(any) error) error) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if err := fill(func(v any) error { return enc.Encode(v) }); err != nil {
		return err
	}
	return writeFile(tw, name, buf.Bytes())
}
