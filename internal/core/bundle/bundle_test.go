package bundle

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/core/cas"
	"github.com/ambientself/thefarm/internal/core/meta"
)

func testLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

func openDB(t *testing.T) *meta.DB {
	t.Helper()
	db, err := meta.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// seedFarm builds a source farm exercising every record kind the bundle
// carries, returning the digests of the two content blobs.
func seedFarm(t *testing.T, db *meta.DB, store *cas.MemStore) (tarball, layer digest.Digest) {
	t.Helper()
	ctx := context.Background()

	tarball, _, err := store.Put(ctx, strings.NewReader("tarball bytes"), "")
	if err != nil {
		t.Fatal(err)
	}
	layer, _, err = store.Put(ctx, strings.NewReader("layer bytes"), "")
	if err != nil {
		t.Fatal(err)
	}

	// npm version with a finding.
	artID, _ := db.UpsertArtifact(ctx, "npm", "registry.npmjs.org", "minimist")
	verID, _ := db.UpsertVersion(ctx, artID, "1.2.5", tarball.String(), 13)
	db.RecordBlob(ctx, tarball.String(), 13, "application/octet-stream")
	db.LinkVersionBlob(ctx, verID, tarball.String())
	db.UpsertVuln(ctx, meta.VulnRecord{ID: "GHSA-ROUND-TRIP", Aliases: "CVE-2021-44906",
		Summary: "Prototype pollution", Severity: "critical", CVSSScore: 9.8, Modified: "2024-01-01"})
	db.SetVersionVulns(ctx, verID, []meta.VersionVuln{{VulnID: "GHSA-ROUND-TRIP", FixedVersion: "1.2.6"}})
	db.PutPointer(ctx, meta.Pointer{CacheKey: "npm:registry.npmjs.org:tarball:minimist:minimist-1.2.5.tgz",
		BlobDigest: tarball.String(), ContentType: "application/octet-stream",
		VersionID: verID, FetchedAt: 1700000000, TTLSeconds: 3155760000})

	// oci image version with SBOM + a scanned-clean state via findings-less scan.
	iartID, _ := db.UpsertArtifact(ctx, "oci", "docker.io", "library/alpine")
	iverID, _ := db.UpsertVersion(ctx, iartID, "3.20", "sha256:"+strings.Repeat("ab", 32), 428)
	db.RecordBlob(ctx, layer.String(), 11, "application/vnd.oci.image.layer.v1.tar+gzip")
	db.LinkVersionBlob(ctx, iverID, layer.String())
	db.SetVersionVulns(ctx, iverID, nil) // scanned, clean
	db.SetImagePackages(ctx, iverID, []meta.ImagePackage{{Ecosystem: "Alpine:v3.20", Name: "zlib", Version: "1.3.1-r1"}})
	db.UpsertImageExtract(ctx, meta.ImageExtract{VersionID: iverID, LayerHash: "sha256:hash", Status: "complete", PackageCount: 1})

	// A versionless pointer (gomod sumdb style).
	db.PutPointer(ctx, meta.Pointer{CacheKey: "gomod:proxy.golang.org:sumdb:latest",
		BlobDigest: tarball.String(), FetchedAt: 1700000000, TTLSeconds: 300})

	// A blob row whose content is NOT in the CAS (linked-but-never-pulled).
	db.RecordBlob(ctx, "sha256:"+strings.Repeat("cd", 32), 999, "application/vnd.oci.image.layer.v1.tar+gzip")

	return tarball, layer
}

func TestRoundTrip(t *testing.T) {
	ctx := context.Background()
	dbA, storeA := openDB(t), cas.NewMem()
	tarball, layer := seedFarm(t, dbA, storeA)

	var buf bytes.Buffer
	st, err := Export(ctx, dbA, storeA, &buf, testLog())
	if err != nil {
		t.Fatal(err)
	}
	if st.Versions != 2 || st.Blobs != 2 || st.BlobsMissing != 1 || st.Pointers != 2 ||
		st.Vulns != 1 || st.Images != 1 || st.Links != 2 {
		t.Fatalf("export stats: %+v", st)
	}

	dbB, storeB := openDB(t), cas.NewMem()
	ist, err := Import(ctx, dbB, storeB, bytes.NewReader(buf.Bytes()), testLog())
	if err != nil {
		t.Fatal(err)
	}
	if ist.Versions != 2 || ist.Blobs != 2 || ist.Pointers != 2 || ist.Vulns != 1 || ist.Images != 1 {
		t.Fatalf("import stats: %+v", ist)
	}

	// Blobs landed byte-identical.
	for _, d := range []digest.Digest{tarball, layer} {
		rc, _, err := storeB.Get(ctx, d)
		if err != nil {
			t.Fatalf("blob %s missing on B: %v", d, err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		if digest.FromBytes(b) != d {
			t.Fatalf("blob %s corrupted", d)
		}
	}

	// Findings and scan state survived: policy lookups behave as on A.
	sev, id, scanned, err := dbB.WorstVuln(ctx, "npm", "registry.npmjs.org", "minimist", "1.2.5", nil)
	if err != nil || sev != "critical" || id != "GHSA-ROUND-TRIP" || !scanned {
		t.Fatalf("finding did not survive: %s %s scanned=%v err=%v", sev, id, scanned, err)
	}
	sev, _, scanned, err = dbB.WorstVuln(ctx, "oci", "docker.io", "library/alpine", "3.20", nil)
	if err != nil || sev != "" || !scanned {
		t.Fatalf("scanned-clean did not survive: sev=%q scanned=%v err=%v", sev, scanned, err)
	}

	// Pointers resolved to B-local version ids.
	ptr, err := dbB.GetPointer(ctx, "npm:registry.npmjs.org:tarball:minimist:minimist-1.2.5.tgz")
	if err != nil || ptr == nil || ptr.BlobDigest != tarball.String() || ptr.VersionID == 0 {
		t.Fatalf("tarball pointer: %+v err=%v", ptr, err)
	}
	if ptr.FetchedAt != 1700000000 {
		t.Fatalf("pointer FetchedAt rewritten: %d", ptr.FetchedAt)
	}
	vptr, err := dbB.GetPointer(ctx, "gomod:proxy.golang.org:sumdb:latest")
	if err != nil || vptr == nil || vptr.VersionID != 0 {
		t.Fatalf("versionless pointer: %+v err=%v", vptr, err)
	}

	// Image SBOM survived.
	ivid, found, err := dbB.ImageVersionID(ctx, "docker.io", "library/alpine", "3.20")
	if err != nil || !found {
		t.Fatalf("image version on B: found=%v err=%v", found, err)
	}
	pkgs, err := dbB.ImagePackages(ctx, ivid)
	if err != nil || len(pkgs) != 1 || pkgs[0].Name != "zlib" {
		t.Fatalf("image packages on B: %+v err=%v", pkgs, err)
	}
	ext, ok, err := dbB.ImageExtractState(ctx, ivid)
	if err != nil || !ok || ext.Status != "complete" || ext.LayerHash != "sha256:hash" {
		t.Fatalf("image extract on B: %+v ok=%v err=%v", ext, ok, err)
	}

	// Re-import is a no-op merge: nothing new, existing blobs skipped.
	rist, err := Import(ctx, dbB, storeB, bytes.NewReader(buf.Bytes()), testLog())
	if err != nil {
		t.Fatal(err)
	}
	if rist.Blobs != 0 || rist.BlobsSkipped != 2 {
		t.Fatalf("re-import stats: %+v", rist)
	}
	if sev, id, _, _ := dbB.WorstVuln(ctx, "npm", "registry.npmjs.org", "minimist", "1.2.5", nil); sev != "critical" || id != "GHSA-ROUND-TRIP" {
		t.Fatalf("re-import broke findings: %s %s", sev, id)
	}
}

func TestImportRejectsTamperedBlob(t *testing.T) {
	ctx := context.Background()
	dbA, storeA := openDB(t), cas.NewMem()
	seedFarm(t, dbA, storeA)
	var buf bytes.Buffer
	if _, err := Export(ctx, dbA, storeA, &buf, testLog()); err != nil {
		t.Fatal(err)
	}

	// Re-pack the bundle with one blob's bytes flipped.
	zr, _ := zstd.NewReader(bytes.NewReader(buf.Bytes()))
	tr := tar.NewReader(zr.IOReadCloser())
	var evil bytes.Buffer
	zw, _ := zstd.NewWriter(&evil)
	tw := tar.NewWriter(zw)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		if strings.HasPrefix(hdr.Name, "blobs/") && len(b) > 0 {
			b[0] ^= 0xff
		}
		tw.WriteHeader(hdr)
		tw.Write(b)
	}
	tw.Close()
	zw.Close()

	dbB, storeB := openDB(t), cas.NewMem()
	if _, err := Import(ctx, dbB, storeB, bytes.NewReader(evil.Bytes()), testLog()); err == nil {
		t.Fatal("import accepted a tampered blob")
	}
}

func TestImportRejectsNonBundle(t *testing.T) {
	ctx := context.Background()
	db, store := openDB(t), cas.NewMem()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	tw.WriteHeader(&tar.Header{Name: "random.txt", Mode: 0o644, Size: 5, Typeflag: tar.TypeReg})
	tw.Write([]byte("hello"))
	tw.Close()
	if _, err := Import(ctx, db, store, &buf, testLog()); err == nil ||
		!strings.Contains(err.Error(), "bundle") {
		t.Fatalf("expected a not-a-bundle error, got %v", err)
	}
}
