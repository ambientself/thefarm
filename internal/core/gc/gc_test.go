package gc

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/core/cas"
	"github.com/ambientself/thefarm/internal/core/meta"
)

func TestSweepEvictsLRU(t *testing.T) {
	ctx := context.Background()
	db, err := meta.Open(filepath.Join(t.TempDir(), "gc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := cas.NewMem()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	put := func(content string, lastAccessed int64) digest.Digest {
		d, n, err := store.Put(ctx, bytes.NewReader([]byte(content)), "")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.RecordBlob(ctx, d.String(), n, "text/plain"); err != nil {
			t.Fatal(err)
		}
		// InsertEvents sets blobs.last_accessed to the pull time.
		if err := db.InsertEvents(ctx, []meta.PullRow{{At: lastAccessed, BlobDigest: d.String()}}, nil); err != nil {
			t.Fatal(err)
		}
		return d
	}
	oldBlob := put("old old old old old old old", 100) // 27 bytes, LRU
	newBlob := put("new new new new new new new", 200) // 27 bytes

	// Keep the version link and a pointer on the LRU blob to check what
	// eviction does to each.
	artID, _ := db.UpsertArtifact(ctx, "generic", "example.com", "old-thing")
	verID, _ := db.UpsertVersion(ctx, artID, "v1", oldBlob.String(), 27)
	db.LinkVersionBlob(ctx, verID, oldBlob.String())
	db.PutPointer(ctx, meta.Pointer{CacheKey: "generic:example.com:old-thing", BlobDigest: oldBlob.String(), FetchedAt: 100, TTLSeconds: 1 << 30})

	// Cap at 30 bytes: one of the two 27-byte blobs must go — the LRU one.
	g := New(store, db, log, 30, time.Minute, 0)
	n, bytesEvicted, err := g.Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || bytesEvicted != 27 {
		t.Fatalf("evicted %d blobs / %d bytes, want 1 / 27", n, bytesEvicted)
	}
	if has, _ := store.Has(ctx, oldBlob); has {
		t.Fatal("LRU blob still in store")
	}
	if has, _ := store.Has(ctx, newBlob); !has {
		t.Fatal("recently used blob was evicted")
	}
	if ptr, _ := db.GetPointer(ctx, "generic:example.com:old-thing"); ptr != nil {
		t.Fatal("pointer to evicted blob survived")
	}
	// The allow-gate link must survive eviction so a by-digest refetch stays
	// permitted.
	if ok, _ := db.BlobAllowed(ctx, oldBlob.String()); !ok {
		t.Fatal("version_blobs allow-gate lost on eviction")
	}
	total, count, _ := db.BlobUsage(ctx)
	if total != 27 || count != 1 {
		t.Fatalf("usage after sweep: %d bytes / %d blobs", total, count)
	}

	// Under cap: a second sweep is a no-op.
	if n, _, _ := g.Sweep(ctx); n != 0 {
		t.Fatalf("second sweep evicted %d", n)
	}
}

func TestSweepRespectsMinAge(t *testing.T) {
	ctx := context.Background()
	db, err := meta.Open(filepath.Join(t.TempDir(), "gc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := cas.NewMem()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

	d, n, _ := store.Put(ctx, bytes.NewReader([]byte("fresh content, maybe mid-pull")), "")
	db.RecordBlob(ctx, d.String(), n, "text/plain") // last_accessed = now

	g := New(store, db, log, 1, time.Minute, 5*time.Minute)
	if evicted, _, err := g.Sweep(ctx); err != nil || evicted != 0 {
		t.Fatalf("evicted %d (err %v); recently accessed blobs must be safe", evicted, err)
	}
	if has, _ := store.Has(ctx, d); !has {
		t.Fatal("blob gone")
	}
}
