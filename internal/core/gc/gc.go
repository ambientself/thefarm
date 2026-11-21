// Package gc evicts least-recently-accessed blobs when the cache grows past
// its configured size cap. Only cache state is reclaimed — the blob object in
// S3, its metadata row, and any pointers to it; the inventory (artifacts,
// versions, pull history) and the version→blob allow-gate links are kept, so
// an evicted blob is simply refetched on its next pull.
package gc

import (
	"context"
	"log/slog"
	"time"

	"github.com/opencontainers/go-digest"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
	"github.com/ambientself/thefarm/internal/metrics"
)

const sweepBatch = 200

// GC is the blob-cache garbage collector.
type GC struct {
	store    core.Store
	db       *meta.DB
	log      *slog.Logger
	maxBytes int64
	interval time.Duration
	minAge   time.Duration
}

// New builds a collector. maxBytes must be > 0.
func New(store core.Store, db *meta.DB, log *slog.Logger, maxBytes int64, interval, minAge time.Duration) *GC {
	return &GC{store: store, db: db, log: log, maxBytes: maxBytes, interval: interval, minAge: minAge}
}

// Run sweeps on the configured interval until ctx is done.
func (g *GC) Run(ctx context.Context) {
	g.log.Info("cache gc running", "max_bytes", g.maxBytes, "interval", g.interval)
	t := time.NewTicker(g.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, bytes, err := g.Sweep(ctx); err != nil {
				g.log.Error("gc sweep failed", "err", err)
			} else if n > 0 {
				g.log.Info("gc sweep evicted", "blobs", n, "bytes", bytes)
			}
		}
	}
}

// Sweep evicts LRU blobs until tracked usage is at or under the cap,
// returning what was evicted. Blobs accessed within minAge are never evicted
// (they may be mid-pull).
func (g *GC) Sweep(ctx context.Context) (evicted int64, evictedBytes int64, err error) {
	total, _, err := g.db.BlobUsage(ctx)
	if err != nil {
		return 0, 0, err
	}
	need := total - g.maxBytes
	cutoff := time.Now().Add(-g.minAge).Unix()
	for need > 0 {
		victims, err := g.db.LRUBlobs(ctx, cutoff, sweepBatch)
		if err != nil {
			return evicted, evictedBytes, err
		}
		if len(victims) == 0 {
			g.log.Warn("gc: over cap but no evictable blobs (all accessed recently)",
				"over_bytes", need)
			return evicted, evictedBytes, nil
		}
		progress := false
		for _, v := range victims {
			if need <= 0 {
				return evicted, evictedBytes, nil
			}
			if err := g.store.Delete(ctx, digest.Digest(v.Digest)); err != nil {
				// Keep the metadata so a retry next sweep sees the blob; a
				// missing object would also be healed by drift recovery.
				g.log.Warn("gc: delete object failed", "digest", v.Digest, "err", err)
				continue
			}
			if err := g.db.ForgetBlob(ctx, v.Digest); err != nil {
				return evicted, evictedBytes, err
			}
			evicted++
			evictedBytes += v.Size
			need -= v.Size
			progress = true
			metrics.GCEvictedBlobs.Inc()
			metrics.GCEvictedBytes.Add(float64(v.Size))
		}
		if !progress {
			g.log.Warn("gc: no progress this pass; giving up until next sweep", "over_bytes", need)
			return evicted, evictedBytes, nil
		}
	}
	return evicted, evictedBytes, nil
}
