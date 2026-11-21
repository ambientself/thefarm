// Package inventory records pull and policy-decision events asynchronously:
// a buffered channel feeds a single batcher goroutine that writes to SQLite.
// The serve path never blocks; under extreme pressure events are dropped and
// counted rather than queued unboundedly.
package inventory

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/core/meta"
	"github.com/ambientself/thefarm/internal/metrics"
)

const (
	bufferSize    = 4096
	maxBatch      = 256
	flushInterval = 500 * time.Millisecond
)

// Recorder implements core.InventoryRecorder.
type Recorder struct {
	db      *meta.DB
	log     *slog.Logger
	ch      chan any // core.PullEvent | core.DecisionEvent
	done    chan struct{}
	once    sync.Once
	dropped atomic.Int64
}

// New starts the batcher goroutine.
func New(db *meta.DB, log *slog.Logger) *Recorder {
	r := &Recorder{db: db, log: log, ch: make(chan any, bufferSize), done: make(chan struct{})}
	go r.loop()
	return r
}

// RecordPull enqueues a pull event without blocking.
func (r *Recorder) RecordPull(ev core.PullEvent) {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	if ev.CacheHit {
		metrics.Pulls.WithLabelValues("hit").Inc()
	} else {
		metrics.Pulls.WithLabelValues("miss").Inc()
	}
	r.enqueue(ev)
}

// RecordDecision enqueues a policy decision without blocking.
func (r *Recorder) RecordDecision(ev core.DecisionEvent) {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	allowed := "false"
	if ev.Result.Allow {
		allowed = "true"
	}
	metrics.Decisions.WithLabelValues(allowed, ev.Result.RuleID).Inc()
	r.enqueue(ev)
}

func (r *Recorder) enqueue(ev any) {
	select {
	case r.ch <- ev:
	default:
		metrics.InventoryDropped.Inc()
		if n := r.dropped.Add(1); n%1000 == 1 {
			r.log.Warn("inventory buffer full, dropping events", "dropped_total", n)
		}
	}
}

// Close flushes pending events and stops the batcher.
func (r *Recorder) Close() {
	r.once.Do(func() { close(r.ch) })
	<-r.done
}

func (r *Recorder) loop() {
	defer close(r.done)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()
	var pulls []meta.PullRow
	var decisions []meta.DecisionRow
	flush := func() {
		if len(pulls) == 0 && len(decisions) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := r.db.InsertEvents(ctx, pulls, decisions); err != nil {
			r.log.Error("inventory flush failed", "pulls", len(pulls), "decisions", len(decisions), "err", err)
		}
		cancel()
		pulls, decisions = pulls[:0], decisions[:0]
	}
	for {
		select {
		case ev, ok := <-r.ch:
			if !ok {
				flush()
				return
			}
			switch e := ev.(type) {
			case core.PullEvent:
				pulls = append(pulls, meta.PullRow{
					At: e.At.Unix(), VersionID: e.VersionID, BlobDigest: e.BlobDigest, CacheHit: e.CacheHit,
					ClientIP: e.Client.IP, ClientPod: e.Client.Pod, ClientNS: e.Client.Namespace, UserAgent: e.UserAgent,
				})
			case core.DecisionEvent:
				decisions = append(decisions, meta.DecisionRow{
					At: e.At.Unix(), Allowed: e.Result.Allow, RuleID: e.Result.RuleID, Reason: e.Result.Reason,
					ArtifactType: e.Request.ArtifactType, Upstream: e.Request.Upstream, Name: e.Request.Name,
					Version: e.Request.Version, ClientIP: e.Request.Client.IP, ClientNS: e.Request.Client.Namespace,
				})
			}
			if len(pulls)+len(decisions) >= maxBatch {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}
