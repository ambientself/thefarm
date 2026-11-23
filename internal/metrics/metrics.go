// Package metrics defines thefarm's Prometheus metrics and the /metrics
// handler. Instrumentation hooks live in the shared layers — the HTTP
// middleware, the inventory recorder, the upstream fetcher, and the garbage
// collector — so protocol adapters need no metric code of their own.
package metrics

import (
	"context"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/ambientself/thefarm/internal/core/meta"
)

var (
	// HTTPRequests counts served requests by adapter mount, method, and status.
	HTTPRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "thefarm_http_requests_total",
		Help: "HTTP requests served, by adapter mount, method, and status code.",
	}, []string{"adapter", "method", "code"})

	// HTTPDuration observes request latency by adapter mount.
	HTTPDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "thefarm_http_request_duration_seconds",
		Help:    "HTTP request latency by adapter mount.",
		Buckets: []float64{.005, .025, .1, .25, 1, 2.5, 10, 60},
	}, []string{"adapter"})

	// Pulls counts artifact/blob serves by cache outcome.
	Pulls = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "thefarm_pulls_total",
		Help: "Artifacts and blobs served, by cache outcome.",
	}, []string{"cache"})

	// Decisions counts policy evaluations by verdict and rule.
	Decisions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "thefarm_policy_decisions_total",
		Help: "Policy evaluations, by verdict and matching rule (empty rule = default).",
	}, []string{"allowed", "rule"})

	// UpstreamRequests counts upstream fetches by host and status.
	UpstreamRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "thefarm_upstream_requests_total",
		Help: "Upstream fetches, by host key and status code.",
	}, []string{"host", "code"})

	// UpstreamErrors counts upstream fetches that failed without a response.
	UpstreamErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "thefarm_upstream_errors_total",
		Help: "Upstream fetch attempts that failed without an HTTP response.",
	}, []string{"host"})

	// InventoryDropped counts inventory events dropped under pressure.
	InventoryDropped = promauto.NewCounter(prometheus.CounterOpts{
		Name: "thefarm_inventory_dropped_events_total",
		Help: "Inventory events dropped because the buffer was full.",
	})

	// VulnScannedVersions counts versions checked against OSV.
	VulnScannedVersions = promauto.NewCounter(prometheus.CounterOpts{
		Name: "thefarm_vuln_scanned_versions_total",
		Help: "Inventory versions checked against the OSV vulnerability database.",
	})

	// VulnOSVErrors counts failed OSV API calls.
	VulnOSVErrors = promauto.NewCounter(prometheus.CounterOpts{
		Name: "thefarm_vuln_osv_errors_total",
		Help: "OSV API calls that failed.",
	})

	// VulnFindings gauges current findings per severity; set after each sweep.
	VulnFindings = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "thefarm_vuln_findings",
		Help: "Current vulnerability findings over the inventory, by severity.",
	}, []string{"severity"})

	// ImageExtracts counts image SBOM extractions by outcome status.
	ImageExtracts = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "thefarm_image_extracts_total",
		Help: "Image SBOM extractions from cached OCI layers, by status.",
	}, []string{"status"})

	// GCEvictedBlobs / GCEvictedBytes count cache eviction work.
	GCEvictedBlobs = promauto.NewCounter(prometheus.CounterOpts{
		Name: "thefarm_gc_evicted_blobs_total",
		Help: "Blobs evicted by the cache garbage collector.",
	})
	GCEvictedBytes = promauto.NewCounter(prometheus.CounterOpts{
		Name: "thefarm_gc_evicted_bytes_total",
		Help: "Bytes evicted by the cache garbage collector.",
	})
)

// RegisterStoreGauges exposes blob-store usage (from metadata) as gauges.
// Call once at startup.
func RegisterStoreGauges(db *meta.DB) {
	prometheus.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "thefarm_blob_store_bytes",
		Help: "Total size of tracked blobs (from metadata).",
	}, func() float64 {
		b, _, err := db.BlobUsage(context.Background())
		if err != nil {
			return 0
		}
		return float64(b)
	}))
	prometheus.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "thefarm_blob_store_blobs",
		Help: "Number of tracked blobs (from metadata).",
	}, func() float64 {
		_, n, err := db.BlobUsage(context.Background())
		if err != nil {
			return 0
		}
		return float64(n)
	}))
}

// Handler serves the Prometheus exposition endpoint.
func Handler() http.Handler { return promhttp.Handler() }
