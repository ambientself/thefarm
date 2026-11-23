package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ambientself/thefarm/internal/core"
	"github.com/ambientself/thefarm/internal/kubeid"
	"github.com/ambientself/thefarm/internal/metrics"
)

func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b [8]byte
		rand.Read(b[:])
		w.Header().Set("X-Request-Id", hex.EncodeToString(b[:]))
		next.ServeHTTP(w, r)
	})
}

// clientIdentity resolves the caller's IP (and pod identity, in-cluster) into
// the request context for policy and inventory.
func clientIdentity(resolver kubeid.Resolver) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				ip = r.RemoteAddr
			}
			ci := core.ClientIdentity{IP: ip}
			ci.Pod, ci.Namespace = resolver.Resolve(ip)
			next.ServeHTTP(w, r.WithContext(core.WithClient(r.Context(), ci)))
		})
	}
}

// requireBearer guards the management surface (/api/v1, /mcp) with a static
// bearer token. The proxy endpoints stay open: package clients authenticate
// to upstreams, not to the farm, and network policy fences who can reach it.
func requireBearer(token string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="thefarm"`)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"error":"missing or invalid bearer token"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (sw *statusWriter) WriteHeader(code int) {
	if sw.status == 0 {
		sw.status = code
	}
	sw.ResponseWriter.WriteHeader(code)
}

func (sw *statusWriter) Write(b []byte) (int, error) {
	if sw.status == 0 {
		sw.status = http.StatusOK
	}
	n, err := sw.ResponseWriter.Write(b)
	sw.bytes += int64(n)
	return n, err
}

func accessLog(log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sw := &statusWriter{ResponseWriter: w}
			start := time.Now()
			next.ServeHTTP(sw, r)
			adapter := adapterLabel(r.URL.Path)
			code := sw.status
			if code == 0 {
				code = http.StatusOK // nothing written = implicit 200
			}
			metrics.HTTPRequests.WithLabelValues(adapter, r.Method, strconv.Itoa(code)).Inc()
			metrics.HTTPDuration.WithLabelValues(adapter).Observe(time.Since(start).Seconds())
			log.Info("request",
				"method", r.Method, "path", r.URL.Path, "status", sw.status,
				"bytes", sw.bytes, "dur_ms", time.Since(start).Milliseconds(),
				"remote", r.RemoteAddr)
		})
	}
}

// adapterLabel maps a request path to a bounded metric label (the first path
// segment for known mounts, "other" for anything else — label cardinality
// must not follow client paths).
func adapterLabel(path string) string {
	seg := strings.TrimPrefix(path, "/")
	if i := strings.Index(seg, "/"); i >= 0 {
		seg = seg[:i]
	}
	switch seg {
	case "v2", "npm", "helm", "pypi", "gomod", "crates", "generic", "api", "mcp", "ui", "metrics", "healthz":
		return seg
	}
	return "other"
}
