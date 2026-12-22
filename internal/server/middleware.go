package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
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

// requireToken checks the farm's static token in whichever form the
// caller's client sends credentials: "Bearer <token>" (the API, npm),
// Basic with the token as the password and any username (docker, pip, helm,
// go via .netrc), or the bare token (cargo). challenge is the
// WWW-Authenticate value that makes the client retry with credentials.
func requireToken(token, challenge string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !tokenMatches(r, token) {
				w.Header().Set("WWW-Authenticate", challenge)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(`{"error":"missing or invalid farm token"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func tokenMatches(r *http.Request, token string) bool {
	h := r.Header.Get("Authorization")
	got := h
	if b, ok := strings.CutPrefix(h, "Bearer "); ok {
		got = b
	} else if _, pass, ok := r.BasicAuth(); ok {
		got = pass
	}
	return h != "" && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

// adminNetworks serves only clients whose connecting address falls in nets.
// X-Forwarded-For is deliberately ignored: any client can set it.
func adminNetworks(nets []netip.Prefix) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				for _, n := range nets {
					if n.Contains(ip.Unmap()) {
						next.ServeHTTP(w, r)
						return
					}
				}
			}
			http.Error(w, "not available from this network (auth.admin_networks)", http.StatusForbidden)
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
