package upstream

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"time"
)

// Host keys come from request paths, so without a guard any client can make
// the farm fetch from (and cache) an internal address: the cloud metadata
// service, the kube API, a sidecar. guardedTransport resolves each dial
// itself and refuses non-public addresses; checking the resolved IP, not the
// name, also defeats DNS rebinding. Hosts with an upstreams: entry bypass it
// (private mirrors are configured on purpose).
func guardedTransport() *http.Transport {
	proxies := map[string]bool{} // the env proxy is a deliberate private hop
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if u, err := url.Parse(os.Getenv(k)); err == nil && u.Hostname() != "" {
			proxies[u.Hostname()] = true
		}
	}
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if proxies[host] {
			return d.DialContext(ctx, network, addr)
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if !publicAddr(ip) {
				return nil, fmt.Errorf("upstream %s resolves to non-public address %s; add it under upstreams: to allow it", host, ip)
			}
		}
		var lastErr error
		for _, ip := range ips {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	return t
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnat.Contains(ip)
}
