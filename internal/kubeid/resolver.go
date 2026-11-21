// Package kubeid maps client IPs to Kubernetes pod identities. The informer-
// backed implementation arrives with the in-cluster milestone; outside a
// cluster the no-op resolver keeps identities IP-only.
package kubeid

// Resolver turns a client IP into a pod identity. Empty strings mean unknown.
type Resolver interface {
	Resolve(ip string) (pod, namespace string)
}

// Noop never resolves. Used outside a cluster.
type Noop struct{}

// Resolve implements Resolver.
func (Noop) Resolve(string) (string, string) { return "", "" }
