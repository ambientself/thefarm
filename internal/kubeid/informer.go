package kubeid

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

// New returns an informer-backed resolver when running inside a cluster, and
// Noop outside (no error: local runs simply have IP-only identities).
func New(ctx context.Context, log *slog.Logger) Resolver {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		log.Info("not in a cluster; client identity is IP-only")
		return Noop{}
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		log.Warn("in-cluster config found but client failed; client identity is IP-only", "err", err)
		return Noop{}
	}
	r, err := NewInformer(ctx, cs, log)
	if err != nil {
		log.Warn("pod informer failed; client identity is IP-only", "err", err)
		return Noop{}
	}
	return r
}

type podID struct {
	pod, namespace string
}

// InformerResolver maps client IPs to identities via cluster-wide pod and
// node informers. Pod IPs win; node IPs (containerd/kubelet image pulls, and
// host-network pods) resolve to "node/<name>".
type InformerResolver struct {
	mu       sync.RWMutex
	byIP     map[string]podID
	nodeByIP map[string]string
}

// NewInformer builds the resolver on an existing clientset and waits for the
// initial sync.
func NewInformer(ctx context.Context, cs kubernetes.Interface, log *slog.Logger) (*InformerResolver, error) {
	r := &InformerResolver{byIP: map[string]podID{}, nodeByIP: map[string]string{}}
	factory := informers.NewSharedInformerFactory(cs, 10*time.Minute)
	inf := factory.Core().V1().Pods().Informer()
	nodeInf := factory.Core().V1().Nodes().Informer()
	// client-go logs handler panics itself; keep ours quiet but present.
	runtime.ReallyCrash = false

	upsertNode := func(obj any) {
		node, ok := obj.(*corev1.Node)
		if !ok {
			return
		}
		r.mu.Lock()
		for _, addr := range node.Status.Addresses {
			if addr.Type == corev1.NodeInternalIP && addr.Address != "" {
				r.nodeByIP[addr.Address] = node.Name
			}
		}
		// Traffic from the node's host netns to cluster IPs is often SNATed
		// through the CNI bridge gateway — the first host of the node's pod
		// CIDR on standard bridge CNIs (kindnet, flannel). Map it too so
		// containerd image pulls attribute to the node.
		for _, cidr := range append([]string{node.Spec.PodCIDR}, node.Spec.PodCIDRs...) {
			if gw := cidrGateway(cidr); gw != "" {
				r.nodeByIP[gw] = node.Name
			}
		}
		r.mu.Unlock()
	}
	nodeInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    upsertNode,
		UpdateFunc: func(_, newObj any) { upsertNode(newObj) },
		DeleteFunc: func(obj any) {
			if tomb, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = tomb.Obj
			}
			node, ok := obj.(*corev1.Node)
			if !ok {
				return
			}
			r.mu.Lock()
			for _, addr := range node.Status.Addresses {
				if r.nodeByIP[addr.Address] == node.Name {
					delete(r.nodeByIP, addr.Address)
				}
			}
			r.mu.Unlock()
		},
	})

	upsert := func(obj any) {
		pod, ok := obj.(*corev1.Pod)
		if !ok {
			return
		}
		// Host-network pods share the node IP; mapping it to one pod would
		// mislabel every host-network client on that node.
		if pod.Spec.HostNetwork {
			return
		}
		r.mu.Lock()
		for _, ip := range pod.Status.PodIPs {
			if ip.IP != "" {
				r.byIP[ip.IP] = podID{pod: pod.Name, namespace: pod.Namespace}
			}
		}
		r.mu.Unlock()
	}
	inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: upsert,
		UpdateFunc: func(_, newObj any) {
			upsert(newObj)
		},
		DeleteFunc: func(obj any) {
			if tomb, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = tomb.Obj
			}
			pod, ok := obj.(*corev1.Pod)
			if !ok {
				return
			}
			r.mu.Lock()
			for _, ip := range pod.Status.PodIPs {
				if cur, ok := r.byIP[ip.IP]; ok && cur.pod == pod.Name && cur.namespace == pod.Namespace {
					delete(r.byIP, ip.IP)
				}
			}
			r.mu.Unlock()
		},
	})
	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), inf.HasSynced, nodeInf.HasSynced) {
		return nil, ctx.Err()
	}
	log.Info("pod identity informer synced")
	return r, nil
}

// cidrGateway returns the first host address of a CIDR ("10.244.0.0/24" ->
// "10.244.0.1"), or "" for invalid input.
func cidrGateway(cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ""
	}
	return p.Masked().Addr().Next().String()
}

// Resolve implements Resolver.
func (r *InformerResolver) Resolve(ip string) (pod, namespace string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if id, ok := r.byIP[ip]; ok {
		return id.pod, id.namespace
	}
	if node, ok := r.nodeByIP[ip]; ok {
		return "node/" + node, ""
	}
	return "", ""
}
