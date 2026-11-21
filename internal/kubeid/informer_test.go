package kubeid

import (
	"context"
	"log/slog"
	"os"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func pod(ns, name, ip string, hostNet bool) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.PodSpec{HostNetwork: hostNet},
		Status:     corev1.PodStatus{PodIPs: []corev1.PodIP{{IP: ip}}},
	}
}

func TestInformerResolver(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cs := fake.NewSimpleClientset(
		pod("ci", "build-7f9", "10.42.3.17", false),
		pod("kube-system", "hostnet-agent", "172.18.0.2", true),
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
			Spec:       corev1.NodeSpec{PodCIDR: "10.244.0.0/24"},
			Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
				{Type: corev1.NodeInternalIP, Address: "172.18.0.2"},
			}},
		},
	)
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	r, err := NewInformer(ctx, cs, log)
	if err != nil {
		t.Fatal(err)
	}
	if p, ns := r.Resolve("10.42.3.17"); p != "build-7f9" || ns != "ci" {
		t.Fatalf("Resolve = %q/%q", ns, p)
	}
	if p, ns := r.Resolve("172.18.0.2"); p != "node/worker-1" || ns != "" {
		t.Fatalf("node IP should resolve to the node (not the host-network pod), got %q/%q", ns, p)
	}
	if p, _ := r.Resolve("10.244.0.1"); p != "node/worker-1" {
		t.Fatalf("pod-CIDR gateway should resolve to the node, got %q", p)
	}
	if p, _ := r.Resolve("10.0.0.99"); p != "" {
		t.Fatal("unknown IP must not resolve")
	}

	// New pod appears.
	if _, err := cs.CoreV1().Pods("prod").Create(ctx, pod("prod", "api-1", "10.42.9.9", false), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if p, ns := r.Resolve("10.42.9.9"); p == "api-1" && ns == "prod" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new pod never resolved")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Pod deleted.
	if err := cs.CoreV1().Pods("prod").Delete(ctx, "api-1", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for {
		if p, _ := r.Resolve("10.42.9.9"); p == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("deleted pod still resolves")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
