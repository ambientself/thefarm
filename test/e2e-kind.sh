#!/usr/bin/env bash
# End-to-end: thefarm in a kind cluster, with node-level containerd pulls
# routed through it and client identity resolved.
#
#   ./test/e2e-kind.sh          # creates cluster "thefarm-e2e", runs, cleans up
#   KEEP=1 ./test/e2e-kind.sh   # leave the cluster running afterwards
#
# Requires: kind, kubectl, helm, docker, a local minio/minio image (any tag).
set -euo pipefail

CLUSTER=${CLUSTER:-thefarm-e2e}
CTX="kind-$CLUSTER"
WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"; [ -n "${KEEP:-}" ] || kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true' EXIT

MINIO_IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^minio/minio:' | head -1)
[ -n "$MINIO_IMG" ] || { echo "need a local minio/minio image (docker pull quay.io/minio/minio + retag)"; exit 1; }

echo "--- build farm image"
GOOS=linux GOARCH=$(go env GOARCH) CGO_ENABLED=0 go build -trimpath -o "$WORKDIR/thefarm" ./cmd/thefarm
cat > "$WORKDIR/Dockerfile" <<'EOF'
FROM gcr.io/distroless/static:nonroot
COPY thefarm /thefarm
ENTRYPOINT ["/thefarm", "serve"]
EOF
docker build -q -t thefarm:e2e "$WORKDIR"

echo "--- create cluster"
cat > "$WORKDIR/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: $CLUSTER
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
EOF
kind create cluster --config "$WORKDIR/kind.yaml" --wait 180s

echo "--- load images (single-platform save: multi-arch stores break kind load)"
docker save --platform "linux/$(go env GOARCH)" thefarm:e2e -o "$WORKDIR/thefarm.tar"
docker save --platform "linux/$(go env GOARCH)" "$MINIO_IMG" -o "$WORKDIR/minio.tar"
kind load image-archive "$WORKDIR/thefarm.tar" --name "$CLUSTER"
kind load image-archive "$WORKDIR/minio.tar" --name "$CLUSTER"

echo "--- minio + farm"
kubectl --context "$CTX" apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: minio }
spec:
  replicas: 1
  selector: { matchLabels: { app: minio } }
  template:
    metadata: { labels: { app: minio } }
    spec:
      containers:
        - name: minio
          image: $MINIO_IMG
          imagePullPolicy: Never
          args: ["server", "/data"]
          ports: [{ containerPort: 9000 }]
---
apiVersion: v1
kind: Service
metadata: { name: minio }
spec:
  selector: { app: minio }
  ports: [{ port: 9000 }]
EOF
kubectl --context "$CTX" create secret generic farm-s3 \
  --from-literal=AWS_ACCESS_KEY_ID=minioadmin --from-literal=AWS_SECRET_ACCESS_KEY=minioadmin
kubectl --context "$CTX" rollout status deploy/minio --timeout=180s
helm --kube-context "$CTX" install thefarm deploy/helm/thefarm \
  --set image.repository=thefarm --set image.tag=e2e --set image.pullPolicy=Never \
  --set s3.endpoint=http://minio:9000 --set s3.existingSecret=farm-s3 \
  --set persistence.size=512Mi
kubectl --context "$CTX" rollout status deploy/thefarm --timeout=180s

echo "--- containerd mirror for docker.io"
FARM_IP=$(kubectl --context "$CTX" get svc thefarm -o jsonpath='{.spec.clusterIP}')
NODE="$CLUSTER-control-plane"
docker exec "$NODE" mkdir -p /etc/containerd/certs.d/docker.io
docker exec -i "$NODE" tee /etc/containerd/certs.d/docker.io/hosts.toml >/dev/null <<EOF
server = "https://registry-1.docker.io"

[host."http://${FARM_IP}:5050/v2/docker.io"]
  capabilities = ["pull", "resolve"]
  override_path = true
EOF

echo "--- pull an image through the farm"
kubectl --context "$CTX" run e2e-pull --image=docker.io/library/alpine:3.20 --restart=Never -- sleep 300
kubectl --context "$CTX" wait pod/e2e-pull --for=condition=Ready --timeout=180s

echo "--- fetch a generic artifact from inside a pod"
kubectl --context "$CTX" exec e2e-pull -- \
  wget -qO- "http://${FARM_IP}:5050/generic/raw.githubusercontent.com/kubernetes/kubernetes/master/README.md" >/dev/null
sleep 1  # inventory batcher flush

echo "--- verify"
kubectl --context "$CTX" exec e2e-pull -- wget -qO- "http://${FARM_IP}:5050/api/v1/pulls?limit=10" > "$WORKDIR/pulls.json"
grep -q '"client_pod":"node/' "$WORKDIR/pulls.json" || { echo "FAIL: no node-attributed pull"; exit 1; }
grep -q '"client_pod":"e2e-pull"' "$WORKDIR/pulls.json" || { echo "FAIL: no pod-attributed pull"; exit 1; }
grep -q '"client_ns":"default"' "$WORKDIR/pulls.json" || { echo "FAIL: no namespace attribution"; exit 1; }
echo "PASS: image pulled via farm, identities resolved (node + pod/namespace)"
