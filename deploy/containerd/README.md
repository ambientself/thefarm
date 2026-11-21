# Routing node image pulls through thefarm

containerd's registry mirror configuration (`hosts.toml`) sends every pull for
a registry through the farm **without touching any workload or manifest** —
and if the farm is down, containerd falls back to the real upstream
automatically. This is the recommended integration (image-reference rewriting
via a mutating webhook is the alternative for clusters where node config is
off-limits).

## 1. Enable the certs.d config path

In `/etc/containerd/config.toml` on each node (kind: via
`containerdConfigPatches`, see below):

```toml
[plugins."io.containerd.grpc.v1.cri".registry]
  config_path = "/etc/containerd/certs.d"
```

containerd watches this directory; no restart is needed for later edits.

## 2. One mirror directory per upstream registry

`/etc/containerd/certs.d/docker.io/hosts.toml`:

```toml
server = "https://registry-1.docker.io"   # fallback when the farm is down

[host."http://<FARM>:5050/v2/docker.io"]
  capabilities = ["pull", "resolve"]
  override_path = true
```

`override_path = true` makes containerd use the farm's path layout
(`/v2/<upstream-host>/<repository>/...`) instead of appending its own `/v2`.

Repeat per registry (`ghcr.io/hosts.toml`, `quay.io/hosts.toml`, ...), with
the matching `/v2/<registry>` path suffix. `<FARM>` is however nodes reach the
farm: the Service's ClusterIP/DNS (reachable from nodes on standard kubeadm
and kind setups), a NodePort on localhost, or a LoadBalancer address.

## 3. TLS

With `tls.enabled` in the Helm chart (cert-manager issuing a self-signed
cert), give each mirror host the CA and switch to https:

```toml
[host."https://<FARM>:5050/v2/docker.io"]
  capabilities = ["pull", "resolve"]
  override_path = true
  ca = "/etc/containerd/certs.d/thefarm-ca.crt"
```

Distribute `thefarm-ca.crt` (the Certificate's `ca.crt`) to the nodes via a
DaemonSet, node bootstrap, or your config management. Only this one file is
needed; the node's system trust store is untouched. Plain-HTTP mirrors (above)
are fine for kind/dev clusters and avoid the CA distribution entirely.

## kind example

```yaml
# kind-config.yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
```

After `helm install`, write the hosts.toml onto the node(s):

```bash
FARM_IP=$(kubectl get svc thefarm -o jsonpath='{.spec.clusterIP}')
docker exec <kind-node> mkdir -p /etc/containerd/certs.d/docker.io
docker exec -i <kind-node> tee /etc/containerd/certs.d/docker.io/hosts.toml <<EOF
server = "https://registry-1.docker.io"
[host."http://${FARM_IP}:5050/v2/docker.io"]
  capabilities = ["pull", "resolve"]
  override_path = true
EOF
```

Every image pull on that node now flows through the farm — visible immediately
in `/api/v1/pulls` with the pulling pod's namespace once the pod identity
resolver is running.
