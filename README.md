# thefarm

**A pull-through cache and control plane for every dependency a cluster consumes.**

Harbor gives you a registry, proxy-cache, and policy for container images. thefarm
extends that idea to *everything* a cluster and its builds pull in — container
images, Helm charts, npm/PyPI/Go/crates packages, GitHub release binaries — behind
one transparent proxy, giving you:

- **One cache** — faster pulls, insulation from upstream outages and rate limits.
  Content lives in S3 (any S3-compatible endpoint), metadata in embedded SQLite.
- **One inventory** — a live catalog of every artifact actually pulled: type,
  name, version, digest, who pulled it. JSON API + web UI.
- **One policy gate** — ordered allow/deny rules (artifact type, upstream, name
  glob, version/semver constraint, client namespace) enforced at serve time,
  with the rule id and reason surfaced in the client's own error output.

Clients need no SDK: they speak their native protocols, pointed at the farm.

```
docker pull  farm:5050/docker.io/library/alpine:3.20     # OCI Distribution API
helm pull    oci://farm:5050/ghcr.io/org/chart           # OCI charts work too
npm install --registry=http://farm:5050/npm/registry.npmjs.org
helm repo add jetstack http://farm:5050/helm/charts.jetstack.io
pip install --index-url http://farm:5050/pypi/pypi.org/simple
GOPROXY=http://farm:5050/gomod/proxy.golang.org go mod download
cargo fetch   # index = "sparse+http://farm:5050/crates/index.crates.io/"
curl -LO http://farm:5050/generic/github.com/cli/cli/releases/download/v2.63.2/gh_2.63.2_linux_amd64.tar.gz
```

## Status

Working end to end today:

- **OCI** (M1): manifests and blobs with upstream token auth (Docker Hub,
  ghcr.io, ...), tag TTL + conditional revalidation, digest-verified streaming
  into S3, Range/HEAD support.
- **npm** (M2): packuments (full + abbreviated) with tarball URLs rewritten to
  the farm at serve time, tarballs verified against their SRI integrity before
  caching, scoped packages, semver policy rules in npm's own error output.
- **Classic Helm repos** (M2): index.yaml with chart URLs rewritten (absolute,
  relative, and cross-host), charts cached by digest.
- **PyPI** (M3): PEP 503 HTML and PEP 691 JSON simple indexes, file URLs
  rewritten with the expected sha256 embedded in the farm path (so files are
  verified server-side; `#sha256=` fragments preserved for pip), PEP 658
  `.metadata` sidecars, PEP 503 name canonicalization redirects.
- **Go modules** (M3): the GOPROXY protocol — immutable `.info`/`.mod`/`.zip`
  cached forever, `@v/list`/`@latest` on the tag TTL, and the `/sumdb`
  passthrough so `GOSUMDB=sum.golang.org` verification keeps working through
  the farm.
- **Cargo/crates** (M4): the sparse registry protocol with `config.json`'s
  `dl` template rewritten to the farm (downloads can't bypass the cache),
  crates verified against the index `cksum`, client-side ETag revalidation
  on index files.
- **Generic HTTP** (M4): `/generic/<host>/<path>` — URL-keyed caching for
  release binaries, tarballs, apt indexes; redirect chains (signed CDN URLs)
  followed server-side and never cached as keys; TTL + ETag/Last-Modified
  revalidation with stale-if-upstream-down.
- **In-cluster** (M5): Helm chart ([deploy/helm/thefarm](deploy/helm/thefarm)),
  containerd mirror integration ([deploy/containerd](deploy/containerd/README.md))
  so node image pulls flow through the farm with upstream fallback, optional
  TLS (cert-manager), and client identity: in-pod fetches resolve to
  pod/namespace, node-level containerd pulls to `node/<name>` (InternalIP and
  pod-CIDR gateway mapping). End-to-end script: [test/e2e-kind.sh](test/e2e-kind.sh).
- **Operations** (M6): cache GC (LRU eviction above a size cap — the
  inventory is history and is never evicted; evicted content transparently
  refetches on its next pull), Prometheus `/metrics`, per-upstream
  credentials (`upstreams.docker.io.username/password`, env-expanded — raises
  Docker Hub rate limits), drift recovery (a cached pointer whose blob is
  gone from S3 heals by refetching instead of erroring — matters when a dev
  emulator loses state but SQLite survives), and UI filters (type, verdict,
  free text).
- **MCP server**: `/mcp` exposes the inventory and policy to AI agents over
  the Model Context Protocol (`claude mcp add --transport http thefarm
  http://farm:5050/mcp`) — including `check_policy`, a dry run that answers
  "would the cluster be allowed to pull this?" before a dependency is added.
- **Vulnerability scanning**: every package version in the inventory (npm,
  PyPI, Go modules, crates) is checked against [OSV.dev](https://osv.dev)
  periodically — the inventory *is* the SBOM, so there are no agents or
  lockfile scans. Findings (severity, CVSS, CVE aliases, the fixed version)
  surface in `/api/v1/vulns`, the UI, the `list_vulnerabilities` MCP tool,
  and `/metrics`. Helm charts and generic artifacts are not scanned (no
  package-level identity).
- **Image-content scanning**: container images are scanned too, from bytes
  the farm already holds — the layers clients pulled are unpacked in memory
  (never written to disk) and the package inventories inside are read: OS
  packages from apk and dpkg databases (Alpine, Debian, Ubuntu, Wolfi,
  Chainguard, distroless `status.d`) and from rpm databases in all three of
  rpm's on-disk formats (Red Hat, AlmaLinux, Rocky Linux, SUSE/openSUSE,
  Azure Linux — each mapped to its OSV ecosystem; rpms are reported under
  both the installed package and its source package, since OSV's rpm
  advisories key on either), language packages from Python dist-info and
  `node_modules` metadata, and the module lists embedded in Go binaries
  (detected by mode bits plus ELF/Mach-O magic, bounded in size and count;
  the toolchain itself scans as `stdlib`). Those feed the same OSV scan,
  with findings attributed to the package inside the image. The extracted
  SBOM is queryable (`/api/v1/image-packages`, the `list_image_packages` MCP
  tool). Only layers that were actually pulled through the farm can be read,
  so a partially pulled image scans partially (and completes as layers
  arrive — each cold layer re-arms the scan).
- **Policy over findings**: a rule can gate pulls on the scan results —
  `match: { vulns: high }` denies any version with a known finding at or
  above that severity, and the client's error names the advisory
  (`Known vulnerability (GHSA-xvch-5gv4-984h, critical)`). Fail-open by
  design: an unscanned version passes, so the *first* pull of a brand-new
  version slips through (the cache must not depend on OSV availability),
  but recording it kicks the scanner, so the window is seconds — the
  second pull is denied.

- **Air-gap export/import**: `thefarm export` streams everything needed to
  serve — the CAS and the serving metadata (inventory, cache pointers, OSV
  advisories and findings, image SBOMs) — into one verified `.tar.zst`
  bundle; `thefarm import` merges it into another farm. With `offline: true`
  the importing farm serves its cluster with no internet: cached content
  never expires, misses fail fast with a clear error, and `vulns:` policy
  rules keep gating on the imported findings — vulnerability policy works
  where OSV is unreachable. Local history (pulls, decisions) stays local.

Plus policy enforcement, the inventory API, and the UI across all of them.
See the roadmap at the bottom.

## Quickstart (local)

Requirements: Go 1.26+, Docker (for a local S3 emulator).

```bash
cp thefarm.example.yaml thefarm.yaml
cp policy.example.yaml  policy.yaml
make build
```

Start a local S3 backend — either the official **AWS Emulator** (in-memory,
HTTPS, per-run credentials; ideal for tests):

```bash
make emulator            # terminal 1
eval "$(make -s emulator-env)"   # terminal 2, then:
./bin/thefarm serve --config thefarm.yaml --listen :5050
```

…or **Floci** (plain HTTP on :4566, no credential/TLS setup; easiest for dev):

```bash
make floci               # terminal 1
# terminal 2: set s3.endpoint: http://127.0.0.1:4566 in thefarm.yaml, then
./bin/thefarm serve --config thefarm.yaml --listen :5050
```

Pull something through it:

```bash
crane pull localhost:5050/docker.io/library/alpine:3.20 alpine.tar
crane pull localhost:5050/ghcr.io/fluxcd/flux-cli:v2.3.0 flux.tar
crane pull localhost:5050/docker.io/library/nginx:latest x.tar   # 403: policy rule block-floating-latest
npm install left-pad --registry=http://localhost:5050/npm/registry.npmjs.org
helm repo add jetstack http://localhost:5050/helm/charts.jetstack.io && helm pull jetstack/cert-manager
pip install requests --index-url http://localhost:5050/pypi/pypi.org/simple
GOPROXY=http://localhost:5050/gomod/proxy.golang.org go mod download golang.org/x/text@latest
curl -s localhost:5050/api/v1/artifacts | jq                     # the inventory
open http://localhost:5050/ui
```

> macOS note: Docker Desktop's daemon runs in a VM, so `docker pull
> localhost:5050/...` can't reach a farm running on the host. Use `crane` (same
> client library containerd uses), or add `host.docker.internal:5050` to Docker
> Desktop's insecure registries and pull via that host. In-cluster, containerd
> talks to the farm via registry mirror config (milestone 5).

## Policy

`policy.yaml` is an ordered list; first match wins, then `default` applies.
Reload a running farm with SIGHUP — a bad file keeps the previous policy.

```yaml
version: 1
default: allow
rules:
  - id: block-floating-latest
    action: deny
    reason: "Pin image tags"
    match: { type: oci, version: latest }
  - id: only-approved-registries
    action: deny
    match: { type: oci, upstream: { not: ["docker.io", "ghcr.io"] } }
  - id: kill-bad-lodash
    action: deny
    match: { type: npm, name: lodash, version: "semver:<4.17.21" }
  - id: block-vulnerable
    action: deny
    reason: "Known vulnerability"
    match: { type: [oci, npm, pypi, gomod, crates], vulns: high }
```

Values are exact strings, `**` globs, lists (OR), `{not: ...}`, or
`semver:<constraint>` for versions. `vulns: <critical|high|medium|low|any>`
matches versions with a known OSV finding at or above that severity
(unscanned versions never match — see the vulnerability scanning bullet).
For images it gates tag and by-digest manifest pulls alike, on the findings
extracted from the image's layers.

Specific advisories can be waived — for disputed CVEs, accepted risks, and
distro won't-fix noise — with a top-level `exemptions` list:

```yaml
exemptions:
  - id: DEBIAN-CVE-2019-1010022   # OSV id or any CVE alias, case-insensitive
    reason: "Disputed; Debian marks it no-fix (glibc stack guard)"
```

An exempted advisory stops counting for `vulns:` gating farm-wide (the gate
falls through to the next-worst finding), but stays visible in
`/api/v1/vulns`, the UI, and MCP reports. The reason is required.

## Air-gap

On the connected side, export the farm; on the disconnected side, import it
and run offline:

```bash
thefarm export --config thefarm.yaml -o farm.tar.zst
```

```bash
thefarm import --config thefarm.yaml farm.tar.zst
```

The bundle is a zstd-compressed tar: metadata as JSONL keyed by natural
names (never row ids, so bundles move between farms), then every cached blob
by digest. Import verifies each blob against its digest and refuses a
tampered bundle; re-importing is a no-op, and incremental refreshes are just
newer exports imported on top. Index documents (packuments, Helm indexes)
are stored raw and rewritten per request, so the offline farm's own
`external_url` appears in what clients see.

The offline farm sets:

```yaml
offline: true
```

which makes cached content final (pointers never expire), fails cache misses
fast with an explicit offline error instead of dialing upstreams, and keeps
the OSV scanner off while imported findings continue to drive `vulns:`
policy rules. Export covers only what clients actually pulled through the
connected farm — prime it by pulling the dependency set you need (image
layers included) before exporting.

## API

`/api/v1` is a stable, versioned JSON surface meant for automation and AI
agents as well as humans, and `/mcp` serves the same data (plus a policy
dry-run) over the Model Context Protocol — see [docs/api.md](docs/api.md).
Set `auth.token` (environment-expanded: `token: ${THEFARM_TOKEN}`) to put
both behind bearer-token auth. `/metrics` and the UI answer only clients in
`auth.admin_networks` (default: loopback and private ranges).

For production, set `production: true`. The token is then required on every
endpoint except `/healthz`, proxies included: docker, helm, pip, and go log in
with any username and the token as password, npm uses it as `_authToken`, and
cargo as its registry token. Upstream fetches also refuse non-public
addresses (link-local metadata services, private ranges) unless the host has
an `upstreams:` entry. The Helm chart exposes this as `production`,
`auth.existingSecret`, and an optional `networkPolicy`.

## Architecture (short version)

A single Go binary. Every piece of content — blobs, manifests, (later)
packuments and index files — lives in a content-addressed S3 store keyed by
digest. One SQLite table (`pointer_cache`) maps mutable protocol keys (an image
tag) to content digests with TTL + ETag revalidation, so every protocol adapter
gets identical caching mechanics. Cold pulls stream upstream→client while
hashing and multipart-uploading to S3 concurrently; a digest mismatch aborts
the upload uncommitted. Policy is evaluated where names and versions are known
(manifest-by-tag). Content served by digest or hash (blobs, by-digest
manifests, npm tarballs, PyPI files, crates, charts, module files) must be
referenced by a version of the very repository or package the request names,
and policy must allow that version for the client now: the CAS is shared, so
holding a digest proves nothing about who may read it. Allowed answers are
cached per client for 30 s and dropped on policy reload. Inventory is recorded asynchronously off the
serve path.

## Roadmap

- ~~**M2** npm + classic Helm repos~~ ✓
- ~~**M3** PyPI + Go module proxy~~ ✓
- ~~**M4** crates.io sparse index + generic HTTP(S) artifacts~~ ✓
- ~~**M5** in-cluster: Helm chart, TLS + containerd mirrors, client identity~~ ✓
- ~~**M6** cache GC, Prometheus metrics, upstream credentials, UI filters,
  CAS/metadata drift recovery~~ ✓
- ~~MCP server over the API~~ ✓
- ~~Vulnerability scanning over the inventory (OSV.dev)~~ ✓
- ~~Policy rules over vuln findings (`vulns: high`)~~ ✓
- ~~Image-content scanning (SBOM extraction from cached layers)~~ ✓
- ~~Air-gap export/import + offline mode~~ ✓
- ~~Later: rpm package databases and Go binary build info in image scans~~ ✓
