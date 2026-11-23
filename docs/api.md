# thefarm API (v1)

`/api/v1` is thefarm's stable JSON surface. It is versioned: breaking changes
only ever arrive under a new prefix (`/api/v2`), so automation and AI agents
can build on v1. All responses are `{"items": [...]}`; errors are
`{"error": "..."}` with a non-200 status. Timestamps are Unix seconds.

## Authentication

Off by default. Setting `auth.token` in the config (environment-expanded, so
`token: ${THEFARM_TOKEN}` keeps the secret out of the file) puts `/api/v1`
and `/mcp` behind `Authorization: Bearer <token>`; requests without it get a
401. The embedded UI asks for the token once and keeps it in the browser.
The proxy endpoints, `/metrics`, and `/healthz` are always open: package
clients authenticate to upstreams, not to the farm, and scrapers and probes
need no secret.

## GET /api/v1/artifacts

The inventory: one row per (artifact, version) the farm has served.

Query parameters:
- `type` — filter by artifact type (`oci`, later `npm`, `pypi`, `gomod`, `crates`, `helm`, `generic`)
- `limit` — max rows (default 200, cap 1000), ordered by most recent pull

Row fields:

| field | meaning |
|---|---|
| `type` | artifact type |
| `upstream` | upstream host key, e.g. `docker.io` |
| `name` | normalized name, e.g. `library/alpine` |
| `version` | tag/version; empty for by-digest-only entries |
| `digest` | content digest of the version's root document |
| `size` | size in bytes of the root document |
| `first_seen` | when the farm first saw it |
| `last_pulled` | most recent pull |
| `pull_count` | number of version-attributed pulls |

## GET /api/v1/pulls

Recent pull events, newest first. `limit` (default 100, cap 1000).

Fields: `at`, `version_id`, `blob_digest`, `cache_hit`, `client_ip`,
`client_pod`, `client_ns`, `user_agent`. Pod/namespace are filled when the
farm runs in-cluster with the identity resolver (milestone 5).

## GET /api/v1/decisions

Recent policy decisions, newest first. `limit` (default 100, cap 1000).

Fields: `at`, `allowed`, `rule_id` (empty = default applied), `reason`,
`artifact_type`, `upstream`, `name`, `version`, `client_ip`, `client_ns`.

### GET /api/v1/artifacts parameters

`type` filters by artifact type; `q` substring-matches name, upstream, and
version; `limit` caps rows (default 200, cap 1000).

## GET /api/v1/vulns

Known vulnerabilities (from [OSV.dev](https://osv.dev)) affecting package
versions in the inventory, most severe first. Findings block pulls only when
the policy says so (a `vulns: <severity>` rule — see the README's policy
section); otherwise they are report-only. Covers `npm`, `pypi`, `gomod`,
`crates`, and `oci` (container images, via SBOM extraction from cached
layers — findings on an image carry a `package` field naming the affected
package inside it); `helm` and `generic` artifacts are not scanned, and
versions pulled very recently may not be scanned yet (sweeps run on
`vulnscan.interval`, rescans on `vulnscan.rescan`). The policy file may
exempt specific advisories (see the README); exempted findings still appear
here — only the policy gate skips them.

Query parameters:
- `type` — artifact type filter
- `severity` — minimum severity bucket: `critical`, `high`, `medium`, `low`
- `q` — substring match on name, upstream, version, advisory id, aliases
- `limit` — max rows (default 200, cap 1000)

Fields: `type`, `upstream`, `name`, `version`, `package` (image findings
only), `vuln_id` (OSV id), `aliases` (comma-joined, mostly CVEs), `severity`,
`cvss_score`, `summary`, `fixed_version` (best-effort "upgrade to" hint).

## GET /api/v1/image-packages

The package inventory (SBOM) extracted from a cached container image's
layers: OS packages (apk/dpkg/rpm — rpms appear under both the installed
package and its source package, since OSV advisories key on either),
Python/Node packages, and Go modules from Go binaries' embedded build info
(including the toolchain as `stdlib`), each with the OSV ecosystem it was
matched under.

Query parameters: `upstream` (registry host key), `name` (normalized image
name, e.g. `library/alpine`), `version` (a tag, or an index/manifest digest).

The response carries `extract` — `status` (`complete`, `partial`,
`missing-layers`, `pending`, `error`), `detail`, `package_count`,
`extracted_at` — and `items`. Only layers clients actually pulled through the
farm can be read, so a fresh or partially pulled image reports
`missing-layers`/`partial`; the scan completes automatically as layers
arrive. 404 means the image is not in the inventory at all.

## MCP server

`/mcp` speaks the Model Context Protocol (streamable HTTP, stateless) so AI
agents can use the farm directly:

```bash
claude mcp add --transport http thefarm http://farm:5050/mcp
```

Tools (all read-only):

| tool | what it answers |
|---|---|
| `list_artifacts` | what the cluster actually pulls (type/query/limit filters) |
| `list_pulls` | recent pulls with cache outcome and client identity |
| `list_policy_decisions` | recent verdicts per rule (`denied_only` filter) |
| `check_policy` | dry-run: would this type/upstream/name/version be allowed, and which rule decides? Nothing is fetched or recorded. Vuln-aware: `vulns:` rules consult the findings, so a denied answer may name an advisory. |
| `list_vulnerabilities` | OSV findings over the inventory, images included (type / min_severity / query filters) |
| `list_image_packages` | the SBOM extracted from a cached image's layers, with extraction status |
| `get_policy` | the live policy YAML |
| `store_usage` | cache totals and artifact counts per type |

Like `/api/v1`, the endpoint honors `auth.token` (see Authentication above);
without one configured it is open, so expose it only where the farm itself
is reachable.

## Health

`GET /healthz` returns `ok`.

## Metrics

`GET /metrics` is a Prometheus exposition endpoint (not under `/api/v1`; the
stability contract is Prometheus's own naming rules). Notable series:

| metric | labels | meaning |
|---|---|---|
| `thefarm_http_requests_total` | `adapter`, `method`, `code` | requests served per protocol mount |
| `thefarm_http_request_duration_seconds` | `adapter` | request latency histogram |
| `thefarm_pulls_total` | `cache` (`hit`/`miss`) | artifacts and blobs served |
| `thefarm_policy_decisions_total` | `allowed`, `rule` | policy verdicts per rule |
| `thefarm_upstream_requests_total` | `host`, `code` | upstream fetches |
| `thefarm_upstream_errors_total` | `host` | upstream fetches with no HTTP response |
| `thefarm_blob_store_bytes` / `_blobs` | — | tracked cache usage |
| `thefarm_gc_evicted_blobs_total` / `_bytes_total` | — | cache eviction work |
| `thefarm_vuln_findings` | `severity` | current findings over the inventory |
| `thefarm_image_extracts_total` | `status` | image SBOM extractions by outcome |
| `thefarm_vuln_scanned_versions_total` | — | versions checked against OSV |
| `thefarm_vuln_osv_errors_total` | — | failed OSV API calls |
| `thefarm_inventory_dropped_events_total` | — | inventory events dropped under pressure |
