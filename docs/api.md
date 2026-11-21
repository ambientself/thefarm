# thefarm API (v1)

`/api/v1` is thefarm's stable JSON surface. It is versioned: breaking changes
only ever arrive under a new prefix (`/api/v2`), so automation and AI agents
can build on v1. All responses are `{"items": [...]}`; errors are
`{"error": "..."}` with a non-200 status. Timestamps are Unix seconds.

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

## Health

`GET /healthz` returns `ok`.
