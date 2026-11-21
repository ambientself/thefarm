CREATE TABLE artifacts (
  id          INTEGER PRIMARY KEY,
  type        TEXT NOT NULL,
  upstream    TEXT NOT NULL,
  name        TEXT NOT NULL,
  first_seen  INTEGER NOT NULL,
  UNIQUE(type, upstream, name)
);

CREATE TABLE versions (
  id          INTEGER PRIMARY KEY,
  artifact_id INTEGER NOT NULL REFERENCES artifacts(id),
  version     TEXT NOT NULL DEFAULT '',
  digest      TEXT NOT NULL DEFAULT '',
  size        INTEGER NOT NULL DEFAULT 0,
  first_seen  INTEGER NOT NULL,
  last_pulled INTEGER NOT NULL,
  pull_count  INTEGER NOT NULL DEFAULT 0,
  UNIQUE(artifact_id, version, digest)
);
CREATE INDEX idx_versions_digest ON versions(digest);

CREATE TABLE blobs (
  digest        TEXT PRIMARY KEY,
  size          INTEGER NOT NULL DEFAULT 0,
  media_type    TEXT NOT NULL DEFAULT '',
  first_seen    INTEGER NOT NULL,
  last_accessed INTEGER NOT NULL
);

CREATE TABLE version_blobs (
  version_id  INTEGER NOT NULL REFERENCES versions(id),
  blob_digest TEXT NOT NULL,
  PRIMARY KEY(version_id, blob_digest)
);
CREATE INDEX idx_version_blobs_digest ON version_blobs(blob_digest);

CREATE TABLE pointer_cache (
  cache_key     TEXT PRIMARY KEY,
  blob_digest   TEXT NOT NULL,
  etag          TEXT NOT NULL DEFAULT '',
  last_modified TEXT NOT NULL DEFAULT '',
  content_type  TEXT NOT NULL DEFAULT '',
  version_id    INTEGER NOT NULL DEFAULT 0,
  fetched_at    INTEGER NOT NULL,
  ttl_seconds   INTEGER NOT NULL
);

CREATE TABLE pulls (
  id          INTEGER PRIMARY KEY,
  at          INTEGER NOT NULL,
  version_id  INTEGER,
  blob_digest TEXT NOT NULL DEFAULT '',
  cache_hit   INTEGER NOT NULL,
  client_ip   TEXT NOT NULL DEFAULT '',
  client_pod  TEXT NOT NULL DEFAULT '',
  client_ns   TEXT NOT NULL DEFAULT '',
  user_agent  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_pulls_at ON pulls(at);

CREATE TABLE policy_decisions (
  id            INTEGER PRIMARY KEY,
  at            INTEGER NOT NULL,
  allowed       INTEGER NOT NULL,
  rule_id       TEXT NOT NULL DEFAULT '',
  reason        TEXT NOT NULL DEFAULT '',
  artifact_type TEXT NOT NULL DEFAULT '',
  upstream      TEXT NOT NULL DEFAULT '',
  name          TEXT NOT NULL DEFAULT '',
  version       TEXT NOT NULL DEFAULT '',
  client_ip     TEXT NOT NULL DEFAULT '',
  client_ns     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_policy_decisions_at ON policy_decisions(at);
