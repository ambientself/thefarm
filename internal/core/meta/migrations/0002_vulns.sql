-- Vulnerability scanning over the inventory (OSV.dev).
-- vulns caches advisory details by OSV id; version_vulns are the findings
-- (which inventory versions an advisory affects); scan_state remembers when a
-- version was last checked so advisories published later are still caught by
-- periodic rescans.

CREATE TABLE vulns (
  id          TEXT PRIMARY KEY,              -- OSV id: GHSA-..., GO-..., RUSTSEC-...
  aliases     TEXT NOT NULL DEFAULT '',      -- comma-joined, mostly CVE ids
  summary     TEXT NOT NULL DEFAULT '',
  severity    TEXT NOT NULL DEFAULT 'unknown', -- critical/high/medium/low/unknown
  cvss_score  REAL NOT NULL DEFAULT 0,
  modified    TEXT NOT NULL DEFAULT '',      -- OSV modified timestamp (delta-fetch key)
  fetched_at  INTEGER NOT NULL
);

CREATE TABLE version_vulns (
  version_id    INTEGER NOT NULL REFERENCES versions(id),
  vuln_id       TEXT    NOT NULL REFERENCES vulns(id),
  fixed_version TEXT    NOT NULL DEFAULT '',
  PRIMARY KEY (version_id, vuln_id)
);

CREATE INDEX idx_version_vulns_vuln ON version_vulns(vuln_id);

CREATE TABLE scan_state (
  version_id INTEGER PRIMARY KEY REFERENCES versions(id),
  scanned_at INTEGER NOT NULL
);
