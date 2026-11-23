-- Image SBOMs: packages extracted from cached OCI layers, and the state of
-- each extraction. Findings gain package attribution.

CREATE TABLE image_packages (
    version_id INTEGER NOT NULL REFERENCES versions(id),
    ecosystem  TEXT NOT NULL,
    name       TEXT NOT NULL,
    version    TEXT NOT NULL,
    PRIMARY KEY (version_id, ecosystem, name, version)
);

CREATE TABLE image_extracts (
    version_id    INTEGER PRIMARY KEY REFERENCES versions(id),
    layer_hash    TEXT NOT NULL,
    status        TEXT NOT NULL,
    detail        TEXT NOT NULL DEFAULT '',
    package_count INTEGER NOT NULL DEFAULT 0,
    extracted_at  INTEGER NOT NULL
);

ALTER TABLE version_vulns ADD COLUMN package TEXT NOT NULL DEFAULT '';
