PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS projects (
    project_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK(status IN ('active','archived'))
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    evidence_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id)
        REFERENCES projects(project_id)
);

CREATE TABLE IF NOT EXISTS memories (
    memory_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    content TEXT NOT NULL,
    evidence_id TEXT,
    verification_status TEXT NOT NULL DEFAULT 'hypothesis'
        CHECK(verification_status IN (
            'hypothesis',
            'observed',
            'verified',
            'rejected'
        )),
    content_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id)
        REFERENCES projects(project_id),
    FOREIGN KEY(evidence_id)
        REFERENCES evidence(evidence_id)
);

CREATE TABLE IF NOT EXISTS authorizations (
    authorization_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    operation TEXT NOT NULL,
    decision TEXT NOT NULL
        CHECK(decision IN ('approved','denied')),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id)
        REFERENCES projects(project_id)
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    operation TEXT NOT NULL,
    resource_id TEXT,
    authorization_id TEXT,
    event_hash TEXT NOT NULL,
    previous_hash TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(project_id)
        REFERENCES projects(project_id),
    FOREIGN KEY(authorization_id)
        REFERENCES authorizations(authorization_id)
);

CREATE INDEX IF NOT EXISTS idx_memories_project
    ON memories(project_id);

CREATE INDEX IF NOT EXISTS idx_memories_status
    ON memories(project_id, verification_status);

CREATE INDEX IF NOT EXISTS idx_evidence_project
    ON evidence(project_id);

CREATE INDEX IF NOT EXISTS idx_audit_project
    ON audit_events(project_id);

CREATE TRIGGER IF NOT EXISTS memory_evidence_scope_insert
BEFORE INSERT ON memories
WHEN NEW.evidence_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'cross-project evidence denied')
    WHERE NOT EXISTS (
        SELECT 1 FROM evidence
        WHERE evidence_id = NEW.evidence_id
          AND project_id = NEW.project_id
    );
END;

CREATE TRIGGER IF NOT EXISTS memory_evidence_scope_update
BEFORE UPDATE OF evidence_id, project_id ON memories
WHEN NEW.evidence_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'cross-project evidence denied')
    WHERE NOT EXISTS (
        SELECT 1 FROM evidence
        WHERE evidence_id = NEW.evidence_id
          AND project_id = NEW.project_id
    );
END;
