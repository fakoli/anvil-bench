-- Anvil Bench Control-Plane SQLite WAL Schema (v1)
-- PRAGMA foreign_keys = ON and PRAGMA journal_mode = WAL are enforced by Open
-- prior to executing this migration inside an atomic transaction.

CREATE TABLE IF NOT EXISTS principals (
    principal_id TEXT PRIMARY KEY NOT NULL
        CHECK (
            length(principal_id) = 70
            AND substr(principal_id, 1, 6) = 'human:'
            AND substr(principal_id, 7) NOT GLOB '*[^0-9a-f]*'
        ),
    username TEXT NOT NULL
        CHECK (length(username) >= 1 AND length(username) <= 64 AND username = trim(username)),
    disabled INTEGER NOT NULL DEFAULT 0
        CHECK (disabled IN (0, 1)),
    created_at TEXT NOT NULL
        CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z')
);

CREATE TRIGGER IF NOT EXISTS trg_principals_immutable_id
BEFORE UPDATE ON principals
FOR EACH ROW
WHEN NEW.principal_id != OLD.principal_id
BEGIN
    SELECT RAISE(ABORT, 'principals.principal_id is immutable');
END;

CREATE TABLE IF NOT EXISTS principal_aliases (
    issuer TEXT NOT NULL
        CHECK (length(issuer) >= 1 AND length(issuer) <= 512 AND issuer = trim(issuer)),
    subject TEXT NOT NULL
        CHECK (length(subject) >= 1 AND length(subject) <= 512 AND subject = trim(subject)),
    principal_id TEXT NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    active INTEGER NOT NULL DEFAULT 1
        CHECK (active IN (0, 1)),
    PRIMARY KEY (issuer, subject)
);

CREATE INDEX IF NOT EXISTS idx_principal_aliases_principal_id
    ON principal_aliases(principal_id);

CREATE TRIGGER IF NOT EXISTS trg_principal_aliases_immutable_binding
BEFORE UPDATE ON principal_aliases
FOR EACH ROW
WHEN NEW.principal_id != OLD.principal_id
BEGIN
    SELECT RAISE(ABORT, 'principal_aliases.principal_id is immutable');
END;

CREATE TABLE IF NOT EXISTS benches (
    sandbox_id TEXT PRIMARY KEY NOT NULL
        CHECK (length(sandbox_id) >= 1 AND length(sandbox_id) <= 64 AND sandbox_id = trim(sandbox_id)),
    owner_principal TEXT NOT NULL UNIQUE
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    track TEXT NOT NULL
        CHECK (track IN ('operator', 'guest')),
    workspace_name TEXT NOT NULL
        CHECK (length(workspace_name) >= 1 AND length(workspace_name) <= 19 AND workspace_name = trim(workspace_name)),
    port INTEGER NOT NULL
        CHECK (port >= 0 AND port <= 65535),
    phase TEXT NOT NULL
        CHECK (length(phase) >= 1 AND length(phase) <= 64 AND phase = trim(phase)),
    image_digest TEXT NOT NULL DEFAULT '',
    memory_attached INTEGER NOT NULL DEFAULT 0
        CHECK (memory_attached IN (0, 1)),
    updated_at TEXT NOT NULL
        CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z')
);

CREATE TRIGGER IF NOT EXISTS trg_benches_immutable_owner_principal
BEFORE UPDATE ON benches
FOR EACH ROW
WHEN NEW.owner_principal != OLD.owner_principal
BEGIN
    SELECT RAISE(ABORT, 'benches.owner_principal is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_benches_immutable_sandbox_id
BEFORE UPDATE ON benches
FOR EACH ROW
WHEN NEW.sandbox_id != OLD.sandbox_id
BEGIN
    SELECT RAISE(ABORT, 'benches.sandbox_id is immutable');
END;

CREATE TABLE IF NOT EXISTS volume_receipts (
    sandbox_id TEXT PRIMARY KEY NOT NULL
        REFERENCES benches(sandbox_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    volume_name TEXT NOT NULL
        CHECK (length(volume_name) >= 1 AND length(volume_name) <= 128 AND volume_name = trim(volume_name)),
    fs_uuid TEXT NOT NULL UNIQUE
        CHECK (length(fs_uuid) >= 1 AND length(fs_uuid) <= 64 AND fs_uuid = trim(fs_uuid)),
    image_path TEXT NOT NULL
        CHECK (length(image_path) >= 1 AND image_path = trim(image_path)),
    mount_target TEXT NOT NULL
        CHECK (length(mount_target) >= 1 AND mount_target = trim(mount_target)),
    size_bytes INTEGER NOT NULL DEFAULT 17179869184
        CHECK (size_bytes > 0),
    inode_limit INTEGER NOT NULL DEFAULT 524288
        CHECK (inode_limit > 0),
    owner_principal TEXT NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE TRIGGER IF NOT EXISTS trg_volume_receipts_owner_matches_bench
BEFORE INSERT ON volume_receipts
FOR EACH ROW
WHEN EXISTS (SELECT 1 FROM benches b WHERE b.sandbox_id = NEW.sandbox_id)
 AND NOT EXISTS (
    SELECT 1 FROM benches b
    WHERE b.sandbox_id = NEW.sandbox_id
      AND b.owner_principal = NEW.owner_principal
)
BEGIN
    SELECT RAISE(ABORT, 'volume_receipts.owner_principal must match benches.owner_principal');
END;

CREATE TRIGGER IF NOT EXISTS trg_volume_receipts_immutable_binding
BEFORE UPDATE ON volume_receipts
FOR EACH ROW
WHEN NEW.sandbox_id != OLD.sandbox_id
   OR NEW.owner_principal != OLD.owner_principal
   OR NEW.fs_uuid != OLD.fs_uuid
BEGIN
    SELECT RAISE(ABORT, 'volume_receipts ownership and fs_uuid bindings are immutable');
END;

CREATE TABLE IF NOT EXISTS backup_snapshots (
    snapshot_id TEXT PRIMARY KEY NOT NULL
        CHECK (length(snapshot_id) >= 1 AND length(snapshot_id) <= 128 AND snapshot_id = trim(snapshot_id)),
    sandbox_id TEXT NOT NULL
        REFERENCES benches(sandbox_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    method TEXT NOT NULL
        CHECK (method IN ('xfs-reflink', 'restic', 'borg')),
    created_at TEXT NOT NULL
        CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    verified_at TEXT
        CHECK (
            verified_at IS NULL
            OR verified_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'
        ),
    size_bytes INTEGER NOT NULL
        CHECK (size_bytes >= 0),
    checksum TEXT NOT NULL
        CHECK (length(checksum) >= 1 AND checksum = trim(checksum)),
    status TEXT NOT NULL
        CHECK (length(status) >= 1 AND length(status) <= 64 AND status = trim(status))
);

CREATE INDEX IF NOT EXISTS idx_backup_snapshots_sandbox_id
    ON backup_snapshots(sandbox_id);

CREATE TABLE IF NOT EXISTS revocations (
    id TEXT PRIMARY KEY NOT NULL
        CHECK (length(id) >= 1 AND length(id) <= 128 AND id = trim(id)),
    sub TEXT NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    sandbox_id TEXT
        REFERENCES benches(sandbox_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (sandbox_id IS NULL OR (length(sandbox_id) >= 1 AND sandbox_id = trim(sandbox_id))),
    expires_at TEXT NOT NULL
        CHECK (expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    reason TEXT NOT NULL
        CHECK (length(reason) >= 1 AND length(reason) <= 512 AND reason = trim(reason))
);

CREATE INDEX IF NOT EXISTS idx_revocations_expires_at
    ON revocations(expires_at);

CREATE INDEX IF NOT EXISTS idx_revocations_sub
    ON revocations(sub);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL
        CHECK (at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    actor TEXT NOT NULL
        CHECK (length(actor) >= 1 AND length(actor) <= 128 AND actor = trim(actor)),
    action TEXT NOT NULL
        CHECK (length(action) >= 1 AND length(action) <= 128 AND action = trim(action)),
    sandbox_id TEXT
        REFERENCES benches(sandbox_id) ON UPDATE RESTRICT ON DELETE RESTRICT
        CHECK (sandbox_id IS NULL OR (length(sandbox_id) >= 1 AND sandbox_id = trim(sandbox_id))),
    outcome TEXT NOT NULL
        CHECK (length(outcome) >= 1 AND length(outcome) <= 64 AND outcome = trim(outcome)),
    detail_json TEXT NOT NULL
        CHECK (json_valid(detail_json))
);

CREATE INDEX IF NOT EXISTS idx_audit_events_at
    ON audit_events(at);

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: DELETE is forbidden');
END;
