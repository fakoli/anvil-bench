-- Anvil Bench Control-Plane SQLite WAL Schema (v3)
--
-- This file is the single source of truth for the current schema. Open applies it
-- verbatim to fresh databases inside one BEGIN IMMEDIATE transaction. The v1 -> v2
-- upgrade rebuilds `principals`, `benches`, and `audit_events` from the CREATE TABLE
-- statements below (12-step SQLite table rebuild with foreign keys disabled), then
-- re-applies this file so every IF NOT EXISTS table, index, and trigger is present.
--
-- Keep every CREATE TABLE statement in the form `CREATE TABLE IF NOT EXISTS <name> (`
-- terminated by a line containing only `);` so the rebuild can extract it.

CREATE TABLE IF NOT EXISTS principals (
    principal_id TEXT PRIMARY KEY NOT NULL
        CHECK (
            length(principal_id) = 70
            AND substr(principal_id, 1, 6) = 'human:'
            AND substr(principal_id, 7) NOT GLOB '*[^0-9a-f]*'
        ),
    username TEXT NOT NULL
        CHECK (length(username) >= 1 AND length(username) <= 64 AND username = trim(username)),
    email TEXT
        CHECK (
            email IS NULL
            OR (
                length(email) >= 3 AND length(email) <= 320
                AND email = trim(email)
                AND instr(email, '@') > 1
            )
        ),
    role TEXT NOT NULL DEFAULT 'member'
        CHECK (role IN ('admin', 'member')),
    protected INTEGER NOT NULL DEFAULT 0
        CHECK (protected IN (0, 1)),
    password_setup_requested INTEGER NOT NULL DEFAULT 0
        CHECK (password_setup_requested IN (0, 1)),
    disabled INTEGER NOT NULL DEFAULT 0
        CHECK (disabled IN (0, 1)),
    created_at TEXT NOT NULL
        CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z')
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_principals_email
    ON principals(lower(email))
    WHERE email IS NOT NULL;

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
    -- ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$ : the leading alphanumeric rejects "." and "..".
    sandbox_id TEXT PRIMARY KEY NOT NULL
        CHECK (
            length(sandbox_id) >= 1 AND length(sandbox_id) <= 48
            AND substr(sandbox_id, 1, 1) GLOB '[a-zA-Z0-9]'
            AND sandbox_id NOT GLOB '*[^-a-zA-Z0-9._]*'
        ),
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
    memory_bank_id TEXT
        CHECK (
            memory_bank_id IS NULL
            OR (length(memory_bank_id) >= 1 AND length(memory_bank_id) <= 128 AND memory_bank_id = trim(memory_bank_id))
        ),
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
    -- No foreign key: audit events must persist even when they target nonexistent sandboxes.
    sandbox_id TEXT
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

-- ---------------------------------------------------------------------------
-- Schema v2 tables
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS grants (
    principal_id TEXT NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    service TEXT NOT NULL
        CHECK (length(service) >= 1 AND length(service) <= 128 AND service = trim(service)),
    role TEXT NOT NULL
        CHECK (length(role) >= 1 AND length(role) <= 64 AND role = trim(role)),
    granted_at TEXT NOT NULL
        CHECK (granted_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    PRIMARY KEY (principal_id, service)
);

-- Invite tokens are stored as SHA-256 digests only; raw tokens never reach the database.
CREATE TABLE IF NOT EXISTS invites (
    invite_id TEXT PRIMARY KEY NOT NULL
        CHECK (length(invite_id) >= 1 AND length(invite_id) <= 128 AND invite_id = trim(invite_id)),
    sandbox_id TEXT NOT NULL
        REFERENCES benches(sandbox_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    token_sha256 TEXT NOT NULL UNIQUE
        CHECK (length(token_sha256) = 64 AND token_sha256 NOT GLOB '*[^0-9a-f]*'),
    label TEXT NOT NULL DEFAULT ''
        CHECK (length(label) <= 128 AND label = trim(label)),
    created_at TEXT NOT NULL
        CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    expires_at TEXT NOT NULL
        CHECK (expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    max_uses INTEGER NOT NULL DEFAULT 1
        CHECK (max_uses >= 1 AND max_uses <= 1000),
    uses INTEGER NOT NULL DEFAULT 0
        CHECK (uses >= 0 AND uses <= max_uses),
    revoked_at TEXT
        CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    CHECK (
        julianday(expires_at) IS NOT NULL
        AND julianday(created_at) IS NOT NULL
        AND julianday(expires_at) > julianday(created_at)
    )
);

CREATE INDEX IF NOT EXISTS idx_invites_sandbox_id
    ON invites(sandbox_id);

CREATE TRIGGER IF NOT EXISTS trg_invites_immutable_binding
BEFORE UPDATE ON invites
FOR EACH ROW
WHEN NEW.invite_id != OLD.invite_id
   OR NEW.sandbox_id != OLD.sandbox_id
   OR NEW.token_sha256 != OLD.token_sha256
BEGIN
    SELECT RAISE(ABORT, 'invites.invite_id, sandbox_id, and token_sha256 are immutable');
END;

-- Added in v3. Existing v2 control stores apply this DDL transactionally.
CREATE TABLE IF NOT EXISTS channel_invites (
    invite_id TEXT PRIMARY KEY NOT NULL,
    sandbox_id TEXT NOT NULL REFERENCES benches(sandbox_id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL CHECK (length(channel_id) BETWEEN 1 AND 64),
    principal_id TEXT NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    channel_access TEXT NOT NULL DEFAULT 'agents' CHECK(channel_access IN ('read','post','agents')),
    UNIQUE (sandbox_id, channel_id, principal_id)
);
CREATE INDEX IF NOT EXISTS idx_channel_invites_recipient ON channel_invites(principal_id, expires_at);

CREATE TABLE IF NOT EXISTS bench_collaborators (
    sandbox_id TEXT NOT NULL
        REFERENCES benches(sandbox_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    principal_id TEXT NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    role TEXT NOT NULL DEFAULT 'collaborator'
        CHECK (length(role) >= 1 AND length(role) <= 64 AND role = trim(role)),
    redeemed_at TEXT NOT NULL
        CHECK (redeemed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    PRIMARY KEY (sandbox_id, principal_id)
);

CREATE INDEX IF NOT EXISTS idx_bench_collaborators_principal_id
    ON bench_collaborators(principal_id);

-- Router API keys are stored as SHA-256 digests only; plaintext is returned once on creation.
CREATE TABLE IF NOT EXISTS router_keys (
    key_id TEXT PRIMARY KEY NOT NULL
        CHECK (length(key_id) >= 1 AND length(key_id) <= 128 AND key_id = trim(key_id)),
    owner_principal TEXT NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    prefix TEXT NOT NULL
        CHECK (length(prefix) >= 4 AND length(prefix) <= 32 AND prefix NOT GLOB '*[^-A-Za-z0-9_]*'),
    key_sha256 TEXT NOT NULL UNIQUE
        CHECK (length(key_sha256) = 64 AND key_sha256 NOT GLOB '*[^0-9a-f]*'),
    allowed_models_json TEXT NOT NULL DEFAULT '[]'
        CHECK (json_valid(allowed_models_json) AND json_type(allowed_models_json) = 'array'),
    created_at TEXT NOT NULL
        CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    revoked_at TEXT
        CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z')
);

CREATE INDEX IF NOT EXISTS idx_router_keys_owner_principal
    ON router_keys(owner_principal);

CREATE TRIGGER IF NOT EXISTS trg_router_keys_immutable_binding
BEFORE UPDATE ON router_keys
FOR EACH ROW
WHEN NEW.key_id != OLD.key_id
   OR NEW.owner_principal != OLD.owner_principal
   OR NEW.prefix != OLD.prefix
   OR NEW.key_sha256 != OLD.key_sha256
BEGIN
    SELECT RAISE(ABORT, 'router_keys.key_id, owner_principal, prefix, and key_sha256 are immutable');
END;

CREATE TABLE IF NOT EXISTS router_approvals (
    approval_id TEXT PRIMARY KEY NOT NULL
        CHECK (length(approval_id) >= 1 AND length(approval_id) <= 128 AND approval_id = trim(approval_id)),
    principal_id TEXT NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    requested_models_json TEXT NOT NULL DEFAULT '[]'
        CHECK (json_valid(requested_models_json) AND json_type(requested_models_json) = 'array'),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'denied')),
    requested_at TEXT NOT NULL
        CHECK (requested_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    decided_by TEXT
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    decided_at TEXT
        CHECK (decided_at IS NULL OR decided_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    CHECK (
        (status = 'pending' AND decided_by IS NULL AND decided_at IS NULL)
        OR (status != 'pending' AND decided_by IS NOT NULL AND decided_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_router_approvals_status
    ON router_approvals(status);

CREATE INDEX IF NOT EXISTS idx_router_approvals_principal_id
    ON router_approvals(principal_id);

CREATE TABLE IF NOT EXISTS memory_drafts (
    owner_principal TEXT PRIMARY KEY NOT NULL
        REFERENCES principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    content TEXT NOT NULL
        CHECK (length(content) <= 262144),
    updated_at TEXT NOT NULL
        CHECK (updated_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z')
);
