package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// RevocationSchemaVersion is the schema version recorded in PRAGMA user_version for revocations.db.
const RevocationSchemaVersion = 1

// revocationSchemaSQL is the standalone, foreign-key-free revocation journal owned by bench-proxy.
// It deliberately has no REFERENCES clauses: bench-proxy never reads control.db, so revocations
// must persist for principals and sandboxes it has no local rows for. Non-null values still get
// strict format checks, and every row must target a principal, a sandbox, or both.
const revocationSchemaSQL = `
CREATE TABLE IF NOT EXISTS revocations (
    id TEXT PRIMARY KEY NOT NULL
        CHECK (length(id) >= 1 AND length(id) <= 128 AND id = trim(id)),
    sub TEXT
        CHECK (
            sub IS NULL
            OR (
                length(sub) = 70
                AND substr(sub, 1, 6) = 'human:'
                AND substr(sub, 7) NOT GLOB '*[^0-9a-f]*'
            )
        ),
    sandbox_id TEXT
        CHECK (
            sandbox_id IS NULL
            OR (
                length(sandbox_id) >= 1 AND length(sandbox_id) <= 48
                AND substr(sandbox_id, 1, 1) GLOB '[a-zA-Z0-9]'
                AND sandbox_id NOT GLOB '*[^-a-zA-Z0-9._]*'
            )
        ),
    expires_at TEXT NOT NULL
        CHECK (expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    reason TEXT NOT NULL
        CHECK (length(reason) >= 1 AND length(reason) <= 512 AND reason = trim(reason)),
    created_at TEXT NOT NULL
        CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]*Z'),
    CHECK (sub IS NOT NULL OR sandbox_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_revocations_expires_at
    ON revocations(expires_at);

CREATE INDEX IF NOT EXISTS idx_revocations_sub
    ON revocations(sub)
    WHERE sub IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_revocations_sandbox_id
    ON revocations(sandbox_id)
    WHERE sandbox_id IS NOT NULL;
`

// RevocationStore is bench-proxy's standalone single-writer SQLite WAL revocation journal
// (revocations.db). It shares Open's fail-closed path checks: symlink rejection, unsafe WAL
// mount rejection, a 0700 state directory, and 0600 database/WAL/SHM files.
type RevocationStore struct {
	db   *sql.DB
	path string
	now  func() time.Time
}

// OpenRevocationStore opens (creating if needed) a standalone FK-free revocation journal.
func OpenRevocationStore(dbPath string, opts ...Option) (*RevocationStore, error) {
	cfg := resolveOpenConfig(opts)

	absPath, err := prepareSecureDBPath(dbPath, cfg)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	sqlDB, err := openWALDatabase(ctx, absPath)
	if err != nil {
		return nil, err
	}

	if err := runRevocationMigrations(ctx, sqlDB); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	if err := tightenDBPermissions(absPath); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	return &RevocationStore{
		db:   sqlDB,
		path: absPath,
		now:  cfg.now,
	}, nil
}

func runRevocationMigrations(ctx context.Context, sqlDB *sql.DB) error {
	// Fast path for normal restarts: skip the write lock when already current.
	var observedVersion int
	if err := retryOnBusy(ctx, func() error {
		return sqlDB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&observedVersion)
	}); err != nil {
		return fmt.Errorf("read revocation store user_version: %w", err)
	}
	if observedVersion == RevocationSchemaVersion {
		return nil
	}
	return withImmediateTx(ctx, sqlDB, func(conn *sql.Conn) error {
		var currentVersion int
		if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&currentVersion); err != nil {
			return fmt.Errorf("read revocation store user_version: %w", err)
		}
		switch {
		case currentVersion < 0 || currentVersion > RevocationSchemaVersion:
			return fmt.Errorf(
				"unsupported revocation store schema version %d (this binary supports up to %d): refusing downgrade",
				currentVersion,
				RevocationSchemaVersion,
			)
		case currentVersion == RevocationSchemaVersion:
			return nil
		}

		var existing int
		if err := conn.QueryRowContext(ctx, `
			SELECT count(*) FROM sqlite_master
			WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
		`).Scan(&existing); err != nil {
			return fmt.Errorf("inspect unversioned revocation store: %w", err)
		}
		if existing > 0 {
			return fmt.Errorf("refusing to initialize revocation store: database has %d tables but user_version = 0", existing)
		}
		if _, err := conn.ExecContext(ctx, revocationSchemaSQL); err != nil {
			return fmt.Errorf("apply revocation store schema: %w", err)
		}
		if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", RevocationSchemaVersion)); err != nil {
			return fmt.Errorf("record revocation store user_version: %w", err)
		}
		return nil
	})
}

// Close closes the underlying SQLite database handle.
func (r *RevocationStore) Close() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Close()
}

// DB exposes the underlying *sql.DB handle for inspection or integration.
func (r *RevocationStore) DB() *sql.DB {
	return r.db
}

// Path returns the absolute path of the revocation journal database file.
func (r *RevocationStore) Path() string {
	return r.path
}

// AddRevocation persists a revocation cutoff. Sub and SandboxID are each optional, but at least
// one must be set; non-empty values must be a canonical principal_id and sandbox_id respectively.
func (r *RevocationStore) AddRevocation(ctx context.Context, rev Revocation) error {
	rev.ID = strings.TrimSpace(rev.ID)
	rev.Sub = strings.TrimSpace(rev.Sub)
	rev.SandboxID = strings.TrimSpace(rev.SandboxID)
	rev.Reason = strings.TrimSpace(rev.Reason)

	if rev.ID == "" || len(rev.ID) > 128 {
		return fmt.Errorf("%w: revocation id must be 1..128 characters", ErrInvalidInput)
	}
	if rev.Sub == "" && rev.SandboxID == "" {
		return fmt.Errorf("%w: revocation requires sub, sandbox_id, or both", ErrInvalidInput)
	}
	if rev.Sub != "" && !IsValidPrincipalID(rev.Sub) {
		return fmt.Errorf("%w: %q", ErrInvalidPrincipal, rev.Sub)
	}
	if rev.SandboxID != "" && !IsValidSandboxID(rev.SandboxID) {
		return fmt.Errorf("%w: sandbox_id %q must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$", ErrInvalidInput, rev.SandboxID)
	}
	if rev.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: expires_at is required", ErrInvalidInput)
	}
	if rev.Reason == "" || len(rev.Reason) > 512 {
		return fmt.Errorf("%w: reason must be 1..512 characters", ErrInvalidInput)
	}

	var sub, sandboxID any
	if rev.Sub != "" {
		sub = rev.Sub
	}
	if rev.SandboxID != "" {
		sandboxID = rev.SandboxID
	}

	_, err := r.db.ExecContext(ctx, `
		INSERT INTO revocations (id, sub, sandbox_id, expires_at, reason, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, rev.ID, sub, sandboxID, formatUTCTime(rev.ExpiresAt), rev.Reason, formatUTCTime(r.now()))
	if err != nil {
		return classifyDBError("add revocation", err)
	}
	return nil
}

// ListActiveRevocations returns revocations whose expires_at is strictly after now (UTC),
// ordered by expires_at then id. A zero now uses the store clock.
func (r *RevocationStore) ListActiveRevocations(ctx context.Context, now time.Time) ([]Revocation, error) {
	if now.IsZero() {
		now = r.now()
	}
	return listActiveRevocations(ctx, r.db, now.UTC())
}

// PruneExpiredRevocations deletes revocations that expired before now and returns the count removed.
// A zero now uses the store clock.
func (r *RevocationStore) PruneExpiredRevocations(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = r.now()
	}
	return pruneExpiredRevocations(ctx, r.db, now.UTC())
}
