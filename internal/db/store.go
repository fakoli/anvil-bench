package db

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	sqlite "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

const (
	// SchemaVersion is the current SQLite schema migration version recorded in PRAGMA user_version.
	SchemaVersion = 4

	// MaxSandboxIDLength is the maximum length of a bench sandbox_id.
	MaxSandboxIDLength = 48

	// OwnersMirrorSchema is the canonical schema identifier for owners.json.
	OwnersMirrorSchema = "anvil-bench-owners/v1"

	// DefaultVolumeSizeBytes is the default 16 GiB ext4 volume size for guest benches.
	DefaultVolumeSizeBytes int64 = 17179869184

	// DefaultVolumeInodeLimit is the default inode limit for guest bench ext4 volumes.
	DefaultVolumeInodeLimit int64 = 524288

	// DefaultBusyTimeoutMillis is the SQLite WAL busy_timeout setting in milliseconds.
	DefaultBusyTimeoutMillis = 5000

	// maxOwnersMirrorBytes bounds owners.json reads so a corrupted or hostile file cannot exhaust memory.
	maxOwnersMirrorBytes = 16 << 20

	redactedValue = "[REDACTED]"

	canonicalTimeLayout = "2006-01-02T15:04:05.000000Z"
)

// Linux statfs filesystem magic numbers for mounts that break SQLite WAL locking/mmap semantics.
const (
	fsMagicNFS  int64 = 0x6969
	fsMagicCIFS int64 = 0xFF534D42
	fsMagicSMB2 int64 = 0xFE534D42
	fsMagicSMB  int64 = 0x517B
	fsMagic9P   int64 = 0x01021997

	fsMagicCeph   int64 = 0x00C36400
	fsMagicLustre int64 = 0x0BD00BD0
	fsMagicAFS    int64 = 0x5346414F
	fsMagicOCFS2  int64 = 0x7461636F
	fsMagicGFS2   int64 = 0x01161970
	fsMagicVBoxSF int64 = 0x786F4256
	fsMagicPrlFS  int64 = 0x7C7C6673
)

// unsafeFUSESubtypes lists FUSE subtypes (mountinfo "fuse.<subtype>") backed by network or
// object storage whose locking and shared-memory semantics break SQLite WAL. FUSE as a whole
// cannot be rejected by statfs magic because local FUSE filesystems share the same magic.
var unsafeFUSESubtypes = map[string]struct{}{
	"sshfs":     {},
	"s3fs":      {},
	"gcsfuse":   {},
	"rclone":    {},
	"glusterfs": {},
	"ceph":      {},
	"ceph-fuse": {},
}

// unsafeExactMountTypes lists distributed, cluster, and hypervisor shared-folder filesystems
// that break SQLite WAL locking or mmap semantics.
var unsafeExactMountTypes = map[string]struct{}{
	"glusterfs": {},
	"ceph":      {},
	"lustre":    {},
	"afs":       {},
	"ocfs2":     {},
	"gfs":       {},
	"gfs2":      {},
	"vboxsf":    {},
	"prl_fs":    {},
	"sshfs":     {},
	"s3fs":      {},
	"gcsfuse":   {},
	"rclone":    {},
}

var (
	reSandboxID       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$`)
	reRouterKeyPrefix = regexp.MustCompile(`^[A-Za-z0-9_-]{4,32}$`)
	reLowerHex64      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var (
	// ErrUnsafeWALMount indicates the target path resides on a filesystem unsuitable for SQLite WAL.
	ErrUnsafeWALMount = errors.New("unsafe filesystem mount for SQLite WAL")

	// ErrSymlinkPath indicates a symlink was detected for a security-sensitive state path.
	ErrSymlinkPath = errors.New("symlink path is forbidden")

	// ErrInvalidPath indicates an empty, malformed, or non-regular/non-directory path.
	ErrInvalidPath = errors.New("invalid database or mirror path")

	// ErrInvalidPrincipal indicates a principal ID does not match human:<64-hex>.
	ErrInvalidPrincipal = errors.New("invalid principal_id: expected human:<64-lowercase-hex>")

	// ErrInvalidInput indicates a caller supplied invalid parameters.
	ErrInvalidInput = errors.New("invalid input")

	// ErrNotFound indicates a requested record does not exist.
	ErrNotFound = errors.New("record not found")

	// ErrConflict indicates a uniqueness or primary-key conflict without mutating existing rows.
	ErrConflict = errors.New("record conflict")

	// ErrImmutableBinding indicates an attempted mutation of an immutable ownership or identity binding.
	ErrImmutableBinding = errors.New("immutable binding cannot be reassigned")
)

// MountDetector returns the filesystem type string (for example "ext4", "xfs", "nfs", "virtiofs")
// backing the given existing filesystem path.
type MountDetector func(path string) (string, error)

// Option configures Store opening behavior.
type Option func(*openConfig)

type openConfig struct {
	mountDetector MountDetector
	now           func() time.Time
}

// WithMountDetector overrides the filesystem mount detector used prior to opening the database.
func WithMountDetector(detector MountDetector) Option {
	return func(cfg *openConfig) {
		if detector != nil {
			cfg.mountDetector = detector
		}
	}
}

// WithClock overrides the clock used for timestamps (primarily for deterministic testing).
func WithClock(now func() time.Time) Option {
	return func(cfg *openConfig) {
		if now != nil {
			cfg.now = now
		}
	}
}

// Store wraps the SQLite WAL control-plane database.
type Store struct {
	db   *sql.DB
	path string
	now  func() time.Time
}

// Principal represents a canonical immutable human identity.
type Principal struct {
	PrincipalID            string
	Username               string
	Email                  string
	Role                   string
	Protected              bool
	PasswordSetupRequested bool
	Disabled               bool
	CreatedAt              time.Time
}

// Bench represents a persistent operator or guest bench binding.
type Bench struct {
	SandboxID      string
	OwnerPrincipal string
	Track          string
	WorkspaceName  string
	Port           int
	Phase          string
	ImageDigest    string
	MemoryAttached bool
	MemoryBankID   string
	UpdatedAt      time.Time
}

// VolumeReceipt records persistent ext4 volume metadata owned by a bench principal.
type VolumeReceipt struct {
	SandboxID      string
	VolumeName     string
	FSUUID         string
	ImagePath      string
	MountTarget    string
	SizeBytes      int64
	InodeLimit     int64
	OwnerPrincipal string
}

// BackupSnapshot records a crash-consistent snapshot of a bench volume.
type BackupSnapshot struct {
	SnapshotID string
	SandboxID  string
	Method     string
	CreatedAt  time.Time
	VerifiedAt *time.Time
	SizeBytes  int64
	Checksum   string
	Status     string
}

// Revocation records a persisted revocation cutoff surviving proxy restarts.
// In the control-plane Store, Sub is required. In the standalone RevocationStore,
// Sub and SandboxID are each optional but at least one must be set.
type Revocation struct {
	ID        string
	Sub       string
	SandboxID string
	ExpiresAt time.Time
	Reason    string
}

// AuditEvent represents one row of the append-only secret-scrubbed audit stream.
type AuditEvent struct {
	Seq        int64
	At         time.Time
	Actor      string
	Action     string
	SandboxID  string
	Outcome    string
	Detail     map[string]any
	DetailJSON string
}

// OwnersMirror represents the durable atomic owners.json recovery mirror.
type OwnersMirror struct {
	Schema string            `json:"schema"`
	Owners map[string]string `json:"owners"`
}

// Open validates mount safety and symlink invariants fail-closed, ensures 0700/0600 permissions,
// opens SQLite in WAL mode with foreign keys enabled, and runs atomic schema migrations.
func Open(dbPath string, opts ...Option) (*Store, error) {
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

	if err := runMigrations(ctx, sqlDB); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	// Re-enforce 0600 on database and WAL/SHM sidecars after WAL initialization.
	if err := tightenDBPermissions(absPath); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	return &Store{
		db:   sqlDB,
		path: absPath,
		now:  cfg.now,
	}, nil
}

func resolveOpenConfig(opts []Option) openConfig {
	cfg := openConfig{
		mountDetector: DetectMountType,
		now:           func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// prepareSecureDBPath validates symlink and mount invariants fail-closed and ensures a 0700
// state directory and a 0600 regular database file exist, returning the absolute path.
func prepareSecureDBPath(dbPath string, cfg openConfig) (string, error) {
	absPath, err := validateFilePath(dbPath)
	if err != nil {
		return "", err
	}

	dir := filepath.Dir(absPath)

	// Fail closed on symlinks BEFORE touching the filesystem or creating directories.
	if err := rejectSymlinkTargetAndDir(absPath, dir); err != nil {
		return "", err
	}
	// Also reject symlinked WAL/SHM sidecar files if present.
	for _, sidecar := range []string{absPath + "-wal", absPath + "-shm"} {
		if err := rejectIfSymlink(sidecar); err != nil {
			return "", err
		}
	}

	// Detect mount type on the deepest existing ancestor BEFORE creating directories or DB files.
	existingAncestor, err := deepestExistingAncestor(dir)
	if err != nil {
		return "", fmt.Errorf("resolve existing ancestor for %q: %w", dir, err)
	}
	fsType, err := cfg.mountDetector(existingAncestor)
	if err != nil {
		return "", fmt.Errorf("%w: unable to detect mount type for %q: %v", ErrUnsafeWALMount, existingAncestor, err)
	}
	if err := validateWALMountType(fsType, existingAncestor); err != nil {
		return "", err
	}

	// Ensure state directory exists with 0700 and re-verify it is not a symlink.
	if err := ensureSecureDir(dir); err != nil {
		return "", err
	}

	// Ensure DB file exists (or verify existing file is non-symlink regular file) with 0600.
	if err := ensureSecureFile(absPath); err != nil {
		return "", err
	}
	return absPath, nil
}

// openWALDatabase opens a single-connection SQLite handle in WAL mode with foreign keys,
// busy_timeout, and IMMEDIATE transaction locking configured and verified.
func openWALDatabase(ctx context.Context, absPath string) (*sql.DB, error) {
	sqlDB, err := sql.Open("sqlite", buildSQLiteDSN(absPath))
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", absPath, err)
	}
	// Single-writer connection keeps WAL pragmas consistent across all queries and avoids in-process lock thrash.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	if err := retryOnBusy(ctx, func() error { return configureAndVerifyPragmas(ctx, sqlDB) }); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return sqlDB, nil
}

// Close closes the underlying SQLite database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the underlying *sql.DB handle for inspection or integration.
func (s *Store) DB() *sql.DB {
	return s.db
}

// Path returns the absolute path of the SQLite database file.
func (s *Store) Path() string {
	return s.path
}

// EnsurePrincipal idempotently ensures a principal record exists without mutating existing rows.
func (s *Store) EnsurePrincipal(ctx context.Context, principalID, username string) (Principal, error) {
	if !IsValidPrincipalID(principalID) {
		return Principal{}, fmt.Errorf("%w: %q", ErrInvalidPrincipal, principalID)
	}
	username = strings.TrimSpace(username)
	if username == "" || len(username) > 64 {
		return Principal{}, fmt.Errorf("%w: username must be 1..64 non-whitespace characters", ErrInvalidInput)
	}

	nowStr := formatUTCTime(s.now())
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO principals (principal_id, username, disabled, created_at)
		VALUES (?, ?, 0, ?)
		ON CONFLICT(principal_id) DO NOTHING
	`, principalID, username, nowStr)
	if err != nil {
		return Principal{}, classifyDBError("ensure principal", err)
	}

	return s.GetPrincipal(ctx, principalID)
}

// GetPrincipal fetches a principal by its immutable principal_id.
func (s *Store) GetPrincipal(ctx context.Context, principalID string) (Principal, error) {
	if !IsValidPrincipalID(principalID) {
		return Principal{}, fmt.Errorf("%w: %q", ErrInvalidPrincipal, principalID)
	}

	var (
		p             Principal
		email         sql.NullString
		protected     int
		passwordSetup int
		disabled      int
		createdAt     string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT principal_id, username, email, role, protected, password_setup_requested, disabled, created_at
		FROM principals
		WHERE principal_id = ?
	`, principalID).Scan(&p.PrincipalID, &p.Username, &email, &p.Role, &protected, &passwordSetup, &disabled, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Principal{}, fmt.Errorf("%w: principal %q", ErrNotFound, principalID)
	}
	if err != nil {
		return Principal{}, classifyDBError("get principal", err)
	}
	if email.Valid {
		p.Email = email.String
	}
	p.Protected = protected != 0
	p.PasswordSetupRequested = passwordSetup != 0
	p.Disabled = disabled != 0
	parsed, err := parseUTCTime(createdAt)
	if err != nil {
		return Principal{}, fmt.Errorf("parse principal created_at: %w", err)
	}
	p.CreatedAt = parsed
	return p, nil
}

// BindAlias binds an external IdP (issuer, subject) tuple to an immutable principal_id.
// Re-binding an existing (issuer, subject) to the same principal_id reactivates it idempotently;
// attempting to rebind it to a different principal_id fails closed without mutating existing rows.
func (s *Store) BindAlias(ctx context.Context, issuer, subject, principalID string) error {
	issuer = strings.TrimSpace(issuer)
	subject = strings.TrimSpace(subject)
	if issuer == "" || len(issuer) > 512 {
		return fmt.Errorf("%w: issuer must be 1..512 characters", ErrInvalidInput)
	}
	if subject == "" || len(subject) > 512 {
		return fmt.Errorf("%w: subject must be 1..512 characters", ErrInvalidInput)
	}
	if !IsValidPrincipalID(principalID) {
		return fmt.Errorf("%w: %q", ErrInvalidPrincipal, principalID)
	}

	// BEGIN IMMEDIATE takes the WAL write lock up front so concurrent writers wait on
	// busy_timeout instead of failing the read-then-write upgrade with SQLITE_BUSY_SNAPSHOT.
	return withImmediateTx(ctx, s.db, func(conn *sql.Conn) error {
		var existingPrincipal string
		err := conn.QueryRowContext(ctx, `
			SELECT principal_id
			FROM principal_aliases
			WHERE issuer = ? AND subject = ?
		`, issuer, subject).Scan(&existingPrincipal)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO principal_aliases (issuer, subject, principal_id, active)
				VALUES (?, ?, ?, 1)
			`, issuer, subject, principalID); err != nil {
				return classifyDBError("insert principal alias", err)
			}
		case err != nil:
			return classifyDBError("lookup principal alias", err)
		case existingPrincipal != principalID:
			return fmt.Errorf("%w: alias (%q, %q) is already bound to %s", ErrImmutableBinding, issuer, subject, existingPrincipal)
		default:
			if _, err := conn.ExecContext(ctx, `
				UPDATE principal_aliases
				SET active = 1
				WHERE issuer = ? AND subject = ?
			`, issuer, subject); err != nil {
				return classifyDBError("activate principal alias", err)
			}
		}
		return nil
	})
}

// withImmediateTx runs fn inside an explicit BEGIN IMMEDIATE transaction on a dedicated connection.
func withImmediateTx(ctx context.Context, sqlDB *sql.DB, fn func(conn *sql.Conn) error) error {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire database connection: %w", err)
	}
	defer func() { _ = conn.Close() }()
	return retryOnBusy(ctx, func() error {
		return execImmediateTx(ctx, conn, func() error { return fn(conn) })
	})
}

// execImmediateTx wraps fn in BEGIN IMMEDIATE / COMMIT on conn. On failure it rolls back with a
// background context (so cancellation never strands an open transaction) and discards the
// connection from the pool if the rollback itself fails.
func execImmediateTx(ctx context.Context, conn *sql.Conn, fn func() error) (err error) {
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("begin immediate transaction: %w", err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		if _, rbErr := conn.ExecContext(context.Background(), "ROLLBACK"); rbErr != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			err = errors.Join(err, fmt.Errorf("rollback immediate transaction: %w", rbErr))
		}
	}()
	if err := fn(); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("commit immediate transaction: %w", err)
	}
	committed = true
	return nil
}

// ResolveAlias resolves an active external IdP (issuer, subject) tuple to its canonical principal_id.
func (s *Store) ResolveAlias(ctx context.Context, issuer, subject string) (string, error) {
	issuer = strings.TrimSpace(issuer)
	subject = strings.TrimSpace(subject)
	if issuer == "" || subject == "" {
		return "", fmt.Errorf("%w: issuer and subject are required", ErrInvalidInput)
	}

	var principalID string
	err := s.db.QueryRowContext(ctx, `
		SELECT principal_id
		FROM principal_aliases
		WHERE issuer = ? AND subject = ? AND active = 1
	`, issuer, subject).Scan(&principalID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: active alias (%q, %q)", ErrNotFound, issuer, subject)
	}
	if err != nil {
		return "", classifyDBError("resolve alias", err)
	}
	return principalID, nil
}

// CreateBench inserts a new bench permanently binding sandbox_id to owner_principal.
func (s *Store) CreateBench(ctx context.Context, b Bench) error {
	b.SandboxID = strings.TrimSpace(b.SandboxID)
	b.WorkspaceName = strings.TrimSpace(b.WorkspaceName)
	b.Phase = strings.TrimSpace(b.Phase)
	b.Track = strings.TrimSpace(b.Track)

	b.MemoryBankID = strings.TrimSpace(b.MemoryBankID)

	if !IsValidSandboxID(b.SandboxID) {
		return fmt.Errorf("%w: sandbox_id %q must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$", ErrInvalidInput, b.SandboxID)
	}
	if len(b.MemoryBankID) > 128 {
		return fmt.Errorf("%w: memory_bank_id must be at most 128 characters", ErrInvalidInput)
	}
	if !IsValidPrincipalID(b.OwnerPrincipal) {
		return fmt.Errorf("%w: %q", ErrInvalidPrincipal, b.OwnerPrincipal)
	}
	if b.Track != "operator" && b.Track != "guest" {
		return fmt.Errorf("%w: track must be \"operator\" or \"guest\"", ErrInvalidInput)
	}
	if b.WorkspaceName == "" || len(b.WorkspaceName) > 19 {
		return fmt.Errorf("%w: workspace_name must be 1..19 characters", ErrInvalidInput)
	}
	if b.Port < 0 || b.Port > 65535 {
		return fmt.Errorf("%w: port %d out of range 0..65535", ErrInvalidInput, b.Port)
	}
	if b.Phase == "" || len(b.Phase) > 64 {
		return fmt.Errorf("%w: phase must be 1..64 characters", ErrInvalidInput)
	}

	updatedAt := b.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = s.now()
	}

	var memoryBankID any
	if b.MemoryBankID != "" {
		memoryBankID = b.MemoryBankID
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO benches (
			sandbox_id, owner_principal, track, workspace_name, port,
			phase, image_digest, memory_attached, memory_bank_id, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		b.SandboxID,
		b.OwnerPrincipal,
		b.Track,
		b.WorkspaceName,
		b.Port,
		b.Phase,
		b.ImageDigest,
		boolToInt(b.MemoryAttached),
		memoryBankID,
		formatUTCTime(updatedAt),
	)
	if err != nil {
		return classifyDBError("create bench", err)
	}
	return nil
}

// GetBench fetches a bench by sandbox_id.
func (s *Store) GetBench(ctx context.Context, sandboxID string) (Bench, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return Bench{}, fmt.Errorf("%w: sandbox_id is required", ErrInvalidInput)
	}

	var (
		b              Bench
		memoryAttached int
		memoryBankID   sql.NullString
		updatedAt      string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT sandbox_id, owner_principal, track, workspace_name, port,
		       phase, image_digest, memory_attached, memory_bank_id, updated_at
		FROM benches
		WHERE sandbox_id = ?
	`, sandboxID).Scan(
		&b.SandboxID, &b.OwnerPrincipal, &b.Track, &b.WorkspaceName, &b.Port,
		&b.Phase, &b.ImageDigest, &memoryAttached, &memoryBankID, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Bench{}, fmt.Errorf("%w: bench %q", ErrNotFound, sandboxID)
	}
	if err != nil {
		return Bench{}, classifyDBError("get bench", err)
	}
	b.MemoryAttached = memoryAttached != 0
	if memoryBankID.Valid {
		b.MemoryBankID = memoryBankID.String
	}
	parsed, err := parseUTCTime(updatedAt)
	if err != nil {
		return Bench{}, fmt.Errorf("parse bench updated_at: %w", err)
	}
	b.UpdatedAt = parsed
	return b, nil
}

// RecordVolumeReceipt persists a persistent-volume ownership receipt for a bench.
func (s *Store) RecordVolumeReceipt(ctx context.Context, r VolumeReceipt) error {
	r.SandboxID = strings.TrimSpace(r.SandboxID)
	r.VolumeName = strings.TrimSpace(r.VolumeName)
	r.FSUUID = strings.TrimSpace(r.FSUUID)
	r.ImagePath = strings.TrimSpace(r.ImagePath)
	r.MountTarget = strings.TrimSpace(r.MountTarget)

	if r.SandboxID == "" || r.VolumeName == "" || r.FSUUID == "" || r.ImagePath == "" || r.MountTarget == "" {
		return fmt.Errorf("%w: sandbox_id, volume_name, fs_uuid, image_path, and mount_target are required", ErrInvalidInput)
	}
	if !IsValidPrincipalID(r.OwnerPrincipal) {
		return fmt.Errorf("%w: %q", ErrInvalidPrincipal, r.OwnerPrincipal)
	}
	if r.SizeBytes == 0 {
		r.SizeBytes = DefaultVolumeSizeBytes
	}
	if r.InodeLimit == 0 {
		r.InodeLimit = DefaultVolumeInodeLimit
	}
	if r.SizeBytes < 0 || r.InodeLimit < 0 {
		return fmt.Errorf("%w: size_bytes and inode_limit must be positive", ErrInvalidInput)
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO volume_receipts (
			sandbox_id, volume_name, fs_uuid, image_path, mount_target,
			size_bytes, inode_limit, owner_principal
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`,
		r.SandboxID,
		r.VolumeName,
		r.FSUUID,
		r.ImagePath,
		r.MountTarget,
		r.SizeBytes,
		r.InodeLimit,
		r.OwnerPrincipal,
	)
	if err != nil {
		return classifyDBError("record volume receipt", err)
	}
	return nil
}

// GetVolumeReceipt fetches the volume receipt for a bench.
func (s *Store) GetVolumeReceipt(ctx context.Context, sandboxID string) (VolumeReceipt, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return VolumeReceipt{}, fmt.Errorf("%w: sandbox_id is required", ErrInvalidInput)
	}

	var r VolumeReceipt
	err := s.db.QueryRowContext(ctx, `
		SELECT sandbox_id, volume_name, fs_uuid, image_path, mount_target,
		       size_bytes, inode_limit, owner_principal
		FROM volume_receipts
		WHERE sandbox_id = ?
	`, sandboxID).Scan(
		&r.SandboxID, &r.VolumeName, &r.FSUUID, &r.ImagePath, &r.MountTarget,
		&r.SizeBytes, &r.InodeLimit, &r.OwnerPrincipal,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return VolumeReceipt{}, fmt.Errorf("%w: volume receipt %q", ErrNotFound, sandboxID)
	}
	if err != nil {
		return VolumeReceipt{}, classifyDBError("get volume receipt", err)
	}
	return r, nil
}

// RecordBackupSnapshot records a crash-consistent backup snapshot for a bench.
func (s *Store) RecordBackupSnapshot(ctx context.Context, snap BackupSnapshot) error {
	snap.SnapshotID = strings.TrimSpace(snap.SnapshotID)
	snap.SandboxID = strings.TrimSpace(snap.SandboxID)
	snap.Method = strings.TrimSpace(snap.Method)
	snap.Checksum = strings.TrimSpace(snap.Checksum)
	snap.Status = strings.TrimSpace(snap.Status)

	if snap.SnapshotID == "" || snap.SandboxID == "" || snap.Checksum == "" || snap.Status == "" {
		return fmt.Errorf("%w: snapshot_id, sandbox_id, checksum, and status are required", ErrInvalidInput)
	}
	switch snap.Method {
	case "xfs-reflink", "restic", "borg":
	default:
		return fmt.Errorf("%w: backup method %q must be xfs-reflink, restic, or borg", ErrInvalidInput, snap.Method)
	}
	if snap.SizeBytes < 0 {
		return fmt.Errorf("%w: size_bytes must be non-negative", ErrInvalidInput)
	}

	createdAt := snap.CreatedAt
	if createdAt.IsZero() {
		createdAt = s.now()
	}

	var verifiedAt any
	if snap.VerifiedAt != nil && !snap.VerifiedAt.IsZero() {
		verifiedAt = formatUTCTime(*snap.VerifiedAt)
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO backup_snapshots (
			snapshot_id, sandbox_id, method, created_at, verified_at,
			size_bytes, checksum, status
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`,
		snap.SnapshotID,
		snap.SandboxID,
		snap.Method,
		formatUTCTime(createdAt),
		verifiedAt,
		snap.SizeBytes,
		snap.Checksum,
		snap.Status,
	)
	if err != nil {
		return classifyDBError("record backup snapshot", err)
	}
	return nil
}

// ListBackupSnapshots returns backup snapshots for a bench ordered by created_at ascending.
func (s *Store) ListBackupSnapshots(ctx context.Context, sandboxID string) ([]BackupSnapshot, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return nil, fmt.Errorf("%w: sandbox_id is required", ErrInvalidInput)
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT snapshot_id, sandbox_id, method, created_at, verified_at,
		       size_bytes, checksum, status
		FROM backup_snapshots
		WHERE sandbox_id = ?
		ORDER BY created_at ASC, snapshot_id ASC
	`, sandboxID)
	if err != nil {
		return nil, classifyDBError("list backup snapshots", err)
	}
	defer func() { _ = rows.Close() }()

	var out []BackupSnapshot
	for rows.Next() {
		var (
			snap       BackupSnapshot
			createdAt  string
			verifiedAt sql.NullString
		)
		if err := rows.Scan(
			&snap.SnapshotID, &snap.SandboxID, &snap.Method, &createdAt, &verifiedAt,
			&snap.SizeBytes, &snap.Checksum, &snap.Status,
		); err != nil {
			return nil, fmt.Errorf("scan backup snapshot: %w", err)
		}
		parsedCreated, err := parseUTCTime(createdAt)
		if err != nil {
			return nil, fmt.Errorf("parse backup created_at: %w", err)
		}
		snap.CreatedAt = parsedCreated
		if verifiedAt.Valid {
			parsedVerified, err := parseUTCTime(verifiedAt.String)
			if err != nil {
				return nil, fmt.Errorf("parse backup verified_at: %w", err)
			}
			snap.VerifiedAt = &parsedVerified
		}
		out = append(out, snap)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate backup snapshots: %w", err)
	}
	return out, nil
}

// AddRevocation persists a revocation cutoff so proxy restarts preserve active revocation TTLs.
func (s *Store) AddRevocation(ctx context.Context, rev Revocation) error {
	rev.ID = strings.TrimSpace(rev.ID)
	rev.SandboxID = strings.TrimSpace(rev.SandboxID)
	rev.Reason = strings.TrimSpace(rev.Reason)

	if rev.ID == "" || len(rev.ID) > 128 {
		return fmt.Errorf("%w: revocation id must be 1..128 characters", ErrInvalidInput)
	}
	if !IsValidPrincipalID(rev.Sub) {
		return fmt.Errorf("%w: %q", ErrInvalidPrincipal, rev.Sub)
	}
	if rev.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: expires_at is required", ErrInvalidInput)
	}
	if rev.Reason == "" || len(rev.Reason) > 512 {
		return fmt.Errorf("%w: reason must be 1..512 characters", ErrInvalidInput)
	}

	var sandboxID any
	if rev.SandboxID != "" {
		sandboxID = rev.SandboxID
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO revocations (id, sub, sandbox_id, expires_at, reason)
		VALUES (?, ?, ?, ?, ?)
	`, rev.ID, rev.Sub, sandboxID, formatUTCTime(rev.ExpiresAt), rev.Reason)
	if err != nil {
		return classifyDBError("add revocation", err)
	}
	return nil
}

// ListActiveRevocations returns revocations whose expires_at is strictly after now (UTC).
func (s *Store) ListActiveRevocations(ctx context.Context, now time.Time) ([]Revocation, error) {
	if now.IsZero() {
		now = s.now()
	}
	return listActiveRevocations(ctx, s.db, now.UTC())
}

// PruneExpiredRevocations deletes revocations that expired before now and returns the count removed.
func (s *Store) PruneExpiredRevocations(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = s.now()
	}
	return pruneExpiredRevocations(ctx, s.db, now.UTC())
}

// activeRevocationsQuery filters expired rows in SQL with a direct comparison against the
// 19-character UTC second prefix of now ("2006-01-02T15:04:05"), so SQLite can use
// idx_revocations_expires_at. Canonical expires_at values sort lexically, making the SQL filter
// the inclusive same-second superset; listActiveRevocations applies the exact sub-second
// "expires_at > now" cutoff and parseUTCTime fails closed on malformed timestamps.
const activeRevocationsQuery = `
	SELECT id, sub, sandbox_id, expires_at, reason
	FROM revocations
	WHERE expires_at >= ?
	ORDER BY expires_at ASC, id ASC
`

const revocationSecondPrefixLayout = "2006-01-02T15:04:05"

func revocationSecondPrefix(nowUTC time.Time) string {
	return nowUTC.UTC().Truncate(time.Second).Format(revocationSecondPrefixLayout)
}

func listActiveRevocations(ctx context.Context, sqlDB *sql.DB, nowUTC time.Time) ([]Revocation, error) {
	rows, err := sqlDB.QueryContext(ctx, activeRevocationsQuery, revocationSecondPrefix(nowUTC))
	if err != nil {
		return nil, classifyDBError("list active revocations", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Revocation
	for rows.Next() {
		var (
			rev       Revocation
			sub       sql.NullString
			sandboxID sql.NullString
			expiresAt string
		)
		if err := rows.Scan(&rev.ID, &sub, &sandboxID, &expiresAt, &rev.Reason); err != nil {
			return nil, fmt.Errorf("scan revocation: %w", err)
		}
		parsedExp, err := parseUTCTime(expiresAt)
		if err != nil {
			return nil, fmt.Errorf("parse revocation expires_at: %w", err)
		}
		if !parsedExp.After(nowUTC) {
			continue
		}
		rev.ExpiresAt = parsedExp
		if sub.Valid {
			rev.Sub = sub.String
		}
		if sandboxID.Valid {
			rev.SandboxID = sandboxID.String
		}
		out = append(out, rev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate revocations: %w", err)
	}
	return out, nil
}

// pruneExpiredRevocations only deletes rows whose expiry is strictly before now's whole second
// (a lexical comparison against the 19-character UTC second prefix), so a row is never pruned
// while it could still be active at sub-second precision.
func pruneExpiredRevocations(ctx context.Context, sqlDB *sql.DB, nowUTC time.Time) (int64, error) {
	res, err := sqlDB.ExecContext(ctx, `
		DELETE FROM revocations
		WHERE expires_at < ?
	`, revocationSecondPrefix(nowUTC))
	if err != nil {
		return 0, classifyDBError("prune expired revocations", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("read pruned revocation count: %w", err)
	}
	return n, nil
}

// RouterKey describes a durable non-secret router API key row in control.db.
// Plaintext keys are never persisted; only SHA-256 digests are stored in key_sha256.
type RouterKey struct {
	KeyID          string
	OwnerPrincipal string
	Prefix         string
	KeySHA256      string
	AllowedModels  []string
	CreatedAt      time.Time
	RevokedAt      *time.Time
}

// MemoryDraft describes a durable personal memory profile note row in control.db.
type MemoryDraft struct {
	OwnerPrincipal string
	Content        string
	UpdatedAt      time.Time
}

// CreateRouterKey durably inserts a hashed router API key for owner_principal.
func (s *Store) CreateRouterKey(ctx context.Context, rk RouterKey) (RouterKey, error) {
	keyID := strings.TrimSpace(rk.KeyID)
	if keyID == "" || len(keyID) > 128 || keyID != rk.KeyID {
		return RouterKey{}, fmt.Errorf("%w: key_id must be 1..128 trimmed characters", ErrInvalidInput)
	}
	if !IsValidPrincipalID(rk.OwnerPrincipal) {
		return RouterKey{}, ErrInvalidPrincipal
	}
	if !reRouterKeyPrefix.MatchString(rk.Prefix) {
		return RouterKey{}, fmt.Errorf("%w: prefix must match ^[A-Za-z0-9_-]{4,32}$", ErrInvalidInput)
	}
	if !reLowerHex64.MatchString(rk.KeySHA256) {
		return RouterKey{}, fmt.Errorf("%w: key_sha256 must be 64 lowercase hex characters", ErrInvalidInput)
	}
	if len(rk.AllowedModels) == 0 {
		return RouterKey{}, fmt.Errorf("%w: allowed_models must contain at least 1 model", ErrInvalidInput)
	}
	models := make([]string, len(rk.AllowedModels))
	copy(models, rk.AllowedModels)
	modelsJSON, err := json.Marshal(models)
	if err != nil {
		return RouterKey{}, fmt.Errorf("%w: marshal allowed_models: %v", ErrInvalidInput, err)
	}

	createdAt := rk.CreatedAt
	if createdAt.IsZero() {
		createdAt = s.now()
	}
	createdAt = createdAt.UTC()

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO router_keys (key_id, owner_principal, prefix, key_sha256, allowed_models_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, keyID, rk.OwnerPrincipal, rk.Prefix, rk.KeySHA256, string(modelsJSON), formatUTCTime(createdAt))
	if err != nil {
		var sqlErr *sqlite.Error
		if errors.As(err, &sqlErr) && sqlErr.Code() == 787 { // SQLITE_CONSTRAINT_FOREIGNKEY
			return RouterKey{}, fmt.Errorf("create router key: %w: unknown owner principal", ErrNotFound)
		}
		return RouterKey{}, classifyDBError("create router key", err)
	}

	return RouterKey{
		KeyID:          keyID,
		OwnerPrincipal: rk.OwnerPrincipal,
		Prefix:         rk.Prefix,
		KeySHA256:      rk.KeySHA256,
		AllowedModels:  models,
		CreatedAt:      createdAt,
	}, nil
}

// UpdateRouterKeyModels durably updates allowed_models_json for an active router key
// owned by ownerPrincipal, failing closed with ErrNotFound on missing/unowned keys
// and ErrConflict on revoked keys.
func (s *Store) UpdateRouterKeyModels(ctx context.Context, ownerPrincipal, keyID string, allowedModels []string) (RouterKey, error) {
	if !IsValidPrincipalID(ownerPrincipal) {
		return RouterKey{}, ErrInvalidPrincipal
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" || len(keyID) > 128 {
		return RouterKey{}, fmt.Errorf("%w: invalid key_id", ErrInvalidInput)
	}
	if len(allowedModels) == 0 {
		return RouterKey{}, fmt.Errorf("%w: allowed_models must contain at least 1 model", ErrInvalidInput)
	}
	models := make([]string, len(allowedModels))
	copy(models, allowedModels)
	modelsJSON, err := json.Marshal(models)
	if err != nil {
		return RouterKey{}, fmt.Errorf("%w: marshal allowed_models: %v", ErrInvalidInput, err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RouterKey{}, classifyDBError("begin update router key tx", err)
	}
	defer func() { _ = tx.Rollback() }()

	rk, err := scanRouterKeyRow(tx.QueryRowContext(ctx, `
		SELECT key_id, owner_principal, prefix, key_sha256, allowed_models_json, created_at, revoked_at
		FROM router_keys
		WHERE key_id = ? AND owner_principal = ?
	`, keyID, ownerPrincipal))
	if errors.Is(err, sql.ErrNoRows) {
		return RouterKey{}, ErrNotFound
	}
	if err != nil {
		return RouterKey{}, classifyDBError("lookup router key", err)
	}
	if rk.RevokedAt != nil {
		return RouterKey{}, fmt.Errorf("%w: cannot update a revoked router key", ErrConflict)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE router_keys
		SET allowed_models_json = ?
		WHERE key_id = ? AND owner_principal = ? AND revoked_at IS NULL
	`, string(modelsJSON), keyID, ownerPrincipal)
	if err != nil {
		return RouterKey{}, classifyDBError("update router key models", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return RouterKey{}, fmt.Errorf("read updated router key rows: %w", err)
	}
	if affected != 1 {
		return RouterKey{}, fmt.Errorf("%w: router key state changed concurrently", ErrConflict)
	}
	if err := tx.Commit(); err != nil {
		return RouterKey{}, classifyDBError("commit update router key tx", err)
	}

	rk.AllowedModels = models
	return rk, nil
}

// RevokeRouterKey durably marks a router key owned by ownerPrincipal as revoked,
// failing closed with ErrNotFound when the key does not exist or belongs to another principal.
func (s *Store) RevokeRouterKey(ctx context.Context, ownerPrincipal, keyID string) (RouterKey, error) {
	if !IsValidPrincipalID(ownerPrincipal) {
		return RouterKey{}, ErrInvalidPrincipal
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" || len(keyID) > 128 {
		return RouterKey{}, fmt.Errorf("%w: invalid key_id", ErrInvalidInput)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RouterKey{}, classifyDBError("begin revoke router key tx", err)
	}
	defer func() { _ = tx.Rollback() }()

	rk, err := scanRouterKeyRow(tx.QueryRowContext(ctx, `
		SELECT key_id, owner_principal, prefix, key_sha256, allowed_models_json, created_at, revoked_at
		FROM router_keys
		WHERE key_id = ? AND owner_principal = ?
	`, keyID, ownerPrincipal))
	if errors.Is(err, sql.ErrNoRows) {
		return RouterKey{}, ErrNotFound
	}
	if err != nil {
		return RouterKey{}, classifyDBError("lookup router key", err)
	}
	if rk.RevokedAt == nil {
		now := s.now().UTC()
		res, err := tx.ExecContext(ctx, `
			UPDATE router_keys
			SET revoked_at = ?
			WHERE key_id = ? AND owner_principal = ? AND revoked_at IS NULL
		`, formatUTCTime(now), keyID, ownerPrincipal)
		if err != nil {
			return RouterKey{}, classifyDBError("revoke router key", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return RouterKey{}, fmt.Errorf("read revoked router key rows: %w", err)
		}
		if affected == 1 {
			rk.RevokedAt = &now
		}
	}
	if err := tx.Commit(); err != nil {
		return RouterKey{}, classifyDBError("commit revoke router key tx", err)
	}
	return rk, nil
}

func scanRouterKeyRow(row *sql.Row) (RouterKey, error) {
	var (
		rk         RouterKey
		modelsJSON string
		createdStr string
		revokedStr sql.NullString
	)
	if err := row.Scan(
		&rk.KeyID,
		&rk.OwnerPrincipal,
		&rk.Prefix,
		&rk.KeySHA256,
		&modelsJSON,
		&createdStr,
		&revokedStr,
	); err != nil {
		return RouterKey{}, err
	}
	if err := json.Unmarshal([]byte(modelsJSON), &rk.AllowedModels); err != nil {
		return RouterKey{}, fmt.Errorf("decode router key allowed_models_json: %w", err)
	}
	if rk.AllowedModels == nil {
		rk.AllowedModels = []string{}
	}
	createdAt, err := parseUTCTime(createdStr)
	if err != nil {
		return RouterKey{}, fmt.Errorf("parse router key created_at: %w", err)
	}
	rk.CreatedAt = createdAt
	if revokedStr.Valid {
		revAt, err := parseUTCTime(revokedStr.String)
		if err != nil {
			return RouterKey{}, fmt.Errorf("parse router key revoked_at: %w", err)
		}
		rk.RevokedAt = &revAt
	}
	return rk, nil
}

// GetMemoryDraft returns the durable personal memory draft for ownerPrincipal if present.
func (s *Store) GetMemoryDraft(ctx context.Context, ownerPrincipal string) (MemoryDraft, bool, error) {
	if !IsValidPrincipalID(ownerPrincipal) {
		return MemoryDraft{}, false, ErrInvalidPrincipal
	}
	var (
		draft      MemoryDraft
		updatedStr string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT owner_principal, content, updated_at
		FROM memory_drafts
		WHERE owner_principal = ?
	`, ownerPrincipal).Scan(&draft.OwnerPrincipal, &draft.Content, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return MemoryDraft{}, false, nil
	}
	if err != nil {
		return MemoryDraft{}, false, classifyDBError("get memory draft", err)
	}
	updatedAt, err := parseUTCTime(updatedStr)
	if err != nil {
		return MemoryDraft{}, false, fmt.Errorf("parse memory draft updated_at: %w", err)
	}
	draft.UpdatedAt = updatedAt
	return draft, true, nil
}

// UpsertMemoryDraft durably writes ownerPrincipal's personal memory draft in control.db.
func (s *Store) UpsertMemoryDraft(ctx context.Context, ownerPrincipal, content string) (MemoryDraft, error) {
	if !IsValidPrincipalID(ownerPrincipal) {
		return MemoryDraft{}, ErrInvalidPrincipal
	}
	if len(content) > 262144 || !utf8.ValidString(content) || strings.IndexByte(content, 0) >= 0 {
		return MemoryDraft{}, fmt.Errorf("%w: invalid memory draft content", ErrInvalidInput)
	}
	now := s.now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO memory_drafts (owner_principal, content, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(owner_principal) DO UPDATE SET
			content = excluded.content,
			updated_at = excluded.updated_at
	`, ownerPrincipal, content, formatUTCTime(now))
	if err != nil {
		var sqlErr *sqlite.Error
		if errors.As(err, &sqlErr) && sqlErr.Code() == 787 { // SQLITE_CONSTRAINT_FOREIGNKEY
			return MemoryDraft{}, fmt.Errorf("upsert memory draft: %w: unknown owner principal", ErrNotFound)
		}
		return MemoryDraft{}, classifyDBError("upsert memory draft", err)
	}
	return MemoryDraft{
		OwnerPrincipal: ownerPrincipal,
		Content:        content,
		UpdatedAt:      now,
	}, nil
}

// AppendAuditEvent scrubs secrets from event fields and details and appends an immutable UTC RFC3339 audit record.
func (s *Store) AppendAuditEvent(ctx context.Context, evt AuditEvent) (int64, error) {
	actor := scrubSecretString(strings.TrimSpace(evt.Actor))
	action := scrubSecretString(strings.TrimSpace(evt.Action))
	sandboxIDStr := strings.TrimSpace(evt.SandboxID)
	outcome := scrubSecretString(strings.TrimSpace(evt.Outcome))

	if actor == "" || len(actor) > 128 {
		return 0, fmt.Errorf("%w: actor must be 1..128 characters", ErrInvalidInput)
	}
	if action == "" || len(action) > 128 {
		return 0, fmt.Errorf("%w: action must be 1..128 characters", ErrInvalidInput)
	}
	if outcome == "" || len(outcome) > 64 {
		return 0, fmt.Errorf("%w: outcome must be 1..64 characters", ErrInvalidInput)
	}

	at := evt.At
	if at.IsZero() {
		at = s.now()
	}

	detailJSON, err := scrubAndMarshalDetail(evt.Detail, evt.DetailJSON)
	if err != nil {
		return 0, err
	}

	var sandboxID any
	if sandboxIDStr != "" {
		sandboxID = sandboxIDStr
	}

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_events (at, actor, action, sandbox_id, outcome, detail_json)
		VALUES (?, ?, ?, ?, ?, ?)
	`, formatUTCTime(at), actor, action, sandboxID, outcome, detailJSON)
	if err != nil {
		return 0, classifyDBError("append audit event", err)
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read audit event seq: %w", err)
	}
	return seq, nil
}

// ListAuditEvents returns audit events ordered by seq ascending. If limit > 0, at most limit rows are returned.
func (s *Store) ListAuditEvents(ctx context.Context, limit int) ([]AuditEvent, error) {
	query := `
		SELECT seq, at, actor, action, sandbox_id, outcome, detail_json
		FROM audit_events
		ORDER BY seq ASC
	`
	var args []any
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, classifyDBError("list audit events", err)
	}
	defer func() { _ = rows.Close() }()

	var out []AuditEvent
	for rows.Next() {
		var (
			evt       AuditEvent
			atStr     string
			sandboxID sql.NullString
		)
		if err := rows.Scan(
			&evt.Seq, &atStr, &evt.Actor, &evt.Action, &sandboxID, &evt.Outcome, &evt.DetailJSON,
		); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		parsedAt, err := parseUTCTime(atStr)
		if err != nil {
			return nil, fmt.Errorf("parse audit event at: %w", err)
		}
		evt.At = parsedAt
		if sandboxID.Valid {
			evt.SandboxID = sandboxID.String
		}
		detail, err := decodeStrictJSONObject(evt.DetailJSON)
		if err != nil {
			return nil, fmt.Errorf("decode audit event %d detail_json: %w", evt.Seq, err)
		}
		evt.Detail = detail
		out = append(out, evt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}
	return out, nil
}

// SyncOwnersMirror atomically writes owners.json from the current benches table.
func (s *Store) SyncOwnersMirror(ctx context.Context, mirrorPath string) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT sandbox_id, owner_principal
		FROM benches
		ORDER BY sandbox_id ASC
	`)
	if err != nil {
		return classifyDBError("query benches for owners mirror", err)
	}
	defer func() { _ = rows.Close() }()

	owners := make(map[string]string)
	for rows.Next() {
		var sandboxID, ownerPrincipal string
		if err := rows.Scan(&sandboxID, &ownerPrincipal); err != nil {
			return fmt.Errorf("scan bench owner: %w", err)
		}
		owners[sandboxID] = ownerPrincipal
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate bench owners: %w", err)
	}
	return WriteOwnersMirror(mirrorPath, owners)
}

// WriteOwnersMirror atomically writes an owners.json mirror with schema "anvil-bench-owners/v1"
// and strict 0600 permissions, refusing symlinked directories or targets. The write is serialized
// with UpdateOwnersMirror through the same in-process mutex and cross-process flock.
func WriteOwnersMirror(mirrorPath string, owners map[string]string) error {
	normalizedOwners, err := normalizeOwners(owners)
	if err != nil {
		return err
	}
	return withLockedOwnersMirror(mirrorPath, func(absPath string) error {
		return writeOwnersMirrorFile(absPath, normalizedOwners)
	})
}

// UpdateOwnersMirror performs a locked read-modify-write of owners.json. It holds an in-process
// mutex plus an exclusive cross-process flock on "<dir>/.<name>.lock" (0600), re-reads the on-disk
// mirror inside the lock (a missing file starts empty), applies fn to the owners map in place, and
// atomically writes the result via temp file + fsync + rename. If fn returns an error, nothing is written.
func UpdateOwnersMirror(mirrorPath string, fn func(owners map[string]string) error) error {
	if fn == nil {
		return fmt.Errorf("%w: owners mirror update function is required", ErrInvalidInput)
	}
	return withLockedOwnersMirror(mirrorPath, func(absPath string) error {
		owners := make(map[string]string)
		mirror, err := ReadOwnersMirror(absPath)
		switch {
		case err == nil:
			owners = mirror.Owners
		case !errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("read owners mirror under lock: %w", err)
		}

		if err := fn(owners); err != nil {
			return err
		}
		normalizedOwners, err := normalizeOwners(owners)
		if err != nil {
			return err
		}
		return writeOwnersMirrorFile(absPath, normalizedOwners)
	})
}

// withLockedOwnersMirror validates the mirror path fail-closed, ensures a 0700 non-symlink parent
// directory, and runs fn while holding the in-process mutex and cross-process flock.
func withLockedOwnersMirror(mirrorPath string, fn func(absPath string) error) error {
	absPath, err := validateFilePath(mirrorPath)
	if err != nil {
		return err
	}
	dir := filepath.Dir(absPath)
	if err := rejectSymlinkTargetAndDir(absPath, dir); err != nil {
		return err
	}
	if err := ensureSecureDir(dir); err != nil {
		return err
	}

	unlock, err := lockOwnersMirror(absPath)
	if err != nil {
		return err
	}
	defer unlock()
	return fn(absPath)
}

var ownersMirrorMutexes sync.Map // absolute mirror path -> *sync.Mutex

func ownersMirrorLockPath(absPath string) string {
	return filepath.Join(filepath.Dir(absPath), "."+filepath.Base(absPath)+".lock")
}

// lockOwnersMirror acquires the in-process mutex and then an exclusive flock on the sidecar lock file.
func lockOwnersMirror(absPath string) (func(), error) {
	muAny, _ := ownersMirrorMutexes.LoadOrStore(absPath, new(sync.Mutex))
	mu := muAny.(*sync.Mutex)
	mu.Lock()

	lockPath := ownersMirrorLockPath(absPath)
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		mu.Unlock()
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: owners mirror lock %q", ErrSymlinkPath, lockPath)
		}
		return nil, fmt.Errorf("open owners mirror lock %q: %w", lockPath, err)
	}
	fail := func(err error) (func(), error) {
		_ = f.Close()
		mu.Unlock()
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return fail(fmt.Errorf("stat owners mirror lock %q: %w", lockPath, err))
	}
	if !info.Mode().IsRegular() {
		return fail(fmt.Errorf("%w: owners mirror lock %q is not a regular file", ErrInvalidPath, lockPath))
	}
	if info.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			return fail(fmt.Errorf("chmod owners mirror lock %q to 0600: %w", lockPath, err))
		}
	}

	fd := int(f.Fd())
	for {
		err = syscall.Flock(fd, syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return fail(fmt.Errorf("flock owners mirror lock %q: %w", lockPath, err))
	}

	return func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = f.Close()
		mu.Unlock()
	}, nil
}

func normalizeOwners(owners map[string]string) (map[string]string, error) {
	normalizedOwners := make(map[string]string, len(owners))
	for sandboxID, principalID := range owners {
		if !IsValidSandboxID(sandboxID) {
			return nil, fmt.Errorf("%w: owners mirror sandbox_id %q must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$", ErrInvalidInput, sandboxID)
		}
		if !IsValidPrincipalID(principalID) {
			return nil, fmt.Errorf("%w: owners mirror principal for %q: %q", ErrInvalidPrincipal, sandboxID, principalID)
		}
		normalizedOwners[sandboxID] = principalID
	}
	return normalizedOwners, nil
}

// writeOwnersMirrorFile writes owners.json atomically. Callers must hold lockOwnersMirror.
func writeOwnersMirrorFile(absPath string, normalizedOwners map[string]string) error {
	dir := filepath.Dir(absPath)

	payload := OwnersMirror{
		Schema: OwnersMirrorSchema,
		Owners: normalizedOwners,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal owners mirror: %w", err)
	}
	raw = append(raw, '\n')

	tmpFile, err := os.CreateTemp(dir, ".owners.json.tmp-*")
	if err != nil {
		return fmt.Errorf("create temp owners mirror: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp owners mirror: %w", err)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp owners mirror: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp owners mirror: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp owners mirror: %w", err)
	}

	// Re-check right before rename so we never overwrite a symlink.
	if err := rejectTargetSymlinkOrDir(absPath); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, absPath); err != nil {
		return fmt.Errorf("rename owners mirror into place: %w", err)
	}
	cleanup = false

	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync owners mirror directory: %w", err)
	}
	return nil
}

// ReadOwnersMirror reads and strictly validates an owners.json mirror, rejecting symlinks.
func ReadOwnersMirror(mirrorPath string) (OwnersMirror, error) {
	absPath, err := validateFilePath(mirrorPath)
	if err != nil {
		return OwnersMirror{}, err
	}
	dir := filepath.Dir(absPath)
	if err := rejectSymlinkTargetAndDir(absPath, dir); err != nil {
		return OwnersMirror{}, err
	}

	f, err := os.OpenFile(absPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return OwnersMirror{}, fmt.Errorf("open owners mirror: %w", err)
	}
	defer func() { _ = f.Close() }()

	statInfo, err := f.Stat()
	if err != nil {
		return OwnersMirror{}, fmt.Errorf("stat owners mirror: %w", err)
	}
	if !statInfo.Mode().IsRegular() {
		return OwnersMirror{}, fmt.Errorf("%w: owners mirror %q is not a regular file", ErrInvalidPath, absPath)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxOwnersMirrorBytes+1))
	if err != nil {
		return OwnersMirror{}, fmt.Errorf("read owners mirror: %w", err)
	}
	if len(data) > maxOwnersMirrorBytes {
		return OwnersMirror{}, fmt.Errorf("%w: owners mirror exceeds %d bytes", ErrInvalidInput, maxOwnersMirrorBytes)
	}

	var mirror OwnersMirror
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&mirror); err != nil {
		return OwnersMirror{}, fmt.Errorf("%w: decode owners mirror: %v", ErrInvalidInput, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return OwnersMirror{}, fmt.Errorf("%w: trailing data in owners mirror", ErrInvalidInput)
	}
	if mirror.Schema != OwnersMirrorSchema {
		return OwnersMirror{}, fmt.Errorf("%w: unexpected owners mirror schema %q", ErrInvalidInput, mirror.Schema)
	}
	if mirror.Owners == nil {
		mirror.Owners = make(map[string]string)
	}
	if _, err := normalizeOwners(mirror.Owners); err != nil {
		return OwnersMirror{}, err
	}
	return mirror, nil
}

// IsValidSandboxID reports whether id matches ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$
// (1..48 characters with a leading alphanumeric, which rejects "." and "..").
func IsValidSandboxID(id string) bool {
	return reSandboxID.MatchString(id)
}

// IsValidPrincipalID reports whether id conforms to human:<64-lowercase-hex>.
func IsValidPrincipalID(id string) bool {
	if len(id) != 70 || !strings.HasPrefix(id, "human:") {
		return false
	}
	for i := 6; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// DetectMountType inspects Linux statfs magic numbers and /proc/self/mountinfo
// (longest mount-point prefix match) to determine the filesystem type backing path.
func DetectMountType(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("%w: empty mount detection path", ErrInvalidPath)
	}

	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve mount path %q: %w", path, err)
	}
	resolved = filepath.Clean(resolved)

	// Layer 1: statfs magic check catches NFS, CIFS/SMB, and 9p directly at the kernel level.
	var st syscall.Statfs_t
	if err := syscall.Statfs(resolved, &st); err != nil {
		return "", fmt.Errorf("statfs %q: %w", resolved, err)
	}
	if magicType, unsafe := unsafeStatfsMagicType(int64(st.Type)); unsafe {
		return magicType, nil
	}

	// Layer 2: /proc/self/mountinfo longest-prefix match distinguishes virtiofs and all mount types.
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return "", fmt.Errorf("open /proc/self/mountinfo: %w", err)
	}
	defer func() { _ = f.Close() }()

	fsType, found, err := findMountTypeInMountinfo(f, resolved)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("no mountinfo entry matched %q", resolved)
	}
	return fsType, nil
}

func unsafeStatfsMagicType(fsMagic int64) (string, bool) {
	switch fsMagic {
	case fsMagicNFS:
		return "nfs", true
	case fsMagicCIFS, fsMagicSMB:
		return "cifs", true
	case fsMagicSMB2:
		return "smb3", true
	case fsMagic9P:
		return "9p", true
	case fsMagicCeph:
		return "ceph", true
	case fsMagicLustre:
		return "lustre", true
	case fsMagicAFS:
		return "afs", true
	case fsMagicOCFS2:
		return "ocfs2", true
	case fsMagicGFS2:
		return "gfs2", true
	case fsMagicVBoxSF:
		return "vboxsf", true
	case fsMagicPrlFS:
		return "prl_fs", true
	default:
		return "", false
	}
}

func findMountTypeInMountinfo(r io.Reader, targetPath string) (string, bool, error) {
	targetPath = filepath.Clean(targetPath)
	scanner := bufio.NewScanner(r)
	// Allow long mount lines with extensive super options.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	bestLen := -1
	bestType := ""

	for scanner.Scan() {
		line := scanner.Text()
		sepIdx := strings.Index(line, " - ")
		if sepIdx < 0 {
			continue
		}
		leftFields := strings.Fields(line[:sepIdx])
		rightFields := strings.Fields(line[sepIdx+3:])
		if len(leftFields) < 5 || len(rightFields) < 1 {
			continue
		}

		mountPoint := filepath.Clean(unescapeMountinfoPath(leftFields[4]))
		fsType := rightFields[0]

		if !pathWithinMount(targetPath, mountPoint) {
			continue
		}
		// Use >= so that stacked overmounts on the same mountPoint select the topmost (latest) entry.
		if len(mountPoint) >= bestLen {
			bestLen = len(mountPoint)
			bestType = fsType
		}
	}
	if err := scanner.Err(); err != nil {
		return "", false, fmt.Errorf("scan mountinfo: %w", err)
	}
	if bestLen < 0 || bestType == "" {
		return "", false, nil
	}
	return bestType, true, nil
}

func pathWithinMount(target, mountPoint string) bool {
	if mountPoint == "/" {
		return strings.HasPrefix(target, "/")
	}
	return target == mountPoint || strings.HasPrefix(target, mountPoint+"/")
}

func unescapeMountinfoPath(raw string) string {
	if !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+3 < len(raw) {
			if val, err := strconv.ParseUint(raw[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(val))
				i += 3
				continue
			}
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

// IsUnsafeWALMountType reports whether fsType is known to corrupt or break SQLite WAL mode:
// network filesystems (NFS, CIFS/SMB, 9p), virtiofs, network/object-storage FUSE subtypes
// (sshfs, s3fs, gcsfuse, rclone, glusterfs, ceph-fuse), distributed or cluster filesystems
// (glusterfs, ceph, lustre, afs, ocfs2, gfs/gfs2), and hypervisor shared folders (vboxsf, prl_fs).
func IsUnsafeWALMountType(fsType string) bool {
	norm := strings.ToLower(strings.TrimSpace(fsType))
	if norm == "" {
		return true
	}
	if strings.HasPrefix(norm, "nfs") ||
		strings.HasPrefix(norm, "9p") ||
		strings.HasPrefix(norm, "cifs") ||
		strings.HasPrefix(norm, "smb") ||
		strings.Contains(norm, "virtiofs") {
		return true
	}
	if _, ok := unsafeExactMountTypes[norm]; ok {
		return true
	}
	if strings.HasPrefix(norm, "fuse.") || strings.HasPrefix(norm, "fuseblk.") {
		subtype := norm[strings.IndexByte(norm, '.')+1:]
		if _, ok := unsafeFUSESubtypes[subtype]; ok {
			return true
		}
	}
	return false
}

func validateWALMountType(fsType, targetPath string) error {
	trimmed := strings.TrimSpace(fsType)
	if trimmed == "" {
		return fmt.Errorf("%w: empty filesystem type detected for %q", ErrUnsafeWALMount, targetPath)
	}
	if IsUnsafeWALMountType(trimmed) {
		return fmt.Errorf(
			"%w: refusing writable SQLite WAL on %q filesystem at %q (move state directory to local ext4/xfs/btrfs storage)",
			ErrUnsafeWALMount,
			trimmed,
			targetPath,
		)
	}
	return nil
}

func validateFilePath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", fmt.Errorf("%w: path must not be empty", ErrInvalidPath)
	}
	if strings.ContainsRune(p, '\x00') {
		return "", fmt.Errorf("%w: path must not contain NUL bytes", ErrInvalidPath)
	}
	absPath, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("%w: resolve absolute path: %v", ErrInvalidPath, err)
	}
	base := filepath.Base(absPath)
	if base == string(filepath.Separator) {
		return "", fmt.Errorf("%w: path %q must name a file", ErrInvalidPath, p)
	}
	return absPath, nil
}

func rejectIfSymlink(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lstat %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q", ErrSymlinkPath, path)
	}
	return nil
}

func rejectTargetSymlinkOrDir(filePath string) error {
	info, err := os.Lstat(filePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lstat %q: %w", filePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: target file %q is a symlink", ErrSymlinkPath, filePath)
	}
	if info.IsDir() {
		return fmt.Errorf("%w: target path %q is a directory", ErrInvalidPath, filePath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: target path %q is not a regular file", ErrInvalidPath, filePath)
	}
	return nil
}

func rejectSymlinkTargetAndDir(filePath, dir string) error {
	// Check the target file itself (if its parent exists).
	if err := rejectTargetSymlinkOrDir(filePath); err != nil {
		return err
	}

	// Inspect dir and every existing ancestor component up to filesystem root
	// so nested symlinks (e.g. /state/link/nested/control.db) cannot slip past os.Lstat on the leaf.
	cur := filepath.Clean(dir)
	foundExisting := false
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			foundExisting = true
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: directory %q is a symlink", ErrSymlinkPath, cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("%w: %q is not a directory", ErrInvalidPath, cur)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("lstat %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if !foundExisting {
		return fmt.Errorf("%w: no existing ancestor for %q", ErrInvalidPath, dir)
	}
	return nil
}

func deepestExistingAncestor(dir string) (string, error) {
	cur := filepath.Clean(dir)
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("%w: ancestor %q is a symlink", ErrSymlinkPath, cur)
			}
			if !info.IsDir() {
				return "", fmt.Errorf("%w: ancestor %q is not a directory", ErrInvalidPath, cur)
			}
			return cur, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("lstat %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("%w: no existing ancestor for %q", ErrInvalidPath, dir)
		}
		cur = parent
	}
}

func ensureSecureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state directory %q: %w", dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("lstat state directory %q: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: state directory %q is a symlink", ErrSymlinkPath, dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: state directory %q is not a directory", ErrInvalidPath, dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("chmod state directory %q to 0700: %w", dir, err)
	}
	return nil
}

func ensureSecureFile(filePath string) error {
	info, err := os.Lstat(filePath)
	if errors.Is(err, os.ErrNotExist) {
		f, createErr := os.OpenFile(filePath, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
		switch {
		case createErr == nil:
			if err := f.Chmod(0o600); err != nil {
				_ = f.Close()
				return fmt.Errorf("chmod database file %q to 0600: %w", filePath, err)
			}
			if err := f.Close(); err != nil {
				return fmt.Errorf("close new database file %q: %w", filePath, err)
			}
			return nil
		case errors.Is(createErr, os.ErrExist):
			// A concurrent opener created the file first; validate it like any existing file.
			info, err = os.Lstat(filePath)
		default:
			return fmt.Errorf("create database file %q: %w", filePath, createErr)
		}
	}
	if err != nil {
		return fmt.Errorf("lstat database file %q: %w", filePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: database file %q is a symlink", ErrSymlinkPath, filePath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: database file %q is not a regular file", ErrInvalidPath, filePath)
	}
	if err := os.Chmod(filePath, 0o600); err != nil {
		return fmt.Errorf("chmod database file %q to 0600: %w", filePath, err)
	}
	return nil
}

func tightenDBPermissions(dbPath string) error {
	if err := os.Chmod(dbPath, 0o600); err != nil {
		return fmt.Errorf("chmod database file %q: %w", dbPath, err)
	}
	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		info, err := os.Lstat(sidecar)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("lstat sidecar %q: %w", sidecar, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: sidecar %q is a symlink", ErrSymlinkPath, sidecar)
		}
		if err := os.Chmod(sidecar, 0o600); err != nil {
			return fmt.Errorf("chmod sidecar %q: %w", sidecar, err)
		}
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func buildSQLiteDSN(absPath string) string {
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", DefaultBusyTimeoutMillis))
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	// Every database/sql BeginTx issues BEGIN IMMEDIATE so write transactions wait on busy_timeout
	// instead of failing a deferred read-to-write lock upgrade with SQLITE_BUSY_SNAPSHOT.
	q.Set("_txlock", "immediate")
	u := url.URL{
		Scheme:   "file",
		Path:     absPath,
		RawQuery: q.Encode(),
	}
	return u.String()
}

func configureAndVerifyPragmas(ctx context.Context, sqlDB *sql.DB) error {
	// busy_timeout goes first so every later pragma (and the schema read each one triggers)
	// waits on lock contention instead of failing immediately.
	pragmas := []string{
		fmt.Sprintf("PRAGMA busy_timeout = %d", DefaultBusyTimeoutMillis),
		"PRAGMA foreign_keys = ON",
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = NORMAL",
	}
	for _, stmt := range pragmas {
		if _, err := sqlDB.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("execute %q: %w", stmt, err)
		}
	}

	var fk int
	if err := sqlDB.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		return fmt.Errorf("verify PRAGMA foreign_keys: %w", err)
	}
	if fk != 1 {
		return fmt.Errorf("PRAGMA foreign_keys failed to enable (got %d)", fk)
	}

	var journalMode string
	if err := sqlDB.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		return fmt.Errorf("verify PRAGMA journal_mode: %w", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		return fmt.Errorf("PRAGMA journal_mode failed to enable WAL (got %q)", journalMode)
	}

	return nil
}

// runMigrations brings control.db to SchemaVersion on a dedicated connection inside one explicit
// BEGIN IMMEDIATE transaction, so concurrent openers serialize on busy_timeout instead of racing
// the read-then-write schema check into SQLITE_BUSY_SNAPSHOT.
func runMigrations(ctx context.Context, sqlDB *sql.DB) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire schema migration connection: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// Fast path for normal restarts: an up-to-date schema needs neither the FK toggle nor the
	// write lock. The version is re-checked inside the transaction before migrating.
	var observedVersion int
	if err := retryOnBusy(ctx, func() error {
		return conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&observedVersion)
	}); err != nil {
		return fmt.Errorf("read schema user_version: %w", err)
	}
	if observedVersion == SchemaVersion {
		return nil
	}

	// PRAGMA foreign_keys is a no-op inside a transaction, so it is disabled on this dedicated
	// connection before BEGIN IMMEDIATE (required by the v1 -> v2 table rebuild) and always
	// restored afterwards. Integrity is re-verified with PRAGMA foreign_key_check before COMMIT.
	if err := retryOnBusy(ctx, func() error {
		_, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF")
		return err
	}); err != nil {
		return fmt.Errorf("disable foreign keys for schema migration: %w", err)
	}
	defer func() {
		if restoreErr := restoreForeignKeys(conn); restoreErr != nil {
			err = errors.Join(err, restoreErr)
		}
	}()

	// The whole migration transaction is idempotent (it re-reads user_version), so a transient
	// SQLITE_BUSY that escapes busy_timeout rolls back and retries.
	return retryOnBusy(ctx, func() error {
		return execImmediateTx(ctx, conn, func() error {
			return applyPendingMigrations(ctx, conn)
		})
	})
}

func applyPendingMigrations(ctx context.Context, conn *sql.Conn) error {
	var currentVersion int
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&currentVersion); err != nil {
		return fmt.Errorf("read schema user_version: %w", err)
	}
	switch {
	case currentVersion < 0 || currentVersion > SchemaVersion:
		return fmt.Errorf(
			"unsupported control store schema version %d (this binary supports up to %d): refusing downgrade",
			currentVersion,
			SchemaVersion,
		)
	case currentVersion == SchemaVersion:
		return nil
	case currentVersion == 0:
		if err := applyFreshSchema(ctx, conn); err != nil {
			return err
		}
	case currentVersion == 1:
		if err := migrateV1ToV2(ctx, conn); err != nil {
			return fmt.Errorf("migrate control store schema v1 -> v2: %w", err)
		}
	case currentVersion == 2:
		// v3 only adds the channel invite table and recipient index. The v1
		// rebuild above already reapplies the full current schema.
		if _, err := conn.ExecContext(ctx, schemaSQL); err != nil {
			return fmt.Errorf("migrate control store schema v2 -> v4: %w", err)
		}
	case currentVersion == 3:
		if _, err := conn.ExecContext(ctx, "ALTER TABLE channel_invites ADD COLUMN channel_access TEXT NOT NULL DEFAULT 'agents' CHECK(channel_access IN ('read','post','agents'))"); err != nil {
			return fmt.Errorf("migrate control store schema v3 -> v4: %w", err)
		}
	}
	if err := verifyForeignKeyIntegrity(ctx, conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", SchemaVersion)); err != nil {
		return fmt.Errorf("record schema user_version: %w", err)
	}
	return nil
}

// isSQLiteBusy reports whether err carries an SQLITE_BUSY primary result code
// (including SQLITE_BUSY_RECOVERY, SQLITE_BUSY_SNAPSHOT, and SQLITE_BUSY_TIMEOUT).
func isSQLiteBusy(err error) bool {
	var sqlErr *sqlite.Error
	if errors.As(err, &sqlErr) {
		return sqlErr.Code()&0xff == 5 // SQLITE_BUSY
	}
	return false
}

// retryOnBusy re-runs an idempotent fn when it fails with SQLITE_BUSY, using exponential backoff
// bounded by DefaultBusyTimeoutMillis. SQLite returns SQLITE_BUSY without invoking the busy
// handler in a few cases (schema reads racing a concurrent rollback-to-WAL switch on a fresh
// file, deadlock avoidance), so connection setup and migrations retry explicitly.
func retryOnBusy(ctx context.Context, fn func() error) error {
	deadline := time.Now().Add(time.Duration(DefaultBusyTimeoutMillis) * time.Millisecond)
	delay := 2 * time.Millisecond
	for {
		err := fn()
		if err == nil || !isSQLiteBusy(err) || time.Now().After(deadline) {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(err, ctx.Err())
		case <-timer.C:
		}
		if delay < 128*time.Millisecond {
			delay *= 2
		}
	}
}

// restoreForeignKeys re-enables and verifies PRAGMA foreign_keys on a pooled connection,
// discarding the connection if enforcement cannot be confirmed.
func restoreForeignKeys(conn *sql.Conn) error {
	ctx := context.Background()
	var fk int
	err := retryOnBusy(ctx, func() error {
		_, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = ON")
		return err
	})
	if err == nil {
		err = conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk)
	}
	if err == nil && fk != 1 {
		err = fmt.Errorf("PRAGMA foreign_keys = %d after migration", fk)
	}
	if err != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		return fmt.Errorf("restore foreign key enforcement: %w", err)
	}
	return nil
}

// applyFreshSchema applies schema.sql to an unversioned database, refusing to touch a database
// that already holds tables without a recorded user_version.
func applyFreshSchema(ctx context.Context, conn *sql.Conn) error {
	var existing int
	if err := conn.QueryRowContext(ctx, `
		SELECT count(*) FROM sqlite_master
		WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
	`).Scan(&existing); err != nil {
		return fmt.Errorf("inspect unversioned schema: %w", err)
	}
	if existing > 0 {
		return fmt.Errorf("refusing to initialize schema: database has %d tables but user_version = 0", existing)
	}
	if _, err := conn.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("apply control-plane schema: %w", err)
	}
	return nil
}

// v2RebuiltTables are rebuilt from schema.sql during the v1 -> v2 upgrade because SQLite cannot
// ALTER existing CHECK or FOREIGN KEY constraints: principals gains email/role/protected/
// password_setup_requested, benches gains memory_bank_id and the strict sandbox_id CHECK, and
// audit_events drops its sandbox_id foreign key.
var v2RebuiltTables = []string{"principals", "benches", "audit_events"}

// v1CrossTableTriggers reference rebuilt tables from other tables. They are dropped before the
// rebuild so ALTER TABLE ... RENAME never re-parses a trigger body that points at a table which
// is momentarily absent; re-applying schema.sql recreates them.
var v1CrossTableTriggers = []string{"trg_volume_receipts_owner_matches_bench"}

// migrateV1ToV2 runs inside the migration transaction with foreign keys disabled.
func migrateV1ToV2(ctx context.Context, conn *sql.Conn) error {
	for _, trigger := range v1CrossTableTriggers {
		if _, err := conn.ExecContext(ctx, `DROP TRIGGER IF EXISTS "`+trigger+`"`); err != nil {
			return fmt.Errorf("drop trigger %s: %w", trigger, err)
		}
	}
	for _, table := range v2RebuiltTables {
		if err := rebuildTableFromSchema(ctx, conn, table); err != nil {
			return err
		}
	}
	// Create the new v2 tables and recreate every index and trigger dropped with the rebuilt tables.
	if _, err := conn.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("apply schema v2 objects: %w", err)
	}
	return nil
}

// rebuildTableFromSchema performs the SQLite 12-step table rebuild using the canonical CREATE TABLE
// statement from schema.sql: create a temporary table, copy every column shared with the old table,
// drop the old table, rename the new one into place, and carry forward any AUTOINCREMENT sequence.
func rebuildTableFromSchema(ctx context.Context, conn *sql.Conn, table string) error {
	ddl, err := extractCreateTableDDL(schemaSQL, table)
	if err != nil {
		return err
	}
	tmp := table + "__v2_rebuild"
	newDDL := strings.Replace(ddl, "CREATE TABLE IF NOT EXISTS "+table+" (", `CREATE TABLE "`+tmp+`" (`, 1)
	if _, err := conn.ExecContext(ctx, newDDL); err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}

	oldCols, err := tableColumns(ctx, conn, table)
	if err != nil {
		return err
	}
	if len(oldCols) == 0 {
		return fmt.Errorf("table %s is missing from the v1 schema", table)
	}
	newCols, err := tableColumns(ctx, conn, tmp)
	if err != nil {
		return err
	}
	oldSet := make(map[string]struct{}, len(oldCols))
	for _, c := range oldCols {
		oldSet[c] = struct{}{}
	}
	var shared []string
	for _, c := range newCols {
		if _, ok := oldSet[c]; ok {
			shared = append(shared, `"`+c+`"`)
		}
	}
	colList := strings.Join(shared, ", ")

	if _, err := conn.ExecContext(ctx,
		`INSERT INTO "`+tmp+`" (`+colList+`) SELECT `+colList+` FROM "`+table+`"`,
	); err != nil {
		return fmt.Errorf("copy %s rows into schema v2 (existing rows violate v2 constraints): %w", table, err)
	}

	var (
		hasSequence bool
		oldSeq      sql.NullInt64
	)
	if err := conn.QueryRowContext(ctx,
		`SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'`,
	).Scan(&hasSequence); err != nil {
		return fmt.Errorf("inspect sqlite_sequence: %w", err)
	}
	if hasSequence {
		err := conn.QueryRowContext(ctx, `SELECT seq FROM sqlite_sequence WHERE name = ?`, table).Scan(&oldSeq)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read %s autoincrement sequence: %w", table, err)
		}
	}

	if _, err := conn.ExecContext(ctx, `DROP TABLE "`+table+`"`); err != nil {
		return fmt.Errorf("drop v1 %s: %w", table, err)
	}
	if _, err := conn.ExecContext(ctx, `ALTER TABLE "`+tmp+`" RENAME TO "`+table+`"`); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmp, table, err)
	}

	if oldSeq.Valid {
		res, err := conn.ExecContext(ctx,
			`UPDATE sqlite_sequence SET seq = max(seq, ?) WHERE name = ?`, oldSeq.Int64, table)
		if err != nil {
			return fmt.Errorf("restore %s autoincrement sequence: %w", table, err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return fmt.Errorf("read %s autoincrement sequence update count: %w", table, err)
		} else if n == 0 {
			if _, err := conn.ExecContext(ctx,
				`INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)`, table, oldSeq.Int64); err != nil {
				return fmt.Errorf("insert %s autoincrement sequence: %w", table, err)
			}
		}
	}
	return nil
}

// extractCreateTableDDL returns the "CREATE TABLE IF NOT EXISTS <table> (" ... ");" statement from schema.
func extractCreateTableDDL(schema, table string) (string, error) {
	schema = strings.ReplaceAll(schema, "\r\n", "\n")
	header := "\nCREATE TABLE IF NOT EXISTS " + table + " (\n"
	start := strings.Index(schema, header)
	if start < 0 {
		return "", fmt.Errorf("schema.sql has no CREATE TABLE statement for %s", table)
	}
	start++ // skip the leading newline
	end := strings.Index(schema[start:], "\n);")
	if end < 0 {
		return "", fmt.Errorf("schema.sql CREATE TABLE statement for %s is unterminated", table)
	}
	return schema[start : start+end+len("\n);")], nil
}

func tableColumns(ctx context.Context, conn *sql.Conn, table string) ([]string, error) {
	rows, err := conn.QueryContext(ctx, `SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
	if err != nil {
		return nil, fmt.Errorf("read %s columns: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	var cols []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan %s column: %w", table, err)
		}
		cols = append(cols, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate %s columns: %w", table, err)
	}
	return cols, nil
}

func verifyForeignKeyIntegrity(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("run PRAGMA foreign_key_check: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var violations []string
	for rows.Next() {
		var (
			table, parent string
			rowID         sql.NullInt64
			fkid          int
		)
		if err := rows.Scan(&table, &rowID, &parent, &fkid); err != nil {
			return fmt.Errorf("scan foreign_key_check row: %w", err)
		}
		violations = append(violations, fmt.Sprintf("%s(rowid=%d)->%s", table, rowID.Int64, parent))
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate foreign_key_check: %w", err)
	}
	if len(violations) > 0 {
		return fmt.Errorf("schema migration left foreign key violations: %s", strings.Join(violations, ", "))
	}
	return nil
}

func formatUTCTime(t time.Time) string {
	return t.UTC().Format(canonicalTimeLayout)
}

func parseUTCTime(raw string) (time.Time, error) {
	if !strings.HasSuffix(raw, "Z") {
		return time.Time{}, fmt.Errorf("timestamp %q is not UTC RFC3339 ending in Z", raw)
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func classifyDBError(op string, err error) error {
	if err == nil {
		return nil
	}
	var sqlErr *sqlite.Error
	if errors.As(err, &sqlErr) {
		code := sqlErr.Code()
		msg := sqlErr.Error()
		switch code {
		case 1555, 2067: // SQLITE_CONSTRAINT_PRIMARYKEY, SQLITE_CONSTRAINT_UNIQUE
			return fmt.Errorf("%s: %w: %v", op, ErrConflict, err)
		case 1811: // SQLITE_CONSTRAINT_TRIGGER
			if strings.Contains(msg, "immutable") || strings.Contains(msg, "must match") {
				return fmt.Errorf("%s: %w: %v", op, ErrImmutableBinding, err)
			}
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}

var (
	rePEMPrivateKey      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reAuthScheme         = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[^\s"',;}\]]+`)
	reAnvilDotToken      = regexp.MustCompile(`(?i)\b(acai1|ari1|hrt1|csrf1)\.[A-Za-z0-9._~+/=-]+`)
	reAnvilKVToken       = regexp.MustCompile(`(?i)\b(acai1|ari1|hrt1|csrf1)\s*([:=])\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s"',;}\]]+)`)
	reHostCookie         = regexp.MustCompile(`(?i)(__Host-(?:roam-target|anvil-[A-Za-z0-9_-]+))=(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s"',;}\]]+)`)
	reJoinToken          = regexp.MustCompile(`(/_anvil/join/[^/\s?#"'<>]+/)[^/\s?#"'<>]+`)
	reURLUserinfo        = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)([^\s/?#@:"'<>]*):[^\s/?#@"'<>]*@`)
	reJWT                = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b`)
	reQuotedInlineSecret = regexp.MustCompile(`(?i)((?:^|[^A-Za-z0-9]|_)(?:\\?["'])?(?:key|token|secret|password|passwd|passphrase|pwd|api[_-]?key|hmac[_-]?key|router[_-]?key|memory[_-]?key|signing[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|authorization|proxy-authorization|cookie|set-cookie|x-anvil-connect-identity|x-anvil-roam-identity)(?:\\?["'])?\s*[:=]\s*)(\\"(?:\\\\\\\\|\\\\\\"|\\\\[^"\\]|\\[^"\\]|[^"\\])*\\"|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')`)
	reHeaderSecret       = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9]|_)(authorization|proxy-authorization|cookie|set-cookie)\s*([:=])\s*([^\r\n]+)`)
	reInlineSecret       = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9]|_)(key|token|secret|password|passwd|passphrase|pwd|api[_-]?key|hmac[_-]?key|router[_-]?key|memory[_-]?key|signing[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret)\s*([:=])\s*([^\s"',;}\]]+)`)
)

func decodeStrictJSONObject(raw string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()

	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("%w: invalid detail_json object: %v", ErrInvalidInput, err)
	}
	if obj == nil {
		return nil, fmt.Errorf("%w: detail_json must be a non-null JSON object", ErrInvalidInput)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing data in detail_json", ErrInvalidInput)
	}
	return obj, nil
}

func scrubAndMarshalDetail(detail map[string]any, rawDetailJSON string) (string, error) {
	if detail == nil && strings.TrimSpace(rawDetailJSON) == "" {
		return "{}", nil
	}

	var obj map[string]any
	if detail != nil {
		// Round-trip through JSON with UseNumber to normalize typed slices/structs while preserving 64-bit integers.
		b, err := json.Marshal(detail)
		if err != nil {
			return "", fmt.Errorf("%w: marshal audit detail: %v", ErrInvalidInput, err)
		}
		obj, err = decodeStrictJSONObject(string(b))
		if err != nil {
			return "", err
		}
	} else {
		var err error
		obj, err = decodeStrictJSONObject(rawDetailJSON)
		if err != nil {
			return "", err
		}
	}

	scrubbed := scrubAny(obj)
	out, err := json.Marshal(scrubbed)
	if err != nil {
		return "", fmt.Errorf("marshal scrubbed audit detail: %w", err)
	}
	return string(out), nil
}

func scrubAny(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			scrubbedKey := scrubSecretString(k)
			if isSensitiveAuditKey(k) {
				out[scrubbedKey] = redactedValue
			} else if existing, exists := out[scrubbedKey]; !exists || existing != redactedValue {
				out[scrubbedKey] = scrubAny(elem)
			}
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = scrubAny(elem)
		}
		return out
	case string:
		return scrubSecretString(val)
	default:
		return val
	}
}

func isSensitiveAuditKey(key string) bool {
	norm := strings.ToLower(strings.TrimSpace(key))
	if norm == "" {
		return false
	}
	// Preserve non-secret public key / fingerprint metadata keys if explicitly named as such.
	switch norm {
	case "public_key", "publickey", "pubkey", "key_id", "kid", "key_fingerprint", "key_digest", "key_sha256":
		return false
	}
	switch norm {
	case "key", "keys", "pwd",
		"x-anvil-connect-identity", "x-anvil-roam-identity", "__host-roam-target":
		return true
	}
	for _, substr := range []string{
		"secret", "token", "password", "passwd", "passphrase", "credential",
		"private_key", "privatekey", "api_key", "apikey",
		"hmac", "signing_key", "router_key", "memory_key",
		"access_key", "session_key", "cookie", "authorization",
		"bearer", "acai1", "ari1", "hrt1", "csrf",
	} {
		if strings.Contains(norm, substr) {
			return true
		}
	}
	if strings.HasSuffix(norm, "_key") || strings.HasSuffix(norm, "-key") {
		return true
	}
	return false
}

func scrubSecretString(s string) string {
	if s == "" {
		return s
	}
	s = rePEMPrivateKey.ReplaceAllString(s, redactedValue)
	s = reURLUserinfo.ReplaceAllString(s, "${1}${2}:"+redactedValue+"@")
	s = reJoinToken.ReplaceAllString(s, "${1}"+redactedValue)
	s = reQuotedInlineSecret.ReplaceAllStringFunc(s, func(match string) string {
		parts := reQuotedInlineSecret.FindStringSubmatch(match)
		if len(parts) < 3 {
			return redactedValue
		}
		quote := parts[2]
		switch {
		case strings.HasPrefix(quote, `\"`):
			return parts[1] + `\"` + redactedValue + `\"`
		case strings.HasPrefix(quote, `"`):
			return parts[1] + `"` + redactedValue + `"`
		case strings.HasPrefix(quote, `'`):
			return parts[1] + `'` + redactedValue + `'`
		default:
			return parts[1] + redactedValue
		}
	})
	s = scrubHeaderSecrets(s)
	s = reAuthScheme.ReplaceAllString(s, "$1 "+redactedValue)
	s = reHostCookie.ReplaceAllString(s, "$1="+redactedValue)
	s = reAnvilDotToken.ReplaceAllString(s, "$1."+redactedValue)
	s = reAnvilKVToken.ReplaceAllString(s, "$1$2"+redactedValue)
	s = reJWT.ReplaceAllString(s, redactedValue)
	s = reInlineSecret.ReplaceAllString(s, "$1$2$3"+redactedValue)
	return s
}

func scrubHeaderSecrets(s string) string {
	return reHeaderSecret.ReplaceAllStringFunc(s, func(match string) string {
		parts := reHeaderSecret.FindStringSubmatch(match)
		if len(parts) < 5 {
			return redactedValue
		}
		prefix := parts[1] + parts[2] + parts[3]
		val := parts[4]
		trimmed := strings.TrimLeft(val, " \t")
		leadingWS := val[:len(val)-len(trimmed)]

		// If the leading header value was already redacted as a quoted token by reQuotedInlineSecret,
		// preserve that redacted token and recursively scrub any trailing headers on the same line.
		for _, tok := range []string{
			`"` + redactedValue + `"`,
			`'` + redactedValue + `'`,
			`\"` + redactedValue + `\"`,
		} {
			if strings.HasPrefix(trimmed, tok) {
				rest := trimmed[len(tok):]
				return prefix + leadingWS + tok + scrubHeaderSecrets(rest)
			}
		}
		if parts[3] == ":" {
			return prefix + " " + redactedValue
		}
		return prefix + redactedValue
	})
}
