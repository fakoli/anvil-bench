package storage

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fakoli/anvil-bench/internal/db"
)

const (
	// BackupMethodRestic is the default crash-consistent mounted-tree backup method (D001):
	// encrypted, deduplicated, and ready for off-host replication.
	BackupMethodRestic = "restic"

	// BackupMethodXFSReflink performs a local XFS copy-on-write snapshot of the backing ext4
	// image strictly bracketed by fsfreeze -f and a guaranteed deferred fsfreeze -u.
	BackupMethodXFSReflink = "xfs-reflink"

	// BackupMethodBorg performs an encrypted, deduplicated mounted-tree BorgBackup archive.
	BackupMethodBorg = "borg"

	// DefaultBackupMethod is mounted-tree restic per PRD decision D001.
	DefaultBackupMethod = BackupMethodRestic

	// DefaultBackupRetentionDays is the default snapshot retention window in days.
	DefaultBackupRetentionDays = 14

	// MinBackupRetentionDays matches contracts/bench-manifest.schema.json.
	MinBackupRetentionDays = 1

	// MaxBackupRetentionDays matches contracts/bench-manifest.schema.json.
	MaxBackupRetentionDays = 365

	// BackupStatusCompleted records a freshly created snapshot awaiting restore verification.
	BackupStatusCompleted = "completed"

	// BackupStatusVerified records a snapshot verified via an isolated restore checksum drill.
	BackupStatusVerified = "verified"

	// defaultFreezeTimeout bounds the guest write-pause window during xfs-reflink snapshots.
	defaultFreezeTimeout = 30 * time.Second

	// defaultUnfreezeTimeout bounds deferred fsfreeze -u and snapshot rollback calls using
	// context.WithoutCancel.
	defaultUnfreezeTimeout = 15 * time.Second

	// maxBackupPasswordFileBytes bounds password file reads for Borg passphrase loading.
	maxBackupPasswordFileBytes int64 = 4096

	// maxTarExtractBytes bounds individual file extraction during isolated Borg restore verification.
	maxTarExtractBytes int64 = 16 << 30

	canonicalBackupTimeLayout = "2006-01-02T15:04:05.000000Z"

	// borgSandboxPrefix namespaces generated Borg archive names using ":" (which is forbidden
	// in SandboxID), guaranteeing sbx:<sandboxID>:* never matches sibling hyphenated sandboxes
	// such as "alice" vs "alice-dev".
	borgSandboxPrefix = "sbx:"

	// BackupMethodLocal writes a verified crash-consistent control-plane snapshot directory.
	BackupMethodLocal = "local"

	// defaultResticRetryLock waits up to 5 minutes for concurrent repository locks to clear.
	defaultResticRetryLock = "5m"

	// defaultBorgLockWaitSeconds waits up to 300 seconds for concurrent repository locks to clear.
	defaultBorgLockWaitSeconds = "300"

	freezeLockPrefix = ".freeze-"
	freezeLockSuffix = ".lock"

	// maxFreezeLockBytes bounds reads of .freeze-<id>.lock recovery markers.
	maxFreezeLockBytes int64 = 4096
)

var (
	// ErrRawLiveCopyForbidden is returned fail-closed whenever a caller requests or attempts
	// a raw copy of a live mounted ext4 image instead of a crash-consistent snapshot.
	ErrRawLiveCopyForbidden = errors.New("raw copy of live mounted ext4 image is forbidden")

	// ErrBackupMethodUnsupported indicates a backup method outside restic, xfs-reflink, or borg.
	ErrBackupMethodUnsupported = errors.New("unsupported backup method")

	// ErrBackupPasswordRequired indicates a missing, unsafe, or unusable password file credential.
	ErrBackupPasswordRequired = errors.New("backup password file credential is required")

	// ErrVolumeNotMounted indicates a mounted-tree backup target is not currently mounted.
	ErrVolumeNotMounted = errors.New("backup mount target is not mounted")

	// ErrChecksumMismatch indicates a restored snapshot's SHA-256 digest does not match the recorded digest.
	ErrChecksumMismatch = errors.New("backup snapshot checksum mismatch")

	// ErrRestoreTargetUnsafe indicates a restore target overlaps a live mount, repository, or non-empty path.
	ErrRestoreTargetUnsafe = errors.New("restore target is unsafe or overlaps a live mount")

	// ErrSnapshotNotFound indicates the requested snapshot_id does not exist in storage or SQLite metadata.
	ErrSnapshotNotFound = errors.New("backup snapshot not found")

	// ErrUnfreezeFailed indicates fsfreeze -u failed after an xfs-reflink freeze.
	ErrUnfreezeFailed = errors.New("failed to unfreeze guest filesystem")
)

// EnvCommandRunner is an optional extension to SystemOps that executes a host binary
// with explicit environment variables so credentials (such as RESTIC_PASSWORD_FILE or
// BORG_PASSPHRASE) are never placed in CLI argv.
type EnvCommandRunner interface {
	RunCommandWithEnv(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
}

// StreamCommandRunner is an optional extension to SystemOps that streams a host binary's
// standard output directly to an io.Writer so backup digests and restores avoid staging
// multi-gigabyte archives in /tmp or temporary files on disk.
type StreamCommandRunner interface {
	RunCommandWithEnvStream(ctx context.Context, env []string, stdout io.Writer, name string, args ...string) error
}

func prepareEnvCommand(env []string, name string, args []string) ([]string, error) {
	if strings.TrimSpace(name) == "" || strings.ContainsRune(name, '\x00') {
		return nil, fmt.Errorf("%w: invalid command binary name", ErrInvalidInput)
	}
	for i, arg := range args {
		if strings.ContainsRune(arg, '\x00') {
			return nil, fmt.Errorf("%w: command argument %d contains NUL byte", ErrInvalidInput, i)
		}
	}

	overrideKeys := make(map[string]struct{}, len(env)+7)
	for _, k := range []string{
		"RESTIC_PASSWORD",
		"RESTIC_PASSWORD_FILE",
		"RESTIC_PASSWORD_COMMAND",
		"RESTIC_REPOSITORY",
		"BORG_PASSPHRASE",
		"BORG_PASSCOMMAND",
		"BORG_REPO",
	} {
		overrideKeys[k] = struct{}{}
	}
	for i, kv := range env {
		if strings.ContainsRune(kv, '\x00') {
			return nil, fmt.Errorf("%w: environment entry %d contains NUL byte", ErrInvalidInput, i)
		}
		k, _, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("%w: invalid environment entry %d", ErrInvalidInput, i)
		}
		overrideKeys[k] = struct{}{}
	}

	baseEnv := os.Environ()
	mergedEnv := make([]string, 0, len(baseEnv)+len(env))
	for _, kv := range baseEnv {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, drop := overrideKeys[k]; drop {
				continue
			}
		}
		mergedEnv = append(mergedEnv, kv)
	}
	mergedEnv = append(mergedEnv, env...)
	return mergedEnv, nil
}

// RunCommandWithEnv runs name directly via exec.CommandContext with explicit argv (never a shell)
// and explicit environment variables overriding any conflicting ambient backup credentials.
func (o *OSSystemOps) RunCommandWithEnv(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mergedEnv, err := prepareEnvCommand(env, name, args)
	if err != nil {
		return nil, err
	}
	if o.cmdRunner != nil {
		return o.cmdRunner(ctx, env, nil, name, args...)
	}

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = mergedEnv

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return nil, fmt.Errorf("run %s: %w: %s", name, err, errMsg)
		}
		return nil, fmt.Errorf("run %s: %w", name, err)
	}
	return stdout.Bytes(), nil
}

// RunCommandWithEnvStream runs name directly via exec.CommandContext with explicit argv
// and streams stdout directly into stdout without buffering the full output in memory or /tmp.
func (o *OSSystemOps) RunCommandWithEnvStream(ctx context.Context, env []string, stdout io.Writer, name string, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if stdout == nil {
		return fmt.Errorf("%w: stream stdout writer is required", ErrInvalidInput)
	}
	mergedEnv, err := prepareEnvCommand(env, name, args)
	if err != nil {
		return err
	}
	if o.cmdRunner != nil {
		_, err := o.cmdRunner(ctx, env, stdout, name, args...)
		return err
	}

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = mergedEnv
	cmd.Stdout = stdout
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return fmt.Errorf("run %s: %w: %s", name, err, errMsg)
		}
		return fmt.Errorf("run %s: %w", name, err)
	}
	return nil
}

// BackupRequest configures a crash-consistent guest volume backup.
type BackupRequest struct {
	SandboxID        string
	Method           string
	MountTarget      string
	ImagePath        string
	SourcePath       string
	TargetDir        string
	StagingDir       string
	PasswordFile     string
	SnapshotID       string
	AllowRawLiveCopy bool
	FreezeTimeout    time.Duration
	UnfreezeTimeout  time.Duration
	Store            *db.Store
	Now              func() time.Time
}

// BackupResult summarizes a completed crash-consistent snapshot.
type BackupResult struct {
	SnapshotID   string    `json:"snapshot_id"`
	SandboxID    string    `json:"sandbox_id"`
	Method       string    `json:"method"`
	CreatedAt    time.Time `json:"created_at"`
	SizeBytes    int64     `json:"size_bytes"`
	Checksum     string    `json:"checksum"`
	Status       string    `json:"status"`
	ArtifactPath string    `json:"artifact_path"`
}

// DBSnapshot converts a BackupResult into a control-plane db.BackupSnapshot row.
func (r BackupResult) DBSnapshot() db.BackupSnapshot {
	return db.BackupSnapshot{
		SnapshotID: r.SnapshotID,
		SandboxID:  r.SandboxID,
		Method:     r.Method,
		CreatedAt:  r.CreatedAt.UTC(),
		SizeBytes:  r.SizeBytes,
		Checksum:   r.Checksum,
		Status:     r.Status,
	}
}

// RestoreRequest configures an isolated restore-and-checksum verification drill.
type RestoreRequest struct {
	SandboxID         string
	SnapshotID        string
	Method            string
	TargetDir         string
	RestoreTarget     string
	LiveMountTarget   string
	PasswordFile      string
	ExpectedChecksum  string
	ExpectedSizeBytes int64
	Store             *db.Store
	Now               func() time.Time
}

// RestoreResult summarizes a verified isolated restore.
type RestoreResult struct {
	SnapshotID    string    `json:"snapshot_id"`
	SandboxID     string    `json:"sandbox_id"`
	Method        string    `json:"method"`
	RestoreTarget string    `json:"restore_target"`
	SizeBytes     int64     `json:"size_bytes"`
	Checksum      string    `json:"checksum"`
	VerifiedAt    time.Time `json:"verified_at"`
}

// PruneSnapshotsRequest configures retention pruning for a sandbox's snapshots.
type PruneSnapshotsRequest struct {
	SandboxID     string
	Method        string
	TargetDir     string
	PasswordFile  string
	RetentionDays int
	Store         *db.Store
	Now           func() time.Time
}

// ControlPlaneBackupRequest configures a crash-consistent online backup of the
// control-plane SQLite database (via VACUUM INTO) and owners.json custody mirror.
type ControlPlaneBackupRequest struct {
	Store        *db.Store
	DBPath       string
	OwnersPath   string
	TargetDir    string
	StagingDir   string
	Method       string
	PasswordFile string
	SnapshotID   string
	Now          func() time.Time
}

// ControlPlaneBackupResult summarizes a completed control-plane backup snapshot.
type ControlPlaneBackupResult struct {
	SnapshotID       string    `json:"snapshot_id"`
	Method           string    `json:"method"`
	CreatedAt        time.Time `json:"created_at"`
	ArtifactPath     string    `json:"artifact_path"`
	DBBackupPath     string    `json:"db_backup_path,omitempty"`
	OwnersBackupPath string    `json:"owners_backup_path,omitempty"`
	DBChecksum       string    `json:"db_checksum"`
	DBSizeBytes      int64     `json:"db_size_bytes"`
	OwnersChecksum   string    `json:"owners_checksum,omitempty"`
	OwnersSizeBytes  int64     `json:"owners_size_bytes,omitempty"`
	OwnersIncluded   bool      `json:"owners_included"`
	Checksum         string    `json:"checksum"`
	SizeBytes        int64     `json:"size_bytes"`
}

// PruneSnapshotsResult summarizes snapshots pruned vs retained.
type PruneSnapshotsResult struct {
	SandboxID     string    `json:"sandbox_id"`
	Method        string    `json:"method"`
	RetentionDays int       `json:"retention_days"`
	Cutoff        time.Time `json:"cutoff"`
	Pruned        []string  `json:"pruned"`
	Kept          []string  `json:"kept"`
}

// BackupVolume executes a crash-consistent backup of a guest volume, defaulting to
// mounted-tree restic (D001), with optional xfs-reflink (fsfreeze -f -> cp --reflink=always ->
// guaranteed deferred fsfreeze -u) and borg support. Raw copies of live mounted ext4 images
// fail closed with ErrRawLiveCopyForbidden before executing any command.
func (m *Manager) BackupVolume(ctx context.Context, req BackupRequest) (BackupResult, error) {
	if err := ctx.Err(); err != nil {
		return BackupResult{}, err
	}

	norm, err := normalizeBackupRequest(req)
	if err != nil {
		return BackupResult{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Reject symlinks across all involved host paths before inspecting or mutating state.
	if err := rejectSymlinkDir(norm.MountTarget); err != nil {
		// If a caller pointed MountTarget at an .ext4 image file while requesting a raw-style
		// mounted-tree backup, surface ErrRawLiveCopyForbidden fail-closed.
		if isRawExt4File(norm.MountTarget, norm.ImagePath) {
			return BackupResult{}, fmt.Errorf(
				"%w: mount_target %q points to an ext4 image file rather than a mounted directory",
				ErrRawLiveCopyForbidden,
				norm.MountTarget,
			)
		}
		return BackupResult{}, err
	}
	if err := rejectSymlinkDir(norm.TargetDir); err != nil {
		return BackupResult{}, err
	}
	if norm.ImagePath != "" {
		if err := rejectSymlinkTargetAndDir(norm.ImagePath, filepath.Dir(norm.ImagePath)); err != nil {
			return BackupResult{}, err
		}
	}
	if norm.SourcePath != "" {
		if err := rejectSymlinkTargetOrDir(norm.SourcePath); err != nil {
			return BackupResult{}, err
		}
	}
	if norm.StagingDir != "" {
		if err := rejectSymlinkDir(norm.StagingDir); err != nil {
			return BackupResult{}, err
		}
	}

	if pathsOverlap(norm.TargetDir, norm.MountTarget) {
		return BackupResult{}, fmt.Errorf(
			"%w: backup target_dir %q must not overlap mount_target %q",
			ErrInvalidInput,
			norm.TargetDir,
			norm.MountTarget,
		)
	}

	mountInfo, err := m.sys.IsMounted(ctx, norm.MountTarget)
	if err != nil {
		return BackupResult{}, fmt.Errorf("check mount state for %q: %w", norm.MountTarget, err)
	}

	// Hard fail-closed invariant: never allow copying a live mounted .ext4 image directly
	// under restic/borg or via an explicit raw SourcePath.
	if err := guardNoRawLiveCopy(norm, mountInfo); err != nil {
		return BackupResult{}, err
	}

	// Recover any stale .freeze-<id>.lock left behind by a SIGKILL during a prior fsfreeze -f
	// before starting the next backup.
	if _, recErr := m.recoverStaleFreezeUnlocked(ctx, norm.MountTarget, norm.SandboxID); recErr != nil {
		return BackupResult{}, recErr
	}

	createdAt := norm.Now().UTC()

	var result BackupResult
	switch norm.Method {
	case BackupMethodRestic:
		result, err = m.backupRestic(ctx, norm, mountInfo, createdAt)
	case BackupMethodXFSReflink:
		snapshotID := norm.SnapshotID
		if snapshotID == "" {
			snapshotID, err = generateSnapshotID(norm.SandboxID, createdAt)
			if err != nil {
				return BackupResult{}, err
			}
		}
		result, err = m.backupXFSReflink(ctx, norm, mountInfo, snapshotID, createdAt)
	case BackupMethodBorg:
		snapshotID := norm.SnapshotID
		if snapshotID == "" {
			snapshotID, err = generateBorgSnapshotID(norm.SandboxID, createdAt)
			if err != nil {
				return BackupResult{}, err
			}
		}
		result, err = m.backupBorg(ctx, norm, mountInfo, snapshotID, createdAt)
	default:
		return BackupResult{}, fmt.Errorf("%w: %q", ErrBackupMethodUnsupported, norm.Method)
	}
	if err != nil {
		return BackupResult{}, err
	}

	if norm.Store != nil {
		if err := norm.Store.RecordBackupSnapshot(ctx, result.DBSnapshot()); err != nil {
			regErr := fmt.Errorf("record backup snapshot %q in sqlite: %w", result.SnapshotID, err)
			if rollbackErr := m.rollbackCapturedSnapshot(ctx, norm, result); rollbackErr != nil {
				return BackupResult{}, errors.Join(regErr, rollbackErr)
			}
			return BackupResult{}, regErr
		}
	}

	return result, nil
}

// RestoreAndVerify restores a recorded backup snapshot into an isolated verification target
// directory, verifies its SHA-256 checksum and byte size against the expected snapshot metadata,
// guarantees zero partial corrupted files remain at RestoreTarget on failure, and marks
// backup_snapshots.verified_at when Store is supplied.
func (m *Manager) RestoreAndVerify(ctx context.Context, req RestoreRequest) (RestoreResult, error) {
	if err := ctx.Err(); err != nil {
		return RestoreResult{}, err
	}

	if !IsValidSandboxID(req.SandboxID) {
		return RestoreResult{}, fmt.Errorf("%w: invalid sandbox_id %q", ErrInvalidInput, req.SandboxID)
	}
	if !isValidSnapshotID(req.SnapshotID) {
		return RestoreResult{}, fmt.Errorf("%w: invalid snapshot_id %q", ErrInvalidInput, req.SnapshotID)
	}

	absTargetDir, err := validateNonRootDirPath(req.TargetDir, "target_dir")
	if err != nil {
		return RestoreResult{}, err
	}
	absRestoreTarget, err := validateNonRootDirPath(req.RestoreTarget, "restore_target")
	if err != nil {
		return RestoreResult{}, err
	}

	var absLiveMount string
	if strings.TrimSpace(req.LiveMountTarget) != "" {
		absLiveMount, err = validateNonRootDirPath(req.LiveMountTarget, "live_mount_target")
		if err != nil {
			return RestoreResult{}, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := rejectSymlinkDir(absTargetDir); err != nil {
		return RestoreResult{}, err
	}
	if err := rejectSymlinkDir(absRestoreTarget); err != nil {
		return RestoreResult{}, err
	}
	if absLiveMount != "" {
		if err := rejectSymlinkDir(absLiveMount); err != nil {
			return RestoreResult{}, err
		}
		if pathsOverlap(absRestoreTarget, absLiveMount) {
			return RestoreResult{}, fmt.Errorf(
				"%w: restore_target %q overlaps live mount_target %q",
				ErrRestoreTargetUnsafe,
				absRestoreTarget,
				absLiveMount,
			)
		}
	}
	if pathsOverlap(absRestoreTarget, absTargetDir) {
		return RestoreResult{}, fmt.Errorf(
			"%w: restore_target %q must not overlap backup target_dir %q",
			ErrRestoreTargetUnsafe,
			absRestoreTarget,
			absTargetDir,
		)
	}

	// Defense-in-depth: also check DB volume_receipts so callers cannot restore over a
	// recorded live mount_target even if LiveMountTarget was omitted, and so mounted-tree
	// restores always resolve the exact recorded mount subpath.
	if req.Store != nil {
		if volRec, recErr := req.Store.GetVolumeReceipt(ctx, req.SandboxID); recErr == nil && volRec.MountTarget != "" {
			if recMount, pathErr := validateNonRootDirPath(volRec.MountTarget, "volume_receipt.mount_target"); pathErr == nil {
				if pathsOverlap(absRestoreTarget, recMount) {
					return RestoreResult{}, fmt.Errorf(
						"%w: restore_target %q overlaps recorded volume mount_target %q",
						ErrRestoreTargetUnsafe,
						absRestoreTarget,
						recMount,
					)
				}
				if absLiveMount == "" {
					absLiveMount = recMount
				}
			}
		} else if recErr != nil && !errors.Is(recErr, db.ErrNotFound) {
			return RestoreResult{}, fmt.Errorf("lookup volume receipt for restore guard: %w", recErr)
		}
	}

	// Reject any actively mounted directory as a restore destination.
	restoreMountInfo, err := m.sys.IsMounted(ctx, absRestoreTarget)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("check mount state for restore_target %q: %w", absRestoreTarget, err)
	}
	if restoreMountInfo.Mounted {
		return RestoreResult{}, fmt.Errorf(
			"%w: restore_target %q is an active mountpoint",
			ErrRestoreTargetUnsafe,
			absRestoreTarget,
		)
	}

	// Refuse to overwrite an existing non-empty directory or non-directory path.
	restoreTargetExistedEmpty, err := verifyIsolatedRestoreTargetAvailable(absRestoreTarget)
	if err != nil {
		return RestoreResult{}, err
	}

	// Resolve expected method, checksum, and byte size from SQLite metadata when available.
	method := strings.TrimSpace(req.Method)
	expectedChecksum := strings.TrimSpace(req.ExpectedChecksum)
	expectedSize := req.ExpectedSizeBytes
	checkSize := req.ExpectedSizeBytes > 0

	if req.Store != nil {
		recorded, found, listErr := findRecordedSnapshot(ctx, req.Store, req.SandboxID, req.SnapshotID)
		if listErr != nil {
			return RestoreResult{}, fmt.Errorf("lookup backup snapshot %q: %w", req.SnapshotID, listErr)
		}
		if !found {
			return RestoreResult{}, fmt.Errorf("%w: %q for sandbox %q", ErrSnapshotNotFound, req.SnapshotID, req.SandboxID)
		}
		if method != "" && method != recorded.Method {
			return RestoreResult{}, fmt.Errorf(
				"%w: requested restore method %q disagrees with recorded method %q",
				ErrInvalidInput,
				method,
				recorded.Method,
			)
		}
		method = recorded.Method
		if expectedChecksum != "" && expectedChecksum != recorded.Checksum {
			return RestoreResult{}, fmt.Errorf(
				"%w: requested expected checksum disagrees with recorded snapshot checksum",
				ErrChecksumMismatch,
			)
		}
		expectedChecksum = recorded.Checksum
		expectedSize = recorded.SizeBytes
		checkSize = true
	}

	if method == "" {
		method = DefaultBackupMethod
	}
	if err := validateBackupMethod(method); err != nil {
		return RestoreResult{}, err
	}
	if !isValidSHA256Checksum(expectedChecksum) {
		return RestoreResult{}, fmt.Errorf("%w: valid expected sha256 checksum is required for restore verification", ErrInvalidInput)
	}

	// F8: Mounted-tree restores (restic/borg) must know the exact captured mount path
	// (from LiveMountTarget or volume_receipts) BEFORE invoking the backend, so verification
	// never hashes a staging wrapper hierarchy by mistake.
	if (method == BackupMethodRestic || method == BackupMethodBorg) && absLiveMount == "" {
		return RestoreResult{}, fmt.Errorf(
			"%w: live_mount_target (or recorded volume_receipt) is required for %s restore verification",
			ErrInvalidInput,
			method,
		)
	}

	var passwordFile string
	if method == BackupMethodRestic || method == BackupMethodBorg {
		passwordFile, err = validatePasswordFile(req.PasswordFile)
		if err != nil {
			return RestoreResult{}, err
		}
	}

	parentDir := filepath.Dir(absRestoreTarget)
	if err := ensureSecureDir(parentDir, 0o700); err != nil {
		return RestoreResult{}, err
	}

	stagingDir, err := os.MkdirTemp(parentDir, ".anvil-restore-verify-*")
	if err != nil {
		return RestoreResult{}, fmt.Errorf("create isolated restore staging dir in %q: %w", parentDir, err)
	}
	removeStaging := true
	defer func() {
		if removeStaging {
			_ = removeAllForce(stagingDir)
		}
	}()
	if err := os.Chmod(stagingDir, 0o700); err != nil {
		return RestoreResult{}, fmt.Errorf("chmod restore staging dir %q: %w", stagingDir, err)
	}

	var (
		promoteDir     string
		actualChecksum string
		actualSize     int64
	)

	switch method {
	case BackupMethodRestic:
		promoteDir, actualChecksum, actualSize, err = m.restoreResticToStaging(ctx, absTargetDir, req.SnapshotID, passwordFile, absLiveMount, stagingDir)
	case BackupMethodXFSReflink:
		promoteDir, actualChecksum, actualSize, err = m.restoreXFSReflinkToStaging(ctx, absTargetDir, req.SandboxID, req.SnapshotID, stagingDir)
	case BackupMethodBorg:
		promoteDir, actualChecksum, actualSize, err = m.restoreBorgToStaging(ctx, absTargetDir, req.SnapshotID, passwordFile, absLiveMount, stagingDir)
	default:
		return RestoreResult{}, fmt.Errorf("%w: %q", ErrBackupMethodUnsupported, method)
	}
	if err != nil {
		return RestoreResult{}, err
	}

	if subtle.ConstantTimeCompare([]byte(actualChecksum), []byte(expectedChecksum)) != 1 {
		return RestoreResult{}, fmt.Errorf(
			"%w: snapshot %q restored checksum %s != expected %s",
			ErrChecksumMismatch,
			req.SnapshotID,
			actualChecksum,
			expectedChecksum,
		)
	}
	if checkSize && actualSize != expectedSize {
		return RestoreResult{}, fmt.Errorf(
			"%w: snapshot %q restored size %d != expected %d bytes",
			ErrChecksumMismatch,
			req.SnapshotID,
			actualSize,
			expectedSize,
		)
	}

	// Atomically promote verified restore root (normalized uniformly to the volume root for
	// both restic and borg, or the staging directory for xfs-reflink) into RestoreTarget.
	if restoreTargetExistedEmpty {
		if err := os.Remove(absRestoreTarget); err != nil {
			return RestoreResult{}, fmt.Errorf("replace empty restore_target %q: %w", absRestoreTarget, err)
		}
	}
	if err := rejectSymlinkTargetOrDir(absRestoreTarget); err != nil {
		return RestoreResult{}, err
	}
	if err := os.Rename(promoteDir, absRestoreTarget); err != nil {
		return RestoreResult{}, fmt.Errorf("promote verified restore to %q: %w", absRestoreTarget, err)
	}
	if filepath.Clean(promoteDir) == filepath.Clean(stagingDir) {
		removeStaging = false
	}
	if err := syncDir(parentDir); err != nil {
		return RestoreResult{}, fmt.Errorf("sync restore parent directory %q: %w", parentDir, err)
	}

	nowFn := req.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	verifiedAt := nowFn().UTC()

	if req.Store != nil {
		if err := markSnapshotVerified(ctx, req.Store, req.SandboxID, req.SnapshotID, verifiedAt); err != nil {
			return RestoreResult{}, fmt.Errorf("mark snapshot %q verified in sqlite: %w", req.SnapshotID, err)
		}
	}

	return RestoreResult{
		SnapshotID:    req.SnapshotID,
		SandboxID:     req.SandboxID,
		Method:        method,
		RestoreTarget: absRestoreTarget,
		SizeBytes:     actualSize,
		Checksum:      actualChecksum,
		VerifiedAt:    verifiedAt,
	}, nil
}

// PruneSnapshots enforces retention_days (1..365) on backup snapshots for a sandbox,
// using a single authoritative cutoff (Now - retention_days) across both the backing
// restic/borg/xfs-reflink store and SQLite backup_snapshots.
func (m *Manager) PruneSnapshots(ctx context.Context, req PruneSnapshotsRequest) (PruneSnapshotsResult, error) {
	if err := ctx.Err(); err != nil {
		return PruneSnapshotsResult{}, err
	}

	if !IsValidSandboxID(req.SandboxID) {
		return PruneSnapshotsResult{}, fmt.Errorf("%w: invalid sandbox_id %q", ErrInvalidInput, req.SandboxID)
	}

	method := strings.TrimSpace(req.Method)
	if method == "" {
		method = DefaultBackupMethod
	}
	if err := validateBackupMethod(method); err != nil {
		return PruneSnapshotsResult{}, err
	}

	retentionDays := req.RetentionDays
	if retentionDays == 0 {
		retentionDays = DefaultBackupRetentionDays
	}
	if retentionDays < MinBackupRetentionDays || retentionDays > MaxBackupRetentionDays {
		return PruneSnapshotsResult{}, fmt.Errorf(
			"%w: retention_days %d must be between %d and %d",
			ErrInvalidInput,
			retentionDays,
			MinBackupRetentionDays,
			MaxBackupRetentionDays,
		)
	}

	absTargetDir, err := validateNonRootDirPath(req.TargetDir, "target_dir")
	if err != nil {
		return PruneSnapshotsResult{}, err
	}

	var passwordFile string
	if method == BackupMethodRestic || method == BackupMethodBorg {
		passwordFile, err = validatePasswordFile(req.PasswordFile)
		if err != nil {
			return PruneSnapshotsResult{}, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := rejectSymlinkDir(absTargetDir); err != nil {
		return PruneSnapshotsResult{}, err
	}

	nowFn := req.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()
	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)

	res := PruneSnapshotsResult{
		SandboxID:     req.SandboxID,
		Method:        method,
		RetentionDays: retentionDays,
		Cutoff:        cutoff,
	}

	// Storeless pruning: enumerate sandbox-owned snapshots with timestamps and enforce
	// the exact Now - retention_days cutoff (never relative --keep-within, F10).
	if req.Store == nil {
		switch method {
		case BackupMethodRestic:
			pruned, kept, err := m.pruneResticRepoByCutoff(ctx, absTargetDir, req.SandboxID, passwordFile, cutoff)
			res.Pruned = pruned
			res.Kept = kept
			if err != nil {
				return res, err
			}
		case BackupMethodBorg:
			pruned, kept, err := m.pruneBorgRepoByCutoff(ctx, absTargetDir, req.SandboxID, passwordFile, cutoff)
			res.Pruned = pruned
			res.Kept = kept
			if err != nil {
				return res, err
			}
		case BackupMethodXFSReflink:
			pruned, kept, err := pruneXFSReflinkDirByMTime(absTargetDir, req.SandboxID, cutoff)
			res.Pruned = pruned
			res.Kept = kept
			if err != nil {
				return res, err
			}
		}
		return res, nil
	}

	// Authoritative Store-backed pruning: compute the exact expired snapshot set once
	// against Now - retention_days, remove those exact snapshots from the backend first,
	// and only then remove their SQLite metadata rows.
	snaps, err := req.Store.ListBackupSnapshots(ctx, req.SandboxID)
	if err != nil {
		return res, fmt.Errorf("list backup snapshots for pruning: %w", err)
	}

	var expired []db.BackupSnapshot
	for _, snap := range snaps {
		if snap.Method != method {
			continue
		}
		if snap.CreatedAt.UTC().Before(cutoff) {
			expired = append(expired, snap)
		} else {
			res.Kept = append(res.Kept, snap.SnapshotID)
		}
	}

	if len(expired) == 0 {
		return res, nil
	}

	switch method {
	case BackupMethodRestic:
		expiredIDs := make([]string, len(expired))
		for i, snap := range expired {
			expiredIDs[i] = snap.SnapshotID
		}
		if err := m.forgetResticSnapshotsIdempotent(ctx, absTargetDir, passwordFile, expiredIDs); err != nil {
			return res, err
		}
		for _, snap := range expired {
			if err := deleteBackupSnapshotRow(ctx, req.Store, req.SandboxID, snap.SnapshotID); err != nil {
				return res, fmt.Errorf("delete expired backup snapshot %q from sqlite: %w", snap.SnapshotID, err)
			}
			res.Pruned = append(res.Pruned, snap.SnapshotID)
		}
	case BackupMethodBorg:
		for _, snap := range expired {
			if err := m.deleteBorgArchiveIdempotent(ctx, absTargetDir, passwordFile, snap.SnapshotID); err != nil {
				return res, err
			}
			if err := deleteBackupSnapshotRow(ctx, req.Store, req.SandboxID, snap.SnapshotID); err != nil {
				return res, fmt.Errorf("delete expired backup snapshot %q from sqlite: %w", snap.SnapshotID, err)
			}
			res.Pruned = append(res.Pruned, snap.SnapshotID)
		}
	case BackupMethodXFSReflink:
		for _, snap := range expired {
			if err := removeXFSReflinkArtifact(absTargetDir, req.SandboxID, snap.SnapshotID); err != nil {
				return res, err
			}
			if err := deleteBackupSnapshotRow(ctx, req.Store, req.SandboxID, snap.SnapshotID); err != nil {
				return res, fmt.Errorf("delete expired backup snapshot %q from sqlite: %w", snap.SnapshotID, err)
			}
			res.Pruned = append(res.Pruned, snap.SnapshotID)
		}
	}

	return res, nil
}

// BackupControlPlane executes an online crash-consistent backup of control.db via
// SQLite VACUUM INTO alongside the validated owners.json custody mirror, staging
// strictly off /tmp.
func (m *Manager) BackupControlPlane(ctx context.Context, req ControlPlaneBackupRequest) (ControlPlaneBackupResult, error) {
	if err := ctx.Err(); err != nil {
		return ControlPlaneBackupResult{}, err
	}

	if req.Store == nil && strings.TrimSpace(req.DBPath) == "" {
		return ControlPlaneBackupResult{}, fmt.Errorf("%w: either store or db_path is required for control-plane backup", ErrInvalidInput)
	}

	absTargetDir, err := validateNonRootDirPath(req.TargetDir, "target_dir")
	if err != nil {
		return ControlPlaneBackupResult{}, err
	}

	var absDBPath string
	if strings.TrimSpace(req.DBPath) != "" {
		absDBPath, err = validateFilePath(req.DBPath)
		if err != nil {
			return ControlPlaneBackupResult{}, fmt.Errorf("db_path: %w", err)
		}
	}

	var absOwnersPath string
	if strings.TrimSpace(req.OwnersPath) != "" {
		absOwnersPath, err = validateFilePath(req.OwnersPath)
		if err != nil {
			return ControlPlaneBackupResult{}, fmt.Errorf("owners_path: %w", err)
		}
	}

	var absStagingRoot string
	if strings.TrimSpace(req.StagingDir) != "" {
		absStagingRoot, err = validateNonRootDirPath(req.StagingDir, "staging_dir")
		if err != nil {
			return ControlPlaneBackupResult{}, err
		}
	}

	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method == "" {
		method = BackupMethodLocal
	}
	if isForbiddenRawBackupMethod(method) {
		return ControlPlaneBackupResult{}, fmt.Errorf("%w: backup method %q is forbidden", ErrRawLiveCopyForbidden, req.Method)
	}
	switch method {
	case BackupMethodLocal, BackupMethodRestic, BackupMethodBorg:
	default:
		return ControlPlaneBackupResult{}, fmt.Errorf("%w: %q (expected local, restic, or borg)", ErrBackupMethodUnsupported, req.Method)
	}

	var passwordFile string
	if method == BackupMethodRestic || method == BackupMethodBorg {
		passwordFile, err = validatePasswordFile(req.PasswordFile)
		if err != nil {
			return ControlPlaneBackupResult{}, err
		}
	}

	nowFn := req.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	createdAt := nowFn().UTC()

	snapshotID := strings.TrimSpace(req.SnapshotID)
	if snapshotID != "" {
		if method == BackupMethodRestic {
			return ControlPlaneBackupResult{}, fmt.Errorf("%w: snapshot_id must be omitted for restic control-plane backups", ErrInvalidInput)
		}
		if !isValidSnapshotID(snapshotID) {
			return ControlPlaneBackupResult{}, fmt.Errorf("%w: invalid snapshot_id %q", ErrInvalidInput, snapshotID)
		}
	} else if method != BackupMethodRestic {
		var nonce [4]byte
		if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
			return ControlPlaneBackupResult{}, fmt.Errorf("generate control-plane snapshot nonce: %w", err)
		}
		if method == BackupMethodBorg {
			snapshotID = fmt.Sprintf("control-plane:%s-%s", createdAt.Format("20060102T150405Z"), hex.EncodeToString(nonce[:]))
		} else {
			snapshotID = fmt.Sprintf("cp-%s-%s", createdAt.Format("20060102T150405Z"), hex.EncodeToString(nonce[:]))
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := rejectSymlinkDir(absTargetDir); err != nil {
		return ControlPlaneBackupResult{}, err
	}
	if absDBPath != "" {
		if pathsOverlap(absTargetDir, absDBPath) {
			return ControlPlaneBackupResult{}, fmt.Errorf("%w: target_dir %q must not overlap db_path %q", ErrInvalidInput, absTargetDir, absDBPath)
		}
		if err := rejectSymlinkTargetAndDir(absDBPath, filepath.Dir(absDBPath)); err != nil {
			return ControlPlaneBackupResult{}, err
		}
		exists, existErr := regularFileExistsNoSymlink(absDBPath)
		if existErr != nil {
			return ControlPlaneBackupResult{}, existErr
		}
		if !exists {
			return ControlPlaneBackupResult{}, fmt.Errorf("%w: control.db %q does not exist", ErrInvalidInput, absDBPath)
		}
	}
	if absOwnersPath != "" {
		if pathsOverlap(absTargetDir, absOwnersPath) {
			return ControlPlaneBackupResult{}, fmt.Errorf("%w: target_dir %q must not overlap owners_path %q", ErrInvalidInput, absTargetDir, absOwnersPath)
		}
		if err := rejectSymlinkTargetAndDir(absOwnersPath, filepath.Dir(absOwnersPath)); err != nil {
			return ControlPlaneBackupResult{}, err
		}
	}
	if absStagingRoot != "" {
		if err := rejectSymlinkDir(absStagingRoot); err != nil {
			return ControlPlaneBackupResult{}, err
		}
	}

	if err := ensureSecureDir(absTargetDir, 0o700); err != nil {
		return ControlPlaneBackupResult{}, err
	}

	var stagingDir string
	if method == BackupMethodLocal {
		cpDir := filepath.Join(absTargetDir, "control-plane")
		if err := ensureSecureDir(cpDir, 0o700); err != nil {
			return ControlPlaneBackupResult{}, err
		}
		destDir := filepath.Join(cpDir, snapshotID)
		if _, statErr := os.Lstat(destDir); statErr == nil {
			return ControlPlaneBackupResult{}, fmt.Errorf("%w: control-plane snapshot %q already exists", ErrInvalidInput, destDir)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return ControlPlaneBackupResult{}, fmt.Errorf("lstat control-plane snapshot %q: %w", destDir, statErr)
		}
		stagingDir, err = os.MkdirTemp(cpDir, ".anvil-control-plane-*")
		if err != nil {
			return ControlPlaneBackupResult{}, fmt.Errorf("create control-plane staging dir in %q: %w", cpDir, err)
		}
	} else {
		stagingDir, err = createOffTmpStagingDir(absTargetDir, absStagingRoot, ".anvil-control-plane-*")
		if err != nil {
			return ControlPlaneBackupResult{}, err
		}
	}
	removeStaging := true
	defer func() {
		if removeStaging {
			_ = removeAllForce(stagingDir)
		}
	}()
	if err := os.Chmod(stagingDir, 0o700); err != nil {
		return ControlPlaneBackupResult{}, fmt.Errorf("chmod control-plane staging dir %q: %w", stagingDir, err)
	}

	// Step 1: Online crash-consistent SQLite VACUUM INTO stagingDir/control.db.
	stagedDBPath := filepath.Join(stagingDir, "control.db")
	if err := vacuumSQLiteInto(ctx, req.Store, absDBPath, stagedDBPath); err != nil {
		return ControlPlaneBackupResult{}, err
	}
	if err := os.Chmod(stagedDBPath, 0o600); err != nil {
		return ControlPlaneBackupResult{}, fmt.Errorf("chmod backed up control.db %q: %w", stagedDBPath, err)
	}
	if err := syncFile(stagedDBPath); err != nil {
		return ControlPlaneBackupResult{}, fmt.Errorf("fsync backed up control.db %q: %w", stagedDBPath, err)
	}
	dbChecksum, dbSizeBytes, err := hashRegularFile(stagedDBPath)
	if err != nil {
		return ControlPlaneBackupResult{}, fmt.Errorf("hash backed up control.db %q: %w", stagedDBPath, err)
	}

	// Step 2: Validate and copy owners.json when provided and present.
	var (
		ownersIncluded  bool
		ownersChecksum  string
		ownersSizeBytes int64
	)
	if absOwnersPath != "" {
		exists, existErr := regularFileExistsNoSymlink(absOwnersPath)
		if existErr != nil {
			return ControlPlaneBackupResult{}, existErr
		}
		if exists {
			if _, readErr := db.ReadOwnersMirror(absOwnersPath); readErr != nil {
				if errors.Is(readErr, db.ErrSymlinkPath) {
					return ControlPlaneBackupResult{}, fmt.Errorf("%w: %v", ErrSymlinkPath, readErr)
				}
				return ControlPlaneBackupResult{}, fmt.Errorf("validate owners.json for control-plane backup: %w", readErr)
			}
			rawOwners, readErr := readRegularBounded(absOwnersPath, 16<<20)
			if readErr != nil {
				return ControlPlaneBackupResult{}, fmt.Errorf("read owners.json for control-plane backup: %w", readErr)
			}
			stagedOwnersPath := filepath.Join(stagingDir, "owners.json")
			if err := writeAtomicFile(stagedOwnersPath, rawOwners, 0o600); err != nil {
				return ControlPlaneBackupResult{}, fmt.Errorf("stage owners.json backup: %w", err)
			}
			ownersChecksum, ownersSizeBytes, err = hashRegularFile(stagedOwnersPath)
			if err != nil {
				return ControlPlaneBackupResult{}, fmt.Errorf("hash staged owners.json: %w", err)
			}
			ownersIncluded = true
		}
	}

	treeChecksum, totalSizeBytes, err := hashDirectoryTree(stagingDir)
	if err != nil {
		return ControlPlaneBackupResult{}, fmt.Errorf("hash staged control-plane snapshot: %w", err)
	}

	result := ControlPlaneBackupResult{
		SnapshotID:      snapshotID,
		Method:          method,
		CreatedAt:       createdAt,
		DBChecksum:      dbChecksum,
		DBSizeBytes:     dbSizeBytes,
		OwnersChecksum:  ownersChecksum,
		OwnersSizeBytes: ownersSizeBytes,
		OwnersIncluded:  ownersIncluded,
		Checksum:        treeChecksum,
		SizeBytes:       totalSizeBytes,
	}

	switch method {
	case BackupMethodLocal:
		cpDir := filepath.Join(absTargetDir, "control-plane")
		destDir := filepath.Join(cpDir, snapshotID)
		if err := rejectSymlinkTargetOrDir(destDir); err != nil {
			return ControlPlaneBackupResult{}, err
		}
		if err := os.Rename(stagingDir, destDir); err != nil {
			return ControlPlaneBackupResult{}, fmt.Errorf("commit control-plane snapshot %q: %w", destDir, err)
		}
		removeStaging = false
		if err := syncDir(cpDir); err != nil {
			return ControlPlaneBackupResult{}, fmt.Errorf("sync control-plane snapshot dir %q: %w", cpDir, err)
		}
		result.ArtifactPath = destDir
		result.DBBackupPath = filepath.Join(destDir, "control.db")
		if ownersIncluded {
			result.OwnersBackupPath = filepath.Join(destDir, "owners.json")
		}
	case BackupMethodRestic:
		repoConfig := filepath.Join(absTargetDir, "config")
		hasConfig, cfgErr := regularFileExistsNoSymlink(repoConfig)
		if cfgErr != nil {
			return ControlPlaneBackupResult{}, cfgErr
		}
		if !hasConfig {
			if _, initErr := m.runRestic(ctx, passwordFile, "-r", absTargetDir, "init"); initErr != nil {
				return ControlPlaneBackupResult{}, fmt.Errorf("initialize restic repository %q: %w", absTargetDir, initErr)
			}
		}
		out, bkErr := m.runRestic(
			ctx,
			passwordFile,
			"-r", absTargetDir,
			"backup",
			"--json",
			"--tag", "anvil-bench",
			"--tag", "control-plane",
			"--",
			stagingDir,
		)
		if bkErr != nil {
			return ControlPlaneBackupResult{}, fmt.Errorf("run restic control-plane backup: %w", bkErr)
		}
		resticSnapID := parseResticSummarySnapshotID(out)
		if !isValidSnapshotID(resticSnapID) {
			return ControlPlaneBackupResult{}, fmt.Errorf("%w: restic control-plane backup JSON summary missing valid snapshot_id", ErrInvalidInput)
		}
		result.SnapshotID = resticSnapID
		result.ArtifactPath = absTargetDir
	case BackupMethodBorg:
		repoConfig := filepath.Join(absTargetDir, "config")
		hasConfig, cfgErr := regularFileExistsNoSymlink(repoConfig)
		if cfgErr != nil {
			return ControlPlaneBackupResult{}, cfgErr
		}
		if !hasConfig {
			if _, initErr := m.runBorg(ctx, passwordFile, "init", "--encryption=repokey-blake2", "--", absTargetDir); initErr != nil {
				return ControlPlaneBackupResult{}, fmt.Errorf("initialize borg repository %q: %w", absTargetDir, initErr)
			}
		}
		archiveSpec := absTargetDir + "::" + snapshotID
		if _, bkErr := m.runBorg(ctx, passwordFile, "create", "--stats", "--", archiveSpec, stagingDir); bkErr != nil {
			return ControlPlaneBackupResult{}, fmt.Errorf("run borg control-plane backup: %w", bkErr)
		}
		result.ArtifactPath = archiveSpec
	}

	return result, nil
}

// RecoverStaleFreeze checks for a stale .freeze-<sandboxID>.lock marker left beside
// mountTarget after a SIGKILL during fsfreeze -f, issues an idempotent fsfreeze -u
// (ignoring EINVAL when the filesystem is already unfrozen), and removes the lock file.
func (m *Manager) RecoverStaleFreeze(ctx context.Context, mountTarget, sandboxID string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !IsValidSandboxID(sandboxID) {
		return false, fmt.Errorf("%w: invalid sandbox_id %q", ErrInvalidInput, sandboxID)
	}
	absMount, err := validateNonRootDirPath(mountTarget, "mount_target")
	if err != nil {
		return false, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recoverStaleFreezeUnlocked(ctx, absMount, sandboxID)
}

// RecoverStaleFreezes scans mountsDir for any stale .freeze-<id>.lock markers left by
// a prior SIGKILL during fsfreeze -f and recovers each with idempotent fsfreeze -u
// (ignoring EINVAL). Returns the sorted list of recovered sandbox IDs.
func (m *Manager) RecoverStaleFreezes(ctx context.Context, mountsDir string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	absDir, err := validateNonRootDirPath(mountsDir, "mounts_dir")
	if err != nil {
		return nil, err
	}
	if err := rejectSymlinkDir(absDir); err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	entries, err := os.ReadDir(absDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read mounts dir %q for stale freeze locks: %w", absDir, err)
	}

	var (
		recovered []string
		recErrs   []error
	)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return recovered, err
		}
		name := entry.Name()
		if !strings.HasPrefix(name, freezeLockPrefix) || !strings.HasSuffix(name, freezeLockSuffix) {
			continue
		}
		sandboxID := strings.TrimSuffix(strings.TrimPrefix(name, freezeLockPrefix), freezeLockSuffix)
		if !IsValidSandboxID(sandboxID) {
			continue
		}
		mountTarget := filepath.Join(absDir, sandboxID)
		didRecover, recErr := m.recoverStaleFreezeUnlocked(ctx, mountTarget, sandboxID)
		if recErr != nil {
			recErrs = append(recErrs, recErr)
			continue
		}
		if didRecover {
			recovered = append(recovered, sandboxID)
		}
	}
	slices.Sort(recovered)
	return recovered, errors.Join(recErrs...)
}

func (m *Manager) backupRestic(
	ctx context.Context,
	req BackupRequest,
	mountInfo MountInfo,
	createdAt time.Time,
) (BackupResult, error) {
	if !mountInfo.Mounted {
		return BackupResult{}, fmt.Errorf(
			"%w: restic mounted-tree backup requires %q to be mounted",
			ErrVolumeNotMounted,
			req.MountTarget,
		)
	}
	if err := ensureSecureDir(req.TargetDir, 0o700); err != nil {
		return BackupResult{}, err
	}

	repoConfig := filepath.Join(req.TargetDir, "config")
	hasConfig, err := regularFileExistsNoSymlink(repoConfig)
	if err != nil {
		return BackupResult{}, err
	}
	if !hasConfig {
		if _, err := m.runRestic(ctx, req.PasswordFile, "-r", req.TargetDir, "init"); err != nil {
			return BackupResult{}, fmt.Errorf("initialize restic repository %q: %w", req.TargetDir, err)
		}
	}

	out, err := m.runRestic(
		ctx,
		req.PasswordFile,
		"-r", req.TargetDir,
		"backup",
		"--json",
		"--tag", "anvil-bench",
		"--tag", "sandbox:"+req.SandboxID,
		"--",
		req.MountTarget,
	)
	if err != nil {
		return BackupResult{}, fmt.Errorf("run restic mounted-tree backup for %q: %w", req.SandboxID, err)
	}

	// F3: Require the authoritative snapshot_id emitted by restic's JSON summary;
	// never fall back to a synthetic unrestorable ID.
	snapshotID := parseResticSummarySnapshotID(out)
	if !isValidSnapshotID(snapshotID) {
		return BackupResult{}, fmt.Errorf(
			"%w: restic backup JSON summary missing valid snapshot_id",
			ErrInvalidInput,
		)
	}

	// F2: Compute SHA-256 checksum & size from the immutable captured snapshot itself
	// (stream-hashed via restic dump or staged strictly off /tmp), never from the mutable live MountTarget.
	checksum, totalBytes, err := m.digestCapturedResticSnapshot(ctx, req.TargetDir, req.StagingDir, snapshotID, req.PasswordFile, req.MountTarget)
	if err != nil {
		digestErr := fmt.Errorf("digest captured restic snapshot %q: %w", snapshotID, err)
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultUnfreezeTimeout)
		defer cancel()
		if rbErr := m.forgetResticSnapshots(cleanupCtx, req.TargetDir, req.PasswordFile, []string{snapshotID}); rbErr != nil {
			return BackupResult{}, errors.Join(digestErr, fmt.Errorf("rollback restic snapshot %q: %w", snapshotID, rbErr))
		}
		return BackupResult{}, digestErr
	}

	return BackupResult{
		SnapshotID:   snapshotID,
		SandboxID:    req.SandboxID,
		Method:       BackupMethodRestic,
		CreatedAt:    createdAt,
		SizeBytes:    totalBytes,
		Checksum:     checksum,
		Status:       BackupStatusCompleted,
		ArtifactPath: req.TargetDir,
	}, nil
}

func (m *Manager) backupXFSReflink(
	ctx context.Context,
	req BackupRequest,
	mountInfo MountInfo,
	snapshotID string,
	createdAt time.Time,
) (BackupResult, error) {
	imageExists, err := regularFileExistsNoSymlink(req.ImagePath)
	if err != nil {
		return BackupResult{}, err
	}
	if !imageExists {
		return BackupResult{}, fmt.Errorf("%w: ext4 image %q does not exist", ErrInvalidInput, req.ImagePath)
	}

	// F1: Verify MountTarget is backed by ImagePath (when mounted) and prove ImagePath
	// is not attached to any other loop device / mounted elsewhere before freezing or copying.
	if err := m.verifyXFSReflinkBacking(ctx, req, mountInfo); err != nil {
		return BackupResult{}, err
	}

	snapDir := filepath.Join(req.TargetDir, req.SandboxID)
	if err := ensureSecureDir(snapDir, 0o700); err != nil {
		return BackupResult{}, err
	}

	destPath := filepath.Join(snapDir, snapshotID+".ext4")
	if err := rejectTargetSymlinkOrDir(destPath); err != nil {
		return BackupResult{}, err
	}
	if _, statErr := os.Lstat(destPath); statErr == nil {
		return BackupResult{}, fmt.Errorf("%w: snapshot artifact %q already exists", ErrInvalidInput, destPath)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return BackupResult{}, fmt.Errorf("lstat snapshot artifact %q: %w", destPath, statErr)
	}

	tmpPath := filepath.Join(snapDir, "."+snapshotID+".ext4.tmp")
	if err := rejectTargetSymlinkOrDir(tmpPath); err != nil {
		return BackupResult{}, err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := m.copyReflinkCrashConsistent(ctx, req, mountInfo.Mounted, tmpPath); err != nil {
		return BackupResult{}, err
	}

	checksum, sizeBytes, err := hashRegularFile(tmpPath)
	if err != nil {
		return BackupResult{}, fmt.Errorf("checksum xfs-reflink snapshot %q: %w", tmpPath, err)
	}

	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return BackupResult{}, fmt.Errorf("chmod snapshot %q: %w", tmpPath, err)
	}
	if err := rejectTargetSymlinkOrDir(destPath); err != nil {
		return BackupResult{}, err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return BackupResult{}, fmt.Errorf("commit xfs-reflink snapshot %q: %w", destPath, err)
	}
	cleanupTmp = false
	if err := syncDir(snapDir); err != nil {
		return BackupResult{}, fmt.Errorf("sync snapshot directory %q: %w", snapDir, err)
	}

	return BackupResult{
		SnapshotID:   snapshotID,
		SandboxID:    req.SandboxID,
		Method:       BackupMethodXFSReflink,
		CreatedAt:    createdAt,
		SizeBytes:    sizeBytes,
		Checksum:     checksum,
		Status:       BackupStatusCompleted,
		ArtifactPath: destPath,
	}, nil
}

// verifyXFSReflinkBacking proves fail-closed that an xfs-reflink snapshot cannot copy a
// live mounted ext4 image without freezing its exact filesystem:
//   - Always queries `losetup -n -O NAME -j <ImagePath>` to discover all loop devices attached
//     to ImagePath.
//   - If MountTarget is not mounted, fails closed with ErrRawLiveCopyForbidden whenever ANY
//     loop device is still attached to ImagePath.
//   - If MountTarget is mounted, verifies FSType == "ext4", verifies MountTarget's source
//     backs ImagePath (`losetup -n -O BACK-FILE <loopDev>`), and fails closed if ImagePath
//     is attached to any other loop device.
func (m *Manager) verifyXFSReflinkBacking(ctx context.Context, req BackupRequest, mountInfo MountInfo) error {
	attachedOut, err := m.sys.RunCommand(ctx, "losetup", "-n", "-O", "NAME", "-j", req.ImagePath)
	if err != nil {
		return fmt.Errorf("inspect loop devices backing %q: %w", req.ImagePath, err)
	}
	var attachedLoops []string
	for _, line := range strings.Split(string(attachedOut), "\n") {
		dev := strings.TrimSpace(line)
		if dev != "" {
			attachedLoops = append(attachedLoops, filepath.Clean(dev))
		}
	}

	if !mountInfo.Mounted {
		if len(attachedLoops) > 0 {
			return fmt.Errorf(
				"%w: image_path %q is attached to loop device(s) %v while mount_target %q is not mounted (refusing unguarded reflink copy)",
				ErrRawLiveCopyForbidden,
				req.ImagePath,
				attachedLoops,
				req.MountTarget,
			)
		}
		return nil
	}

	if mountInfo.FSType != "ext4" {
		return fmt.Errorf(
			"%w: mount_target %q has fstype %q, expected \"ext4\" backing %q",
			ErrRawLiveCopyForbidden,
			req.MountTarget,
			mountInfo.FSType,
			req.ImagePath,
		)
	}

	src := strings.TrimSpace(mountInfo.Source)
	if src == "" {
		return fmt.Errorf("%w: mount_target %q reported empty mount source", ErrRawLiveCopyForbidden, req.MountTarget)
	}
	cleanSrc := filepath.Clean(src)

	if cleanSrc == req.ImagePath {
		if len(attachedLoops) > 0 {
			return fmt.Errorf(
				"%w: image_path %q has additional attached loop device(s) %v",
				ErrRawLiveCopyForbidden,
				req.ImagePath,
				attachedLoops,
			)
		}
		return nil
	}

	if !strings.HasPrefix(cleanSrc, "/dev/loop") {
		return fmt.Errorf(
			"%w: mount_target %q source %q is not a loop device backing %q",
			ErrRawLiveCopyForbidden,
			req.MountTarget,
			cleanSrc,
			req.ImagePath,
		)
	}

	backOut, err := m.sys.RunCommand(ctx, "losetup", "-n", "-O", "BACK-FILE", cleanSrc)
	if err != nil {
		return fmt.Errorf("inspect loop backing file for %q: %w", cleanSrc, err)
	}
	backFile := strings.TrimSpace(string(backOut))
	if backFile == "" || filepath.Clean(backFile) != req.ImagePath {
		return fmt.Errorf(
			"%w: mount_target %q loop device %q backs %q, expected %q",
			ErrRawLiveCopyForbidden,
			req.MountTarget,
			cleanSrc,
			backFile,
			req.ImagePath,
		)
	}

	if len(attachedLoops) != 1 || attachedLoops[0] != cleanSrc {
		return fmt.Errorf(
			"%w: image_path %q attached loop devices %v do not match mount_target %q source %q",
			ErrRawLiveCopyForbidden,
			req.ImagePath,
			attachedLoops,
			req.MountTarget,
			cleanSrc,
		)
	}

	return nil
}

// copyReflinkCrashConsistent executes .freeze-<id>.lock creation -> fsfreeze -f <mountTarget>
// -> cp --reflink=always <imagePath> <dstPath> -> guaranteed fsfreeze -u <mountTarget> + lock
// removal in defer using context.WithoutCancel(ctx) with a bounded timeout so guest writes are
// always unfrozen even on copy failure or caller cancellation. If SIGKILL interrupts the process
// while frozen, the persisted .freeze-<id>.lock triggers idempotent fsfreeze -u recovery on the
// next startup or backup.
func (m *Manager) copyReflinkCrashConsistent(
	ctx context.Context,
	req BackupRequest,
	isMounted bool,
	dstPath string,
) (retErr error) {
	freezeTimeout := req.FreezeTimeout
	if freezeTimeout <= 0 {
		freezeTimeout = defaultFreezeTimeout
	}
	unfreezeTimeout := req.UnfreezeTimeout
	if unfreezeTimeout <= 0 {
		unfreezeTimeout = defaultUnfreezeTimeout
	}

	freezeCtx, freezeCancel := context.WithTimeout(ctx, freezeTimeout)
	defer freezeCancel()

	lockPath := freezeLockPath(req.MountTarget, req.SandboxID)
	lockCreated := false
	frozen := false
	defer func() {
		if !frozen {
			if lockCreated {
				_ = removeFreezeLock(lockPath)
			}
			return
		}
		unfreezeCtx, unfreezeCancel := context.WithTimeout(context.WithoutCancel(ctx), unfreezeTimeout)
		defer unfreezeCancel()
		if _, unfreezeErr := m.sys.RunCommand(unfreezeCtx, "fsfreeze", "-u", req.MountTarget); unfreezeErr != nil && !isEINVALError(unfreezeErr) {
			wrapped := fmt.Errorf("%w: fsfreeze -u %q: %v", ErrUnfreezeFailed, req.MountTarget, unfreezeErr)
			if retErr != nil {
				retErr = errors.Join(retErr, wrapped)
			} else {
				retErr = wrapped
			}
			// Preserve .freeze-<id>.lock when unfreeze fails so startup/next backup retries recovery.
			return
		}
		if lockCreated {
			if rmErr := removeFreezeLock(lockPath); rmErr != nil {
				if retErr != nil {
					retErr = errors.Join(retErr, rmErr)
				} else {
					retErr = rmErr
				}
			}
		}
	}()

	if isMounted {
		if err := writeFreezeLock(lockPath, req.SandboxID, req.MountTarget, req.Now().UTC()); err != nil {
			return fmt.Errorf("write freeze lock %q: %w", lockPath, err)
		}
		lockCreated = true
		if _, err := m.sys.RunCommand(freezeCtx, "fsfreeze", "-f", req.MountTarget); err != nil {
			return fmt.Errorf("fsfreeze -f %q: %w", req.MountTarget, err)
		}
		frozen = true
	}

	if _, err := m.sys.RunCommand(freezeCtx, "cp", "--reflink=always", req.ImagePath, dstPath); err != nil {
		return fmt.Errorf("xfs reflink copy %q to %q: %w", req.ImagePath, dstPath, err)
	}

	return nil
}

func (m *Manager) backupBorg(
	ctx context.Context,
	req BackupRequest,
	mountInfo MountInfo,
	snapshotID string,
	createdAt time.Time,
) (BackupResult, error) {
	if !mountInfo.Mounted {
		return BackupResult{}, fmt.Errorf(
			"%w: borg mounted-tree backup requires %q to be mounted",
			ErrVolumeNotMounted,
			req.MountTarget,
		)
	}
	if err := ensureSecureDir(req.TargetDir, 0o700); err != nil {
		return BackupResult{}, err
	}

	repoConfig := filepath.Join(req.TargetDir, "config")
	hasConfig, err := regularFileExistsNoSymlink(repoConfig)
	if err != nil {
		return BackupResult{}, err
	}
	if !hasConfig {
		if _, err := m.runBorg(ctx, req.PasswordFile, "init", "--encryption=repokey-blake2", "--", req.TargetDir); err != nil {
			return BackupResult{}, fmt.Errorf("initialize borg repository %q: %w", req.TargetDir, err)
		}
	}

	archiveSpec := req.TargetDir + "::" + snapshotID
	if _, err := m.runBorg(ctx, req.PasswordFile, "create", "--stats", "--", archiveSpec, req.MountTarget); err != nil {
		return BackupResult{}, fmt.Errorf("run borg mounted-tree backup for %q: %w", req.SandboxID, err)
	}

	// F2: Compute SHA-256 checksum & size from the immutable captured Borg archive itself
	// (stream-hashed via borg export-tar - or staged strictly off /tmp), never from the mutable live MountTarget.
	checksum, totalBytes, err := m.digestCapturedBorgSnapshot(ctx, req.TargetDir, req.StagingDir, snapshotID, req.PasswordFile, req.MountTarget)
	if err != nil {
		digestErr := fmt.Errorf("digest captured borg snapshot %q: %w", snapshotID, err)
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultUnfreezeTimeout)
		defer cancel()
		if rbErr := m.deleteBorgArchive(cleanupCtx, req.TargetDir, req.PasswordFile, snapshotID); rbErr != nil {
			return BackupResult{}, errors.Join(digestErr, fmt.Errorf("rollback borg archive %q: %w", snapshotID, rbErr))
		}
		return BackupResult{}, digestErr
	}

	return BackupResult{
		SnapshotID:   snapshotID,
		SandboxID:    req.SandboxID,
		Method:       BackupMethodBorg,
		CreatedAt:    createdAt,
		SizeBytes:    totalBytes,
		Checksum:     checksum,
		Status:       BackupStatusCompleted,
		ArtifactPath: archiveSpec,
	}, nil
}

func (m *Manager) digestCapturedResticSnapshot(
	ctx context.Context,
	repoDir string,
	stagingRoot string,
	snapshotID string,
	passwordFile string,
	mountTarget string,
) (string, int64, error) {
	if _, ok := m.sys.(StreamCommandRunner); ok {
		return m.streamHashTarCommand(ctx, mountTarget, func(cmdCtx context.Context, pw io.Writer) error {
			return m.runResticStream(cmdCtx, passwordFile, pw, "-r", repoDir, "dump", "--archive", "tar", "--", snapshotID, "/")
		})
	}
	stagingDir, err := createOffTmpStagingDir(repoDir, stagingRoot, ".anvil-restic-digest-*")
	if err != nil {
		return "", 0, fmt.Errorf("create restic digest staging dir: %w", err)
	}
	defer func() { _ = removeAllForce(stagingDir) }()
	if err := os.Chmod(stagingDir, 0o700); err != nil {
		return "", 0, fmt.Errorf("chmod restic digest staging dir: %w", err)
	}
	_, checksum, totalBytes, err := m.restoreResticToStaging(ctx, repoDir, snapshotID, passwordFile, mountTarget, stagingDir)
	return checksum, totalBytes, err
}

func (m *Manager) digestCapturedBorgSnapshot(
	ctx context.Context,
	repoDir string,
	stagingRoot string,
	snapshotID string,
	passwordFile string,
	mountTarget string,
) (string, int64, error) {
	archiveSpec := repoDir + "::" + snapshotID
	if _, ok := m.sys.(StreamCommandRunner); ok {
		return m.streamHashTarCommand(ctx, mountTarget, func(cmdCtx context.Context, pw io.Writer) error {
			return m.runBorgStream(cmdCtx, passwordFile, pw, "export-tar", "--", archiveSpec, "-")
		})
	}
	stagingDir, err := createOffTmpStagingDir(repoDir, stagingRoot, ".anvil-borg-digest-*")
	if err != nil {
		return "", 0, fmt.Errorf("create borg digest staging dir: %w", err)
	}
	defer func() { _ = removeAllForce(stagingDir) }()
	if err := os.Chmod(stagingDir, 0o700); err != nil {
		return "", 0, fmt.Errorf("chmod borg digest staging dir: %w", err)
	}
	tarPath := filepath.Join(stagingDir, ".borg-digest.tar")
	if _, err := m.runBorg(ctx, passwordFile, "export-tar", "--", archiveSpec, tarPath); err != nil {
		return "", 0, fmt.Errorf("borg export-tar %q: %w", snapshotID, err)
	}
	return hashTarFile(tarPath, mountTarget)
}

func (m *Manager) streamHashTarCommand(
	ctx context.Context,
	mountTarget string,
	runStream func(cmdCtx context.Context, stdout io.Writer) error,
) (string, int64, error) {
	cmdCtx, cmdCancel := context.WithCancel(ctx)
	defer cmdCancel()

	pr, pw := io.Pipe()
	streamErrCh := make(chan error, 1)
	go func() {
		err := runStream(cmdCtx, pw)
		_ = pw.CloseWithError(err)
		streamErrCh <- err
	}()

	checksum, totalBytes, hashErr := hashTarStream(pr, mountTarget)
	if hashErr != nil {
		cmdCancel()
	}
	_ = pr.Close()
	streamErr := <-streamErrCh

	if hashErr != nil {
		if streamErr != nil && !errors.Is(hashErr, ErrRestoreTargetUnsafe) && !errors.Is(hashErr, ErrSymlinkPath) && !errors.Is(streamErr, context.Canceled) {
			return "", 0, streamErr
		}
		return "", 0, hashErr
	}
	if streamErr != nil {
		return "", 0, streamErr
	}
	return checksum, totalBytes, nil
}

// rollbackCapturedSnapshot removes a newly captured snapshot when SQLite registration fails
// so untracked snapshots do not leak silently in the filesystem or backup repository (F7).
func (m *Manager) rollbackCapturedSnapshot(ctx context.Context, req BackupRequest, res BackupResult) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultUnfreezeTimeout)
	defer cancel()

	switch req.Method {
	case BackupMethodXFSReflink:
		if res.ArtifactPath == "" {
			return nil
		}
		if err := os.Remove(res.ArtifactPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("rollback xfs-reflink artifact %q: %w", res.ArtifactPath, err)
		}
		return nil
	case BackupMethodRestic:
		if err := m.forgetResticSnapshots(cleanupCtx, req.TargetDir, req.PasswordFile, []string{res.SnapshotID}); err != nil {
			return fmt.Errorf("rollback untracked restic snapshot %q: %w", res.SnapshotID, err)
		}
		return nil
	case BackupMethodBorg:
		if err := m.deleteBorgArchive(cleanupCtx, req.TargetDir, req.PasswordFile, res.SnapshotID); err != nil {
			return fmt.Errorf("rollback untracked borg archive %q: %w", res.SnapshotID, err)
		}
		return nil
	default:
		return nil
	}
}

func (m *Manager) restoreResticToStaging(
	ctx context.Context,
	repoDir string,
	snapshotID string,
	passwordFile string,
	liveMountTarget string,
	stagingDir string,
) (string, string, int64, error) {
	if _, err := m.runRestic(
		ctx,
		passwordFile,
		"-r", repoDir,
		"restore", snapshotID,
		"--target", stagingDir,
	); err != nil {
		return "", "", 0, fmt.Errorf("restic restore %q: %w", snapshotID, err)
	}

	treeRoot, err := resolveRestoredTreeRoot(stagingDir, liveMountTarget)
	if err != nil {
		return "", "", 0, err
	}
	checksum, sizeBytes, err := hashDirectoryTree(treeRoot)
	if err != nil {
		return "", "", 0, err
	}
	return treeRoot, checksum, sizeBytes, nil
}

func (m *Manager) restoreXFSReflinkToStaging(
	ctx context.Context,
	targetDir string,
	sandboxID string,
	snapshotID string,
	stagingDir string,
) (string, string, int64, error) {
	srcPath := filepath.Join(targetDir, sandboxID, snapshotID+".ext4")
	if err := rejectSymlinkTargetAndDir(srcPath, filepath.Dir(srcPath)); err != nil {
		return "", "", 0, err
	}
	exists, err := regularFileExistsNoSymlink(srcPath)
	if err != nil {
		return "", "", 0, err
	}
	if !exists {
		return "", "", 0, fmt.Errorf("%w: snapshot file %q", ErrSnapshotNotFound, srcPath)
	}

	dstPath := filepath.Join(stagingDir, snapshotID+".ext4")
	if _, err := m.sys.RunCommand(ctx, "cp", "--reflink=auto", srcPath, dstPath); err != nil {
		return "", "", 0, fmt.Errorf("restore xfs-reflink snapshot %q: %w", snapshotID, err)
	}
	checksum, sizeBytes, err := hashRegularFile(dstPath)
	if err != nil {
		return "", "", 0, err
	}
	return stagingDir, checksum, sizeBytes, nil
}

func (m *Manager) restoreBorgToStaging(
	ctx context.Context,
	repoDir string,
	snapshotID string,
	passwordFile string,
	liveMountTarget string,
	stagingDir string,
) (string, string, int64, error) {
	archiveSpec := repoDir + "::" + snapshotID
	extractDir := filepath.Join(stagingDir, "restored")
	if err := ensureSecureDir(extractDir, 0o700); err != nil {
		return "", "", 0, err
	}

	if _, ok := m.sys.(StreamCommandRunner); ok {
		cmdCtx, cmdCancel := context.WithCancel(ctx)
		defer cmdCancel()

		pr, pw := io.Pipe()
		streamErrCh := make(chan error, 1)
		go func() {
			err := m.runBorgStream(cmdCtx, passwordFile, pw, "export-tar", "--", archiveSpec, "-")
			_ = pw.CloseWithError(err)
			streamErrCh <- err
		}()

		extractErr := extractTarReaderSafely(pr, extractDir, liveMountTarget)
		if extractErr != nil {
			cmdCancel()
		}
		_ = pr.Close()
		streamErr := <-streamErrCh
		if extractErr != nil {
			if streamErr != nil && !errors.Is(extractErr, ErrRestoreTargetUnsafe) && !errors.Is(extractErr, ErrSymlinkPath) && !errors.Is(streamErr, context.Canceled) {
				return "", "", 0, fmt.Errorf("borg export-tar %q: %w", snapshotID, streamErr)
			}
			return "", "", 0, fmt.Errorf("extract borg restore archive %q: %w", snapshotID, extractErr)
		}
		if streamErr != nil {
			return "", "", 0, fmt.Errorf("borg export-tar %q: %w", snapshotID, streamErr)
		}
	} else {
		tarPath := filepath.Join(stagingDir, ".borg-restore.tar")
		if _, err := m.runBorg(ctx, passwordFile, "export-tar", "--", archiveSpec, tarPath); err != nil {
			return "", "", 0, fmt.Errorf("borg export-tar %q: %w", snapshotID, err)
		}
		if err := extractTarSafelyWithSubtree(tarPath, extractDir, liveMountTarget); err != nil {
			return "", "", 0, fmt.Errorf("extract borg restore archive %q: %w", snapshotID, err)
		}
		if err := os.Remove(tarPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", "", 0, fmt.Errorf("cleanup temporary borg archive %q: %w", tarPath, err)
		}
	}

	treeRoot, err := resolveRestoredTreeRoot(extractDir, liveMountTarget)
	if err != nil {
		return "", "", 0, err
	}
	checksum, sizeBytes, err := hashDirectoryTree(treeRoot)
	if err != nil {
		return "", "", 0, err
	}
	return treeRoot, checksum, sizeBytes, nil
}

func (m *Manager) forgetResticSnapshots(ctx context.Context, repoDir, passwordFile string, snapshotIDs []string) error {
	if len(snapshotIDs) == 0 {
		return nil
	}
	args := make([]string, 0, 5+len(snapshotIDs))
	args = append(args, "-r", repoDir, "forget", "--prune", "--")
	args = append(args, snapshotIDs...)
	if _, err := m.runRestic(ctx, passwordFile, args...); err != nil {
		return fmt.Errorf("forget restic snapshots %v: %w", snapshotIDs, err)
	}
	return nil
}

// forgetResticSnapshotsIdempotent forgets expired snapshots while treating snapshots
// already missing remotely as idempotent success (never masking missing repositories
// or transport/lock errors).
func (m *Manager) forgetResticSnapshotsIdempotent(ctx context.Context, repoDir, passwordFile string, snapshotIDs []string) error {
	if len(snapshotIDs) == 0 {
		return nil
	}
	err := m.forgetResticSnapshots(ctx, repoDir, passwordFile, snapshotIDs)
	if err == nil {
		return nil
	}
	if !isResticSnapshotNotFoundErr(err) {
		return err
	}
	if len(snapshotIDs) == 1 {
		return nil
	}
	for _, id := range snapshotIDs {
		singleErr := m.forgetResticSnapshots(ctx, repoDir, passwordFile, []string{id})
		if singleErr != nil && !isResticSnapshotNotFoundErr(singleErr) {
			return singleErr
		}
	}
	return nil
}

func (m *Manager) pruneResticRepoByCutoff(
	ctx context.Context,
	repoDir, sandboxID, passwordFile string,
	cutoff time.Time,
) (pruned, kept []string, err error) {
	tag := "sandbox:" + sandboxID
	out, err := m.runRestic(ctx, passwordFile, "-r", repoDir, "snapshots", "--json", "--tag", tag)
	if err != nil {
		return nil, nil, fmt.Errorf("list restic snapshots for %q: %w", sandboxID, err)
	}

	var entries []struct {
		ID      string   `json:"id"`
		ShortID string   `json:"short_id"`
		Time    string   `json:"time"`
		Tags    []string `json:"tags"`
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return nil, nil, fmt.Errorf("%w: parse restic snapshots JSON: %v", ErrInvalidInput, err)
		}
	}

	var expiredIDs []string
	for _, entry := range entries {
		if len(entry.Tags) > 0 && !slices.Contains(entry.Tags, tag) {
			continue
		}
		id := strings.TrimSpace(entry.ID)
		if id == "" {
			id = strings.TrimSpace(entry.ShortID)
		}
		if !isValidSnapshotID(id) {
			return nil, nil, fmt.Errorf("%w: restic snapshots JSON returned invalid snapshot id %q", ErrInvalidInput, id)
		}
		ts, parseErr := parseSnapshotTimestamp(entry.Time)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("%w: restic snapshot %q has invalid timestamp %q: %v", ErrInvalidInput, id, entry.Time, parseErr)
		}
		if ts.Before(cutoff) {
			expiredIDs = append(expiredIDs, id)
		} else {
			kept = append(kept, id)
		}
	}

	slices.Sort(expiredIDs)
	slices.Sort(kept)
	if len(expiredIDs) == 0 {
		return nil, kept, nil
	}
	if err := m.forgetResticSnapshots(ctx, repoDir, passwordFile, expiredIDs); err != nil {
		return nil, kept, err
	}
	return expiredIDs, kept, nil
}

func (m *Manager) deleteBorgArchive(ctx context.Context, repoDir, passwordFile, snapshotID string) error {
	archiveSpec := repoDir + "::" + snapshotID
	if _, err := m.runBorg(ctx, passwordFile, "delete", "--", archiveSpec); err != nil {
		return fmt.Errorf("delete borg archive %q: %w", snapshotID, err)
	}
	return nil
}

func (m *Manager) deleteBorgArchiveIdempotent(ctx context.Context, repoDir, passwordFile, snapshotID string) error {
	err := m.deleteBorgArchive(ctx, repoDir, passwordFile, snapshotID)
	if err != nil && isBorgArchiveNotFoundErr(err) {
		return nil
	}
	return err
}

func (m *Manager) pruneBorgRepoByCutoff(
	ctx context.Context,
	repoDir, sandboxID, passwordFile string,
	cutoff time.Time,
) (pruned, kept []string, err error) {
	// ":" is disallowed in SandboxID, so "sbx:<sandboxID>:*" cannot match sibling
	// hyphenated sandboxes such as "alice" vs "alice-dev".
	wantPrefix := borgSandboxPrefix + sandboxID + ":"
	globPattern := wantPrefix + "*"
	out, err := m.runBorg(ctx, passwordFile, "list", "--json", "--glob-archives", globPattern, "--", repoDir)
	if err != nil {
		return nil, nil, fmt.Errorf("list borg archives for %q: %w", sandboxID, err)
	}

	var payload struct {
		Archives []struct {
			Name    string `json:"name"`
			Archive string `json:"archive"`
			Start   string `json:"start"`
			Time    string `json:"time"`
		} `json:"archives"`
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, &payload); err != nil {
			return nil, nil, fmt.Errorf("%w: parse borg list JSON: %v", ErrInvalidInput, err)
		}
	}

	var expiredIDs []string
	for _, a := range payload.Archives {
		name := strings.TrimSpace(a.Name)
		if name == "" {
			name = strings.TrimSpace(a.Archive)
		}
		if !strings.HasPrefix(name, wantPrefix) || !isValidSnapshotID(name) {
			continue
		}
		rawTime := strings.TrimSpace(a.Time)
		if rawTime == "" {
			rawTime = strings.TrimSpace(a.Start)
		}
		ts, parseErr := parseSnapshotTimestamp(rawTime)
		if parseErr != nil {
			return nil, nil, fmt.Errorf("%w: borg archive %q has invalid timestamp %q: %v", ErrInvalidInput, name, rawTime, parseErr)
		}
		if ts.Before(cutoff) {
			expiredIDs = append(expiredIDs, name)
		} else {
			kept = append(kept, name)
		}
	}

	slices.Sort(expiredIDs)
	slices.Sort(kept)
	for _, id := range expiredIDs {
		if err := m.deleteBorgArchiveIdempotent(ctx, repoDir, passwordFile, id); err != nil {
			return pruned, kept, err
		}
		pruned = append(pruned, id)
	}
	return pruned, kept, nil
}

// runRestic invokes restic with --retry-lock, passing credentials strictly via
// RESTIC_PASSWORD_FILE in env when SystemOps implements EnvCommandRunner, or via
// --password-file=<path> reference (never placing any password secret in argv).
func (m *Manager) runRestic(ctx context.Context, passwordFile string, args ...string) ([]byte, error) {
	lockArgs := make([]string, 0, len(args)+2)
	lockArgs = append(lockArgs, "--retry-lock", defaultResticRetryLock)
	lockArgs = append(lockArgs, args...)

	if runner, ok := m.sys.(EnvCommandRunner); ok {
		env := []string{"RESTIC_PASSWORD_FILE=" + passwordFile}
		return runner.RunCommandWithEnv(ctx, env, "restic", lockArgs...)
	}
	fullArgs := make([]string, 0, len(lockArgs)+2)
	fullArgs = append(fullArgs, "--password-file", passwordFile)
	fullArgs = append(fullArgs, lockArgs...)
	return m.sys.RunCommand(ctx, "restic", fullArgs...)
}

func (m *Manager) runResticStream(ctx context.Context, passwordFile string, stdout io.Writer, args ...string) error {
	runner, ok := m.sys.(StreamCommandRunner)
	if !ok {
		return fmt.Errorf("%w: streaming restic command requires StreamCommandRunner", ErrInvalidInput)
	}
	lockArgs := make([]string, 0, len(args)+2)
	lockArgs = append(lockArgs, "--retry-lock", defaultResticRetryLock)
	lockArgs = append(lockArgs, args...)
	env := []string{"RESTIC_PASSWORD_FILE=" + passwordFile}
	return runner.RunCommandWithEnvStream(ctx, env, stdout, "restic", lockArgs...)
}

func borgEnvAndArgs(passwordFile string, args []string) ([]string, []string, error) {
	raw, err := readRegularBounded(passwordFile, maxBackupPasswordFileBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: read borg password file: %v", ErrBackupPasswordRequired, err)
	}
	passphrase := strings.TrimRight(string(raw), "\r\n")
	if passphrase == "" {
		return nil, nil, fmt.Errorf("%w: borg password file %q is empty", ErrBackupPasswordRequired, passwordFile)
	}
	env := []string{
		"BORG_PASSPHRASE=" + passphrase,
		"BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=no",
		"BORG_RELOCATED_REPO_ACCESS_IS_OK=no",
	}
	fullArgs := make([]string, 0, len(args)+2)
	if len(args) > 0 {
		fullArgs = append(fullArgs, args[0], "--lock-wait", defaultBorgLockWaitSeconds)
		fullArgs = append(fullArgs, args[1:]...)
	} else {
		fullArgs = append(fullArgs, "--lock-wait", defaultBorgLockWaitSeconds)
	}
	return env, fullArgs, nil
}

// runBorg invokes borg with --lock-wait, passing BORG_PASSPHRASE strictly via process
// environment (never argv).
func (m *Manager) runBorg(ctx context.Context, passwordFile string, args ...string) ([]byte, error) {
	runner, ok := m.sys.(EnvCommandRunner)
	if !ok {
		return nil, fmt.Errorf("%w: borg requires EnvCommandRunner so passphrases are never placed in CLI argv", ErrBackupPasswordRequired)
	}
	env, fullArgs, err := borgEnvAndArgs(passwordFile, args)
	if err != nil {
		return nil, err
	}
	return runner.RunCommandWithEnv(ctx, env, "borg", fullArgs...)
}

func (m *Manager) runBorgStream(ctx context.Context, passwordFile string, stdout io.Writer, args ...string) error {
	runner, ok := m.sys.(StreamCommandRunner)
	if !ok {
		return fmt.Errorf("%w: streaming borg command requires StreamCommandRunner", ErrBackupPasswordRequired)
	}
	env, fullArgs, err := borgEnvAndArgs(passwordFile, args)
	if err != nil {
		return err
	}
	return runner.RunCommandWithEnvStream(ctx, env, stdout, "borg", fullArgs...)
}

func normalizeBackupRequest(req BackupRequest) (BackupRequest, error) {
	if req.AllowRawLiveCopy {
		return BackupRequest{}, fmt.Errorf("%w: AllowRawLiveCopy is strictly forbidden", ErrRawLiveCopyForbidden)
	}

	if !IsValidSandboxID(req.SandboxID) {
		return BackupRequest{}, fmt.Errorf("%w: invalid sandbox_id %q", ErrInvalidInput, req.SandboxID)
	}

	rawMethod := strings.ToLower(strings.TrimSpace(req.Method))
	if rawMethod == "" {
		rawMethod = DefaultBackupMethod
	}
	if isForbiddenRawBackupMethod(rawMethod) {
		return BackupRequest{}, fmt.Errorf("%w: backup method %q is forbidden; use restic, xfs-reflink, or borg", ErrRawLiveCopyForbidden, req.Method)
	}
	if err := validateBackupMethod(rawMethod); err != nil {
		return BackupRequest{}, err
	}
	req.Method = rawMethod

	mountTarget, err := validateNonRootDirPath(req.MountTarget, "mount_target")
	if err != nil {
		return BackupRequest{}, err
	}
	req.MountTarget = mountTarget

	targetDir, err := validateNonRootDirPath(req.TargetDir, "target_dir")
	if err != nil {
		return BackupRequest{}, err
	}
	req.TargetDir = targetDir

	if strings.TrimSpace(req.ImagePath) != "" {
		imgPath, err := validateFilePath(req.ImagePath)
		if err != nil {
			return BackupRequest{}, fmt.Errorf("image_path: %w", err)
		}
		req.ImagePath = imgPath
	} else if req.Method == BackupMethodXFSReflink {
		return BackupRequest{}, fmt.Errorf("%w: image_path is required for xfs-reflink backup", ErrInvalidInput)
	}

	if strings.TrimSpace(req.SourcePath) != "" {
		srcPath, err := validatePathSyntax(req.SourcePath)
		if err != nil {
			return BackupRequest{}, fmt.Errorf("source_path: %w", err)
		}
		req.SourcePath = srcPath
	}

	if strings.TrimSpace(req.StagingDir) != "" {
		stagingDir, err := validateNonRootDirPath(req.StagingDir, "staging_dir")
		if err != nil {
			return BackupRequest{}, err
		}
		req.StagingDir = stagingDir
	}

	if req.Method == BackupMethodRestic || req.Method == BackupMethodBorg {
		pwFile, err := validatePasswordFile(req.PasswordFile)
		if err != nil {
			return BackupRequest{}, err
		}
		req.PasswordFile = pwFile
	}

	// F3: restic assigns its own content-addressed snapshot_id; reject caller-supplied
	// SnapshotID for restic so callers cannot assume an unrestorable custom ID was persisted.
	// F4: every newly created Borg archive MUST carry the sandbox namespace prefix
	// "sbx:<sandboxID>:" so shared repositories maintain strict tenant isolation across
	// both Store-backed and storeless retention pruning.
	if req.SnapshotID != "" {
		if req.Method == BackupMethodRestic {
			return BackupRequest{}, fmt.Errorf("%w: snapshot_id must be omitted for restic backups (restic assigns its own snapshot_id)", ErrInvalidInput)
		}
		if !isValidSnapshotID(req.SnapshotID) {
			return BackupRequest{}, fmt.Errorf("%w: invalid snapshot_id %q", ErrInvalidInput, req.SnapshotID)
		}
		if req.Method == BackupMethodBorg {
			wantPrefix := borgSandboxPrefix + req.SandboxID + ":"
			if !strings.HasPrefix(req.SnapshotID, wantPrefix) || len(req.SnapshotID) == len(wantPrefix) {
				return BackupRequest{}, fmt.Errorf(
					"%w: borg snapshot_id %q must carry sandbox namespace prefix %q",
					ErrInvalidInput,
					req.SnapshotID,
					wantPrefix,
				)
			}
		}
	}

	if req.Now == nil {
		req.Now = func() time.Time { return time.Now().UTC() }
	}

	return req, nil
}

func guardNoRawLiveCopy(req BackupRequest, mountInfo MountInfo) error {
	if req.AllowRawLiveCopy {
		return fmt.Errorf("%w: AllowRawLiveCopy is strictly forbidden", ErrRawLiveCopyForbidden)
	}
	if req.Method == BackupMethodRestic || req.Method == BackupMethodBorg {
		if req.ImagePath != "" && req.MountTarget == req.ImagePath {
			return fmt.Errorf("%w: cannot target ext4 image %q directly with %s", ErrRawLiveCopyForbidden, req.ImagePath, req.Method)
		}
		if req.SourcePath != "" {
			if (req.ImagePath != "" && req.SourcePath == req.ImagePath) || strings.HasSuffix(strings.ToLower(req.SourcePath), ".ext4") {
				if mountInfo.Mounted {
					return fmt.Errorf(
						"%w: refusing to copy live mounted ext4 image %q via %s (use mounted-tree %q or xfs-reflink with fsfreeze)",
						ErrRawLiveCopyForbidden,
						req.SourcePath,
						req.Method,
						req.MountTarget,
					)
				}
				return fmt.Errorf(
					"%w: refusing to target raw ext4 image %q via mounted-tree method %s",
					ErrRawLiveCopyForbidden,
					req.SourcePath,
					req.Method,
				)
			}
			if req.SourcePath != req.MountTarget {
				return fmt.Errorf("%w: source_path %q must match mount_target %q for %s", ErrInvalidInput, req.SourcePath, req.MountTarget, req.Method)
			}
		}
	}
	return nil
}

func isForbiddenRawBackupMethod(method string) bool {
	switch method {
	case "raw", "raw-copy", "raw_copy", "raw-ext4", "raw-ext4-copy", "copy", "cp", "dd":
		return true
	default:
		return false
	}
}

func validateBackupMethod(method string) error {
	switch method {
	case BackupMethodRestic, BackupMethodXFSReflink, BackupMethodBorg:
		return nil
	default:
		if isForbiddenRawBackupMethod(strings.ToLower(strings.TrimSpace(method))) {
			return fmt.Errorf("%w: backup method %q is forbidden", ErrRawLiveCopyForbidden, method)
		}
		return fmt.Errorf("%w: %q (expected restic, xfs-reflink, or borg)", ErrBackupMethodUnsupported, method)
	}
}

func validatePasswordFile(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", fmt.Errorf("%w: password_file must be specified", ErrBackupPasswordRequired)
	}
	absPath, err := validateFilePath(p)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBackupPasswordRequired, err)
	}
	if err := rejectSymlinkTargetAndDir(absPath, filepath.Dir(absPath)); err != nil {
		return "", err
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return "", fmt.Errorf("%w: stat password_file %q: %v", ErrBackupPasswordRequired, absPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: password_file %q is a symlink", ErrSymlinkPath, absPath)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: password_file %q is not a regular file", ErrBackupPasswordRequired, absPath)
	}
	if info.Mode().Perm()&0o007 != 0 {
		return "", fmt.Errorf("%w: password_file %q must not be world-accessible (mode %#o)", ErrBackupPasswordRequired, absPath, info.Mode().Perm())
	}
	if info.Size() <= 0 {
		return "", fmt.Errorf("%w: password_file %q is empty", ErrBackupPasswordRequired, absPath)
	}
	return absPath, nil
}

func validateNonRootDirPath(p, field string) (string, error) {
	absPath, err := validatePathSyntax(p)
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	if absPath == string(filepath.Separator) {
		return "", fmt.Errorf("%w: %s must not be filesystem root", ErrInvalidInput, field)
	}
	return absPath, nil
}

func isValidSnapshotID(id string) bool {
	if len(id) == 0 || len(id) > 128 || strings.TrimSpace(id) != id {
		return false
	}
	if strings.HasPrefix(id, "-") || strings.Contains(id, "..") || strings.Contains(id, "::") {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !isAlphaNum(c) && c != '-' && c != '_' && c != '.' && c != ':' {
			return false
		}
	}
	return true
}

func isValidSHA256Checksum(sum string) bool {
	if !strings.HasPrefix(sum, "sha256:") {
		return false
	}
	hexPart := strings.TrimPrefix(sum, "sha256:")
	if len(hexPart) != 64 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isRawExt4File(mountTarget, imagePath string) bool {
	if imagePath != "" && filepath.Clean(mountTarget) == filepath.Clean(imagePath) {
		return true
	}
	if !strings.HasSuffix(strings.ToLower(mountTarget), ".ext4") {
		return false
	}
	info, err := os.Lstat(mountTarget)
	return err == nil && info.Mode().IsRegular()
}

func rejectSymlinkTargetOrDir(p string) error {
	info, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return rejectSymlinkDir(filepath.Dir(p))
	}
	if err != nil {
		return fmt.Errorf("lstat %q: %w", p, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q is a symlink", ErrSymlinkPath, p)
	}
	return rejectSymlinkDir(filepath.Dir(p))
}

func pathsOverlap(a, b string) bool {
	cleanA := filepath.Clean(a)
	cleanB := filepath.Clean(b)
	return cleanA == cleanB || isStrictSubpath(cleanA, cleanB) || isStrictSubpath(cleanB, cleanA)
}

func verifyIsolatedRestoreTargetAvailable(absRestoreTarget string) (existedEmpty bool, err error) {
	info, err := os.Lstat(absRestoreTarget)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lstat restore_target %q: %w", absRestoreTarget, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: restore_target %q is a symlink", ErrSymlinkPath, absRestoreTarget)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%w: restore_target %q exists and is not a directory", ErrRestoreTargetUnsafe, absRestoreTarget)
	}
	entries, err := os.ReadDir(absRestoreTarget)
	if err != nil {
		return false, fmt.Errorf("read restore_target %q: %w", absRestoreTarget, err)
	}
	if len(entries) > 0 {
		return false, fmt.Errorf("%w: restore_target %q must be empty or non-existent", ErrRestoreTargetUnsafe, absRestoreTarget)
	}
	return true, nil
}

func generateSnapshotID(sandboxID string, createdAt time.Time) (string, error) {
	var nonce [4]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return "", fmt.Errorf("generate snapshot nonce: %w", err)
	}
	return fmt.Sprintf("snap-%s-%s-%s", sandboxID, createdAt.UTC().Format("20060102T150405Z"), hex.EncodeToString(nonce[:])), nil
}

func generateBorgSnapshotID(sandboxID string, createdAt time.Time) (string, error) {
	var nonce [4]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return "", fmt.Errorf("generate borg snapshot nonce: %w", err)
	}
	return fmt.Sprintf("%s%s:%s-%s", borgSandboxPrefix, sandboxID, createdAt.UTC().Format("20060102T150405Z"), hex.EncodeToString(nonce[:])), nil
}

func parseResticSummarySnapshotID(stdout []byte) string {
	for _, line := range bytes.Split(stdout, []byte{'\n'}) {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			continue
		}
		var msg struct {
			MessageType string `json:"message_type"`
			SnapshotID  string `json:"snapshot_id"`
		}
		if err := json.Unmarshal(trimmed, &msg); err != nil {
			continue
		}
		if msg.MessageType == "summary" && strings.TrimSpace(msg.SnapshotID) != "" {
			return strings.TrimSpace(msg.SnapshotID)
		}
	}
	return ""
}

func parseSnapshotTimestamp(raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if ts, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		return ts.UTC(), nil
	}
	// Borg list --json may emit naive UTC ISO-8601 timestamps without timezone suffix.
	if ts, err := time.Parse("2006-01-02T15:04:05.999999999", trimmed); err == nil {
		return ts.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp %q", raw)
}

func hashRegularFile(filePath string) (string, int64, error) {
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return "", 0, fmt.Errorf("%w: %q", ErrSymlinkPath, filePath)
		}
		return "", 0, fmt.Errorf("open %q for hashing: %w", filePath, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", 0, fmt.Errorf("stat %q for hashing: %w", filePath, err)
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%w: %q is not a regular file", ErrInvalidInput, filePath)
	}

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("hash %q: %w", filePath, err)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), n, nil
}

// hashDirectoryTree computes a canonical, order-independent SHA-256 digest and
// regular-file byte total over root without following symlinks. Its per-entry record
// format matches hashTarStream bit-for-bit so streaming tar digests equal restored trees.
func hashDirectoryTree(root string) (string, int64, error) {
	if err := rejectSymlinkDir(root); err != nil {
		return "", 0, err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return "", 0, fmt.Errorf("lstat %q: %w", root, err)
	}
	if !info.IsDir() {
		return "", 0, fmt.Errorf("%w: %q is not a directory", ErrInvalidInput, root)
	}

	recordsByPath := make(map[string]string)
	var totalBytes int64

	var walk func(dir, relPrefix string) error
	walk = func(dir, relPrefix string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("read dir %q: %w", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			fullPath := filepath.Join(dir, name)
			relPath := name
			if relPrefix != "" {
				relPath = relPrefix + "/" + name
			}

			linfo, err := os.Lstat(fullPath)
			if err != nil {
				return fmt.Errorf("lstat %q: %w", fullPath, err)
			}

			switch {
			case linfo.Mode()&os.ModeSymlink != 0:
				target, err := os.Readlink(fullPath)
				if err != nil {
					return fmt.Errorf("readlink %q: %w", fullPath, err)
				}
				recordsByPath[relPath] = "L\x00" + relPath + "\x00" + target + "\x00"
			case linfo.IsDir():
				recordsByPath[relPath] = "D\x00" + relPath + "\x00"
				if err := walk(fullPath, relPath); err != nil {
					return err
				}
			case linfo.Mode().IsRegular():
				f, err := os.OpenFile(fullPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
				if err != nil {
					return fmt.Errorf("open %q: %w", fullPath, err)
				}
				fstat, statErr := f.Stat()
				if statErr != nil {
					_ = f.Close()
					return fmt.Errorf("stat %q: %w", fullPath, statErr)
				}
				if !fstat.Mode().IsRegular() {
					_ = f.Close()
					return fmt.Errorf("%w: %q changed from regular file during backup hash", ErrInvalidInput, fullPath)
				}
				fh := sha256.New()
				n, copyErr := io.Copy(fh, f)
				closeErr := f.Close()
				if copyErr != nil {
					return fmt.Errorf("hash %q: %w", fullPath, copyErr)
				}
				if closeErr != nil {
					return fmt.Errorf("close %q: %w", fullPath, closeErr)
				}
				recordsByPath[relPath] = "F\x00" + relPath + "\x00" + strconv.FormatInt(n, 10) + "\x00" + hex.EncodeToString(fh.Sum(nil)) + "\x00"
				totalBytes += n
			default:
				recordsByPath[relPath] = "S\x00" + relPath + "\x00"
			}
		}
		return nil
	}

	if err := walk(root, ""); err != nil {
		return "", 0, err
	}
	return finalizeTreeDigest(recordsByPath), totalBytes, nil
}

func finalizeTreeDigest(recordsByPath map[string]string) string {
	paths := make([]string, 0, len(recordsByPath))
	for p := range recordsByPath {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	h := sha256.New()
	for _, p := range paths {
		_, _ = io.WriteString(h, recordsByPath[p])
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

type tarRegularDigest struct {
	size       int64
	contentHex string
}

func hashTarFile(tarPath, liveMountTarget string) (string, int64, error) {
	f, err := os.OpenFile(tarPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return "", 0, fmt.Errorf("%w: %q", ErrSymlinkPath, tarPath)
		}
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	return hashTarStream(f, liveMountTarget)
}

// hashTarStream computes the exact same canonical SHA-256 digest and regular-file byte total
// as hashDirectoryTree directly from a streaming tar archive without extracting files to disk
// or staging bytes in /tmp.
func hashTarStream(r io.Reader, liveMountTarget string) (string, int64, error) {
	if strings.TrimSpace(liveMountTarget) == "" {
		return "", 0, fmt.Errorf("%w: live_mount_target is required to stream-hash snapshot archive", ErrInvalidInput)
	}
	relMount := strings.Trim(filepath.ToSlash(filepath.Clean(liveMountTarget)), "/")
	if relMount == "" || relMount == "." {
		return "", 0, fmt.Errorf("%w: invalid live_mount_target %q", ErrInvalidInput, liveMountTarget)
	}
	mountPrefix := relMount + "/"

	recordsByPath := make(map[string]string)
	regMeta := make(map[string]tarRegularDigest)
	var (
		totalBytes    int64
		seenMountRoot bool
	)

	recordParents := func(relPath string) error {
		for dir := path.Dir(relPath); dir != "." && dir != "" && dir != "/"; dir = path.Dir(dir) {
			if existing, exists := recordsByPath[dir]; exists {
				if strings.HasPrefix(existing, "L\x00") {
					return fmt.Errorf("%w: tar archive entry %q traverses symlinked parent %q", ErrSymlinkPath, relPath, dir)
				}
				if !strings.HasPrefix(existing, "D\x00") {
					return fmt.Errorf("%w: tar archive entry %q traverses non-directory parent %q", ErrRestoreTargetUnsafe, relPath, dir)
				}
				continue
			}
			recordsByPath[dir] = "D\x00" + dir + "\x00"
		}
		return nil
	}

	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", 0, err
		}

		// PAX global extended headers ('g') carry archive-wide metadata, not filesystem entries.
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}

		if strings.ContainsRune(hdr.Name, '\x00') || strings.ContainsRune(hdr.Linkname, '\x00') {
			return "", 0, fmt.Errorf("%w: tar archive entry %q contains NUL byte", ErrRestoreTargetUnsafe, hdr.Name)
		}

		cleanName := normalizeTarEntryPath(hdr.Name)
		if cleanName == "." || cleanName == "" {
			continue
		}
		if cleanName == ".." || strings.HasPrefix(cleanName, "../") {
			return "", 0, fmt.Errorf("%w: tar archive entry %q escapes archive root", ErrRestoreTargetUnsafe, hdr.Name)
		}

		if cleanName == relMount {
			if hdr.Typeflag != tar.TypeDir {
				return "", 0, fmt.Errorf("%w: restored mount subpath %q is not a directory", ErrRestoreTargetUnsafe, relMount)
			}
			seenMountRoot = true
			continue
		}
		if !strings.HasPrefix(cleanName, mountPrefix) {
			continue
		}

		seenMountRoot = true
		relPath := strings.TrimPrefix(cleanName, mountPrefix)
		if relPath == "" || relPath == "." {
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := recordParents(relPath); err != nil {
				return "", 0, err
			}
			recordsByPath[relPath] = "D\x00" + relPath + "\x00"
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || hdr.Size > maxTarExtractBytes {
				return "", 0, fmt.Errorf("%w: tar entry %q has invalid size %d", ErrRestoreTargetUnsafe, hdr.Name, hdr.Size)
			}
			fh := sha256.New()
			n, copyErr := io.Copy(fh, io.LimitReader(tr, hdr.Size+1))
			if copyErr != nil {
				return "", 0, copyErr
			}
			if n != hdr.Size {
				return "", 0, fmt.Errorf("%w: tar entry %q size mismatch (%d != %d)", ErrRestoreTargetUnsafe, hdr.Name, n, hdr.Size)
			}
			contentHex := hex.EncodeToString(fh.Sum(nil))
			regMeta[cleanName] = tarRegularDigest{size: n, contentHex: contentHex}
			if err := recordParents(relPath); err != nil {
				return "", 0, err
			}
			recordsByPath[relPath] = "F\x00" + relPath + "\x00" + strconv.FormatInt(n, 10) + "\x00" + contentHex + "\x00"
			totalBytes += n
		case tar.TypeSymlink:
			if err := recordParents(relPath); err != nil {
				return "", 0, err
			}
			recordsByPath[relPath] = "L\x00" + relPath + "\x00" + hdr.Linkname + "\x00"
		case tar.TypeFifo:
			if err := recordParents(relPath); err != nil {
				return "", 0, err
			}
			recordsByPath[relPath] = "S\x00" + relPath + "\x00"
		case tar.TypeLink:
			cleanTarget := normalizeTarEntryPath(hdr.Linkname)
			if cleanTarget == "." || cleanTarget == "" || cleanTarget == ".." || strings.HasPrefix(cleanTarget, "../") || !strings.HasPrefix(cleanTarget, mountPrefix) {
				return "", 0, fmt.Errorf("%w: tar hardlink %q target %q escapes mount subtree", ErrRestoreTargetUnsafe, hdr.Name, hdr.Linkname)
			}
			meta, ok := regMeta[cleanTarget]
			if !ok {
				return "", 0, fmt.Errorf("%w: tar hardlink %q target %q is missing or not a regular file", ErrRestoreTargetUnsafe, hdr.Name, hdr.Linkname)
			}
			regMeta[cleanName] = meta
			if err := recordParents(relPath); err != nil {
				return "", 0, err
			}
			recordsByPath[relPath] = "F\x00" + relPath + "\x00" + strconv.FormatInt(meta.size, 10) + "\x00" + meta.contentHex + "\x00"
			totalBytes += meta.size
		default:
			return "", 0, fmt.Errorf("%w: unsupported tar entry type %q for %q", ErrRestoreTargetUnsafe, hdr.Typeflag, hdr.Name)
		}
	}

	if !seenMountRoot {
		return "", 0, fmt.Errorf("%w: restored mount subpath %q missing in snapshot archive", ErrRestoreTargetUnsafe, relMount)
	}
	return finalizeTreeDigest(recordsByPath), totalBytes, nil
}

func normalizeTarEntryPath(raw string) string {
	trimmed := strings.TrimPrefix(filepath.ToSlash(raw), "/")
	return path.Clean(trimmed)
}

// resolveRestoredTreeRoot strictly resolves the restored mount subtree inside stagingDir
// matching liveMountTarget, failing closed if liveMountTarget is empty or if the expected
// restored subpath is missing or symlinked (F8).
func resolveRestoredTreeRoot(stagingDir, liveMountTarget string) (string, error) {
	if strings.TrimSpace(liveMountTarget) == "" {
		return "", fmt.Errorf("%w: live_mount_target is required to locate restored volume tree", ErrInvalidInput)
	}
	relMount := strings.TrimPrefix(filepath.Clean(liveMountTarget), string(filepath.Separator))
	if relMount == "" || relMount == "." {
		return "", fmt.Errorf("%w: invalid live_mount_target %q", ErrInvalidInput, liveMountTarget)
	}
	candidate := filepath.Join(stagingDir, relMount)
	if !isStrictSubpath(candidate, stagingDir) {
		return "", fmt.Errorf("%w: restored mount subpath %q escapes staging root", ErrRestoreTargetUnsafe, candidate)
	}
	if err := rejectSymlinkDir(candidate); err != nil {
		return "", err
	}
	info, err := os.Lstat(candidate)
	if err != nil {
		return "", fmt.Errorf("%w: restored mount subpath %q missing in snapshot archive: %v", ErrRestoreTargetUnsafe, relMount, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: restored mount subpath %q is a symlink", ErrSymlinkPath, candidate)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: restored mount subpath %q is not a directory", ErrRestoreTargetUnsafe, candidate)
	}
	return candidate, nil
}

func extractTarSafely(tarPath, destDir string) error {
	return extractTarSafelyWithSubtree(tarPath, destDir, "")
}

func extractTarSafelyWithSubtree(tarPath, destDir, isolateMountTarget string) error {
	f, err := os.OpenFile(tarPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%w: %q", ErrSymlinkPath, tarPath)
		}
		return err
	}
	defer func() { _ = f.Close() }()
	return extractTarReaderSafely(f, destDir, isolateMountTarget)
}

func sanitizeTarMode(rawMode int64, defaultPerm os.FileMode) os.FileMode {
	if rawMode == 0 {
		return defaultPerm
	}
	return os.FileMode(rawMode) & 0o777
}

func extractTarReaderSafely(r io.Reader, destDir, isolateMountTarget string) error {
	var isolateRoot string
	if strings.TrimSpace(isolateMountTarget) != "" {
		relMount := strings.TrimPrefix(filepath.Clean(isolateMountTarget), string(filepath.Separator))
		if relMount != "" && relMount != "." {
			isolateRoot = filepath.Join(destDir, relMount)
		}
	}

	type deferredDirMode struct {
		path string
		perm os.FileMode
	}
	var dirModes []deferredDirMode
	extractedRegular := make(map[string]struct{})

	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}

		// PAX global extended headers ('g') carry archive-wide attributes, not files.
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}

		if strings.ContainsRune(hdr.Name, '\x00') || strings.ContainsRune(hdr.Linkname, '\x00') {
			return fmt.Errorf("%w: tar archive entry %q contains NUL byte", ErrRestoreTargetUnsafe, hdr.Name)
		}

		cleanName := filepath.Clean(strings.TrimPrefix(hdr.Name, "/"))
		if cleanName == "." || cleanName == "" {
			continue
		}
		if cleanName == ".." || strings.HasPrefix(cleanName, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%w: tar archive entry %q escapes restore root", ErrRestoreTargetUnsafe, hdr.Name)
		}

		outPath := filepath.Join(destDir, cleanName)
		if !isStrictSubpath(outPath, destDir) {
			return fmt.Errorf("%w: tar archive entry %q escapes restore root", ErrRestoreTargetUnsafe, hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := ensureSecureDir(outPath, 0o700); err != nil {
				return err
			}
			if hdr.Mode != 0 {
				dirModes = append(dirModes, deferredDirMode{
					path: outPath,
					perm: sanitizeTarMode(hdr.Mode, 0o700),
				})
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || hdr.Size > maxTarExtractBytes {
				return fmt.Errorf("%w: tar entry %q has invalid size %d", ErrRestoreTargetUnsafe, hdr.Name, hdr.Size)
			}
			if err := ensureSecureDir(filepath.Dir(outPath), 0o700); err != nil {
				return err
			}
			if err := rejectTargetSymlinkOrDir(outPath); err != nil {
				return err
			}
			outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(outFile, io.LimitReader(tr, hdr.Size+1))
			closeErr := outFile.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if n != hdr.Size {
				return fmt.Errorf("%w: tar entry %q size mismatch (%d != %d)", ErrRestoreTargetUnsafe, hdr.Name, n, hdr.Size)
			}
			perm := sanitizeTarMode(hdr.Mode, 0o600)
			if err := os.Chmod(outPath, perm); err != nil {
				return fmt.Errorf("chmod extracted file %q (%#o): %w", outPath, perm, err)
			}
			extractedRegular[outPath] = struct{}{}
		case tar.TypeSymlink:
			if err := ensureSecureDir(filepath.Dir(outPath), 0o700); err != nil {
				return err
			}
			if err := rejectTargetSymlinkOrDir(outPath); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, outPath); err != nil {
				return err
			}
		case tar.TypeFifo:
			if err := ensureSecureDir(filepath.Dir(outPath), 0o700); err != nil {
				return err
			}
			if err := rejectTargetSymlinkOrDir(outPath); err != nil {
				return err
			}
			perm := sanitizeTarMode(hdr.Mode, 0o600)
			if err := syscall.Mkfifo(outPath, uint32(perm)); err != nil {
				return fmt.Errorf("create tar fifo %q: %w", outPath, err)
			}
			if err := os.Chmod(outPath, perm); err != nil {
				return fmt.Errorf("chmod tar fifo %q (%#o): %w", outPath, perm, err)
			}
		case tar.TypeLink:
			// Preserve hard links safely with strict in-tree & subtree containment,
			// non-symlink regular-file verification, and archive-origin isolation.
			cleanTarget := filepath.Clean(strings.TrimPrefix(hdr.Linkname, "/"))
			if cleanTarget == "." || cleanTarget == "" || cleanTarget == ".." || strings.HasPrefix(cleanTarget, ".."+string(filepath.Separator)) {
				return fmt.Errorf("%w: tar hardlink %q target %q escapes restore root", ErrRestoreTargetUnsafe, hdr.Name, hdr.Linkname)
			}
			targetPath := filepath.Join(destDir, cleanTarget)
			if !isStrictSubpath(targetPath, destDir) {
				return fmt.Errorf("%w: tar hardlink %q target %q escapes restore root", ErrRestoreTargetUnsafe, hdr.Name, hdr.Linkname)
			}
			if isolateRoot != "" && isStrictSubpath(outPath, isolateRoot) && !isStrictSubpath(targetPath, isolateRoot) {
				return fmt.Errorf("%w: tar hardlink %q target %q escapes isolated mount subtree", ErrRestoreTargetUnsafe, hdr.Name, hdr.Linkname)
			}
			if targetPath == outPath {
				return fmt.Errorf("%w: tar hardlink %q targets itself", ErrRestoreTargetUnsafe, hdr.Name)
			}
			if err := rejectSymlinkDir(filepath.Dir(targetPath)); err != nil {
				return err
			}
			targetInfo, err := os.Lstat(targetPath)
			if err != nil {
				return fmt.Errorf("%w: tar hardlink %q target %q missing: %v", ErrRestoreTargetUnsafe, hdr.Name, hdr.Linkname, err)
			}
			if targetInfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: tar hardlink %q target %q is a symlink", ErrSymlinkPath, hdr.Name, hdr.Linkname)
			}
			if !targetInfo.Mode().IsRegular() {
				return fmt.Errorf("%w: tar hardlink %q target %q is not a regular file", ErrRestoreTargetUnsafe, hdr.Name, hdr.Linkname)
			}
			if _, ok := extractedRegular[targetPath]; !ok {
				return fmt.Errorf("%w: tar hardlink %q target %q was not extracted from this archive", ErrRestoreTargetUnsafe, hdr.Name, hdr.Linkname)
			}
			if err := ensureSecureDir(filepath.Dir(outPath), 0o700); err != nil {
				return err
			}
			if err := rejectTargetSymlinkOrDir(outPath); err != nil {
				return err
			}
			if err := os.Link(targetPath, outPath); err != nil {
				return fmt.Errorf("create tar hardlink %q -> %q: %w", outPath, targetPath, err)
			}
			extractedRegular[outPath] = struct{}{}
		default:
			// Fail closed on any unsupported/unknown tar entry type (such as device nodes).
			return fmt.Errorf("%w: unsupported tar entry type %q for %q", ErrRestoreTargetUnsafe, hdr.Typeflag, hdr.Name)
		}
	}

	// Apply recorded directory permissions in reverse order (deepest children first)
	// so restrictive directory modes (e.g. 0555 Go module cache) never block child extraction.
	for i := len(dirModes) - 1; i >= 0; i-- {
		if err := os.Chmod(dirModes[i].path, dirModes[i].perm); err != nil {
			return fmt.Errorf("chmod extracted directory %q (%#o): %w", dirModes[i].path, dirModes[i].perm, err)
		}
	}
	return nil
}

type freezeLockPayload struct {
	SandboxID   string `json:"sandbox_id"`
	MountTarget string `json:"mount_target"`
	PID         int    `json:"pid"`
	FrozenAt    string `json:"frozen_at"`
}

func freezeLockPath(mountTarget, sandboxID string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(mountTarget)), freezeLockPrefix+sandboxID+freezeLockSuffix)
}

func writeFreezeLock(lockPath, sandboxID, mountTarget string, now time.Time) error {
	if err := rejectSymlinkTargetAndDir(lockPath, filepath.Dir(lockPath)); err != nil {
		return err
	}
	payload := freezeLockPayload{
		SandboxID:   sandboxID,
		MountTarget: filepath.Clean(mountTarget),
		PID:         os.Getpid(),
		FrozenAt:    now.UTC().Format(canonicalBackupTimeLayout),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return writeAtomicFile(lockPath, append(raw, '\n'), 0o600)
}

func removeFreezeLock(lockPath string) error {
	if err := rejectSymlinkTargetAndDir(lockPath, filepath.Dir(lockPath)); err != nil {
		return err
	}
	if err := os.Remove(lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove freeze lock %q: %w", lockPath, err)
	}
	return syncDir(filepath.Dir(lockPath))
}

func (m *Manager) recoverStaleFreezeUnlocked(ctx context.Context, mountTarget, sandboxID string) (bool, error) {
	if err := rejectSymlinkDir(mountTarget); err != nil {
		return false, err
	}
	lockPath := freezeLockPath(mountTarget, sandboxID)
	info, err := os.Lstat(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lstat freeze lock %q: %w", lockPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: freeze lock %q is a symlink", ErrSymlinkPath, lockPath)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: freeze lock %q is not a regular file", ErrInvalidInput, lockPath)
	}

	targetToUnfreeze := filepath.Clean(mountTarget)
	if raw, readErr := readRegularBounded(lockPath, maxFreezeLockBytes); readErr == nil {
		var payload freezeLockPayload
		if json.Unmarshal(raw, &payload) == nil && strings.TrimSpace(payload.MountTarget) != "" {
			if absLockMount, pathErr := validateNonRootDirPath(payload.MountTarget, "freeze_lock.mount_target"); pathErr == nil && absLockMount == targetToUnfreeze {
				targetToUnfreeze = absLockMount
			}
		}
	}

	unfreezeCtx, cancel := context.WithTimeout(ctx, defaultUnfreezeTimeout)
	defer cancel()
	if _, unfreezeErr := m.sys.RunCommand(unfreezeCtx, "fsfreeze", "-u", targetToUnfreeze); unfreezeErr != nil && !isEINVALError(unfreezeErr) {
		return false, fmt.Errorf("%w: stale freeze recovery fsfreeze -u %q: %v", ErrUnfreezeFailed, targetToUnfreeze, unfreezeErr)
	}
	if err := removeFreezeLock(lockPath); err != nil {
		return false, err
	}
	return true, nil
}

func isEINVALError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EINVAL) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "invalid argument") || strings.Contains(lower, "einval")
}

func isResticSnapshotNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "repository does not exist") || strings.Contains(lower, "is there a repository at") {
		return false
	}
	return strings.Contains(lower, "no matching id found") ||
		(strings.Contains(lower, "snapshot") && (strings.Contains(lower, "not found") || strings.Contains(lower, "does not exist")))
}

func isBorgArchiveNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "repository") && (strings.Contains(lower, "does not exist") || strings.Contains(lower, "not found")) {
		return false
	}
	return strings.Contains(lower, "archive") && (strings.Contains(lower, "does not exist") || strings.Contains(lower, "not found"))
}

// createOffTmpStagingDir allocates a private 0700 staging directory strictly off /tmp
// (preferring explicit stagingRoot, then sibling of repoDir, then inside repoDir if the
// parent directory is read-only under ProtectSystem=strict).
func createOffTmpStagingDir(repoDir, stagingRoot, pattern string) (string, error) {
	if stagingRoot != "" {
		if err := ensureSecureDir(stagingRoot, 0o700); err != nil {
			return "", err
		}
		return os.MkdirTemp(stagingRoot, pattern)
	}
	parentDir := filepath.Dir(filepath.Clean(repoDir))
	if parentDir != "" && parentDir != string(filepath.Separator) {
		if dir, err := os.MkdirTemp(parentDir, pattern); err == nil {
			return dir, nil
		}
	}
	if err := ensureSecureDir(repoDir, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(repoDir, pattern)
}

// removeAllForce removes a temporary staging directory even when extracted subdirectories
// carry read-only permissions (such as 0555 Go module cache directories).
func removeAllForce(dir string) error {
	if err := os.RemoveAll(dir); err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

func vacuumSQLiteInto(ctx context.Context, store *db.Store, dbPath, destPath string) error {
	if store != nil {
		if _, err := store.DB().ExecContext(ctx, `VACUUM INTO ?`, destPath); err != nil {
			return fmt.Errorf("sqlite VACUUM INTO %q: %w", destPath, err)
		}
		return nil
	}
	dsn := (&url.URL{
		Scheme:   "file",
		Path:     dbPath,
		RawQuery: "_pragma=busy_timeout(5000)",
	}).String()
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open sqlite %q for backup: %w", dbPath, err)
	}
	defer func() { _ = sqlDB.Close() }()
	if _, err := sqlDB.ExecContext(ctx, `VACUUM INTO ?`, destPath); err != nil {
		return fmt.Errorf("sqlite VACUUM INTO %q from %q: %w", destPath, dbPath, err)
	}
	return nil
}

func syncFile(filePath string) error {
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func findRecordedSnapshot(ctx context.Context, store *db.Store, sandboxID, snapshotID string) (db.BackupSnapshot, bool, error) {
	snaps, err := store.ListBackupSnapshots(ctx, sandboxID)
	if err != nil {
		return db.BackupSnapshot{}, false, err
	}
	for _, s := range snaps {
		if s.SnapshotID == snapshotID {
			return s, true, nil
		}
	}
	return db.BackupSnapshot{}, false, nil
}

func markSnapshotVerified(ctx context.Context, store *db.Store, sandboxID, snapshotID string, verifiedAt time.Time) error {
	res, err := store.DB().ExecContext(ctx, `
		UPDATE backup_snapshots
		SET verified_at = ?, status = ?
		WHERE snapshot_id = ? AND sandbox_id = ?
	`, verifiedAt.UTC().Format(canonicalBackupTimeLayout), BackupStatusVerified, snapshotID, sandboxID)
	if err != nil {
		return err
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rowsAffected == 0 {
		return fmt.Errorf("%w: snapshot %q for sandbox %q", ErrSnapshotNotFound, snapshotID, sandboxID)
	}
	return nil
}

func deleteBackupSnapshotRow(ctx context.Context, store *db.Store, sandboxID, snapshotID string) error {
	_, err := store.DB().ExecContext(ctx, `
		DELETE FROM backup_snapshots
		WHERE snapshot_id = ? AND sandbox_id = ?
	`, snapshotID, sandboxID)
	return err
}

func removeXFSReflinkArtifact(targetDir, sandboxID, snapshotID string) error {
	snapDir := filepath.Join(targetDir, sandboxID)
	artifactPath := filepath.Join(snapDir, snapshotID+".ext4")
	if err := rejectSymlinkTargetAndDir(artifactPath, snapDir); err != nil {
		return err
	}
	if err := os.Remove(artifactPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove expired xfs-reflink snapshot %q: %w", artifactPath, err)
	}
	if _, err := os.Lstat(snapDir); err == nil {
		if err := syncDir(snapDir); err != nil {
			return fmt.Errorf("sync snapshot dir %q: %w", snapDir, err)
		}
	}
	return nil
}

func pruneXFSReflinkDirByMTime(targetDir, sandboxID string, cutoff time.Time) (pruned, kept []string, err error) {
	snapDir := filepath.Join(targetDir, sandboxID)
	if err := rejectSymlinkDir(snapDir); err != nil {
		return nil, nil, err
	}
	entries, err := os.ReadDir(snapDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read snapshot dir %q: %w", snapDir, err)
	}

	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".ext4") || strings.HasPrefix(name, ".") {
			continue
		}
		fullPath := filepath.Join(snapDir, name)
		info, err := os.Lstat(fullPath)
		if err != nil {
			return pruned, kept, fmt.Errorf("lstat %q: %w", fullPath, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return pruned, kept, fmt.Errorf("%w: snapshot artifact %q is a symlink", ErrSymlinkPath, fullPath)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		snapID := strings.TrimSuffix(name, ".ext4")
		if info.ModTime().UTC().Before(cutoff) {
			if err := os.Remove(fullPath); err != nil {
				return pruned, kept, fmt.Errorf("remove expired snapshot %q: %w", fullPath, err)
			}
			pruned = append(pruned, snapID)
		} else {
			kept = append(kept, snapID)
		}
	}
	slices.Sort(pruned)
	slices.Sort(kept)
	if len(pruned) > 0 {
		if err := syncDir(snapDir); err != nil {
			return pruned, kept, fmt.Errorf("sync snapshot dir %q: %w", snapDir, err)
		}
	}
	return pruned, kept, nil
}
