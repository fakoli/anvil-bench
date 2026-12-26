package storage

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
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

	// defaultUnfreezeTimeout bounds the deferred fsfreeze -u call using context.WithoutCancel.
	defaultUnfreezeTimeout = 15 * time.Second

	// maxBackupPasswordFileBytes bounds password file reads for Borg passphrase loading.
	maxBackupPasswordFileBytes int64 = 4096

	// maxTarExtractBytes bounds individual file extraction during isolated Borg restore verification.
	maxTarExtractBytes int64 = 16 << 30

	canonicalBackupTimeLayout = "2006-01-02T15:04:05.000000Z"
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

// RunCommandWithEnv runs name directly via exec.CommandContext with explicit argv (never a shell)
// and explicit environment variables overriding any conflicting ambient backup credentials.
func (o *OSSystemOps) RunCommandWithEnv(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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

	cmd := exec.CommandContext(ctx, name, args...)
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

// BackupRequest configures a crash-consistent guest volume backup.
type BackupRequest struct {
	SandboxID        string
	Method           string
	MountTarget      string
	ImagePath        string
	SourcePath       string
	TargetDir        string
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

	createdAt := norm.Now().UTC()
	snapshotID := norm.SnapshotID
	if snapshotID == "" {
		var genErr error
		snapshotID, genErr = generateSnapshotID(norm.SandboxID, createdAt)
		if genErr != nil {
			return BackupResult{}, genErr
		}
	}

	var result BackupResult
	switch norm.Method {
	case BackupMethodRestic:
		result, err = m.backupRestic(ctx, norm, mountInfo, snapshotID, createdAt)
	case BackupMethodXFSReflink:
		result, err = m.backupXFSReflink(ctx, norm, mountInfo, snapshotID, createdAt)
	case BackupMethodBorg:
		result, err = m.backupBorg(ctx, norm, mountInfo, snapshotID, createdAt)
	default:
		return BackupResult{}, fmt.Errorf("%w: %q", ErrBackupMethodUnsupported, norm.Method)
	}
	if err != nil {
		return BackupResult{}, err
	}

	if norm.Store != nil {
		if err := norm.Store.RecordBackupSnapshot(ctx, result.DBSnapshot()); err != nil {
			if norm.Method == BackupMethodXFSReflink && result.ArtifactPath != "" {
				_ = os.Remove(result.ArtifactPath)
			}
			return BackupResult{}, fmt.Errorf("record backup snapshot in sqlite: %w", err)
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
	// recorded live mount_target even if LiveMountTarget was omitted.
	if req.Store != nil {
		if volRec, recErr := req.Store.GetVolumeReceipt(ctx, req.SandboxID); recErr == nil && volRec.MountTarget != "" {
			if recMount, pathErr := validatePathSyntax(volRec.MountTarget); pathErr == nil {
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
	promoted := false
	defer func() {
		if !promoted {
			_ = os.RemoveAll(stagingDir)
		}
	}()
	if err := os.Chmod(stagingDir, 0o700); err != nil {
		return RestoreResult{}, fmt.Errorf("chmod restore staging dir %q: %w", stagingDir, err)
	}

	var (
		actualChecksum string
		actualSize     int64
	)

	switch method {
	case BackupMethodRestic:
		actualChecksum, actualSize, err = m.restoreResticToStaging(ctx, absTargetDir, req.SnapshotID, passwordFile, absLiveMount, stagingDir)
	case BackupMethodXFSReflink:
		actualChecksum, actualSize, err = m.restoreXFSReflinkToStaging(ctx, absTargetDir, req.SandboxID, req.SnapshotID, stagingDir)
	case BackupMethodBorg:
		actualChecksum, actualSize, err = m.restoreBorgToStaging(ctx, absTargetDir, req.SnapshotID, passwordFile, absLiveMount, stagingDir)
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

	// Atomically promote verified staging directory into RestoreTarget.
	if restoreTargetExistedEmpty {
		if err := os.Remove(absRestoreTarget); err != nil {
			return RestoreResult{}, fmt.Errorf("replace empty restore_target %q: %w", absRestoreTarget, err)
		}
	}
	if err := rejectSymlinkTargetOrDir(absRestoreTarget); err != nil {
		return RestoreResult{}, err
	}
	if err := os.Rename(stagingDir, absRestoreTarget); err != nil {
		return RestoreResult{}, fmt.Errorf("promote verified restore to %q: %w", absRestoreTarget, err)
	}
	promoted = true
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
// pruning expired snapshots in the backing restic/borg repository or xfs-reflink directory
// and removing expired rows from SQLite backup_snapshots when Store is provided.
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

	// Execute backend repository pruning for restic and borg.
	switch method {
	case BackupMethodRestic:
		if err := m.pruneResticRepo(ctx, absTargetDir, req.SandboxID, passwordFile, retentionDays); err != nil {
			return res, err
		}
	case BackupMethodBorg:
		if err := m.pruneBorgRepo(ctx, absTargetDir, req.SandboxID, passwordFile, retentionDays); err != nil {
			return res, err
		}
	case BackupMethodXFSReflink:
		if req.Store == nil {
			pruned, kept, err := pruneXFSReflinkDirByMTime(absTargetDir, req.SandboxID, cutoff)
			if err != nil {
				return res, err
			}
			res.Pruned = pruned
			res.Kept = kept
			return res, nil
		}
	}

	if req.Store == nil {
		return res, nil
	}

	snaps, err := req.Store.ListBackupSnapshots(ctx, req.SandboxID)
	if err != nil {
		return res, fmt.Errorf("list backup snapshots for pruning: %w", err)
	}

	for _, snap := range snaps {
		if snap.Method != method {
			continue
		}
		if snap.CreatedAt.UTC().Before(cutoff) {
			if method == BackupMethodXFSReflink {
				if err := removeXFSReflinkArtifact(absTargetDir, req.SandboxID, snap.SnapshotID); err != nil {
					return res, err
				}
			}
			if err := deleteBackupSnapshotRow(ctx, req.Store, req.SandboxID, snap.SnapshotID); err != nil {
				return res, fmt.Errorf("delete expired backup snapshot %q from sqlite: %w", snap.SnapshotID, err)
			}
			res.Pruned = append(res.Pruned, snap.SnapshotID)
		} else {
			res.Kept = append(res.Kept, snap.SnapshotID)
		}
	}

	return res, nil
}

func (m *Manager) backupRestic(
	ctx context.Context,
	req BackupRequest,
	mountInfo MountInfo,
	snapshotID string,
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

	if req.SnapshotID == "" {
		if parsedID := parseResticSummarySnapshotID(out); isValidSnapshotID(parsedID) {
			snapshotID = parsedID
		}
	}

	checksum, totalBytes, err := hashDirectoryTree(req.MountTarget)
	if err != nil {
		return BackupResult{}, fmt.Errorf("checksum mounted volume tree %q: %w", req.MountTarget, err)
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

// copyReflinkCrashConsistent executes fsfreeze -f <mountTarget> -> cp --reflink=always
// <imagePath> <dstPath> -> guaranteed fsfreeze -u <mountTarget> in defer using
// context.WithoutCancel(ctx) with a bounded timeout so guest writes are always unfrozen
// even on copy failure or caller cancellation.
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

	frozen := false
	defer func() {
		if !frozen {
			return
		}
		unfreezeCtx, unfreezeCancel := context.WithTimeout(context.WithoutCancel(ctx), unfreezeTimeout)
		defer unfreezeCancel()
		if _, unfreezeErr := m.sys.RunCommand(unfreezeCtx, "fsfreeze", "-u", req.MountTarget); unfreezeErr != nil {
			wrapped := fmt.Errorf("%w: fsfreeze -u %q: %v", ErrUnfreezeFailed, req.MountTarget, unfreezeErr)
			if retErr != nil {
				retErr = errors.Join(retErr, wrapped)
			} else {
				retErr = wrapped
			}
		}
	}()

	if isMounted {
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

	checksum, totalBytes, err := hashDirectoryTree(req.MountTarget)
	if err != nil {
		return BackupResult{}, fmt.Errorf("checksum mounted volume tree %q: %w", req.MountTarget, err)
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

func (m *Manager) restoreResticToStaging(
	ctx context.Context,
	repoDir string,
	snapshotID string,
	passwordFile string,
	liveMountTarget string,
	stagingDir string,
) (string, int64, error) {
	if _, err := m.runRestic(
		ctx,
		passwordFile,
		"-r", repoDir,
		"restore", snapshotID,
		"--target", stagingDir,
	); err != nil {
		return "", 0, fmt.Errorf("restic restore %q: %w", snapshotID, err)
	}

	treeRoot := locateRestoredTreeRoot(stagingDir, liveMountTarget)
	return hashDirectoryTree(treeRoot)
}

func (m *Manager) restoreXFSReflinkToStaging(
	ctx context.Context,
	targetDir string,
	sandboxID string,
	snapshotID string,
	stagingDir string,
) (string, int64, error) {
	srcPath := filepath.Join(targetDir, sandboxID, snapshotID+".ext4")
	if err := rejectSymlinkTargetAndDir(srcPath, filepath.Dir(srcPath)); err != nil {
		return "", 0, err
	}
	exists, err := regularFileExistsNoSymlink(srcPath)
	if err != nil {
		return "", 0, err
	}
	if !exists {
		return "", 0, fmt.Errorf("%w: snapshot file %q", ErrSnapshotNotFound, srcPath)
	}

	dstPath := filepath.Join(stagingDir, snapshotID+".ext4")
	if _, err := m.sys.RunCommand(ctx, "cp", "--reflink=auto", srcPath, dstPath); err != nil {
		return "", 0, fmt.Errorf("restore xfs-reflink snapshot %q: %w", snapshotID, err)
	}
	return hashRegularFile(dstPath)
}

func (m *Manager) restoreBorgToStaging(
	ctx context.Context,
	repoDir string,
	snapshotID string,
	passwordFile string,
	liveMountTarget string,
	stagingDir string,
) (string, int64, error) {
	archiveSpec := repoDir + "::" + snapshotID
	tarPath := filepath.Join(stagingDir, ".borg-restore.tar")
	if _, err := m.runBorg(ctx, passwordFile, "export-tar", "--", archiveSpec, tarPath); err != nil {
		return "", 0, fmt.Errorf("borg export-tar %q: %w", snapshotID, err)
	}

	extractDir := filepath.Join(stagingDir, "restored")
	if err := ensureSecureDir(extractDir, 0o700); err != nil {
		return "", 0, err
	}
	if err := extractTarSafely(tarPath, extractDir); err != nil {
		return "", 0, fmt.Errorf("extract borg restore archive %q: %w", snapshotID, err)
	}
	if err := os.Remove(tarPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", 0, fmt.Errorf("cleanup temporary borg archive %q: %w", tarPath, err)
	}

	treeRoot := locateRestoredTreeRoot(extractDir, liveMountTarget)
	return hashDirectoryTree(treeRoot)
}

func (m *Manager) pruneResticRepo(ctx context.Context, repoDir, sandboxID, passwordFile string, retentionDays int) error {
	keepWithin := strconv.Itoa(retentionDays) + "d"
	if _, err := m.runRestic(
		ctx,
		passwordFile,
		"-r", repoDir,
		"forget",
		"--tag", "sandbox:"+sandboxID,
		"--keep-within", keepWithin,
		"--prune",
	); err != nil {
		return fmt.Errorf("prune restic snapshots for %q: %w", sandboxID, err)
	}
	return nil
}

func (m *Manager) pruneBorgRepo(ctx context.Context, repoDir, sandboxID, passwordFile string, retentionDays int) error {
	keepWithin := strconv.Itoa(retentionDays) + "d"
	if _, err := m.runBorg(
		ctx,
		passwordFile,
		"prune",
		"--glob-archives", "snap-"+sandboxID+"-*",
		"--keep-within", keepWithin,
		"--",
		repoDir,
	); err != nil {
		return fmt.Errorf("prune borg snapshots for %q: %w", sandboxID, err)
	}
	return nil
}

// runRestic invokes restic passing credentials strictly via RESTIC_PASSWORD_FILE in env
// when SystemOps implements EnvCommandRunner, or via --password-file=<path> reference
// (never placing any password secret in argv).
func (m *Manager) runRestic(ctx context.Context, passwordFile string, args ...string) ([]byte, error) {
	if runner, ok := m.sys.(EnvCommandRunner); ok {
		env := []string{"RESTIC_PASSWORD_FILE=" + passwordFile}
		return runner.RunCommandWithEnv(ctx, env, "restic", args...)
	}
	fullArgs := make([]string, 0, len(args)+2)
	fullArgs = append(fullArgs, "--password-file", passwordFile)
	fullArgs = append(fullArgs, args...)
	return m.sys.RunCommand(ctx, "restic", fullArgs...)
}

// runBorg invokes borg passing BORG_PASSPHRASE strictly via process environment (never argv).
func (m *Manager) runBorg(ctx context.Context, passwordFile string, args ...string) ([]byte, error) {
	runner, ok := m.sys.(EnvCommandRunner)
	if !ok {
		return nil, fmt.Errorf("%w: borg requires EnvCommandRunner so passphrases are never placed in CLI argv", ErrBackupPasswordRequired)
	}
	raw, err := readRegularBounded(passwordFile, maxBackupPasswordFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: read borg password file: %v", ErrBackupPasswordRequired, err)
	}
	passphrase := strings.TrimRight(string(raw), "\r\n")
	if passphrase == "" {
		return nil, fmt.Errorf("%w: borg password file %q is empty", ErrBackupPasswordRequired, passwordFile)
	}
	env := []string{
		"BORG_PASSPHRASE=" + passphrase,
		"BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=no",
		"BORG_RELOCATED_REPO_ACCESS_IS_OK=no",
	}
	return runner.RunCommandWithEnv(ctx, env, "borg", args...)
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

	if req.Method == BackupMethodRestic || req.Method == BackupMethodBorg {
		pwFile, err := validatePasswordFile(req.PasswordFile)
		if err != nil {
			return BackupRequest{}, err
		}
		req.PasswordFile = pwFile
	}

	if req.SnapshotID != "" && !isValidSnapshotID(req.SnapshotID) {
		return BackupRequest{}, fmt.Errorf("%w: invalid snapshot_id %q", ErrInvalidInput, req.SnapshotID)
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
	if strings.HasPrefix(id, "-") || strings.Contains(id, "..") {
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

// hashDirectoryTree computes a deterministic SHA-256 digest and regular-file byte total
// over root without following symlinks.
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

	h := sha256.New()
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
				_, _ = io.WriteString(h, "L\x00"+relPath+"\x00"+target+"\x00")
			case linfo.IsDir():
				_, _ = io.WriteString(h, "D\x00"+relPath+"\x00")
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
				_, _ = io.WriteString(h, "F\x00"+relPath+"\x00"+strconv.FormatInt(fstat.Size(), 10)+"\x00")
				n, copyErr := io.Copy(h, f)
				closeErr := f.Close()
				if copyErr != nil {
					return fmt.Errorf("hash %q: %w", fullPath, copyErr)
				}
				if closeErr != nil {
					return fmt.Errorf("close %q: %w", fullPath, closeErr)
				}
				totalBytes += n
			default:
				_, _ = io.WriteString(h, "S\x00"+relPath+"\x00")
			}
		}
		return nil
	}

	if err := walk(root, ""); err != nil {
		return "", 0, err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), totalBytes, nil
}

func locateRestoredTreeRoot(stagingDir, liveMountTarget string) string {
	if liveMountTarget == "" {
		return stagingDir
	}
	relMount := strings.TrimPrefix(filepath.Clean(liveMountTarget), string(filepath.Separator))
	if relMount == "" || relMount == "." {
		return stagingDir
	}
	candidate := filepath.Join(stagingDir, relMount)
	if info, err := os.Lstat(candidate); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		return candidate
	}
	return stagingDir
}

func extractTarSafely(tarPath, destDir string) error {
	f, err := os.OpenFile(tarPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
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
		case tar.TypeReg:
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
		case tar.TypeSymlink:
			if err := ensureSecureDir(filepath.Dir(outPath), 0o700); err != nil {
				return err
			}
			if err := os.Symlink(hdr.Linkname, outPath); err != nil {
				return err
			}
		}
	}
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
