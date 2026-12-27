package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fakoli/anvil-bench/internal/config"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/storage"
)

// newStorageManager is overridden in tests that exercise volume backup/restore
// flows offline without requiring root loop mounts.
var newStorageManager = func() *storage.Manager {
	return storage.NewManager(nil)
}

type volumeReceiptTarget struct {
	SandboxID   string
	ImagePath   string
	MountTarget string
}

type backupCommandResponse struct {
	OK            bool                              `json:"ok"`
	Command       string                            `json:"command"`
	Method        string                            `json:"method"`
	Output        string                            `json:"output"`
	Verified      bool                              `json:"verified"`
	ControlPlane  *storage.ControlPlaneBackupResult `json:"control_plane,omitempty"`
	Volumes       []storage.BackupResult            `json:"volumes,omitempty"`
	Verifications []storage.RestoreResult           `json:"verifications,omitempty"`
}

type restoreCommandResponse struct {
	OK           bool                       `json:"ok"`
	Command      string                     `json:"command"`
	VerifyOnly   bool                       `json:"verify_only"`
	Input        string                     `json:"input"`
	Volume       *storage.RestoreResult     `json:"volume,omitempty"`
	ControlPlane *controlPlaneRestoreResult `json:"control_plane,omitempty"`
}

type controlPlaneRestoreResult struct {
	SnapshotDir    string    `json:"snapshot_dir"`
	RestoreTarget  string    `json:"restore_target,omitempty"`
	DBChecksum     string    `json:"db_checksum"`
	OwnersChecksum string    `json:"owners_checksum,omitempty"`
	VerifiedAt     time.Time `json:"verified_at"`
}

func runBackup(ctx context.Context, opts *cmdOptions, _ io.Reader, stdout, stderr io.Writer) int {
	manifest, err := config.LoadManifest(opts.configPath)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "backup", &cliError{
			Code:    "config_error",
			Message: err.Error(),
		})
		return exitFailure
	}

	outputDir, err := filepath.Abs(strings.TrimSpace(opts.outputPath))
	if err != nil {
		writeError(stderr, opts.jsonOutput, "backup", &cliError{
			Code:    "invalid_path",
			Message: err.Error(),
		})
		return exitFailure
	}

	method := strings.TrimSpace(opts.backupMethod)
	if method == "" {
		method = manifest.Backup.Method
	}
	passwordFile := strings.TrimSpace(opts.passwordFile)
	if passwordFile == "" {
		passwordFile = strings.TrimSpace(manifest.Backup.PasswordFile)
	}

	dbPath := resolveControlDBPath(manifest, opts.dbPath)
	ownersPath := resolveOwnersMirrorPath(manifest, opts.ownersPath)

	var store *db.Store
	if _, statErr := os.Lstat(dbPath); statErr == nil {
		store, err = db.Open(dbPath)
		if err != nil {
			writeError(stderr, opts.jsonOutput, "backup", &cliError{
				Code:    "db_open_failed",
				Message: err.Error(),
			})
			return exitFailure
		}
		defer func() { _ = store.Close() }()
	} else if !errors.Is(statErr, os.ErrNotExist) {
		writeError(stderr, opts.jsonOutput, "backup", &cliError{
			Code:    "db_open_failed",
			Message: statErr.Error(),
		})
		return exitFailure
	}

	mgr := newStorageManager()
	mountsDir := filepath.Join(manifest.Storage.DataRoot, "mounts")
	_, _ = mgr.RecoverStaleFreezes(ctx, mountsDir)

	resp := backupCommandResponse{
		OK:       true,
		Command:  "backup",
		Method:   method,
		Output:   outputDir,
		Verified: opts.verify,
	}

	sandboxFilter := strings.TrimSpace(opts.sandboxID)

	// Back up control plane (control.db via VACUUM INTO + owners.json) when no single
	// sandbox filter is specified and control.db exists.
	if sandboxFilter == "" && store != nil {
		cpMethod := strings.ToLower(strings.TrimSpace(method))
		if cpMethod == "" || cpMethod == storage.BackupMethodXFSReflink {
			// xfs-reflink applies only to ext4 block images; control.db uses online VACUUM INTO.
			cpMethod = storage.BackupMethodLocal
		}
		if (cpMethod == storage.BackupMethodRestic || cpMethod == storage.BackupMethodBorg) && opts.verify {
			writeError(stderr, opts.jsonOutput, "backup", &cliError{
				Code:    "verify_unsupported",
				Message: fmt.Sprintf("control-plane snapshot --verify is not supported for %q backups; pass --sandbox <id> --verify to verify volume snapshots or omit --verify for %q control-plane backups", cpMethod, cpMethod),
			})
			return exitFailure
		}
		cpRes, cpErr := mgr.BackupControlPlane(ctx, storage.ControlPlaneBackupRequest{
			Store:        store,
			DBPath:       store.Path(),
			OwnersPath:   ownersPath,
			TargetDir:    outputDir,
			StagingDir:   strings.TrimSpace(opts.targetPath),
			Method:       cpMethod,
			PasswordFile: passwordFile,
		})
		if cpErr != nil {
			writeError(stderr, opts.jsonOutput, "backup", &cliError{
				Code:    "backup_failed",
				Message: fmt.Sprintf("control-plane backup failed: %v", cpErr),
			})
			return exitFailure
		}
		resp.ControlPlane = &cpRes
		if opts.verify && cpRes.Method == storage.BackupMethodLocal {
			if _, vErr := restoreOrVerifyControlPlaneSnapshot(cpRes.ArtifactPath, "", true); vErr != nil {
				writeError(stderr, opts.jsonOutput, "backup", &cliError{
					Code:    "verify_failed",
					Message: fmt.Sprintf("control-plane snapshot verification failed: %v", vErr),
				})
				return exitFailure
			}
		}
	}

	// Collect volume backup targets.
	var targets []volumeReceiptTarget
	if sandboxFilter != "" {
		t, tErr := resolveSingleVolumeTarget(ctx, store, manifest, sandboxFilter)
		if tErr != nil {
			writeError(stderr, opts.jsonOutput, "backup", &cliError{
				Code:    "backup_failed",
				Message: tErr.Error(),
			})
			return exitFailure
		}
		targets = append(targets, t)
	} else if store != nil {
		list, listErr := listRecordedVolumeTargets(ctx, store)
		if listErr != nil {
			writeError(stderr, opts.jsonOutput, "backup", &cliError{
				Code:    "backup_failed",
				Message: listErr.Error(),
			})
			return exitFailure
		}
		targets = list
	}

	if resp.ControlPlane == nil && len(targets) == 0 {
		writeError(stderr, opts.jsonOutput, "backup", &cliError{
			Code:    "nothing_to_backup",
			Message: fmt.Sprintf("no control.db found at %q and no --sandbox specified", dbPath),
		})
		return exitFailure
	}

	for _, t := range targets {
		bRes, bErr := mgr.BackupVolume(ctx, storage.BackupRequest{
			SandboxID:    t.SandboxID,
			Method:       method,
			MountTarget:  t.MountTarget,
			ImagePath:    t.ImagePath,
			TargetDir:    outputDir,
			StagingDir:   strings.TrimSpace(opts.targetPath),
			PasswordFile: passwordFile,
			SnapshotID:   strings.TrimSpace(opts.snapshotID),
			Store:        store,
		})
		if bErr != nil {
			writeError(stderr, opts.jsonOutput, "backup", &cliError{
				Code:    "backup_failed",
				Message: fmt.Sprintf("volume backup failed for sandbox %q: %v", t.SandboxID, bErr),
			})
			return exitFailure
		}
		resp.Volumes = append(resp.Volumes, bRes)

		if opts.verify {
			verifyParent := strings.TrimSpace(opts.targetPath)
			if verifyParent == "" {
				verifyParent = filepath.Dir(outputDir)
			}
			verifyDir, mkErr := os.MkdirTemp(verifyParent, ".ab-verify-*")
			if mkErr != nil {
				writeError(stderr, opts.jsonOutput, "backup", &cliError{
					Code:    "verify_failed",
					Message: fmt.Sprintf("create isolated verification dir: %v", mkErr),
				})
				return exitFailure
			}
			vRes, vErr := mgr.RestoreAndVerify(ctx, storage.RestoreRequest{
				SandboxID:         bRes.SandboxID,
				SnapshotID:        bRes.SnapshotID,
				Method:            bRes.Method,
				TargetDir:         outputDir,
				RestoreTarget:     verifyDir,
				LiveMountTarget:   t.MountTarget,
				PasswordFile:      passwordFile,
				ExpectedChecksum:  bRes.Checksum,
				ExpectedSizeBytes: bRes.SizeBytes,
				Store:             store,
			})
			_ = os.RemoveAll(verifyDir)
			if vErr != nil {
				writeError(stderr, opts.jsonOutput, "backup", &cliError{
					Code:    "verify_failed",
					Message: fmt.Sprintf("snapshot verification failed for sandbox %q: %v", bRes.SandboxID, vErr),
				})
				return exitFailure
			}
			resp.Verifications = append(resp.Verifications, vRes)
		}
	}

	if opts.jsonOutput {
		writeJSON(stdout, resp)
		return exitOK
	}

	fmt.Fprintf(stdout, "Anvil Bench backup complete (method=%s, output=%s)\n", resp.Method, resp.Output)
	if resp.ControlPlane != nil {
		fmt.Fprintf(stdout, "  Control plane: %s (db=%s)\n", resp.ControlPlane.SnapshotID, resp.ControlPlane.DBChecksum)
	}
	for _, v := range resp.Volumes {
		fmt.Fprintf(stdout, "  Volume %s: snapshot=%s size=%d checksum=%s\n", v.SandboxID, v.SnapshotID, v.SizeBytes, v.Checksum)
	}
	if opts.verify {
		fmt.Fprintf(stdout, "  Verified: %d volume snapshot(s)\n", len(resp.Verifications))
	}
	return exitOK
}

func runRestore(ctx context.Context, opts *cmdOptions, _ io.Reader, stdout, stderr io.Writer) int {
	manifest, err := config.LoadManifest(opts.configPath)
	if err != nil {
		writeError(stderr, opts.jsonOutput, "restore", &cliError{
			Code:    "config_error",
			Message: err.Error(),
		})
		return exitFailure
	}

	inputDir, err := filepath.Abs(strings.TrimSpace(opts.inputPath))
	if err != nil {
		writeError(stderr, opts.jsonOutput, "restore", &cliError{
			Code:    "invalid_path",
			Message: err.Error(),
		})
		return exitFailure
	}

	sandboxID := strings.TrimSpace(opts.sandboxID)
	if sandboxID == "" {
		explicitMethod := strings.ToLower(strings.TrimSpace(opts.backupMethod))
		if explicitMethod == storage.BackupMethodRestic || explicitMethod == storage.BackupMethodBorg {
			writeError(stderr, opts.jsonOutput, "restore", &cliError{
				Code:    "unsupported_method",
				Message: fmt.Sprintf("control-plane restore/verify is not supported for %q repositories; pass --sandbox <id> for volume snapshots or --method local for local control-plane snapshots", explicitMethod),
			})
			return exitFailure
		}
		if explicitMethod == "" && (manifest.Backup.Method == storage.BackupMethodRestic || manifest.Backup.Method == storage.BackupMethodBorg) && !hasLocalControlPlaneSnapshot(inputDir) {
			writeError(stderr, opts.jsonOutput, "restore", &cliError{
				Code:    "unsupported_method",
				Message: fmt.Sprintf("control-plane restore/verify is not supported for manifest backup method %q; pass --sandbox <id> for volume snapshots or point --input at a local control-plane snapshot", manifest.Backup.Method),
			})
			return exitFailure
		}
		// Control-plane local snapshot verify/restore path when --sandbox is omitted.
		cpRes, cpErr := restoreOrVerifyControlPlaneSnapshot(inputDir, strings.TrimSpace(opts.targetPath), opts.verify)
		if cpErr != nil {
			writeError(stderr, opts.jsonOutput, "restore", &cliError{
				Code:    "restore_failed",
				Message: cpErr.Error(),
			})
			return exitFailure
		}
		resp := restoreCommandResponse{
			OK:           true,
			Command:      "restore",
			VerifyOnly:   opts.verify,
			Input:        inputDir,
			ControlPlane: &cpRes,
		}
		if opts.jsonOutput {
			writeJSON(stdout, resp)
			return exitOK
		}
		fmt.Fprintf(stdout, "Anvil Bench control-plane snapshot verified: %s (db=%s)\n", cpRes.SnapshotDir, cpRes.DBChecksum)
		if cpRes.RestoreTarget != "" {
			fmt.Fprintf(stdout, "  Restored to: %s\n", cpRes.RestoreTarget)
		}
		return exitOK
	}

	dbPath := resolveControlDBPath(manifest, opts.dbPath)
	var store *db.Store
	if _, statErr := os.Lstat(dbPath); statErr == nil {
		store, err = db.Open(dbPath)
		if err != nil {
			writeError(stderr, opts.jsonOutput, "restore", &cliError{
				Code:    "db_open_failed",
				Message: err.Error(),
			})
			return exitFailure
		}
		defer func() { _ = store.Close() }()
	} else if !errors.Is(statErr, os.ErrNotExist) {
		writeError(stderr, opts.jsonOutput, "restore", &cliError{
			Code:    "db_open_failed",
			Message: statErr.Error(),
		})
		return exitFailure
	}

	snapshotID := strings.TrimSpace(opts.snapshotID)
	if snapshotID == "" {
		if store == nil {
			writeError(stderr, opts.jsonOutput, "restore", &cliError{
				Code:    "missing_argument",
				Message: "flag --snapshot <id> is required when control.db is unavailable",
				Hint:    `run "anvil-bench restore --help" for usage`,
			})
			return exitUsageError
		}
		snaps, listErr := store.ListBackupSnapshots(ctx, sandboxID)
		if listErr != nil || len(snaps) == 0 {
			writeError(stderr, opts.jsonOutput, "restore", &cliError{
				Code:    "snapshot_not_found",
				Message: fmt.Sprintf("no recorded backup snapshots found for sandbox %q", sandboxID),
			})
			return exitFailure
		}
		snapshotID = snaps[0].SnapshotID
	}

	method := strings.TrimSpace(opts.backupMethod)
	if method == "" {
		method = manifest.Backup.Method
	}
	passwordFile := strings.TrimSpace(opts.passwordFile)
	if passwordFile == "" {
		passwordFile = strings.TrimSpace(manifest.Backup.PasswordFile)
	}

	restoreTarget := strings.TrimSpace(opts.targetPath)
	cleanupTarget := false
	if restoreTarget == "" {
		if !opts.verify {
			writeError(stderr, opts.jsonOutput, "restore", &cliError{
				Code:    "missing_argument",
				Message: "missing required flag --target <path> (or pass --verify for temporary verification)",
				Hint:    `run "anvil-bench restore --help" for usage`,
			})
			return exitUsageError
		}
		tmpDir, mkErr := os.MkdirTemp(filepath.Dir(inputDir), ".ab-restore-verify-*")
		if mkErr != nil {
			writeError(stderr, opts.jsonOutput, "restore", &cliError{
				Code:    "restore_failed",
				Message: fmt.Sprintf("create isolated verification dir: %v", mkErr),
			})
			return exitFailure
		}
		restoreTarget = tmpDir
		cleanupTarget = true
	}
	if cleanupTarget {
		defer func() { _ = os.RemoveAll(restoreTarget) }()
	}

	liveMount := filepath.Join(manifest.Storage.DataRoot, "mounts", sandboxID)
	if store != nil {
		if rec, recErr := store.GetVolumeReceipt(ctx, sandboxID); recErr == nil && rec.MountTarget != "" {
			liveMount = rec.MountTarget
		}
	}

	mgr := newStorageManager()
	res, err := mgr.RestoreAndVerify(ctx, storage.RestoreRequest{
		SandboxID:       sandboxID,
		SnapshotID:      snapshotID,
		Method:          method,
		TargetDir:       inputDir,
		RestoreTarget:   restoreTarget,
		LiveMountTarget: liveMount,
		PasswordFile:    passwordFile,
		Store:           store,
	})
	if err != nil {
		writeError(stderr, opts.jsonOutput, "restore", &cliError{
			Code:    "restore_failed",
			Message: err.Error(),
		})
		return exitFailure
	}

	resp := restoreCommandResponse{
		OK:         true,
		Command:    "restore",
		VerifyOnly: opts.verify,
		Input:      inputDir,
		Volume:     &res,
	}
	if opts.jsonOutput {
		writeJSON(stdout, resp)
		return exitOK
	}

	fmt.Fprintf(stdout, "Anvil Bench restore verified: sandbox=%s snapshot=%s checksum=%s\n", res.SandboxID, res.SnapshotID, res.Checksum)
	if !cleanupTarget {
		fmt.Fprintf(stdout, "  Restored to: %s\n", res.RestoreTarget)
	}
	return exitOK
}

func resolveSingleVolumeTarget(ctx context.Context, store *db.Store, manifest *config.Manifest, sandboxID string) (volumeReceiptTarget, error) {
	if !db.IsValidSandboxID(sandboxID) {
		return volumeReceiptTarget{}, fmt.Errorf("invalid sandbox_id %q", sandboxID)
	}
	if store != nil {
		rec, err := store.GetVolumeReceipt(ctx, sandboxID)
		if err == nil {
			return volumeReceiptTarget{
				SandboxID:   rec.SandboxID,
				ImagePath:   rec.ImagePath,
				MountTarget: rec.MountTarget,
			}, nil
		}
		if !errors.Is(err, db.ErrNotFound) {
			return volumeReceiptTarget{}, fmt.Errorf("lookup volume receipt for %q: %w", sandboxID, err)
		}
	}
	return volumeReceiptTarget{
		SandboxID:   sandboxID,
		ImagePath:   filepath.Join(manifest.Storage.DataRoot, "volumes", sandboxID+".ext4"),
		MountTarget: filepath.Join(manifest.Storage.DataRoot, "mounts", sandboxID),
	}, nil
}

func listRecordedVolumeTargets(ctx context.Context, store *db.Store) ([]volumeReceiptTarget, error) {
	rows, err := store.DB().QueryContext(ctx, `
		SELECT sandbox_id, image_path, mount_target
		FROM volume_receipts
		ORDER BY sandbox_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list volume receipts: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []volumeReceiptTarget
	for rows.Next() {
		var t volumeReceiptTarget
		if err := rows.Scan(&t.SandboxID, &t.ImagePath, &t.MountTarget); err != nil {
			return nil, fmt.Errorf("scan volume receipt: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate volume receipts: %w", err)
	}
	return out, nil
}

func hasLocalControlPlaneSnapshot(inputDir string) bool {
	if _, err := os.Lstat(filepath.Join(inputDir, "control.db")); err == nil {
		return true
	}
	entries, err := os.ReadDir(filepath.Join(inputDir, "control-plane"))
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			return true
		}
	}
	return false
}

func restoreOrVerifyControlPlaneSnapshot(inputDir, targetDir string, verifyOnly bool) (controlPlaneRestoreResult, error) {
	if err := verifyNoSymlinkPath(inputDir); err != nil {
		return controlPlaneRestoreResult{}, fmt.Errorf("input path %q: %w", inputDir, err)
	}

	snapDir := inputDir
	dbSnapPath := filepath.Join(snapDir, "control.db")
	if _, err := os.Lstat(dbSnapPath); errors.Is(err, os.ErrNotExist) {
		// Check <input>/control-plane/<latest> directory produced by BackupControlPlane.
		cpParent := filepath.Join(inputDir, "control-plane")
		entries, readErr := os.ReadDir(cpParent)
		if readErr != nil || len(entries) == 0 {
			return controlPlaneRestoreResult{}, fmt.Errorf("no control-plane snapshot found in %q (pass --sandbox <id> for volume restore)", inputDir)
		}
		var latest string
		for _, e := range entries {
			if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && e.Name() > latest {
				latest = e.Name()
			}
		}
		if latest == "" {
			return controlPlaneRestoreResult{}, fmt.Errorf("no control-plane snapshot directory found in %q", cpParent)
		}
		snapDir = filepath.Join(cpParent, latest)
		dbSnapPath = filepath.Join(snapDir, "control.db")
	}

	dbData, err := readRegularNoSymlinkBounded(dbSnapPath, 512<<20, false)
	if err != nil {
		return controlPlaneRestoreResult{}, fmt.Errorf("read snapshot control.db: %w", err)
	}
	dbSum := sha256.Sum256(dbData)
	dbChecksum := "sha256:" + hex.EncodeToString(dbSum[:])

	var ownersData []byte
	var ownersChecksum string
	ownersSnapPath := filepath.Join(snapDir, "owners.json")
	if _, err := os.Lstat(ownersSnapPath); err == nil {
		if _, parseErr := db.ReadOwnersMirror(ownersSnapPath); parseErr != nil {
			return controlPlaneRestoreResult{}, fmt.Errorf("verify snapshot owners.json: %w", parseErr)
		}
		ownersData, err = readRegularNoSymlinkBounded(ownersSnapPath, 16<<20, false)
		if err != nil {
			return controlPlaneRestoreResult{}, fmt.Errorf("read snapshot owners.json: %w", err)
		}
		oSum := sha256.Sum256(ownersData)
		ownersChecksum = "sha256:" + hex.EncodeToString(oSum[:])
	}

	// If metadata manifest.json is present inside the snapshot dir, fail closed on
	// symlink/read/parse errors and verify recorded digests match.
	metaPath := filepath.Join(snapDir, "manifest.json")
	if _, statErr := os.Lstat(metaPath); statErr == nil {
		rawMeta, mErr := readRegularNoSymlinkBounded(metaPath, 64<<10, false)
		if mErr != nil {
			return controlPlaneRestoreResult{}, fmt.Errorf("read snapshot manifest.json: %w", mErr)
		}
		var meta struct {
			DBChecksum     string `json:"db_checksum"`
			OwnersChecksum string `json:"owners_checksum"`
		}
		if err := json.Unmarshal(rawMeta, &meta); err != nil {
			return controlPlaneRestoreResult{}, fmt.Errorf("parse snapshot manifest.json: %w", err)
		}
		if meta.DBChecksum != "" && meta.DBChecksum != dbChecksum {
			return controlPlaneRestoreResult{}, fmt.Errorf("%w: control.db checksum mismatch", storage.ErrChecksumMismatch)
		}
		if meta.OwnersChecksum != "" && meta.OwnersChecksum != ownersChecksum {
			return controlPlaneRestoreResult{}, fmt.Errorf("%w: owners.json checksum mismatch", storage.ErrChecksumMismatch)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return controlPlaneRestoreResult{}, fmt.Errorf("stat snapshot manifest.json: %w", statErr)
	}

	res := controlPlaneRestoreResult{
		SnapshotDir:    snapDir,
		DBChecksum:     dbChecksum,
		OwnersChecksum: ownersChecksum,
		VerifiedAt:     time.Now().UTC(),
	}

	if targetDir != "" && !verifyOnly {
		absTarget, err := filepath.Abs(targetDir)
		if err != nil {
			return controlPlaneRestoreResult{}, err
		}
		cleanIn := filepath.Clean(inputDir)
		cleanSnap := filepath.Clean(snapDir)
		cleanOut := filepath.Clean(absTarget)
		if cleanOut == "/" || cleanOut == cleanIn || cleanOut == cleanSnap ||
			strings.HasPrefix(cleanOut, cleanIn+string(os.PathSeparator)) ||
			strings.HasPrefix(cleanIn, cleanOut+string(os.PathSeparator)) {
			return controlPlaneRestoreResult{}, fmt.Errorf("%w: restore target %q must not overlap backup input %q", storage.ErrRestoreTargetUnsafe, cleanOut, cleanIn)
		}
		if err := os.MkdirAll(cleanOut, 0o700); err != nil {
			return controlPlaneRestoreResult{}, err
		}
		if err := verifyNoSymlinkPath(cleanOut); err != nil {
			return controlPlaneRestoreResult{}, err
		}
		if err := writeAtomicPrivateFile(filepath.Join(cleanOut, "control.db"), dbData); err != nil {
			return controlPlaneRestoreResult{}, fmt.Errorf("write restored control.db: %w", err)
		}
		if len(ownersData) > 0 {
			if err := writeAtomicPrivateFile(filepath.Join(cleanOut, "owners.json"), ownersData); err != nil {
				return controlPlaneRestoreResult{}, fmt.Errorf("write restored owners.json: %w", err)
			}
		}
		res.RestoreTarget = cleanOut
	}

	return res, nil
}

func writeAtomicPrivateFile(destPath string, data []byte) error {
	dir := filepath.Dir(destPath)
	tmp, err := os.CreateTemp(dir, ".ab-restore-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open parent dir %q for fsync: %w", dir, err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return fmt.Errorf("fsync parent dir %q: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close parent dir %q: %w", dir, closeErr)
	}
	return nil
}
