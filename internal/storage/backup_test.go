package storage

import (
	"archive/tar"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fakoli/anvil-bench/internal/db"
)

type recordedEnvCmd struct {
	Name        string
	Args        []string
	Env         []string
	CtxCanceled bool
	HasDeadline bool
}

type fakeBackupSystemOps struct {
	*fakeSystemOps

	envMu      sync.Mutex
	envCmds    []recordedEnvCmd
	envHandler func(ctx context.Context, env []string, name string, args []string) ([]byte, error)
}

func newFakeBackupSystemOps() *fakeBackupSystemOps {
	return &fakeBackupSystemOps{
		fakeSystemOps: newFakeSystemOps(),
	}
}

func (f *fakeBackupSystemOps) RunCommandWithEnv(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	f.envMu.Lock()
	defer f.envMu.Unlock()

	_, hasDeadline := ctx.Deadline()
	cpArgs := append([]string(nil), args...)
	cpEnv := append([]string(nil), env...)
	f.envCmds = append(f.envCmds, recordedEnvCmd{
		Name:        name,
		Args:        cpArgs,
		Env:         cpEnv,
		CtxCanceled: ctx.Err() != nil,
		HasDeadline: hasDeadline,
	})

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.envHandler != nil {
		return f.envHandler(ctx, cpEnv, name, cpArgs)
	}
	return nil, fmt.Errorf("unexpected env command %q %v", name, cpArgs)
}

func (f *fakeBackupSystemOps) envCommands() []recordedEnvCmd {
	f.envMu.Lock()
	defer f.envMu.Unlock()
	out := make([]recordedEnvCmd, len(f.envCmds))
	copy(out, f.envCmds)
	return out
}

func (f *fakeBackupSystemOps) totalCommandCount() int {
	f.mu.Lock()
	baseCount := len(f.cmds)
	f.mu.Unlock()
	f.envMu.Lock()
	envCount := len(f.envCmds)
	f.envMu.Unlock()
	return baseCount + envCount
}

func openTestBackupStore(t *testing.T, root string, now time.Time) *db.Store {
	t.Helper()
	dbPath := filepath.Join(root, "state", "control.db")
	st, err := db.Open(
		dbPath,
		db.WithMountDetector(func(string) (string, error) { return "ext4", nil }),
		db.WithClock(func() time.Time { return now }),
	)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()
	if _, err := st.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
		t.Fatalf("EnsurePrincipal: %v", err)
	}
	if err := st.CreateBench(ctx, db.Bench{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "guest",
		WorkspaceName:  "alice",
		Port:           8801,
		Phase:          "running",
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("CreateBench: %v", err)
	}
	return st
}

func writeTestPasswordFile(t *testing.T, dir, secret string) string {
	t.Helper()
	p := filepath.Join(dir, "backup.password")
	if err := os.WriteFile(p, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatalf("write password file: %v", err)
	}
	return p
}

func seedMountedTreeFixture(t *testing.T, mountTarget string) {
	t.Helper()
	files := map[string]string{
		"workspace/hello.txt": "hello anvil bench\n",
		"workspace/src/a.go":  "package main\nfunc main() {}\n",
		"h/.gitconfig":        "[user]\n\tname = alice\n",
	}
	for rel, body := range files {
		full := filepath.Join(mountTarget, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %q: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write %q: %v", full, err)
		}
	}
}

func copyTreeForTest(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatalf("mkdir %q: %v", dst, err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("readdir %q: %v", src, err)
	}
	for _, entry := range entries {
		srcPath := filepath.Join(src, entry.Name())
		dstPath := filepath.Join(dst, entry.Name())
		if entry.IsDir() {
			copyTreeForTest(t, srcPath, dstPath)
			continue
		}
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			t.Fatalf("read %q: %v", srcPath, err)
		}
		if err := os.WriteFile(dstPath, raw, 0o600); err != nil {
			t.Fatalf("write %q: %v", dstPath, err)
		}
	}
}

// writeTarFromTree packs srcRoot under archivePrefix (mirroring `borg create <repo>::<archive> <mountTarget>`,
// which strips the leading "/" and stores "<relMount>/...").
func writeTarFromTree(t *testing.T, srcRoot, archivePrefix, tarPath string) {
	t.Helper()
	f, err := os.Create(tarPath)
	if err != nil {
		t.Fatalf("create tar %q: %v", tarPath, err)
	}
	defer func() { _ = f.Close() }()

	tw := tar.NewWriter(f)
	defer func() {
		if err := tw.Close(); err != nil {
			t.Fatalf("close tar writer: %v", err)
		}
	}()

	prefix := strings.Trim(filepath.ToSlash(archivePrefix), "/")
	if prefix != "" {
		if err := tw.WriteHeader(&tar.Header{
			Name:     prefix + "/",
			Mode:     0o700,
			Typeflag: tar.TypeDir,
		}); err != nil {
			t.Fatalf("write prefix tar dir header: %v", err)
		}
	}

	err = filepath.WalkDir(srcRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil || rel == "." {
			return err
		}
		entryName := filepath.ToSlash(rel)
		if prefix != "" {
			entryName = prefix + "/" + entryName
		}
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{
				Name:     entryName + "/",
				Mode:     0o700,
				Typeflag: tar.TypeDir,
			})
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     entryName,
			Mode:     0o600,
			Size:     int64(len(raw)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			return err
		}
		_, err = tw.Write(raw)
		return err
	})
	if err != nil {
		t.Fatalf("walk tree for tar: %v", err)
	}
}

func copyRegularFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// handleFakeLosetup simulates `losetup -n -O BACK-FILE <dev>` and `losetup -n -O NAME -j <imagePath>`.
func handleFakeLosetup(loopBackFile map[string]string, args []string) ([]byte, error) {
	if slices.Contains(args, "-j") {
		img := args[len(args)-1]
		var devs []string
		for dev, back := range loopBackFile {
			if filepath.Clean(back) == filepath.Clean(img) {
				devs = append(devs, dev)
			}
		}
		slices.Sort(devs)
		if len(devs) == 0 {
			return nil, nil
		}
		return []byte(strings.Join(devs, "\n") + "\n"), nil
	}
	dev := args[len(args)-1]
	back, ok := loopBackFile[dev]
	if !ok {
		return nil, fmt.Errorf("losetup: %s not found", dev)
	}
	return []byte(back + "\n"), nil
}

func TestBackupVolumeDefaultResticAndRestoreVerify(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mountTarget := filepath.Join(root, "mounts", "alice")
	repoDir := filepath.Join(root, "backups", "restic-repo")
	restoreTarget := filepath.Join(root, "verify", "alice-restore")
	secretVal := "synthetic-restic-passphrase-never-in-argv"
	passwordFile := writeTestPasswordFile(t, root, secretVal)

	seedMountedTreeFixture(t, mountTarget)

	baseTime := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	verifyTime := baseTime.Add(2 * time.Minute)
	store := openTestBackupStore(t, root, baseTime)

	sys := newFakeBackupSystemOps()
	sys.mounted[mountTarget] = MountInfo{
		Mounted: true,
		FSType:  "ext4",
		Source:  "/dev/loop0",
		Options: "rw,nosuid,nodev,relatime",
	}

	// Simulate restic init, backup, and restore commands.
	snapshotStore := filepath.Join(root, "fake-restic-snapshots")
	backupSeq := 0
	sys.envHandler = func(_ context.Context, env []string, name string, args []string) ([]byte, error) {
		if name != "restic" {
			return nil, fmt.Errorf("unexpected binary %q", name)
		}
		// Assert password file is supplied via env and NEVER via argv.
		if !slices.Contains(env, "RESTIC_PASSWORD_FILE="+passwordFile) {
			return nil, fmt.Errorf("missing RESTIC_PASSWORD_FILE in env: %v", env)
		}
		for _, a := range args {
			if strings.Contains(a, secretVal) || strings.HasPrefix(a, "--password") {
				return nil, fmt.Errorf("password secret or password flag leaked in argv: %v", args)
			}
		}

		switch {
		case slices.Contains(args, "init"):
			if err := os.WriteFile(filepath.Join(repoDir, "config"), []byte(`{"id":"synthetic-repo"}`), 0o600); err != nil {
				return nil, err
			}
			return []byte("created restic repository\n"), nil
		case slices.Contains(args, "backup"):
			backupSeq++
			snapID := fmt.Sprintf("restic-snap-%04d", backupSeq)
			copyTreeForTest(t, mountTarget, filepath.Join(snapshotStore, snapID))
			return []byte(fmt.Sprintf(`{"message_type":"summary","snapshot_id":%q}`+"\n", snapID)), nil
		case slices.Contains(args, "restore"):
			restoreIdx := slices.Index(args, "restore")
			if restoreIdx < 0 || restoreIdx+1 >= len(args) {
				return nil, fmt.Errorf("missing snapshot id in restore args: %v", args)
			}
			snapID := args[restoreIdx+1]
			targetIdx := slices.Index(args, "--target")
			if targetIdx < 0 || targetIdx+1 >= len(args) {
				return nil, fmt.Errorf("missing --target in restore args: %v", args)
			}
			targetDir := args[targetIdx+1]
			// Simulate real restic preserving mountTarget path under --target.
			restoredMount := filepath.Join(targetDir, strings.TrimPrefix(mountTarget, "/"))
			copyTreeForTest(t, filepath.Join(snapshotStore, snapID), restoredMount)
			return nil, nil
		default:
			return nil, fmt.Errorf("unexpected restic subcommand: %v", args)
		}
	}

	mgr := NewManager(sys)

	// Method omitted -> MUST default to mounted-tree restic (D001).
	res, err := mgr.BackupVolume(ctx, BackupRequest{
		SandboxID:    "alice",
		MountTarget:  mountTarget,
		TargetDir:    repoDir,
		PasswordFile: passwordFile,
		Store:        store,
		Now:          func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatalf("BackupVolume default restic failed: %v", err)
	}

	if res.Method != BackupMethodRestic {
		t.Fatalf("Method = %q, want %q", res.Method, BackupMethodRestic)
	}
	if res.SnapshotID != "restic-snap-0001" {
		t.Fatalf("SnapshotID = %q, want restic-snap-0001", res.SnapshotID)
	}
	if !isValidSHA256Checksum(res.Checksum) {
		t.Fatalf("invalid checksum %q", res.Checksum)
	}
	if res.SizeBytes <= 0 {
		t.Fatalf("SizeBytes = %d, want > 0", res.SizeBytes)
	}
	if res.Status != BackupStatusCompleted {
		t.Fatalf("Status = %q, want %q", res.Status, BackupStatusCompleted)
	}
	if !res.CreatedAt.Equal(baseTime) {
		t.Fatalf("CreatedAt = %v, want %v", res.CreatedAt, baseTime)
	}

	// Verify restic init + backup + isolated digest restore were called and zero password appeared in any argv.
	cmds := sys.envCommands()
	if len(cmds) != 3 {
		t.Fatalf("restic commands count = %d, want 3 (init + backup + digest restore): %+v", len(cmds), cmds)
	}
	if !slices.Contains(cmds[0].Args, "init") || !slices.Contains(cmds[1].Args, "backup") || !slices.Contains(cmds[2].Args, "restore") {
		t.Fatalf("unexpected restic command order: %+v", cmds)
	}
	if !slices.Contains(cmds[1].Args, "sandbox:alice") {
		t.Fatalf("restic backup missing sandbox tag: %v", cmds[1].Args)
	}

	// Verify SQLite backup_snapshots row and UTC RFC3339 Z timestamp format.
	snaps, err := store.ListBackupSnapshots(ctx, "alice")
	if err != nil {
		t.Fatalf("ListBackupSnapshots: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("snapshot rows = %d, want 1", len(snaps))
	}
	if snaps[0].SnapshotID != "restic-snap-0001" || snaps[0].Method != BackupMethodRestic || snaps[0].Checksum != res.Checksum || snaps[0].VerifiedAt != nil {
		t.Fatalf("unexpected recorded snapshot: %+v", snaps[0])
	}

	var rawCreatedAt string
	if err := store.DB().QueryRowContext(ctx, `SELECT created_at FROM backup_snapshots WHERE snapshot_id = ?`, res.SnapshotID).Scan(&rawCreatedAt); err != nil {
		t.Fatalf("query created_at: %v", err)
	}
	if !strings.HasSuffix(rawCreatedAt, "Z") {
		t.Fatalf("created_at %q does not end with UTC Z", rawCreatedAt)
	}

	// Restore and verify into an isolated target directory.
	restoreRes, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
		SandboxID:       "alice",
		SnapshotID:      res.SnapshotID,
		TargetDir:       repoDir,
		RestoreTarget:   restoreTarget,
		LiveMountTarget: mountTarget,
		PasswordFile:    passwordFile,
		Store:           store,
		Now:             func() time.Time { return verifyTime },
	})
	if err != nil {
		t.Fatalf("RestoreAndVerify restic failed: %v", err)
	}
	if restoreRes.Checksum != res.Checksum || restoreRes.SizeBytes != res.SizeBytes {
		t.Fatalf("restore mismatch: got (%s, %d), want (%s, %d)", restoreRes.Checksum, restoreRes.SizeBytes, res.Checksum, res.SizeBytes)
	}
	if !restoreRes.VerifiedAt.Equal(verifyTime) {
		t.Fatalf("VerifiedAt = %v, want %v", restoreRes.VerifiedAt, verifyTime)
	}

	// Verify restored content exists directly at normalized RestoreTarget root (matching borg layout).
	restoredFile := filepath.Join(restoreTarget, "workspace", "hello.txt")
	gotBytes, err := os.ReadFile(restoredFile)
	if err != nil || string(gotBytes) != "hello anvil bench\n" {
		t.Fatalf("restored file content = %q err=%v", string(gotBytes), err)
	}

	// Verify SQLite backup_snapshots row updated with UTC verified_at and status = verified.
	snaps, err = store.ListBackupSnapshots(ctx, "alice")
	if err != nil {
		t.Fatalf("ListBackupSnapshots after verify: %v", err)
	}
	if snaps[0].VerifiedAt == nil || !snaps[0].VerifiedAt.Equal(verifyTime) || snaps[0].Status != BackupStatusVerified {
		t.Fatalf("expected verified snapshot in sqlite, got %+v", snaps[0])
	}

	// Second backup must skip restic init because repoDir/config exists.
	sys.envCmds = nil
	res2, err := mgr.BackupVolume(ctx, BackupRequest{
		SandboxID:    "alice",
		MountTarget:  mountTarget,
		TargetDir:    repoDir,
		PasswordFile: passwordFile,
		Store:        store,
		Now:          func() time.Time { return baseTime.Add(5 * time.Minute) },
	})
	if err != nil {
		t.Fatalf("second restic backup failed: %v", err)
	}
	if res2.SnapshotID != "restic-snap-0002" {
		t.Fatalf("second SnapshotID = %q, want restic-snap-0002", res2.SnapshotID)
	}
	cmds = sys.envCommands()
	if len(cmds) != 2 || !slices.Contains(cmds[0].Args, "backup") || !slices.Contains(cmds[1].Args, "restore") {
		t.Fatalf("second backup should only run restic backup + digest restore, got %+v", cmds)
	}
}

// F2 regression: live guest writes immediately after capture MUST NOT invalidate recorded
// restic/borg snapshot checksums because digests are computed from the immutable captured snapshot.
func TestBackupVolumeImmutableDigestSurvivesLiveMutationAfterCapture(t *testing.T) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 26, 9, 30, 0, 0, time.UTC)

	t.Run("restic", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		repoDir := filepath.Join(root, "backups", "restic-repo")
		restoreTarget := filepath.Join(root, "verify", "alice-restic-f2")
		passwordFile := writeTestPasswordFile(t, root, "synthetic-f2-restic-secret")
		seedMountedTreeFixture(t, mountTarget)
		store := openTestBackupStore(t, root, baseTime)

		capturedDir := filepath.Join(root, "captured-restic")
		sys := newFakeBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			switch {
			case slices.Contains(args, "init"):
				return nil, os.WriteFile(filepath.Join(repoDir, "config"), []byte(`{}`), 0o600)
			case slices.Contains(args, "backup"):
				// Capture original state into immutable repo, THEN mutate live mountTarget!
				copyTreeForTest(t, mountTarget, capturedDir)
				if err := os.WriteFile(filepath.Join(mountTarget, "workspace", "hello.txt"), []byte("MUTATED LIVE GUEST WRITE AFTER CAPTURE\n"), 0o600); err != nil {
					return nil, err
				}
				return []byte(`{"message_type":"summary","snapshot_id":"snap-f2-immutable"}` + "\n"), nil
			case slices.Contains(args, "restore"):
				targetIdx := slices.Index(args, "--target")
				dst := filepath.Join(args[targetIdx+1], strings.TrimPrefix(mountTarget, "/"))
				copyTreeForTest(t, capturedDir, dst)
				return nil, nil
			default:
				return nil, fmt.Errorf("unexpected restic args: %v", args)
			}
		}

		mgr := NewManager(sys)
		backupRes, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodRestic,
			MountTarget:  mountTarget,
			TargetDir:    repoDir,
			PasswordFile: passwordFile,
			Store:        store,
			Now:          func() time.Time { return baseTime },
		})
		if err != nil {
			t.Fatalf("BackupVolume restic: %v", err)
		}

		// Checksum MUST match capturedDir, NOT mutated mountTarget!
		capturedSum, _, err := hashDirectoryTree(capturedDir)
		if err != nil {
			t.Fatalf("hash capturedDir: %v", err)
		}
		if backupRes.Checksum != capturedSum {
			t.Fatalf("recorded checksum %s != immutable captured checksum %s", backupRes.Checksum, capturedSum)
		}

		if _, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
			SandboxID:       "alice",
			SnapshotID:      backupRes.SnapshotID,
			TargetDir:       repoDir,
			RestoreTarget:   restoreTarget,
			LiveMountTarget: mountTarget,
			PasswordFile:    passwordFile,
			Store:           store,
		}); err != nil {
			t.Fatalf("RestoreAndVerify after live guest mutation failed: %v", err)
		}
	})

	t.Run("borg", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		repoDir := filepath.Join(root, "backups", "borg-repo")
		restoreTarget := filepath.Join(root, "verify", "alice-borg-f2")
		passwordFile := writeTestPasswordFile(t, root, "synthetic-f2-borg-secret")
		seedMountedTreeFixture(t, mountTarget)
		store := openTestBackupStore(t, root, baseTime)

		capturedDir := filepath.Join(root, "captured-borg")
		sys := newFakeBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			switch args[0] {
			case "init":
				return nil, os.WriteFile(filepath.Join(repoDir, "config"), []byte("[repository]\n"), 0o600)
			case "create":
				copyTreeForTest(t, mountTarget, capturedDir)
				if err := os.WriteFile(filepath.Join(mountTarget, "workspace", "hello.txt"), []byte("MUTATED LIVE GUEST WRITE AFTER BORG CREATE\n"), 0o600); err != nil {
					return nil, err
				}
				return nil, nil
			case "export-tar":
				writeTarFromTree(t, capturedDir, strings.TrimPrefix(mountTarget, "/"), args[len(args)-1])
				return nil, nil
			default:
				return nil, fmt.Errorf("unexpected borg args: %v", args)
			}
		}

		mgr := NewManager(sys)
		backupRes, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodBorg,
			MountTarget:  mountTarget,
			TargetDir:    repoDir,
			PasswordFile: passwordFile,
			Store:        store,
			Now:          func() time.Time { return baseTime },
		})
		if err != nil {
			t.Fatalf("BackupVolume borg: %v", err)
		}

		capturedSum, _, err := hashDirectoryTree(capturedDir)
		if err != nil {
			t.Fatalf("hash capturedDir: %v", err)
		}
		if backupRes.Checksum != capturedSum {
			t.Fatalf("recorded borg checksum %s != immutable captured checksum %s", backupRes.Checksum, capturedSum)
		}

		if _, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
			SandboxID:       "alice",
			SnapshotID:      backupRes.SnapshotID,
			TargetDir:       repoDir,
			RestoreTarget:   restoreTarget,
			LiveMountTarget: mountTarget,
			PasswordFile:    passwordFile,
			Store:           store,
		}); err != nil {
			t.Fatalf("RestoreAndVerify borg after live guest mutation failed: %v", err)
		}
	})
}

// F3 regression: restic must reject caller-supplied SnapshotID and fail closed when
// restic backup JSON summary does not return a valid snapshot_id.
func TestBackupVolumeResticSnapshotIDContract(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mountTarget := filepath.Join(root, "mounts", "alice")
	repoDir := filepath.Join(root, "backups", "restic-repo")
	passwordFile := writeTestPasswordFile(t, root, "synthetic-f3-secret")
	seedMountedTreeFixture(t, mountTarget)
	store := openTestBackupStore(t, root, time.Date(2026, 12, 26, 9, 45, 0, 0, time.UTC))

	t.Run("rejects caller-supplied SnapshotID for restic", func(t *testing.T) {
		sys := newFakeBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		mgr := NewManager(sys)

		_, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodRestic,
			MountTarget:  mountTarget,
			TargetDir:    repoDir,
			PasswordFile: passwordFile,
			SnapshotID:   "caller-supplied-unrestorable-id",
			Store:        store,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("caller SnapshotID err = %v, want ErrInvalidInput", err)
		}
		if sys.totalCommandCount() != 0 {
			t.Fatalf("caller SnapshotID executed commands unexpectedly")
		}
	})

	t.Run("fails closed when restic JSON summary omits snapshot_id", func(t *testing.T) {
		sys := newFakeBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			if slices.Contains(args, "init") {
				return nil, os.WriteFile(filepath.Join(repoDir, "config"), []byte(`{}`), 0o600)
			}
			if slices.Contains(args, "backup") {
				return []byte(`{"message_type":"summary","files_new":3}` + "\n"), nil
			}
			return nil, fmt.Errorf("unexpected args: %v", args)
		}
		mgr := NewManager(sys)

		_, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodRestic,
			MountTarget:  mountTarget,
			TargetDir:    repoDir,
			PasswordFile: passwordFile,
			Store:        store,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("missing summary snapshot_id err = %v, want ErrInvalidInput", err)
		}
		snaps, listErr := store.ListBackupSnapshots(ctx, "alice")
		if listErr != nil || len(snaps) != 0 {
			t.Fatalf("expected zero persisted snapshots on missing restic ID, got %+v err=%v", snaps, listErr)
		}
	})
}

// F7 regression: SQLite RecordBackupSnapshot failure rolls back the newly captured
// restic/borg snapshot (and surfaces joined error if rollback also fails).
func TestBackupVolumeRollsBackUntrackedSnapshotOnDBFailure(t *testing.T) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 26, 9, 50, 0, 0, time.UTC)

	t.Run("restic rollback succeeds on DB registration conflict", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		repoDir := filepath.Join(root, "backups", "restic-repo")
		passwordFile := writeTestPasswordFile(t, root, "synthetic-f7-restic")
		seedMountedTreeFixture(t, mountTarget)
		store := openTestBackupStore(t, root, baseTime)

		// Pre-register "snap-dup-f7" so RecordBackupSnapshot fails with PK conflict.
		if err := store.RecordBackupSnapshot(ctx, db.BackupSnapshot{
			SnapshotID: "snap-dup-f7",
			SandboxID:  "alice",
			Method:     BackupMethodRestic,
			CreatedAt:  baseTime,
			SizeBytes:  10,
			Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000001",
			Status:     BackupStatusCompleted,
		}); err != nil {
			t.Fatalf("seed dup snapshot: %v", err)
		}

		var forgotIDs []string
		sys := newFakeBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			switch {
			case slices.Contains(args, "init"):
				return nil, os.WriteFile(filepath.Join(repoDir, "config"), []byte(`{}`), 0o600)
			case slices.Contains(args, "backup"):
				return []byte(`{"message_type":"summary","snapshot_id":"snap-dup-f7"}` + "\n"), nil
			case slices.Contains(args, "restore"):
				targetIdx := slices.Index(args, "--target")
				copyTreeForTest(t, mountTarget, filepath.Join(args[targetIdx+1], strings.TrimPrefix(mountTarget, "/")))
				return nil, nil
			case slices.Contains(args, "forget"):
				forgotIDs = append(forgotIDs, args[len(args)-1])
				return nil, nil
			default:
				return nil, fmt.Errorf("unexpected restic args: %v", args)
			}
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodRestic,
			MountTarget:  mountTarget,
			TargetDir:    repoDir,
			PasswordFile: passwordFile,
			Store:        store,
		})
		if !errors.Is(err, db.ErrConflict) {
			t.Fatalf("expected wrapped db.ErrConflict, got %v", err)
		}
		if !slices.Equal(forgotIDs, []string{"snap-dup-f7"}) {
			t.Fatalf("expected rollback restic forget for snap-dup-f7, got %v", forgotIDs)
		}
	})

	t.Run("restic rollback failure returns joined DB and rollback error", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		repoDir := filepath.Join(root, "backups", "restic-repo")
		passwordFile := writeTestPasswordFile(t, root, "synthetic-f7-restic-join")
		seedMountedTreeFixture(t, mountTarget)
		store := openTestBackupStore(t, root, baseTime)
		if err := store.RecordBackupSnapshot(ctx, db.BackupSnapshot{
			SnapshotID: "snap-dup-join",
			SandboxID:  "alice",
			Method:     BackupMethodRestic,
			CreatedAt:  baseTime,
			SizeBytes:  10,
			Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000002",
			Status:     BackupStatusCompleted,
		}); err != nil {
			t.Fatalf("seed dup snapshot: %v", err)
		}

		rollbackErr := errors.New("repo lock timeout")
		sys := newFakeBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			switch {
			case slices.Contains(args, "init"):
				return nil, os.WriteFile(filepath.Join(repoDir, "config"), []byte(`{}`), 0o600)
			case slices.Contains(args, "backup"):
				return []byte(`{"message_type":"summary","snapshot_id":"snap-dup-join"}` + "\n"), nil
			case slices.Contains(args, "restore"):
				targetIdx := slices.Index(args, "--target")
				copyTreeForTest(t, mountTarget, filepath.Join(args[targetIdx+1], strings.TrimPrefix(mountTarget, "/")))
				return nil, nil
			case slices.Contains(args, "forget"):
				return nil, rollbackErr
			default:
				return nil, fmt.Errorf("unexpected restic args: %v", args)
			}
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodRestic,
			MountTarget:  mountTarget,
			TargetDir:    repoDir,
			PasswordFile: passwordFile,
			Store:        store,
		})
		if !errors.Is(err, db.ErrConflict) || !errors.Is(err, rollbackErr) {
			t.Fatalf("expected joined db.ErrConflict and rollbackErr, got %v", err)
		}
	})

	t.Run("borg rollback deletes archive on DB registration failure", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		repoDir := filepath.Join(root, "backups", "borg-repo")
		passwordFile := writeTestPasswordFile(t, root, "synthetic-f7-borg")
		seedMountedTreeFixture(t, mountTarget)
		store := openTestBackupStore(t, root, baseTime)
		if err := store.RecordBackupSnapshot(ctx, db.BackupSnapshot{
			SnapshotID: "sbx:alice:dup-f7",
			SandboxID:  "alice",
			Method:     BackupMethodBorg,
			CreatedAt:  baseTime,
			SizeBytes:  10,
			Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000003",
			Status:     BackupStatusCompleted,
		}); err != nil {
			t.Fatalf("seed dup borg snapshot: %v", err)
		}

		var deletedSpecs []string
		sys := newFakeBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			switch args[0] {
			case "init":
				return nil, os.WriteFile(filepath.Join(repoDir, "config"), []byte("[repository]\n"), 0o600)
			case "create":
				return nil, nil
			case "export-tar":
				writeTarFromTree(t, mountTarget, strings.TrimPrefix(mountTarget, "/"), args[len(args)-1])
				return nil, nil
			case "delete":
				deletedSpecs = append(deletedSpecs, args[len(args)-1])
				return nil, nil
			default:
				return nil, fmt.Errorf("unexpected borg args: %v", args)
			}
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodBorg,
			MountTarget:  mountTarget,
			TargetDir:    repoDir,
			PasswordFile: passwordFile,
			SnapshotID:   "sbx:alice:dup-f7",
			Store:        store,
		})
		if !errors.Is(err, db.ErrConflict) {
			t.Fatalf("expected wrapped db.ErrConflict, got %v", err)
		}
		wantSpec := repoDir + "::sbx:alice:dup-f7"
		if !slices.Equal(deletedSpecs, []string{wantSpec}) {
			t.Fatalf("expected rollback borg delete for %q, got %v", wantSpec, deletedSpecs)
		}
	})
}

func TestBackupVolumeResticPasswordFileHardening(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mountTarget := filepath.Join(root, "mounts", "alice")
	repoDir := filepath.Join(root, "backups", "repo")
	seedMountedTreeFixture(t, mountTarget)

	sys := newFakeBackupSystemOps()
	sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
	mgr := NewManager(sys)

	worldReadable := filepath.Join(root, "world.pw")
	if err := os.WriteFile(worldReadable, []byte("secret\n"), 0o644); err != nil {
		t.Fatalf("write worldReadable: %v", err)
	}
	emptyFile := filepath.Join(root, "empty.pw")
	if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
		t.Fatalf("write emptyFile: %v", err)
	}
	goodFile := writeTestPasswordFile(t, root, "good-secret")
	symFile := filepath.Join(root, "sym.pw")
	if err := os.Symlink(goodFile, symFile); err != nil {
		t.Fatalf("symlink password file: %v", err)
	}

	cases := []struct {
		name    string
		pwFile  string
		wantErr error
	}{
		{name: "missing password file path", pwFile: "", wantErr: ErrBackupPasswordRequired},
		{name: "nonexistent password file", pwFile: filepath.Join(root, "nope.pw"), wantErr: ErrBackupPasswordRequired},
		{name: "world-readable password file", pwFile: worldReadable, wantErr: ErrBackupPasswordRequired},
		{name: "empty password file", pwFile: emptyFile, wantErr: ErrBackupPasswordRequired},
		{name: "symlinked password file", pwFile: symFile, wantErr: ErrSymlinkPath},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mgr.BackupVolume(ctx, BackupRequest{
				SandboxID:    "alice",
				Method:       BackupMethodRestic,
				MountTarget:  mountTarget,
				TargetDir:    repoDir,
				PasswordFile: tc.pwFile,
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: err = %v, want %v", tc.name, err, tc.wantErr)
			}
			if sys.totalCommandCount() != 0 {
				t.Fatalf("%s executed commands unexpectedly", tc.name)
			}
		})
	}
}

func TestBackupVolumeXFSReflinkOrderingAndRestoreVerify(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mountTarget := filepath.Join(root, "mounts", "alice")
	imagePath := filepath.Join(root, "volumes", "alice.ext4")
	targetDir := filepath.Join(root, "backups", "xfs")
	restoreTarget := filepath.Join(root, "verify", "alice-xfs")

	if err := os.MkdirAll(mountTarget, 0o750); err != nil {
		t.Fatalf("mkdir mountTarget: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(imagePath), 0o700); err != nil {
		t.Fatalf("mkdir volumes: %v", err)
	}
	imgData := []byte("synthetic-ext4-filesystem-image-payload-for-xfs-reflink-snapshot")
	if err := os.WriteFile(imagePath, imgData, 0o600); err != nil {
		t.Fatalf("write imagePath: %v", err)
	}

	baseTime := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	store := openTestBackupStore(t, root, baseTime)

	sys := newFakeBackupSystemOps()
	sys.loopBackFile["/dev/loop0"] = imagePath
	sys.mounted[mountTarget] = MountInfo{
		Mounted: true,
		FSType:  "ext4",
		Source:  "/dev/loop0",
		Options: "rw,nosuid,nodev,relatime",
	}
	sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
		switch name {
		case "losetup":
			return handleFakeLosetup(sys.loopBackFile, args)
		case "fsfreeze":
			return nil, nil
		case "cp":
			if len(args) != 3 {
				return nil, fmt.Errorf("unexpected cp args: %v", args)
			}
			return nil, copyRegularFile(args[1], args[2])
		default:
			return nil, fmt.Errorf("unexpected command %q %v", name, args)
		}
	}

	mgr := NewManager(sys)
	res, err := mgr.BackupVolume(ctx, BackupRequest{
		SandboxID:   "alice",
		Method:      BackupMethodXFSReflink,
		MountTarget: mountTarget,
		ImagePath:   imagePath,
		TargetDir:   targetDir,
		SnapshotID:  "snap-alice-xfs-01",
		Store:       store,
		Now:         func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatalf("BackupVolume xfs-reflink failed: %v", err)
	}

	// Verify exact ordering: losetup -j -> losetup BACK-FILE -> fsfreeze -f -> cp --reflink=always -> fsfreeze -u.
	wantNames := []string{"losetup", "losetup", "fsfreeze", "cp", "fsfreeze"}
	if got := sys.commandNames(); !slices.Equal(got, wantNames) {
		t.Fatalf("commands = %v, want %v", got, wantNames)
	}
	if !slices.Equal(sys.cmds[2].Args, []string{"-f", mountTarget}) {
		t.Fatalf("cmd[2] = %+v, want fsfreeze -f %s", sys.cmds[2], mountTarget)
	}
	if len(sys.cmds[3].Args) != 3 || sys.cmds[3].Args[0] != "--reflink=always" || sys.cmds[3].Args[1] != imagePath {
		t.Fatalf("cmd[3] = %+v, want cp --reflink=always %s <tmp>", sys.cmds[3], imagePath)
	}
	if !slices.Equal(sys.cmds[4].Args, []string{"-u", mountTarget}) {
		t.Fatalf("cmd[4] = %+v, want fsfreeze -u %s", sys.cmds[4], mountTarget)
	}

	if res.SizeBytes != int64(len(imgData)) {
		t.Fatalf("SizeBytes = %d, want %d", res.SizeBytes, len(imgData))
	}
	if !isValidSHA256Checksum(res.Checksum) {
		t.Fatalf("invalid checksum %q", res.Checksum)
	}
	info, err := os.Lstat(res.ArtifactPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot artifact stat err=%v mode=%v, want 0600", err, info)
	}

	// Verify isolated restore & checksum check.
	verifyTime := baseTime.Add(5 * time.Minute)
	restoreRes, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
		SandboxID:       "alice",
		SnapshotID:      res.SnapshotID,
		TargetDir:       targetDir,
		RestoreTarget:   restoreTarget,
		LiveMountTarget: mountTarget,
		Store:           store,
		Now:             func() time.Time { return verifyTime },
	})
	if err != nil {
		t.Fatalf("RestoreAndVerify xfs-reflink failed: %v", err)
	}
	if restoreRes.Checksum != res.Checksum || restoreRes.SizeBytes != res.SizeBytes {
		t.Fatalf("restore mismatch: %+v vs %+v", restoreRes, res)
	}
	restoredBytes, err := os.ReadFile(filepath.Join(restoreTarget, res.SnapshotID+".ext4"))
	if err != nil || string(restoredBytes) != string(imgData) {
		t.Fatalf("restored ext4 bytes mismatch: %q err=%v", string(restoredBytes), err)
	}
}

// F1 regression: xfs-reflink must verify MountTarget actually backs ImagePath and refuse
// copying whenever ImagePath is attached/mounted elsewhere or mismatched.
func TestBackupVolumeXFSReflinkBackingVerificationF1(t *testing.T) {
	ctx := context.Background()

	setupFixture := func(t *testing.T) (mountTarget, imagePath, otherImage, targetDir string) {
		t.Helper()
		root := t.TempDir()
		mountTarget = filepath.Join(root, "mounts", "alice")
		imagePath = filepath.Join(root, "volumes", "alice.ext4")
		otherImage = filepath.Join(root, "volumes", "bob.ext4")
		targetDir = filepath.Join(root, "backups", "xfs")
		if err := os.MkdirAll(mountTarget, 0o750); err != nil {
			t.Fatalf("mkdir mountTarget: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(imagePath), 0o700); err != nil {
			t.Fatalf("mkdir volumes: %v", err)
		}
		if err := os.WriteFile(imagePath, []byte("alice-ext4-image"), 0o600); err != nil {
			t.Fatalf("write imagePath: %v", err)
		}
		if err := os.WriteFile(otherImage, []byte("bob-ext4-image"), 0o600); err != nil {
			t.Fatalf("write otherImage: %v", err)
		}
		return
	}

	t.Run("rejects MountTarget backed by a different ext4 image", func(t *testing.T) {
		mountTarget, imagePath, otherImage, targetDir := setupFixture(t)
		sys := newFakeBackupSystemOps()
		sys.loopBackFile["/dev/loop0"] = otherImage
		sys.loopBackFile["/dev/loop1"] = imagePath
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			if name == "losetup" {
				return handleFakeLosetup(sys.loopBackFile, args)
			}
			return nil, fmt.Errorf("must not invoke %s %v on backing mismatch", name, args)
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:   "alice",
			Method:      BackupMethodXFSReflink,
			MountTarget: mountTarget,
			ImagePath:   imagePath,
			TargetDir:   targetDir,
		})
		if !errors.Is(err, ErrRawLiveCopyForbidden) {
			t.Fatalf("backing mismatch err = %v, want ErrRawLiveCopyForbidden", err)
		}
		if slices.Contains(sys.commandNames(), "cp") || slices.Contains(sys.commandNames(), "fsfreeze") {
			t.Fatalf("backing mismatch invoked freeze/copy: %v", sys.commandNames())
		}
	})

	t.Run("rejects unmounted MountTarget when ImagePath is still attached to a loop device elsewhere", func(t *testing.T) {
		mountTarget, imagePath, _, targetDir := setupFixture(t)
		sys := newFakeBackupSystemOps()
		sys.loopBackFile["/dev/loop2"] = imagePath
		// mountTarget is NOT mounted, but imagePath is still attached to /dev/loop2!
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			if name == "losetup" {
				return handleFakeLosetup(sys.loopBackFile, args)
			}
			return nil, fmt.Errorf("must not invoke %s %v when image is attached elsewhere", name, args)
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:   "alice",
			Method:      BackupMethodXFSReflink,
			MountTarget: mountTarget,
			ImagePath:   imagePath,
			TargetDir:   targetDir,
		})
		if !errors.Is(err, ErrRawLiveCopyForbidden) {
			t.Fatalf("attached-elsewhere err = %v, want ErrRawLiveCopyForbidden", err)
		}
		if slices.Contains(sys.commandNames(), "cp") || slices.Contains(sys.commandNames(), "fsfreeze") {
			t.Fatalf("attached-elsewhere invoked freeze/copy: %v", sys.commandNames())
		}
	})

	t.Run("rejects ImagePath attached to a second loop device in addition to MountTarget", func(t *testing.T) {
		mountTarget, imagePath, _, targetDir := setupFixture(t)
		sys := newFakeBackupSystemOps()
		sys.loopBackFile["/dev/loop0"] = imagePath
		sys.loopBackFile["/dev/loop3"] = imagePath
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			if name == "losetup" {
				return handleFakeLosetup(sys.loopBackFile, args)
			}
			return nil, fmt.Errorf("must not invoke %s %v when image has duplicate loop attachment", name, args)
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:   "alice",
			Method:      BackupMethodXFSReflink,
			MountTarget: mountTarget,
			ImagePath:   imagePath,
			TargetDir:   targetDir,
		})
		if !errors.Is(err, ErrRawLiveCopyForbidden) {
			t.Fatalf("duplicate loop attachment err = %v, want ErrRawLiveCopyForbidden", err)
		}
	})

	t.Run("rejects non-ext4 fstype mounted at MountTarget", func(t *testing.T) {
		mountTarget, imagePath, _, targetDir := setupFixture(t)
		sys := newFakeBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "tmpfs", Source: "tmpfs", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			if name == "losetup" {
				return handleFakeLosetup(sys.loopBackFile, args)
			}
			return nil, fmt.Errorf("must not invoke %s %v on non-ext4 mount", name, args)
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:   "alice",
			Method:      BackupMethodXFSReflink,
			MountTarget: mountTarget,
			ImagePath:   imagePath,
			TargetDir:   targetDir,
		})
		if !errors.Is(err, ErrRawLiveCopyForbidden) {
			t.Fatalf("tmpfs mount err = %v, want ErrRawLiveCopyForbidden", err)
		}
	})

	t.Run("allows offline reflink when MountTarget is unmounted AND losetup proves zero attachments", func(t *testing.T) {
		mountTarget, imagePath, _, targetDir := setupFixture(t)
		sys := newFakeBackupSystemOps()
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			switch name {
			case "losetup":
				return handleFakeLosetup(sys.loopBackFile, args)
			case "cp":
				return nil, copyRegularFile(args[1], args[2])
			default:
				return nil, fmt.Errorf("unexpected cmd %s %v", name, args)
			}
		}

		mgr := NewManager(sys)
		res, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:   "alice",
			Method:      BackupMethodXFSReflink,
			MountTarget: mountTarget,
			ImagePath:   imagePath,
			TargetDir:   targetDir,
			SnapshotID:  "snap-offline-proven",
		})
		if err != nil {
			t.Fatalf("offline proven reflink failed: %v", err)
		}
		if !slices.Equal(sys.commandNames(), []string{"losetup", "cp"}) {
			t.Fatalf("offline proven commands = %v, want [losetup cp]", sys.commandNames())
		}
		if res.SnapshotID != "snap-offline-proven" {
			t.Fatalf("SnapshotID = %q, want snap-offline-proven", res.SnapshotID)
		}
	})
}

func TestBackupVolumeXFSReflinkGuaranteedUnfreezeOnCopyErrorAndCancellation(t *testing.T) {
	t.Run("unfreezes on cp --reflink=always failure", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		imagePath := filepath.Join(root, "volumes", "alice.ext4")
		targetDir := filepath.Join(root, "backups", "xfs")
		if err := os.MkdirAll(mountTarget, 0o750); err != nil {
			t.Fatalf("mkdir mountTarget: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(imagePath), 0o700); err != nil {
			t.Fatalf("mkdir volumes: %v", err)
		}
		if err := os.WriteFile(imagePath, []byte("ext4-data"), 0o600); err != nil {
			t.Fatalf("write imagePath: %v", err)
		}

		store := openTestBackupStore(t, root, time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC))
		copyErr := errors.New("EXDEV: reflink not supported across devices")

		sys := newFakeBackupSystemOps()
		sys.loopBackFile["/dev/loop0"] = imagePath
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			if name == "losetup" {
				return handleFakeLosetup(sys.loopBackFile, args)
			}
			if name == "cp" {
				return nil, copyErr
			}
			return nil, nil
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(context.Background(), BackupRequest{
			SandboxID:   "alice",
			Method:      BackupMethodXFSReflink,
			MountTarget: mountTarget,
			ImagePath:   imagePath,
			TargetDir:   targetDir,
			SnapshotID:  "snap-copy-fail",
			Store:       store,
		})
		if !errors.Is(err, copyErr) {
			t.Fatalf("err = %v, want wrapped copyErr", err)
		}

		// MUST have executed losetup checks -> fsfreeze -f -> cp -> fsfreeze -u!
		wantNames := []string{"losetup", "losetup", "fsfreeze", "cp", "fsfreeze"}
		if got := sys.commandNames(); !slices.Equal(got, wantNames) {
			t.Fatalf("commands = %v, want %v", got, wantNames)
		}
		last := sys.cmds[len(sys.cmds)-1]
		if last.Name != "fsfreeze" || !slices.Equal(last.Args, []string{"-u", mountTarget}) || last.CtxCanceled {
			t.Fatalf("unfreeze command = %+v, want non-canceled fsfreeze -u %s", last, mountTarget)
		}

		// Zero snapshots recorded in SQLite and zero leftover snapshot files on disk.
		snaps, err := store.ListBackupSnapshots(context.Background(), "alice")
		if err != nil || len(snaps) != 0 {
			t.Fatalf("expected 0 recorded snapshots on failure, got %d err=%v", len(snaps), err)
		}
		entries, _ := os.ReadDir(filepath.Join(targetDir, "alice"))
		if len(entries) != 0 {
			t.Fatalf("expected 0 leftover snapshot files, got %v", entries)
		}
	})

	t.Run("unfreezes via WithoutCancel even when caller context is canceled", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		imagePath := filepath.Join(root, "volumes", "alice.ext4")
		targetDir := filepath.Join(root, "backups", "xfs")
		if err := os.MkdirAll(mountTarget, 0o750); err != nil {
			t.Fatalf("mkdir mountTarget: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(imagePath), 0o700); err != nil {
			t.Fatalf("mkdir volumes: %v", err)
		}
		if err := os.WriteFile(imagePath, []byte("ext4-data"), 0o600); err != nil {
			t.Fatalf("write imagePath: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		var unfreezeHasDeadline bool

		sys := newFakeBackupSystemOps()
		sys.loopBackFile["/dev/loop0"] = imagePath
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(cmdCtx context.Context, name string, args []string) ([]byte, error) {
			if name == "losetup" {
				return handleFakeLosetup(sys.loopBackFile, args)
			}
			if name == "fsfreeze" && len(args) > 0 && args[0] == "-f" {
				// Simulate caller cancellation immediately after fsfreeze -f succeeds.
				cancel()
				return nil, nil
			}
			if name == "fsfreeze" && len(args) > 0 && args[0] == "-u" {
				_, unfreezeHasDeadline = cmdCtx.Deadline()
				return nil, nil
			}
			return nil, nil
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:       "alice",
			Method:          BackupMethodXFSReflink,
			MountTarget:     mountTarget,
			ImagePath:       imagePath,
			TargetDir:       targetDir,
			UnfreezeTimeout: 5 * time.Second,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}

		wantNames := []string{"losetup", "losetup", "fsfreeze", "cp", "fsfreeze"}
		if got := sys.commandNames(); !slices.Equal(got, wantNames) {
			t.Fatalf("commands = %v, want %v", got, wantNames)
		}
		if !sys.cmds[3].CtxCanceled {
			t.Fatalf("expected cp command to observe canceled context")
		}
		unfreezeCmd := sys.cmds[4]
		if unfreezeCmd.Name != "fsfreeze" || !slices.Equal(unfreezeCmd.Args, []string{"-u", mountTarget}) {
			t.Fatalf("unfreezeCmd = %+v, want fsfreeze -u %s", unfreezeCmd, mountTarget)
		}
		if unfreezeCmd.CtxCanceled {
			t.Fatalf("fsfreeze -u received canceled context; must use context.WithoutCancel")
		}
		if !unfreezeHasDeadline {
			t.Fatalf("fsfreeze -u context must carry a bounded timeout deadline")
		}
	})

	t.Run("joins copy error and ErrUnfreezeFailed when unfreeze also fails", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		imagePath := filepath.Join(root, "volumes", "alice.ext4")
		targetDir := filepath.Join(root, "backups", "xfs")
		if err := os.MkdirAll(mountTarget, 0o750); err != nil {
			t.Fatalf("mkdir mountTarget: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(imagePath), 0o700); err != nil {
			t.Fatalf("mkdir volumes: %v", err)
		}
		if err := os.WriteFile(imagePath, []byte("ext4-data"), 0o600); err != nil {
			t.Fatalf("write imagePath: %v", err)
		}

		copyErr := errors.New("disk IO error")
		sys := newFakeBackupSystemOps()
		sys.loopBackFile["/dev/loop0"] = imagePath
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			if name == "losetup" {
				return handleFakeLosetup(sys.loopBackFile, args)
			}
			if name == "cp" {
				return nil, copyErr
			}
			if name == "fsfreeze" && len(args) > 0 && args[0] == "-u" {
				return nil, errors.New("EBUSY")
			}
			return nil, nil
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(context.Background(), BackupRequest{
			SandboxID:   "alice",
			Method:      BackupMethodXFSReflink,
			MountTarget: mountTarget,
			ImagePath:   imagePath,
			TargetDir:   targetDir,
		})
		if !errors.Is(err, copyErr) || !errors.Is(err, ErrUnfreezeFailed) {
			t.Fatalf("err = %v, want joined copyErr and ErrUnfreezeFailed", err)
		}
	})

	t.Run("fsfreeze -f failure aborts without running cp or fsfreeze -u", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		imagePath := filepath.Join(root, "volumes", "alice.ext4")
		targetDir := filepath.Join(root, "backups", "xfs")
		if err := os.MkdirAll(mountTarget, 0o750); err != nil {
			t.Fatalf("mkdir mountTarget: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(imagePath), 0o700); err != nil {
			t.Fatalf("mkdir volumes: %v", err)
		}
		if err := os.WriteFile(imagePath, []byte("ext4-data"), 0o600); err != nil {
			t.Fatalf("write imagePath: %v", err)
		}

		freezeErr := errors.New("EPERM")
		sys := newFakeBackupSystemOps()
		sys.loopBackFile["/dev/loop0"] = imagePath
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			if name == "losetup" {
				return handleFakeLosetup(sys.loopBackFile, args)
			}
			if name == "fsfreeze" && len(args) > 0 && args[0] == "-f" {
				return nil, freezeErr
			}
			return nil, fmt.Errorf("should not have invoked %s %v", name, args)
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(context.Background(), BackupRequest{
			SandboxID:   "alice",
			Method:      BackupMethodXFSReflink,
			MountTarget: mountTarget,
			ImagePath:   imagePath,
			TargetDir:   targetDir,
		})
		if !errors.Is(err, freezeErr) {
			t.Fatalf("err = %v, want freezeErr", err)
		}
		wantNames := []string{"losetup", "losetup", "fsfreeze"}
		if got := sys.commandNames(); !slices.Equal(got, wantNames) {
			t.Fatalf("commands = %v, want %v", got, wantNames)
		}
	})

	t.Run("unfreeze failure after copy succeeds returns ErrUnfreezeFailed and cleans up staging file", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		imagePath := filepath.Join(root, "volumes", "alice.ext4")
		targetDir := filepath.Join(root, "backups", "xfs")
		if err := os.MkdirAll(mountTarget, 0o750); err != nil {
			t.Fatalf("mkdir mountTarget: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(imagePath), 0o700); err != nil {
			t.Fatalf("mkdir volumes: %v", err)
		}
		if err := os.WriteFile(imagePath, []byte("ext4-data"), 0o600); err != nil {
			t.Fatalf("write imagePath: %v", err)
		}

		sys := newFakeBackupSystemOps()
		sys.loopBackFile["/dev/loop0"] = imagePath
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			switch name {
			case "losetup":
				return handleFakeLosetup(sys.loopBackFile, args)
			case "cp":
				return nil, copyRegularFile(args[1], args[2])
			case "fsfreeze":
				if len(args) > 0 && args[0] == "-u" {
					return nil, errors.New("EIO")
				}
				return nil, nil
			default:
				return nil, nil
			}
		}

		mgr := NewManager(sys)
		_, err := mgr.BackupVolume(context.Background(), BackupRequest{
			SandboxID:   "alice",
			Method:      BackupMethodXFSReflink,
			MountTarget: mountTarget,
			ImagePath:   imagePath,
			TargetDir:   targetDir,
			SnapshotID:  "snap-unfreeze-fail",
		})
		if !errors.Is(err, ErrUnfreezeFailed) {
			t.Fatalf("err = %v, want ErrUnfreezeFailed", err)
		}
		entries, _ := os.ReadDir(filepath.Join(targetDir, "alice"))
		if len(entries) != 0 {
			t.Fatalf("expected staging file cleaned up on unfreeze failure, got %v", entries)
		}
	})
}

func TestBackupVolumeBorgBackupAndRestoreVerify(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mountTarget := filepath.Join(root, "mounts", "alice")
	repoDir := filepath.Join(root, "backups", "borg-repo")
	restoreTarget := filepath.Join(root, "verify", "alice-borg")
	passphrase := "synthetic-borg-passphrase-never-in-argv"
	passwordFile := writeTestPasswordFile(t, root, passphrase)

	seedMountedTreeFixture(t, mountTarget)

	baseTime := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	store := openTestBackupStore(t, root, baseTime)

	sys := newFakeBackupSystemOps()
	sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
	sys.envHandler = func(_ context.Context, env []string, name string, args []string) ([]byte, error) {
		if name != "borg" {
			return nil, fmt.Errorf("unexpected binary %q", name)
		}
		if !slices.Contains(env, "BORG_PASSPHRASE="+passphrase) {
			return nil, fmt.Errorf("missing BORG_PASSPHRASE in env")
		}
		for _, a := range args {
			if strings.Contains(a, passphrase) {
				return nil, fmt.Errorf("borg passphrase leaked in argv: %v", args)
			}
		}
		switch args[0] {
		case "init":
			return nil, os.WriteFile(filepath.Join(repoDir, "config"), []byte("[repository]\n"), 0o600)
		case "create":
			return nil, nil
		case "export-tar":
			tarPath := args[len(args)-1]
			writeTarFromTree(t, mountTarget, strings.TrimPrefix(mountTarget, "/"), tarPath)
			return nil, nil
		default:
			return nil, fmt.Errorf("unexpected borg subcommand: %v", args)
		}
	}

	mgr := NewManager(sys)
	res, err := mgr.BackupVolume(ctx, BackupRequest{
		SandboxID:    "alice",
		Method:       BackupMethodBorg,
		MountTarget:  mountTarget,
		TargetDir:    repoDir,
		PasswordFile: passwordFile,
		SnapshotID:   "sbx:alice:daily-01",
		Store:        store,
		Now:          func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatalf("BackupVolume borg failed: %v", err)
	}
	if res.Method != BackupMethodBorg {
		t.Fatalf("Method = %q, want borg", res.Method)
	}

	restoreRes, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
		SandboxID:       "alice",
		SnapshotID:      res.SnapshotID,
		TargetDir:       repoDir,
		RestoreTarget:   restoreTarget,
		LiveMountTarget: mountTarget,
		PasswordFile:    passwordFile,
		Store:           store,
		Now:             func() time.Time { return baseTime.Add(time.Minute) },
	})
	if err != nil {
		t.Fatalf("RestoreAndVerify borg failed: %v", err)
	}
	if restoreRes.Checksum != res.Checksum {
		t.Fatalf("borg restore checksum = %s, want %s", restoreRes.Checksum, res.Checksum)
	}

	// F4 regression: reject custom Borg SnapshotIDs outside sbx:<sandboxID>: namespace
	// (including unprefixed IDs and cross-sandbox IDs like sbx:alice-dev:manual).
	for _, badID := range []string{"daily-01", "sbx:alice:", "sbx:alice-dev:manual", "sbx:bob:01"} {
		sysBad := newFakeBackupSystemOps()
		sysBad.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		mgrBad := NewManager(sysBad)
		_, err := mgrBad.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodBorg,
			MountTarget:  mountTarget,
			TargetDir:    repoDir,
			PasswordFile: passwordFile,
			SnapshotID:   badID,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("bad borg SnapshotID %q err = %v, want ErrInvalidInput", badID, err)
		}
		if sysBad.totalCommandCount() != 0 {
			t.Fatalf("bad borg SnapshotID %q executed commands unexpectedly", badID)
		}
	}

	// Plain SystemOps without EnvCommandRunner must fail closed for borg (never leak passphrase into argv).
	plainSys := newFakeSystemOps()
	plainSys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
	plainMgr := NewManager(plainSys)
	_, err = plainMgr.BackupVolume(ctx, BackupRequest{
		SandboxID:    "alice",
		Method:       BackupMethodBorg,
		MountTarget:  mountTarget,
		TargetDir:    repoDir,
		PasswordFile: passwordFile,
	})
	if !errors.Is(err, ErrBackupPasswordRequired) {
		t.Fatalf("plain SystemOps borg err = %v, want ErrBackupPasswordRequired", err)
	}
	if len(plainSys.cmds) != 0 {
		t.Fatalf("plain SystemOps borg executed commands: %+v", plainSys.cmds)
	}
}

func TestBackupVolumeRawLiveMountedExt4CopyForbiddenFailClosed(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mountTarget := filepath.Join(root, "mounts", "alice")
	imagePath := filepath.Join(root, "volumes", "alice.ext4")
	targetDir := filepath.Join(root, "backups", "repo")
	passwordFile := writeTestPasswordFile(t, root, "synthetic-secret")

	seedMountedTreeFixture(t, mountTarget)
	if err := os.MkdirAll(filepath.Dir(imagePath), 0o700); err != nil {
		t.Fatalf("mkdir volumes: %v", err)
	}
	if err := os.WriteFile(imagePath, []byte("live-ext4-image"), 0o600); err != nil {
		t.Fatalf("write imagePath: %v", err)
	}

	cases := []struct {
		name    string
		req     BackupRequest
		wantErr error
	}{
		{
			name: "method raw",
			req: BackupRequest{
				SandboxID:   "alice",
				Method:      "raw",
				MountTarget: mountTarget,
				ImagePath:   imagePath,
				TargetDir:   targetDir,
			},
			wantErr: ErrRawLiveCopyForbidden,
		},
		{
			name: "method raw-copy",
			req: BackupRequest{
				SandboxID:   "alice",
				Method:      "raw-copy",
				MountTarget: mountTarget,
				ImagePath:   imagePath,
				TargetDir:   targetDir,
			},
			wantErr: ErrRawLiveCopyForbidden,
		},
		{
			name: "method cp",
			req: BackupRequest{
				SandboxID:   "alice",
				Method:      "cp",
				MountTarget: mountTarget,
				ImagePath:   imagePath,
				TargetDir:   targetDir,
			},
			wantErr: ErrRawLiveCopyForbidden,
		},
		{
			name: "AllowRawLiveCopy flag true",
			req: BackupRequest{
				SandboxID:        "alice",
				Method:           BackupMethodXFSReflink,
				MountTarget:      mountTarget,
				ImagePath:        imagePath,
				TargetDir:        targetDir,
				AllowRawLiveCopy: true,
			},
			wantErr: ErrRawLiveCopyForbidden,
		},
		{
			name: "restic targeting live mounted ext4 SourcePath",
			req: BackupRequest{
				SandboxID:    "alice",
				Method:       BackupMethodRestic,
				MountTarget:  mountTarget,
				ImagePath:    imagePath,
				SourcePath:   imagePath,
				TargetDir:    targetDir,
				PasswordFile: passwordFile,
			},
			wantErr: ErrRawLiveCopyForbidden,
		},
		{
			name: "restic pointing MountTarget directly at ext4 file",
			req: BackupRequest{
				SandboxID:    "alice",
				Method:       BackupMethodRestic,
				MountTarget:  imagePath,
				ImagePath:    imagePath,
				TargetDir:    targetDir,
				PasswordFile: passwordFile,
			},
			wantErr: ErrRawLiveCopyForbidden,
		},
		{
			name: "unsupported method tarball",
			req: BackupRequest{
				SandboxID:   "alice",
				Method:      "tarball",
				MountTarget: mountTarget,
				ImagePath:   imagePath,
				TargetDir:   targetDir,
			},
			wantErr: ErrBackupMethodUnsupported,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sys := newFakeBackupSystemOps()
			sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
			mgr := NewManager(sys)

			_, err := mgr.BackupVolume(ctx, tc.req)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: err = %v, want %v", tc.name, err, tc.wantErr)
			}
			if sys.totalCommandCount() != 0 {
				t.Fatalf("%s must fail closed with zero commands executed, got %d", tc.name, sys.totalCommandCount())
			}
		})
	}
}

func TestRestoreAndVerifyRejectsChecksumMismatchWithoutLeavingPartialTarget(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mountTarget := filepath.Join(root, "mounts", "alice")
	repoDir := filepath.Join(root, "backups", "restic-repo")
	passwordFile := writeTestPasswordFile(t, root, "synthetic-restic-secret")
	seedMountedTreeFixture(t, mountTarget)

	baseTime := time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC)
	store := openTestBackupStore(t, root, baseTime)

	corruptOnRestore := false
	sys := newFakeBackupSystemOps()
	sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
	sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
		switch {
		case slices.Contains(args, "init"):
			return nil, os.WriteFile(filepath.Join(repoDir, "config"), []byte(`{}`), 0o600)
		case slices.Contains(args, "backup"):
			return []byte(`{"message_type":"summary","snapshot_id":"snap-corrupt-test"}` + "\n"), nil
		case slices.Contains(args, "restore"):
			targetIdx := slices.Index(args, "--target")
			targetDir := args[targetIdx+1]
			restoredMount := filepath.Join(targetDir, strings.TrimPrefix(mountTarget, "/"))
			copyTreeForTest(t, mountTarget, restoredMount)
			if corruptOnRestore {
				if err := os.WriteFile(filepath.Join(restoredMount, "workspace", "hello.txt"), []byte("CORRUPTED BYTES\n"), 0o600); err != nil {
					return nil, err
				}
			}
			return nil, nil
		default:
			return nil, fmt.Errorf("unexpected restic args: %v", args)
		}
	}

	mgr := NewManager(sys)
	backupRes, err := mgr.BackupVolume(ctx, BackupRequest{
		SandboxID:    "alice",
		Method:       BackupMethodRestic,
		MountTarget:  mountTarget,
		TargetDir:    repoDir,
		PasswordFile: passwordFile,
		Store:        store,
		Now:          func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatalf("BackupVolume: %v", err)
	}

	corruptOnRestore = true
	verifyParent := filepath.Join(root, "verify")
	restoreTarget := filepath.Join(verifyParent, "alice-corrupt")
	_, err = mgr.RestoreAndVerify(ctx, RestoreRequest{
		SandboxID:       "alice",
		SnapshotID:      backupRes.SnapshotID,
		TargetDir:       repoDir,
		RestoreTarget:   restoreTarget,
		LiveMountTarget: mountTarget,
		PasswordFile:    passwordFile,
		Store:           store,
	})
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("RestoreAndVerify corrupt err = %v, want ErrChecksumMismatch", err)
	}

	// RestoreTarget MUST NOT exist and verifyParent MUST have zero leftover staging dirs.
	if _, statErr := os.Lstat(restoreTarget); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("partial corrupted restore target left behind: statErr=%v", statErr)
	}
	leftovers, err := os.ReadDir(verifyParent)
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("expected zero leftover staging dirs in %q, got %v err=%v", verifyParent, leftovers, err)
	}

	// SQLite row MUST remain unverified.
	snaps, err := store.ListBackupSnapshots(ctx, "alice")
	if err != nil || len(snaps) != 1 || snaps[0].VerifiedAt != nil || snaps[0].Status != BackupStatusCompleted {
		t.Fatalf("expected unverified snapshot after failed restore, got %+v err=%v", snaps, err)
	}
}

// F8 regression: mounted-tree restore without LiveMountTarget and without volume_receipt
// fails closed BEFORE invoking restic/borg; with volume_receipt it resolves exact mount path;
// and a restored archive missing the expected mount subpath fails closed.
func TestRestoreAndVerifyRequiresExactMountSubpathF8(t *testing.T) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 26, 13, 30, 0, 0, time.UTC)

	t.Run("fails closed before invoking backend when LiveMountTarget and volume_receipt are both absent", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "backups", "repo")
		restoreTarget := filepath.Join(root, "verify", "alice-f8")
		passwordFile := writeTestPasswordFile(t, root, "synthetic-f8-secret")
		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatalf("mkdir repoDir: %v", err)
		}
		store := openTestBackupStore(t, root, baseTime)
		if err := store.RecordBackupSnapshot(ctx, db.BackupSnapshot{
			SnapshotID: "snap-f8-no-receipt",
			SandboxID:  "alice",
			Method:     BackupMethodRestic,
			CreatedAt:  baseTime,
			SizeBytes:  10,
			Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000001",
			Status:     BackupStatusCompleted,
		}); err != nil {
			t.Fatalf("RecordBackupSnapshot: %v", err)
		}

		sys := newFakeBackupSystemOps()
		mgr := NewManager(sys)
		_, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
			SandboxID:     "alice",
			SnapshotID:    "snap-f8-no-receipt",
			TargetDir:     repoDir,
			RestoreTarget: restoreTarget,
			PasswordFile:  passwordFile,
			Store:         store,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("missing mount path err = %v, want ErrInvalidInput", err)
		}
		if sys.totalCommandCount() != 0 {
			t.Fatalf("missing mount path invoked backend commands unexpectedly")
		}
	})

	t.Run("resolves exact recorded volume_receipt mount_target when LiveMountTarget is omitted", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		repoDir := filepath.Join(root, "backups", "repo")
		restoreTarget := filepath.Join(root, "verify", "alice-f8-receipt")
		passwordFile := writeTestPasswordFile(t, root, "synthetic-f8-receipt")
		seedMountedTreeFixture(t, mountTarget)
		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatalf("mkdir repoDir: %v", err)
		}
		store := openTestBackupStore(t, root, baseTime)
		if err := store.RecordVolumeReceipt(ctx, db.VolumeReceipt{
			SandboxID:      "alice",
			VolumeName:     "bench-alice",
			FSUUID:         testUUIDAlice,
			ImagePath:      filepath.Join(root, "volumes", "alice.ext4"),
			MountTarget:    mountTarget,
			SizeBytes:      DefaultVolumeSizeBytes,
			InodeLimit:     DefaultVolumeInodeLimit,
			OwnerPrincipal: testAlicePrincipal,
		}); err != nil {
			t.Fatalf("RecordVolumeReceipt: %v", err)
		}
		expectedSum, expectedSize, err := hashDirectoryTree(mountTarget)
		if err != nil {
			t.Fatalf("hashDirectoryTree: %v", err)
		}
		if err := store.RecordBackupSnapshot(ctx, db.BackupSnapshot{
			SnapshotID: "snap-f8-with-receipt",
			SandboxID:  "alice",
			Method:     BackupMethodRestic,
			CreatedAt:  baseTime,
			SizeBytes:  expectedSize,
			Checksum:   expectedSum,
			Status:     BackupStatusCompleted,
		}); err != nil {
			t.Fatalf("RecordBackupSnapshot: %v", err)
		}

		sys := newFakeBackupSystemOps()
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			targetIdx := slices.Index(args, "--target")
			copyTreeForTest(t, mountTarget, filepath.Join(args[targetIdx+1], strings.TrimPrefix(mountTarget, "/")))
			return nil, nil
		}

		mgr := NewManager(sys)
		res, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
			SandboxID:     "alice",
			SnapshotID:    "snap-f8-with-receipt",
			TargetDir:     repoDir,
			RestoreTarget: restoreTarget,
			PasswordFile:  passwordFile,
			Store:         store,
		})
		if err != nil {
			t.Fatalf("RestoreAndVerify with volume_receipt failed: %v", err)
		}
		if res.Checksum != expectedSum {
			t.Fatalf("checksum = %s, want %s", res.Checksum, expectedSum)
		}
	})

	t.Run("fails closed if archive lacks expected mount subpath instead of hashing staging wrapper", func(t *testing.T) {
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		repoDir := filepath.Join(root, "backups", "repo")
		restoreTarget := filepath.Join(root, "verify", "alice-f8-wrong-root")
		passwordFile := writeTestPasswordFile(t, root, "synthetic-f8-wrong-root")
		seedMountedTreeFixture(t, mountTarget)
		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatalf("mkdir repoDir: %v", err)
		}
		expectedSum, expectedSize, err := hashDirectoryTree(mountTarget)
		if err != nil {
			t.Fatalf("hashDirectoryTree: %v", err)
		}

		sys := newFakeBackupSystemOps()
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			// Restore files directly at staging root without the mountTarget hierarchy!
			targetIdx := slices.Index(args, "--target")
			copyTreeForTest(t, mountTarget, args[targetIdx+1])
			return nil, nil
		}

		mgr := NewManager(sys)
		_, err = mgr.RestoreAndVerify(ctx, RestoreRequest{
			SandboxID:         "alice",
			SnapshotID:        "snap-f8-wrong-root",
			Method:            BackupMethodRestic,
			TargetDir:         repoDir,
			RestoreTarget:     restoreTarget,
			LiveMountTarget:   mountTarget,
			PasswordFile:      passwordFile,
			ExpectedChecksum:  expectedSum,
			ExpectedSizeBytes: expectedSize,
		})
		if !errors.Is(err, ErrRestoreTargetUnsafe) {
			t.Fatalf("missing mount subpath err = %v, want ErrRestoreTargetUnsafe", err)
		}
		if _, statErr := os.Lstat(restoreTarget); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("restoreTarget should not exist on failed subpath check: %v", statErr)
		}
	})
}

func TestRestoreAndVerifyRefusesUnsafeAndLiveMountTargets(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mountTarget := filepath.Join(root, "mounts", "alice")
	repoDir := filepath.Join(root, "backups", "repo")
	passwordFile := writeTestPasswordFile(t, root, "synthetic-secret")
	seedMountedTreeFixture(t, mountTarget)
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		t.Fatalf("mkdir repoDir: %v", err)
	}

	baseTime := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	store := openTestBackupStore(t, root, baseTime)
	if err := store.RecordVolumeReceipt(ctx, db.VolumeReceipt{
		SandboxID:      "alice",
		VolumeName:     "bench-alice",
		FSUUID:         testUUIDAlice,
		ImagePath:      filepath.Join(root, "volumes", "alice.ext4"),
		MountTarget:    mountTarget,
		SizeBytes:      DefaultVolumeSizeBytes,
		InodeLimit:     DefaultVolumeInodeLimit,
		OwnerPrincipal: testAlicePrincipal,
	}); err != nil {
		t.Fatalf("RecordVolumeReceipt: %v", err)
	}
	if err := store.RecordBackupSnapshot(ctx, db.BackupSnapshot{
		SnapshotID: "snap-alice-live-guard",
		SandboxID:  "alice",
		Method:     BackupMethodRestic,
		CreatedAt:  baseTime,
		SizeBytes:  128,
		Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Status:     BackupStatusCompleted,
	}); err != nil {
		t.Fatalf("RecordBackupSnapshot: %v", err)
	}

	nonEmptyDir := filepath.Join(root, "non-empty-target")
	if err := os.MkdirAll(nonEmptyDir, 0o700); err != nil {
		t.Fatalf("mkdir nonEmptyDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nonEmptyDir, "existing.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatalf("write existing.txt: %v", err)
	}

	otherMountedDir := filepath.Join(root, "other-mounted")
	if err := os.MkdirAll(otherMountedDir, 0o700); err != nil {
		t.Fatalf("mkdir otherMountedDir: %v", err)
	}

	cases := []struct {
		name            string
		restoreTarget   string
		liveMountTarget string
	}{
		{
			name:            "exact live mount target",
			restoreTarget:   mountTarget,
			liveMountTarget: mountTarget,
		},
		{
			name:            "subdirectory of live mount target",
			restoreTarget:   filepath.Join(mountTarget, "sub-restore"),
			liveMountTarget: mountTarget,
		},
		{
			name:            "ancestor of live mount target",
			restoreTarget:   filepath.Dir(mountTarget),
			liveMountTarget: mountTarget,
		},
		{
			name:            "live mount target omitted but matched via SQLite volume_receipts",
			restoreTarget:   mountTarget,
			liveMountTarget: "",
		},
		{
			name:            "other actively mounted directory",
			restoreTarget:   otherMountedDir,
			liveMountTarget: mountTarget,
		},
		{
			name:            "overlaps backup target_dir",
			restoreTarget:   filepath.Join(repoDir, "nested"),
			liveMountTarget: mountTarget,
		},
		{
			name:            "existing non-empty directory",
			restoreTarget:   nonEmptyDir,
			liveMountTarget: mountTarget,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sys := newFakeBackupSystemOps()
			sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
			sys.mounted[otherMountedDir] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop1", Options: "rw,nosuid,nodev"}
			mgr := NewManager(sys)

			_, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
				SandboxID:       "alice",
				SnapshotID:      "snap-alice-live-guard",
				TargetDir:       repoDir,
				RestoreTarget:   tc.restoreTarget,
				LiveMountTarget: tc.liveMountTarget,
				PasswordFile:    passwordFile,
				Store:           store,
			})
			if !errors.Is(err, ErrRestoreTargetUnsafe) {
				t.Fatalf("%s: err = %v, want ErrRestoreTargetUnsafe", tc.name, err)
			}
			if sys.totalCommandCount() != 0 {
				t.Fatalf("%s executed commands unexpectedly", tc.name)
			}
		})
	}
}

func TestPruneSnapshotsRetentionPolicy(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC)

	// F5 regression: restic retention pruning uses exact expired snapshot IDs aligned with
	// Now - retentionDays (not relative --keep-within), and keeps SQLite untouched on forget error.
	t.Run("restic retention pruning forgets exact expired snapshot IDs aligned with SQLite cutoff", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "backups", "restic-repo")
		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatalf("mkdir repoDir: %v", err)
		}
		secret := "synthetic-prune-secret"
		passwordFile := writeTestPasswordFile(t, root, secret)
		store := openTestBackupStore(t, root, now)

		// Insert 2 expired restic snapshots, 1 recent restic snapshot, and 1 expired xfs-reflink snapshot.
		seed := []db.BackupSnapshot{
			{
				SnapshotID: "snap-restic-old-1",
				SandboxID:  "alice",
				Method:     BackupMethodRestic,
				CreatedAt:  now.Add(-30 * 24 * time.Hour),
				SizeBytes:  100,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000001",
				Status:     BackupStatusVerified,
			},
			{
				SnapshotID: "snap-restic-old-2",
				SandboxID:  "alice",
				Method:     BackupMethodRestic,
				CreatedAt:  now.Add(-15 * 24 * time.Hour),
				SizeBytes:  100,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000002",
				Status:     BackupStatusCompleted,
			},
			{
				SnapshotID: "snap-restic-fresh",
				SandboxID:  "alice",
				Method:     BackupMethodRestic,
				CreatedAt:  now.Add(-3 * 24 * time.Hour),
				SizeBytes:  100,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000003",
				Status:     BackupStatusVerified,
			},
			{
				SnapshotID: "snap-xfs-other-method",
				SandboxID:  "alice",
				Method:     BackupMethodXFSReflink,
				CreatedAt:  now.Add(-20 * 24 * time.Hour),
				SizeBytes:  100,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000004",
				Status:     BackupStatusCompleted,
			},
		}
		for _, s := range seed {
			if err := store.RecordBackupSnapshot(ctx, s); err != nil {
				t.Fatalf("RecordBackupSnapshot(%s): %v", s.SnapshotID, err)
			}
		}

		sys := newFakeBackupSystemOps()
		sys.envHandler = func(_ context.Context, env []string, name string, args []string) ([]byte, error) {
			if name != "restic" {
				return nil, fmt.Errorf("unexpected cmd %q", name)
			}
			if !slices.Contains(env, "RESTIC_PASSWORD_FILE="+passwordFile) {
				return nil, fmt.Errorf("missing RESTIC_PASSWORD_FILE env")
			}
			for _, a := range args {
				if strings.Contains(a, secret) {
					return nil, fmt.Errorf("password leaked in argv: %v", args)
				}
			}
			return nil, nil
		}

		mgr := NewManager(sys)
		res, err := mgr.PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodRestic,
			TargetDir:     repoDir,
			PasswordFile:  passwordFile,
			RetentionDays: 14,
			Store:         store,
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("PruneSnapshots restic failed: %v", err)
		}
		if !slices.Equal(res.Pruned, []string{"snap-restic-old-1", "snap-restic-old-2"}) {
			t.Fatalf("Pruned = %v, want [snap-restic-old-1 snap-restic-old-2]", res.Pruned)
		}
		if !slices.Equal(res.Kept, []string{"snap-restic-fresh"}) {
			t.Fatalf("Kept = %v, want [snap-restic-fresh]", res.Kept)
		}

		cmds := sys.envCommands()
		wantArgs := []string{"--retry-lock", defaultResticRetryLock, "-r", repoDir, "forget", "--prune", "--", "snap-restic-old-1", "snap-restic-old-2"}
		if len(cmds) != 1 || !slices.Equal(cmds[0].Args, wantArgs) {
			t.Fatalf("restic forget args = %+v, want %v", cmds, wantArgs)
		}
		if slices.Contains(cmds[0].Args, "--keep-within") {
			t.Fatalf("Store-backed restic prune must not use relative --keep-within: %v", cmds[0].Args)
		}

		remaining, err := store.ListBackupSnapshots(ctx, "alice")
		if err != nil {
			t.Fatalf("ListBackupSnapshots: %v", err)
		}
		if len(remaining) != 2 {
			t.Fatalf("remaining rows = %d, want 2 (fresh restic + untouched xfs-reflink): %+v", len(remaining), remaining)
		}

		// Calling PruneSnapshots again with zero expired snapshots must invoke zero restic commands.
		sys.envCmds = nil
		res2, err := mgr.PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodRestic,
			TargetDir:     repoDir,
			PasswordFile:  passwordFile,
			RetentionDays: 14,
			Store:         store,
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("second PruneSnapshots failed: %v", err)
		}
		if len(res2.Pruned) != 0 || !slices.Equal(res2.Kept, []string{"snap-restic-fresh"}) || len(sys.envCommands()) != 0 {
			t.Fatalf("expected no-op prune with 0 restic commands, got res=%+v cmds=%+v", res2, sys.envCommands())
		}
	})

	// F4 regression: Borg pruning in a shared repository must NEVER touch sibling hyphenated
	// sandboxes ("alice" vs "alice-dev") and MUST handle custom archive IDs like "daily-01".
	t.Run("borg retention pruning isolates alice from alice-dev and handles custom IDs (F4)", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "backups", "shared-borg-repo")
		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatalf("mkdir repoDir: %v", err)
		}
		passwordFile := writeTestPasswordFile(t, root, "synthetic-borg-prune-secret")
		store := openTestBackupStore(t, root, now)

		// Add sibling hyphenated sandbox "alice-dev" sharing the same Borg repo.
		if _, err := store.EnsurePrincipal(ctx, testBobPrincipal, "alice-dev"); err != nil {
			t.Fatalf("EnsurePrincipal alice-dev: %v", err)
		}
		if err := store.CreateBench(ctx, db.Bench{
			SandboxID:      "alice-dev",
			OwnerPrincipal: testBobPrincipal,
			Track:          "guest",
			WorkspaceName:  "alice-dev",
			Port:           8802,
			Phase:          "running",
			UpdatedAt:      now,
		}); err != nil {
			t.Fatalf("CreateBench alice-dev: %v", err)
		}

		for _, s := range []db.BackupSnapshot{
			{
				SnapshotID: "daily-01",
				SandboxID:  "alice",
				Method:     BackupMethodBorg,
				CreatedAt:  now.Add(-20 * 24 * time.Hour),
				SizeBytes:  100,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000021",
				Status:     BackupStatusVerified,
			},
			{
				SnapshotID: "sbx:alice:20261201T000000Z-aaaa1111",
				SandboxID:  "alice",
				Method:     BackupMethodBorg,
				CreatedAt:  now.Add(-25 * 24 * time.Hour),
				SizeBytes:  100,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000022",
				Status:     BackupStatusVerified,
			},
			{
				SnapshotID: "sbx:alice:20261225T000000Z-bbbb2222",
				SandboxID:  "alice",
				Method:     BackupMethodBorg,
				CreatedAt:  now.Add(-1 * 24 * time.Hour),
				SizeBytes:  100,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000023",
				Status:     BackupStatusVerified,
			},
			{
				SnapshotID: "sbx:alice-dev:20261201T000000Z-cccc3333",
				SandboxID:  "alice-dev",
				Method:     BackupMethodBorg,
				CreatedAt:  now.Add(-25 * 24 * time.Hour),
				SizeBytes:  100,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000024",
				Status:     BackupStatusVerified,
			},
			{
				SnapshotID: "snap-alice-dev-old",
				SandboxID:  "alice-dev",
				Method:     BackupMethodBorg,
				CreatedAt:  now.Add(-25 * 24 * time.Hour),
				SizeBytes:  100,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000025",
				Status:     BackupStatusVerified,
			},
		} {
			if err := store.RecordBackupSnapshot(ctx, s); err != nil {
				t.Fatalf("RecordBackupSnapshot(%s): %v", s.SnapshotID, err)
			}
		}

		var deletedArchives []string
		sys := newFakeBackupSystemOps()
		sys.envHandler = func(_ context.Context, _ []string, name string, args []string) ([]byte, error) {
			if name != "borg" || len(args) != 5 || args[0] != "delete" || args[1] != "--lock-wait" || args[2] != defaultBorgLockWaitSeconds || args[3] != "--" {
				return nil, fmt.Errorf("unexpected borg prune cmd: %s %v", name, args)
			}
			deletedArchives = append(deletedArchives, args[4])
			return nil, nil
		}

		mgr := NewManager(sys)
		res, err := mgr.PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodBorg,
			TargetDir:     repoDir,
			PasswordFile:  passwordFile,
			RetentionDays: 14,
			Store:         store,
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("PruneSnapshots borg failed: %v", err)
		}

		// Must prune BOTH generated and custom expired alice archives, and ZERO alice-dev archives!
		wantPruned := []string{"sbx:alice:20261201T000000Z-aaaa1111", "daily-01"}
		if !slices.Equal(res.Pruned, wantPruned) {
			t.Fatalf("Pruned = %v, want %v", res.Pruned, wantPruned)
		}
		if !slices.Equal(res.Kept, []string{"sbx:alice:20261225T000000Z-bbbb2222"}) {
			t.Fatalf("Kept = %v, want fresh alice snapshot only", res.Kept)
		}
		wantDeleted := []string{
			repoDir + "::sbx:alice:20261201T000000Z-aaaa1111",
			repoDir + "::daily-01",
		}
		if !slices.Equal(deletedArchives, wantDeleted) {
			t.Fatalf("deleted borg archives = %v, want %v", deletedArchives, wantDeleted)
		}

		// Sibling sandbox alice-dev MUST retain all of its snapshots untouched!
		devSnaps, err := store.ListBackupSnapshots(ctx, "alice-dev")
		if err != nil || len(devSnaps) != 2 {
			t.Fatalf("alice-dev snapshots unexpectedly modified: %+v err=%v", devSnaps, err)
		}
	})

	// F10 regression: storeless restic and borg pruning MUST enforce the exact cutoff
	// (req.Now - retentionDays) rather than relative --keep-within, even when the newest
	// snapshot in the repository is already stale.
	t.Run("storeless restic and borg pruning enforce exact Now - retentionDays cutoff (F10)", func(t *testing.T) {
		root := t.TempDir()
		resticRepo := filepath.Join(root, "backups", "restic-storeless")
		borgRepo := filepath.Join(root, "backups", "borg-storeless")
		if err := os.MkdirAll(resticRepo, 0o700); err != nil {
			t.Fatalf("mkdir resticRepo: %v", err)
		}
		if err := os.MkdirAll(borgRepo, 0o700); err != nil {
			t.Fatalf("mkdir borgRepo: %v", err)
		}
		passwordFile := writeTestPasswordFile(t, root, "synthetic-f10-secret")

		// Restic storeless: newest snapshot is 20 days old (stale under retention_days=14)
		// and older snapshot is 40 days old — BOTH must be pruned (relative --keep-within
		// would have wrongly retained the 20-day-old snapshot).
		var resticForgot []string
		sysRestic := newFakeBackupSystemOps()
		sysRestic.envHandler = func(_ context.Context, _ []string, name string, args []string) ([]byte, error) {
			if name != "restic" {
				return nil, fmt.Errorf("unexpected cmd %q", name)
			}
			if slices.Contains(args, "--keep-within") {
				return nil, fmt.Errorf("storeless restic prune must not use relative --keep-within: %v", args)
			}
			if slices.Contains(args, "snapshots") {
				return []byte(`[
					{"id":"restic-stale-oldest","time":"2026-11-16T15:00:00Z","tags":["anvil-bench","sandbox:alice"]},
					{"id":"restic-stale-newest","time":"2026-12-06T15:00:00Z","tags":["anvil-bench","sandbox:alice"]},
					{"id":"restic-other-tenant","time":"2026-11-01T15:00:00Z","tags":["anvil-bench","sandbox:alice-dev"]}
				]`), nil
			}
			if slices.Contains(args, "forget") {
				sepIdx := slices.Index(args, "--")
				if sepIdx >= 0 {
					resticForgot = append(resticForgot, args[sepIdx+1:]...)
				}
				return nil, nil
			}
			return nil, fmt.Errorf("unexpected restic args: %v", args)
		}

		resRestic, err := NewManager(sysRestic).PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodRestic,
			TargetDir:     resticRepo,
			PasswordFile:  passwordFile,
			RetentionDays: 14,
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("storeless restic prune failed: %v", err)
		}
		wantResticPruned := []string{"restic-stale-newest", "restic-stale-oldest"}
		if !slices.Equal(resRestic.Pruned, wantResticPruned) || len(resRestic.Kept) != 0 {
			t.Fatalf("storeless restic prune = (%v, %v), want (%v, [])", resRestic.Pruned, resRestic.Kept, wantResticPruned)
		}
		if !slices.Equal(resticForgot, wantResticPruned) {
			t.Fatalf("restic forgot IDs = %v, want %v", resticForgot, wantResticPruned)
		}

		// Borg storeless: newest alice archive is 20 days old (stale under retention_days=14)
		// and one sibling alice-dev archive is returned — ONLY expired sbx:alice:* is deleted.
		var borgDeleted []string
		var gotGlob string
		sysBorg := newFakeBackupSystemOps()
		sysBorg.envHandler = func(_ context.Context, _ []string, name string, args []string) ([]byte, error) {
			if name != "borg" {
				return nil, fmt.Errorf("unexpected cmd %q", name)
			}
			if slices.Contains(args, "--keep-within") {
				return nil, fmt.Errorf("storeless borg prune must not use relative --keep-within: %v", args)
			}
			switch args[0] {
			case "list":
				idx := slices.Index(args, "--glob-archives")
				if idx >= 0 && idx+1 < len(args) {
					gotGlob = args[idx+1]
				}
				return []byte(`{"archives":[
					{"name":"sbx:alice:20261206T150000Z-aaaa1111","time":"2026-12-06T15:00:00.000000"},
					{"name":"sbx:alice-dev:20261101T000000Z-bbbb2222","time":"2026-11-01T00:00:00.000000"}
				]}`), nil
			case "delete":
				borgDeleted = append(borgDeleted, args[len(args)-1])
				return nil, nil
			default:
				return nil, fmt.Errorf("unexpected borg args: %v", args)
			}
		}

		resBorg, err := NewManager(sysBorg).PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodBorg,
			TargetDir:     borgRepo,
			PasswordFile:  passwordFile,
			RetentionDays: 14,
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("storeless borg prune failed: %v", err)
		}
		if gotGlob != "sbx:alice:*" {
			t.Fatalf("storeless borg list --glob-archives = %q, want %q", gotGlob, "sbx:alice:*")
		}
		wantBorgPruned := []string{"sbx:alice:20261206T150000Z-aaaa1111"}
		if !slices.Equal(resBorg.Pruned, wantBorgPruned) || len(resBorg.Kept) != 0 {
			t.Fatalf("storeless borg prune = (%v, %v), want (%v, [])", resBorg.Pruned, resBorg.Kept, wantBorgPruned)
		}
		if !slices.Equal(borgDeleted, []string{borgRepo + "::sbx:alice:20261206T150000Z-aaaa1111"}) {
			t.Fatalf("borg deleted = %v, want only sbx:alice:* archive", borgDeleted)
		}

		// F11 regression: on partial failure during storeless Borg pruning (first archive
		// deleted, second delete fails), PruneSnapshots must still return the confirmed
		// Pruned and Kept slices alongside the error.
		partialErr := errors.New("borg delete lock contention")
		sysBorgPartial := newFakeBackupSystemOps()
		sysBorgPartial.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			switch args[0] {
			case "list":
				return []byte(`{"archives":[
					{"name":"sbx:alice:20261201T150000Z-0001","time":"2026-12-01T15:00:00.000000"},
					{"name":"sbx:alice:20261205T150000Z-0002","time":"2026-12-05T15:00:00.000000"},
					{"name":"sbx:alice:20261224T150000Z-0003","time":"2026-12-24T15:00:00.000000"}
				]}`), nil
			case "delete":
				if strings.HasSuffix(args[len(args)-1], "20261205T150000Z-0002") {
					return nil, partialErr
				}
				return nil, nil
			default:
				return nil, fmt.Errorf("unexpected borg args: %v", args)
			}
		}

		partialRes, err := NewManager(sysBorgPartial).PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodBorg,
			TargetDir:     borgRepo,
			PasswordFile:  passwordFile,
			RetentionDays: 14,
			Now:           func() time.Time { return now },
		})
		if !errors.Is(err, partialErr) {
			t.Fatalf("partial borg prune err = %v, want partialErr", err)
		}
		if !slices.Equal(partialRes.Pruned, []string{"sbx:alice:20261201T150000Z-0001"}) {
			t.Fatalf("partial borg Pruned = %v, want [sbx:alice:20261201T150000Z-0001]", partialRes.Pruned)
		}
		if !slices.Equal(partialRes.Kept, []string{"sbx:alice:20261224T150000Z-0003"}) {
			t.Fatalf("partial borg Kept = %v, want [sbx:alice:20261224T150000Z-0003]", partialRes.Kept)
		}

		// F11 regression: on partial failure during storeless XFS pruning (first expired file
		// deleted, second entry is a symlink), PruneSnapshots must still return confirmed
		// Pruned progress alongside ErrSymlinkPath.
		xfsDir := filepath.Join(root, "backups", "xfs-storeless-partial")
		xfsSandboxDir := filepath.Join(xfsDir, "alice")
		if err := os.MkdirAll(xfsSandboxDir, 0o700); err != nil {
			t.Fatalf("mkdir xfsSandboxDir: %v", err)
		}
		oldXFS := filepath.Join(xfsSandboxDir, "a-old.ext4")
		if err := os.WriteFile(oldXFS, []byte("old"), 0o600); err != nil {
			t.Fatalf("write oldXFS: %v", err)
		}
		oldTime := now.Add(-20 * 24 * time.Hour)
		if err := os.Chtimes(oldXFS, oldTime, oldTime); err != nil {
			t.Fatalf("chtimes oldXFS: %v", err)
		}
		freshXFS := filepath.Join(xfsSandboxDir, "b-fresh.ext4")
		if err := os.WriteFile(freshXFS, []byte("fresh"), 0o600); err != nil {
			t.Fatalf("write freshXFS: %v", err)
		}
		if err := os.Chtimes(freshXFS, now.Add(-1*24*time.Hour), now.Add(-1*24*time.Hour)); err != nil {
			t.Fatalf("chtimes freshXFS: %v", err)
		}
		symXFS := filepath.Join(xfsSandboxDir, "z-symlink.ext4")
		if err := os.Symlink(freshXFS, symXFS); err != nil {
			t.Fatalf("symlink symXFS: %v", err)
		}

		xfsPartialRes, err := NewManager(newFakeBackupSystemOps()).PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodXFSReflink,
			TargetDir:     xfsDir,
			RetentionDays: 14,
			Now:           func() time.Time { return now },
		})
		if !errors.Is(err, ErrSymlinkPath) {
			t.Fatalf("partial xfs prune err = %v, want ErrSymlinkPath", err)
		}
		if !slices.Equal(xfsPartialRes.Pruned, []string{"a-old"}) || !slices.Equal(xfsPartialRes.Kept, []string{"b-fresh"}) {
			t.Fatalf("partial xfs prune = (%v, %v), want ([a-old], [b-fresh])", xfsPartialRes.Pruned, xfsPartialRes.Kept)
		}
	})

	t.Run("xfs-reflink retention pruning deletes expired artifacts and SQLite rows", func(t *testing.T) {
		root := t.TempDir()
		targetDir := filepath.Join(root, "backups", "xfs")
		snapDir := filepath.Join(targetDir, "alice")
		if err := os.MkdirAll(snapDir, 0o700); err != nil {
			t.Fatalf("mkdir snapDir: %v", err)
		}
		store := openTestBackupStore(t, root, now)

		oldFile := filepath.Join(snapDir, "snap-xfs-old.ext4")
		newFile := filepath.Join(snapDir, "snap-xfs-new.ext4")
		if err := os.WriteFile(oldFile, []byte("old-img"), 0o600); err != nil {
			t.Fatalf("write oldFile: %v", err)
		}
		if err := os.WriteFile(newFile, []byte("new-img"), 0o600); err != nil {
			t.Fatalf("write newFile: %v", err)
		}

		for _, s := range []db.BackupSnapshot{
			{
				SnapshotID: "snap-xfs-old",
				SandboxID:  "alice",
				Method:     BackupMethodXFSReflink,
				CreatedAt:  now.Add(-10 * 24 * time.Hour),
				SizeBytes:  7,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000010",
				Status:     BackupStatusVerified,
			},
			{
				SnapshotID: "snap-xfs-new",
				SandboxID:  "alice",
				Method:     BackupMethodXFSReflink,
				CreatedAt:  now.Add(-2 * 24 * time.Hour),
				SizeBytes:  7,
				Checksum:   "sha256:0000000000000000000000000000000000000000000000000000000000000011",
				Status:     BackupStatusVerified,
			},
		} {
			if err := store.RecordBackupSnapshot(ctx, s); err != nil {
				t.Fatalf("RecordBackupSnapshot(%s): %v", s.SnapshotID, err)
			}
		}

		mgr := NewManager(newFakeBackupSystemOps())
		res, err := mgr.PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodXFSReflink,
			TargetDir:     targetDir,
			RetentionDays: 7,
			Store:         store,
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("PruneSnapshots xfs-reflink failed: %v", err)
		}
		if !slices.Equal(res.Pruned, []string{"snap-xfs-old"}) || !slices.Equal(res.Kept, []string{"snap-xfs-new"}) {
			t.Fatalf("unexpected prune result: %+v", res)
		}
		if _, err := os.Lstat(oldFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expired artifact %q still exists: err=%v", oldFile, err)
		}
		if _, err := os.Lstat(newFile); err != nil {
			t.Fatalf("recent artifact %q was unexpectedly removed: %v", newFile, err)
		}
	})

	t.Run("rejects out-of-range retention_days", func(t *testing.T) {
		root := t.TempDir()
		mgr := NewManager(newFakeBackupSystemOps())
		for _, badDays := range []int{-1, 366} {
			_, err := mgr.PruneSnapshots(ctx, PruneSnapshotsRequest{
				SandboxID:     "alice",
				Method:        BackupMethodXFSReflink,
				TargetDir:     filepath.Join(root, "backups"),
				RetentionDays: badDays,
			})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("RetentionDays %d err = %v, want ErrInvalidInput", badDays, err)
			}
		}
	})
}

func TestBackupAndRestoreRejectSymlinkPaths(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	realMount := filepath.Join(root, "real-mount")
	realTarget := filepath.Join(root, "real-target")
	realImage := filepath.Join(root, "real-alice.ext4")
	realRestore := filepath.Join(root, "real-restore")
	passwordFile := writeTestPasswordFile(t, root, "synthetic-secret")

	seedMountedTreeFixture(t, realMount)
	if err := os.MkdirAll(realTarget, 0o700); err != nil {
		t.Fatalf("mkdir realTarget: %v", err)
	}
	if err := os.WriteFile(realImage, []byte("ext4-data"), 0o600); err != nil {
		t.Fatalf("write realImage: %v", err)
	}
	if err := os.MkdirAll(realRestore, 0o700); err != nil {
		t.Fatalf("mkdir realRestore: %v", err)
	}

	symMount := filepath.Join(root, "sym-mount")
	symTarget := filepath.Join(root, "sym-target")
	symImage := filepath.Join(root, "sym-alice.ext4")
	symRestore := filepath.Join(root, "sym-restore")
	if err := os.Symlink(realMount, symMount); err != nil {
		t.Fatalf("symlink mount: %v", err)
	}
	if err := os.Symlink(realTarget, symTarget); err != nil {
		t.Fatalf("symlink target: %v", err)
	}
	if err := os.Symlink(realImage, symImage); err != nil {
		t.Fatalf("symlink image: %v", err)
	}
	if err := os.Symlink(realRestore, symRestore); err != nil {
		t.Fatalf("symlink restore: %v", err)
	}

	sys := newFakeBackupSystemOps()
	sys.mounted[realMount] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
	mgr := NewManager(sys)

	// Symlinked MountTarget
	if _, err := mgr.BackupVolume(ctx, BackupRequest{
		SandboxID:    "alice",
		Method:       BackupMethodRestic,
		MountTarget:  symMount,
		TargetDir:    realTarget,
		PasswordFile: passwordFile,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlink MountTarget err = %v, want ErrSymlinkPath", err)
	}

	// Symlinked TargetDir
	if _, err := mgr.BackupVolume(ctx, BackupRequest{
		SandboxID:    "alice",
		Method:       BackupMethodRestic,
		MountTarget:  realMount,
		TargetDir:    symTarget,
		PasswordFile: passwordFile,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlink TargetDir err = %v, want ErrSymlinkPath", err)
	}

	// Symlinked ImagePath for xfs-reflink
	if _, err := mgr.BackupVolume(ctx, BackupRequest{
		SandboxID:   "alice",
		Method:      BackupMethodXFSReflink,
		MountTarget: realMount,
		ImagePath:   symImage,
		TargetDir:   realTarget,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlink ImagePath err = %v, want ErrSymlinkPath", err)
	}

	// Symlinked RestoreTarget
	if _, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
		SandboxID:        "alice",
		SnapshotID:       "snap-01",
		Method:           BackupMethodRestic,
		TargetDir:        realTarget,
		RestoreTarget:    symRestore,
		LiveMountTarget:  realMount,
		PasswordFile:     passwordFile,
		ExpectedChecksum: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlink RestoreTarget err = %v, want ErrSymlinkPath", err)
	}

	// Symlinked ancestor under RestoreTarget
	if _, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
		SandboxID:        "alice",
		SnapshotID:       "snap-01",
		Method:           BackupMethodRestic,
		TargetDir:        realTarget,
		RestoreTarget:    filepath.Join(symRestore, "nested-child"),
		LiveMountTarget:  realMount,
		PasswordFile:     passwordFile,
		ExpectedChecksum: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlink ancestor RestoreTarget err = %v, want ErrSymlinkPath", err)
	}

	if sys.totalCommandCount() != 0 {
		t.Fatalf("symlink rejection tests executed commands unexpectedly")
	}
}

func TestOSSystemOpsRunCommandWithEnvStripsAmbientSecrets(t *testing.T) {
	envBin, err := exec.LookPath("env")
	if err != nil {
		t.Skip("env binary not in PATH")
	}

	t.Setenv("RESTIC_PASSWORD", "ambient-secret-must-be-stripped")
	t.Setenv("BORG_PASSPHRASE", "ambient-borg-must-be-stripped")

	ops := NewOSSystemOps()
	out, err := ops.RunCommandWithEnv(
		context.Background(),
		[]string{"RESTIC_PASSWORD_FILE=/etc/anvil-bench/backup/restic.password"},
		envBin,
	)
	if err != nil {
		t.Fatalf("RunCommandWithEnv(env): %v", err)
	}
	text := string(out)
	if strings.Contains(text, "ambient-secret-must-be-stripped") || strings.Contains(text, "ambient-borg-must-be-stripped") {
		t.Fatalf("ambient backup secrets were not stripped from child env")
	}
	if !strings.Contains(text, "RESTIC_PASSWORD_FILE=/etc/anvil-bench/backup/restic.password") {
		t.Fatalf("explicit RESTIC_PASSWORD_FILE missing from child env")
	}

	// Reject NUL bytes and malformed env entries.
	if _, err := ops.RunCommandWithEnv(context.Background(), []string{"BAD_NO_EQUALS"}, envBin); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("malformed env entry err = %v, want ErrInvalidInput", err)
	}
	if _, err := ops.RunCommandWithEnv(context.Background(), []string{"KEY=val\x00bad"}, envBin); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("NUL env entry err = %v, want ErrInvalidInput", err)
	}
}

// F9 regression: extractTarSafely must preserve validated in-tree tar.TypeLink hard links
// and fail closed on escaping/symlinked hard-link targets or unsupported tar entry types.
func TestExtractTarSafelyHardLinksAndUnsupportedTypesF9(t *testing.T) {
	writeCustomTar := func(t *testing.T, tarPath string, entries []struct {
		hdr  tar.Header
		body []byte
	}) {
		t.Helper()
		f, err := os.Create(tarPath)
		if err != nil {
			t.Fatalf("create tar %q: %v", tarPath, err)
		}
		defer func() { _ = f.Close() }()
		tw := tar.NewWriter(f)
		for _, e := range entries {
			h := e.hdr
			if h.Typeflag == tar.TypeReg {
				h.Size = int64(len(e.body))
			}
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatalf("write tar header %q: %v", h.Name, err)
			}
			if len(e.body) > 0 {
				if _, err := tw.Write(e.body); err != nil {
					t.Fatalf("write tar body %q: %v", h.Name, err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatalf("close tar: %v", err)
		}
	}

	t.Run("preserves valid in-tree hard link through Borg backup and RestoreAndVerify", func(t *testing.T) {
		ctx := context.Background()
		root := t.TempDir()
		mountTarget := filepath.Join(root, "mounts", "alice")
		repoDir := filepath.Join(root, "backups", "borg-f9")
		restoreTarget := filepath.Join(root, "verify", "alice-f9-hardlink")
		passwordFile := writeTestPasswordFile(t, root, "synthetic-f9-borg-secret")
		if err := os.MkdirAll(filepath.Join(mountTarget, "workspace"), 0o700); err != nil {
			t.Fatalf("mkdir mountTarget: %v", err)
		}
		origPath := filepath.Join(mountTarget, "workspace", "orig.txt")
		linkPath := filepath.Join(mountTarget, "workspace", "hardlink.txt")
		if err := os.WriteFile(origPath, []byte("shared hardlink payload\n"), 0o600); err != nil {
			t.Fatalf("write orig.txt: %v", err)
		}
		if err := os.Link(origPath, linkPath); err != nil {
			t.Fatalf("os.Link: %v", err)
		}

		expectedSum, expectedSize, err := hashDirectoryTree(mountTarget)
		if err != nil {
			t.Fatalf("hashDirectoryTree: %v", err)
		}

		baseTime := time.Date(2026, 12, 26, 16, 0, 0, 0, time.UTC)
		store := openTestBackupStore(t, root, baseTime)
		prefix := strings.Trim(filepath.ToSlash(mountTarget), "/")

		sys := newFakeBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			switch args[0] {
			case "init":
				return nil, os.WriteFile(filepath.Join(repoDir, "config"), []byte("[repository]\n"), 0o600)
			case "create":
				return nil, nil
			case "export-tar":
				writeCustomTar(t, args[len(args)-1], []struct {
					hdr  tar.Header
					body []byte
				}{
					{hdr: tar.Header{Name: prefix + "/workspace/", Mode: 0o700, Typeflag: tar.TypeDir}},
					{hdr: tar.Header{Name: prefix + "/workspace/orig.txt", Mode: 0o600, Typeflag: tar.TypeReg}, body: []byte("shared hardlink payload\n")},
					{hdr: tar.Header{Name: prefix + "/workspace/hardlink.txt", Linkname: prefix + "/workspace/orig.txt", Typeflag: tar.TypeLink}},
				})
				return nil, nil
			default:
				return nil, fmt.Errorf("unexpected borg args: %v", args)
			}
		}

		mgr := NewManager(sys)
		backupRes, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodBorg,
			MountTarget:  mountTarget,
			TargetDir:    repoDir,
			PasswordFile: passwordFile,
			Store:        store,
			Now:          func() time.Time { return baseTime },
		})
		if err != nil {
			t.Fatalf("BackupVolume borg with hardlink failed: %v", err)
		}
		if backupRes.Checksum != expectedSum || backupRes.SizeBytes != expectedSize {
			t.Fatalf("borg hardlink digest (%s, %d) != expected (%s, %d)", backupRes.Checksum, backupRes.SizeBytes, expectedSum, expectedSize)
		}

		if _, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
			SandboxID:       "alice",
			SnapshotID:      backupRes.SnapshotID,
			TargetDir:       repoDir,
			RestoreTarget:   restoreTarget,
			LiveMountTarget: mountTarget,
			PasswordFile:    passwordFile,
			Store:           store,
		}); err != nil {
			t.Fatalf("RestoreAndVerify borg hardlink failed: %v", err)
		}

		restoredLink := filepath.Join(restoreTarget, "workspace", "hardlink.txt")
		got, err := os.ReadFile(restoredLink)
		if err != nil || string(got) != "shared hardlink payload\n" {
			t.Fatalf("restored hardlink content = %q err=%v", string(got), err)
		}
	})

	t.Run("rejects escaping hard link target", func(t *testing.T) {
		root := t.TempDir()
		tarPath := filepath.Join(root, "escape-link.tar")
		destDir := filepath.Join(root, "dest")
		if err := os.MkdirAll(destDir, 0o700); err != nil {
			t.Fatalf("mkdir destDir: %v", err)
		}
		writeCustomTar(t, tarPath, []struct {
			hdr  tar.Header
			body []byte
		}{
			{hdr: tar.Header{Name: "evil.txt", Linkname: "../../etc/passwd", Typeflag: tar.TypeLink}},
		})
		if err := extractTarSafely(tarPath, destDir); !errors.Is(err, ErrRestoreTargetUnsafe) {
			t.Fatalf("escaping hardlink err = %v, want ErrRestoreTargetUnsafe", err)
		}
	})

	t.Run("rejects hard link targeting a symlink", func(t *testing.T) {
		root := t.TempDir()
		tarPath := filepath.Join(root, "sym-link.tar")
		destDir := filepath.Join(root, "dest")
		if err := os.MkdirAll(destDir, 0o700); err != nil {
			t.Fatalf("mkdir destDir: %v", err)
		}
		writeCustomTar(t, tarPath, []struct {
			hdr  tar.Header
			body []byte
		}{
			{hdr: tar.Header{Name: "sym", Linkname: "/etc/hosts", Typeflag: tar.TypeSymlink}},
			{hdr: tar.Header{Name: "hl", Linkname: "sym", Typeflag: tar.TypeLink}},
		})
		if err := extractTarSafely(tarPath, destDir); !errors.Is(err, ErrSymlinkPath) {
			t.Fatalf("symlink hardlink target err = %v, want ErrSymlinkPath", err)
		}
	})

	t.Run("extracts FIFOs safely and fails closed on unsupported device node tar entry types", func(t *testing.T) {
		root := t.TempDir()
		fifoTarPath := filepath.Join(root, "fifo.tar")
		destDir := filepath.Join(root, "dest")
		if err := os.MkdirAll(destDir, 0o700); err != nil {
			t.Fatalf("mkdir destDir: %v", err)
		}
		writeCustomTar(t, fifoTarPath, []struct {
			hdr  tar.Header
			body []byte
		}{
			{hdr: tar.Header{Name: "pipe", Mode: 0o640, Typeflag: tar.TypeFifo}},
		})
		if err := extractTarSafely(fifoTarPath, destDir); err != nil {
			t.Fatalf("extractTarSafely FIFO failed: %v", err)
		}
		info, err := os.Lstat(filepath.Join(destDir, "pipe"))
		if err != nil {
			t.Fatalf("lstat extracted FIFO: %v", err)
		}
		if info.Mode()&os.ModeNamedPipe == 0 || info.Mode().Perm() != 0o640 {
			t.Fatalf("extracted FIFO mode = %v (%#o), want named pipe 0640", info.Mode(), info.Mode().Perm())
		}

		// Character/block device nodes MUST still fail closed with ErrRestoreTargetUnsafe.
		devTarPath := filepath.Join(root, "char-dev.tar")
		writeCustomTar(t, devTarPath, []struct {
			hdr  tar.Header
			body []byte
		}{
			{hdr: tar.Header{Name: "null-dev", Mode: 0o666, Typeflag: tar.TypeChar}},
		})
		if err := extractTarSafely(devTarPath, destDir); !errors.Is(err, ErrRestoreTargetUnsafe) {
			t.Fatalf("unsupported tar TypeChar err = %v, want ErrRestoreTargetUnsafe", err)
		}
	})
}

type fakeStreamingBackupSystemOps struct {
	*fakeBackupSystemOps
	streamMu      sync.Mutex
	streamCmds    []recordedEnvCmd
	streamHandler func(ctx context.Context, env []string, stdout io.Writer, name string, args []string) error
}

func newFakeStreamingBackupSystemOps() *fakeStreamingBackupSystemOps {
	return &fakeStreamingBackupSystemOps{
		fakeBackupSystemOps: newFakeBackupSystemOps(),
	}
}

func (f *fakeStreamingBackupSystemOps) RunCommandWithEnvStream(ctx context.Context, env []string, stdout io.Writer, name string, args ...string) error {
	f.streamMu.Lock()
	f.streamCmds = append(f.streamCmds, recordedEnvCmd{
		Name:        name,
		Args:        append([]string(nil), args...),
		Env:         append([]string(nil), env...),
		CtxCanceled: ctx.Err() != nil,
	})
	f.streamMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.streamHandler != nil {
		return f.streamHandler(ctx, env, stdout, name, args)
	}
	return fmt.Errorf("unexpected stream command %q %v", name, args)
}

func writeTarToWriter(t *testing.T, w io.Writer, srcRoot, archivePrefix string) error {
	t.Helper()
	tw := tar.NewWriter(w)
	prefix := strings.Trim(filepath.ToSlash(archivePrefix), "/")
	if prefix != "" {
		if err := tw.WriteHeader(&tar.Header{
			Name:     prefix + "/",
			Mode:     0o755,
			Typeflag: tar.TypeDir,
		}); err != nil {
			return err
		}
	}
	if err := filepath.WalkDir(srcRoot, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, p)
		if err != nil || rel == "." {
			return err
		}
		entryName := filepath.ToSlash(rel)
		if prefix != "" {
			entryName = prefix + "/" + entryName
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{
				Name:     entryName + "/",
				Mode:     int64(info.Mode().Perm()),
				Typeflag: tar.TypeDir,
			})
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     entryName,
			Mode:     int64(info.Mode().Perm()),
			Size:     int64(len(raw)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			return err
		}
		_, err = tw.Write(raw)
		return err
	}); err != nil {
		return err
	}
	return tw.Close()
}

func TestBackupZeroTmpStagingAndStreamingDigestParity(t *testing.T) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 26, 16, 30, 0, 0, time.UTC)

	assertDirEmpty := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %q: %v", dir, err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected ZERO bytes/entries staged in TMPDIR %q, found %v", dir, entries)
		}
	}

	t.Run("streaming restic dump and borg export-tar stage zero bytes in TMPDIR and match hashDirectoryTree", func(t *testing.T) {
		root := t.TempDir()
		isolatedTmp := filepath.Join(root, "forbidden-tmp")
		if err := os.MkdirAll(isolatedTmp, 0o700); err != nil {
			t.Fatalf("mkdir isolatedTmp: %v", err)
		}
		t.Setenv("TMPDIR", isolatedTmp)

		mountTarget := filepath.Join(root, "mounts", "alice")
		seedMountedTreeFixture(t, mountTarget)
		// Add an executable script to verify mode preservation and parity.
		scriptPath := filepath.Join(mountTarget, "workspace", "run.sh")
		if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
			t.Fatalf("write run.sh: %v", err)
		}

		expectedSum, expectedSize, err := hashDirectoryTree(mountTarget)
		if err != nil {
			t.Fatalf("hashDirectoryTree: %v", err)
		}

		passwordFile := writeTestPasswordFile(t, root, "synthetic-stream-secret")
		resticRepo := filepath.Join(root, "backups", "restic-stream")
		borgRepo := filepath.Join(root, "backups", "borg-stream")
		resticRestore := filepath.Join(root, "verify", "restic-uniform")
		borgRestore := filepath.Join(root, "verify", "borg-uniform")

		sys := newFakeStreamingBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.envHandler = func(_ context.Context, _ []string, name string, args []string) ([]byte, error) {
			switch name {
			case "restic":
				if !slices.Contains(args, "--retry-lock") {
					return nil, fmt.Errorf("restic missing --retry-lock: %v", args)
				}
				switch {
				case slices.Contains(args, "init"):
					return nil, os.WriteFile(filepath.Join(resticRepo, "config"), []byte(`{}`), 0o600)
				case slices.Contains(args, "backup"):
					return []byte(`{"message_type":"summary","snapshot_id":"restic-stream-01"}` + "\n"), nil
				case slices.Contains(args, "restore"):
					idx := slices.Index(args, "--target")
					dst := filepath.Join(args[idx+1], strings.TrimPrefix(mountTarget, "/"))
					copyTreeForTest(t, mountTarget, dst)
					return nil, nil
				}
			case "borg":
				if !slices.Contains(args, "--lock-wait") {
					return nil, fmt.Errorf("borg missing --lock-wait: %v", args)
				}
				switch args[0] {
				case "init":
					return nil, os.WriteFile(filepath.Join(borgRepo, "config"), []byte("[repository]\n"), 0o600)
				case "create":
					return nil, nil
				}
			}
			return nil, fmt.Errorf("unexpected env cmd %s %v", name, args)
		}
		sys.streamHandler = func(_ context.Context, _ []string, stdout io.Writer, name string, args []string) error {
			switch name {
			case "restic":
				if !slices.Contains(args, "--retry-lock") || !slices.Contains(args, "dump") {
					return fmt.Errorf("unexpected restic stream args: %v", args)
				}
				return writeTarToWriter(t, stdout, mountTarget, strings.TrimPrefix(mountTarget, "/"))
			case "borg":
				if len(args) < 1 || args[0] != "export-tar" || !slices.Contains(args, "--lock-wait") || args[len(args)-1] != "-" {
					return fmt.Errorf("unexpected borg stream args: %v", args)
				}
				return writeTarToWriter(t, stdout, mountTarget, strings.TrimPrefix(mountTarget, "/"))
			default:
				return fmt.Errorf("unexpected stream cmd %s %v", name, args)
			}
		}

		mgr := NewManager(sys)

		// Restic backup (streaming dump digest) + restore.
		rRes, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodRestic,
			MountTarget:  mountTarget,
			TargetDir:    resticRepo,
			PasswordFile: passwordFile,
			Now:          func() time.Time { return baseTime },
		})
		if err != nil {
			t.Fatalf("streaming restic BackupVolume: %v", err)
		}
		if rRes.Checksum != expectedSum || rRes.SizeBytes != expectedSize {
			t.Fatalf("streaming restic digest (%s, %d) != expected (%s, %d)", rRes.Checksum, rRes.SizeBytes, expectedSum, expectedSize)
		}
		assertDirEmpty(t, isolatedTmp)

		// Borg backup (streaming export-tar - digest) + streaming restore.
		bRes, err := mgr.BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodBorg,
			MountTarget:  mountTarget,
			TargetDir:    borgRepo,
			PasswordFile: passwordFile,
			Now:          func() time.Time { return baseTime },
		})
		if err != nil {
			t.Fatalf("streaming borg BackupVolume: %v", err)
		}
		if bRes.Checksum != expectedSum || bRes.SizeBytes != expectedSize {
			t.Fatalf("streaming borg digest (%s, %d) != expected (%s, %d)", bRes.Checksum, bRes.SizeBytes, expectedSum, expectedSize)
		}
		assertDirEmpty(t, isolatedTmp)

		// Uniform normalized restore root layout: BOTH restic and borg restore directly under RestoreTarget.
		if _, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
			SandboxID:         "alice",
			SnapshotID:        rRes.SnapshotID,
			Method:            BackupMethodRestic,
			TargetDir:         resticRepo,
			RestoreTarget:     resticRestore,
			LiveMountTarget:   mountTarget,
			PasswordFile:      passwordFile,
			ExpectedChecksum:  rRes.Checksum,
			ExpectedSizeBytes: rRes.SizeBytes,
		}); err != nil {
			t.Fatalf("RestoreAndVerify restic: %v", err)
		}
		if _, err := mgr.RestoreAndVerify(ctx, RestoreRequest{
			SandboxID:         "alice",
			SnapshotID:        bRes.SnapshotID,
			Method:            BackupMethodBorg,
			TargetDir:         borgRepo,
			RestoreTarget:     borgRestore,
			LiveMountTarget:   mountTarget,
			PasswordFile:      passwordFile,
			ExpectedChecksum:  bRes.Checksum,
			ExpectedSizeBytes: bRes.SizeBytes,
		}); err != nil {
			t.Fatalf("RestoreAndVerify borg: %v", err)
		}
		assertDirEmpty(t, isolatedTmp)

		for _, dir := range []string{resticRestore, borgRestore} {
			raw, err := os.ReadFile(filepath.Join(dir, "workspace", "hello.txt"))
			if err != nil || string(raw) != "hello anvil bench\n" {
				t.Fatalf("uniform restored file missing at %q: content=%q err=%v", dir, string(raw), err)
			}
		}
		// Borg streaming restore must preserve +x script mode.
		scriptInfo, err := os.Lstat(filepath.Join(borgRestore, "workspace", "run.sh"))
		if err != nil || scriptInfo.Mode().Perm() != 0o755 {
			t.Fatalf("borg restored run.sh mode = %v err=%v, want 0755", scriptInfo, err)
		}
	})

	t.Run("non-streaming fallback also stages zero bytes in TMPDIR", func(t *testing.T) {
		root := t.TempDir()
		isolatedTmp := filepath.Join(root, "forbidden-tmp-fallback")
		if err := os.MkdirAll(isolatedTmp, 0o700); err != nil {
			t.Fatalf("mkdir isolatedTmp: %v", err)
		}
		t.Setenv("TMPDIR", isolatedTmp)

		mountTarget := filepath.Join(root, "mounts", "alice")
		seedMountedTreeFixture(t, mountTarget)
		passwordFile := writeTestPasswordFile(t, root, "synthetic-fallback-secret")
		repoDir := filepath.Join(root, "backups", "restic-fallback")

		sys := newFakeBackupSystemOps()
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			switch {
			case slices.Contains(args, "init"):
				return nil, os.WriteFile(filepath.Join(repoDir, "config"), []byte(`{}`), 0o600)
			case slices.Contains(args, "backup"):
				return []byte(`{"message_type":"summary","snapshot_id":"snap-no-tmp"}` + "\n"), nil
			case slices.Contains(args, "restore"):
				idx := slices.Index(args, "--target")
				target := args[idx+1]
				if strings.HasPrefix(target, isolatedTmp) {
					return nil, fmt.Errorf("staging dir %q illegally created inside TMPDIR %q", target, isolatedTmp)
				}
				copyTreeForTest(t, mountTarget, filepath.Join(target, strings.TrimPrefix(mountTarget, "/")))
				return nil, nil
			default:
				return nil, fmt.Errorf("unexpected restic args: %v", args)
			}
		}

		if _, err := NewManager(sys).BackupVolume(ctx, BackupRequest{
			SandboxID:    "alice",
			Method:       BackupMethodRestic,
			MountTarget:  mountTarget,
			TargetDir:    repoDir,
			PasswordFile: passwordFile,
		}); err != nil {
			t.Fatalf("fallback restic BackupVolume: %v", err)
		}
		assertDirEmpty(t, isolatedTmp)
	})
}

func TestExtractTarSafelyPAXGlobalFIFOHardlinkIsolationAndModes(t *testing.T) {
	root := t.TempDir()
	tarPath := filepath.Join(root, "rich.tar")
	destDir := filepath.Join(root, "dest")
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		t.Fatalf("mkdir destDir: %v", err)
	}
	t.Cleanup(func() { _ = removeAllForce(destDir) })

	// Create a tar with PAX global 'g' header, +x script, setuid bit (must be stripped),
	// read-only 0555 dir containing a 0444 file, a FIFO, and a valid in-tree hardlink.
	f, err := os.Create(tarPath)
	if err != nil {
		t.Fatalf("create tar: %v", err)
	}
	tw := tar.NewWriter(f)
	if err := tw.WriteHeader(&tar.Header{
		Name:       "pax_global_header",
		Typeflag:   tar.TypeXGlobalHeader,
		PAXRecords: map[string]string{"comment": "synthetic-pax-global"},
	}); err != nil {
		t.Fatalf("write PAX global header: %v", err)
	}
	for _, entry := range []struct {
		hdr  tar.Header
		body []byte
	}{
		{hdr: tar.Header{Name: "bin/", Mode: 0o755, Typeflag: tar.TypeDir}},
		{hdr: tar.Header{Name: "bin/tool.sh", Mode: 0o4755, Typeflag: tar.TypeReg}, body: []byte("#!/bin/sh\nexit 0\n")},
		{hdr: tar.Header{Name: "bin/tool-link.sh", Linkname: "bin/tool.sh", Typeflag: tar.TypeLink}},
		{hdr: tar.Header{Name: "rodir/", Mode: 0o555, Typeflag: tar.TypeDir}},
		{hdr: tar.Header{Name: "rodir/const.txt", Mode: 0o444, Typeflag: tar.TypeReg}, body: []byte("immutable\n")},
		{hdr: tar.Header{Name: "events.fifo", Mode: 0o640, Typeflag: tar.TypeFifo}},
	} {
		h := entry.hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(entry.body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatalf("write header %q: %v", h.Name, err)
		}
		if len(entry.body) > 0 {
			if _, err := tw.Write(entry.body); err != nil {
				t.Fatalf("write body %q: %v", h.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close tar file: %v", err)
	}

	if err := extractTarSafely(tarPath, destDir); err != nil {
		t.Fatalf("extractTarSafely rich tar failed: %v", err)
	}

	// Verify +x script preserved 0755 AND stripped setuid (04000).
	toolInfo, err := os.Lstat(filepath.Join(destDir, "bin", "tool.sh"))
	if err != nil {
		t.Fatalf("lstat tool.sh: %v", err)
	}
	if toolInfo.Mode()&os.ModeSetuid != 0 {
		t.Fatalf("setuid bit must be stripped on extracted file: %v", toolInfo.Mode())
	}
	if toolInfo.Mode().Perm() != 0o755 {
		t.Fatalf("tool.sh perm = %#o, want 0755", toolInfo.Mode().Perm())
	}

	// Verify read-only directory (0555) and child file (0444) extracted & chmodded cleanly.
	roDirInfo, err := os.Lstat(filepath.Join(destDir, "rodir"))
	if err != nil || roDirInfo.Mode().Perm() != 0o555 {
		t.Fatalf("rodir perm = %v err=%v, want 0555", roDirInfo, err)
	}
	roFileInfo, err := os.Lstat(filepath.Join(destDir, "rodir", "const.txt"))
	if err != nil || roFileInfo.Mode().Perm() != 0o444 {
		t.Fatalf("rodir/const.txt perm = %v err=%v, want 0444", roFileInfo, err)
	}

	// Verify FIFO extracted cleanly.
	fifoInfo, err := os.Lstat(filepath.Join(destDir, "events.fifo"))
	if err != nil || fifoInfo.Mode()&os.ModeNamedPipe == 0 || fifoInfo.Mode().Perm() != 0o640 {
		t.Fatalf("events.fifo mode = %v err=%v, want named pipe 0640", fifoInfo, err)
	}

	// Hardlink isolation: reject hardlink pointing to a pre-existing file not extracted from archive,
	// and reject hardlink crossing out of isolated mount subtree.
	t.Run("rejects hardlink to pre-existing host file in destDir", func(t *testing.T) {
		isoDest := filepath.Join(root, "iso-dest")
		if err := os.MkdirAll(isoDest, 0o700); err != nil {
			t.Fatalf("mkdir isoDest: %v", err)
		}
		if err := os.WriteFile(filepath.Join(isoDest, "preexisting.txt"), []byte("secret"), 0o600); err != nil {
			t.Fatalf("write preexisting.txt: %v", err)
		}
		badTar := filepath.Join(root, "preexist-link.tar")
		bf, err := os.Create(badTar)
		if err != nil {
			t.Fatalf("create badTar: %v", err)
		}
		btw := tar.NewWriter(bf)
		_ = btw.WriteHeader(&tar.Header{Name: "stolen.txt", Linkname: "preexisting.txt", Typeflag: tar.TypeLink})
		_ = btw.Close()
		_ = bf.Close()

		if err := extractTarSafely(badTar, isoDest); !errors.Is(err, ErrRestoreTargetUnsafe) {
			t.Fatalf("hardlink to pre-existing file err = %v, want ErrRestoreTargetUnsafe", err)
		}
	})

	t.Run("rejects hardlink crossing out of isolated mount subtree", func(t *testing.T) {
		subDest := filepath.Join(root, "sub-dest")
		if err := os.MkdirAll(subDest, 0o700); err != nil {
			t.Fatalf("mkdir subDest: %v", err)
		}
		crossTar := filepath.Join(root, "cross-subtree.tar")
		cf, err := os.Create(crossTar)
		if err != nil {
			t.Fatalf("create crossTar: %v", err)
		}
		ctw := tar.NewWriter(cf)
		body := []byte("other-tenant-secret")
		_ = ctw.WriteHeader(&tar.Header{Name: "data/mounts/bob/secret.txt", Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = ctw.Write(body)
		_ = ctw.WriteHeader(&tar.Header{Name: "data/mounts/alice/stolen.txt", Linkname: "data/mounts/bob/secret.txt", Typeflag: tar.TypeLink})
		_ = ctw.Close()
		_ = cf.Close()

		if err := extractTarSafelyWithSubtree(crossTar, subDest, "/data/mounts/alice"); !errors.Is(err, ErrRestoreTargetUnsafe) {
			t.Fatalf("cross-subtree hardlink err = %v, want ErrRestoreTargetUnsafe", err)
		}
	})

	t.Run("deferred directory chmod sorts deepest-first when child precedes restrictive parent in tar", func(t *testing.T) {
		deepDest := filepath.Join(root, "deep-dest")
		if err := os.MkdirAll(deepDest, 0o700); err != nil {
			t.Fatalf("mkdir deepDest: %v", err)
		}
		t.Cleanup(func() { _ = removeAllForce(deepDest) })

		deepTar := filepath.Join(root, "child-before-parent.tar")
		df, err := os.Create(deepTar)
		if err != nil {
			t.Fatalf("create deepTar: %v", err)
		}
		dtw := tar.NewWriter(df)
		// Child directory header appears BEFORE restrictive 0500 parent directory header in tar stream.
		_ = dtw.WriteHeader(&tar.Header{Name: "restricted/nested/leaf/", Mode: 0o755, Typeflag: tar.TypeDir})
		_ = dtw.WriteHeader(&tar.Header{Name: "restricted/nested/", Mode: 0o555, Typeflag: tar.TypeDir})
		_ = dtw.WriteHeader(&tar.Header{Name: "restricted/", Mode: 0o500, Typeflag: tar.TypeDir})
		_ = dtw.Close()
		_ = df.Close()

		if err := extractTarSafely(deepTar, deepDest); err != nil {
			t.Fatalf("extractTarSafely child-before-parent failed: %v", err)
		}
		for _, tc := range []struct {
			rel  string
			want os.FileMode
		}{
			{"restricted/nested/leaf", 0o755},
			{"restricted/nested", 0o555},
			{"restricted", 0o500},
		} {
			info, err := os.Lstat(filepath.Join(deepDest, tc.rel))
			if err != nil || info.Mode().Perm() != tc.want {
				t.Fatalf("%s perm = %v err=%v, want %#o", tc.rel, info, err, tc.want)
			}
		}
	})
}

func TestStaleFreezeLockRecoveryAfterSIGKILL(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	mountsDir := filepath.Join(root, "mounts")
	mountTarget := filepath.Join(mountsDir, "alice")
	imagePath := filepath.Join(root, "volumes", "alice.ext4")
	targetDir := filepath.Join(root, "backups", "xfs")
	if err := os.MkdirAll(mountTarget, 0o750); err != nil {
		t.Fatalf("mkdir mountTarget: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(imagePath), 0o700); err != nil {
		t.Fatalf("mkdir volumes: %v", err)
	}
	if err := os.WriteFile(imagePath, []byte("ext4-payload"), 0o600); err != nil {
		t.Fatalf("write imagePath: %v", err)
	}

	lockPath := freezeLockPath(mountTarget, "alice")

	// 1. Startup RecoverStaleFreezes ignores EINVAL (already unfrozen) idempotently and removes lock.
	if err := writeFreezeLock(lockPath, "alice", mountTarget, time.Now().UTC()); err != nil {
		t.Fatalf("seed stale freeze lock: %v", err)
	}
	sysEinval := newFakeBackupSystemOps()
	sysEinval.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
		if name == "fsfreeze" && slices.Equal(args, []string{"-u", mountTarget}) {
			return nil, fmt.Errorf("run fsfreeze: %w: fsfreeze: %s: unfreeze failed: Invalid argument", syscall.EINVAL, mountTarget)
		}
		return nil, fmt.Errorf("unexpected cmd %s %v", name, args)
	}
	recovered, err := NewManager(sysEinval).RecoverStaleFreezes(ctx, mountsDir)
	if err != nil {
		t.Fatalf("RecoverStaleFreezes on EINVAL failed: %v", err)
	}
	if !slices.Equal(recovered, []string{"alice"}) {
		t.Fatalf("recovered = %v, want [alice]", recovered)
	}
	if _, statErr := os.Lstat(lockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("stale freeze lock %q should be removed after EINVAL recovery, statErr=%v", lockPath, statErr)
	}

	// 2. Real non-EINVAL unfreeze failure preserves lock file and fails closed with ErrUnfreezeFailed.
	if err := writeFreezeLock(lockPath, "alice", mountTarget, time.Now().UTC()); err != nil {
		t.Fatalf("seed stale freeze lock: %v", err)
	}
	sysEIO := newFakeBackupSystemOps()
	sysEIO.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
		if name == "fsfreeze" && slices.Equal(args, []string{"-u", mountTarget}) {
			return nil, errors.New("EIO: kernel io error")
		}
		return nil, fmt.Errorf("unexpected cmd %s %v", name, args)
	}
	if _, err := NewManager(sysEIO).RecoverStaleFreeze(ctx, mountTarget, "alice"); !errors.Is(err, ErrUnfreezeFailed) {
		t.Fatalf("non-EINVAL stale freeze recovery err = %v, want ErrUnfreezeFailed", err)
	}
	if _, statErr := os.Lstat(lockPath); statErr != nil {
		t.Fatalf("freeze lock %q must be preserved on non-EINVAL recovery failure: %v", lockPath, statErr)
	}

	// 3. Next BackupVolume automatically recovers the stale lock with fsfreeze -u BEFORE taking a new snapshot,
	// writes a fresh lock during fsfreeze -f, and removes it cleanly after fsfreeze -u.
	sysNext := newFakeBackupSystemOps()
	sysNext.loopBackFile["/dev/loop0"] = imagePath
	sysNext.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
	sawLockDuringFreeze := false
	sysNext.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
		switch name {
		case "losetup":
			return handleFakeLosetup(sysNext.loopBackFile, args)
		case "fsfreeze":
			if len(args) == 2 && args[0] == "-f" {
				if _, err := os.Lstat(lockPath); err == nil {
					sawLockDuringFreeze = true
				}
			}
			return nil, nil
		case "cp":
			return nil, copyRegularFile(args[1], args[2])
		default:
			return nil, fmt.Errorf("unexpected cmd %s %v", name, args)
		}
	}
	if _, err := NewManager(sysNext).BackupVolume(ctx, BackupRequest{
		SandboxID:   "alice",
		Method:      BackupMethodXFSReflink,
		MountTarget: mountTarget,
		ImagePath:   imagePath,
		TargetDir:   targetDir,
		SnapshotID:  "snap-after-sigkill",
	}); err != nil {
		t.Fatalf("BackupVolume after SIGKILL stale freeze failed: %v", err)
	}
	if !sawLockDuringFreeze {
		t.Fatal("expected .freeze-alice.lock to exist on disk BEFORE fsfreeze -f ran")
	}
	if _, statErr := os.Lstat(lockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("freeze lock %q should be removed after clean unfreeze, statErr=%v", lockPath, statErr)
	}
	// First command MUST be stale recovery fsfreeze -u before losetup/fsfreeze -f/cp/fsfreeze -u!
	wantOrder := []string{"fsfreeze", "losetup", "losetup", "fsfreeze", "cp", "fsfreeze"}
	if got := sysNext.commandNames(); !slices.Equal(got, wantOrder) {
		t.Fatalf("command order = %v, want %v", got, wantOrder)
	}
	if !slices.Equal(sysNext.cmds[0].Args, []string{"-u", mountTarget}) {
		t.Fatalf("first command = %+v, want stale recovery fsfreeze -u %s", sysNext.cmds[0], mountTarget)
	}
}

func TestPruneSnapshotsIdempotentWhenAlreadyMissingRemotely(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 17, 0, 0, 0, time.UTC)

	t.Run("restic prune succeeds when one expired snapshot is already missing remotely", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "backups", "restic-idemp")
		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatalf("mkdir repoDir: %v", err)
		}
		passwordFile := writeTestPasswordFile(t, root, "synthetic-idemp-restic")
		store := openTestBackupStore(t, root, now)

		for _, id := range []string{"snap-missing-remote", "snap-still-present"} {
			if err := store.RecordBackupSnapshot(ctx, db.BackupSnapshot{
				SnapshotID: id,
				SandboxID:  "alice",
				Method:     BackupMethodRestic,
				CreatedAt:  now.Add(-30 * 24 * time.Hour),
				SizeBytes:  64,
				Checksum:   "sha256:00000000000000000000000000000000000000000000000000000000000000aa",
				Status:     BackupStatusVerified,
			}); err != nil {
				t.Fatalf("RecordBackupSnapshot(%s): %v", id, err)
			}
		}

		var forgotPresent bool
		sys := newFakeBackupSystemOps()
		sys.envHandler = func(_ context.Context, _ []string, _ string, args []string) ([]byte, error) {
			sep := slices.Index(args, "--")
			ids := args[sep+1:]
			if slices.Contains(ids, "snap-missing-remote") {
				return nil, errors.New(`no matching ID found for prefix "snap-missing-remote"`)
			}
			if slices.Equal(ids, []string{"snap-still-present"}) {
				forgotPresent = true
				return nil, nil
			}
			return nil, fmt.Errorf("unexpected ids: %v", ids)
		}

		res, err := NewManager(sys).PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodRestic,
			TargetDir:     repoDir,
			PasswordFile:  passwordFile,
			RetentionDays: 14,
			Store:         store,
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("idempotent restic prune failed: %v", err)
		}
		if !forgotPresent {
			t.Fatal("expected remaining remote snapshot to still be forgotten")
		}
		if len(res.Pruned) != 2 {
			t.Fatalf("Pruned = %v, want 2 snapshots cleaned up", res.Pruned)
		}
		rem, err := store.ListBackupSnapshots(ctx, "alice")
		if err != nil || len(rem) != 0 {
			t.Fatalf("expected 0 SQLite rows remaining, got %+v err=%v", rem, err)
		}
	})

	t.Run("restic missing repository still fails closed without deleting SQLite rows", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "backups", "restic-missing-repo")
		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatalf("mkdir repoDir: %v", err)
		}
		passwordFile := writeTestPasswordFile(t, root, "synthetic-repo-missing")
		store := openTestBackupStore(t, root, now)
		if err := store.RecordBackupSnapshot(ctx, db.BackupSnapshot{
			SnapshotID: "snap-keep-on-repo-err",
			SandboxID:  "alice",
			Method:     BackupMethodRestic,
			CreatedAt:  now.Add(-30 * 24 * time.Hour),
			SizeBytes:  64,
			Checksum:   "sha256:00000000000000000000000000000000000000000000000000000000000000bb",
			Status:     BackupStatusVerified,
		}); err != nil {
			t.Fatalf("RecordBackupSnapshot: %v", err)
		}

		sys := newFakeBackupSystemOps()
		sys.envHandler = func(_ context.Context, _ []string, _ string, _ []string) ([]byte, error) {
			return nil, errors.New("Fatal: unable to open config file: stat /repo/config: repository does not exist")
		}
		if _, err := NewManager(sys).PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodRestic,
			TargetDir:     repoDir,
			PasswordFile:  passwordFile,
			RetentionDays: 14,
			Store:         store,
			Now:           func() time.Time { return now },
		}); err == nil {
			t.Fatal("expected error when repository itself does not exist")
		}
		rem, err := store.ListBackupSnapshots(ctx, "alice")
		if err != nil || len(rem) != 1 {
			t.Fatalf("SQLite row must be preserved when repository is missing, got %+v err=%v", rem, err)
		}
	})

	t.Run("borg prune succeeds idempotently when expired archive is already missing remotely", func(t *testing.T) {
		root := t.TempDir()
		repoDir := filepath.Join(root, "backups", "borg-idemp")
		if err := os.MkdirAll(repoDir, 0o700); err != nil {
			t.Fatalf("mkdir repoDir: %v", err)
		}
		passwordFile := writeTestPasswordFile(t, root, "synthetic-idemp-borg")
		store := openTestBackupStore(t, root, now)
		if err := store.RecordBackupSnapshot(ctx, db.BackupSnapshot{
			SnapshotID: "sbx:alice:already-gone",
			SandboxID:  "alice",
			Method:     BackupMethodBorg,
			CreatedAt:  now.Add(-30 * 24 * time.Hour),
			SizeBytes:  64,
			Checksum:   "sha256:00000000000000000000000000000000000000000000000000000000000000cc",
			Status:     BackupStatusVerified,
		}); err != nil {
			t.Fatalf("RecordBackupSnapshot: %v", err)
		}

		sys := newFakeBackupSystemOps()
		sys.envHandler = func(_ context.Context, _ []string, _ string, _ []string) ([]byte, error) {
			return nil, errors.New("Archive sbx:alice:already-gone does not exist.")
		}
		res, err := NewManager(sys).PruneSnapshots(ctx, PruneSnapshotsRequest{
			SandboxID:     "alice",
			Method:        BackupMethodBorg,
			TargetDir:     repoDir,
			PasswordFile:  passwordFile,
			RetentionDays: 14,
			Store:         store,
			Now:           func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("idempotent borg prune failed: %v", err)
		}
		if !slices.Equal(res.Pruned, []string{"sbx:alice:already-gone"}) {
			t.Fatalf("Pruned = %v, want [sbx:alice:already-gone]", res.Pruned)
		}
		rem, err := store.ListBackupSnapshots(ctx, "alice")
		if err != nil || len(rem) != 0 {
			t.Fatalf("expected 0 SQLite rows remaining, got %+v err=%v", rem, err)
		}
	})
}

func TestBackupControlPlaneVacuumIntoAndOwnersMirror(t *testing.T) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC)

	root := t.TempDir()
	isolatedTmp := filepath.Join(root, "forbidden-tmp-cp")
	if err := os.MkdirAll(isolatedTmp, 0o700); err != nil {
		t.Fatalf("mkdir isolatedTmp: %v", err)
	}
	t.Setenv("TMPDIR", isolatedTmp)

	store := openTestBackupStore(t, root, baseTime)
	ownersPath := filepath.Join(root, "provisioner", "owners.json")
	if err := db.WriteOwnersMirror(ownersPath, map[string]string{
		"alice": testAlicePrincipal,
	}); err != nil {
		t.Fatalf("WriteOwnersMirror: %v", err)
	}
	targetDir := filepath.Join(root, "backups", "control-plane-local")

	mgr := NewManager(newFakeBackupSystemOps())
	res, err := mgr.BackupControlPlane(ctx, ControlPlaneBackupRequest{
		Store:      store,
		OwnersPath: ownersPath,
		TargetDir:  targetDir,
		SnapshotID: "cp-drill-01",
		Now:        func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatalf("BackupControlPlane local failed: %v", err)
	}
	if res.Method != BackupMethodLocal || res.SnapshotID != "cp-drill-01" || !res.OwnersIncluded {
		t.Fatalf("unexpected ControlPlaneBackupResult: %+v", res)
	}
	if !isValidSHA256Checksum(res.DBChecksum) || !isValidSHA256Checksum(res.OwnersChecksum) || !isValidSHA256Checksum(res.Checksum) {
		t.Fatalf("invalid checksums in ControlPlaneBackupResult: %+v", res)
	}

	// Zero bytes staged in TMPDIR.
	if tmpEntries, err := os.ReadDir(isolatedTmp); err != nil || len(tmpEntries) != 0 {
		t.Fatalf("BackupControlPlane staged files in TMPDIR: %v err=%v", tmpEntries, err)
	}

	// Verify backed up control.db is 0600, passes SQLite integrity_check, and contains alice's bench.
	dbInfo, err := os.Lstat(res.DBBackupPath)
	if err != nil || dbInfo.Mode().Perm() != 0o600 {
		t.Fatalf("backed up control.db mode = %v err=%v, want 0600", dbInfo, err)
	}
	backedDB, err := sql.Open("sqlite", res.DBBackupPath)
	if err != nil {
		t.Fatalf("open backed up control.db: %v", err)
	}
	defer func() { _ = backedDB.Close() }()
	var integrity string
	if err := backedDB.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("backed up control.db integrity_check = %q err=%v, want ok", integrity, err)
	}
	var benchCount int
	if err := backedDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM benches WHERE sandbox_id = 'alice'`).Scan(&benchCount); err != nil || benchCount != 1 {
		t.Fatalf("backed up control.db alice bench count = %d err=%v, want 1", benchCount, err)
	}

	// Verify owners.json backup is 0600 and matches live mirror.
	ownersInfo, err := os.Lstat(res.OwnersBackupPath)
	if err != nil || ownersInfo.Mode().Perm() != 0o600 {
		t.Fatalf("backed up owners.json mode = %v err=%v, want 0600", ownersInfo, err)
	}
	backedMirror, err := db.ReadOwnersMirror(res.OwnersBackupPath)
	if err != nil || backedMirror.Owners["alice"] != testAlicePrincipal {
		t.Fatalf("backed up owners.json = %+v err=%v", backedMirror, err)
	}

	// DBPath-only backup (Store == nil) with absent owners.json succeeds with OwnersIncluded == false.
	resPathOnly, err := mgr.BackupControlPlane(ctx, ControlPlaneBackupRequest{
		DBPath:     filepath.Join(root, "state", "control.db"),
		OwnersPath: filepath.Join(root, "provisioner", "absent-owners.json"),
		TargetDir:  targetDir,
		SnapshotID: "cp-drill-02",
		Now:        func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatalf("BackupControlPlane DBPath-only failed: %v", err)
	}
	if resPathOnly.OwnersIncluded || resPathOnly.DBSizeBytes <= 0 {
		t.Fatalf("unexpected DBPath-only result: %+v", resPathOnly)
	}

	// Restic control-plane backup passes --retry-lock and control-plane tag, with zero TMPDIR usage.
	resticRepo := filepath.Join(root, "backups", "cp-restic")
	passwordFile := writeTestPasswordFile(t, root, "synthetic-cp-restic")
	sysRestic := newFakeBackupSystemOps()
	var sawControlPlaneFiles bool
	sysRestic.envHandler = func(_ context.Context, _ []string, name string, args []string) ([]byte, error) {
		if name != "restic" || !slices.Contains(args, "--retry-lock") {
			return nil, fmt.Errorf("unexpected restic cmd: %s %v", name, args)
		}
		if slices.Contains(args, "init") {
			return nil, os.WriteFile(filepath.Join(resticRepo, "config"), []byte(`{}`), 0o600)
		}
		if slices.Contains(args, "backup") {
			staged := args[len(args)-1]
			if strings.HasPrefix(staged, isolatedTmp) {
				return nil, fmt.Errorf("control-plane staging dir %q illegally inside TMPDIR", staged)
			}
			_, errDB := os.Lstat(filepath.Join(staged, "control.db"))
			_, errOwners := os.Lstat(filepath.Join(staged, "owners.json"))
			if errDB == nil && errOwners == nil && slices.Contains(args, "control-plane") {
				sawControlPlaneFiles = true
			}
			return []byte(`{"message_type":"summary","snapshot_id":"cp-restic-snap-1"}` + "\n"), nil
		}
		return nil, fmt.Errorf("unexpected restic args: %v", args)
	}
	cpResticRes, err := NewManager(sysRestic).BackupControlPlane(ctx, ControlPlaneBackupRequest{
		Store:        store,
		OwnersPath:   ownersPath,
		TargetDir:    resticRepo,
		Method:       BackupMethodRestic,
		PasswordFile: passwordFile,
		Now:          func() time.Time { return baseTime },
	})
	if err != nil {
		t.Fatalf("BackupControlPlane restic failed: %v", err)
	}
	if !sawControlPlaneFiles || cpResticRes.SnapshotID != "cp-restic-snap-1" {
		t.Fatalf("unexpected restic control-plane result: %+v sawFiles=%v", cpResticRes, sawControlPlaneFiles)
	}

	// Corrupt owners.json fails closed.
	corruptOwners := filepath.Join(root, "provisioner", "corrupt-owners.json")
	if err := os.WriteFile(corruptOwners, []byte(`{"schema":"bad/v0","owners":{}`), 0o600); err != nil {
		t.Fatalf("write corrupt owners.json: %v", err)
	}
	if _, err := mgr.BackupControlPlane(ctx, ControlPlaneBackupRequest{
		Store:      store,
		OwnersPath: corruptOwners,
		TargetDir:  targetDir,
		SnapshotID: "cp-drill-corrupt",
	}); err == nil {
		t.Fatal("expected corrupt owners.json to fail closed")
	}
}

func TestSystemdBackupTimerStaticValidation(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	timerPath := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "deploy", "systemd", "anvil-bench-backup.timer"))

	info, err := os.Lstat(timerPath)
	if err != nil {
		t.Fatalf("stat %s: %v", timerPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		t.Fatalf("%s must be a regular non-symlink file (mode=%v)", timerPath, info.Mode())
	}

	rawBytes, err := os.ReadFile(timerPath)
	if err != nil {
		t.Fatalf("read %s: %v", timerPath, err)
	}
	raw := string(rawBytes)

	// Parse INI sections and key=value entries strictly.
	sections := make(map[string]map[string]string)
	var currentSection string
	for idx, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			currentSection = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			if _, exists := sections[currentSection]; !exists {
				sections[currentSection] = make(map[string]string)
			}
			continue
		}
		if currentSection == "" {
			t.Fatalf("line %d: directive outside any section: %q", idx+1, trimmed)
		}
		k, v, hasEq := strings.Cut(trimmed, "=")
		if !hasEq || strings.TrimSpace(k) == "" {
			t.Fatalf("line %d: malformed directive %q", idx+1, trimmed)
		}
		sections[currentSection][strings.TrimSpace(k)] = strings.TrimSpace(v)
	}

	for _, sec := range []string{"Unit", "Timer", "Install"} {
		if _, ok := sections[sec]; !ok {
			t.Fatalf("anvil-bench-backup.timer missing [%s] section", sec)
		}
	}

	if desc := sections["Unit"]["Description"]; desc == "" {
		t.Fatal("[Unit] missing Description")
	}
	if got := sections["Timer"]["OnCalendar"]; got != "daily" {
		t.Fatalf("[Timer] OnCalendar = %q, want %q", got, "daily")
	}
	if got := sections["Timer"]["Persistent"]; got != "true" {
		t.Fatalf("[Timer] Persistent = %q, want %q", got, "true")
	}
	if got := sections["Timer"]["RandomizedDelaySec"]; got == "" {
		t.Fatal("[Timer] RandomizedDelaySec must be non-empty")
	}
	if got := sections["Timer"]["Unit"]; got != "anvil-bench-backup.service" {
		t.Fatalf("[Timer] Unit = %q, want %q", got, "anvil-bench-backup.service")
	}
	if got := sections["Install"]["WantedBy"]; got != "timers.target" {
		t.Fatalf("[Install] WantedBy = %q, want %q", got, "timers.target")
	}
	if !strings.Contains(raw, "anvil-bench backup") || !strings.Contains(raw, "--output") {
		t.Fatal("anvil-bench-backup.timer should document companion anvil-bench-backup.service invoking anvil-bench backup with --config and --output")
	}

	// Strict public-safe hygiene checks.
	disallowedPatterns := []struct {
		name string
		re   *regexp.Regexp
	}{
		{name: "localhost URL", re: regexp.MustCompile(`(?i)\b(?:https?|wss?)://localhost(?::\d+)?(?:/|\b)`)},
		{name: "email address", re: regexp.MustCompile(`\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b`)},
		{name: "personal home path", re: regexp.MustCompile(`(?:/home/|/Users/)[a-zA-Z0-9._-]+`)},
		{name: "secret material", re: regexp.MustCompile(`(?i)(?:BEGIN [A-Z ]*PRIVATE KEY|\bacai1\.|\bari1\.|\bhrt1\.|gateway\.env)`)},
		{name: "non-synthetic tailnet host", re: regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+ts\.net\b`)},
	}
	for _, pat := range disallowedPatterns {
		if match := pat.re.FindString(raw); match != "" {
			t.Fatalf("anvil-bench-backup.timer failed public-safe hygiene (%s): matched %q", pat.name, match)
		}
	}
}
