package storage

import (
	"archive/tar"
	"context"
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

func writeTarFromTree(t *testing.T, srcRoot, tarPath string) {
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

	err = filepath.WalkDir(srcRoot, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil || rel == "." {
			return err
		}
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{
				Name:     filepath.ToSlash(rel) + "/",
				Mode:     0o700,
				Typeflag: tar.TypeDir,
			})
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     filepath.ToSlash(rel),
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
			copyTreeForTest(t, mountTarget, filepath.Join(snapshotStore, "restic-snap-0001"))
			return []byte(`{"message_type":"summary","snapshot_id":"restic-snap-0001"}` + "\n"), nil
		case slices.Contains(args, "restore"):
			targetIdx := slices.Index(args, "--target")
			if targetIdx < 0 || targetIdx+1 >= len(args) {
				return nil, fmt.Errorf("missing --target in restore args: %v", args)
			}
			targetDir := args[targetIdx+1]
			// Simulate real restic preserving mountTarget path under --target.
			restoredMount := filepath.Join(targetDir, strings.TrimPrefix(mountTarget, "/"))
			copyTreeForTest(t, filepath.Join(snapshotStore, "restic-snap-0001"), restoredMount)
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

	// Verify restic init + backup were called and zero password appeared in any argv.
	cmds := sys.envCommands()
	if len(cmds) != 2 {
		t.Fatalf("restic commands count = %d, want 2 (init + backup): %+v", len(cmds), cmds)
	}
	if !slices.Contains(cmds[0].Args, "init") || !slices.Contains(cmds[1].Args, "backup") {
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

	// Verify restored content exists at RestoreTarget.
	restoredFile := filepath.Join(restoreTarget, strings.TrimPrefix(mountTarget, "/"), "workspace", "hello.txt")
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
	if _, err := mgr.BackupVolume(ctx, BackupRequest{
		SandboxID:    "alice",
		MountTarget:  mountTarget,
		TargetDir:    repoDir,
		PasswordFile: passwordFile,
		SnapshotID:   "restic-snap-0002",
		Store:        store,
		Now:          func() time.Time { return baseTime.Add(5 * time.Minute) },
	}); err != nil {
		t.Fatalf("second restic backup failed: %v", err)
	}
	cmds = sys.envCommands()
	if len(cmds) != 1 || !slices.Contains(cmds[0].Args, "backup") {
		t.Fatalf("second backup should only run restic backup, got %+v", cmds)
	}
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
	sys.mounted[mountTarget] = MountInfo{
		Mounted: true,
		FSType:  "ext4",
		Source:  "/dev/loop0",
		Options: "rw,nosuid,nodev,relatime",
	}
	sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
		switch name {
		case "fsfreeze":
			return nil, nil
		case "cp":
			// cp --reflink=always <src> <dst> OR cp --reflink=auto <src> <dst>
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

	// Verify exact ordering: fsfreeze -f -> cp --reflink=always -> fsfreeze -u.
	if len(sys.cmds) != 3 {
		t.Fatalf("commands count = %d, want 3: %+v", len(sys.cmds), sys.cmds)
	}
	if sys.cmds[0].Name != "fsfreeze" || !slices.Equal(sys.cmds[0].Args, []string{"-f", mountTarget}) {
		t.Fatalf("cmd[0] = %+v, want fsfreeze -f %s", sys.cmds[0], mountTarget)
	}
	if sys.cmds[1].Name != "cp" || len(sys.cmds[1].Args) != 3 || sys.cmds[1].Args[0] != "--reflink=always" || sys.cmds[1].Args[1] != imagePath {
		t.Fatalf("cmd[1] = %+v, want cp --reflink=always %s <tmp>", sys.cmds[1], imagePath)
	}
	if sys.cmds[2].Name != "fsfreeze" || !slices.Equal(sys.cmds[2].Args, []string{"-u", mountTarget}) {
		t.Fatalf("cmd[2] = %+v, want fsfreeze -u %s", sys.cmds[2], mountTarget)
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
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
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

		// MUST have executed fsfreeze -f -> cp -> fsfreeze -u!
		if len(sys.cmds) != 3 {
			t.Fatalf("commands = %+v, want 3 (fsfreeze -f, cp, fsfreeze -u)", sys.cmds)
		}
		if sys.cmds[2].Name != "fsfreeze" || !slices.Equal(sys.cmds[2].Args, []string{"-u", mountTarget}) || sys.cmds[2].CtxCanceled {
			t.Fatalf("unfreeze command = %+v, want non-canceled fsfreeze -u %s", sys.cmds[2], mountTarget)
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
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(cmdCtx context.Context, name string, args []string) ([]byte, error) {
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

		if len(sys.cmds) != 3 {
			t.Fatalf("commands = %+v, want 3 (fsfreeze -f, cp [canceled], fsfreeze -u [uncanceled])", sys.cmds)
		}
		if !sys.cmds[1].CtxCanceled {
			t.Fatalf("expected cp command to observe canceled context")
		}
		if sys.cmds[2].Name != "fsfreeze" || !slices.Equal(sys.cmds[2].Args, []string{"-u", mountTarget}) {
			t.Fatalf("cmd[2] = %+v, want fsfreeze -u %s", sys.cmds[2], mountTarget)
		}
		if sys.cmds[2].CtxCanceled {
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
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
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
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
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
		if len(sys.cmds) != 1 {
			t.Fatalf("commands = %+v, want strictly [fsfreeze -f]", sys.cmds)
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
		sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			switch name {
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
			writeTarFromTree(t, mountTarget, tarPath)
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
		SnapshotID:   "snap-alice-borg-01",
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
			// Write corrupted data into restored tree!
			restoredMount := filepath.Join(targetDir, strings.TrimPrefix(mountTarget, "/"))
			copyTreeForTest(t, mountTarget, restoredMount)
			if err := os.WriteFile(filepath.Join(restoredMount, "workspace", "hello.txt"), []byte("CORRUPTED BYTES\n"), 0o600); err != nil {
				return nil, err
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

	t.Run("restic retention pruning invokes restic forget --prune and removes expired SQLite rows", func(t *testing.T) {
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
		if len(cmds) != 1 || !slices.Contains(cmds[0].Args, "forget") || !slices.Contains(cmds[0].Args, "--keep-within") || !slices.Contains(cmds[0].Args, "14d") || !slices.Contains(cmds[0].Args, "--prune") {
			t.Fatalf("unexpected restic forget args: %+v", cmds)
		}

		remaining, err := store.ListBackupSnapshots(ctx, "alice")
		if err != nil {
			t.Fatalf("ListBackupSnapshots: %v", err)
		}
		if len(remaining) != 2 {
			t.Fatalf("remaining rows = %d, want 2 (fresh restic + untouched xfs-reflink): %+v", len(remaining), remaining)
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
