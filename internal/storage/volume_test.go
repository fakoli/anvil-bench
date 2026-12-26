package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/fakoli/anvil-bench/internal/db"
)

const (
	testAlicePrincipal = "human:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testBobPrincipal   = "human:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testUUIDAlice      = "11111111-2222-4333-8444-555555555555"
	testUUIDBob        = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
)

type recordedCmd struct {
	Name        string
	Args        []string
	CtxCanceled bool
}

type fakeSystemOps struct {
	mu sync.Mutex

	freeBytes   int64
	freeErr     error
	freeChecked []string

	cmds           []recordedCmd
	cmdHandler     func(ctx context.Context, name string, args []string) ([]byte, error)
	blkidType      string
	blkidUUID      string
	blkidByPath    map[string]string // target path or /dev/loopN -> raw blkid output override
	dumpe2fsInodes int64
	dumpe2fsBytes  int64
	dumpe2fsByPath map[string]string // target path -> raw dumpe2fs -h output override
	loopBackFile   map[string]string // /dev/loopN -> backing image path
	nextLoopIndex  int

	mounted       map[string]MountInfo // mountTarget -> MountInfo
	isMountedErr  map[string]error
	unitStates    map[string]string // unitName -> ActiveState
	unitStateErr  map[string]error
	removeErr     map[string]error
	removedPaths  []string
	daemonReloads int
	daemonErr     error
}

func newFakeSystemOps() *fakeSystemOps {
	return &fakeSystemOps{
		freeBytes:      DefaultMinHostFreeBytes + (10 << 30), // 34 GiB free
		blkidType:      "ext4",
		blkidUUID:      testUUIDAlice,
		blkidByPath:    make(map[string]string),
		dumpe2fsInodes: DefaultVolumeInodeLimit,
		dumpe2fsBytes:  DefaultVolumeSizeBytes,
		dumpe2fsByPath: make(map[string]string),
		loopBackFile:   make(map[string]string),
		mounted:        make(map[string]MountInfo),
		isMountedErr:   make(map[string]error),
		unitStates:     make(map[string]string),
		unitStateErr:   make(map[string]error),
		removeErr:      make(map[string]error),
	}
}

func formatFakeDumpe2fs(inodes, totalBytes int64) string {
	const (
		blockSize      int64 = 4096
		blocksPerGroup int64 = 32768
		inodeSize      int64 = 256
	)
	blocks := totalBytes / blockSize
	return fmt.Sprintf(
		"Inode count:              %d\nBlock count:              %d\nBlock size:               %d\nBlocks per group:         %d\nInode size:               %d\n",
		inodes,
		blocks,
		blockSize,
		blocksPerGroup,
		inodeSize,
	)
}

func (f *fakeSystemOps) FreeBytes(ctx context.Context, path string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.freeChecked = append(f.freeChecked, path)
	if f.freeErr != nil {
		return 0, f.freeErr
	}
	return f.freeBytes, nil
}

func (f *fakeSystemOps) RunCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := append([]string(nil), args...)
	f.cmds = append(f.cmds, recordedCmd{Name: name, Args: cp, CtxCanceled: ctx.Err() != nil})

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if f.cmdHandler != nil {
		return f.cmdHandler(ctx, name, cp)
	}

	switch name {
	case "truncate":
		// truncate -s <size> <path>
		if len(cp) == 3 && cp[0] == "-s" {
			size, err := strconv.ParseInt(cp[1], 10, 64)
			if err != nil {
				return nil, err
			}
			if err := os.Truncate(cp[2], size); err != nil {
				return nil, err
			}
		}
		return nil, nil
	case "mkfs.ext4":
		return nil, nil
	case "blkid":
		target := cp[len(cp)-1]
		if raw, ok := f.blkidByPath[target]; ok {
			return []byte(raw), nil
		}
		return []byte(fmt.Sprintf("TYPE=%s\nUUID=%s\n", f.blkidType, f.blkidUUID)), nil
	case "dumpe2fs":
		target := cp[len(cp)-1]
		if raw, ok := f.dumpe2fsByPath[target]; ok {
			return []byte(raw), nil
		}
		return []byte(formatFakeDumpe2fs(f.dumpe2fsInodes, f.dumpe2fsBytes)), nil
	case "losetup":
		// losetup -n -O BACK-FILE <loopDev>
		dev := cp[len(cp)-1]
		back, ok := f.loopBackFile[dev]
		if !ok {
			return nil, fmt.Errorf("losetup: %s not found", dev)
		}
		return []byte(back + "\n"), nil
	case "mount":
		// mount -t ext4 -o <opts> <image> <target>
		if len(cp) >= 6 {
			fsType := cp[1]
			opts := cp[3]
			image := cp[4]
			target := cp[5]
			loopDev := fmt.Sprintf("/dev/loop%d", f.nextLoopIndex)
			f.nextLoopIndex++
			f.loopBackFile[loopDev] = image
			f.blkidByPath[loopDev] = fmt.Sprintf("TYPE=%s\nUUID=%s\n", f.blkidType, f.blkidUUID)

			// Strip userspace "loop" flag to mirror /proc/self/mountinfo kernel options.
			var active []string
			active = append(active, "rw")
			for _, tok := range strings.Split(opts, ",") {
				if tok != "loop" {
					active = append(active, tok)
				}
			}
			active = append(active, "relatime")
			f.mounted[target] = MountInfo{
				Mounted: true,
				FSType:  fsType,
				Source:  loopDev,
				Options: strings.Join(active, ","),
			}
		}
		return nil, nil
	case "umount":
		if len(cp) >= 1 {
			delete(f.mounted, cp[0])
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected command %q %v", name, cp)
	}
}

func (f *fakeSystemOps) IsMounted(ctx context.Context, mountTarget string) (MountInfo, error) {
	if err := ctx.Err(); err != nil {
		return MountInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.isMountedErr[mountTarget]; ok {
		return MountInfo{}, err
	}
	info, ok := f.mounted[mountTarget]
	if !ok {
		return MountInfo{}, nil
	}
	return info, nil
}

func (f *fakeSystemOps) UnitActiveState(ctx context.Context, unitName string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.unitStateErr[unitName]; ok {
		return "", err
	}
	if state, ok := f.unitStates[unitName]; ok {
		return state, nil
	}
	return "inactive", nil
}

func (f *fakeSystemOps) RemoveUnitFile(ctx context.Context, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.removeErr[filepath.Base(path)]; ok {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	f.removedPaths = append(f.removedPaths, path)
	return nil
}

func (f *fakeSystemOps) DaemonReload(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.daemonErr != nil {
		return f.daemonErr
	}
	f.daemonReloads++
	return nil
}

func (f *fakeSystemOps) commandNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.cmds))
	for i, c := range f.cmds {
		out[i] = c.Name
	}
	return out
}

func TestConstantsMatchContract(t *testing.T) {
	if DefaultVolumeSizeBytes != 17179869184 {
		t.Fatalf("DefaultVolumeSizeBytes = %d, want 17179869184 (16 GiB)", DefaultVolumeSizeBytes)
	}
	if DefaultVolumeSizeBytes != db.DefaultVolumeSizeBytes {
		t.Fatalf("DefaultVolumeSizeBytes mismatch with db: %d != %d", DefaultVolumeSizeBytes, db.DefaultVolumeSizeBytes)
	}
	if DefaultVolumeInodeLimit != 524288 {
		t.Fatalf("DefaultVolumeInodeLimit = %d, want 524288", DefaultVolumeInodeLimit)
	}
	if DefaultVolumeInodeLimit != db.DefaultVolumeInodeLimit {
		t.Fatalf("DefaultVolumeInodeLimit mismatch with db: %d != %d", DefaultVolumeInodeLimit, db.DefaultVolumeInodeLimit)
	}
	if DefaultMinHostFreeBytes != 25769803776 {
		t.Fatalf("DefaultMinHostFreeBytes = %d, want 25769803776 (24 GiB)", DefaultMinHostFreeBytes)
	}
	if RequiredMountOptions != "loop,nosuid,nodev" {
		t.Fatalf("RequiredMountOptions = %q, want %q", RequiredMountOptions, "loop,nosuid,nodev")
	}
}

func TestEnsureVolumeCreateAndIdempotentReconcile(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "provisioner", "owners.json")
	unitsDir := filepath.Join(root, "systemd")

	sys := newFakeSystemOps()
	mgr := NewManager(sys)

	req := VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
		UnitsDir:       unitsDir,
	}

	receipt, err := mgr.EnsureVolume(ctx, req)
	if err != nil {
		t.Fatalf("EnsureVolume create failed: %v", err)
	}

	if !receipt.Created || !receipt.Mounted {
		t.Fatalf("receipt Created=%v Mounted=%v, want true/true", receipt.Created, receipt.Mounted)
	}
	if receipt.SizeBytes != DefaultVolumeSizeBytes {
		t.Fatalf("SizeBytes = %d, want %d", receipt.SizeBytes, DefaultVolumeSizeBytes)
	}
	if receipt.InodeLimit != DefaultVolumeInodeLimit {
		t.Fatalf("InodeLimit = %d, want %d", receipt.InodeLimit, DefaultVolumeInodeLimit)
	}
	if receipt.MountOptions != RequiredMountOptions {
		t.Fatalf("MountOptions = %q, want %q", receipt.MountOptions, RequiredMountOptions)
	}
	if receipt.FSUUID != testUUIDAlice {
		t.Fatalf("FSUUID = %q, want %q", receipt.FSUUID, testUUIDAlice)
	}
	if receipt.OwnerPrincipal != testAlicePrincipal || receipt.SandboxID != "alice" {
		t.Fatalf("unexpected receipt identity: %+v", receipt)
	}
	if receipt.VolumeName != "bench-alice" {
		t.Fatalf("VolumeName = %q, want %q", receipt.VolumeName, "bench-alice")
	}

	dbRec := receipt.DBReceipt()
	if dbRec.SandboxID != "alice" || dbRec.FSUUID != testUUIDAlice || dbRec.SizeBytes != DefaultVolumeSizeBytes || dbRec.InodeLimit != DefaultVolumeInodeLimit {
		t.Fatalf("unexpected DBReceipt: %+v", dbRec)
	}

	// Verify exact safe argv invocations: truncate -> mkfs.ext4 -> blkid -> dumpe2fs -> mount.
	wantCmds := []string{"truncate", "mkfs.ext4", "blkid", "dumpe2fs", "mount"}
	if got := sys.commandNames(); !slices.Equal(got, wantCmds) {
		t.Fatalf("commands = %v, want %v", got, wantCmds)
	}

	truncArgs := sys.cmds[0].Args
	if len(truncArgs) != 3 || truncArgs[0] != "-s" || truncArgs[1] != "17179869184" {
		t.Fatalf("unexpected truncate args: %v", truncArgs)
	}

	mkfsArgs := sys.cmds[1].Args
	if len(mkfsArgs) != 6 || mkfsArgs[0] != "-F" || mkfsArgs[1] != "-N" || mkfsArgs[2] != "524288" || mkfsArgs[3] != "-L" || mkfsArgs[4] != "bench-alice" {
		t.Fatalf("unexpected mkfs.ext4 args: %v", mkfsArgs)
	}

	mountArgs := sys.cmds[4].Args
	if len(mountArgs) != 6 || mountArgs[0] != "-t" || mountArgs[1] != "ext4" || mountArgs[2] != "-o" || mountArgs[3] != "loop,nosuid,nodev" {
		t.Fatalf("unexpected mount args: %v", mountArgs)
	}

	// Verify owners.json written atomically with 0600 permissions.
	info, err := os.Lstat(ownersPath)
	if err != nil {
		t.Fatalf("lstat owners.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("owners.json mode = %#o, want 0600", perm)
	}
	mirror, err := db.ReadOwnersMirror(ownersPath)
	if err != nil {
		t.Fatalf("ReadOwnersMirror: %v", err)
	}
	if mirror.Owners["alice"] != testAlicePrincipal {
		t.Fatalf("owners.json alice = %q, want %q", mirror.Owners["alice"], testAlicePrincipal)
	}

	// Verify .mount unit content.
	expectedUnit, err := MountUnitName(receipt.MountTarget)
	if err != nil {
		t.Fatalf("MountUnitName: %v", err)
	}
	if receipt.UnitName != expectedUnit {
		t.Fatalf("receipt.UnitName = %q, want %q", receipt.UnitName, expectedUnit)
	}
	unitBytes, err := os.ReadFile(filepath.Join(unitsDir, expectedUnit))
	if err != nil {
		t.Fatalf("read mount unit: %v", err)
	}
	unitText := string(unitBytes)
	for _, needle := range []string{
		"X-Anvil-Bench-Managed=true",
		"X-Anvil-Bench-Sandbox-ID=alice",
		"What=" + receipt.ImagePath,
		"Where=" + receipt.MountTarget,
		"Type=ext4",
		"Options=loop,nosuid,nodev",
	} {
		if !strings.Contains(unitText, needle) {
			t.Fatalf("mount unit missing %q:\n%s", needle, unitText)
		}
	}
	if sys.daemonReloads != 1 {
		t.Fatalf("daemonReloads = %d, want 1", sys.daemonReloads)
	}

	// Second EnsureVolume call for same owner must be idempotent (no truncate/mkfs.ext4/mount/daemon-reload),
	// while verifying image geometry and existing mount loop identity.
	sys.cmds = nil
	reconciled, err := mgr.EnsureVolume(ctx, req)
	if err != nil {
		t.Fatalf("EnsureVolume reconcile failed: %v", err)
	}
	if reconciled.Created {
		t.Fatalf("reconciled.Created = true, want false")
	}
	if !reconciled.Mounted || reconciled.FSUUID != testUUIDAlice {
		t.Fatalf("unexpected reconciled receipt: %+v", reconciled)
	}
	if got := sys.commandNames(); !slices.Equal(got, []string{"blkid", "dumpe2fs", "losetup", "blkid"}) {
		t.Fatalf("reconcile commands = %v, want [blkid dumpe2fs losetup blkid]", got)
	}
	if sys.daemonReloads != 1 {
		t.Fatalf("reconcile triggered unexpected daemon-reload: %d", sys.daemonReloads)
	}

	// If unmounted later, reconcile remounts with nosuid,nodev without reformatting.
	delete(sys.mounted, receipt.MountTarget)
	sys.cmds = nil
	remounted, err := mgr.EnsureVolume(ctx, req)
	if err != nil {
		t.Fatalf("EnsureVolume remount failed: %v", err)
	}
	if remounted.Created || !remounted.Mounted {
		t.Fatalf("unexpected remount receipt: %+v", remounted)
	}
	if got := sys.commandNames(); !slices.Equal(got, []string{"blkid", "dumpe2fs", "mount"}) {
		t.Fatalf("remount commands = %v, want [blkid dumpe2fs mount]", got)
	}
}

func TestEnsureVolumePreservesOtherOwnersInMirror(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "provisioner", "owners.json")

	sys := newFakeSystemOps()
	mgr := NewManager(sys)

	if _, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
	}); err != nil {
		t.Fatalf("EnsureVolume alice: %v", err)
	}

	sys.blkidUUID = testUUIDBob
	if _, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "bob",
		OwnerPrincipal: testBobPrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
	}); err != nil {
		t.Fatalf("EnsureVolume bob: %v", err)
	}

	mirror, err := db.ReadOwnersMirror(ownersPath)
	if err != nil {
		t.Fatalf("ReadOwnersMirror: %v", err)
	}
	if len(mirror.Owners) != 2 || mirror.Owners["alice"] != testAlicePrincipal || mirror.Owners["bob"] != testBobPrincipal {
		t.Fatalf("owners mirror = %+v, want alice and bob preserved", mirror.Owners)
	}
}

func TestEnsureVolumeOwnershipConflictAndPathBindingFailClosed(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "provisioner", "owners.json")

	sys := newFakeSystemOps()
	mgr := NewManager(sys)

	// Alice establishes custody of sandbox "alice".
	aliceRec, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
	})
	if err != nil {
		t.Fatalf("EnsureVolume alice: %v", err)
	}
	if err := os.WriteFile(aliceRec.ImagePath, []byte("alice-sentinel-image"), 0o600); err != nil {
		t.Fatalf("write sentinel image: %v", err)
	}

	// Bob tries to claim sandbox "alice" -> MUST fail closed without running any commands or mutating files.
	sys.cmds = nil
	_, err = mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testBobPrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
	})
	if !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("EnsureVolume bob conflict err = %v, want ErrOwnershipConflict", err)
	}
	if len(sys.cmds) != 0 {
		t.Fatalf("ownership conflict executed commands: %v", sys.cmds)
	}

	gotImg, err := os.ReadFile(aliceRec.ImagePath)
	if err != nil || string(gotImg) != "alice-sentinel-image" {
		t.Fatalf("alice image mutated on conflict: content=%q err=%v", string(gotImg), err)
	}
	mirror, err := db.ReadOwnersMirror(ownersPath)
	if err != nil || mirror.Owners["alice"] != testAlicePrincipal {
		t.Fatalf("owners.json mutated on conflict: %+v err=%v", mirror, err)
	}

	// F-005 regression: Alice (valid owner of "alice") cannot pass Bob's ImagePath or MountTarget,
	// nor paths escaping DataRoot.
	outsideRoot := t.TempDir()
	bindingCases := []struct {
		name   string
		mutate func(*VolumeRequest)
	}{
		{
			name: "foreign sandbox image path",
			mutate: func(r *VolumeRequest) {
				r.ImagePath = filepath.Join(dataRoot, "anvil-bench", "volumes", "bob.ext4")
			},
		},
		{
			name: "image path outside data_root",
			mutate: func(r *VolumeRequest) {
				r.ImagePath = filepath.Join(outsideRoot, "alice.ext4")
			},
		},
		{
			name: "foreign sandbox mount target",
			mutate: func(r *VolumeRequest) {
				r.MountTarget = filepath.Join(dataRoot, "anvil-bench", "mounts", "bob")
			},
		},
		{
			name: "mount target outside data_root",
			mutate: func(r *VolumeRequest) {
				r.MountTarget = filepath.Join(outsideRoot, "alice")
			},
		},
	}

	for _, tc := range bindingCases {
		t.Run(tc.name, func(t *testing.T) {
			sys.cmds = nil
			req := VolumeRequest{
				SandboxID:      "alice",
				OwnerPrincipal: testAlicePrincipal,
				DataRoot:       dataRoot,
				OwnersPath:     ownersPath,
			}
			tc.mutate(&req)
			_, err := mgr.EnsureVolume(ctx, req)
			if !errors.Is(err, ErrOwnershipConflict) {
				t.Fatalf("%s: err = %v, want ErrOwnershipConflict", tc.name, err)
			}
			if len(sys.cmds) != 0 {
				t.Fatalf("%s executed commands: %v", tc.name, sys.cmds)
			}
		})
	}
}

func TestEnsureVolumeOrphanImageWithoutCustodyFailsClosed(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "provisioner", "owners.json")
	imgPath := filepath.Join(dataRoot, "anvil-bench", "volumes", "orphan.ext4")

	if err := os.MkdirAll(filepath.Dir(imgPath), 0o700); err != nil {
		t.Fatalf("mkdir volumes dir: %v", err)
	}
	if err := os.WriteFile(imgPath, []byte("existing-orphan-data"), 0o600); err != nil {
		t.Fatalf("create orphan image: %v", err)
	}

	sys := newFakeSystemOps()
	mgr := NewManager(sys)

	_, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "orphan",
		OwnerPrincipal: testBobPrincipal,
		DataRoot:       dataRoot,
		ImagePath:      imgPath,
		OwnersPath:     ownersPath,
	})
	if !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("orphan image err = %v, want ErrOwnershipConflict", err)
	}
	if len(sys.cmds) != 0 {
		t.Fatalf("orphan image conflict ran commands: %v", sys.cmds)
	}
	if _, statErr := os.Lstat(ownersPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("owners.json should not be created on orphan conflict, statErr=%v", statErr)
	}
}

func TestEnsureVolumeCorruptOwnersMirrorFailsClosed(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "owners.json")
	if err := os.WriteFile(ownersPath, []byte(`{"schema":"wrong/v0","owners":{}`), 0o600); err != nil {
		t.Fatalf("write corrupt owners.json: %v", err)
	}

	sys := newFakeSystemOps()
	mgr := NewManager(sys)

	_, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
	})
	if err == nil {
		t.Fatal("expected error on corrupt owners.json, got nil")
	}
	if len(sys.cmds) != 0 {
		t.Fatalf("corrupt owners.json ran commands: %v", sys.cmds)
	}
}

func TestEnsureVolumeFreeSpaceFloor(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "provisioner", "owners.json")

	// Below 24 GiB floor by 1 byte -> fail closed with ErrInsufficientSpace.
	sys := newFakeSystemOps()
	sys.freeBytes = DefaultMinHostFreeBytes - 1
	mgr := NewManager(sys)

	_, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
	})
	if !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("low space err = %v, want ErrInsufficientSpace", err)
	}
	if len(sys.cmds) != 0 {
		t.Fatalf("low space check executed commands: %v", sys.cmds)
	}
	if _, statErr := os.Lstat(ownersPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("owners.json must not be written when space is insufficient, statErr=%v", statErr)
	}

	// FreeBytes syscall error -> fail closed.
	sys.freeErr = errors.New("statfs failed")
	_, err = mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
	})
	if err == nil || len(sys.cmds) != 0 {
		t.Fatalf("expected statfs error to fail closed with zero commands, err=%v cmds=%v", err, sys.cmds)
	}

	// Exact 24 GiB boundary -> succeeds.
	sys.freeErr = nil
	sys.freeBytes = DefaultMinHostFreeBytes
	rec, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
	})
	if err != nil {
		t.Fatalf("exact 24 GiB floor should succeed, got %v", err)
	}
	if !rec.Created {
		t.Fatal("expected Created=true at exact floor")
	}
}

func TestEnsureVolumeMountOptionsAndExistingMountIdentityHardening(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "owners.json")

	badRequested := []string{
		"loop,nodev",
		"loop,nosuid",
		"nosuid,nodev",
		"loop,nosuid,nodev,suid",
		"loop,nosuid,nodev,dev",
		"loop,nosuid,nodev;rm -rf /",
		"loop,nosuid,nodev ",
		"loop,,nosuid,nodev",
	}

	for _, opts := range badRequested {
		sys := newFakeSystemOps()
		mgr := NewManager(sys)
		_, err := mgr.EnsureVolume(ctx, VolumeRequest{
			SandboxID:      "alice",
			OwnerPrincipal: testAlicePrincipal,
			DataRoot:       dataRoot,
			OwnersPath:     ownersPath,
			MountOptions:   opts,
		})
		if !errors.Is(err, ErrMountOptionsInvalid) {
			t.Fatalf("MountOptions %q: err = %v, want ErrMountOptionsInvalid", opts, err)
		}
		if len(sys.cmds) != 0 {
			t.Fatalf("MountOptions %q executed commands: %v", opts, sys.cmds)
		}
	}

	// Seed valid volume and mount for alice.
	sys := newFakeSystemOps()
	mgr := NewManager(sys)
	req := VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
	}
	rec, err := mgr.EnsureVolume(ctx, req)
	if err != nil {
		t.Fatalf("seed EnsureVolume: %v", err)
	}
	goodMount := sys.mounted[rec.MountTarget]

	// Existing mount missing nosuid or nodev must fail closed.
	for _, insecureActive := range []string{
		"rw,relatime",
		"rw,nosuid,relatime",
		"rw,nodev,relatime",
		"rw,nosuid,nodev,suid",
		"rw,nosuid,nodev,dev",
	} {
		bad := goodMount
		bad.Options = insecureActive
		sys.mounted[rec.MountTarget] = bad
		_, err := mgr.EnsureVolume(ctx, req)
		if !errors.Is(err, ErrMountOptionsInvalid) {
			t.Fatalf("active mount %q: err = %v, want ErrMountOptionsInvalid", insecureActive, err)
		}
	}

	// F-001 regressions: existing mount with valid nosuid,nodev MUST still verify fstype == ext4
	// and backing loop device identity (BACK-FILE == ImagePath and UUID == fsUUID).
	t.Run("reject non-ext4 fstype (tmpfs) at mount target", func(t *testing.T) {
		sys.mounted[rec.MountTarget] = MountInfo{
			Mounted: true,
			FSType:  "tmpfs",
			Source:  "tmpfs",
			Options: "rw,nosuid,nodev,relatime",
		}
		if _, err := mgr.EnsureVolume(ctx, req); !errors.Is(err, ErrVolumeFormatMismatch) {
			t.Fatalf("tmpfs mount err = %v, want ErrVolumeFormatMismatch", err)
		}
	})

	t.Run("reject non-loop block device at mount target", func(t *testing.T) {
		sys.mounted[rec.MountTarget] = MountInfo{
			Mounted: true,
			FSType:  "ext4",
			Source:  "/dev/sda1",
			Options: "rw,nosuid,nodev,relatime",
		}
		if _, err := mgr.EnsureVolume(ctx, req); !errors.Is(err, ErrVolumeFormatMismatch) {
			t.Fatalf("non-loop mount err = %v, want ErrVolumeFormatMismatch", err)
		}
	})

	t.Run("reject loop device backing a different sandbox image", func(t *testing.T) {
		sys.loopBackFile["/dev/loop9"] = filepath.Join(dataRoot, "anvil-bench", "volumes", "bob.ext4")
		sys.blkidByPath["/dev/loop9"] = "TYPE=ext4\nUUID=" + testUUIDAlice + "\n"
		sys.mounted[rec.MountTarget] = MountInfo{
			Mounted: true,
			FSType:  "ext4",
			Source:  "/dev/loop9",
			Options: "rw,nosuid,nodev,relatime",
		}
		if _, err := mgr.EnsureVolume(ctx, req); !errors.Is(err, ErrVolumeFormatMismatch) {
			t.Fatalf("foreign loop BACK-FILE err = %v, want ErrVolumeFormatMismatch", err)
		}
	})

	t.Run("reject loop device whose probed UUID disagrees with image UUID", func(t *testing.T) {
		sys.loopBackFile["/dev/loop10"] = rec.ImagePath
		sys.blkidByPath["/dev/loop10"] = "TYPE=ext4\nUUID=" + testUUIDBob + "\n"
		sys.mounted[rec.MountTarget] = MountInfo{
			Mounted: true,
			FSType:  "ext4",
			Source:  "/dev/loop10",
			Options: "rw,nosuid,nodev,relatime",
		}
		if _, err := mgr.EnsureVolume(ctx, req); !errors.Is(err, ErrVolumeFormatMismatch) {
			t.Fatalf("mismatched loop UUID err = %v, want ErrVolumeFormatMismatch", err)
		}
	})
}

func TestEnsureVolumeReconcileVerifiesSizeAndInodeGeometry(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "owners.json")

	sys := newFakeSystemOps()
	mgr := NewManager(sys)
	req := VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
	}

	rec, err := mgr.EnsureVolume(ctx, req)
	if err != nil {
		t.Fatalf("seed EnsureVolume: %v", err)
	}

	// F-004: mismatched ext4 inode count below floor fails closed.
	sys.dumpe2fsByPath[rec.ImagePath] = formatFakeDumpe2fs(65536, DefaultVolumeSizeBytes)
	if _, err := mgr.EnsureVolume(ctx, req); !errors.Is(err, ErrVolumeFormatMismatch) {
		t.Fatalf("inode below floor err = %v, want ErrVolumeFormatMismatch", err)
	}

	// F-010: excessive upward inode overshoot beyond groupCount*(blockSize/inodeSize) fails closed.
	// 16 GiB = 128 groups * (4096/256) = 2048 max overshoot -> 524288 + 2049 = 526337 must fail.
	sys.dumpe2fsByPath[rec.ImagePath] = formatFakeDumpe2fs(DefaultVolumeInodeLimit+2049, DefaultVolumeSizeBytes)
	if _, err := mgr.EnsureVolume(ctx, req); !errors.Is(err, ErrVolumeFormatMismatch) {
		t.Fatalf("inode excessive overshoot err = %v, want ErrVolumeFormatMismatch", err)
	}

	// F-004: mismatched ext4 superblock block geometry fails closed.
	sys.dumpe2fsByPath[rec.ImagePath] = formatFakeDumpe2fs(DefaultVolumeInodeLimit, MinVolumeSizeBytes)
	if _, err := mgr.EnsureVolume(ctx, req); !errors.Is(err, ErrVolumeFormatMismatch) {
		t.Fatalf("geometry size mismatch err = %v, want ErrVolumeFormatMismatch", err)
	}
	delete(sys.dumpe2fsByPath, rec.ImagePath)

	// F-004: truncated actual backing file size fails closed.
	if err := os.Truncate(rec.ImagePath, MinVolumeSizeBytes); err != nil {
		t.Fatalf("truncate image: %v", err)
	}
	if _, err := mgr.EnsureVolume(ctx, req); !errors.Is(err, ErrVolumeFormatMismatch) {
		t.Fatalf("file size mismatch err = %v, want ErrVolumeFormatMismatch", err)
	}
}

func TestEnsureVolumeAllowsBoundedExt4InodeRoundingAndChecksBlockAlignment(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "owners.json")

	// F-010: non-4096-aligned SizeBytes must be rejected with ErrInvalidInput.
	sys := newFakeSystemOps()
	mgr := NewManager(sys)
	_, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
		SizeBytes:      MinVolumeSizeBytes + 1,
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unaligned SizeBytes err = %v, want ErrInvalidInput", err)
	}
	if len(sys.cmds) != 0 {
		t.Fatalf("unaligned SizeBytes ran commands: %v", sys.cmds)
	}

	// F-010: 10 GiB (80 block groups) with mkfs.ext4 -N 524288 rounds upward to 524,800 inodes
	// (within 524288 + 80*(4096/256) = 525568) and records the actual superblock count in VolumeReceipt.
	const tenGiB int64 = 10 * 1024 * 1024 * 1024
	const roundedInodes int64 = 524800
	sys.dumpe2fsBytes = tenGiB
	sys.dumpe2fsInodes = roundedInodes

	rec, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
		SizeBytes:      tenGiB,
		InodeLimit:     DefaultVolumeInodeLimit,
	})
	if err != nil {
		t.Fatalf("10 GiB bounded upward inode rounding failed: %v", err)
	}
	if rec.SizeBytes != tenGiB {
		t.Fatalf("receipt SizeBytes = %d, want %d", rec.SizeBytes, tenGiB)
	}
	if rec.InodeLimit != roundedInodes {
		t.Fatalf("receipt InodeLimit = %d, want actual superblock %d", rec.InodeLimit, roundedInodes)
	}

	// Reconciling the same 10 GiB volume also succeeds and preserves actual superblock InodeLimit.
	reconciled, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
		SizeBytes:      tenGiB,
		InodeLimit:     DefaultVolumeInodeLimit,
	})
	if err != nil {
		t.Fatalf("reconcile 10 GiB volume failed: %v", err)
	}
	if reconciled.Created || reconciled.InodeLimit != roundedInodes {
		t.Fatalf("unexpected reconciled 10 GiB receipt: %+v", reconciled)
	}

	// Exceeding the 10 GiB overshoot bound (524288 + 80*16 + 1 = 525569) must fail closed.
	sys.dumpe2fsInodes = DefaultVolumeInodeLimit + (80 * 16) + 1
	if _, err := mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
		SizeBytes:      tenGiB,
		InodeLimit:     DefaultVolumeInodeLimit,
	}); !errors.Is(err, ErrVolumeFormatMismatch) {
		t.Fatalf("10 GiB excessive overshoot err = %v, want ErrVolumeFormatMismatch", err)
	}
}

func TestEnsureVolumeRejectsSymlinksAndInvalidInputs(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("mkdir real: %v", err)
	}
	realFile := filepath.Join(realDir, "file")
	if err := os.WriteFile(realFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write realFile: %v", err)
	}

	symDir := filepath.Join(root, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	symFile := filepath.Join(root, "symfile")
	if err := os.Symlink(realFile, symFile); err != nil {
		t.Fatalf("symlink file: %v", err)
	}

	baseReq := func() VolumeRequest {
		return VolumeRequest{
			SandboxID:      "alice",
			OwnerPrincipal: testAlicePrincipal,
			DataRoot:       filepath.Join(root, "data"),
			OwnersPath:     filepath.Join(root, "owners.json"),
		}
	}

	symlinkCases := []struct {
		name   string
		mutate func(*VolumeRequest)
	}{
		{"symlink data_root", func(r *VolumeRequest) { r.DataRoot = symDir }},
		{"symlink image ancestor", func(r *VolumeRequest) { r.ImagePath = filepath.Join(symDir, "alice.ext4") }},
		{"symlink image target", func(r *VolumeRequest) { r.ImagePath = symFile }},
		{"symlink mount target", func(r *VolumeRequest) { r.MountTarget = symDir }},
		{"symlink owners target", func(r *VolumeRequest) { r.OwnersPath = symFile }},
		{"symlink owners ancestor", func(r *VolumeRequest) { r.OwnersPath = filepath.Join(symDir, "owners.json") }},
		{"symlink units dir", func(r *VolumeRequest) { r.UnitsDir = symDir }},
	}

	for _, tc := range symlinkCases {
		t.Run(tc.name, func(t *testing.T) {
			sys := newFakeSystemOps()
			mgr := NewManager(sys)
			req := baseReq()
			tc.mutate(&req)
			_, err := mgr.EnsureVolume(ctx, req)
			if !errors.Is(err, ErrSymlinkPath) {
				t.Fatalf("%s: err = %v, want ErrSymlinkPath", tc.name, err)
			}
			if len(sys.cmds) != 0 {
				t.Fatalf("%s executed commands: %v", tc.name, sys.cmds)
			}
		})
	}

	invalidInputCases := []struct {
		name   string
		mutate func(*VolumeRequest)
	}{
		{"empty sandbox_id", func(r *VolumeRequest) { r.SandboxID = "" }},
		{"traversal sandbox_id", func(r *VolumeRequest) { r.SandboxID = "../escape" }},
		{"leading dash sandbox_id", func(r *VolumeRequest) { r.SandboxID = "-rf" }},
		{"leading dot sandbox_id", func(r *VolumeRequest) { r.SandboxID = ".hidden" }},
		{"double dot sandbox_id", func(r *VolumeRequest) { r.SandboxID = "a..b" }},
		{"slash sandbox_id", func(r *VolumeRequest) { r.SandboxID = "a/b" }},
		{"too long sandbox_id", func(r *VolumeRequest) { r.SandboxID = strings.Repeat("a", 65) }},
		{"invalid principal short", func(r *VolumeRequest) { r.OwnerPrincipal = "human:abcd" }},
		{"invalid principal uppercase", func(r *VolumeRequest) { r.OwnerPrincipal = "human:" + strings.Repeat("A", 64) }},
		{"size below min", func(r *VolumeRequest) { r.SizeBytes = MinVolumeSizeBytes - 1 }},
		{"inodes below min", func(r *VolumeRequest) { r.InodeLimit = MinVolumeInodeLimit - 1 }},
		{"negative min free", func(r *VolumeRequest) { r.MinHostFreeBytes = -1 }},
		{"empty data_root", func(r *VolumeRequest) { r.DataRoot = "" }},
		{"root data_root", func(r *VolumeRequest) { r.DataRoot = "/" }},
		{"empty owners_path", func(r *VolumeRequest) { r.OwnersPath = "" }},
	}

	for _, tc := range invalidInputCases {
		t.Run(tc.name, func(t *testing.T) {
			sys := newFakeSystemOps()
			mgr := NewManager(sys)
			req := baseReq()
			tc.mutate(&req)
			_, err := mgr.EnsureVolume(ctx, req)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("%s: err = %v, want ErrInvalidInput", tc.name, err)
			}
			if len(sys.cmds) != 0 {
				t.Fatalf("%s executed commands: %v", tc.name, sys.cmds)
			}
		})
	}
}

func TestEnsureVolumeRollbackAndUnitOwnershipSafety(t *testing.T) {
	ctx := context.Background()

	t.Run("non-ext4 filesystem rejected", func(t *testing.T) {
		root := t.TempDir()
		sys := newFakeSystemOps()
		sys.blkidType = "xfs"
		mgr := NewManager(sys)

		_, err := mgr.EnsureVolume(ctx, VolumeRequest{
			SandboxID:      "alice",
			OwnerPrincipal: testAlicePrincipal,
			DataRoot:       filepath.Join(root, "data"),
			OwnersPath:     filepath.Join(root, "owners.json"),
		})
		if !errors.Is(err, ErrVolumeFormatMismatch) {
			t.Fatalf("err = %v, want ErrVolumeFormatMismatch", err)
		}
		imgPath := filepath.Join(root, "data", "anvil-bench", "volumes", "alice.ext4")
		if _, statErr := os.Lstat(imgPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("staging failure must not leave %q behind, statErr=%v", imgPath, statErr)
		}
	})

	t.Run("mount failure rolls back fresh image and leaves owners.json absent", func(t *testing.T) {
		root := t.TempDir()
		ownersPath := filepath.Join(root, "owners.json")
		sys := newFakeSystemOps()
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			switch name {
			case "truncate":
				size, _ := strconv.ParseInt(args[1], 10, 64)
				return nil, os.Truncate(args[2], size)
			case "mkfs.ext4":
				return nil, nil
			case "blkid":
				return []byte("TYPE=ext4\nUUID=" + testUUIDAlice + "\n"), nil
			case "dumpe2fs":
				return []byte(formatFakeDumpe2fs(DefaultVolumeInodeLimit, DefaultVolumeSizeBytes)), nil
			case "mount":
				return nil, errors.New("mount failed: loop busy")
			default:
				return nil, fmt.Errorf("unexpected cmd %s", name)
			}
		}
		mgr := NewManager(sys)

		_, err := mgr.EnsureVolume(ctx, VolumeRequest{
			SandboxID:      "alice",
			OwnerPrincipal: testAlicePrincipal,
			DataRoot:       filepath.Join(root, "data"),
			OwnersPath:     ownersPath,
		})
		if err == nil {
			t.Fatal("expected mount error, got nil")
		}
		imgPath := filepath.Join(root, "data", "anvil-bench", "volumes", "alice.ext4")
		if _, statErr := os.Lstat(imgPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("mount failure must remove fresh image %q, statErr=%v", imgPath, statErr)
		}
		if _, statErr := os.Lstat(ownersPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("mount failure must not write owners.json, statErr=%v", statErr)
		}
	})

	t.Run("F-002: rollback preserves live mounted image when umount fails", func(t *testing.T) {
		root := t.TempDir()
		ownersPath := filepath.Join(root, "owners.json")
		unitsDir := filepath.Join(root, "systemd")
		dataRoot := filepath.Join(root, "data")
		sys := newFakeSystemOps()
		sys.daemonErr = errors.New("systemd unreachable")
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			switch name {
			case "truncate":
				size, _ := strconv.ParseInt(args[1], 10, 64)
				return nil, os.Truncate(args[2], size)
			case "mkfs.ext4":
				return nil, nil
			case "blkid":
				return []byte("TYPE=ext4\nUUID=" + testUUIDAlice + "\n"), nil
			case "dumpe2fs":
				return []byte(formatFakeDumpe2fs(DefaultVolumeInodeLimit, DefaultVolumeSizeBytes)), nil
			case "mount":
				sys.mounted[args[5]] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
				return nil, nil
			case "umount":
				return nil, errors.New("target is busy")
			default:
				return nil, fmt.Errorf("unexpected cmd %s", name)
			}
		}
		mgr := NewManager(sys)

		_, err := mgr.EnsureVolume(ctx, VolumeRequest{
			SandboxID:      "alice",
			OwnerPrincipal: testAlicePrincipal,
			DataRoot:       dataRoot,
			OwnersPath:     ownersPath,
			UnitsDir:       unitsDir,
		})
		if err == nil || !strings.Contains(err.Error(), "target is busy") {
			t.Fatalf("expected joined umount error, got %v", err)
		}
		// Backing image MUST NOT be unlinked while mount target is still mounted!
		imgPath := filepath.Join(dataRoot, "anvil-bench", "volumes", "alice.ext4")
		if _, statErr := os.Lstat(imgPath); statErr != nil {
			t.Fatalf("live mounted image %q must be preserved when umount fails, statErr=%v", imgPath, statErr)
		}
	})

	t.Run("F-002: rollback runs umount with non-canceled context when caller cancels mid-flight", func(t *testing.T) {
		root := t.TempDir()
		ownersPath := filepath.Join(root, "owners.json")
		unitsDir := filepath.Join(root, "systemd")
		dataRoot := filepath.Join(root, "data")

		cancelCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		sys := newFakeSystemOps()
		umountSawActiveCtx := false
		sys.cmdHandler = func(c context.Context, name string, args []string) ([]byte, error) {
			switch name {
			case "truncate":
				size, _ := strconv.ParseInt(args[1], 10, 64)
				return nil, os.Truncate(args[2], size)
			case "mkfs.ext4":
				return nil, nil
			case "blkid":
				return []byte("TYPE=ext4\nUUID=" + testUUIDAlice + "\n"), nil
			case "dumpe2fs":
				return []byte(formatFakeDumpe2fs(DefaultVolumeInodeLimit, DefaultVolumeSizeBytes)), nil
			case "mount":
				sys.mounted[args[5]] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
				// Cancel caller context immediately after mount so DaemonReload fails due to cancellation.
				cancel()
				return nil, nil
			case "umount":
				if c.Err() == nil {
					umountSawActiveCtx = true
				}
				delete(sys.mounted, args[0])
				return nil, nil
			default:
				return nil, fmt.Errorf("unexpected cmd %s", name)
			}
		}
		mgr := NewManager(sys)

		_, err := mgr.EnsureVolume(cancelCtx, VolumeRequest{
			SandboxID:      "alice",
			OwnerPrincipal: testAlicePrincipal,
			DataRoot:       dataRoot,
			OwnersPath:     ownersPath,
			UnitsDir:       unitsDir,
		})
		if err == nil {
			t.Fatal("expected cancellation error, got nil")
		}
		if !umountSawActiveCtx {
			t.Fatal("rollback umount must run with a non-canceled cleanup context")
		}
		imgPath := filepath.Join(dataRoot, "anvil-bench", "volumes", "alice.ext4")
		if _, statErr := os.Lstat(imgPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("after successful rollback umount, fresh image %q should be removed, statErr=%v", imgPath, statErr)
		}
	})

	t.Run("F-006: ensureMountUnit refuses to overwrite unmanaged unit file", func(t *testing.T) {
		root := t.TempDir()
		ownersPath := filepath.Join(root, "owners.json")
		unitsDir := filepath.Join(root, "systemd")
		dataRoot := filepath.Join(root, "data")
		if err := os.MkdirAll(unitsDir, 0o755); err != nil {
			t.Fatalf("mkdir unitsDir: %v", err)
		}

		mountTarget := filepath.Join(dataRoot, "anvil-bench", "mounts", "alice")
		unitName, _ := MountUnitName(mountTarget)
		unitPath := filepath.Join(unitsDir, unitName)
		operatorUnit := "[Unit]\nDescription=Operator custom mount\n[Mount]\nWhat=/dev/sdb1\nWhere=" + mountTarget + "\nType=ext4\n"
		if err := os.WriteFile(unitPath, []byte(operatorUnit), 0o644); err != nil {
			t.Fatalf("write unmanaged unit: %v", err)
		}

		sys := newFakeSystemOps()
		mgr := NewManager(sys)
		_, err := mgr.EnsureVolume(ctx, VolumeRequest{
			SandboxID:      "alice",
			OwnerPrincipal: testAlicePrincipal,
			DataRoot:       dataRoot,
			OwnersPath:     ownersPath,
			UnitsDir:       unitsDir,
		})
		if !errors.Is(err, ErrOwnershipConflict) {
			t.Fatalf("overwrite unmanaged unit err = %v, want ErrOwnershipConflict", err)
		}
		got, readErr := os.ReadFile(unitPath)
		if readErr != nil || string(got) != operatorUnit {
			t.Fatalf("unmanaged unit must remain untouched: got=%q err=%v", string(got), readErr)
		}
	})

	t.Run("F-006: reconcile restores prior unit on DaemonReload failure so retry still reloads", func(t *testing.T) {
		root := t.TempDir()
		ownersPath := filepath.Join(root, "owners.json")
		unitsDir := filepath.Join(root, "systemd")
		dataRoot := filepath.Join(root, "data")

		sys := newFakeSystemOps()
		mgr := NewManager(sys)
		req := VolumeRequest{
			SandboxID:      "alice",
			OwnerPrincipal: testAlicePrincipal,
			DataRoot:       dataRoot,
			OwnersPath:     ownersPath,
			UnitsDir:       unitsDir,
		}
		rec, err := mgr.EnsureVolume(ctx, req)
		if err != nil {
			t.Fatalf("seed EnsureVolume: %v", err)
		}
		unitPath := filepath.Join(unitsDir, rec.UnitName)
		priorUnit, err := os.ReadFile(unitPath)
		if err != nil {
			t.Fatalf("read initial unit: %v", err)
		}

		// Reconcile with updated MountOptions while DaemonReload fails -> prior unit must be restored.
		updatedReq := req
		updatedReq.MountOptions = "loop,nosuid,nodev,noatime"
		sys.daemonErr = errors.New("systemd busy")
		if _, err := mgr.EnsureVolume(ctx, updatedReq); err == nil {
			t.Fatal("expected daemon-reload error on unit update, got nil")
		}
		afterFail, err := os.ReadFile(unitPath)
		if err != nil || string(afterFail) != string(priorUnit) {
			t.Fatalf("unit must be restored to prior content after DaemonReload failure")
		}

		// Retry once systemd recovers -> must write new unit AND invoke DaemonReload!
		sys.daemonErr = nil
		reloadsBefore := sys.daemonReloads
		if _, err := mgr.EnsureVolume(ctx, updatedReq); err != nil {
			t.Fatalf("retry EnsureVolume after DaemonReload recovery failed: %v", err)
		}
		if sys.daemonReloads != reloadsBefore+1 {
			t.Fatalf("daemonReloads = %d, want %d after retry", sys.daemonReloads, reloadsBefore+1)
		}
		finalUnit, err := os.ReadFile(unitPath)
		if err != nil || !strings.Contains(string(finalUnit), "Options=loop,nosuid,nodev,noatime") {
			t.Fatalf("updated unit missing new options: %q err=%v", string(finalUnit), err)
		}
	})
}

func TestPruneRetiredMountsMatrix(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	unitsDir := filepath.Join(root, "systemd")
	if err := os.MkdirAll(unitsDir, 0o755); err != nil {
		t.Fatalf("mkdir unitsDir: %v", err)
	}

	writeUnit := func(name, content string) string {
		t.Helper()
		p := filepath.Join(unitsDir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write unit %q: %v", name, err)
		}
		return p
	}

	mkValidUnit := func(sandboxID string) (unitName, where string) {
		t.Helper()
		where = filepath.Join(root, "data", "anvil-bench", "mounts", sandboxID)
		what := filepath.Join(root, "data", "anvil-bench", "volumes", sandboxID+".ext4")
		uName, err := MountUnitName(where)
		if err != nil {
			t.Fatalf("MountUnitName(%q): %v", where, err)
		}
		body, err := RenderMountUnit(sandboxID, what, where, RequiredMountOptions)
		if err != nil {
			t.Fatalf("RenderMountUnit(%q): %v", sandboxID, err)
		}
		writeUnit(uName, body)
		return uName, where
	}

	// 1. Verified retired canonical path-escaped unit (hyphenated sandbox_id) -> PRUNE.
	retiredCanonical, _ := mkValidUnit("retired-1")

	// 2. Verified retired simple anvil-bench-<id>.mount unit -> PRUNE.
	retiredSimple := "anvil-bench-retired2.mount"
	simpleBody, err := RenderMountUnit(
		"retired2",
		filepath.Join(root, "data", "anvil-bench", "volumes", "retired2.ext4"),
		filepath.Join(root, "data", "anvil-bench", "mounts", "retired2"),
		RequiredMountOptions,
	)
	if err != nil {
		t.Fatalf("RenderMountUnit retired2: %v", err)
	}
	writeUnit(retiredSimple, simpleBody)

	// 3. Active sandbox unit -> KEEP.
	activeUnit, _ := mkValidUnit("alice")

	// 4. Unlisted sandbox but systemd state == "active" -> KEEP.
	systemdActiveUnit, _ := mkValidUnit("still-active")

	// 5. Unlisted sandbox but systemd state == "failed" -> KEEP (ambiguous, not cleanly inactive).
	systemdFailedUnit, _ := mkValidUnit("failed-unit")

	// 6. Unlisted sandbox, systemd "inactive", BUT still mounted -> KEEP.
	stillMountedUnit, stillMountedWhere := mkValidUnit("still-mounted")

	// 7. Unmanaged system .mount unit -> KEEP.
	unmanagedUnit := "boot-efi.mount"
	writeUnit(unmanagedUnit, "[Mount]\nWhat=/dev/sda1\nWhere=/boot/efi\nType=vfat\n")

	// 8. Non-.mount service file -> IGNORE / KEEP.
	serviceFile := "anvil-bench-proxy.service"
	writeUnit(serviceFile, "[Unit]\nDescription=proxy\n")

	// 9. Symlinked Anvil Bench .mount unit -> KEEP fail-closed (never follow or delete).
	outsideTarget := filepath.Join(root, "outside.mount")
	if err := os.WriteFile(outsideTarget, []byte(simpleBody), 0o644); err != nil {
		t.Fatalf("write outside target: %v", err)
	}
	symlinkUnit := "anvil-bench-symlinked.mount"
	if err := os.Symlink(outsideTarget, filepath.Join(unitsDir, symlinkUnit)); err != nil {
		t.Fatalf("create symlink unit: %v", err)
	}

	// 10. Ambiguous unit with mismatched X-Anvil-Bench-Sandbox-ID -> KEEP fail-closed.
	ambiguousMismatch := "anvil-bench-mismatch.mount"
	writeUnit(ambiguousMismatch, fmt.Sprintf(`[Unit]
X-Anvil-Bench-Managed=true
X-Anvil-Bench-Sandbox-ID=someone-else
[Mount]
What=%s
Where=%s
Type=ext4
Options=loop,nosuid,nodev
`, filepath.Join(root, "data", "anvil-bench", "volumes", "mismatch.ext4"), filepath.Join(root, "data", "anvil-bench", "mounts", "mismatch")))

	// 11. Ambiguous path-escaped unit whose Where= disagrees with filename -> KEEP fail-closed.
	ambiguousWhere := `data-anvil\x2dbench-mounts-wrongwhere.mount`
	writeUnit(ambiguousWhere, `[Unit]
X-Anvil-Bench-Managed=true
X-Anvil-Bench-Sandbox-ID=wrongwhere
[Mount]
What=/data/anvil-bench/volumes/wrongwhere.ext4
Where=/other/anvil-bench/mounts/wrongwhere
Type=ext4
Options=loop,nosuid,nodev
`)

	// 12. Ambiguous unit whose Where= points through a symlink -> KEEP fail-closed.
	symMountTarget := filepath.Join(root, "mounts-sym")
	if err := os.Symlink(root, symMountTarget); err != nil {
		t.Fatalf("symlink Where target: %v", err)
	}
	ambiguousSymWhere := "anvil-bench-symwhere.mount"
	writeUnit(ambiguousSymWhere, fmt.Sprintf(`[Unit]
X-Anvil-Bench-Managed=true
X-Anvil-Bench-Sandbox-ID=symwhere
[Mount]
What=%s
Where=%s
Type=ext4
Options=loop,nosuid,nodev
`, filepath.Join(root, "data", "anvil-bench", "volumes", "symwhere.ext4"), filepath.Join(symMountTarget, "symwhere")))

	// 13. F-003 regression: unit matching naming convention WITHOUT X-Anvil-Bench-Managed header -> KEEP fail-closed.
	missingManagedHeader := "anvil-bench-noheader.mount"
	writeUnit(missingManagedHeader, fmt.Sprintf(`[Unit]
Description=Handcrafted mount lacking managed header
[Mount]
What=%s
Where=%s
Type=ext4
Options=loop,nosuid,nodev
`, filepath.Join(root, "data", "anvil-bench", "volumes", "noheader.ext4"), filepath.Join(root, "data", "anvil-bench", "mounts", "noheader")))

	// 14. F-003 regression: unit with X-Anvil-Bench-Managed=true but MISSING X-Anvil-Bench-Sandbox-ID -> KEEP fail-closed.
	missingSandboxHeader := "anvil-bench-nosandboxid.mount"
	writeUnit(missingSandboxHeader, fmt.Sprintf(`[Unit]
X-Anvil-Bench-Managed=true
[Mount]
What=%s
Where=%s
Type=ext4
Options=loop,nosuid,nodev
`, filepath.Join(root, "data", "anvil-bench", "volumes", "nosandboxid.ext4"), filepath.Join(root, "data", "anvil-bench", "mounts", "nosandboxid")))

	sys := newFakeSystemOps()
	sys.unitStates[systemdActiveUnit] = "active"
	sys.unitStates[systemdFailedUnit] = "failed"
	sys.mounted[stillMountedWhere] = MountInfo{
		Mounted: true,
		FSType:  "ext4",
		Source:  "/dev/loop5",
		Options: "rw,nosuid,nodev,relatime",
	}

	mgr := NewManager(sys)
	res, err := mgr.PruneRetiredMounts(ctx, unitsDir, []string{"alice"})
	if err != nil {
		t.Fatalf("PruneRetiredMounts unexpected error: %v", err)
	}

	wantPruned := []string{retiredSimple, retiredCanonical}
	slices.Sort(wantPruned)
	if !slices.Equal(res.Pruned, wantPruned) {
		t.Fatalf("Pruned = %v, want %v (skipped=%+v)", res.Pruned, wantPruned, res.Skipped)
	}
	if sys.daemonReloads != 1 {
		t.Fatalf("daemonReloads = %d, want 1", sys.daemonReloads)
	}

	// Verify pruned units are gone.
	for _, gone := range wantPruned {
		if _, statErr := os.Lstat(filepath.Join(unitsDir, gone)); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("retired unit %q should be deleted, statErr=%v", gone, statErr)
		}
	}

	// Verify every non-retired, unmanaged, symlinked, header-lacking, or ambiguous file survived intact.
	mustSurvive := []string{
		activeUnit,
		systemdActiveUnit,
		systemdFailedUnit,
		stillMountedUnit,
		unmanagedUnit,
		serviceFile,
		symlinkUnit,
		ambiguousMismatch,
		ambiguousWhere,
		ambiguousSymWhere,
		missingManagedHeader,
		missingSandboxHeader,
	}
	for _, keep := range mustSurvive {
		if _, statErr := os.Lstat(filepath.Join(unitsDir, keep)); statErr != nil {
			t.Fatalf("unit %q must be preserved fail-closed, statErr=%v", keep, statErr)
		}
	}
	if _, statErr := os.Lstat(outsideTarget); statErr != nil {
		t.Fatalf("symlink target %q must remain untouched: %v", outsideTarget, statErr)
	}

	// Verify skip reasons recorded for transparency.
	skipReasons := make(map[string]string, len(res.Skipped))
	for _, s := range res.Skipped {
		skipReasons[s.UnitName] = s.Reason
	}
	if skipReasons[activeUnit] != "active_sandbox" {
		t.Fatalf("activeUnit skip reason = %q, want active_sandbox", skipReasons[activeUnit])
	}
	if skipReasons[systemdActiveUnit] != "unit_not_inactive:active" {
		t.Fatalf("systemdActiveUnit skip reason = %q, want unit_not_inactive:active", skipReasons[systemdActiveUnit])
	}
	if skipReasons[systemdFailedUnit] != "unit_not_inactive:failed" {
		t.Fatalf("systemdFailedUnit skip reason = %q, want unit_not_inactive:failed", skipReasons[systemdFailedUnit])
	}
	if skipReasons[stillMountedUnit] != "still_mounted" {
		t.Fatalf("stillMountedUnit skip reason = %q, want still_mounted", skipReasons[stillMountedUnit])
	}
	if skipReasons[symlinkUnit] != "symlink" {
		t.Fatalf("symlinkUnit skip reason = %q, want symlink", skipReasons[symlinkUnit])
	}
	if skipReasons[ambiguousMismatch] != "ambiguous_sandbox_id" {
		t.Fatalf("ambiguousMismatch skip reason = %q, want ambiguous_sandbox_id", skipReasons[ambiguousMismatch])
	}
	if skipReasons[ambiguousWhere] != "ambiguous_where_mismatch" {
		t.Fatalf("ambiguousWhere skip reason = %q, want ambiguous_where_mismatch", skipReasons[ambiguousWhere])
	}
	if skipReasons[ambiguousSymWhere] != "ambiguous_symlink_where" {
		t.Fatalf("ambiguousSymWhere skip reason = %q, want ambiguous_symlink_where", skipReasons[ambiguousSymWhere])
	}
	if skipReasons[missingManagedHeader] != "unmanaged_missing_header" {
		t.Fatalf("missingManagedHeader skip reason = %q, want unmanaged_missing_header", skipReasons[missingManagedHeader])
	}
	if skipReasons[missingSandboxHeader] != "ambiguous_sandbox_id" {
		t.Fatalf("missingSandboxHeader skip reason = %q, want ambiguous_sandbox_id", skipReasons[missingSandboxHeader])
	}
	if skipReasons[unmanagedUnit] != "unmanaged" {
		t.Fatalf("unmanagedUnit skip reason = %q, want unmanaged", skipReasons[unmanagedUnit])
	}
}

func TestPruneRetiredMountsFailsClosedOnVerificationErrors(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	unitsDir := filepath.Join(root, "systemd")
	if err := os.MkdirAll(unitsDir, 0o755); err != nil {
		t.Fatalf("mkdir unitsDir: %v", err)
	}

	where1 := filepath.Join(root, "data", "anvil-bench", "mounts", "err-state")
	unit1, _ := MountUnitName(where1)
	body1, _ := RenderMountUnit("err-state", filepath.Join(root, "data", "anvil-bench", "volumes", "err-state.ext4"), where1, RequiredMountOptions)
	if err := os.WriteFile(filepath.Join(unitsDir, unit1), []byte(body1), 0o644); err != nil {
		t.Fatalf("write unit1: %v", err)
	}

	where2 := filepath.Join(root, "data", "anvil-bench", "mounts", "err-mount")
	unit2, _ := MountUnitName(where2)
	body2, _ := RenderMountUnit("err-mount", filepath.Join(root, "data", "anvil-bench", "volumes", "err-mount.ext4"), where2, RequiredMountOptions)
	if err := os.WriteFile(filepath.Join(unitsDir, unit2), []byte(body2), 0o644); err != nil {
		t.Fatalf("write unit2: %v", err)
	}

	sys := newFakeSystemOps()
	sys.unitStateErr[unit1] = errors.New("dbus unavailable")
	sys.isMountedErr[where2] = errors.New("mountinfo unreadable")

	mgr := NewManager(sys)
	res, err := mgr.PruneRetiredMounts(ctx, unitsDir, nil)
	if err == nil {
		t.Fatal("expected verification error, got nil")
	}
	if len(res.Pruned) != 0 {
		t.Fatalf("no unit may be pruned when verification errors occur, got %v", res.Pruned)
	}
	if sys.daemonReloads != 0 {
		t.Fatalf("daemonReloads = %d, want 0 when nothing pruned", sys.daemonReloads)
	}
	for _, u := range []string{unit1, unit2} {
		if _, statErr := os.Lstat(filepath.Join(unitsDir, u)); statErr != nil {
			t.Fatalf("unit %q must remain on disk when verification fails: %v", u, statErr)
		}
	}

	// Symlinked unitsDir fails closed immediately.
	symUnits := filepath.Join(root, "sym-units")
	if err := os.Symlink(unitsDir, symUnits); err != nil {
		t.Fatalf("symlink units dir: %v", err)
	}
	if _, err := mgr.PruneRetiredMounts(ctx, symUnits, nil); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlink unitsDir err = %v, want ErrSymlinkPath", err)
	}

	// Invalid active sandbox ID fails closed immediately.
	if _, err := mgr.PruneRetiredMounts(ctx, unitsDir, []string{"../bad"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid active sandbox err = %v, want ErrInvalidInput", err)
	}
}

func TestMountUnitNameEscapingParity(t *testing.T) {
	cases := []struct {
		target string
		want   string
	}{
		{"/data/anvil-bench/mounts/alice", `data-anvil\x2dbench-mounts-alice.mount`},
		{"/data/anvil-bench/mounts/alice-2", `data-anvil\x2dbench-mounts-alice\x2d2.mount`},
		{"/data/anvil-bench/mounts/alice_1", `data-anvil\x2dbench-mounts-alice_1.mount`},
		{"/data/anvil-bench/mounts/alice.dev", `data-anvil\x2dbench-mounts-alice.dev.mount`},
		{"/.hidden/anvil-bench/mounts/alice", `\x2ehidden-anvil\x2dbench-mounts-alice.mount`},
	}

	for _, tc := range cases {
		got, err := MountUnitName(tc.target)
		if err != nil {
			t.Fatalf("MountUnitName(%q) err: %v", tc.target, err)
		}
		if got != tc.want {
			t.Fatalf("MountUnitName(%q) = %q, want %q", tc.target, got, tc.want)
		}
		sandboxID, isPathEscaped, ok := parseManagedMountUnitName(got)
		if !ok || !isPathEscaped || sandboxID != filepath.Base(tc.target) {
			t.Fatalf("parseManagedMountUnitName(%q) = (%q, %v, %v), want (%q, true, true)",
				got, sandboxID, isPathEscaped, ok, filepath.Base(tc.target))
		}
	}
}

func TestParseMountinfoExact(t *testing.T) {
	sample := strings.Join([]string{
		`22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw`,
		`35 22 8:2 / /data rw,relatime shared:2 - xfs /dev/sdb1 rw`,
		`41 35 7:0 / /data/anvil-bench/mounts/alice rw,relatime shared:3 - tmpfs tmpfs rw`,
		`42 35 7:1 / /data/anvil-bench/mounts/alice rw,nosuid,nodev,relatime shared:4 - ext4 /dev/loop1 rw`,
		`43 35 7:2 / /data/with\040space/mounts/bob rw,nosuid,nodev shared:5 - ext4 /dev/loop2 rw`,
	}, "\n") + "\n"

	// Parent /data must NOT match unmounted child /data/anvil-bench/mounts/charlie.
	info, err := parseMountinfoExact(strings.NewReader(sample), "/data/anvil-bench/mounts/charlie")
	if err != nil {
		t.Fatalf("parseMountinfoExact charlie: %v", err)
	}
	if info.Mounted || info.Options != "" || info.FSType != "" || info.Source != "" {
		t.Fatalf("charlie info=%+v, want empty unmounted", info)
	}

	// Stacked overmount on alice returns topmost (latest) entry with fstype, source, and nosuid,nodev.
	info, err = parseMountinfoExact(strings.NewReader(sample), "/data/anvil-bench/mounts/alice")
	if err != nil {
		t.Fatalf("parseMountinfoExact alice: %v", err)
	}
	if !info.Mounted || info.FSType != "ext4" || info.Source != "/dev/loop1" || info.Options != "rw,nosuid,nodev,relatime" {
		t.Fatalf("alice info = %+v, want Mounted=true FSType=ext4 Source=/dev/loop1 Options=rw,nosuid,nodev,relatime", info)
	}
	if err := ValidateActiveMountOptions(info.Options); err != nil {
		t.Fatalf("ValidateActiveMountOptions(%q): %v", info.Options, err)
	}

	// Escaped space path matches cleanly.
	info, err = parseMountinfoExact(strings.NewReader(sample), "/data/with space/mounts/bob")
	if err != nil {
		t.Fatalf("parseMountinfoExact bob: %v", err)
	}
	if !info.Mounted || info.FSType != "ext4" || info.Source != "/dev/loop2" || info.Options != "rw,nosuid,nodev" {
		t.Fatalf("bob info = %+v, want Mounted=true FSType=ext4 Source=/dev/loop2 Options=rw,nosuid,nodev", info)
	}
}

func TestOSSystemOpsFreeBytesAndSymlinkRejection(t *testing.T) {
	ctx := context.Background()
	osOps := NewOSSystemOps()
	dir := t.TempDir()

	free, err := osOps.FreeBytes(ctx, dir)
	if err != nil {
		t.Fatalf("OSSystemOps.FreeBytes(%q): %v", dir, err)
	}
	if free <= 0 {
		t.Fatalf("FreeBytes(%q) = %d, want > 0", dir, free)
	}

	symDir := filepath.Join(dir, "sym")
	if err := os.Symlink(dir, symDir); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := osOps.FreeBytes(ctx, symDir); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("OSSystemOps.FreeBytes(symlink) err = %v, want ErrSymlinkPath", err)
	}
}

func TestEnsureVolumeConcurrentRaceSafety(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "owners.json")

	sys := newFakeSystemOps()
	mgr := NewManager(sys)

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := mgr.EnsureVolume(ctx, VolumeRequest{
				SandboxID:      "alice",
				OwnerPrincipal: testAlicePrincipal,
				DataRoot:       dataRoot,
				OwnersPath:     ownersPath,
			})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent EnsureVolume failed: %v", err)
		}
	}
}
