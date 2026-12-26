package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	unitsDirs     []string // directories scanned when simulating systemctl enable --now
	unitStates    map[string]string
	unitStateErr  map[string]error
	removeErr     map[string]error
	removedPaths  []string
	daemonReloads int
	daemonErr     error
	dockerVolumes map[string]dockerVolumeInspectEntry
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
		dockerVolumes:  make(map[string]dockerVolumeInspectEntry),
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
		// losetup -c <loopDev> (refresh loop capacity after backing file resize)
		if len(cp) == 2 && cp[0] == "-c" {
			if _, ok := f.loopBackFile[cp[1]]; !ok {
				return nil, fmt.Errorf("losetup: %s not found", cp[1])
			}
			return nil, nil
		}
		// losetup -n -O BACK-FILE <loopDev>
		dev := cp[len(cp)-1]
		back, ok := f.loopBackFile[dev]
		if !ok {
			return nil, fmt.Errorf("losetup: %s not found", dev)
		}
		return []byte(back + "\n"), nil
	case "e2fsck":
		return nil, nil
	case "resize2fs":
		target := cp[len(cp)-1]
		imgPath := target
		if back, ok := f.loopBackFile[target]; ok {
			imgPath = back
		}
		if st, err := os.Lstat(imgPath); err == nil {
			f.dumpe2fsBytes = st.Size()
		}
		return nil, nil
	case "systemctl":
		if len(cp) >= 4 && cp[0] == "enable" && cp[1] == "--now" && cp[2] == "--" {
			unitName := cp[3]
			f.unitStates[unitName] = "active"
			if parsed, ok := f.findUnitOnDisk(unitName); ok {
				loopDev := fmt.Sprintf("/dev/loop%d", f.nextLoopIndex)
				f.nextLoopIndex++
				f.loopBackFile[loopDev] = parsed.What
				f.blkidByPath[loopDev] = fmt.Sprintf("TYPE=%s\nUUID=%s\n", f.blkidType, f.blkidUUID)
				f.mounted[parsed.Where] = MountInfo{
					Mounted: true,
					FSType:  parsed.Type,
					Source:  loopDev,
					Options: "rw,nosuid,nodev,relatime",
				}
			}
			return nil, nil
		}
		if len(cp) >= 4 && cp[0] == "disable" && cp[1] == "--now" && cp[2] == "--" {
			unitName := cp[3]
			f.unitStates[unitName] = "inactive"
			if parsed, ok := f.findUnitOnDisk(unitName); ok {
				delete(f.mounted, parsed.Where)
			}
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected systemctl args %v", cp)
	case "docker":
		return f.handleFakeDocker(cp)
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

func (f *fakeSystemOps) findUnitOnDisk(unitName string) (parsedMountUnit, bool) {
	for _, dir := range f.unitsDirs {
		if parsed, err := readAndParseMountUnit(filepath.Join(dir, unitName)); err == nil {
			return parsed, true
		}
	}
	return parsedMountUnit{}, false
}

func (f *fakeSystemOps) handleFakeDocker(args []string) ([]byte, error) {
	if len(args) < 3 || args[0] != "volume" {
		return nil, fmt.Errorf("unexpected docker args: %v", args)
	}
	switch args[1] {
	case "inspect":
		name := args[len(args)-1]
		vol, ok := f.dockerVolumes[name]
		if !ok {
			return nil, fmt.Errorf("Error: No such volume: %s", name)
		}
		raw, err := json.Marshal([]dockerVolumeInspectEntry{vol})
		return raw, err
	case "create":
		name := args[len(args)-1]
		entry := dockerVolumeInspectEntry{
			Name:    name,
			Driver:  "local",
			Options: make(map[string]string),
			Labels:  make(map[string]string),
		}
		for i := 2; i < len(args)-1; i++ {
			switch args[i] {
			case "--driver":
				if i+1 < len(args)-1 {
					entry.Driver = args[i+1]
					i++
				}
			case "--opt":
				if i+1 < len(args)-1 {
					if k, v, ok := strings.Cut(args[i+1], "="); ok {
						entry.Options[k] = v
					}
					i++
				}
			case "--label":
				if i+1 < len(args)-1 {
					if k, v, ok := strings.Cut(args[i+1], "="); ok {
						entry.Labels[k] = v
					}
					i++
				}
			}
		}
		f.dockerVolumes[name] = entry
		return []byte(name + "\n"), nil
	case "rm":
		name := args[len(args)-1]
		delete(f.dockerVolumes, name)
		return []byte(name + "\n"), nil
	default:
		return nil, fmt.Errorf("unexpected docker volume subcommand: %v", args)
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
	sys.unitsDirs = []string{unitsDir}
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

	// Verify exact safe argv invocations:
	// truncate -> mkfs.ext4 (-E root_owner=1000:1000) -> blkid -> dumpe2fs -> systemctl enable --now -> docker inspect -> docker create.
	wantCmds := []string{"truncate", "mkfs.ext4", "blkid", "dumpe2fs", "systemctl", "docker", "docker"}
	if got := sys.commandNames(); !slices.Equal(got, wantCmds) {
		t.Fatalf("commands = %v, want %v", got, wantCmds)
	}

	truncArgs := sys.cmds[0].Args
	if len(truncArgs) != 3 || truncArgs[0] != "-s" || truncArgs[1] != "17179869184" {
		t.Fatalf("unexpected truncate args: %v", truncArgs)
	}

	mkfsArgs := sys.cmds[1].Args
	if len(mkfsArgs) != 8 || mkfsArgs[0] != "-F" || mkfsArgs[1] != "-E" || mkfsArgs[2] != "root_owner=1000:1000" || mkfsArgs[3] != "-N" || mkfsArgs[4] != "524288" || mkfsArgs[5] != "-L" || mkfsArgs[6] != "bench-alice" {
		t.Fatalf("unexpected mkfs.ext4 args: %v", mkfsArgs)
	}

	expectedUnit, err := MountUnitName(receipt.MountTarget)
	if err != nil {
		t.Fatalf("MountUnitName: %v", err)
	}
	systemctlArgs := sys.cmds[4].Args
	wantSystemctlArgs := []string{"enable", "--now", "--", expectedUnit}
	if !slices.Equal(systemctlArgs, wantSystemctlArgs) {
		t.Fatalf("unexpected systemctl args: %v, want %v", systemctlArgs, wantSystemctlArgs)
	}

	dockerCreateArgs := sys.cmds[6].Args
	wantDockerCreate := []string{
		"volume", "create",
		"--driver", "local",
		"--opt", "type=none",
		"--opt", "o=bind",
		"--opt", "device=" + receipt.MountTarget,
		"--label", "anvil-bench.managed=true",
		"--label", "anvil-bench.sandbox_id=alice",
		"bench-alice",
	}
	if !slices.Equal(dockerCreateArgs, wantDockerCreate) {
		t.Fatalf("unexpected docker volume create args: %v, want %v", dockerCreateArgs, wantDockerCreate)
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

	// Second EnsureVolume call for same owner must be idempotent (no truncate/mkfs.ext4/systemctl/docker create/daemon-reload),
	// while verifying image geometry, existing mount loop identity, and Docker volume binding.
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
	if got := sys.commandNames(); !slices.Equal(got, []string{"blkid", "dumpe2fs", "losetup", "blkid", "docker"}) {
		t.Fatalf("reconcile commands = %v, want [blkid dumpe2fs losetup blkid docker]", got)
	}
	if sys.daemonReloads != 1 {
		t.Fatalf("reconcile triggered unexpected daemon-reload: %d", sys.daemonReloads)
	}

	// If unmounted later, reconcile reactivates PID 1 .mount unit via systemctl enable --now without reformatting.
	delete(sys.mounted, receipt.MountTarget)
	sys.cmds = nil
	remounted, err := mgr.EnsureVolume(ctx, req)
	if err != nil {
		t.Fatalf("EnsureVolume remount failed: %v", err)
	}
	if remounted.Created || !remounted.Mounted {
		t.Fatalf("unexpected remount receipt: %+v", remounted)
	}
	if got := sys.commandNames(); !slices.Equal(got, []string{"blkid", "dumpe2fs", "systemctl", "docker"}) {
		t.Fatalf("remount commands = %v, want [blkid dumpe2fs systemctl docker]", got)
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

	t.Run("mount failure rolls back fresh image and releases owners.json custody", func(t *testing.T) {
		root := t.TempDir()
		ownersPath := filepath.Join(root, "owners.json")
		sys := newFakeSystemOps()
		sawPreRenameOwner := false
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
				// owners.json MUST already be committed BEFORE mount runs (pre-rename custody).
				if mirror, err := db.ReadOwnersMirror(ownersPath); err == nil && mirror.Owners["alice"] == testAlicePrincipal {
					sawPreRenameOwner = true
				}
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
		if !sawPreRenameOwner {
			t.Fatal("owners.json must be committed under flock BEFORE mount runs")
		}
		imgPath := filepath.Join(root, "data", "anvil-bench", "volumes", "alice.ext4")
		if _, statErr := os.Lstat(imgPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("mount failure must remove fresh image %q, statErr=%v", imgPath, statErr)
		}
		mirror, readErr := db.ReadOwnersMirror(ownersPath)
		if readErr != nil {
			t.Fatalf("read rolled-back owners.json: %v", readErr)
		}
		if _, exists := mirror.Owners["alice"]; exists {
			t.Fatalf("mount failure rollback must release alice custody from owners.json, got %+v", mirror.Owners)
		}
	})

	t.Run("F-002: rollback preserves live mounted image and custody when umount/disable fails", func(t *testing.T) {
		root := t.TempDir()
		ownersPath := filepath.Join(root, "owners.json")
		unitsDir := filepath.Join(root, "systemd")
		dataRoot := filepath.Join(root, "data")
		mountTarget := filepath.Join(dataRoot, "anvil-bench", "mounts", "alice")
		sys := newFakeSystemOps()
		sys.unitsDirs = []string{unitsDir}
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
			case "systemctl":
				if len(args) >= 2 && args[0] == "enable" {
					sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
					return nil, nil
				}
				if len(args) >= 2 && args[0] == "disable" {
					return nil, errors.New("target is busy")
				}
				return nil, fmt.Errorf("unexpected systemctl args %v", args)
			case "docker":
				return nil, errors.New("docker daemon unavailable")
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
			t.Fatalf("expected joined umount/disable error, got %v", err)
		}
		// Backing image AND its owners.json custody MUST NOT be removed while mount target is still mounted!
		imgPath := filepath.Join(dataRoot, "anvil-bench", "volumes", "alice.ext4")
		if _, statErr := os.Lstat(imgPath); statErr != nil {
			t.Fatalf("live mounted image %q must be preserved when umount fails, statErr=%v", imgPath, statErr)
		}
		mirror, readErr := db.ReadOwnersMirror(ownersPath)
		if readErr != nil || mirror.Owners["alice"] != testAlicePrincipal {
			t.Fatalf("owners.json custody must be preserved when live image is kept: %+v err=%v", mirror, readErr)
		}
	})

	t.Run("F-002: rollback runs disable/umount with non-canceled context when caller cancels mid-flight", func(t *testing.T) {
		root := t.TempDir()
		ownersPath := filepath.Join(root, "owners.json")
		unitsDir := filepath.Join(root, "systemd")
		dataRoot := filepath.Join(root, "data")
		mountTarget := filepath.Join(dataRoot, "anvil-bench", "mounts", "alice")

		cancelCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		sys := newFakeSystemOps()
		sys.unitsDirs = []string{unitsDir}
		disableSawActiveCtx := false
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
			case "systemctl":
				if len(args) >= 2 && args[0] == "enable" {
					sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
					// Cancel caller context immediately after activation so docker volume inspect fails due to cancellation.
					cancel()
					return nil, nil
				}
				if len(args) >= 2 && args[0] == "disable" {
					if c.Err() == nil {
						disableSawActiveCtx = true
					}
					delete(sys.mounted, mountTarget)
					return nil, nil
				}
				return nil, fmt.Errorf("unexpected systemctl args %v", args)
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
		if !disableSawActiveCtx {
			t.Fatal("rollback systemctl disable --now must run with a non-canceled cleanup context")
		}
		imgPath := filepath.Join(dataRoot, "anvil-bench", "volumes", "alice.ext4")
		if _, statErr := os.Lstat(imgPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("after successful rollback disable/umount, fresh image %q should be removed, statErr=%v", imgPath, statErr)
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
		sys.unitsDirs = []string{unitsDir}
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

func TestEnsureVolumeRootOwnerPreRenameFlockCustodyAndCrashRecovery(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "provisioner", "owners.json")
	unitsDir := filepath.Join(root, "systemd")

	// Pre-populate bob in owners.json so we also verify UpdateOwnersMirror preserves concurrent owners.
	if err := db.WriteOwnersMirror(ownersPath, map[string]string{
		"bob": testBobPrincipal,
	}); err != nil {
		t.Fatalf("seed bob in owners.json: %v", err)
	}

	sys := newFakeSystemOps()
	sys.unitsDirs = []string{unitsDir}
	mgr := NewManager(sys)

	req := VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
		UnitsDir:       unitsDir,
	}
	norm, err := normalizeVolumeRequest(req)
	if err != nil {
		t.Fatalf("normalizeVolumeRequest: %v", err)
	}
	if err := ensureSecureDir(filepath.Dir(norm.ImagePath), 0o700); err != nil {
		t.Fatalf("ensure volumes dir: %v", err)
	}
	if err := ensureSecureDir(norm.MountTarget, 0o750); err != nil {
		t.Fatalf("ensure mounts dir: %v", err)
	}

	// Simulate crash (SIGKILL) right after createExt4Image completes and BEFORE mount/unit/docker run.
	if _, _, _, err := mgr.createExt4Image(ctx, norm, false); err != nil {
		t.Fatalf("createExt4Image: %v", err)
	}

	// Verify mkfs.ext4 used -E root_owner=1000:1000.
	foundRootOwner := false
	for _, cmd := range sys.cmds {
		if cmd.Name == "mkfs.ext4" {
			idx := slices.Index(cmd.Args, "-E")
			if idx >= 0 && idx+1 < len(cmd.Args) && cmd.Args[idx+1] == "root_owner=1000:1000" {
				foundRootOwner = true
			}
		}
	}
	if !foundRootOwner {
		t.Fatalf("mkfs.ext4 missing -E root_owner=1000:1000: %+v", sys.cmds)
	}

	// Verify owners.json ALREADY has alice (preserving bob) BEFORE mount ever runs,
	// and flock sidecar was created by db.UpdateOwnersMirror.
	mirror, err := db.ReadOwnersMirror(ownersPath)
	if err != nil {
		t.Fatalf("ReadOwnersMirror after createExt4Image: %v", err)
	}
	if mirror.Owners["alice"] != testAlicePrincipal || mirror.Owners["bob"] != testBobPrincipal {
		t.Fatalf("owners.json after pre-rename commit = %+v, want alice and bob", mirror.Owners)
	}
	lockPath := filepath.Join(filepath.Dir(ownersPath), "."+filepath.Base(ownersPath)+".lock")
	if _, statErr := os.Lstat(lockPath); statErr != nil {
		t.Fatalf("expected flock sidecar %q from db.UpdateOwnersMirror: %v", lockPath, statErr)
	}

	// Foreign principal attempting recovery after crash MUST fail closed with ErrOwnershipConflict.
	_, err = mgr.EnsureVolume(ctx, VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testBobPrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
		UnitsDir:       unitsDir,
	})
	if !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("bob crash recovery err = %v, want ErrOwnershipConflict", err)
	}

	// Rightful owner (alice) recovers cleanly without reformatting the existing ext4 image!
	sys.cmds = nil
	rec, err := mgr.EnsureVolume(ctx, req)
	if err != nil {
		t.Fatalf("alice crash recovery EnsureVolume failed: %v", err)
	}
	if rec.Created || !rec.Mounted || rec.FSUUID != testUUIDAlice {
		t.Fatalf("unexpected crash-recovered receipt: %+v", rec)
	}
	if slices.Contains(sys.commandNames(), "mkfs.ext4") || slices.Contains(sys.commandNames(), "truncate") {
		t.Fatalf("crash recovery must not reformat existing image: %v", sys.commandNames())
	}
}

func TestEnsureVolumeMonotonicExpansionAndShrinkForbidden(t *testing.T) {
	ctx := context.Background()
	const (
		sixteenGiB   int64 = 16 * 1024 * 1024 * 1024
		twentyFourGi int64 = 24 * 1024 * 1024 * 1024
		thirtyTwoGiB int64 = 32 * 1024 * 1024 * 1024
	)

	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	ownersPath := filepath.Join(root, "owners.json")
	unitsDir := filepath.Join(root, "systemd")

	sys := newFakeSystemOps()
	sys.unitsDirs = []string{unitsDir}
	mgr := NewManager(sys)

	req := VolumeRequest{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		DataRoot:       dataRoot,
		OwnersPath:     ownersPath,
		UnitsDir:       unitsDir,
		SizeBytes:      sixteenGiB,
	}
	rec, err := mgr.EnsureVolume(ctx, req)
	if err != nil {
		t.Fatalf("initial 16 GiB EnsureVolume: %v", err)
	}

	// 1. Online monotonic expansion while mounted (16 GiB -> 24 GiB):
	// truncate -> losetup -c -> resize2fs.
	sys.cmds = nil
	expandOnlineReq := req
	expandOnlineReq.SizeBytes = twentyFourGi
	recOnline, err := mgr.EnsureVolume(ctx, expandOnlineReq)
	if err != nil {
		t.Fatalf("online monotonic expansion 16->24 GiB failed: %v", err)
	}
	if recOnline.Created || recOnline.SizeBytes != twentyFourGi || recOnline.FSUUID != rec.FSUUID {
		t.Fatalf("unexpected online-expanded receipt: %+v", recOnline)
	}
	onlineCmds := sys.commandNames()
	if !slices.Contains(onlineCmds, "truncate") || !slices.Contains(onlineCmds, "losetup") || !slices.Contains(onlineCmds, "resize2fs") {
		t.Fatalf("online expansion commands missing truncate/losetup/resize2fs: %v", onlineCmds)
	}
	foundLosetupC := false
	for _, c := range sys.cmds {
		if c.Name == "losetup" && len(c.Args) == 2 && c.Args[0] == "-c" {
			foundLosetupC = true
		}
	}
	if !foundLosetupC {
		t.Fatalf("online expansion must invoke losetup -c <loopDev>: %+v", sys.cmds)
	}

	// 2. Offline monotonic expansion while unmounted (24 GiB -> 32 GiB):
	// truncate -> e2fsck -f -p -> resize2fs -> systemctl enable --now.
	delete(sys.mounted, rec.MountTarget)
	sys.cmds = nil
	expandOfflineReq := req
	expandOfflineReq.SizeBytes = thirtyTwoGiB
	recOffline, err := mgr.EnsureVolume(ctx, expandOfflineReq)
	if err != nil {
		t.Fatalf("offline monotonic expansion 24->32 GiB failed: %v", err)
	}
	if recOffline.Created || recOffline.SizeBytes != thirtyTwoGiB || recOffline.FSUUID != rec.FSUUID {
		t.Fatalf("unexpected offline-expanded receipt: %+v", recOffline)
	}
	offlineCmds := sys.commandNames()
	if !slices.Contains(offlineCmds, "truncate") || !slices.Contains(offlineCmds, "e2fsck") || !slices.Contains(offlineCmds, "resize2fs") {
		t.Fatalf("offline expansion commands missing truncate/e2fsck/resize2fs: %v", offlineCmds)
	}

	// 3. Shrinkage request (32 GiB -> 16 GiB) MUST fail closed with ErrVolumeShrinkForbidden
	// and execute zero commands.
	sys.cmds = nil
	shrinkReq := req
	shrinkReq.SizeBytes = sixteenGiB
	if _, err := mgr.EnsureVolume(ctx, shrinkReq); !errors.Is(err, ErrVolumeShrinkForbidden) {
		t.Fatalf("shrinkage err = %v, want ErrVolumeShrinkForbidden", err)
	}
	if len(sys.cmds) != 0 {
		t.Fatalf("shrinkage request must execute zero commands, got %+v", sys.cmds)
	}
}

func TestEnsureVolumeDockerVolumeBindingAndConflictFailClosed(t *testing.T) {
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
	vol, ok := sys.dockerVolumes["bench-alice"]
	if !ok {
		t.Fatal("expected docker volume bench-alice to be registered")
	}
	if vol.Driver != "local" || vol.Options["type"] != "none" || vol.Options["o"] != "bind" || vol.Options["device"] != rec.MountTarget {
		t.Fatalf("unexpected docker volume registration: %+v", vol)
	}

	// Mismatched bind device path -> fail closed with ErrVolumeFormatMismatch.
	sys.dockerVolumes["bench-alice"] = dockerVolumeInspectEntry{
		Name:   "bench-alice",
		Driver: "local",
		Options: map[string]string{
			"type":   "none",
			"o":      "bind",
			"device": filepath.Join(dataRoot, "anvil-bench", "mounts", "bob"),
		},
		Labels: map[string]string{"anvil-bench.sandbox_id": "alice"},
	}
	if _, err := mgr.EnsureVolume(ctx, req); !errors.Is(err, ErrVolumeFormatMismatch) {
		t.Fatalf("mismatched docker volume device err = %v, want ErrVolumeFormatMismatch", err)
	}

	// Foreign sandbox label -> fail closed with ErrOwnershipConflict.
	sys.dockerVolumes["bench-alice"] = dockerVolumeInspectEntry{
		Name:   "bench-alice",
		Driver: "local",
		Options: map[string]string{
			"type":   "none",
			"o":      "bind",
			"device": rec.MountTarget,
		},
		Labels: map[string]string{"anvil-bench.sandbox_id": "bob"},
	}
	if _, err := mgr.EnsureVolume(ctx, req); !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("foreign docker volume label err = %v, want ErrOwnershipConflict", err)
	}
}

func TestOSSystemOpsMountUnitActivationMockable(t *testing.T) {
	ctx := context.Background()
	var calls []recordedCmd

	ops := NewOSSystemOps()
	ops.cmdRunner = func(_ context.Context, _ []string, _ io.Writer, name string, args ...string) ([]byte, error) {
		calls = append(calls, recordedCmd{Name: name, Args: append([]string(nil), args...)})
		return nil, nil
	}

	unitName := `data-anvil\x2dbench-mounts-alice.mount`
	if err := ops.EnableAndStartMountUnit(ctx, unitName); err != nil {
		t.Fatalf("EnableAndStartMountUnit: %v", err)
	}
	if err := ops.DisableAndStopMountUnit(ctx, unitName); err != nil {
		t.Fatalf("DisableAndStopMountUnit: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 systemctl calls, got %+v", calls)
	}
	if calls[0].Name != "systemctl" || !slices.Equal(calls[0].Args, []string{"enable", "--now", "--", unitName}) {
		t.Fatalf("call[0] = %+v, want systemctl enable --now -- %s", calls[0], unitName)
	}
	if calls[1].Name != "systemctl" || !slices.Equal(calls[1].Args, []string{"disable", "--now", "--", unitName}) {
		t.Fatalf("call[1] = %+v, want systemctl disable --now -- %s", calls[1], unitName)
	}

	// Reject malformed unit names fail-closed.
	if err := ops.EnableAndStartMountUnit(ctx, "-evil.mount"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("malformed unit err = %v, want ErrInvalidInput", err)
	}
}

func TestEnsureVolumePartialExpansionRecoveryAfterPostTruncateFailure(t *testing.T) {
	ctx := context.Background()
	const (
		sixteenGiB   int64 = 16 * 1024 * 1024 * 1024
		twentyFourGi int64 = 24 * 1024 * 1024 * 1024
	)

	t.Run("online resize2fs failure after truncate resumes cleanly on retry", func(t *testing.T) {
		root := t.TempDir()
		dataRoot := filepath.Join(root, "data")
		ownersPath := filepath.Join(root, "owners.json")
		unitsDir := filepath.Join(root, "systemd")

		sys := newFakeSystemOps()
		sys.unitsDirs = []string{unitsDir}
		mgr := NewManager(sys)

		req := VolumeRequest{
			SandboxID:      "alice",
			OwnerPrincipal: testAlicePrincipal,
			DataRoot:       dataRoot,
			OwnersPath:     ownersPath,
			UnitsDir:       unitsDir,
			SizeBytes:      sixteenGiB,
		}
		rec, err := mgr.EnsureVolume(ctx, req)
		if err != nil {
			t.Fatalf("seed 16 GiB EnsureVolume: %v", err)
		}

		// Simulate transient resize2fs failure AFTER truncate enlarged the backing file to 24 GiB.
		failResize := true
		sys.cmdHandler = func(c context.Context, name string, args []string) ([]byte, error) {
			switch name {
			case "truncate":
				size, _ := strconv.ParseInt(args[1], 10, 64)
				return nil, os.Truncate(args[2], size)
			case "blkid":
				return []byte("TYPE=ext4\nUUID=" + testUUIDAlice + "\n"), nil
			case "dumpe2fs":
				return []byte(formatFakeDumpe2fs(sys.dumpe2fsInodes, sys.dumpe2fsBytes)), nil
			case "losetup":
				if len(args) == 2 && args[0] == "-c" {
					return nil, nil
				}
				return []byte(sys.loopBackFile[args[len(args)-1]] + "\n"), nil
			case "resize2fs":
				if failResize {
					return nil, errors.New("transient resize2fs io error")
				}
				if st, err := os.Lstat(rec.ImagePath); err == nil {
					sys.dumpe2fsBytes = st.Size()
				}
				return nil, nil
			case "docker":
				return sys.handleFakeDocker(args)
			default:
				return nil, fmt.Errorf("unexpected cmd %s %v", name, args)
			}
		}

		expandReq := req
		expandReq.SizeBytes = twentyFourGi
		if _, err := mgr.EnsureVolume(ctx, expandReq); err == nil || !strings.Contains(err.Error(), "transient resize2fs") {
			t.Fatalf("expected transient resize2fs failure, got %v", err)
		}

		// Backing file is already 24 GiB while superblock is still 16 GiB and .resize-alice.lock exists.
		st, err := os.Lstat(rec.ImagePath)
		if err != nil || st.Size() != twentyFourGi {
			t.Fatalf("post-truncate image size = %v err=%v, want %d", st, err, twentyFourGi)
		}
		rLock := resizeLockPath(rec.ImagePath, "alice")
		if _, err := os.Lstat(rLock); err != nil {
			t.Fatalf("expected resize intent lock %q to remain after partial resize failure: %v", rLock, err)
		}

		// Retry with the same 24 GiB target MUST resume without re-truncating and clear .resize-alice.lock.
		failResize = false
		sys.cmds = nil
		resumed, err := mgr.EnsureVolume(ctx, expandReq)
		if err != nil {
			t.Fatalf("retry EnsureVolume after post-truncate failure failed: %v", err)
		}
		if resumed.SizeBytes != twentyFourGi || resumed.FSUUID != testUUIDAlice {
			t.Fatalf("unexpected resumed receipt: %+v", resumed)
		}
		if slices.Contains(sys.commandNames(), "truncate") {
			t.Fatalf("resumed expansion at same size should skip redundant truncate: %v", sys.commandNames())
		}
		if !slices.Contains(sys.commandNames(), "resize2fs") {
			t.Fatalf("resumed expansion must execute resize2fs: %v", sys.commandNames())
		}
		if _, err := os.Lstat(rLock); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("resize lock %q should be removed after resumed expansion succeeds, err=%v", rLock, err)
		}
	})

	t.Run("offline e2fsck failure after truncate resumes cleanly on retry", func(t *testing.T) {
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
			SizeBytes:      sixteenGiB,
		}
		rec, err := mgr.EnsureVolume(ctx, req)
		if err != nil {
			t.Fatalf("seed 16 GiB EnsureVolume: %v", err)
		}
		delete(sys.mounted, rec.MountTarget)

		failFsck := true
		sys.cmdHandler = func(_ context.Context, name string, args []string) ([]byte, error) {
			switch name {
			case "truncate":
				size, _ := strconv.ParseInt(args[1], 10, 64)
				return nil, os.Truncate(args[2], size)
			case "blkid":
				return []byte("TYPE=ext4\nUUID=" + testUUIDAlice + "\n"), nil
			case "dumpe2fs":
				return []byte(formatFakeDumpe2fs(sys.dumpe2fsInodes, sys.dumpe2fsBytes)), nil
			case "e2fsck":
				if failFsck {
					return nil, errors.New("e2fsck interrupted")
				}
				return nil, nil
			case "resize2fs":
				if st, err := os.Lstat(rec.ImagePath); err == nil {
					sys.dumpe2fsBytes = st.Size()
				}
				return nil, nil
			case "mount":
				sys.mounted[args[5]] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
				return nil, nil
			case "docker":
				return sys.handleFakeDocker(args)
			default:
				return nil, fmt.Errorf("unexpected cmd %s %v", name, args)
			}
		}

		expandReq := req
		expandReq.SizeBytes = twentyFourGi
		if _, err := mgr.EnsureVolume(ctx, expandReq); err == nil {
			t.Fatal("expected e2fsck error on first expansion attempt")
		}

		failFsck = false
		sys.cmds = nil
		resumed, err := mgr.EnsureVolume(ctx, expandReq)
		if err != nil {
			t.Fatalf("offline retry EnsureVolume failed: %v", err)
		}
		if resumed.SizeBytes != twentyFourGi {
			t.Fatalf("resumed offline SizeBytes = %d, want %d", resumed.SizeBytes, twentyFourGi)
		}
		if !slices.Contains(sys.commandNames(), "e2fsck") || !slices.Contains(sys.commandNames(), "resize2fs") {
			t.Fatalf("offline resume must run e2fsck and resize2fs: %v", sys.commandNames())
		}
	})
}

func TestEnsureVolumeFailedEnableAndStartUnitRollbackSafety(t *testing.T) {
	ctx := context.Background()

	t.Run("failed enable --now still calls disable --now and cleans up when unmounted", func(t *testing.T) {
		root := t.TempDir()
		dataRoot := filepath.Join(root, "data")
		ownersPath := filepath.Join(root, "owners.json")
		unitsDir := filepath.Join(root, "systemd")

		sys := newFakeSystemOps()
		sys.unitsDirs = []string{unitsDir}
		sawDisable := false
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
			case "systemctl":
				if len(args) >= 2 && args[0] == "enable" {
					return nil, errors.New("systemctl enable --now failed after symlink")
				}
				if len(args) >= 2 && args[0] == "disable" {
					sawDisable = true
					return nil, nil
				}
				return nil, fmt.Errorf("unexpected systemctl args %v", args)
			default:
				return nil, fmt.Errorf("unexpected cmd %s %v", name, args)
			}
		}

		mgr := NewManager(sys)
		if _, err := mgr.EnsureVolume(ctx, VolumeRequest{
			SandboxID:      "alice",
			OwnerPrincipal: testAlicePrincipal,
			DataRoot:       dataRoot,
			OwnersPath:     ownersPath,
			UnitsDir:       unitsDir,
		}); err == nil {
			t.Fatal("expected enable --now failure")
		}
		if !sawDisable {
			t.Fatal("rollbackFresh must invoke systemctl disable --now when enable --now fails")
		}
		imgPath := filepath.Join(dataRoot, "anvil-bench", "volumes", "alice.ext4")
		if _, err := os.Lstat(imgPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unmounted fresh image %q should be cleaned up, err=%v", imgPath, err)
		}
		unitEntries, _ := os.ReadDir(unitsDir)
		if len(unitEntries) != 0 {
			t.Fatalf("unmounted fresh unit should be removed, found %v", unitEntries)
		}
	})

	t.Run("enable --now timeout after mounting preserves unit, image, and custody if disable fails", func(t *testing.T) {
		root := t.TempDir()
		dataRoot := filepath.Join(root, "data")
		ownersPath := filepath.Join(root, "owners.json")
		unitsDir := filepath.Join(root, "systemd")
		mountTarget := filepath.Join(dataRoot, "anvil-bench", "mounts", "alice")

		sys := newFakeSystemOps()
		sys.unitsDirs = []string{unitsDir}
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
			case "systemctl":
				if len(args) >= 2 && args[0] == "enable" {
					// Simulate mount succeeding right as systemctl times out.
					sys.mounted[mountTarget] = MountInfo{Mounted: true, FSType: "ext4", Source: "/dev/loop0", Options: "rw,nosuid,nodev"}
					return nil, context.DeadlineExceeded
				}
				if len(args) >= 2 && args[0] == "disable" {
					return nil, errors.New("target is busy")
				}
				return nil, fmt.Errorf("unexpected systemctl args %v", args)
			default:
				return nil, fmt.Errorf("unexpected cmd %s %v", name, args)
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
			t.Fatalf("expected joined target is busy rollback error, got %v", err)
		}
		imgPath := filepath.Join(dataRoot, "anvil-bench", "volumes", "alice.ext4")
		if _, statErr := os.Lstat(imgPath); statErr != nil {
			t.Fatalf("actively mounted image %q must be preserved, statErr=%v", imgPath, statErr)
		}
		unitEntries, _ := os.ReadDir(unitsDir)
		if len(unitEntries) != 1 {
			t.Fatalf("actively mounted unit file must be preserved, found %v", unitEntries)
		}
		mirror, readErr := db.ReadOwnersMirror(ownersPath)
		if readErr != nil || mirror.Owners["alice"] != testAlicePrincipal {
			t.Fatalf("custody must be preserved for mounted image, mirror=%+v err=%v", mirror, readErr)
		}
	})
}
