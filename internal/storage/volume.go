package storage

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fakoli/anvil-bench/internal/db"
)

const (
	// DefaultVolumeSizeBytes is the default 16 GiB guest ext4 volume size (D002).
	DefaultVolumeSizeBytes int64 = 17179869184

	// DefaultVolumeInodeLimit is the default 524,288 inode ceiling for guest ext4 volumes (D002).
	DefaultVolumeInodeLimit int64 = 524288

	// DefaultMinHostFreeBytes is the default 24 GiB minimum free-space floor on /data.
	DefaultMinHostFreeBytes int64 = 25769803776

	// RequiredMountOptions are the baseline ext4 loop mount options enforcing nosuid and nodev.
	RequiredMountOptions = "loop,nosuid,nodev"

	// DefaultVolumeRootOwner sets the ext4 root directory UID:GID at format time so
	// unprivileged guest UID/GID 1000 can write /sandbox/data immediately on first boot.
	DefaultVolumeRootOwner = "1000:1000"

	// MinVolumeSizeBytes matches contracts/bench-manifest.schema.json (4 GiB minimum).
	MinVolumeSizeBytes int64 = 4294967296

	// MinVolumeInodeLimit matches contracts/bench-manifest.schema.json (65,536 minimum).
	MinVolumeInodeLimit int64 = 65536

	// maxMountUnitFileBytes bounds systemd .mount unit reads during inspection and pruning.
	maxMountUnitFileBytes int64 = 64 * 1024

	// maxExt4LabelBytes is the Linux ext4 superblock volume label limit.
	maxExt4LabelBytes = 16

	// ext4BlockAlignBytes is the 4 KiB ext4 block alignment required for SizeBytes.
	ext4BlockAlignBytes int64 = 4096

	// rollbackTimeout bounds cleanup unmount/reload operations when the caller context is canceled.
	rollbackTimeout = 10 * time.Second

	mountUnitManagedHeader   = "X-Anvil-Bench-Managed"
	mountUnitSandboxIDHeader = "X-Anvil-Bench-Sandbox-ID"
	simpleMountUnitPrefix    = "anvil-bench-"
	mountUnitSuffix          = ".mount"
	resizeLockPrefix         = ".resize-"
	resizeLockSuffix         = ".lock"
)

var (
	// ErrInvalidInput indicates malformed, missing, or out-of-range volume parameters.
	ErrInvalidInput = errors.New("invalid volume input")

	// ErrSymlinkPath indicates a symlink was encountered in a target path or ancestor directory.
	ErrSymlinkPath = errors.New("symlink path is forbidden")

	// ErrOwnershipConflict indicates a sandbox_id, volume image, mount target, or unit is
	// owned by another principal, unbound to the requested sandbox, or lacks custody proof.
	ErrOwnershipConflict = errors.New("volume ownership conflict")

	// ErrInsufficientSpace indicates host free space on the data root is below the configured floor.
	ErrInsufficientSpace = errors.New("insufficient host free space")

	// ErrMountOptionsInvalid indicates mount options violate required loop/nosuid/nodev hardening.
	ErrMountOptionsInvalid = errors.New("invalid mount options: nosuid and nodev are required")

	// ErrVolumeFormatMismatch indicates an existing volume image or mount fails ext4/geometry/identity checks.
	ErrVolumeFormatMismatch = errors.New("volume filesystem format mismatch")

	// ErrVolumeShrinkForbidden indicates a caller requested shrinking an existing ext4 volume.
	ErrVolumeShrinkForbidden = errors.New("volume shrinkage is forbidden")
)

// MountInfo describes an exact active mountpoint inspected from /proc/self/mountinfo.
type MountInfo struct {
	Mounted bool
	FSType  string
	Source  string
	Options string
}

// SystemOps abstracts host filesystem, block-tool, mount-state, and systemd operations
// so volume management can be unit-tested offline without root privileges or real loop mounts.
type SystemOps interface {
	// FreeBytes returns available unprivileged bytes on the filesystem backing path.
	FreeBytes(ctx context.Context, path string) (int64, error)

	// RunCommand executes a host binary directly with explicit argv (never via a shell)
	// and returns its standard output.
	RunCommand(ctx context.Context, name string, args ...string) ([]byte, error)

	// IsMounted inspects whether mountTarget is an exact active mountpoint and returns its
	// filesystem type, backing source device, and active kernel mount options.
	IsMounted(ctx context.Context, mountTarget string) (MountInfo, error)

	// UnitActiveState returns a systemd unit's ActiveState (for example "inactive" or "active").
	UnitActiveState(ctx context.Context, unitName string) (string, error)

	// RemoveUnitFile removes a verified-retired systemd .mount unit file.
	RemoveUnitFile(ctx context.Context, path string) error

	// DaemonReload reloads systemd unit definitions after writing or pruning unit files.
	DaemonReload(ctx context.Context) error
}

// MountUnitActivator is an optional extension to SystemOps that activates and
// deactivates systemd .mount units in PID 1's mount namespace so mounts survive
// provisioner restarts and stay visible to Docker/OpenShell and backups.
type MountUnitActivator interface {
	EnableAndStartMountUnit(ctx context.Context, unitName string) error
	DisableAndStopMountUnit(ctx context.Context, unitName string) error
}

// OSSystemOps implements SystemOps against the live Linux host.
type OSSystemOps struct {
	mountinfoPath string
	cmdRunner     func(ctx context.Context, env []string, stdout io.Writer, name string, args ...string) ([]byte, error)
}

// NewOSSystemOps constructs the default Linux SystemOps implementation.
func NewOSSystemOps() *OSSystemOps {
	return &OSSystemOps{
		mountinfoPath: "/proc/self/mountinfo",
	}
}

// FreeBytes returns available unprivileged bytes on the filesystem backing path.
func (o *OSSystemOps) FreeBytes(ctx context.Context, path string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	absPath, err := validatePathSyntax(path)
	if err != nil {
		return 0, err
	}
	if err := rejectSymlinkDir(absPath); err != nil {
		return 0, err
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs(absPath, &st); err != nil {
		return 0, fmt.Errorf("statfs %q: %w", absPath, err)
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("statfs %q returned invalid block size %d", absPath, st.Bsize)
	}
	bsize := uint64(st.Bsize)
	bavail := uint64(st.Bavail)
	if bavail > uint64(math.MaxInt64)/bsize {
		return math.MaxInt64, nil
	}
	return int64(bavail * bsize), nil
}

// RunCommand runs name directly via exec.CommandContext with explicit argv (never a shell).
func (o *OSSystemOps) RunCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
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

	if o.cmdRunner != nil {
		return o.cmdRunner(ctx, nil, nil, name, args...)
	}

	cmd := exec.CommandContext(ctx, name, args...)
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

// IsMounted checks /proc/self/mountinfo for an exact mountpoint match on mountTarget.
func (o *OSSystemOps) IsMounted(ctx context.Context, mountTarget string) (MountInfo, error) {
	if err := ctx.Err(); err != nil {
		return MountInfo{}, err
	}
	absTarget, err := validatePathSyntax(mountTarget)
	if err != nil {
		return MountInfo{}, err
	}
	mountinfo := o.mountinfoPath
	if mountinfo == "" {
		mountinfo = "/proc/self/mountinfo"
	}
	f, err := os.Open(mountinfo)
	if err != nil {
		return MountInfo{}, fmt.Errorf("open %q: %w", mountinfo, err)
	}
	defer func() { _ = f.Close() }()
	return parseMountinfoExact(f, absTarget)
}

// UnitActiveState queries systemd for the ActiveState of a .mount unit.
func (o *OSSystemOps) UnitActiveState(ctx context.Context, unitName string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := validateUnitName(unitName); err != nil {
		return "", err
	}
	out, err := o.RunCommand(ctx, "systemctl", "show", "--property=ActiveState", "--value", "--", unitName)
	if err != nil {
		return "", err
	}
	state := strings.TrimSpace(string(out))
	if state == "" {
		return "", fmt.Errorf("systemctl returned empty ActiveState for %q", unitName)
	}
	return state, nil
}

// RemoveUnitFile verifies path is a regular non-symlink .mount file and removes it safely.
func (o *OSSystemOps) RemoveUnitFile(ctx context.Context, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	absPath, err := validateFilePath(path)
	if err != nil {
		return err
	}
	if err := validateUnitName(filepath.Base(absPath)); err != nil {
		return err
	}
	if err := rejectSymlinkTargetAndDir(absPath, filepath.Dir(absPath)); err != nil {
		return err
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return fmt.Errorf("lstat unit file %q: %w", absPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: unit file %q is a symlink", ErrSymlinkPath, absPath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: unit file %q is not a regular file", ErrInvalidInput, absPath)
	}
	if err := os.Remove(absPath); err != nil {
		return fmt.Errorf("remove retired unit %q: %w", absPath, err)
	}
	if err := syncDir(filepath.Dir(absPath)); err != nil {
		return fmt.Errorf("sync units directory %q: %w", filepath.Dir(absPath), err)
	}
	return nil
}

// DaemonReload invokes systemctl daemon-reload.
func (o *OSSystemOps) DaemonReload(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := o.RunCommand(ctx, "systemctl", "daemon-reload")
	return err
}

// EnableAndStartMountUnit activates a systemd .mount unit in PID 1's mount namespace.
func (o *OSSystemOps) EnableAndStartMountUnit(ctx context.Context, unitName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateUnitName(unitName); err != nil {
		return err
	}
	_, err := o.RunCommand(ctx, "systemctl", "enable", "--now", "--", unitName)
	return err
}

// DisableAndStopMountUnit deactivates a systemd .mount unit in PID 1's mount namespace.
func (o *OSSystemOps) DisableAndStopMountUnit(ctx context.Context, unitName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateUnitName(unitName); err != nil {
		return err
	}
	_, err := o.RunCommand(ctx, "systemctl", "disable", "--now", "--", unitName)
	return err
}

// VolumeRequest describes a guest persistent ext4 volume to create or reconcile.
type VolumeRequest struct {
	SandboxID        string
	OwnerPrincipal   string
	VolumeName       string
	DataRoot         string
	ImagePath        string
	MountTarget      string
	OwnersPath       string
	UnitsDir         string
	SizeBytes        int64
	InodeLimit       int64
	MinHostFreeBytes int64
	MountOptions     string
}

// VolumeReceipt records the verified state of an ensured guest ext4 volume.
type VolumeReceipt struct {
	SandboxID      string `json:"sandbox_id"`
	VolumeName     string `json:"volume_name"`
	FSUUID         string `json:"fs_uuid"`
	ImagePath      string `json:"image_path"`
	MountTarget    string `json:"mount_target"`
	MountOptions   string `json:"mount_options"`
	SizeBytes      int64  `json:"size_bytes"`
	InodeLimit     int64  `json:"inode_limit"`
	OwnerPrincipal string `json:"owner_principal"`
	UnitName       string `json:"unit_name,omitempty"`
	Created        bool   `json:"created"`
	Mounted        bool   `json:"mounted"`
}

// DBReceipt converts a storage VolumeReceipt into a control-plane db.VolumeReceipt.
func (r VolumeReceipt) DBReceipt() db.VolumeReceipt {
	return db.VolumeReceipt{
		SandboxID:      r.SandboxID,
		VolumeName:     r.VolumeName,
		FSUUID:         r.FSUUID,
		ImagePath:      r.ImagePath,
		MountTarget:    r.MountTarget,
		SizeBytes:      r.SizeBytes,
		InodeLimit:     r.InodeLimit,
		OwnerPrincipal: r.OwnerPrincipal,
	}
}

// SkippedMountUnit explains why a .mount entry in unitsDir was preserved rather than pruned.
type SkippedMountUnit struct {
	UnitName string `json:"unit_name"`
	Path     string `json:"path"`
	Reason   string `json:"reason"`
}

// PruneResult summarizes retired .mount units removed and entries skipped fail-closed.
type PruneResult struct {
	Pruned  []string           `json:"pruned"`
	Skipped []SkippedMountUnit `json:"skipped"`
}

// Manager manages loop-backed 16 GiB ext4 guest volumes, owners.json custody, and mount pruning.
type Manager struct {
	mu  sync.Mutex
	sys SystemOps
}

// NewManager constructs a volume Manager using sys (defaulting to OSSystemOps if nil).
func NewManager(sys SystemOps) *Manager {
	if sys == nil {
		sys = NewOSSystemOps()
	}
	return &Manager{sys: sys}
}

// EnsureVolume idempotently creates or reconciles a 16 GiB / 524,288-inode ext4 guest volume
// with strict owners.json custody, /data free-space floor enforcement, nosuid/nodev mount
// hardening, and atomic 0600 ownership persistence.
func (m *Manager) EnsureVolume(ctx context.Context, req VolumeRequest) (VolumeReceipt, error) {
	if err := ctx.Err(); err != nil {
		return VolumeReceipt{}, err
	}

	norm, err := normalizeVolumeRequest(req)
	if err != nil {
		return VolumeReceipt{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Fail closed on symlinks across every involved path before inspecting or mutating state.
	if err := rejectSymlinkDir(norm.DataRoot); err != nil {
		return VolumeReceipt{}, err
	}
	if err := rejectSymlinkTargetAndDir(norm.ImagePath, filepath.Dir(norm.ImagePath)); err != nil {
		return VolumeReceipt{}, err
	}
	if err := rejectSymlinkDir(norm.MountTarget); err != nil {
		return VolumeReceipt{}, err
	}
	if err := rejectSymlinkTargetAndDir(norm.OwnersPath, filepath.Dir(norm.OwnersPath)); err != nil {
		return VolumeReceipt{}, err
	}
	if norm.UnitsDir != "" {
		if err := rejectSymlinkDir(norm.UnitsDir); err != nil {
			return VolumeReceipt{}, err
		}
	}

	// Bind explicit ImagePath and MountTarget to DataRoot and SandboxID so custody cannot be bypassed
	// by supplying another sandbox's image or mount path under an already-owned sandbox_id.
	if err := verifySandboxPathBinding(norm); err != nil {
		return VolumeReceipt{}, err
	}

	// Step 1: Enforce owners.json custody BEFORE checking space or mutating any image/file.
	alreadyOwned, err := checkOwnersCustody(norm.OwnersPath, norm.SandboxID, norm.OwnerPrincipal)
	if err != nil {
		return VolumeReceipt{}, err
	}

	imageExists, err := regularFileExistsNoSymlink(norm.ImagePath)
	if err != nil {
		return VolumeReceipt{}, err
	}
	if imageExists && !alreadyOwned {
		return VolumeReceipt{}, fmt.Errorf(
			"%w: existing volume image %q has no recorded owner for sandbox %q in owners.json",
			ErrOwnershipConflict,
			norm.ImagePath,
			norm.SandboxID,
		)
	}

	// Step 2: Enforce /data free-space floor fail-closed.
	spaceCheckPath, err := deepestExistingAncestor(norm.DataRoot)
	if err != nil {
		return VolumeReceipt{}, err
	}
	freeBytes, err := m.sys.FreeBytes(ctx, spaceCheckPath)
	if err != nil {
		return VolumeReceipt{}, fmt.Errorf("check host free space at %q: %w", spaceCheckPath, err)
	}
	if freeBytes < norm.MinHostFreeBytes {
		return VolumeReceipt{}, fmt.Errorf(
			"%w: %q has %d bytes free, below required floor of %d bytes",
			ErrInsufficientSpace,
			spaceCheckPath,
			freeBytes,
			norm.MinHostFreeBytes,
		)
	}

	// Step 3: Ensure required host directories exist without symlinks.
	if err := ensureSecureDir(filepath.Dir(norm.ImagePath), 0o700); err != nil {
		return VolumeReceipt{}, err
	}
	if err := ensureSecureDir(norm.MountTarget, 0o750); err != nil {
		return VolumeReceipt{}, err
	}

	// Step 4: Idempotently create/format ext4 image (committing owners.json under flock
	// BEFORE atomic rename), verify existing ext4 geometry, or monotonically expand it.
	var (
		fsUUID           string
		verifiedSize     int64
		verifiedInode    int64
		created          bool
		committedCustody bool
	)
	if !imageExists {
		fsUUID, verifiedSize, verifiedInode, err = m.createExt4Image(ctx, norm, alreadyOwned)
		if err != nil {
			return VolumeReceipt{}, err
		}
		created = true
		committedCustody = !alreadyOwned
	} else {
		fsUUID, verifiedSize, verifiedInode, err = m.reconcileOrExpandExt4Image(ctx, norm)
		if err != nil {
			return VolumeReceipt{}, err
		}
	}

	var (
		weMounted        bool
		weActivatedUnit  bool
		unitName         string
		newUnitPath      string
		createdDockerVol bool
	)
	rollbackFresh := func(cause error) error {
		var rollbackErrs []error
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()

		if createdDockerVol {
			if _, rmVolErr := m.sys.RunCommand(rollbackCtx, "docker", "volume", "rm", norm.VolumeName); rmVolErr != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("rollback docker volume %q: %w", norm.VolumeName, rmVolErr))
			}
		}

		safeToRemoveImage := !weMounted && !weActivatedUnit
		if weMounted || weActivatedUnit {
			var umountErr error
			if weActivatedUnit && unitName != "" {
				umountErr = m.disableAndStopMountUnit(rollbackCtx, unitName)
			} else {
				_, umountErr = m.sys.RunCommand(rollbackCtx, "umount", norm.MountTarget)
			}
			// Always confirm MountTarget is unmounted before touching the unit file or backing image.
			info, checkErr := m.sys.IsMounted(rollbackCtx, norm.MountTarget)
			switch {
			case checkErr != nil:
				if umountErr != nil {
					rollbackErrs = append(rollbackErrs, fmt.Errorf(
						"rollback umount %q failed (preserving image %q): %w",
						norm.MountTarget,
						norm.ImagePath,
						umountErr,
					))
				}
				rollbackErrs = append(rollbackErrs, fmt.Errorf("rollback mount verification for %q failed: %w", norm.MountTarget, checkErr))
			case info.Mounted:
				if umountErr != nil {
					rollbackErrs = append(rollbackErrs, fmt.Errorf(
						"rollback umount %q failed (preserving image %q): %w",
						norm.MountTarget,
						norm.ImagePath,
						umountErr,
					))
				} else {
					rollbackErrs = append(rollbackErrs, fmt.Errorf(
						"rollback mount target %q remains mounted (preserving image %q)",
						norm.MountTarget,
						norm.ImagePath,
					))
				}
			default:
				safeToRemoveImage = true
			}
		}

		if newUnitPath != "" && safeToRemoveImage {
			if rmUnitErr := os.Remove(newUnitPath); rmUnitErr != nil && !errors.Is(rmUnitErr, os.ErrNotExist) {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("rollback remove unit %q: %w", newUnitPath, rmUnitErr))
			} else if rmUnitErr == nil {
				if syncErr := syncDir(filepath.Dir(newUnitPath)); syncErr != nil {
					rollbackErrs = append(rollbackErrs, fmt.Errorf("rollback sync units dir: %w", syncErr))
				}
				if reloadErr := m.sys.DaemonReload(rollbackCtx); reloadErr != nil {
					rollbackErrs = append(rollbackErrs, fmt.Errorf("rollback daemon-reload after removing %q: %w", newUnitPath, reloadErr))
				}
			}
		}

		if created && safeToRemoveImage {
			if rmImgErr := os.Remove(norm.ImagePath); rmImgErr != nil && !errors.Is(rmImgErr, os.ErrNotExist) {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("rollback remove image %q: %w", norm.ImagePath, rmImgErr))
			} else if committedCustody {
				if relErr := releaseOwnerCustody(norm.OwnersPath, norm.SandboxID, norm.OwnerPrincipal); relErr != nil {
					rollbackErrs = append(rollbackErrs, fmt.Errorf("rollback owners.json custody for %q: %w", norm.SandboxID, relErr))
				}
			}
		}

		if len(rollbackErrs) == 0 {
			return cause
		}
		return errors.Join(append([]error{cause}, rollbackErrs...)...)
	}

	// Step 5: When UnitsDir is configured, ensure the canonical systemd .mount unit exists
	// BEFORE mounting so PID 1 activates and owns the loop mount in the host mount namespace.
	if norm.UnitsDir != "" {
		var wroteNewUnit bool
		unitName, wroteNewUnit, err = m.ensureMountUnit(ctx, norm)
		if err != nil {
			if created {
				return VolumeReceipt{}, rollbackFresh(err)
			}
			return VolumeReceipt{}, err
		}
		if wroteNewUnit {
			newUnitPath = filepath.Join(norm.UnitsDir, unitName)
		}
	}

	// Step 6: Verify existing mount fstype/source/options (recovering any stale .freeze-<id>.lock)
	// or activate the PID 1 .mount unit via systemctl enable --now (falling back to direct mount
	// only when UnitsDir is omitted).
	mountInfo, err := m.sys.IsMounted(ctx, norm.MountTarget)
	if err != nil {
		cause := fmt.Errorf("check mount state for %q: %w", norm.MountTarget, err)
		if created {
			return VolumeReceipt{}, rollbackFresh(cause)
		}
		return VolumeReceipt{}, cause
	}
	if mountInfo.Mounted {
		if _, recErr := m.recoverStaleFreezeUnlocked(ctx, norm.MountTarget, norm.SandboxID); recErr != nil {
			if created {
				return VolumeReceipt{}, rollbackFresh(recErr)
			}
			return VolumeReceipt{}, recErr
		}
		if err := m.verifyExistingMount(ctx, norm, fsUUID, mountInfo); err != nil {
			if created {
				return VolumeReceipt{}, rollbackFresh(err)
			}
			return VolumeReceipt{}, err
		}
	} else if norm.UnitsDir != "" {
		// Mark activation attempt BEFORE calling systemctl enable --now so rollbackFresh
		// always runs disable --now and checks IsMounted if activation fails or times out.
		weMounted = true
		weActivatedUnit = true
		if err := m.enableAndStartMountUnit(ctx, unitName); err != nil {
			cause := fmt.Errorf("activate mount unit %q for %q: %w", unitName, norm.MountTarget, err)
			if created {
				return VolumeReceipt{}, rollbackFresh(cause)
			}
			return VolumeReceipt{}, cause
		}
	} else {
		if _, err := m.sys.RunCommand(
			ctx,
			"mount",
			"-t", "ext4",
			"-o", norm.MountOptions,
			norm.ImagePath,
			norm.MountTarget,
		); err != nil {
			cause := fmt.Errorf("mount ext4 volume %q at %q: %w", norm.ImagePath, norm.MountTarget, err)
			if created {
				return VolumeReceipt{}, rollbackFresh(cause)
			}
			return VolumeReceipt{}, cause
		}
		weMounted = true
	}

	// Step 7: Register local bind-backed Docker named volume bench-<id> bound to MountTarget.
	createdDockerVol, err = m.ensureDockerVolume(ctx, norm)
	if err != nil {
		if created {
			return VolumeReceipt{}, rollbackFresh(err)
		}
		return VolumeReceipt{}, err
	}

	return VolumeReceipt{
		SandboxID:      norm.SandboxID,
		VolumeName:     norm.VolumeName,
		FSUUID:         fsUUID,
		ImagePath:      norm.ImagePath,
		MountTarget:    norm.MountTarget,
		MountOptions:   norm.MountOptions,
		SizeBytes:      verifiedSize,
		InodeLimit:     verifiedInode,
		OwnerPrincipal: norm.OwnerPrincipal,
		UnitName:       unitName,
		Created:        created,
		Mounted:        true,
	}, nil
}

// PruneRetiredMounts removes ONLY systemd .mount units in unitsDir that are positively
// verified as retired: regular non-symlink files matching Anvil Bench mount naming with
// affirmative X-Anvil-Bench-Managed=true and matching X-Anvil-Bench-Sandbox-ID headers,
// consistent [Mount] metadata, not owned by any active sandbox, systemd ActiveState == "inactive",
// and not currently mounted. Any active, mounted, symlinked, unmanaged, or ambiguous unit is
// preserved fail-closed.
func (m *Manager) PruneRetiredMounts(ctx context.Context, unitsDir string, activeSandboxes []string) (PruneResult, error) {
	if err := ctx.Err(); err != nil {
		return PruneResult{}, err
	}

	absDir, err := validatePathSyntax(unitsDir)
	if err != nil {
		return PruneResult{}, err
	}
	if err := rejectSymlinkDir(absDir); err != nil {
		return PruneResult{}, err
	}
	dirInfo, err := os.Lstat(absDir)
	if err != nil {
		return PruneResult{}, fmt.Errorf("lstat units dir %q: %w", absDir, err)
	}
	if !dirInfo.IsDir() {
		return PruneResult{}, fmt.Errorf("%w: units dir %q is not a directory", ErrInvalidInput, absDir)
	}

	activeSet := make(map[string]struct{}, len(activeSandboxes))
	for _, id := range activeSandboxes {
		if !IsValidSandboxID(id) {
			return PruneResult{}, fmt.Errorf("%w: invalid active sandbox_id %q", ErrInvalidInput, id)
		}
		activeSet[id] = struct{}{}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// os.ReadDir returns directory entries already sorted lexicographically by filename.
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return PruneResult{}, fmt.Errorf("read units dir %q: %w", absDir, err)
	}

	var (
		res       PruneResult
		checkErrs []error
	)

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return res, err
		}

		unitName := entry.Name()
		if !strings.HasSuffix(unitName, mountUnitSuffix) {
			continue
		}

		unitPath := filepath.Join(absDir, unitName)
		sandboxID, isPathEscaped, managedName := parseManagedMountUnitName(unitName)
		if !managedName {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "unmanaged",
			})
			continue
		}

		// Never follow symlinks; fail closed on any symlink or non-regular entry.
		info, err := os.Lstat(unitPath)
		if err != nil {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "lstat_error",
			})
			checkErrs = append(checkErrs, fmt.Errorf("lstat %q: %w", unitPath, err))
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "symlink",
			})
			continue
		}
		if !info.Mode().IsRegular() {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "not_regular_file",
			})
			continue
		}

		parsed, err := readAndParseMountUnit(unitPath)
		if err != nil {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "ambiguous_unit",
			})
			continue
		}

		if reason := verifyManagedMountUnitConsistency(unitName, sandboxID, isPathEscaped, parsed); reason != "" {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   reason,
			})
			continue
		}

		if err := rejectSymlinkDir(parsed.Where); err != nil {
			reason := "ambiguous_where_path"
			if errors.Is(err, ErrSymlinkPath) {
				reason = "ambiguous_symlink_where"
			}
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   reason,
			})
			continue
		}

		if _, isActive := activeSet[sandboxID]; isActive {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "active_sandbox",
			})
			continue
		}

		// Verify systemd reports strictly inactive.
		state, err := m.sys.UnitActiveState(ctx, unitName)
		if err != nil {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "unit_state_check_failed",
			})
			checkErrs = append(checkErrs, fmt.Errorf("check systemd state for %q: %w", unitName, err))
			continue
		}
		normState := strings.ToLower(strings.TrimSpace(state))
		if normState != "inactive" {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "unit_not_inactive:" + normState,
			})
			continue
		}

		// Verify mount target is not mounted on the host.
		mountInfo, err := m.sys.IsMounted(ctx, parsed.Where)
		if err != nil {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "mount_check_failed",
			})
			checkErrs = append(checkErrs, fmt.Errorf("check mount status for %q (%q): %w", unitName, parsed.Where, err))
			continue
		}
		if mountInfo.Mounted {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "still_mounted",
			})
			continue
		}

		// All retirement checks passed: remove unit file.
		if err := m.sys.RemoveUnitFile(ctx, unitPath); err != nil {
			res.Skipped = append(res.Skipped, SkippedMountUnit{
				UnitName: unitName,
				Path:     unitPath,
				Reason:   "remove_failed",
			})
			checkErrs = append(checkErrs, fmt.Errorf("remove retired unit %q: %w", unitName, err))
			continue
		}
		res.Pruned = append(res.Pruned, unitName)
	}

	if len(res.Pruned) > 0 {
		if err := m.sys.DaemonReload(ctx); err != nil {
			checkErrs = append(checkErrs, fmt.Errorf("systemd daemon-reload after pruning: %w", err))
		}
	}

	return res, errors.Join(checkErrs...)
}

// IsValidSandboxID reports whether id is a canonical, path-safe sandbox identifier
// (1..64 ASCII characters starting with [A-Za-z0-9], remaining in [A-Za-z0-9._-], no "..").
func IsValidSandboxID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	if strings.Contains(id, "..") {
		return false
	}
	first := id[0]
	if !isAlphaNum(first) {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !isAlphaNum(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// ValidateMountOptions strictly validates loop mount options passed to mount(8) or systemd
// .mount units, enforcing loop, nosuid, and nodev while forbidding suid and dev.
func ValidateMountOptions(opts string) error {
	return validateMountOptions(opts, true)
}

// ValidateActiveMountOptions validates live kernel mount options from /proc/self/mountinfo,
// enforcing nosuid and nodev while forbidding suid and dev.
func ValidateActiveMountOptions(opts string) error {
	return validateMountOptions(opts, false)
}

func validateMountOptions(opts string, requireLoop bool) error {
	tokens, err := parseMountOptionTokens(opts)
	if err != nil {
		return err
	}
	var hasLoop, hasNoSUID, hasNoDev bool
	for _, tok := range tokens {
		switch tok {
		case "loop":
			hasLoop = true
		case "nosuid":
			hasNoSUID = true
		case "nodev":
			hasNoDev = true
		case "suid", "dev":
			return fmt.Errorf("%w: forbidden mount option %q", ErrMountOptionsInvalid, tok)
		}
	}
	if requireLoop && (!hasLoop || !hasNoSUID || !hasNoDev) {
		return fmt.Errorf("%w: mount options %q must include loop, nosuid, and nodev", ErrMountOptionsInvalid, opts)
	}
	if !requireLoop && (!hasNoSUID || !hasNoDev) {
		return fmt.Errorf("%w: active mount options %q must include nosuid and nodev", ErrMountOptionsInvalid, opts)
	}
	return nil
}

// MountUnitName computes the canonical systemd .mount unit filename for an absolute mountTarget
// following systemd-escape --path --suffix=mount rules.
func MountUnitName(mountTarget string) (string, error) {
	absTarget, err := validatePathSyntax(mountTarget)
	if err != nil {
		return "", err
	}
	trimmed := strings.Trim(absTarget, "/")
	if trimmed == "" {
		return "", fmt.Errorf("%w: mount target %q must not be root directory", ErrInvalidInput, mountTarget)
	}
	segments := strings.Split(trimmed, "/")
	escaped := make([]string, len(segments))
	for i, seg := range segments {
		escaped[i] = escapeSystemdSegment(seg, i == 0)
	}
	return strings.Join(escaped, "-") + mountUnitSuffix, nil
}

// RenderMountUnit renders a hardened systemd .mount unit for a guest ext4 volume.
func RenderMountUnit(sandboxID, imagePath, mountTarget, mountOptions string) (string, error) {
	if !IsValidSandboxID(sandboxID) {
		return "", fmt.Errorf("%w: invalid sandbox_id %q", ErrInvalidInput, sandboxID)
	}
	if err := ValidateMountOptions(mountOptions); err != nil {
		return "", err
	}
	absImage, err := validateFilePath(imagePath)
	if err != nil {
		return "", err
	}
	absTarget, err := validatePathSyntax(mountTarget)
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(absImage, "\r\n") || strings.ContainsAny(absTarget, "\r\n") {
		return "", fmt.Errorf("%w: mount unit paths must not contain newlines", ErrInvalidInput)
	}
	return fmt.Sprintf(`[Unit]
Description=Anvil Bench persistent ext4 volume for sandbox %s
%s=true
%s=%s

[Mount]
What=%s
Where=%s
Type=ext4
Options=%s

[Install]
WantedBy=multi-user.target
`, sandboxID, mountUnitManagedHeader, mountUnitSandboxIDHeader, sandboxID, absImage, absTarget, mountOptions), nil
}

func (m *Manager) createExt4Image(ctx context.Context, req VolumeRequest, alreadyOwned bool) (string, int64, int64, error) {
	imgDir := filepath.Dir(req.ImagePath)
	tmpFile, err := os.CreateTemp(imgDir, "."+req.SandboxID+".ext4.tmp-*")
	if err != nil {
		return "", 0, 0, fmt.Errorf("create staging volume file in %q: %w", imgDir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return "", 0, 0, fmt.Errorf("chmod staging volume file %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", 0, 0, fmt.Errorf("close staging volume file %q: %w", tmpPath, err)
	}

	if _, err := m.sys.RunCommand(
		ctx,
		"truncate",
		"-s", strconv.FormatInt(req.SizeBytes, 10),
		tmpPath,
	); err != nil {
		return "", 0, 0, fmt.Errorf("allocate sparse ext4 image %q (%d bytes): %w", req.ImagePath, req.SizeBytes, err)
	}

	if _, err := m.sys.RunCommand(
		ctx,
		"mkfs.ext4",
		"-F",
		"-E", "root_owner="+DefaultVolumeRootOwner,
		"-N", strconv.FormatInt(req.InodeLimit, 10),
		"-L", ext4Label(req.VolumeName),
		tmpPath,
	); err != nil {
		return "", 0, 0, fmt.Errorf("format ext4 image %q (%d inodes): %w", req.ImagePath, req.InodeLimit, err)
	}

	fsUUID, verifiedSize, verifiedInode, err := m.verifyExt4Image(ctx, tmpPath, req.SizeBytes, req.InodeLimit)
	if err != nil {
		return "", 0, 0, err
	}

	if err := rejectTargetSymlinkOrDir(req.ImagePath); err != nil {
		return "", 0, 0, err
	}

	// Commit owners.json custody under flock BEFORE renaming the formatted .ext4 image
	// into place so a crash between rename and mount recovers cleanly for the rightful owner.
	committedCustody := false
	if !alreadyOwned {
		if err := commitOwnerCustody(req.OwnersPath, req.SandboxID, req.OwnerPrincipal); err != nil {
			return "", 0, 0, err
		}
		committedCustody = true
	}

	if err := os.Rename(tmpPath, req.ImagePath); err != nil {
		renameErr := fmt.Errorf("commit formatted ext4 image %q: %w", req.ImagePath, err)
		if committedCustody {
			if relErr := releaseOwnerCustody(req.OwnersPath, req.SandboxID, req.OwnerPrincipal); relErr != nil {
				return "", 0, 0, errors.Join(renameErr, fmt.Errorf("rollback owners.json after rename failure: %w", relErr))
			}
		}
		return "", 0, 0, renameErr
	}
	cleanup = false

	if err := syncDir(imgDir); err != nil {
		return "", 0, 0, fmt.Errorf("sync volume directory %q: %w", imgDir, err)
	}
	return fsUUID, verifiedSize, verifiedInode, nil
}

func resizeLockPath(imagePath, sandboxID string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(imagePath)), resizeLockPrefix+sandboxID+resizeLockSuffix)
}

func writeResizeLock(lockPath, sandboxID string, fromBytes, toBytes int64) error {
	if err := rejectSymlinkTargetAndDir(lockPath, filepath.Dir(lockPath)); err != nil {
		return err
	}
	payload := struct {
		SandboxID string `json:"sandbox_id"`
		FromBytes int64  `json:"from_bytes"`
		ToBytes   int64  `json:"to_bytes"`
	}{
		SandboxID: sandboxID,
		FromBytes: fromBytes,
		ToBytes:   toBytes,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return writeAtomicFile(lockPath, append(raw, '\n'), 0o600)
}

func removeResizeLock(lockPath string) error {
	if err := rejectSymlinkTargetAndDir(lockPath, filepath.Dir(lockPath)); err != nil {
		return err
	}
	if err := os.Remove(lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove resize lock %q: %w", lockPath, err)
	}
	return syncDir(filepath.Dir(lockPath))
}

func (m *Manager) reconcileOrExpandExt4Image(ctx context.Context, req VolumeRequest) (string, int64, int64, error) {
	info, err := os.Lstat(req.ImagePath)
	if err != nil {
		return "", 0, 0, fmt.Errorf("lstat volume image %q: %w", req.ImagePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", 0, 0, fmt.Errorf("%w: volume image %q is a symlink", ErrSymlinkPath, req.ImagePath)
	}
	if !info.Mode().IsRegular() {
		return "", 0, 0, fmt.Errorf("%w: volume image %q is not a regular file", ErrInvalidInput, req.ImagePath)
	}

	currentFileSize := info.Size()
	if req.SizeBytes < currentFileSize {
		return "", 0, 0, fmt.Errorf(
			"%w: cannot shrink volume %q from %d bytes to %d bytes",
			ErrVolumeShrinkForbidden,
			req.ImagePath,
			currentFileSize,
			req.SizeBytes,
		)
	}

	rLockPath := resizeLockPath(req.ImagePath, req.SandboxID)
	hasResizeLock, err := regularFileExistsNoSymlink(rLockPath)
	if err != nil {
		return "", 0, 0, err
	}

	// Normal idempotent reconcile when no resize is in progress and file size matches target.
	if req.SizeBytes == currentFileSize && !hasResizeLock {
		return m.verifyExt4Image(ctx, req.ImagePath, req.SizeBytes, req.InodeLimit)
	}

	// Inspect superblock geometry before deciding whether to verify or expand/resume expansion.
	if currentFileSize < MinVolumeSizeBytes || currentFileSize%ext4BlockAlignBytes != 0 {
		return "", 0, 0, fmt.Errorf(
			"%w: existing volume image %q has invalid size %d bytes before expansion",
			ErrVolumeFormatMismatch,
			req.ImagePath,
			currentFileSize,
		)
	}

	fsUUID, err := m.probeExt4UUID(ctx, req.ImagePath)
	if err != nil {
		return "", 0, 0, err
	}
	dumpOut, err := m.sys.RunCommand(ctx, "dumpe2fs", "-h", req.ImagePath)
	if err != nil {
		return "", 0, 0, fmt.Errorf("inspect ext4 superblock geometry for %q: %w", req.ImagePath, err)
	}
	priorGeom, err := parseDumpe2fsGeometry(dumpOut)
	if err != nil {
		return "", 0, 0, fmt.Errorf("%w: %v", ErrVolumeFormatMismatch, err)
	}

	// If a stale resize lock remained after resize2fs already finished at req.SizeBytes,
	// verify the completed image and clear the lock cleanly.
	if req.SizeBytes == currentFileSize && priorGeom.FSBytes == req.SizeBytes {
		if priorGeom.InodeCount < req.InodeLimit {
			return "", 0, 0, fmt.Errorf(
				"%w: ext4 image %q inode count %d is below expected floor %d",
				ErrVolumeFormatMismatch,
				req.ImagePath,
				priorGeom.InodeCount,
				req.InodeLimit,
			)
		}
		if err := removeResizeLock(rLockPath); err != nil {
			return "", 0, 0, err
		}
		return fsUUID, currentFileSize, priorGeom.InodeCount, nil
	}

	// Allow resuming an interrupted expansion (priorGeom.FSBytes < currentFileSize <= req.SizeBytes)
	// ONLY when a prior resize intent lock exists and priorGeom.FSBytes is a valid 4 KiB-aligned size
	// >= MinVolumeSizeBytes; otherwise require exact FSBytes == currentFileSize so truncated/corrupt
	// images always fail closed with ErrVolumeFormatMismatch.
	resumingPartialResize := hasResizeLock &&
		priorGeom.FSBytes < currentFileSize &&
		currentFileSize <= req.SizeBytes &&
		priorGeom.FSBytes >= MinVolumeSizeBytes &&
		priorGeom.FSBytes%ext4BlockAlignBytes == 0
	if priorGeom.FSBytes != currentFileSize && !resumingPartialResize {
		return "", 0, 0, fmt.Errorf(
			"%w: ext4 image %q filesystem size is %d bytes, file size is %d bytes (refusing to expand inconsistent image)",
			ErrVolumeFormatMismatch,
			req.ImagePath,
			priorGeom.FSBytes,
			currentFileSize,
		)
	}
	if priorGeom.InodeCount < MinVolumeInodeLimit {
		return "", 0, 0, fmt.Errorf(
			"%w: ext4 image %q inode count %d is below minimum %d",
			ErrVolumeFormatMismatch,
			req.ImagePath,
			priorGeom.InodeCount,
			MinVolumeInodeLimit,
		)
	}

	mountInfo, err := m.sys.IsMounted(ctx, req.MountTarget)
	if err != nil {
		return "", 0, 0, fmt.Errorf("check mount state before expanding %q: %w", req.ImagePath, err)
	}

	// Persist resize intent marker BEFORE truncating so any post-truncate failure or crash
	// in losetup -c / e2fsck / resize2fs can resume cleanly on retry.
	if err := writeResizeLock(rLockPath, req.SandboxID, priorGeom.FSBytes, req.SizeBytes); err != nil {
		return "", 0, 0, fmt.Errorf("write resize lock %q: %w", rLockPath, err)
	}

	if mountInfo.Mounted {
		if _, recErr := m.recoverStaleFreezeUnlocked(ctx, req.MountTarget, req.SandboxID); recErr != nil {
			return "", 0, 0, recErr
		}
		if err := m.verifyExistingMount(ctx, req, fsUUID, mountInfo); err != nil {
			return "", 0, 0, err
		}
		loopDev := filepath.Clean(strings.TrimSpace(mountInfo.Source))
		if !strings.HasPrefix(loopDev, "/dev/loop") {
			return "", 0, 0, fmt.Errorf(
				"%w: cannot online-expand mount %q with non-loop source %q",
				ErrVolumeFormatMismatch,
				req.MountTarget,
				loopDev,
			)
		}
		if currentFileSize < req.SizeBytes {
			if _, err := m.sys.RunCommand(ctx, "truncate", "-s", strconv.FormatInt(req.SizeBytes, 10), req.ImagePath); err != nil {
				return "", 0, 0, fmt.Errorf("expand sparse ext4 image %q to %d bytes: %w", req.ImagePath, req.SizeBytes, err)
			}
		}
		if _, err := m.sys.RunCommand(ctx, "losetup", "-c", loopDev); err != nil {
			return "", 0, 0, fmt.Errorf("refresh loop device %q capacity after image expansion: %w", loopDev, err)
		}
		if _, err := m.sys.RunCommand(ctx, "resize2fs", loopDev); err != nil {
			return "", 0, 0, fmt.Errorf("online resize2fs on %q (%q): %w", loopDev, req.ImagePath, err)
		}
	} else {
		if currentFileSize < req.SizeBytes {
			if _, err := m.sys.RunCommand(ctx, "truncate", "-s", strconv.FormatInt(req.SizeBytes, 10), req.ImagePath); err != nil {
				return "", 0, 0, fmt.Errorf("expand sparse ext4 image %q to %d bytes: %w", req.ImagePath, req.SizeBytes, err)
			}
		}
		if _, err := m.sys.RunCommand(ctx, "e2fsck", "-f", "-p", req.ImagePath); err != nil && !isE2fsckCorrectedErr(err) {
			return "", 0, 0, fmt.Errorf("check ext4 image %q before offline expansion: %w", req.ImagePath, err)
		}
		if _, err := m.sys.RunCommand(ctx, "resize2fs", req.ImagePath); err != nil {
			return "", 0, 0, fmt.Errorf("offline resize2fs on %q: %w", req.ImagePath, err)
		}
	}

	// Re-verify expanded image size, unchanged UUID, and monotonic inode growth.
	postInfo, err := os.Lstat(req.ImagePath)
	if err != nil {
		return "", 0, 0, fmt.Errorf("lstat expanded volume image %q: %w", req.ImagePath, err)
	}
	if postInfo.Size() != req.SizeBytes {
		return "", 0, 0, fmt.Errorf(
			"%w: expanded volume image %q size is %d bytes, expected %d bytes",
			ErrVolumeFormatMismatch,
			req.ImagePath,
			postInfo.Size(),
			req.SizeBytes,
		)
	}
	postUUID, err := m.probeExt4UUID(ctx, req.ImagePath)
	if err != nil {
		return "", 0, 0, err
	}
	if postUUID != fsUUID {
		return "", 0, 0, fmt.Errorf(
			"%w: expanded volume image %q UUID changed from %q to %q",
			ErrVolumeFormatMismatch,
			req.ImagePath,
			fsUUID,
			postUUID,
		)
	}
	postDump, err := m.sys.RunCommand(ctx, "dumpe2fs", "-h", req.ImagePath)
	if err != nil {
		return "", 0, 0, fmt.Errorf("inspect expanded ext4 superblock geometry for %q: %w", req.ImagePath, err)
	}
	postGeom, err := parseDumpe2fsGeometry(postDump)
	if err != nil {
		return "", 0, 0, fmt.Errorf("%w: %v", ErrVolumeFormatMismatch, err)
	}
	if postGeom.FSBytes != req.SizeBytes {
		return "", 0, 0, fmt.Errorf(
			"%w: expanded ext4 image %q filesystem size is %d bytes, expected %d bytes",
			ErrVolumeFormatMismatch,
			req.ImagePath,
			postGeom.FSBytes,
			req.SizeBytes,
		)
	}
	minExpectedInodes := max(priorGeom.InodeCount, req.InodeLimit)
	if postGeom.InodeCount < minExpectedInodes {
		return "", 0, 0, fmt.Errorf(
			"%w: expanded ext4 image %q inode count %d is below expected floor %d",
			ErrVolumeFormatMismatch,
			req.ImagePath,
			postGeom.InodeCount,
			minExpectedInodes,
		)
	}
	if err := removeResizeLock(rLockPath); err != nil {
		return "", 0, 0, err
	}
	return postUUID, postInfo.Size(), postGeom.InodeCount, nil
}

func isE2fsckCorrectedErr(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == 1
}

func (m *Manager) enableAndStartMountUnit(ctx context.Context, unitName string) error {
	if act, ok := m.sys.(MountUnitActivator); ok {
		return act.EnableAndStartMountUnit(ctx, unitName)
	}
	if err := validateUnitName(unitName); err != nil {
		return err
	}
	_, err := m.sys.RunCommand(ctx, "systemctl", "enable", "--now", "--", unitName)
	return err
}

func (m *Manager) disableAndStopMountUnit(ctx context.Context, unitName string) error {
	if act, ok := m.sys.(MountUnitActivator); ok {
		return act.DisableAndStopMountUnit(ctx, unitName)
	}
	if err := validateUnitName(unitName); err != nil {
		return err
	}
	_, err := m.sys.RunCommand(ctx, "systemctl", "disable", "--now", "--", unitName)
	return err
}

type dockerVolumeInspectEntry struct {
	Name    string            `json:"Name"`
	Driver  string            `json:"Driver"`
	Options map[string]string `json:"Options"`
	Labels  map[string]string `json:"Labels"`
}

func (m *Manager) ensureDockerVolume(ctx context.Context, req VolumeRequest) (bool, error) {
	out, err := m.sys.RunCommand(ctx, "docker", "volume", "inspect", req.VolumeName)
	if err == nil {
		var entries []dockerVolumeInspectEntry
		if jsonErr := json.Unmarshal(bytes.TrimSpace(out), &entries); jsonErr != nil || len(entries) != 1 {
			return false, fmt.Errorf(
				"%w: docker volume inspect %q returned malformed metadata",
				ErrVolumeFormatMismatch,
				req.VolumeName,
			)
		}
		vol := entries[0]
		if ownerID := strings.TrimSpace(vol.Labels["anvil-bench.sandbox_id"]); ownerID != "" && ownerID != req.SandboxID {
			return false, fmt.Errorf(
				"%w: docker volume %q belongs to sandbox %q, expected %q",
				ErrOwnershipConflict,
				req.VolumeName,
				ownerID,
				req.SandboxID,
			)
		}
		if vol.Driver != "local" {
			return false, fmt.Errorf(
				"%w: docker volume %q driver is %q, expected \"local\"",
				ErrVolumeFormatMismatch,
				req.VolumeName,
				vol.Driver,
			)
		}
		if vol.Options["type"] != "none" || !dockerBindOptContainsBind(vol.Options["o"]) {
			return false, fmt.Errorf(
				"%w: docker volume %q is not a local bind-backed volume (options=%v)",
				ErrVolumeFormatMismatch,
				req.VolumeName,
				vol.Options,
			)
		}
		device := strings.TrimSpace(vol.Options["device"])
		if device == "" || filepath.Clean(device) != req.MountTarget {
			return false, fmt.Errorf(
				"%w: docker volume %q binds device %q, expected %q",
				ErrVolumeFormatMismatch,
				req.VolumeName,
				device,
				req.MountTarget,
			)
		}
		return false, nil
	}

	if !isDockerVolumeNotFoundErr(err) {
		return false, fmt.Errorf("inspect docker volume %q: %w", req.VolumeName, err)
	}

	if _, createErr := m.sys.RunCommand(
		ctx,
		"docker", "volume", "create",
		"--driver", "local",
		"--opt", "type=none",
		"--opt", "o=bind",
		"--opt", "device="+req.MountTarget,
		"--label", "anvil-bench.managed=true",
		"--label", "anvil-bench.sandbox_id="+req.SandboxID,
		req.VolumeName,
	); createErr != nil {
		return false, fmt.Errorf("create local bind-backed docker volume %q: %w", req.VolumeName, createErr)
	}
	return true, nil
}

func dockerBindOptContainsBind(opt string) bool {
	for _, tok := range strings.Split(opt, ",") {
		if strings.TrimSpace(tok) == "bind" {
			return true
		}
	}
	return false
}

func isDockerVolumeNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "no such volume") || strings.Contains(lower, "not found")
}

func (m *Manager) probeExt4UUID(ctx context.Context, target string) (string, error) {
	out, err := m.sys.RunCommand(ctx, "blkid", "-p", "-o", "export", target)
	if err != nil {
		return "", fmt.Errorf("probe volume superblock %q: %w", target, err)
	}
	fsType, fsUUID, err := parseBlkidExport(out)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrVolumeFormatMismatch, err)
	}
	if fsType != "ext4" {
		return "", fmt.Errorf("%w: target %q has filesystem type %q, expected \"ext4\"", ErrVolumeFormatMismatch, target, fsType)
	}
	if !isSafeFSUUID(fsUUID) {
		return "", fmt.Errorf("%w: target %q reported invalid fs_uuid %q", ErrVolumeFormatMismatch, target, fsUUID)
	}
	return fsUUID, nil
}

func (m *Manager) verifyExt4Image(ctx context.Context, imagePath string, expectedSizeBytes, expectedInodeLimit int64) (string, int64, int64, error) {
	info, err := os.Lstat(imagePath)
	if err != nil {
		return "", 0, 0, fmt.Errorf("lstat volume image %q: %w", imagePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", 0, 0, fmt.Errorf("%w: volume image %q is a symlink", ErrSymlinkPath, imagePath)
	}
	if !info.Mode().IsRegular() {
		return "", 0, 0, fmt.Errorf("%w: volume image %q is not a regular file", ErrInvalidInput, imagePath)
	}
	if info.Size() != expectedSizeBytes {
		return "", 0, 0, fmt.Errorf(
			"%w: volume image %q size is %d bytes, expected %d bytes",
			ErrVolumeFormatMismatch,
			imagePath,
			info.Size(),
			expectedSizeBytes,
		)
	}

	fsUUID, err := m.probeExt4UUID(ctx, imagePath)
	if err != nil {
		return "", 0, 0, err
	}

	dumpOut, err := m.sys.RunCommand(ctx, "dumpe2fs", "-h", imagePath)
	if err != nil {
		return "", 0, 0, fmt.Errorf("inspect ext4 superblock geometry for %q: %w", imagePath, err)
	}
	geom, err := parseDumpe2fsGeometry(dumpOut)
	if err != nil {
		return "", 0, 0, fmt.Errorf("%w: %v", ErrVolumeFormatMismatch, err)
	}
	maxInodes := expectedInodeLimit
	if geom.MaxInodeOvershoot > math.MaxInt64-expectedInodeLimit {
		maxInodes = math.MaxInt64
	} else {
		maxInodes = expectedInodeLimit + geom.MaxInodeOvershoot
	}
	if geom.InodeCount < expectedInodeLimit || geom.InodeCount > maxInodes {
		return "", 0, 0, fmt.Errorf(
			"%w: ext4 image %q inode count is %d, expected within [%d, %d]",
			ErrVolumeFormatMismatch,
			imagePath,
			geom.InodeCount,
			expectedInodeLimit,
			maxInodes,
		)
	}
	if geom.FSBytes != expectedSizeBytes {
		return "", 0, 0, fmt.Errorf(
			"%w: ext4 image %q filesystem size is %d bytes, expected %d bytes",
			ErrVolumeFormatMismatch,
			imagePath,
			geom.FSBytes,
			expectedSizeBytes,
		)
	}

	return fsUUID, info.Size(), geom.InodeCount, nil
}

func (m *Manager) verifyExistingMount(ctx context.Context, req VolumeRequest, expectedUUID string, info MountInfo) error {
	if err := ValidateActiveMountOptions(info.Options); err != nil {
		return fmt.Errorf("existing mount %q: %w", req.MountTarget, err)
	}
	if info.FSType != "ext4" {
		return fmt.Errorf(
			"%w: existing mount %q has fstype %q, expected \"ext4\"",
			ErrVolumeFormatMismatch,
			req.MountTarget,
			info.FSType,
		)
	}
	src := strings.TrimSpace(info.Source)
	if src == "" {
		return fmt.Errorf("%w: existing mount %q reported empty mount source", ErrVolumeFormatMismatch, req.MountTarget)
	}
	cleanSrc := filepath.Clean(src)
	if cleanSrc == req.ImagePath {
		return nil
	}
	if !strings.HasPrefix(cleanSrc, "/dev/loop") {
		return fmt.Errorf(
			"%w: existing mount %q source %q is not a loop device backing %q",
			ErrVolumeFormatMismatch,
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
			"%w: existing mount %q loop device %q backs %q, expected %q",
			ErrVolumeFormatMismatch,
			req.MountTarget,
			cleanSrc,
			backFile,
			req.ImagePath,
		)
	}

	mountedUUID, err := m.probeExt4UUID(ctx, cleanSrc)
	if err != nil {
		return fmt.Errorf("verify mounted loop device %q UUID: %w", cleanSrc, err)
	}
	if mountedUUID != expectedUUID {
		return fmt.Errorf(
			"%w: existing mount %q loop device %q has UUID %q, expected %q",
			ErrVolumeFormatMismatch,
			req.MountTarget,
			cleanSrc,
			mountedUUID,
			expectedUUID,
		)
	}
	return nil
}

func (m *Manager) ensureMountUnit(ctx context.Context, req VolumeRequest) (string, bool, error) {
	if err := ensureSecureDir(req.UnitsDir, 0o755); err != nil {
		return "", false, err
	}
	unitName, err := MountUnitName(req.MountTarget)
	if err != nil {
		return "", false, err
	}
	unitPath := filepath.Join(req.UnitsDir, unitName)
	if err := rejectSymlinkTargetAndDir(unitPath, req.UnitsDir); err != nil {
		return "", false, err
	}
	rendered, err := RenderMountUnit(req.SandboxID, req.ImagePath, req.MountTarget, req.MountOptions)
	if err != nil {
		return "", false, err
	}

	var (
		hadExisting bool
		prevBytes   []byte
	)
	existing, err := readRegularBounded(unitPath, maxMountUnitFileBytes)
	switch {
	case err == nil:
		hadExisting = true
		prevBytes = existing
		prevParsed, parseErr := parseMountUnitBytes(existing)
		if parseErr != nil || prevParsed.Managed != "true" || prevParsed.SandboxID != req.SandboxID {
			return "", false, fmt.Errorf(
				"%w: refusing to overwrite unmanaged or foreign mount unit %q",
				ErrOwnershipConflict,
				unitPath,
			)
		}
		if string(existing) == rendered {
			return unitName, false, nil
		}
	case errors.Is(err, os.ErrNotExist):
		hadExisting = false
	default:
		return "", false, fmt.Errorf("inspect existing mount unit %q: %w", unitPath, err)
	}

	if err := writeAtomicFile(unitPath, []byte(rendered), 0o644); err != nil {
		return "", false, fmt.Errorf("write mount unit %q: %w", unitPath, err)
	}
	if err := m.sys.DaemonReload(ctx); err != nil {
		reloadErr := fmt.Errorf("reload systemd after writing %q: %w", unitName, err)
		// Restore prior unit or remove newly created unit so a subsequent retry does not
		// hit byte-equality and silently skip daemon-reload.
		if hadExisting {
			if restoreErr := writeAtomicFile(unitPath, prevBytes, 0o644); restoreErr != nil {
				return unitName, false, errors.Join(reloadErr, fmt.Errorf("restore prior mount unit %q: %w", unitPath, restoreErr))
			}
		} else {
			if rmErr := os.Remove(unitPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				return unitName, false, errors.Join(reloadErr, fmt.Errorf("remove failed new mount unit %q: %w", unitPath, rmErr))
			}
			_ = syncDir(req.UnitsDir)
		}
		return unitName, false, reloadErr
	}
	return unitName, !hadExisting, nil
}

func normalizeVolumeRequest(req VolumeRequest) (VolumeRequest, error) {
	if !IsValidSandboxID(req.SandboxID) {
		return VolumeRequest{}, fmt.Errorf("%w: invalid sandbox_id %q", ErrInvalidInput, req.SandboxID)
	}
	if !db.IsValidPrincipalID(req.OwnerPrincipal) {
		return VolumeRequest{}, fmt.Errorf("%w: invalid owner_principal %q", ErrInvalidInput, req.OwnerPrincipal)
	}

	if req.SizeBytes == 0 {
		req.SizeBytes = DefaultVolumeSizeBytes
	}
	if req.SizeBytes < MinVolumeSizeBytes {
		return VolumeRequest{}, fmt.Errorf("%w: size_bytes %d must be >= %d", ErrInvalidInput, req.SizeBytes, MinVolumeSizeBytes)
	}
	if req.SizeBytes%ext4BlockAlignBytes != 0 {
		return VolumeRequest{}, fmt.Errorf("%w: size_bytes %d must be a multiple of %d bytes", ErrInvalidInput, req.SizeBytes, ext4BlockAlignBytes)
	}

	if req.InodeLimit == 0 {
		req.InodeLimit = DefaultVolumeInodeLimit
	}
	if req.InodeLimit < MinVolumeInodeLimit {
		return VolumeRequest{}, fmt.Errorf("%w: inode_limit %d must be >= %d", ErrInvalidInput, req.InodeLimit, MinVolumeInodeLimit)
	}

	if req.MinHostFreeBytes == 0 {
		req.MinHostFreeBytes = DefaultMinHostFreeBytes
	}
	if req.MinHostFreeBytes < 0 {
		return VolumeRequest{}, fmt.Errorf("%w: min_host_free_bytes %d must be non-negative", ErrInvalidInput, req.MinHostFreeBytes)
	}

	if req.MountOptions == "" {
		req.MountOptions = RequiredMountOptions
	}
	if err := ValidateMountOptions(req.MountOptions); err != nil {
		return VolumeRequest{}, err
	}

	if req.VolumeName == "" {
		req.VolumeName = "bench-" + req.SandboxID
	}
	if !isValidVolumeName(req.VolumeName) {
		return VolumeRequest{}, fmt.Errorf("%w: invalid volume_name %q", ErrInvalidInput, req.VolumeName)
	}

	dataRoot, err := validatePathSyntax(req.DataRoot)
	if err != nil {
		return VolumeRequest{}, fmt.Errorf("data_root: %w", err)
	}
	if dataRoot == string(filepath.Separator) {
		return VolumeRequest{}, fmt.Errorf("%w: data_root must not be filesystem root", ErrInvalidInput)
	}
	req.DataRoot = dataRoot

	managedBase := dataRoot
	if filepath.Base(dataRoot) != "anvil-bench" {
		managedBase = filepath.Join(dataRoot, "anvil-bench")
	}

	if req.ImagePath == "" {
		req.ImagePath = filepath.Join(managedBase, "volumes", req.SandboxID+".ext4")
	}
	imagePath, err := validateFilePath(req.ImagePath)
	if err != nil {
		return VolumeRequest{}, fmt.Errorf("image_path: %w", err)
	}
	req.ImagePath = imagePath

	if req.MountTarget == "" {
		req.MountTarget = filepath.Join(managedBase, "mounts", req.SandboxID)
	}
	mountTarget, err := validatePathSyntax(req.MountTarget)
	if err != nil {
		return VolumeRequest{}, fmt.Errorf("mount_target: %w", err)
	}
	if mountTarget == string(filepath.Separator) {
		return VolumeRequest{}, fmt.Errorf("%w: mount_target must not be filesystem root", ErrInvalidInput)
	}
	req.MountTarget = mountTarget

	ownersPath, err := validateFilePath(req.OwnersPath)
	if err != nil {
		return VolumeRequest{}, fmt.Errorf("owners_path: %w", err)
	}
	req.OwnersPath = ownersPath

	if req.UnitsDir != "" {
		unitsDir, err := validatePathSyntax(req.UnitsDir)
		if err != nil {
			return VolumeRequest{}, fmt.Errorf("units_dir: %w", err)
		}
		if unitsDir == string(filepath.Separator) {
			return VolumeRequest{}, fmt.Errorf("%w: units_dir must not be filesystem root", ErrInvalidInput)
		}
		req.UnitsDir = unitsDir
	}

	if req.ImagePath == req.OwnersPath || req.ImagePath == req.MountTarget || req.OwnersPath == req.MountTarget {
		return VolumeRequest{}, fmt.Errorf("%w: image_path, mount_target, and owners_path must be distinct", ErrInvalidInput)
	}

	return req, nil
}

func verifySandboxPathBinding(req VolumeRequest) error {
	if !isStrictSubpath(req.ImagePath, req.DataRoot) {
		return fmt.Errorf(
			"%w: image_path %q must reside strictly under data_root %q",
			ErrOwnershipConflict,
			req.ImagePath,
			req.DataRoot,
		)
	}
	wantImageBase := req.SandboxID + ".ext4"
	if filepath.Base(req.ImagePath) != wantImageBase {
		return fmt.Errorf(
			"%w: image_path %q does not match sandbox %q (expected filename %q)",
			ErrOwnershipConflict,
			req.ImagePath,
			req.SandboxID,
			wantImageBase,
		)
	}
	if !isStrictSubpath(req.MountTarget, req.DataRoot) {
		return fmt.Errorf(
			"%w: mount_target %q must reside strictly under data_root %q",
			ErrOwnershipConflict,
			req.MountTarget,
			req.DataRoot,
		)
	}
	if filepath.Base(req.MountTarget) != req.SandboxID {
		return fmt.Errorf(
			"%w: mount_target %q does not match sandbox %q",
			ErrOwnershipConflict,
			req.MountTarget,
			req.SandboxID,
		)
	}
	return nil
}

func isStrictSubpath(path, root string) bool {
	cleanPath := filepath.Clean(path)
	cleanRoot := filepath.Clean(root)
	if cleanPath == cleanRoot {
		return false
	}
	return strings.HasPrefix(cleanPath, cleanRoot+string(filepath.Separator))
}

func checkOwnersCustody(ownersPath, sandboxID, ownerPrincipal string) (bool, error) {
	mirror, err := db.ReadOwnersMirror(ownersPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if errors.Is(err, db.ErrSymlinkPath) {
			return false, fmt.Errorf("%w: %v", ErrSymlinkPath, err)
		}
		return false, fmt.Errorf("read owners.json custody mirror: %w", err)
	}

	if existingOwner, ok := mirror.Owners[sandboxID]; ok {
		if existingOwner != ownerPrincipal {
			return false, fmt.Errorf(
				"%w: sandbox %q is owned by %s, refusing reassignment to %s",
				ErrOwnershipConflict,
				sandboxID,
				existingOwner,
				ownerPrincipal,
			)
		}
		return true, nil
	}
	return false, nil
}

func commitOwnerCustody(ownersPath, sandboxID, ownerPrincipal string) error {
	err := db.UpdateOwnersMirror(ownersPath, func(owners map[string]string) error {
		if existingOwner, ok := owners[sandboxID]; ok && existingOwner != ownerPrincipal {
			return fmt.Errorf(
				"%w: sandbox %q is owned by %s, refusing reassignment to %s",
				ErrOwnershipConflict,
				sandboxID,
				existingOwner,
				ownerPrincipal,
			)
		}
		owners[sandboxID] = ownerPrincipal
		return nil
	})
	if err != nil {
		if errors.Is(err, db.ErrSymlinkPath) {
			return fmt.Errorf("%w: %v", ErrSymlinkPath, err)
		}
		return fmt.Errorf("commit owners.json custody: %w", err)
	}
	return nil
}

func releaseOwnerCustody(ownersPath, sandboxID, ownerPrincipal string) error {
	err := db.UpdateOwnersMirror(ownersPath, func(owners map[string]string) error {
		if existingOwner, ok := owners[sandboxID]; ok && existingOwner == ownerPrincipal {
			delete(owners, sandboxID)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, db.ErrSymlinkPath) {
			return fmt.Errorf("%w: %v", ErrSymlinkPath, err)
		}
		return err
	}
	return nil
}

func parseBlkidExport(raw []byte) (fsType, fsUUID string, err error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "TYPE":
			fsType = strings.TrimSpace(v)
		case "UUID":
			fsUUID = strings.TrimSpace(v)
		}
	}
	if err := scanner.Err(); err != nil {
		return "", "", fmt.Errorf("scan blkid output: %w", err)
	}
	if fsType == "" {
		return "", "", errors.New("blkid output missing TYPE")
	}
	if fsUUID == "" {
		return "", "", errors.New("blkid output missing UUID")
	}
	return fsType, fsUUID, nil
}

type ext4Geometry struct {
	InodeCount        int64
	FSBytes           int64
	MaxInodeOvershoot int64
}

func parseDumpe2fsGeometry(raw []byte) (ext4Geometry, error) {
	var (
		hasInodes         bool
		hasBlocks         bool
		hasBlockSize      bool
		hasBlocksPerGroup bool
		hasInodeSize      bool
		inodeCount        int64
		blockCount        int64
		blockSize         int64
		blocksPerGroup    int64
		inodeSize         int64
	)

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch key {
		case "Inode count":
			n, convErr := strconv.ParseInt(val, 10, 64)
			if convErr != nil || n <= 0 {
				return ext4Geometry{}, fmt.Errorf("invalid dumpe2fs Inode count %q", val)
			}
			inodeCount = n
			hasInodes = true
		case "Block count":
			n, convErr := strconv.ParseInt(val, 10, 64)
			if convErr != nil || n <= 0 {
				return ext4Geometry{}, fmt.Errorf("invalid dumpe2fs Block count %q", val)
			}
			blockCount = n
			hasBlocks = true
		case "Block size":
			n, convErr := strconv.ParseInt(val, 10, 64)
			if convErr != nil || n <= 0 {
				return ext4Geometry{}, fmt.Errorf("invalid dumpe2fs Block size %q", val)
			}
			blockSize = n
			hasBlockSize = true
		case "Blocks per group":
			n, convErr := strconv.ParseInt(val, 10, 64)
			if convErr != nil || n <= 0 {
				return ext4Geometry{}, fmt.Errorf("invalid dumpe2fs Blocks per group %q", val)
			}
			blocksPerGroup = n
			hasBlocksPerGroup = true
		case "Inode size":
			n, convErr := strconv.ParseInt(val, 10, 64)
			if convErr != nil || n <= 0 {
				return ext4Geometry{}, fmt.Errorf("invalid dumpe2fs Inode size %q", val)
			}
			inodeSize = n
			hasInodeSize = true
		}
	}
	if err := scanner.Err(); err != nil {
		return ext4Geometry{}, fmt.Errorf("scan dumpe2fs output: %w", err)
	}
	if !hasInodes || !hasBlocks || !hasBlockSize || !hasBlocksPerGroup || !hasInodeSize {
		return ext4Geometry{}, errors.New("dumpe2fs output missing Inode count, Block count, Block size, Blocks per group, or Inode size")
	}
	if blockCount > math.MaxInt64/blockSize {
		return ext4Geometry{}, errors.New("dumpe2fs filesystem size overflow")
	}
	if blockSize < inodeSize || blockSize%inodeSize != 0 {
		return ext4Geometry{}, fmt.Errorf("invalid dumpe2fs block/inode size ratio (%d/%d)", blockSize, inodeSize)
	}
	groupCount := (blockCount-1)/blocksPerGroup + 1
	inodesPerBlock := blockSize / inodeSize
	if groupCount > math.MaxInt64/inodesPerBlock {
		return ext4Geometry{}, errors.New("dumpe2fs inode overshoot bound overflow")
	}
	return ext4Geometry{
		InodeCount:        inodeCount,
		FSBytes:           blockCount * blockSize,
		MaxInodeOvershoot: groupCount * inodesPerBlock,
	}, nil
}

func parseMountinfoExact(r io.Reader, targetPath string) (MountInfo, error) {
	cleanTarget := filepath.Clean(targetPath)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var out MountInfo
	for scanner.Scan() {
		line := scanner.Text()
		sepIdx := strings.Index(line, " - ")
		if sepIdx < 0 {
			continue
		}
		leftFields := strings.Fields(line[:sepIdx])
		rightFields := strings.Fields(line[sepIdx+3:])
		if len(leftFields) < 6 || len(rightFields) < 2 {
			continue
		}
		mountPoint := filepath.Clean(unescapeMountinfoPath(leftFields[4]))
		if mountPoint != cleanTarget {
			continue
		}
		// Keep the topmost (latest) entry in case of stacked mounts on the same mountpoint.
		out = MountInfo{
			Mounted: true,
			FSType:  rightFields[0],
			Source:  unescapeMountinfoPath(rightFields[1]),
			Options: leftFields[5],
		}
	}
	if err := scanner.Err(); err != nil {
		return MountInfo{}, fmt.Errorf("scan mountinfo: %w", err)
	}
	return out, nil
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

type parsedMountUnit struct {
	Managed   string
	SandboxID string
	What      string
	Where     string
	Type      string
}

func readAndParseMountUnit(unitPath string) (parsedMountUnit, error) {
	raw, err := readRegularBounded(unitPath, maxMountUnitFileBytes)
	if err != nil {
		return parsedMountUnit{}, err
	}
	return parseMountUnitBytes(raw)
}

func parseMountUnitBytes(raw []byte) (parsedMountUnit, error) {
	var (
		u             parsedMountUnit
		section       string
		seenWhat      bool
		seenWhere     bool
		seenType      bool
		seenSandboxID bool
		seenManaged   bool
	)

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return parsedMountUnit{}, errors.New("malformed unit directive")
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		switch section {
		case "Unit":
			switch key {
			case mountUnitManagedHeader:
				if seenManaged {
					return parsedMountUnit{}, errors.New("duplicate managed header")
				}
				seenManaged = true
				u.Managed = val
			case mountUnitSandboxIDHeader:
				if seenSandboxID {
					return parsedMountUnit{}, errors.New("duplicate sandbox id header")
				}
				seenSandboxID = true
				u.SandboxID = val
			}
		case "Mount":
			switch key {
			case "What":
				if seenWhat {
					return parsedMountUnit{}, errors.New("duplicate What directive")
				}
				seenWhat = true
				u.What = val
			case "Where":
				if seenWhere {
					return parsedMountUnit{}, errors.New("duplicate Where directive")
				}
				seenWhere = true
				u.Where = val
			case "Type":
				if seenType {
					return parsedMountUnit{}, errors.New("duplicate Type directive")
				}
				seenType = true
				u.Type = val
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return parsedMountUnit{}, err
	}
	return u, nil
}

func verifyManagedMountUnitConsistency(unitName, sandboxID string, isPathEscaped bool, u parsedMountUnit) string {
	if u.Where == "" || u.What == "" || u.Type != "ext4" {
		return "ambiguous_unit"
	}
	if !filepath.IsAbs(u.Where) || !filepath.IsAbs(u.What) {
		return "ambiguous_unit"
	}
	if strings.ContainsRune(u.Where, '\x00') || strings.ContainsRune(u.What, '\x00') {
		return "ambiguous_unit"
	}
	cleanWhere := filepath.Clean(u.Where)
	cleanWhat := filepath.Clean(u.What)
	if cleanWhere != u.Where || cleanWhat != u.What {
		return "ambiguous_unit"
	}
	// Require affirmative management and sandbox ownership headers; fail closed when absent.
	if u.Managed != "true" {
		return "unmanaged_missing_header"
	}
	if u.SandboxID != sandboxID {
		return "ambiguous_sandbox_id"
	}
	if filepath.Base(cleanWhere) != sandboxID || filepath.Base(cleanWhat) != sandboxID+".ext4" {
		return "ambiguous_unit"
	}
	if isPathEscaped {
		expectedUnit, err := MountUnitName(cleanWhere)
		if err != nil || expectedUnit != unitName {
			return "ambiguous_where_mismatch"
		}
	}
	return ""
}

// parseManagedMountUnitName recognizes Anvil Bench systemd .mount unit filenames in either:
//  1. Canonical systemd path-escaped form ending in -anvil\x2dbench-mounts-<escaped_sandbox_id>.mount
//     (or anvil\x2dbench-mounts-<escaped_sandbox_id>.mount), or
//  2. Explicit prefix form anvil-bench-<sandbox_id>.mount.
func parseManagedMountUnitName(unitName string) (sandboxID string, isPathEscaped bool, ok bool) {
	if !strings.HasSuffix(unitName, mountUnitSuffix) {
		return "", false, false
	}
	stem := strings.TrimSuffix(unitName, mountUnitSuffix)
	if stem == "" {
		return "", false, false
	}

	// Form 1: systemd path-escaped segments ending with [..., "anvil-bench", "mounts", <sandboxID>].
	parts := strings.Split(stem, "-")
	if len(parts) >= 3 {
		lastThree := parts[len(parts)-3:]
		seg0, ok0 := unescapeSystemdSegment(lastThree[0])
		seg1, ok1 := unescapeSystemdSegment(lastThree[1])
		seg2, ok2 := unescapeSystemdSegment(lastThree[2])
		if ok0 && ok1 && ok2 && seg0 == "anvil-bench" && seg1 == "mounts" && IsValidSandboxID(seg2) {
			return seg2, true, true
		}
	}

	// Form 2: explicit anvil-bench-<sandbox_id>.mount prefix.
	if strings.HasPrefix(stem, simpleMountUnitPrefix) {
		rawID := strings.TrimPrefix(stem, simpleMountUnitPrefix)
		unescaped, okUnesc := unescapeSystemdSegment(rawID)
		if okUnesc && IsValidSandboxID(unescaped) {
			return unescaped, false, true
		}
	}

	return "", false, false
}

func escapeSystemdSegment(seg string, isFirstSegment bool) string {
	var b strings.Builder
	b.Grow(len(seg))
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if isFirstSegment && i == 0 && c == '.' {
			b.WriteString(`\x2e`)
			continue
		}
		if isAlphaNum(c) || c == ':' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String()
}

func unescapeSystemdSegment(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' {
			if i+3 >= len(raw) || raw[i+1] != 'x' {
				return "", false
			}
			val, err := strconv.ParseUint(raw[i+2:i+4], 16, 8)
			if err != nil {
				return "", false
			}
			b.WriteByte(byte(val))
			i += 3
			continue
		}
		b.WriteByte(raw[i])
	}
	return b.String(), true
}

func parseMountOptionTokens(opts string) ([]string, error) {
	if opts == "" || strings.TrimSpace(opts) != opts || strings.ContainsRune(opts, '\x00') {
		return nil, fmt.Errorf("%w: malformed mount options %q", ErrMountOptionsInvalid, opts)
	}
	parts := strings.Split(opts, ",")
	tokens := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || strings.TrimSpace(part) != part {
			return nil, fmt.Errorf("%w: empty or padded token in mount options %q", ErrMountOptionsInvalid, opts)
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !isAlphaNum(c) && c != '_' && c != '-' && c != '=' && c != '.' && c != '/' {
				return nil, fmt.Errorf("%w: unsafe character %q in mount option %q", ErrMountOptionsInvalid, c, part)
			}
		}
		tokens = append(tokens, part)
	}
	return tokens, nil
}

func ext4Label(volumeName string) string {
	if len(volumeName) <= maxExt4LabelBytes {
		return volumeName
	}
	return volumeName[:maxExt4LabelBytes]
}

func isValidVolumeName(name string) bool {
	if len(name) == 0 || len(name) > 128 || strings.TrimSpace(name) != name {
		return false
	}
	if !isAlphaNum(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isAlphaNum(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func isSafeFSUUID(uuid string) bool {
	if len(uuid) == 0 || len(uuid) > 64 || strings.TrimSpace(uuid) != uuid {
		return false
	}
	for i := 0; i < len(uuid); i++ {
		c := uuid[i]
		if !isAlphaNum(c) && c != '-' {
			return false
		}
	}
	return true
}

func validateUnitName(unitName string) error {
	if unitName == "" || !strings.HasSuffix(unitName, mountUnitSuffix) || strings.HasPrefix(unitName, "-") {
		return fmt.Errorf("%w: invalid mount unit name %q", ErrInvalidInput, unitName)
	}
	if strings.ContainsAny(unitName, "/\x00\r\n \t") {
		return fmt.Errorf("%w: unsafe characters in mount unit name %q", ErrInvalidInput, unitName)
	}
	return nil
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func validatePathSyntax(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", fmt.Errorf("%w: path must not be empty", ErrInvalidInput)
	}
	if strings.ContainsRune(p, '\x00') {
		return "", fmt.Errorf("%w: path must not contain NUL bytes", ErrInvalidInput)
	}
	absPath, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("%w: resolve absolute path %q: %v", ErrInvalidInput, p, err)
	}
	return absPath, nil
}

func validateFilePath(p string) (string, error) {
	absPath, err := validatePathSyntax(p)
	if err != nil {
		return "", err
	}
	if filepath.Base(absPath) == string(filepath.Separator) {
		return "", fmt.Errorf("%w: path %q must name a file", ErrInvalidInput, p)
	}
	return absPath, nil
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
		return fmt.Errorf("%w: target path %q is a directory", ErrInvalidInput, filePath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: target path %q is not a regular file", ErrInvalidInput, filePath)
	}
	return nil
}

func rejectSymlinkDir(dir string) error {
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
				return fmt.Errorf("%w: %q is not a directory", ErrInvalidInput, cur)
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
		return fmt.Errorf("%w: no existing ancestor for %q", ErrInvalidInput, dir)
	}
	return nil
}

func rejectSymlinkTargetAndDir(filePath, dir string) error {
	if err := rejectTargetSymlinkOrDir(filePath); err != nil {
		return err
	}
	return rejectSymlinkDir(dir)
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
				return "", fmt.Errorf("%w: ancestor %q is not a directory", ErrInvalidInput, cur)
			}
			return cur, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("lstat %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("%w: no existing ancestor for %q", ErrInvalidInput, dir)
		}
		cur = parent
	}
}

func ensureSecureDir(dir string, perm os.FileMode) error {
	if err := rejectSymlinkDir(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, perm); err != nil {
		return fmt.Errorf("create directory %q: %w", dir, err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("lstat directory %q: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: directory %q is a symlink", ErrSymlinkPath, dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %q is not a directory", ErrInvalidInput, dir)
	}
	return nil
}

func regularFileExistsNoSymlink(filePath string) (bool, error) {
	info, err := os.Lstat(filePath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lstat %q: %w", filePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: %q is a symlink", ErrSymlinkPath, filePath)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: %q is not a regular file", ErrInvalidInput, filePath)
	}
	return true, nil
}

func readRegularBounded(filePath string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %q", ErrSymlinkPath, filePath)
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalidInput, filePath)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrInvalidInput, filePath, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrInvalidInput, filePath, maxBytes)
	}
	return data, nil
}

func writeAtomicFile(destPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(destPath)
	tmpFile, err := os.CreateTemp(dir, "."+filepath.Base(destPath)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := rejectTargetSymlinkOrDir(destPath); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false
	return syncDir(dir)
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
