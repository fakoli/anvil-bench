// Package sandbox defines the pluggable SandboxBackend abstraction and the
// OpenShell v1 driver for isolated Anvil Bench guest containers.
//
// Core control-plane packages depend only on SandboxBackend so v2 drivers
// (such as Firecracker or Kata) can be introduced without changing provisioner
// or proxy callers.
package sandbox

import (
	"context"
	"errors"
	"time"
)

// Hard security and resource ceilings enforced for v1 guest sandboxes.
const (
	// MaxCPUs is the hard CPU core ceiling for a guest sandbox.
	MaxCPUs = 2
	// DefaultCPUs is the baseline CPU allocation when omitted in a spec.
	DefaultCPUs = 2

	// MaxMemoryBytes is the hard memory ceiling (4 GiB).
	MaxMemoryBytes int64 = 4 << 30 // 4294967296 bytes
	// DefaultMemoryBytes is the baseline memory allocation (4 GiB).
	DefaultMemoryBytes int64 = 4 << 30

	// MaxSwapBytes enforces zero swap on every guest sandbox.
	MaxSwapBytes int64 = 0

	// MaxPidsLimit is the hard supervisor PID ceiling.
	MaxPidsLimit int64 = 256
	// DefaultPidsLimit is the baseline PID limit when omitted in a spec.
	DefaultPidsLimit int64 = 256

	// DefaultTmpfsBytes is the bounded noexec /tmp tmpfs size (256 MiB).
	DefaultTmpfsBytes int64 = 256 << 20

	// MaxWorkspaceNameLen is the OpenShell 0.1.6-guest.1 workspace name cap.
	MaxWorkspaceNameLen = 19
	// MaxShortSandboxIDLen is the longest sandbox_id that fits behind "guest-"
	// within MaxWorkspaceNameLen (6 + 13 = 19).
	MaxShortSandboxIDLen = 13
	// WorkspacePrefixShort is prepended to short valid sandbox IDs.
	WorkspacePrefixShort = "guest-"
	// WorkspacePrefixHash is prepended to 12-hex SHA-256 hashes (14 chars total).
	WorkspacePrefixHash = "g-"

	// DataMountDestination is the persistent guest volume mount point that must
	// be preserved across restarts and explicit image upgrades.
	DataMountDestination = "/sandbox/data"

	// OpenShellMountPrefix is the only container path prefix permitted for host
	// bind mounts in OpenShell v1 guest sandboxes.
	OpenShellMountPrefix = "/.openshell"

	// EgressSocketHostPath is the exact host UDS path for the dedicated
	// bench-egress proxy allowed to be bind-mounted into guest sandboxes.
	EgressSocketHostPath = "/run/anvil-bench/egress/egress.sock"
	// EgressSocketContainerPath is the exact container destination for the
	// egress UDS bind mount inside /.openshell/.
	EgressSocketContainerPath = "/.openshell/egress.sock"

	// SandboxRunHostDirPrefix is the host parent directory holding per-sandbox
	// UDS run directories (/run/anvil-bench/sandboxes/<id>).
	SandboxRunHostDirPrefix = "/run/anvil-bench/sandboxes"
	// SandboxRunContainerPath is the exact container destination for the
	// owner-matched per-sandbox UDS run directory bind mount.
	SandboxRunContainerPath = "/.openshell/run"

	// ProviderProtocolREST is the required L7 protocol for credential-injecting
	// providers.
	ProviderProtocolREST = "rest"
	// ProviderEnforcementEnforce is the required enforcement mode for L7
	// credential-injecting providers.
	ProviderEnforcementEnforce = "enforce"
)

// Sentinel errors returned by SandboxBackend implementations.
var (
	// ErrInvalidSpec indicates a malformed, incomplete, or out-of-bounds
	// sandbox, upgrade, resource ceiling, or exec specification.
	ErrInvalidSpec = errors.New("sandbox: invalid specification")

	// ErrForbiddenDevice indicates GPU passthrough, DeviceRequests, host device
	// mappings, or privileged container execution was requested or observed.
	ErrForbiddenDevice = errors.New("sandbox: forbidden device or GPU access")

	// ErrForbiddenMount indicates a host bind mount outside /.openshell/, a
	// traversal or sensitive mount path, or a missing/altered /sandbox/data mount.
	ErrForbiddenMount = errors.New("sandbox: forbidden or invalid mount")

	// ErrInvalidProvider indicates an L7 provider specification violates
	// protocol="rest", enforcement="enforce", or embeds a literal credential.
	ErrInvalidProvider = errors.New("sandbox: invalid L7 provider specification")

	// ErrNotFound indicates the target sandbox does not exist.
	ErrNotFound = errors.New("sandbox: not found")
)

// State represents the lifecycle state of a sandbox.
type State string

const (
	StateUnknown State = "unknown"
	StateCreated State = "created"
	StateRunning State = "running"
	StateStopped State = "stopped"
)

// MountType identifies the kind of container filesystem mount.
type MountType string

const (
	MountTypeBind   MountType = "bind"
	MountTypeVolume MountType = "volume"
	MountTypeTmpfs  MountType = "tmpfs"
)

// DeviceRequest mirrors OCI/Docker host device or GPU reservation requests.
// Any non-empty DeviceRequests slice fails closed with ErrForbiddenDevice.
type DeviceRequest struct {
	Driver       string            `json:"driver,omitempty"`
	Count        int               `json:"count,omitempty"`
	DeviceIDs    []string          `json:"device_ids,omitempty"`
	Capabilities [][]string        `json:"capabilities,omitempty"`
	Options      map[string]string `json:"options,omitempty"`
}

// DeviceMapping represents a direct host-to-container device node passthrough.
// Any entry fails closed with ErrForbiddenDevice in guest sandboxes.
type DeviceMapping struct {
	PathOnHost        string `json:"path_on_host"`
	PathInContainer   string `json:"path_in_container"`
	CgroupPermissions string `json:"cgroup_permissions,omitempty"`
}

// ResourceLimits specifies compute ceilings and device restrictions for a
// sandbox. Zero values for CPUs, MemoryBytes, or PidsLimit in a requested spec
// normalize to the v1 baseline (2 CPU, 4 GiB RAM, 256 PIDs); negative or
// out-of-ceiling values always fail closed. SwapBytes must always be 0.
type ResourceLimits struct {
	CPUs           int             `json:"cpus"`
	MemoryBytes    int64           `json:"memory_bytes"`
	SwapBytes      int64           `json:"swap_bytes"`
	PidsLimit      int64           `json:"pids_limit"`
	GPUs           []string        `json:"gpus,omitempty"`
	DeviceRequests []DeviceRequest `json:"device_requests,omitempty"`
	Devices        []DeviceMapping `json:"devices,omitempty"`
	Privileged     bool            `json:"privileged,omitempty"`
}

// MountSpec describes a requested or observed container mount.
type MountSpec struct {
	Type        MountType `json:"type"`
	Name        string    `json:"name,omitempty"`
	Source      string    `json:"source,omitempty"`
	Destination string    `json:"destination"`
	Subpath     string    `json:"subpath,omitempty"`
	ReadOnly    bool      `json:"read_only,omitempty"`
	NoExec      bool      `json:"no_exec,omitempty"`
	NoSUID      bool      `json:"no_suid,omitempty"`
	NoDev       bool      `json:"no_dev,omitempty"`
	SizeBytes   int64     `json:"size_bytes,omitempty"`
}

// DataVolumeSpec identifies the persistent guest volume mounted at /sandbox/data.
type DataVolumeSpec struct {
	VolumeName  string `json:"volume_name"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Subpath     string `json:"subpath,omitempty"`
	ReadOnly    bool   `json:"read_only,omitempty"`
}

// ProviderSpec defines an OpenShell L7 credential-injecting provider.
//
// Security invariant: raw API keys or bearer tokens must never appear in any
// ProviderSpec field. Credentials are referenced strictly by environment
// variable name (CredentialEnv) and optional host-side file path or SHA-256
// rotation digest.
type ProviderSpec struct {
	Name             string            `json:"name"`
	Endpoint         string            `json:"endpoint"`
	Protocol         string            `json:"protocol"`
	Enforcement      string            `json:"enforcement"`
	CredentialEnv    string            `json:"credential_env"`
	CredentialFile   string            `json:"credential_file,omitempty"`
	CredentialDigest string            `json:"credential_digest,omitempty"`
	Binaries         []string          `json:"binaries,omitempty"`
	AllowedPaths     []string          `json:"allowed_paths,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
}

// ProviderStatus reports an attached L7 provider observed on a sandbox.
type ProviderStatus struct {
	Name        string `json:"name"`
	Protocol    string `json:"protocol"`
	Enforcement string `json:"enforcement"`
	Attached    bool   `json:"attached"`
}

// SandboxSpec defines the desired state passed to SandboxBackend.Ensure.
type SandboxSpec struct {
	SandboxID   string            `json:"sandbox_id"`
	Image       string            `json:"image"`
	PolicyPath  string            `json:"policy_path,omitempty"`
	DataVolume  DataVolumeSpec    `json:"data_volume"`
	ExtraMounts []MountSpec       `json:"extra_mounts,omitempty"`
	Limits      ResourceLimits    `json:"limits"`
	TmpfsBytes  int64             `json:"tmpfs_bytes,omitempty"`
	Providers   []ProviderSpec    `json:"providers,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
}

// EnsureResult reports the verified outcome of SandboxBackend.Ensure.
type EnsureResult struct {
	SandboxID     string        `json:"sandbox_id"`
	WorkspaceName string        `json:"workspace_name"`
	Created       bool          `json:"created"`
	Status        SandboxStatus `json:"status"`
}

// UpgradeSpec defines an explicit base-image or policy upgrade for an existing
// sandbox. Implementations must strictly preserve the /sandbox/data volume
// mount and never drop or recreate guest data.
type UpgradeSpec struct {
	SandboxID   string            `json:"sandbox_id"`
	Image       string            `json:"image"`
	PolicyPath  string            `json:"policy_path,omitempty"`
	DataVolume  DataVolumeSpec    `json:"data_volume"`
	ExtraMounts []MountSpec       `json:"extra_mounts,omitempty"`
	Limits      ResourceLimits    `json:"limits"`
	TmpfsBytes  int64             `json:"tmpfs_bytes,omitempty"`
	Providers   []ProviderSpec    `json:"providers,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
}

// UpgradeResult reports the verified outcome of SandboxBackend.Upgrade.
type UpgradeResult struct {
	SandboxID           string        `json:"sandbox_id"`
	WorkspaceName       string        `json:"workspace_name"`
	PreviousImage       string        `json:"previous_image,omitempty"`
	CurrentImage        string        `json:"current_image"`
	DataVolumePreserved bool          `json:"data_volume_preserved"`
	Status              SandboxStatus `json:"status"`
}

// SandboxStatus captures the security-verified runtime state of a sandbox.
type SandboxStatus struct {
	SandboxID     string           `json:"sandbox_id"`
	WorkspaceName string           `json:"workspace_name"`
	ContainerID   string           `json:"container_id,omitempty"`
	State         State            `json:"state"`
	Image         string           `json:"image,omitempty"`
	ImageDigest   string           `json:"image_digest,omitempty"`
	Limits        ResourceLimits   `json:"limits"`
	Mounts        []MountSpec      `json:"mounts,omitempty"`
	Providers     []ProviderStatus `json:"providers,omitempty"`
	Verified      bool             `json:"verified"`
	InspectedAt   time.Time        `json:"inspected_at,omitempty"`
}

// ExecSpec configures a non-interactive command executed inside a sandbox.
type ExecSpec struct {
	Command []string          `json:"command"`
	WorkDir string            `json:"work_dir,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Stdin   []byte            `json:"-"`
	Timeout time.Duration     `json:"timeout,omitempty"`
}

// ExecResult captures command output and exit code from SandboxBackend.Exec.
type ExecResult struct {
	Stdout   []byte `json:"stdout,omitempty"`
	Stderr   []byte `json:"stderr,omitempty"`
	ExitCode int    `json:"exit_code"`
}

// SandboxBackend is the pluggable runtime seam implemented by OpenShell v1
// (and future Firecracker/Kata backends).
type SandboxBackend interface {
	Ensure(ctx context.Context, spec SandboxSpec) (EnsureResult, error)
	Start(ctx context.Context, sandboxID string) error
	Stop(ctx context.Context, sandboxID string) error
	Remove(ctx context.Context, sandboxID string) error
	Upgrade(ctx context.Context, spec UpgradeSpec) (UpgradeResult, error)
	Inspect(ctx context.Context, sandboxID string) (SandboxStatus, error)
	AttachProvider(ctx context.Context, sandboxID string, spec ProviderSpec) error
	Exec(ctx context.Context, sandboxID string, spec ExecSpec) (ExecResult, error)
}
