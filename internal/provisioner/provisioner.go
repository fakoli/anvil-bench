// Package provisioner implements the authoritative Anvil Bench lifecycle
// controller (anvil-bench provisioner).
//
// It reconciles Anvil Connect grants on a configurable interval (default 60s),
// handles on-demand single-flight provisioning requests over provision.sock,
// drops root privileges to runtime UID/GID 1000 for openshell, systemctl --user,
// and router-key invocations, enforces max_sandboxes and host /data free-space
// ceilings, performs non-destructive grant revocation via bench-proxy's
// control.sock while preserving persistent 16 GiB volumes and owners.json,
// disambiguates sandbox_id collisions on username reuse, retries deferred
// personal Hindsight memory enrollment, enforces opt-in Track A admin_only
// pairing, and limits base-image/policy upgrades strictly to explicit
// UpgradeExisting (--upgrade-existing) runs.
package provisioner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fakoli/anvil-bench/internal/config"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/proxy"
	"github.com/fakoli/anvil-bench/internal/sandbox"
)

// Operational defaults and safety ceilings for bench-provisioner.
const (
	// DefaultReconcileInterval is the authoritative Connect grant reconciliation period.
	DefaultReconcileInterval = 60 * time.Second

	// DefaultMinHostFreeBytes enforces a 24 GiB minimum free-space floor on /data
	// before allocating any new guest volume or sandbox.
	DefaultMinHostFreeBytes int64 = 24 << 30 // 25769803776 bytes

	// DefaultMaxSandboxes bounds concurrent active Track B guest sandboxes.
	// Track A host-native operator pairing does not count against this ceiling.
	DefaultMaxSandboxes = 16

	// DefaultRuntimeUID and DefaultRuntimeGID are the unprivileged host runtime
	// credentials used when dropping privileges from root for openshell,
	// systemctl --user, and router-key commands.
	DefaultRuntimeUID uint32 = 1000
	DefaultRuntimeGID uint32 = 1000

	// DefaultPortMin and DefaultPortMax bound the loopback port pool allocated to
	// guest forward units.
	DefaultPortMin = 18473
	DefaultPortMax = 18999

	// DefaultOperatorPort is the loopback port for opt-in Track A operator benches.
	DefaultOperatorPort = 8799

	// DefaultOperatorUpstream is the loopback HTTP URL for opt-in Track A operator benches.
	DefaultOperatorUpstream = "http://127.0.0.1:8799"

	// DefaultOperatorSandboxID is the fallback sandbox_id for Track A operator benches.
	DefaultOperatorSandboxID = "operator"

	// DefaultRevocationTTLSeconds is the control.sock revocation TTL on grant removal.
	DefaultRevocationTTLSeconds int64 = 300

	// DefaultRetryAfterSeconds is returned in HTTP 202 / provision.sock replies.
	DefaultRetryAfterSeconds = 3

	// DefaultPublicOrigin is the synthetic fallback public origin when omitted.
	DefaultPublicOrigin = "https://bench.example.test"

	// DefaultRouterURL is the host-local model router endpoint.
	DefaultRouterURL = "http://127.0.0.1:8000"

	// DefaultMemoryURL is the host-local Hindsight memory endpoint.
	DefaultMemoryURL = "http://127.0.0.1:8888"

	// DefaultBaseImage is the default guest runtime image tag.
	DefaultBaseImage = "anvil-bench/pi-roam-guest:v1"

	// DefaultRouterProviderName and DefaultMemoryProviderName identify OpenShell L7 providers.
	DefaultRouterProviderName = "anvil-router"
	DefaultMemoryProviderName = "anvil-pi-roam-memory"

	// DefaultRouterCredentialEnv and DefaultMemoryCredentialEnv name host-injected L7 credential env vars.
	DefaultRouterCredentialEnv = "ANVIL_ROUTER_API_KEY"
	DefaultMemoryCredentialEnv = "ANVIL_MEMORY_API_KEY"

	// ProviderStateSchemaVersion identifies provider-state/<sandbox_id>.json digest files.
	ProviderStateSchemaVersion = "anvil-bench-provider-state/v1"

	// Phase constants stored in SQLite benches.phase.
	PhaseProvisioning = "provisioning"
	PhaseRunning      = "running"
	PhaseRevoked      = "revoked"
	PhaseError        = "error"

	// Track constants stored in SQLite benches.track.
	TrackGuest    = "guest"
	TrackOperator = "operator"

	canonicalSQLiteTimeFmt = "2006-01-02T15:04:05.000000Z"
	maxSandboxIDLen        = 48
)

// reservedLoopbackPorts are host service ports excluded from guest loopback allocation.
var reservedLoopbackPorts = map[int]struct{}{
	8799:  {},
	8461:  {},
	17670: {},
	17671: {},
	18469: {},
	18470: {},
	18471: {},
	18472: {},
	30345: {},
}

var (
	// ErrInvalidConfig indicates invalid provisioner startup configuration.
	ErrInvalidConfig = errors.New("provisioner: invalid configuration")

	// ErrCapacityFull indicates the active guest sandbox ceiling (max_sandboxes) was reached.
	ErrCapacityFull = errors.New("provisioner: guest sandbox capacity reached")

	// ErrInsufficientDiskSpace indicates host /data free space is below min_host_free_bytes.
	ErrInsufficientDiskSpace = errors.New("provisioner: insufficient host disk space")

	// ErrPrivilegeDropRequired indicates a subprocess invocation attempted to stay UID 0 or GID 0.
	ErrPrivilegeDropRequired = errors.New("provisioner: non-root runtime UID/GID privilege drop required")

	// ErrNotGranted indicates the principal has no active Connect grant.
	ErrNotGranted = errors.New("provisioner: principal is not granted")

	// ErrTrackADenied indicates the caller is not authorized for Track A host-native pairing.
	ErrTrackADenied = errors.New("provisioner: track A host-native pairing denied")

	// ErrOwnershipConflict indicates a sandbox_id is durably owned by a different principal.
	ErrOwnershipConflict = errors.New("provisioner: sandbox ownership conflict")

	// ErrPortPoolExhausted indicates no free non-reserved loopback port remains in [PortMin, PortMax].
	ErrPortPoolExhausted = errors.New("provisioner: loopback port pool exhausted")

	// ErrMemoryDeferred indicates personal Hindsight memory enrollment is temporarily deferred.
	ErrMemoryDeferred = errors.New("provisioner: personal memory enrollment deferred")
)

var (
	reSafeSandboxID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$`)
	reSHA256Hex     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// CapacityError is a structured error returned when max_sandboxes blocks new guest provisioning.
type CapacityError struct {
	ActiveGuests int `json:"active_guests"`
	MaxSandboxes int `json:"max_sandboxes"`
}

func (e *CapacityError) Error() string {
	return fmt.Sprintf("%v: %d/%d active guest sandboxes", ErrCapacityFull, e.ActiveGuests, e.MaxSandboxes)
}

func (e *CapacityError) Unwrap() error { return ErrCapacityFull }

// DiskSpaceError is a structured error returned when host /data free space is below the floor.
type DiskSpaceError struct {
	DataRoot         string `json:"data_root"`
	FreeBytes        int64  `json:"free_bytes"`
	MinRequiredBytes int64  `json:"min_required_bytes"`
}

func (e *DiskSpaceError) Error() string {
	return fmt.Sprintf(
		"%v: %s has %d free bytes, requires at least %d bytes",
		ErrInsufficientDiskSpace, e.DataRoot, e.FreeBytes, e.MinRequiredBytes,
	)
}

func (e *DiskSpaceError) Unwrap() error { return ErrInsufficientDiskSpace }

// RuntimeCredential identifies the unprivileged host UID/GID used after dropping root.
type RuntimeCredential struct {
	UID uint32
	GID uint32
}

// ValidateRuntimeCredential fails closed with ErrPrivilegeDropRequired if UID or GID is 0.
func ValidateRuntimeCredential(cred RuntimeCredential) error {
	if cred.UID == 0 || cred.GID == 0 {
		return fmt.Errorf(
			"%w: refusing root execution with uid=%d gid=%d (expected non-zero runtime UID/GID such as %d:%d)",
			ErrPrivilegeDropRequired, cred.UID, cred.GID, DefaultRuntimeUID, DefaultRuntimeGID,
		)
	}
	return nil
}

// DroppedCommand describes a subprocess command that must run under non-root credentials.
type DroppedCommand struct {
	Name  string
	Args  []string
	Env   []string
	Stdin []byte
	Dir   string
	Cred  RuntimeCredential
}

// PrivilegeDropper executes subprocesses under dropped non-root UID/GID credentials.
type PrivilegeDropper interface {
	RunAs(ctx context.Context, cmd DroppedCommand) (sandbox.CommandResult, error)
}

// OSPrivilegeDropper executes commands via os/exec with syscall.SysProcAttr.Credential
// set strictly to non-zero runtime UID/GID.
type OSPrivilegeDropper struct{}

// RunAs validates non-root UID/GID fail-closed and runs cmd without invoking a shell.
func (OSPrivilegeDropper) RunAs(ctx context.Context, req DroppedCommand) (sandbox.CommandResult, error) {
	if ctx == nil {
		return sandbox.CommandResult{}, fmt.Errorf("%w: nil context", ErrInvalidConfig)
	}
	if err := ValidateRuntimeCredential(req.Cred); err != nil {
		return sandbox.CommandResult{}, err
	}
	if strings.TrimSpace(req.Name) == "" {
		return sandbox.CommandResult{}, fmt.Errorf("%w: empty command binary", ErrInvalidConfig)
	}

	cmd := exec.CommandContext(ctx, req.Name, req.Args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: req.Cred.UID,
			Gid: req.Cred.GID,
		},
	}
	if req.Dir != "" {
		cmd.Dir = req.Dir
	}
	if len(req.Env) > 0 {
		cmd.Env = append([]string(nil), req.Env...)
	}
	if len(req.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res := sandbox.CommandResult{
		Stdout: stdout.Bytes(),
		Stderr: stderr.Bytes(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		return res, err
	}
	return res, nil
}

// DroppedSandboxRunner adapts PrivilegeDropper to sandbox.CommandRunner so every
// openshell CLI invocation runs with dropped runtime UID/GID (default 1000:1000).
type DroppedSandboxRunner struct {
	dropper PrivilegeDropper
	cred    RuntimeCredential
}

var _ sandbox.CommandRunner = (*DroppedSandboxRunner)(nil)

// NewDroppedSandboxRunner constructs a sandbox.CommandRunner enforcing non-root UID/GID.
func NewDroppedSandboxRunner(dropper PrivilegeDropper, cred RuntimeCredential) (*DroppedSandboxRunner, error) {
	if err := ValidateRuntimeCredential(cred); err != nil {
		return nil, err
	}
	if dropper == nil {
		dropper = OSPrivilegeDropper{}
	}
	return &DroppedSandboxRunner{
		dropper: dropper,
		cred:    cred,
	}, nil
}

// Run executes req through PrivilegeDropper under the configured non-root UID/GID.
func (r *DroppedSandboxRunner) Run(ctx context.Context, req sandbox.CommandRequest) (sandbox.CommandResult, error) {
	if r == nil || r.dropper == nil {
		return sandbox.CommandResult{}, fmt.Errorf("%w: sandbox runner not initialized", ErrInvalidConfig)
	}
	if err := ValidateRuntimeCredential(r.cred); err != nil {
		return sandbox.CommandResult{}, err
	}
	return r.dropper.RunAs(ctx, DroppedCommand{
		Name:  req.Name,
		Args:  req.Args,
		Env:   req.Env,
		Stdin: req.Stdin,
		Dir:   req.Dir,
		Cred:  r.cred,
	})
}

// Grant represents one authoritative Anvil Connect application role entry.
type Grant struct {
	PrincipalID string `json:"principal_id"`
	Username    string `json:"username"`
	Role        string `json:"role"` // "member" or "admin"
	Disabled    bool   `json:"disabled,omitempty"`
}

// GrantRoster supplies the authoritative Anvil Connect grant roster.
type GrantRoster interface {
	ListGrants(ctx context.Context) ([]Grant, error)
}

// VolumeSpec describes the persistent guest ext4 volume to ensure.
type VolumeSpec struct {
	SandboxID      string
	OwnerPrincipal string
	DataRoot       string
	SizeBytes      int64
	InodeLimit     int64
}

// VolumeInfo describes a provisioned persistent guest volume.
type VolumeInfo struct {
	SandboxID   string
	VolumeName  string
	FSUUID      string
	ImagePath   string
	MountTarget string
	SizeBytes   int64
	InodeLimit  int64
	Created     bool
}

// VolumeEnsurer creates or mounts persistent 16 GiB guest volumes idempotently.
// Revocation intentionally never deletes customer volumes.
type VolumeEnsurer interface {
	EnsureVolume(ctx context.Context, spec VolumeSpec) (VolumeInfo, error)
}

// IdentityLayerSpec describes the offline per-bench identity container layer.
type IdentityLayerSpec struct {
	SandboxID      string
	OwnerPrincipal string
	OwnerUsername  string
	PublicOrigin   string
	BaseImage      string
	AdminOnly      bool
}

// IdentityLayerResult describes the resulting per-bench image tag and digest.
type IdentityLayerResult struct {
	ImageRef    string
	ImageDigest string
}

// IdentityLayerBuilder optionally builds the per-bench offline identity layer.
type IdentityLayerBuilder interface {
	EnsureIdentityLayer(ctx context.Context, spec IdentityLayerSpec) (IdentityLayerResult, error)
}

// RouterKeyResult holds non-secret L7 provider metadata for a bench's scoped router key.
// Raw keys must never be returned in CredentialDigest or written to state files.
type RouterKeyResult struct {
	ProviderName     string
	Endpoint         string
	CredentialEnv    string
	CredentialFile   string
	CredentialDigest string // optional 64-char SHA-256 hex digest for rotation tracking
}

// RouterKeyClient mints or retrieves a scoped router key under dropped UID 1000 privileges.
type RouterKeyClient interface {
	EnsureRouterKey(ctx context.Context, sandboxID, ownerPrincipal string, cred RuntimeCredential) (RouterKeyResult, error)
}

// DroppedRouterKeyClient invokes `anvil-serving router keys create` via PrivilegeDropper.
type DroppedRouterKeyClient struct {
	Dropper       PrivilegeDropper
	Binary        string
	RouterURL     string
	KeyDir        string
	ProviderName  string
	CredentialEnv string
}

// NewDroppedRouterKeyClient creates a privilege-dropping router-key CLI client.
func NewDroppedRouterKeyClient(dropper PrivilegeDropper, routerURL, keyDir string, cred RuntimeCredential) (*DroppedRouterKeyClient, error) {
	if err := ValidateRuntimeCredential(cred); err != nil {
		return nil, err
	}
	if dropper == nil {
		dropper = OSPrivilegeDropper{}
	}
	if strings.TrimSpace(routerURL) == "" {
		routerURL = DefaultRouterURL
	}
	return &DroppedRouterKeyClient{
		Dropper:       dropper,
		Binary:        "anvil-serving",
		RouterURL:     routerURL,
		KeyDir:        keyDir,
		ProviderName:  DefaultRouterProviderName,
		CredentialEnv: DefaultRouterCredentialEnv,
	}, nil
}

// EnsureRouterKey runs the router-key command under non-root cred (failing closed on UID/GID 0).
func (c *DroppedRouterKeyClient) EnsureRouterKey(ctx context.Context, sandboxID, ownerPrincipal string, cred RuntimeCredential) (RouterKeyResult, error) {
	if c == nil || c.Dropper == nil {
		return RouterKeyResult{}, fmt.Errorf("%w: router key client not initialized", ErrInvalidConfig)
	}
	if err := ValidateRuntimeCredential(cred); err != nil {
		return RouterKeyResult{}, err
	}
	if err := sandbox.ValidateSandboxID(sandboxID); err != nil {
		return RouterKeyResult{}, err
	}
	if !db.IsValidPrincipalID(ownerPrincipal) {
		return RouterKeyResult{}, fmt.Errorf("%w: invalid owner principal %q", ErrInvalidConfig, ownerPrincipal)
	}

	bin := strings.TrimSpace(c.Binary)
	if bin == "" {
		bin = "anvil-serving"
	}
	args := []string{
		"router", "keys", "create",
		"--name", "bench-" + sandboxID,
		"--owner", ownerPrincipal,
		"--json",
	}
	var credFile string
	if strings.TrimSpace(c.KeyDir) != "" {
		credFile = filepath.Join(filepath.Clean(c.KeyDir), sandboxID+".router.key")
		args = append(args, "--output-file", credFile)
	}

	res, err := c.Dropper.RunAs(ctx, DroppedCommand{
		Name: bin,
		Args: args,
		Cred: cred,
	})
	if err != nil {
		return RouterKeyResult{}, fmt.Errorf("ensure router key for %q: %w", sandboxID, err)
	}

	out := RouterKeyResult{
		ProviderName:   c.ProviderName,
		Endpoint:       c.RouterURL,
		CredentialEnv:  c.CredentialEnv,
		CredentialFile: credFile,
	}
	if out.ProviderName == "" {
		out.ProviderName = DefaultRouterProviderName
	}
	if out.Endpoint == "" {
		out.Endpoint = DefaultRouterURL
	}
	if out.CredentialEnv == "" {
		out.CredentialEnv = DefaultRouterCredentialEnv
	}

	// Parse optional JSON digest output (never storing raw secret values).
	trimmed := bytes.TrimSpace(res.Stdout)
	if len(trimmed) > 0 {
		var parsed struct {
			CredentialFile   string `json:"credential_file"`
			CredentialDigest string `json:"credential_digest"`
			SHA256           string `json:"sha256"`
		}
		if json.Unmarshal(trimmed, &parsed) == nil {
			if strings.TrimSpace(parsed.CredentialFile) != "" {
				out.CredentialFile = strings.TrimSpace(parsed.CredentialFile)
			}
			digest := strings.TrimSpace(parsed.CredentialDigest)
			if digest == "" {
				digest = strings.TrimSpace(parsed.SHA256)
			}
			if reSHA256Hex.MatchString(digest) {
				out.CredentialDigest = digest
			}
		}
	}
	return out, nil
}

// MemoryEnrollment holds non-secret L7 provider metadata for personal Hindsight memory.
type MemoryEnrollment struct {
	ProviderName     string
	Endpoint         string
	CredentialEnv    string
	CredentialFile   string
	CredentialDigest string // optional 64-char SHA-256 hex digest
	BankID           string
}

// MemoryEnroller enrolls a user's personal Hindsight memory bank and scoped key.
// Failures during initial sandbox creation are treated as deferred and retried on
// subsequent 60-second reconciles.
type MemoryEnroller interface {
	EnrollMemory(ctx context.Context, principalID, username, sandboxID string) (MemoryEnrollment, error)
}

// ForwardUnitManager manages per-sandbox loopback forward units under runtime UID 1000.
type ForwardUnitManager interface {
	EnsureForwardUnit(ctx context.Context, sandboxID, workspaceName string, port int, cred RuntimeCredential) error
	StopForwardUnit(ctx context.Context, sandboxID string, cred RuntimeCredential) error
}

// DroppedForwardUnitManager executes `systemctl --user` via PrivilegeDropper with UID/GID 1000.
type DroppedForwardUnitManager struct {
	Dropper    PrivilegeDropper
	Binary     string
	UnitPrefix string
}

// NewDroppedForwardUnitManager creates a privilege-dropping systemctl --user unit manager.
func NewDroppedForwardUnitManager(dropper PrivilegeDropper, cred RuntimeCredential) (*DroppedForwardUnitManager, error) {
	if err := ValidateRuntimeCredential(cred); err != nil {
		return nil, err
	}
	if dropper == nil {
		dropper = OSPrivilegeDropper{}
	}
	return &DroppedForwardUnitManager{
		Dropper:    dropper,
		Binary:     "systemctl",
		UnitPrefix: "anvil-bench-forward@",
	}, nil
}

func (m *DroppedForwardUnitManager) unitName(sandboxID string) string {
	prefix := m.UnitPrefix
	if prefix == "" {
		prefix = "anvil-bench-forward@"
	}
	return prefix + sandboxID + ".service"
}

// EnsureForwardUnit starts the per-sandbox forward unit via `systemctl --user` as UID/GID 1000.
func (m *DroppedForwardUnitManager) EnsureForwardUnit(ctx context.Context, sandboxID, workspaceName string, port int, cred RuntimeCredential) error {
	if m == nil || m.Dropper == nil {
		return fmt.Errorf("%w: forward unit manager not initialized", ErrInvalidConfig)
	}
	if err := ValidateRuntimeCredential(cred); err != nil {
		return err
	}
	if err := sandbox.ValidateSandboxID(sandboxID); err != nil {
		return err
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("%w: invalid forward port %d", ErrInvalidConfig, port)
	}
	bin := strings.TrimSpace(m.Binary)
	if bin == "" {
		bin = "systemctl"
	}
	unit := m.unitName(sandboxID)
	env := []string{
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", cred.UID),
		fmt.Sprintf("ANVIL_BENCH_WORKSPACE=%s", workspaceName),
		fmt.Sprintf("ANVIL_BENCH_PORT=%d", port),
	}
	if _, err := m.Dropper.RunAs(ctx, DroppedCommand{
		Name: bin,
		Args: []string{"--user", "enable", "--now", unit},
		Env:  env,
		Cred: cred,
	}); err != nil {
		return fmt.Errorf("start forward unit %q: %w", unit, err)
	}
	return nil
}

// StopForwardUnit disables and stops the per-sandbox forward unit via `systemctl --user` as UID/GID 1000.
func (m *DroppedForwardUnitManager) StopForwardUnit(ctx context.Context, sandboxID string, cred RuntimeCredential) error {
	if m == nil || m.Dropper == nil {
		return fmt.Errorf("%w: forward unit manager not initialized", ErrInvalidConfig)
	}
	if err := ValidateRuntimeCredential(cred); err != nil {
		return err
	}
	if err := sandbox.ValidateSandboxID(sandboxID); err != nil {
		return err
	}
	bin := strings.TrimSpace(m.Binary)
	if bin == "" {
		bin = "systemctl"
	}
	unit := m.unitName(sandboxID)
	env := []string{
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", cred.UID),
	}
	if _, err := m.Dropper.RunAs(ctx, DroppedCommand{
		Name: bin,
		Args: []string{"--user", "disable", "--now", unit},
		Env:  env,
		Cred: cred,
	}); err != nil {
		return fmt.Errorf("stop forward unit %q: %w", unit, err)
	}
	return nil
}

// ControlClient sends revoke and reload commands to bench-proxy over control.sock.
type ControlClient interface {
	Revoke(ctx context.Context, req proxy.ControlRequest) (proxy.ControlResponse, error)
	Reload(ctx context.Context) (proxy.ControlResponse, error)
}

// UnixControlClient sends control commands to bench-proxy using proxy.SendControlCommand.
type UnixControlClient struct {
	SocketPath string
}

// Revoke sends a revoke command over bench-proxy's private control.sock.
func (c *UnixControlClient) Revoke(ctx context.Context, req proxy.ControlRequest) (proxy.ControlResponse, error) {
	if c == nil || strings.TrimSpace(c.SocketPath) == "" {
		return proxy.ControlResponse{}, fmt.Errorf("%w: control socket path is empty", ErrInvalidConfig)
	}
	req.Action = "revoke"
	return proxy.SendControlCommand(ctx, c.SocketPath, req)
}

// Reload instructs bench-proxy to atomically reload routes.json and active revocations.
func (c *UnixControlClient) Reload(ctx context.Context) (proxy.ControlResponse, error) {
	if c == nil || strings.TrimSpace(c.SocketPath) == "" {
		return proxy.ControlResponse{}, fmt.Errorf("%w: control socket path is empty", ErrInvalidConfig)
	}
	return proxy.SendControlCommand(ctx, c.SocketPath, proxy.ControlRequest{Action: "reload"})
}

// HostFreeBytesFunc reports available unprivileged bytes on the filesystem backing path.
type HostFreeBytesFunc func(path string) (int64, error)

// DefaultHostFreeBytes queries syscall.Statfs to determine available free bytes on path.
func DefaultHostFreeBytes(path string) (int64, error) {
	if strings.TrimSpace(path) == "" {
		return 0, fmt.Errorf("%w: empty data root path", ErrInvalidConfig)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, fmt.Errorf("statfs %q: %w", path, err)
	}
	bsize := uint64(st.Bsize)
	avail := st.Bavail
	if bsize == 0 {
		return 0, nil
	}
	const maxInt64 = uint64(1<<63 - 1)
	if avail > maxInt64/bsize {
		return int64(maxInt64), nil
	}
	return int64(avail * bsize), nil
}

// RouteWriter reads and atomically writes bench-proxy's routes.json file.
type RouteWriter interface {
	ReadRoutes(ctx context.Context) ([]proxy.Route, error)
	WriteRoutes(ctx context.Context, routes []proxy.Route) error
}

// AtomicRouteFileWriter reads and atomically writes routes.json with symlink protection
// and strict proxy.NewRouteTable validation prior to atomic rename.
type AtomicRouteFileWriter struct {
	Path string
	Mode os.FileMode
}

// ReadRoutes loads routes.json if present; returns an empty slice when the file does not yet exist.
func (w *AtomicRouteFileWriter) ReadRoutes(_ context.Context) ([]proxy.Route, error) {
	if w == nil || strings.TrimSpace(w.Path) == "" {
		return nil, fmt.Errorf("%w: routes path is empty", ErrInvalidConfig)
	}
	absPath, err := filepath.Abs(w.Path)
	if err != nil {
		return nil, fmt.Errorf("resolve routes path: %w", err)
	}
	if err := verifyNoSymlinkFilePath(absPath); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(absPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open routes file %q: %w", absPath, err)
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat routes file %q: %w", absPath, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: routes path %q is not a regular file", ErrInvalidConfig, absPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return nil, fmt.Errorf("read routes file %q: %w", absPath, err)
	}
	if len(data) > 1<<20 {
		return nil, fmt.Errorf("routes file %q exceeds 1 MiB", absPath)
	}

	var rf proxy.RouteFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rf); err != nil {
		return nil, fmt.Errorf("decode routes file %q: %w", absPath, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("routes file %q contains trailing JSON data", absPath)
	}
	if rf.Schema != "" && rf.Schema != proxy.RoutesSchemaVersion {
		return nil, fmt.Errorf("routes file %q has unsupported schema %q", absPath, rf.Schema)
	}
	if _, err := proxy.NewRouteTable(rf.Routes); err != nil {
		return nil, fmt.Errorf("validate routes file %q: %w", absPath, err)
	}
	return rf.Routes, nil
}

// WriteRoutes validates routes via proxy.NewRouteTable and writes routes.json atomically.
func (w *AtomicRouteFileWriter) WriteRoutes(_ context.Context, routes []proxy.Route) error {
	if w == nil || strings.TrimSpace(w.Path) == "" {
		return fmt.Errorf("%w: routes path is empty", ErrInvalidConfig)
	}
	sorted := make([]proxy.Route, len(routes))
	copy(sorted, routes)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].SandboxID < sorted[j].SandboxID
	})
	if _, err := proxy.NewRouteTable(sorted); err != nil {
		return fmt.Errorf("validate routes before write: %w", err)
	}

	absPath, err := filepath.Abs(w.Path)
	if err != nil {
		return fmt.Errorf("resolve routes path: %w", err)
	}
	dir := filepath.Dir(absPath)
	if err := verifyNoSymlinkAncestors(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create routes directory %q: %w", dir, err)
	}
	if err := verifyNoSymlinkFilePath(absPath); err != nil {
		return err
	}

	payload := proxy.RouteFile{
		Schema: proxy.RoutesSchemaVersion,
		Routes: sorted,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal routes file: %w", err)
	}
	raw = append(raw, '\n')

	mode := w.Mode
	if mode == 0 {
		mode = 0o640
	}

	tmp, err := os.CreateTemp(dir, ".routes.json.tmp-*")
	if err != nil {
		return fmt.Errorf("create temp routes file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp routes file: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp routes file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp routes file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp routes file: %w", err)
	}

	if err := verifyNoSymlinkFilePath(absPath); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, absPath); err != nil {
		return fmt.Errorf("rename routes file into place: %w", err)
	}
	cleanup = false

	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Config configures a Provisioner instance and its injectable seams.
type Config struct {
	// Store persists principals, benches, volume receipts, and audit events.
	Store *db.Store

	// OwnersPath is the durable 0600 owners.json mirror path.
	OwnersPath string

	// ProviderStateDir optionally stores SHA-256 digest files for provider rotation tracking.
	ProviderStateDir string

	// Sandbox is the pluggable SandboxBackend (e.g. OpenShell v1 driver).
	Sandbox sandbox.SandboxBackend

	// Roster supplies authoritative Anvil Connect grants.
	Roster GrantRoster

	// Volumes provisions persistent 16 GiB guest volumes.
	Volumes VolumeEnsurer

	// IdentityLayers optionally builds the per-bench offline identity layer.
	IdentityLayers IdentityLayerBuilder

	// RouterKeys mints/retrieves scoped router keys under runtime UID 1000.
	RouterKeys RouterKeyClient

	// Memory optionally enrolls personal Hindsight memory banks (deferred on failure).
	Memory MemoryEnroller

	// ForwardUnits manages per-sandbox loopback forward units under runtime UID 1000.
	ForwardUnits ForwardUnitManager

	// Control communicates with bench-proxy over control.sock (revoke & reload).
	Control ControlClient

	// Routes reads and writes routes.json.
	Routes RouteWriter

	// HostFreeBytes reports available bytes on DataRoot (defaults to DefaultHostFreeBytes).
	HostFreeBytes HostFreeBytesFunc

	// RuntimeCredential overrides runtime UID/GID (defaults to 1000:1000 when nil).
	// Explicitly specifying UID == 0 or GID == 0 fails closed with ErrPrivilegeDropRequired.
	RuntimeCredential *RuntimeCredential

	// ReconcileInterval controls the periodic reconciler tick (defaults to 60s).
	ReconcileInterval time.Duration

	// DataRoot is the host storage path checked against MinHostFreeBytes.
	DataRoot string

	// VolumeSizeBytes defaults to 16 GiB.
	VolumeSizeBytes int64

	// VolumeInodeLimit defaults to 524,288 inodes.
	VolumeInodeLimit int64

	// MinHostFreeBytes defaults to 24 GiB.
	MinHostFreeBytes int64

	// MaxSandboxes defaults to 16 active Track B guest sandboxes.
	MaxSandboxes int

	// PortMin and PortMax bound guest loopback forward ports (default 18473..18999).
	PortMin int
	PortMax int

	// CPUs and MemoryBytes configure guest sandbox resource ceilings (capped at 2 CPU / 4 GiB).
	CPUs        int
	MemoryBytes int64

	// PublicOrigin is embedded in identity layer specs (default https://bench.example.test).
	PublicOrigin string

	// BaseImage and BaseImageDigest identify the desired guest image and digest.
	// Changing BaseImageDigest does NOT auto-upgrade running sandboxes on 60s reconcile;
	// only explicit UpgradeExisting applies upgrades to active sandboxes.
	BaseImage       string
	BaseImageDigest string
	PolicyPath      string

	// RouterURL and MemoryURL configure host-local L7 provider endpoints.
	RouterURL string
	MemoryURL string

	// AutoEnrollMemory enables deferred personal Hindsight memory enrollment.
	AutoEnrollMemory bool

	// AdminHostPrincipal optionally opts a single admin principal into Track A
	// host-native pairing (admin_only: true). Empty disables Track A.
	AdminHostPrincipal string

	// OperatorUpstream is the Track A loopback upstream (default http://127.0.0.1:8799).
	OperatorUpstream string

	// OperatorPort is the Track A loopback port recorded in SQLite (default 8799).
	OperatorPort int

	// OperatorSandboxID is the sandbox_id assigned to Track A operator benches (default "operator").
	OperatorSandboxID string

	// RevocationTTLSeconds is sent to control.sock on grant revocation (default 300).
	RevocationTTLSeconds int64

	// Now overrides the clock for deterministic tests.
	Now func() time.Time

	// Logger receives structured operational logs.
	Logger *slog.Logger
}

// ConfigFromManifest populates Config defaults from a validated deployment Manifest.
func ConfigFromManifest(m *config.Manifest) Config {
	if m == nil {
		return Config{}
	}
	return Config{
		PublicOrigin:       m.PublicOrigin,
		AdminHostPrincipal: m.Identity.AdminHostPrincipal,
		DataRoot:           m.Storage.DataRoot,
		VolumeSizeBytes:    m.Storage.VolumeSizeBytes,
		VolumeInodeLimit:   m.Storage.VolumeInodeLimit,
		MinHostFreeBytes:   m.Storage.MinHostFreeBytes,
		MaxSandboxes:       m.Storage.MaxSandboxes,
		PortMin:            m.Runtime.PortMin,
		PortMax:            m.Runtime.PortMax,
		CPUs:               m.Runtime.CPUs,
		MemoryBytes:        m.Runtime.MemoryBytes,
		RouterURL:          m.AIEngines.RouterURL,
		AutoEnrollMemory:   m.AIEngines.AutoEnrollMemory,
	}
}

// ReconcileReport summarizes one ReconcileOnce pass.
type ReconcileReport struct {
	Provisioned     []string `json:"provisioned,omitempty"`
	Started         []string `json:"started,omitempty"`
	Revoked         []string `json:"revoked,omitempty"`
	MemoryAttached  []string `json:"memory_attached,omitempty"`
	MemoryDeferred  []string `json:"memory_deferred,omitempty"`
	SkippedUpgrades []string `json:"skipped_upgrades,omitempty"`
	TrackARouted    []string `json:"track_a_routed,omitempty"`
	Errors          []error  `json:"-"`
}

// UpgradeReport summarizes one explicit UpgradeExisting (--upgrade-existing) pass.
type UpgradeReport struct {
	Upgraded []string `json:"upgraded,omitempty"`
	UpToDate []string `json:"up_to_date,omitempty"`
	Skipped  []string `json:"skipped,omitempty"`
	Errors   []error  `json:"-"`
}

// EnsureOutcome reports the synchronous outcome of EnsureNow.
type EnsureOutcome struct {
	PrincipalID string `json:"principal_id"`
	SandboxID   string `json:"sandbox_id"`
	Track       string `json:"track"`
	Port        int    `json:"port"`
	Created     bool   `json:"created"`
	AdminOnly   bool   `json:"admin_only,omitempty"`
}

// Provisioner coordinates authoritative Connect grant reconciliation, single-flight
// provisioning, non-destructive revocation, and explicit upgrades.
type Provisioner struct {
	cfg    Config
	cred   RuntimeCredential
	now    func() time.Time
	logger *slog.Logger

	// cfgMu guards hot-updatable BaseImage/BaseImageDigest/PolicyPath fields.
	cfgMu           sync.RWMutex
	baseImage       string
	baseImageDigest string
	policyPath      string

	// Lock hierarchy (strictly ordered to prevent deadlocks):
	//   1. principalLocksMu -> per-principal *sync.Mutex
	//   2. stateMu (short critical sections for reservations, ports, DB/owners/routes state)
	//   3. inFlightMu (leaf lock for queued async ensure deduplication)
	principalLocksMu sync.Mutex
	principalLocks   map[string]*sync.Mutex

	stateMu        sync.Mutex
	reservedGuests map[string]struct{}
	reservedPorts  map[int]string

	inFlightMu sync.Mutex
	inFlight   map[string]bool // principalID -> true if Track B guest
	closed     bool

	bgCtx     context.Context
	bgCancel  context.CancelFunc
	bgWG      sync.WaitGroup
	closeOnce sync.Once
}

// New validates cfg and constructs a ready-to-run Provisioner.
func New(cfg Config) (*Provisioner, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: Store is required", ErrInvalidConfig)
	}
	if cfg.Sandbox == nil {
		return nil, fmt.Errorf("%w: Sandbox backend is required", ErrInvalidConfig)
	}
	if cfg.Roster == nil {
		return nil, fmt.Errorf("%w: GrantRoster is required", ErrInvalidConfig)
	}
	if cfg.Volumes == nil {
		return nil, fmt.Errorf("%w: VolumeEnsurer is required", ErrInvalidConfig)
	}
	if cfg.RouterKeys == nil {
		return nil, fmt.Errorf("%w: RouterKeyClient is required", ErrInvalidConfig)
	}
	if cfg.ForwardUnits == nil {
		return nil, fmt.Errorf("%w: ForwardUnitManager is required", ErrInvalidConfig)
	}
	if cfg.Control == nil {
		return nil, fmt.Errorf("%w: ControlClient is required", ErrInvalidConfig)
	}
	if cfg.Routes == nil {
		return nil, fmt.Errorf("%w: RouteWriter is required", ErrInvalidConfig)
	}

	cred := RuntimeCredential{UID: DefaultRuntimeUID, GID: DefaultRuntimeGID}
	if cfg.RuntimeCredential != nil {
		cred = *cfg.RuntimeCredential
	}
	if err := ValidateRuntimeCredential(cred); err != nil {
		return nil, err
	}

	if cfg.ReconcileInterval <= 0 {
		cfg.ReconcileInterval = DefaultReconcileInterval
	}
	if cfg.DataRoot == "" {
		cfg.DataRoot = "/data/anvil-bench"
	}
	if cfg.VolumeSizeBytes <= 0 {
		cfg.VolumeSizeBytes = db.DefaultVolumeSizeBytes
	}
	if cfg.VolumeInodeLimit <= 0 {
		cfg.VolumeInodeLimit = db.DefaultVolumeInodeLimit
	}
	if cfg.MinHostFreeBytes <= 0 {
		cfg.MinHostFreeBytes = DefaultMinHostFreeBytes
	}
	if cfg.MaxSandboxes <= 0 {
		cfg.MaxSandboxes = DefaultMaxSandboxes
	}
	if cfg.PortMin <= 0 {
		cfg.PortMin = DefaultPortMin
	}
	if cfg.PortMax <= 0 {
		cfg.PortMax = DefaultPortMax
	}
	if cfg.PortMin < 1024 || cfg.PortMax > 65535 || cfg.PortMin > cfg.PortMax {
		return nil, fmt.Errorf("%w: invalid port range [%d, %d]", ErrInvalidConfig, cfg.PortMin, cfg.PortMax)
	}
	if cfg.CPUs <= 0 {
		cfg.CPUs = sandbox.DefaultCPUs
	}
	if cfg.CPUs > sandbox.MaxCPUs {
		cfg.CPUs = sandbox.MaxCPUs
	}
	if cfg.MemoryBytes <= 0 {
		cfg.MemoryBytes = sandbox.DefaultMemoryBytes
	}
	if cfg.MemoryBytes > sandbox.MaxMemoryBytes {
		cfg.MemoryBytes = sandbox.MaxMemoryBytes
	}
	if strings.TrimSpace(cfg.PublicOrigin) == "" {
		cfg.PublicOrigin = DefaultPublicOrigin
	}
	if strings.TrimSpace(cfg.BaseImage) == "" {
		cfg.BaseImage = DefaultBaseImage
	}
	if strings.TrimSpace(cfg.RouterURL) == "" {
		cfg.RouterURL = DefaultRouterURL
	}
	if strings.TrimSpace(cfg.MemoryURL) == "" {
		cfg.MemoryURL = DefaultMemoryURL
	}
	if cfg.AdminHostPrincipal != "" && !db.IsValidPrincipalID(cfg.AdminHostPrincipal) {
		return nil, fmt.Errorf("%w: invalid identity.admin_host_principal %q", ErrInvalidConfig, cfg.AdminHostPrincipal)
	}
	if strings.TrimSpace(cfg.OperatorUpstream) == "" {
		cfg.OperatorUpstream = DefaultOperatorUpstream
	}
	if cfg.OperatorPort <= 0 {
		cfg.OperatorPort = DefaultOperatorPort
	}
	if cfg.OperatorPort < 1 || cfg.OperatorPort > 65535 {
		return nil, fmt.Errorf("%w: invalid operator port %d", ErrInvalidConfig, cfg.OperatorPort)
	}
	if strings.TrimSpace(cfg.OperatorSandboxID) == "" {
		cfg.OperatorSandboxID = DefaultOperatorSandboxID
	}
	if !reSafeSandboxID.MatchString(cfg.OperatorSandboxID) {
		return nil, fmt.Errorf("%w: invalid operator sandbox_id %q", ErrInvalidConfig, cfg.OperatorSandboxID)
	}
	if cfg.RevocationTTLSeconds <= 0 {
		cfg.RevocationTTLSeconds = DefaultRevocationTTLSeconds
	}
	if cfg.HostFreeBytes == nil {
		cfg.HostFreeBytes = DefaultHostFreeBytes
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())

	return &Provisioner{
		cfg:             cfg,
		cred:            cred,
		now:             nowFn,
		logger:          logger,
		baseImage:       cfg.BaseImage,
		baseImageDigest: cfg.BaseImageDigest,
		policyPath:      cfg.PolicyPath,
		principalLocks:  make(map[string]*sync.Mutex),
		reservedGuests:  make(map[string]struct{}),
		reservedPorts:   make(map[int]string),
		inFlight:        make(map[string]bool),
		bgCtx:           bgCtx,
		bgCancel:        bgCancel,
	}, nil
}

// Close cancels queued background jobs and waits for them to exit cleanly.
func (p *Provisioner) Close() error {
	if p == nil {
		return nil
	}
	p.closeOnce.Do(func() {
		p.inFlightMu.Lock()
		p.closed = true
		p.bgCancel()
		p.inFlightMu.Unlock()
		p.bgWG.Wait()
	})
	return nil
}

// WaitInFlight blocks until all currently queued asynchronous ensure jobs complete
// or ctx is cancelled.
func (p *Provisioner) WaitInFlight(ctx context.Context) error {
	if p == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		p.bgWG.Wait()
		close(done)
	}()
	if ctx == nil {
		<-done
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// SetDesiredImage updates the desired base image, digest, and optional policy path.
// Background 60-second reconciles will NOT restart or upgrade existing active
// sandboxes; only explicit UpgradeExisting applies the updated image to existing
// sandboxes.
func (p *Provisioner) SetDesiredImage(image, digest, policyPath string) {
	p.cfgMu.Lock()
	defer p.cfgMu.Unlock()
	if strings.TrimSpace(image) != "" {
		p.baseImage = strings.TrimSpace(image)
	}
	p.baseImageDigest = strings.TrimSpace(digest)
	if policyPath != "" {
		p.policyPath = strings.TrimSpace(policyPath)
	}
}

func (p *Provisioner) desiredImageConfig() (image, digest, policyPath string) {
	p.cfgMu.RLock()
	defer p.cfgMu.RUnlock()
	return p.baseImage, p.baseImageDigest, p.policyPath
}

// RuntimeCredential returns the validated non-root UID/GID used for privilege drops.
func (p *Provisioner) RuntimeCredential() RuntimeCredential {
	return p.cred
}

// EvaluateTrackAPairing enforces opt-in Track A host-native operator pairing fail-closed.
// Pairing is denied unless identity.admin_host_principal is configured, principalID
// matches it exactly, and role is "admin".
func (p *Provisioner) EvaluateTrackAPairing(principalID, role string) error {
	if p == nil || p.cfg.AdminHostPrincipal == "" {
		return fmt.Errorf("%w: identity.admin_host_principal is not configured", ErrTrackADenied)
	}
	if !db.IsValidPrincipalID(principalID) || principalID != p.cfg.AdminHostPrincipal {
		return fmt.Errorf("%w: principal %q is not the configured admin_host_principal", ErrTrackADenied, principalID)
	}
	if strings.TrimSpace(role) != "admin" {
		return fmt.Errorf("%w: role %q is not \"admin\"", ErrTrackADenied, role)
	}
	return nil
}

// RunReconciler executes an immediate reconciliation pass and then ticks at
// Config.ReconcileInterval (default 60s) until ctx is cancelled.
func (p *Provisioner) RunReconciler(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := p.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
		p.logger.Warn("initial reconcile pass finished with error", "error", err)
	}

	ticker := time.NewTicker(p.cfg.ReconcileInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if _, err := p.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
				p.logger.Warn("periodic reconcile pass finished with error", "error", err)
			}
		}
	}
}

// ReconcileOnce polls the authoritative Connect GrantRoster and reconciles revocations,
// Track A pairing transitions, missing guest sandboxes, and deferred memory enrollment.
//
// Running customer sandboxes are NEVER automatically restarted or upgraded when base
// image digests change; use UpgradeExisting (--upgrade-existing) explicitly instead.
func (p *Provisioner) ReconcileOnce(ctx context.Context) (ReconcileReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ReconcileReport{}, err
	}

	var report ReconcileReport

	grants, err := p.fetchAndValidateRoster(ctx)
	if err != nil {
		return report, err
	}

	activeGrants := make(map[string]Grant, len(grants))
	for _, g := range grants {
		if !g.Disabled {
			activeGrants[g.PrincipalID] = g
		}
	}

	// Snapshot current benches and routes to identify revocations first (freeing capacity).
	benches, err := p.listBenches(ctx)
	if err != nil {
		return report, err
	}
	routes, err := p.cfg.Routes.ReadRoutes(ctx)
	if err != nil {
		return report, fmt.Errorf("read routes: %w", err)
	}

	routeByOwner := make(map[string]proxy.Route, len(routes))
	for _, r := range routes {
		routeByOwner[r.OwnerPrincipal] = r
	}

	// Collect principals needing full revocation (no longer in activeGrants)
	// or unauthorized admin_only route removal.
	revokeSet := make(map[string]struct{})
	for _, b := range benches {
		if _, granted := activeGrants[b.OwnerPrincipal]; !granted {
			_, hasRoute := routeByOwner[b.OwnerPrincipal]
			if b.Phase != PhaseRevoked || hasRoute {
				revokeSet[b.OwnerPrincipal] = struct{}{}
			}
		}
	}
	for _, r := range routes {
		if _, granted := activeGrants[r.OwnerPrincipal]; !granted {
			revokeSet[r.OwnerPrincipal] = struct{}{}
			continue
		}
		if r.AdminOnly {
			g := activeGrants[r.OwnerPrincipal]
			if p.EvaluateTrackAPairing(g.PrincipalID, g.Role) != nil {
				revokeSet[r.OwnerPrincipal] = struct{}{}
			}
		}
	}

	revokeList := make([]string, 0, len(revokeSet))
	for sub := range revokeSet {
		revokeList = append(revokeList, sub)
	}
	sort.Strings(revokeList)

	for _, sub := range revokeList {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		// If this principal is still granted (e.g. Track A admin -> member or unauthorized
		// admin_only route), revoke ONLY the unauthorized Track A route here; active grant
		// loop below will then ensure their isolated Track B guest bench.
		if g, stillGranted := activeGrants[sub]; stillGranted {
			if err := p.revokeUnauthorizedTrackARoute(ctx, sub); err != nil {
				report.Errors = append(report.Errors, err)
			} else {
				report.Revoked = append(report.Revoked, g.PrincipalID)
			}
			continue
		}
		if err := p.revokePrincipal(ctx, sub, "connect grant revoked"); err != nil {
			report.Errors = append(report.Errors, err)
		} else {
			report.Revoked = append(report.Revoked, sub)
		}
	}

	// Reconcile active grants in deterministic order.
	activeSubs := make([]string, 0, len(activeGrants))
	for sub := range activeGrants {
		activeSubs = append(activeSubs, sub)
	}
	sort.Strings(activeSubs)

	for _, sub := range activeSubs {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		grant := activeGrants[sub]
		if err := p.reconcileGrantedPrincipal(ctx, grant, &report); err != nil {
			report.Errors = append(report.Errors, err)
		}
	}

	if len(report.Errors) > 0 {
		return report, errors.Join(report.Errors...)
	}
	return report, nil
}

// UpgradeExisting explicitly upgrades active granted Track B guest sandboxes whose
// running image digest differs from the configured desired digest (or when BaseImage
// changed). This implements the explicit --upgrade-existing workflow; background 60s
// reconciliation never invokes SandboxBackend.Upgrade.
func (p *Provisioner) UpgradeExisting(ctx context.Context) (UpgradeReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return UpgradeReport{}, err
	}

	var report UpgradeReport

	grants, err := p.fetchAndValidateRoster(ctx)
	if err != nil {
		return report, err
	}
	activeGrants := make(map[string]Grant, len(grants))
	for _, g := range grants {
		if !g.Disabled {
			activeGrants[g.PrincipalID] = g
		}
	}

	benches, err := p.listBenches(ctx)
	if err != nil {
		return report, err
	}

	for _, b := range benches {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		grant, granted := activeGrants[b.OwnerPrincipal]
		if !granted || b.Phase != PhaseRunning || b.Track != TrackGuest {
			report.Skipped = append(report.Skipped, b.SandboxID)
			continue
		}
		if err := p.upgradeGuestBench(ctx, grant, b.SandboxID, &report); err != nil {
			report.Errors = append(report.Errors, err)
		}
	}

	if len(report.Errors) > 0 {
		return report, errors.Join(report.Errors...)
	}
	return report, nil
}

// EnsureNow synchronously re-verifies principalID against GrantRoster and ensures its
// bench is provisioned and routed under the per-principal single-flight lock.
func (p *Provisioner) EnsureNow(ctx context.Context, principalID string) (EnsureOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !db.IsValidPrincipalID(principalID) {
		return EnsureOutcome{}, fmt.Errorf("%w: invalid principal_id %q", ErrInvalidConfig, principalID)
	}

	grant, err := p.lookupActiveGrant(ctx, principalID)
	if err != nil {
		return EnsureOutcome{}, err
	}

	var report ReconcileReport
	if err := p.reconcileGrantedPrincipal(ctx, grant, &report); err != nil {
		return EnsureOutcome{}, err
	}

	bench, err := p.getBenchByOwner(ctx, principalID)
	if err != nil {
		return EnsureOutcome{}, err
	}
	created := len(report.Provisioned) > 0
	return EnsureOutcome{
		PrincipalID: principalID,
		SandboxID:   bench.SandboxID,
		Track:       bench.Track,
		Port:        bench.Port,
		Created:     created,
		AdminOnly:   bench.Track == TrackOperator,
	}, nil
}

// QueueEnsure handles an on-demand provision.sock "ensure" request:
//  1. Re-verifies principalID against Connect's GrantRoster (never trusts callers blindly).
//  2. Returns "denied" immediately if ungranted/disabled, if Track B capacity is full,
//     or if /data free space is below min_host_free_bytes — without invoking SandboxBackend.Ensure.
//  3. Returns "ready" if an active route already exists and matches the caller's track.
//  4. Coalesces concurrent requests for the same principal via single-flight deduplication
//     and queues background provisioning, returning {"status":"provisioning","retry_after":3}.
func (p *Provisioner) QueueEnsure(ctx context.Context, principalID string) (proxy.ProvisionResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !db.IsValidPrincipalID(principalID) {
		return proxy.ProvisionResponse{
			Status:  "denied",
			Message: "invalid principal identifier",
		}, fmt.Errorf("%w: invalid principal %q", ErrNotGranted, principalID)
	}

	grant, err := p.lookupActiveGrant(ctx, principalID)
	if err != nil {
		if errors.Is(err, ErrNotGranted) {
			return proxy.ProvisionResponse{
				Status:  "denied",
				Message: "principal has no active bench grant",
			}, nil
		}
		return proxy.ProvisionResponse{
			Status:  "error",
			Message: "unable to verify grant roster",
		}, err
	}

	wantTrackA := p.EvaluateTrackAPairing(grant.PrincipalID, grant.Role) == nil

	// Check if already provisioned and routed on the expected track.
	if ready, err := p.isPrincipalRoutedOnTrack(ctx, principalID, wantTrackA); err == nil && ready {
		return proxy.ProvisionResponse{
			Status:     "ready",
			RetryAfter: 1,
		}, nil
	}

	// Fast-path check if single-flight provisioning is already in flight for this principal.
	p.inFlightMu.Lock()
	if p.closed || p.bgCtx.Err() != nil {
		p.inFlightMu.Unlock()
		return proxy.ProvisionResponse{
			Status:  "error",
			Message: "provisioner is shutting down",
		}, context.Canceled
	}
	if _, active := p.inFlight[principalID]; active {
		p.inFlightMu.Unlock()
		return proxy.ProvisionResponse{
			Status:     "provisioning",
			RetryAfter: DefaultRetryAfterSeconds,
		}, nil
	}
	p.inFlightMu.Unlock()

	// For Track B guest benches without an existing volume receipt, verify /data free-space
	// floor before claiming a single-flight slot or ever invoking SandboxBackend.Ensure.
	if !wantTrackA {
		if err := p.checkGuestDiskAdmission(ctx, principalID); err != nil {
			if errors.Is(err, ErrInsufficientDiskSpace) {
				p.recordAudit(ctx, "provisioner", "ensure_denied", "", "denied", map[string]any{
					"principal_id": principalID,
					"reason":       "insufficient_disk_space",
				})
				return proxy.ProvisionResponse{
					Status:  "denied",
					Message: err.Error(),
				}, nil
			}
			return proxy.ProvisionResponse{
				Status:  "error",
				Message: "admission check failed",
			}, err
		}
	}

	// Atomically enforce guest capacity and claim the single-flight slot under
	// stateMu -> inFlightMu so concurrent callers competing for the last slot cannot
	// over-admit or mutually reject each other, and Close() cannot race with bgWG.Add(1).
	p.stateMu.Lock()
	p.inFlightMu.Lock()
	if p.closed || p.bgCtx.Err() != nil {
		p.inFlightMu.Unlock()
		p.stateMu.Unlock()
		return proxy.ProvisionResponse{
			Status:  "error",
			Message: "provisioner is shutting down",
		}, context.Canceled
	}
	if _, active := p.inFlight[principalID]; active {
		p.inFlightMu.Unlock()
		p.stateMu.Unlock()
		return proxy.ProvisionResponse{
			Status:     "provisioning",
			RetryAfter: DefaultRetryAfterSeconds,
		}, nil
	}
	if !wantTrackA {
		activeGuests, countErr := p.countActiveGuestsLockedHoldingInFlight(ctx, principalID)
		if countErr != nil {
			p.inFlightMu.Unlock()
			p.stateMu.Unlock()
			return proxy.ProvisionResponse{
				Status:  "error",
				Message: "admission check failed",
			}, countErr
		}
		if activeGuests >= p.cfg.MaxSandboxes {
			p.inFlightMu.Unlock()
			p.stateMu.Unlock()
			capErr := &CapacityError{
				ActiveGuests: activeGuests,
				MaxSandboxes: p.cfg.MaxSandboxes,
			}
			p.recordAudit(ctx, "provisioner", "ensure_denied", "", "denied", map[string]any{
				"principal_id": principalID,
				"reason":       "capacity_full",
			})
			return proxy.ProvisionResponse{
				Status:  "denied",
				Message: capErr.Error(),
			}, nil
		}
	}
	p.inFlight[principalID] = !wantTrackA
	p.bgWG.Add(1)
	p.inFlightMu.Unlock()
	p.stateMu.Unlock()

	go func(g Grant) {
		defer p.bgWG.Done()
		defer func() {
			p.inFlightMu.Lock()
			delete(p.inFlight, g.PrincipalID)
			p.inFlightMu.Unlock()
		}()

		var report ReconcileReport
		if err := p.reconcileGrantedPrincipal(p.bgCtx, g, &report); err != nil && p.bgCtx.Err() == nil {
			p.logger.Warn("queued single-flight provision failed", "principal_id", g.PrincipalID, "error", err)
		}
	}(grant)

	return proxy.ProvisionResponse{
		Status:     "provisioning",
		RetryAfter: DefaultRetryAfterSeconds,
	}, nil
}

// --- Core reconciliation & lifecycle operations ---

func (p *Provisioner) reconcileGrantedPrincipal(ctx context.Context, grant Grant, report *ReconcileReport) error {
	unlock := p.lockPrincipal(grant.PrincipalID)
	defer unlock()

	if p.EvaluateTrackAPairing(grant.PrincipalID, grant.Role) == nil {
		return p.ensureTrackAOperator(ctx, grant, report)
	}
	return p.ensureTrackBGuest(ctx, grant, report)
}

func (p *Provisioner) ensureTrackAOperator(ctx context.Context, grant Grant, report *ReconcileReport) error {
	// Defensive re-check: fail closed if not authorized for Track A.
	if err := p.EvaluateTrackAPairing(grant.PrincipalID, grant.Role); err != nil {
		return err
	}

	if _, err := p.cfg.Store.EnsurePrincipal(ctx, grant.PrincipalID, grant.Username); err != nil {
		return fmt.Errorf("ensure operator principal %q: %w", grant.PrincipalID, err)
	}
	_ = p.setPrincipalDisabled(ctx, grant.PrincipalID, false)

	existing, exists, err := p.findBenchByOwner(ctx, grant.PrincipalID)
	if err != nil {
		return err
	}

	var sandboxID string
	var needRouteUpdate bool

	if exists {
		sandboxID = existing.SandboxID
		// Transition: pinned operator promoted from member (guest) -> admin (Track A).
		// Cut guest /chord sessions, stop guest forward unit + sandbox (preserving guest volume!),
		// whenever a prior guest bench was not already cleanly revoked.
		if existing.Track == TrackGuest && existing.Phase != PhaseRevoked {
			if err := p.sendControlRevoke(ctx, grant.PrincipalID, existing.SandboxID, "operator switched to track A"); err != nil {
				return err
			}
			if err := p.cfg.ForwardUnits.StopForwardUnit(ctx, existing.SandboxID, p.cred); err != nil {
				return fmt.Errorf("stop guest forward unit during track A switch: %w", err)
			}
			if err := p.cfg.Sandbox.Stop(ctx, existing.SandboxID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
				return fmt.Errorf("stop guest sandbox during track A switch: %w", err)
			}
		}

		existing.Track = TrackOperator
		existing.Port = p.cfg.OperatorPort
		existing.Phase = PhaseRunning
		existing.UpdatedAt = p.now()
		if err := p.updateBench(ctx, existing); err != nil {
			return err
		}
		needRouteUpdate = true
	} else {
		p.stateMu.Lock()
		owners, err := p.loadMergedOwnersLocked(ctx)
		if err != nil {
			p.stateMu.Unlock()
			return err
		}
		sandboxID = allocateSandboxID(p.cfg.OperatorSandboxID, grant.PrincipalID, owners)
		ws := sandbox.DeriveWorkspaceName(sandboxID)
		bench := db.Bench{
			SandboxID:      sandboxID,
			OwnerPrincipal: grant.PrincipalID,
			Track:          TrackOperator,
			WorkspaceName:  ws,
			Port:           p.cfg.OperatorPort,
			Phase:          PhaseRunning,
			UpdatedAt:      p.now(),
		}
		if err := p.cfg.Store.CreateBench(ctx, bench); err != nil {
			p.stateMu.Unlock()
			return fmt.Errorf("create operator bench %q: %w", sandboxID, err)
		}
		if err := p.syncOwnersMirrorLocked(ctx); err != nil {
			p.stateMu.Unlock()
			return err
		}
		p.stateMu.Unlock()
		needRouteUpdate = true
	}

	desiredRoute := proxy.Route{
		SandboxID:      sandboxID,
		OwnerPrincipal: grant.PrincipalID,
		OwnerUsername:  grant.Username,
		Upstream:       p.cfg.OperatorUpstream,
		AdminOnly:      true,
	}

	changed, err := p.upsertRoute(ctx, desiredRoute)
	if err != nil {
		return err
	}
	if changed || needRouteUpdate {
		if changed {
			if err := p.reloadProxy(ctx); err != nil {
				return err
			}
			p.recordAudit(ctx, "provisioner", "track_a_pair", sandboxID, "ok", map[string]any{
				"principal_id": grant.PrincipalID,
				"admin_only":   true,
				"upstream":     p.cfg.OperatorUpstream,
			})
		}
		if report != nil {
			if !exists {
				report.Provisioned = append(report.Provisioned, sandboxID)
			}
			report.TrackARouted = append(report.TrackARouted, sandboxID)
		}
	}
	return nil
}

func (p *Provisioner) ensureTrackBGuest(ctx context.Context, grant Grant, report *ReconcileReport) error {
	if _, err := p.cfg.Store.EnsurePrincipal(ctx, grant.PrincipalID, grant.Username); err != nil {
		return fmt.Errorf("ensure guest principal %q: %w", grant.PrincipalID, err)
	}
	_ = p.setPrincipalDisabled(ctx, grant.PrincipalID, false)

	// If this principal previously held an admin_only: true Track A route (e.g. operator
	// demoted admin -> member), cut active /chord sessions and remove the Track A route
	// first while leaving the host-native operator service untouched.
	if err := p.removeAdminOnlyRouteIfPresent(ctx, grant.PrincipalID); err != nil {
		return err
	}

	existing, exists, err := p.findBenchByOwner(ctx, grant.PrincipalID)
	if err != nil {
		return err
	}

	// Case 1: Already active guest bench — NEVER auto-upgrade or restart!
	// Only retry deferred memory enrollment, rotate credentials if changed, and ensure route exists.
	if exists && existing.Track == TrackGuest && existing.Phase == PhaseRunning {
		return p.reconcileRunningGuest(ctx, grant, existing, report)
	}

	// Case 2: New guest bench OR re-enabling a previously revoked/stopped guest bench
	// (or pinned operator demoted from Track A to Track B).
	// Reserve guest capacity slot atomically BEFORE invoking VolumeEnsurer or SandboxBackend.Ensure.
	if err := p.reserveGuestSlot(ctx, grant.PrincipalID); err != nil {
		if errors.Is(err, ErrCapacityFull) {
			p.recordAudit(ctx, "provisioner", "provision_denied", "", "denied", map[string]any{
				"principal_id": grant.PrincipalID,
				"reason":       "capacity_full",
			})
		}
		return err
	}
	defer p.releaseGuestSlot(grant.PrincipalID)

	// Check whether a persistent volume receipt already exists for this bench.
	var existingReceipt *db.VolumeReceipt
	if exists {
		if rec, recErr := p.cfg.Store.GetVolumeReceipt(ctx, existing.SandboxID); recErr == nil {
			existingReceipt = &rec
		} else if !errors.Is(recErr, db.ErrNotFound) {
			return fmt.Errorf("lookup volume receipt for %q: %w", existing.SandboxID, recErr)
		}
	}

	// Enforce /data free-space floor BEFORE allocating any new volume or calling SandboxBackend.Ensure.
	if existingReceipt == nil {
		if err := p.checkHostDiskSpace(); err != nil {
			p.recordAudit(ctx, "provisioner", "provision_denied", "", "denied", map[string]any{
				"principal_id": grant.PrincipalID,
				"reason":       "insufficient_disk_space",
			})
			return err
		}
	}

	// Allocate or reuse durable sandbox_id and loopback port under stateMu.
	sandboxID, workspaceName, port, isNewBench, err := p.prepareGuestIdentityAndPort(ctx, grant, existing, exists)
	if err != nil {
		return err
	}
	defer p.releasePortReservation(port, grant.PrincipalID)

	// 1. Ensure persistent 16 GiB volume and durable volume receipt.
	volInfo, err := p.cfg.Volumes.EnsureVolume(ctx, VolumeSpec{
		SandboxID:      sandboxID,
		OwnerPrincipal: grant.PrincipalID,
		DataRoot:       p.cfg.DataRoot,
		SizeBytes:      p.cfg.VolumeSizeBytes,
		InodeLimit:     p.cfg.VolumeInodeLimit,
	})
	if err != nil {
		p.markBenchPhaseBestEffort(ctx, sandboxID, PhaseError)
		return fmt.Errorf("ensure volume for %q: %w", sandboxID, err)
	}
	volName := strings.TrimSpace(volInfo.VolumeName)
	if volName == "" {
		volName = "vol-" + sandboxID
	}
	if existingReceipt == nil {
		rec := db.VolumeReceipt{
			SandboxID:      sandboxID,
			VolumeName:     volName,
			FSUUID:         volInfo.FSUUID,
			ImagePath:      volInfo.ImagePath,
			MountTarget:    volInfo.MountTarget,
			SizeBytes:      volInfo.SizeBytes,
			InodeLimit:     volInfo.InodeLimit,
			OwnerPrincipal: grant.PrincipalID,
		}
		if rec.FSUUID == "" {
			rec.FSUUID = "uuid-" + sandboxID
		}
		if rec.ImagePath == "" {
			rec.ImagePath = filepath.Join(p.cfg.DataRoot, "volumes", sandboxID+".ext4")
		}
		if rec.MountTarget == "" {
			rec.MountTarget = filepath.Join(p.cfg.DataRoot, "mounts", sandboxID)
		}
		if rec.SizeBytes <= 0 {
			rec.SizeBytes = p.cfg.VolumeSizeBytes
		}
		if rec.InodeLimit <= 0 {
			rec.InodeLimit = p.cfg.VolumeInodeLimit
		}
		if err := p.cfg.Store.RecordVolumeReceipt(ctx, rec); err != nil {
			if !errors.Is(err, db.ErrConflict) {
				return fmt.Errorf("record volume receipt for %q: %w", sandboxID, err)
			}
			existingRec, getErr := p.cfg.Store.GetVolumeReceipt(ctx, sandboxID)
			if getErr != nil {
				return fmt.Errorf("%w: volume receipt conflict for %q: %v", ErrOwnershipConflict, sandboxID, getErr)
			}
			if existingRec.OwnerPrincipal != grant.PrincipalID ||
				existingRec.VolumeName != rec.VolumeName ||
				existingRec.ImagePath != rec.ImagePath {
				return fmt.Errorf(
					"%w: volume receipt conflict for %q (existing owner=%s vol=%q img=%q)",
					ErrOwnershipConflict, sandboxID, existingRec.OwnerPrincipal, existingRec.VolumeName, existingRec.ImagePath,
				)
			}
		}
	}

	// 2. Build/resolve per-bench identity layer.
	baseImg, baseDigest, policyPath := p.desiredImageConfig()
	imageRef := baseImg
	imageDigest := baseDigest
	if p.cfg.IdentityLayers != nil {
		layerRes, err := p.cfg.IdentityLayers.EnsureIdentityLayer(ctx, IdentityLayerSpec{
			SandboxID:      sandboxID,
			OwnerPrincipal: grant.PrincipalID,
			OwnerUsername:  grant.Username,
			PublicOrigin:   p.cfg.PublicOrigin,
			BaseImage:      baseImg,
			AdminOnly:      false,
		})
		if err != nil {
			p.markBenchPhaseBestEffort(ctx, sandboxID, PhaseError)
			return fmt.Errorf("ensure identity layer for %q: %w", sandboxID, err)
		}
		if strings.TrimSpace(layerRes.ImageRef) != "" {
			imageRef = strings.TrimSpace(layerRes.ImageRef)
		}
		if strings.TrimSpace(layerRes.ImageDigest) != "" {
			imageDigest = strings.TrimSpace(layerRes.ImageDigest)
		}
	}

	// 3. Mint/ensure scoped router key under dropped UID/GID 1000.
	if err := ValidateRuntimeCredential(p.cred); err != nil {
		return err
	}
	routerKey, err := p.cfg.RouterKeys.EnsureRouterKey(ctx, sandboxID, grant.PrincipalID, p.cred)
	if err != nil {
		p.markBenchPhaseBestEffort(ctx, sandboxID, PhaseError)
		return fmt.Errorf("ensure router key for %q: %w", sandboxID, err)
	}
	providers := []sandbox.ProviderSpec{p.buildRouterProviderSpec(routerKey)}
	providerDigests := make(map[string]string)
	if reSHA256Hex.MatchString(routerKey.CredentialDigest) {
		providerDigests[providers[0].Name] = routerKey.CredentialDigest
	}

	// 4. Attempt optional personal Hindsight memory enrollment.
	// Deferred enrollment NEVER blocks initial sandbox creation.
	memoryAttached := exists && existing.MemoryAttached
	if p.cfg.AutoEnrollMemory && p.cfg.Memory != nil {
		memEnroll, memErr := p.cfg.Memory.EnrollMemory(ctx, grant.PrincipalID, grant.Username, sandboxID)
		if memErr != nil {
			memoryAttached = false
			p.logger.Warn("deferred personal memory enrollment; will retry on next reconcile",
				"sandbox_id", sandboxID,
				"principal_id", grant.PrincipalID,
				"error", memErr,
			)
			p.recordAudit(ctx, "provisioner", "memory_enroll", sandboxID, "deferred", map[string]any{
				"principal_id": grant.PrincipalID,
				"reason":       memErr.Error(),
			})
			if report != nil {
				report.MemoryDeferred = append(report.MemoryDeferred, sandboxID)
			}
		} else {
			memSpec := p.buildMemoryProviderSpec(memEnroll)
			providers = append(providers, memSpec)
			if reSHA256Hex.MatchString(memEnroll.CredentialDigest) {
				providerDigests[memSpec.Name] = memEnroll.CredentialDigest
			}
			memoryAttached = true
			if report != nil {
				report.MemoryAttached = append(report.MemoryAttached, sandboxID)
			}
		}
	}

	// 5. Ensure and start sandbox via pluggable SandboxBackend.
	spec := sandbox.SandboxSpec{
		SandboxID:  sandboxID,
		Image:      imageRef,
		PolicyPath: policyPath,
		DataVolume: sandbox.DataVolumeSpec{
			VolumeName:  volName,
			Destination: sandbox.DataMountDestination,
		},
		Limits: sandbox.ResourceLimits{
			CPUs:        p.cfg.CPUs,
			MemoryBytes: p.cfg.MemoryBytes,
			SwapBytes:   sandbox.MaxSwapBytes,
			PidsLimit:   sandbox.DefaultPidsLimit,
		},
		Providers: providers,
		Labels: map[string]string{
			"anvil.sandbox_id": sandboxID,
			"anvil.track":      TrackGuest,
			"anvil.managed":    "true",
		},
	}

	ensureRes, err := p.cfg.Sandbox.Ensure(ctx, spec)
	if err != nil {
		p.markBenchPhaseBestEffort(ctx, sandboxID, PhaseError)
		return fmt.Errorf("ensure sandbox %q: %w", sandboxID, err)
	}
	if ensureRes.Status.State != sandbox.StateRunning {
		if err := p.cfg.Sandbox.Start(ctx, sandboxID); err != nil {
			p.markBenchPhaseBestEffort(ctx, sandboxID, PhaseError)
			return fmt.Errorf("start sandbox %q: %w", sandboxID, err)
		}
	}
	if imageDigest == "" && ensureRes.Status.ImageDigest != "" {
		imageDigest = ensureRes.Status.ImageDigest
	}

	// 6. Start loopback forward unit under dropped UID/GID 1000.
	if err := p.cfg.ForwardUnits.EnsureForwardUnit(ctx, sandboxID, workspaceName, port, p.cred); err != nil {
		p.markBenchPhaseBestEffort(ctx, sandboxID, PhaseError)
		return fmt.Errorf("ensure forward unit for %q: %w", sandboxID, err)
	}

	// 7. Record provider digest tracking (SHA-256 digests only, never raw secrets).
	if err := p.writeProviderDigestState(sandboxID, providerDigests); err != nil {
		p.logger.Warn("failed to write provider digest state", "sandbox_id", sandboxID, "error", err)
	}

	// 8. Persist running bench state, update routes.json, and reload bench-proxy.
	updatedBench := db.Bench{
		SandboxID:      sandboxID,
		OwnerPrincipal: grant.PrincipalID,
		Track:          TrackGuest,
		WorkspaceName:  workspaceName,
		Port:           port,
		Phase:          PhaseRunning,
		ImageDigest:    imageDigest,
		MemoryAttached: memoryAttached,
		UpdatedAt:      p.now(),
	}
	if err := p.updateBench(ctx, updatedBench); err != nil {
		return err
	}

	route := proxy.Route{
		SandboxID:      sandboxID,
		OwnerPrincipal: grant.PrincipalID,
		OwnerUsername:  grant.Username,
		Upstream:       fmt.Sprintf("http://127.0.0.1:%d", port),
		AdminOnly:      false,
	}
	if _, err := p.upsertRoute(ctx, route); err != nil {
		return err
	}
	if err := p.reloadProxy(ctx); err != nil {
		return err
	}

	action := "provision"
	if !isNewBench {
		action = "start"
	}
	p.recordAudit(ctx, "provisioner", action, sandboxID, "ok", map[string]any{
		"principal_id":    grant.PrincipalID,
		"workspace_name":  workspaceName,
		"port":            port,
		"memory_attached": memoryAttached,
	})

	if report != nil {
		if isNewBench || ensureRes.Created {
			report.Provisioned = append(report.Provisioned, sandboxID)
		} else {
			report.Started = append(report.Started, sandboxID)
		}
	}
	return nil
}

func (p *Provisioner) reconcileRunningGuest(ctx context.Context, grant Grant, bench db.Bench, report *ReconcileReport) error {
	// Never auto-upgrade running customer sandboxes during background 60s reconciliation!
	_, desiredDigest, _ := p.desiredImageConfig()
	if desiredDigest != "" && bench.ImageDigest != desiredDigest {
		if report != nil {
			report.SkippedUpgrades = append(report.SkippedUpgrades, bench.SandboxID)
		}
	}

	// Retry deferred personal Hindsight memory enrollment automatically on 60s reconciles.
	if p.cfg.AutoEnrollMemory && !bench.MemoryAttached && p.cfg.Memory != nil {
		memEnroll, memErr := p.cfg.Memory.EnrollMemory(ctx, grant.PrincipalID, grant.Username, bench.SandboxID)
		if memErr != nil {
			p.logger.Warn("deferred personal memory retry still pending",
				"sandbox_id", bench.SandboxID,
				"principal_id", grant.PrincipalID,
				"error", memErr,
			)
			if report != nil {
				report.MemoryDeferred = append(report.MemoryDeferred, bench.SandboxID)
			}
		} else {
			memSpec := p.buildMemoryProviderSpec(memEnroll)
			if err := p.cfg.Sandbox.AttachProvider(ctx, bench.SandboxID, memSpec); err != nil {
				return fmt.Errorf("attach deferred memory provider to %q: %w", bench.SandboxID, err)
			}
			bench.MemoryAttached = true
			bench.UpdatedAt = p.now()
			if err := p.updateBench(ctx, bench); err != nil {
				return err
			}
			if reSHA256Hex.MatchString(memEnroll.CredentialDigest) {
				digests := p.readProviderDigestState(bench.SandboxID)
				digests[memSpec.Name] = memEnroll.CredentialDigest
				_ = p.writeProviderDigestState(bench.SandboxID, digests)
			}
			p.recordAudit(ctx, "provisioner", "memory_enroll", bench.SandboxID, "ok", map[string]any{
				"principal_id": grant.PrincipalID,
				"provider":     memSpec.Name,
			})
			if report != nil {
				report.MemoryAttached = append(report.MemoryAttached, bench.SandboxID)
			}
		}
	}

	// Optional credential rotation tracking via provider-state/<sandbox_id>.json (SHA-256 digests only).
	if p.cfg.ProviderStateDir != "" {
		if err := p.reconcileProviderRotation(ctx, grant, bench); err != nil {
			return err
		}
	}

	// Ensure route is present (e.g. if routes.json was recreated).
	route := proxy.Route{
		SandboxID:      bench.SandboxID,
		OwnerPrincipal: grant.PrincipalID,
		OwnerUsername:  grant.Username,
		Upstream:       fmt.Sprintf("http://127.0.0.1:%d", bench.Port),
		AdminOnly:      false,
	}
	changed, err := p.upsertRoute(ctx, route)
	if err != nil {
		return err
	}
	if changed {
		if err := p.reloadProxy(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provisioner) reconcileProviderRotation(ctx context.Context, grant Grant, bench db.Bench) error {
	if err := ValidateRuntimeCredential(p.cred); err != nil {
		return err
	}
	routerKey, err := p.cfg.RouterKeys.EnsureRouterKey(ctx, bench.SandboxID, grant.PrincipalID, p.cred)
	if err != nil {
		return fmt.Errorf("check router key rotation for %q: %w", bench.SandboxID, err)
	}
	if !reSHA256Hex.MatchString(routerKey.CredentialDigest) {
		return nil
	}
	spec := p.buildRouterProviderSpec(routerKey)
	digests := p.readProviderDigestState(bench.SandboxID)
	if digests[spec.Name] == routerKey.CredentialDigest {
		return nil
	}
	if err := p.cfg.Sandbox.AttachProvider(ctx, bench.SandboxID, spec); err != nil {
		return fmt.Errorf("rotate router provider on %q: %w", bench.SandboxID, err)
	}
	digests[spec.Name] = routerKey.CredentialDigest
	return p.writeProviderDigestState(bench.SandboxID, digests)
}

func (p *Provisioner) upgradeGuestBench(ctx context.Context, grant Grant, sandboxID string, report *UpgradeReport) error {
	unlock := p.lockPrincipal(grant.PrincipalID)
	defer unlock()

	bench, err := p.cfg.Store.GetBench(ctx, sandboxID)
	if err != nil {
		return err
	}
	if bench.Track != TrackGuest || bench.Phase != PhaseRunning {
		report.Skipped = append(report.Skipped, sandboxID)
		return nil
	}

	baseImg, baseDigest, policyPath := p.desiredImageConfig()
	imageRef := baseImg
	desiredDigest := baseDigest
	if p.cfg.IdentityLayers != nil {
		layerRes, err := p.cfg.IdentityLayers.EnsureIdentityLayer(ctx, IdentityLayerSpec{
			SandboxID:      bench.SandboxID,
			OwnerPrincipal: grant.PrincipalID,
			OwnerUsername:  grant.Username,
			PublicOrigin:   p.cfg.PublicOrigin,
			BaseImage:      baseImg,
			AdminOnly:      false,
		})
		if err != nil {
			return fmt.Errorf("ensure identity layer for upgrade %q: %w", bench.SandboxID, err)
		}
		if strings.TrimSpace(layerRes.ImageRef) != "" {
			imageRef = strings.TrimSpace(layerRes.ImageRef)
		}
		if strings.TrimSpace(layerRes.ImageDigest) != "" {
			desiredDigest = strings.TrimSpace(layerRes.ImageDigest)
		}
	}

	if desiredDigest != "" && bench.ImageDigest == desiredDigest {
		report.UpToDate = append(report.UpToDate, bench.SandboxID)
		return nil
	}

	rec, err := p.cfg.Store.GetVolumeReceipt(ctx, bench.SandboxID)
	if err != nil {
		return fmt.Errorf("read volume receipt before upgrade %q: %w", bench.SandboxID, err)
	}
	if rec.OwnerPrincipal != grant.PrincipalID {
		return fmt.Errorf("%w: volume receipt for %q belongs to %s", ErrOwnershipConflict, bench.SandboxID, rec.OwnerPrincipal)
	}

	if err := ValidateRuntimeCredential(p.cred); err != nil {
		return err
	}
	routerKey, err := p.cfg.RouterKeys.EnsureRouterKey(ctx, bench.SandboxID, grant.PrincipalID, p.cred)
	if err != nil {
		return fmt.Errorf("ensure router key before upgrade %q: %w", bench.SandboxID, err)
	}
	providers := []sandbox.ProviderSpec{p.buildRouterProviderSpec(routerKey)}
	memoryAttached := bench.MemoryAttached
	if bench.MemoryAttached && p.cfg.AutoEnrollMemory && p.cfg.Memory != nil {
		memEnroll, memErr := p.cfg.Memory.EnrollMemory(ctx, grant.PrincipalID, grant.Username, bench.SandboxID)
		if memErr != nil {
			memoryAttached = false
			p.logger.Warn("memory re-enrollment deferred during upgrade; will retry on next reconcile",
				"sandbox_id", bench.SandboxID,
				"principal_id", grant.PrincipalID,
				"error", memErr,
			)
			p.recordAudit(ctx, "provisioner", "memory_enroll", bench.SandboxID, "deferred", map[string]any{
				"principal_id": grant.PrincipalID,
				"stage":        "upgrade",
				"reason":       memErr.Error(),
			})
		} else {
			providers = append(providers, p.buildMemoryProviderSpec(memEnroll))
		}
	}

	upRes, err := p.cfg.Sandbox.Upgrade(ctx, sandbox.UpgradeSpec{
		SandboxID:  bench.SandboxID,
		Image:      imageRef,
		PolicyPath: policyPath,
		DataVolume: sandbox.DataVolumeSpec{
			VolumeName:  rec.VolumeName,
			Destination: sandbox.DataMountDestination,
		},
		Limits: sandbox.ResourceLimits{
			CPUs:        p.cfg.CPUs,
			MemoryBytes: p.cfg.MemoryBytes,
			SwapBytes:   sandbox.MaxSwapBytes,
			PidsLimit:   sandbox.DefaultPidsLimit,
		},
		Providers: providers,
		Labels: map[string]string{
			"anvil.sandbox_id": bench.SandboxID,
			"anvil.track":      TrackGuest,
			"anvil.managed":    "true",
		},
	})
	if err != nil {
		return fmt.Errorf("upgrade sandbox %q: %w", bench.SandboxID, err)
	}
	if !upRes.DataVolumePreserved {
		return fmt.Errorf("upgrade sandbox %q failed to verify data volume preservation", bench.SandboxID)
	}
	if err := p.cfg.ForwardUnits.EnsureForwardUnit(ctx, bench.SandboxID, bench.WorkspaceName, bench.Port, p.cred); err != nil {
		return fmt.Errorf("restart forward unit after upgrade %q: %w", bench.SandboxID, err)
	}

	newDigest := desiredDigest
	if newDigest == "" && upRes.Status.ImageDigest != "" {
		newDigest = upRes.Status.ImageDigest
	}
	bench.ImageDigest = newDigest
	bench.MemoryAttached = memoryAttached
	bench.UpdatedAt = p.now()
	if err := p.updateBench(ctx, bench); err != nil {
		return err
	}

	p.recordAudit(ctx, "provisioner", "upgrade", bench.SandboxID, "ok", map[string]any{
		"principal_id":          grant.PrincipalID,
		"previous_image":        upRes.PreviousImage,
		"current_image":         upRes.CurrentImage,
		"image_digest":          newDigest,
		"data_volume_preserved": upRes.DataVolumePreserved,
	})
	report.Upgraded = append(report.Upgraded, bench.SandboxID)
	return nil
}

// revokePrincipal executes non-destructive grant revocation in strict order:
//  1. control.sock revoke FIRST (cuts active /chord WebSockets + persists cutoff)
//  2. stop forward unit (UID 1000) and stop sandbox (guest track only)
//  3. update SQLite bench phase to "revoked" (NEVER delete bench, volume_receipt, volume, or owners.json!)
//  4. remove route from routes.json
//  5. reload bench-proxy
//  6. append audit event
func (p *Provisioner) revokePrincipal(ctx context.Context, principalID, reason string) error {
	unlock := p.lockPrincipal(principalID)
	defer unlock()

	bench, hasBench, err := p.findBenchByOwner(ctx, principalID)
	if err != nil {
		return err
	}

	var sandboxID string
	if hasBench {
		sandboxID = bench.SandboxID
	} else {
		if r, ok, rErr := p.findRouteByOwner(ctx, principalID); rErr == nil && ok {
			sandboxID = r.SandboxID
		}
	}

	var errs []error

	// Step 1: control.sock revoke MUST run FIRST.
	if err := p.sendControlRevoke(ctx, principalID, sandboxID, reason); err != nil {
		errs = append(errs, err)
	}

	// Step 2: Stop forward unit + sandbox (guest track only; never stop host-native Track A daemon).
	if hasBench && bench.Track == TrackGuest {
		if err := ValidateRuntimeCredential(p.cred); err != nil {
			errs = append(errs, err)
		} else {
			if err := p.cfg.ForwardUnits.StopForwardUnit(ctx, bench.SandboxID, p.cred); err != nil {
				errs = append(errs, fmt.Errorf("stop forward unit %q: %w", bench.SandboxID, err))
			}
			if err := p.cfg.Sandbox.Stop(ctx, bench.SandboxID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
				errs = append(errs, fmt.Errorf("stop sandbox %q: %w", bench.SandboxID, err))
			}
		}
	}

	// Step 3: Remove route from routes.json.
	removed, err := p.removeRouteByOwner(ctx, principalID)
	if err != nil {
		errs = append(errs, err)
	}

	// Step 4: Reload bench-proxy.
	if removed || hasBench {
		if err := p.reloadProxy(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	// Step 5: Preserve volume, volume_receipts, bench record, and owners.json.
	// Record PhaseRevoked ONLY when every teardown step succeeded; otherwise record
	// PhaseError so subsequent 60s reconciles retry incomplete teardown.
	if hasBench {
		if len(errs) > 0 {
			bench.Phase = PhaseError
		} else {
			bench.Phase = PhaseRevoked
		}
		bench.UpdatedAt = p.now()
		if err := p.updateBench(ctx, bench); err != nil {
			errs = append(errs, err)
		}
	}
	_ = p.setPrincipalDisabled(ctx, principalID, true)

	// Step 6: Append audit event (only pass sandbox_id if it exists in benches table).
	auditSandboxID := ""
	if hasBench {
		auditSandboxID = bench.SandboxID
	}
	outcome := "ok"
	if len(errs) > 0 {
		outcome = "partial_error"
	}
	p.recordAudit(ctx, "provisioner", "revoke", auditSandboxID, outcome, map[string]any{
		"principal_id":     principalID,
		"reason":           reason,
		"volume_preserved": true,
	})

	return errors.Join(errs...)
}

func (p *Provisioner) revokeUnauthorizedTrackARoute(ctx context.Context, principalID string) error {
	unlock := p.lockPrincipal(principalID)
	defer unlock()
	return p.removeAdminOnlyRouteIfPresent(ctx, principalID)
}

func (p *Provisioner) removeAdminOnlyRouteIfPresent(ctx context.Context, principalID string) error {
	route, ok, err := p.findRouteByOwner(ctx, principalID)
	if err != nil || !ok || !route.AdminOnly {
		return err
	}
	if err := p.sendControlRevoke(ctx, principalID, route.SandboxID, "track A admin_only access revoked"); err != nil {
		return err
	}
	if _, err := p.removeRouteByOwner(ctx, principalID); err != nil {
		return err
	}
	if err := p.reloadProxy(ctx); err != nil {
		return err
	}
	p.recordAudit(ctx, "provisioner", "track_a_revoke", "", "ok", map[string]any{
		"principal_id": principalID,
		"sandbox_id":   route.SandboxID,
	})
	return nil
}

// --- Guardrails, locking, ownership & port allocation ---

func (p *Provisioner) lockPrincipal(principalID string) func() {
	p.principalLocksMu.Lock()
	mu, ok := p.principalLocks[principalID]
	if !ok {
		mu = &sync.Mutex{}
		p.principalLocks[principalID] = mu
	}
	p.principalLocksMu.Unlock()

	mu.Lock()
	return mu.Unlock
}

func (p *Provisioner) checkGuestDiskAdmission(ctx context.Context, principalID string) error {
	existing, exists, err := p.findBenchByOwner(ctx, principalID)
	if err != nil {
		return err
	}
	hasReceipt := false
	if exists {
		if _, rErr := p.cfg.Store.GetVolumeReceipt(ctx, existing.SandboxID); rErr == nil {
			hasReceipt = true
		} else if !errors.Is(rErr, db.ErrNotFound) {
			return fmt.Errorf("lookup volume receipt for %q: %w", existing.SandboxID, rErr)
		}
	}
	if !hasReceipt {
		return p.checkHostDiskSpace()
	}
	return nil
}

func (p *Provisioner) reserveGuestSlot(ctx context.Context, principalID string) error {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()

	p.inFlightMu.Lock()
	activeGuests, err := p.countActiveGuestsLockedHoldingInFlight(ctx, principalID)
	p.inFlightMu.Unlock()
	if err != nil {
		return err
	}
	if activeGuests >= p.cfg.MaxSandboxes {
		return &CapacityError{
			ActiveGuests: activeGuests,
			MaxSandboxes: p.cfg.MaxSandboxes,
		}
	}
	p.reservedGuests[principalID] = struct{}{}
	return nil
}

func (p *Provisioner) releaseGuestSlot(principalID string) {
	p.stateMu.Lock()
	delete(p.reservedGuests, principalID)
	p.stateMu.Unlock()
}

func (p *Provisioner) countActiveGuestsLockedHoldingInFlight(ctx context.Context, excludePrincipal string) (int, error) {
	benches, err := p.listBenches(ctx)
	if err != nil {
		return 0, err
	}
	active := make(map[string]struct{})
	for _, b := range benches {
		if b.OwnerPrincipal == excludePrincipal {
			continue
		}
		// Track A host-native operator routes NEVER count against max_sandboxes.
		if b.Track != TrackGuest {
			continue
		}
		if b.Phase == PhaseRunning || b.Phase == PhaseProvisioning {
			active[b.OwnerPrincipal] = struct{}{}
		}
	}
	for sub := range p.reservedGuests {
		if sub != excludePrincipal {
			active[sub] = struct{}{}
		}
	}
	for sub, isGuest := range p.inFlight {
		if isGuest && sub != excludePrincipal {
			active[sub] = struct{}{}
		}
	}
	return len(active), nil
}

func (p *Provisioner) checkHostDiskSpace() error {
	freeBytes, err := p.cfg.HostFreeBytes(p.cfg.DataRoot)
	if err != nil {
		return fmt.Errorf("check host free space on %q: %w", p.cfg.DataRoot, err)
	}
	if freeBytes < p.cfg.MinHostFreeBytes {
		return &DiskSpaceError{
			DataRoot:         p.cfg.DataRoot,
			FreeBytes:        freeBytes,
			MinRequiredBytes: p.cfg.MinHostFreeBytes,
		}
	}
	return nil
}

func (p *Provisioner) prepareGuestIdentityAndPort(
	ctx context.Context,
	grant Grant,
	existing db.Bench,
	exists bool,
) (sandboxID, workspaceName string, port int, isNew bool, err error) {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()

	owners, err := p.loadMergedOwnersLocked(ctx)
	if err != nil {
		return "", "", 0, false, err
	}

	if exists {
		sandboxID = existing.SandboxID
		if owner, ok := owners[sandboxID]; ok && owner != grant.PrincipalID {
			return "", "", 0, false, fmt.Errorf(
				"%w: sandbox_id %q is durably owned by %s, not %s",
				ErrOwnershipConflict, sandboxID, owner, grant.PrincipalID,
			)
		}
		workspaceName = existing.WorkspaceName
		if workspaceName == "" {
			workspaceName = sandbox.DeriveWorkspaceName(sandboxID)
		}
		if existing.Port >= p.cfg.PortMin && existing.Port <= p.cfg.PortMax && existing.Port != p.cfg.OperatorPort && !isReservedPort(existing.Port) {
			port = existing.Port
			p.reservedPorts[port] = grant.PrincipalID
		} else {
			port, err = p.allocatePortLocked(ctx, grant.PrincipalID)
			if err != nil {
				return "", "", 0, false, err
			}
		}
		existing.Track = TrackGuest
		existing.WorkspaceName = workspaceName
		existing.Port = port
		existing.Phase = PhaseProvisioning
		existing.UpdatedAt = p.now()
		if err := p.updateBench(ctx, existing); err != nil {
			delete(p.reservedPorts, port)
			return "", "", 0, false, err
		}
		if err := p.syncOwnersMirrorLocked(ctx); err != nil {
			delete(p.reservedPorts, port)
			return "", "", 0, false, err
		}
		return sandboxID, workspaceName, port, false, nil
	}

	// Check if owners.json already durably assigned a sandbox_id to this principal
	// (for example, after rebuilding control.db from owners.json).
	ownerIDs := make([]string, 0, len(owners))
	for existingID := range owners {
		ownerIDs = append(ownerIDs, existingID)
	}
	sort.Strings(ownerIDs)
	for _, existingID := range ownerIDs {
		if owners[existingID] == grant.PrincipalID {
			sandboxID = existingID
			break
		}
	}
	if sandboxID == "" {
		baseSlug := sanitizeSandboxBase(grant.Username, grant.PrincipalID)
		sandboxID = allocateSandboxID(baseSlug, grant.PrincipalID, owners)
	}
	if owner, ok := owners[sandboxID]; ok && owner != grant.PrincipalID {
		return "", "", 0, false, fmt.Errorf(
			"%w: sandbox_id %q is durably owned by %s, not %s",
			ErrOwnershipConflict, sandboxID, owner, grant.PrincipalID,
		)
	}

	workspaceName = sandbox.DeriveWorkspaceName(sandboxID)
	port, err = p.allocatePortLocked(ctx, grant.PrincipalID)
	if err != nil {
		return "", "", 0, false, err
	}

	bench := db.Bench{
		SandboxID:      sandboxID,
		OwnerPrincipal: grant.PrincipalID,
		Track:          TrackGuest,
		WorkspaceName:  workspaceName,
		Port:           port,
		Phase:          PhaseProvisioning,
		UpdatedAt:      p.now(),
	}
	if err := p.cfg.Store.CreateBench(ctx, bench); err != nil {
		delete(p.reservedPorts, port)
		return "", "", 0, false, fmt.Errorf("create guest bench %q: %w", sandboxID, err)
	}
	if err := p.syncOwnersMirrorLocked(ctx); err != nil {
		delete(p.reservedPorts, port)
		p.markBenchPhaseBestEffort(ctx, sandboxID, PhaseError)
		return "", "", 0, false, err
	}
	return sandboxID, workspaceName, port, true, nil
}

func (p *Provisioner) releasePortReservation(port int, principalID string) {
	p.stateMu.Lock()
	if owner, ok := p.reservedPorts[port]; ok && owner == principalID {
		delete(p.reservedPorts, port)
	}
	p.stateMu.Unlock()
}

func (p *Provisioner) allocatePortLocked(ctx context.Context, principalID string) (int, error) {
	used := make(map[int]struct{})
	benches, err := p.listBenches(ctx)
	if err != nil {
		return 0, err
	}
	for _, b := range benches {
		if b.Port > 0 && b.OwnerPrincipal != principalID {
			used[b.Port] = struct{}{}
		}
	}
	for port, owner := range p.reservedPorts {
		if owner != principalID {
			used[port] = struct{}{}
		}
	}
	for port := p.cfg.PortMin; port <= p.cfg.PortMax; port++ {
		if port == p.cfg.OperatorPort || isReservedPort(port) {
			continue
		}
		if _, taken := used[port]; taken {
			continue
		}
		p.reservedPorts[port] = principalID
		return port, nil
	}
	return 0, fmt.Errorf("%w: no free port in [%d, %d]", ErrPortPoolExhausted, p.cfg.PortMin, p.cfg.PortMax)
}

func isReservedPort(port int) bool {
	_, reserved := reservedLoopbackPorts[port]
	return reserved
}

func sanitizeSandboxBase(username, principalID string) string {
	lower := strings.ToLower(strings.TrimSpace(username))
	var b strings.Builder
	prevHyphen := false
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevHyphen = false
		} else if !prevHyphen && b.Len() > 0 {
			b.WriteByte('-')
			prevHyphen = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 32 {
		slug = strings.TrimRight(slug[:32], "-")
	}
	if slug == "" || !reSafeSandboxID.MatchString(slug) {
		return "u-" + principalHexPrefix(principalID, 8)
	}
	return slug
}

// allocateSandboxID returns baseSlug if unowned or already owned by principalID.
// If baseSlug is owned by a different principal, it assigns a deterministic
// disambiguated suffix derived from principalID so a revoked user's sandbox_id
// and persistent volume are NEVER reassigned to another user.
func allocateSandboxID(baseSlug, principalID string, owners map[string]string) string {
	if owner, exists := owners[baseSlug]; !exists || owner == principalID {
		return baseSlug
	}

	prefix := baseSlug
	if len(prefix) > maxSandboxIDLen-13 {
		prefix = strings.TrimRight(prefix[:maxSandboxIDLen-13], "-")
	}
	if prefix == "" {
		prefix = "u"
	}

	for _, n := range []int{6, 8, 12} {
		cand := prefix + "-" + principalHexPrefix(principalID, n)
		if owner, exists := owners[cand]; !exists || owner == principalID {
			return cand
		}
	}

	sum := sha256.Sum256([]byte(baseSlug + ":" + principalID))
	hashHex := hex.EncodeToString(sum[:])
	for i := 0; i < 1000; i++ {
		suffix := hashHex[:8]
		if i > 0 {
			suffix = hashHex[:6] + strconv.Itoa(i)
		}
		cand := prefix + "-" + suffix
		if len(cand) > maxSandboxIDLen {
			cand = cand[:maxSandboxIDLen]
		}
		if owner, exists := owners[cand]; !exists || owner == principalID {
			return cand
		}
	}
	return prefix + "-" + hashHex[:12]
}

func principalHexPrefix(principalID string, n int) string {
	hexPart := strings.TrimPrefix(principalID, "human:")
	if len(hexPart) >= n {
		return hexPart[:n]
	}
	sum := sha256.Sum256([]byte(principalID))
	return hex.EncodeToString(sum[:])[:n]
}

// --- Ownership mirror, SQLite helpers, routes & control.sock ---

func (p *Provisioner) loadMergedOwnersLocked(ctx context.Context) (map[string]string, error) {
	merged := make(map[string]string)

	if strings.TrimSpace(p.cfg.OwnersPath) != "" {
		mirror, err := db.ReadOwnersMirror(p.cfg.OwnersPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("read owners mirror %q: %w", p.cfg.OwnersPath, err)
			}
		} else {
			for sid, sub := range mirror.Owners {
				merged[sid] = sub
			}
		}
	}

	benches, err := p.listBenches(ctx)
	if err != nil {
		return nil, err
	}
	for _, b := range benches {
		if existingOwner, ok := merged[b.SandboxID]; ok && existingOwner != b.OwnerPrincipal {
			return nil, fmt.Errorf(
				"%w: owners.json maps %q to %s but SQLite maps it to %s",
				ErrOwnershipConflict, b.SandboxID, existingOwner, b.OwnerPrincipal,
			)
		}
		merged[b.SandboxID] = b.OwnerPrincipal
	}
	return merged, nil
}

func (p *Provisioner) syncOwnersMirrorLocked(ctx context.Context) error {
	if strings.TrimSpace(p.cfg.OwnersPath) == "" {
		return nil
	}
	merged, err := p.loadMergedOwnersLocked(ctx)
	if err != nil {
		return err
	}
	return db.WriteOwnersMirror(p.cfg.OwnersPath, merged)
}

func (p *Provisioner) fetchAndValidateRoster(ctx context.Context) ([]Grant, error) {
	grants, err := p.cfg.Roster.ListGrants(ctx)
	if err != nil {
		return nil, fmt.Errorf("list Connect grants: %w", err)
	}
	seen := make(map[string]Grant, len(grants))
	out := make([]Grant, 0, len(grants))
	for i, g := range grants {
		g.PrincipalID = strings.TrimSpace(g.PrincipalID)
		g.Username = strings.TrimSpace(g.Username)
		g.Role = strings.TrimSpace(g.Role)

		if !db.IsValidPrincipalID(g.PrincipalID) {
			return nil, fmt.Errorf("grant[%d]: invalid principal_id %q", i, g.PrincipalID)
		}
		if g.Username == "" || len(g.Username) > 64 {
			return nil, fmt.Errorf("grant[%d] (%s): invalid username", i, g.PrincipalID)
		}
		if g.Role != "member" && g.Role != "admin" {
			return nil, fmt.Errorf("grant[%d] (%s): unsupported role %q", i, g.PrincipalID, g.Role)
		}
		if prev, dup := seen[g.PrincipalID]; dup {
			if prev != g {
				return nil, fmt.Errorf("grant[%d]: conflicting duplicate grant for %s", i, g.PrincipalID)
			}
			continue
		}
		seen[g.PrincipalID] = g
		out = append(out, g)
	}
	return out, nil
}

func (p *Provisioner) lookupActiveGrant(ctx context.Context, principalID string) (Grant, error) {
	grants, err := p.fetchAndValidateRoster(ctx)
	if err != nil {
		return Grant{}, err
	}
	for _, g := range grants {
		if g.PrincipalID == principalID {
			if g.Disabled {
				return Grant{}, fmt.Errorf("%w: principal %s is disabled", ErrNotGranted, principalID)
			}
			return g, nil
		}
	}
	return Grant{}, fmt.Errorf("%w: principal %s not found in Connect roster", ErrNotGranted, principalID)
}

func (p *Provisioner) isPrincipalRoutedOnTrack(ctx context.Context, principalID string, wantAdminOnly bool) (bool, error) {
	route, ok, err := p.findRouteByOwner(ctx, principalID)
	if err != nil || !ok {
		return false, err
	}
	if route.AdminOnly != wantAdminOnly {
		return false, nil
	}
	bench, exists, err := p.findBenchByOwner(ctx, principalID)
	if err != nil || !exists {
		return false, err
	}
	return bench.Phase == PhaseRunning, nil
}

func (p *Provisioner) findRouteByOwner(ctx context.Context, principalID string) (proxy.Route, bool, error) {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	routes, err := p.cfg.Routes.ReadRoutes(ctx)
	if err != nil {
		return proxy.Route{}, false, err
	}
	for _, r := range routes {
		if r.OwnerPrincipal == principalID {
			return r, true, nil
		}
	}
	return proxy.Route{}, false, nil
}

func (p *Provisioner) upsertRoute(ctx context.Context, desired proxy.Route) (bool, error) {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()

	routes, err := p.cfg.Routes.ReadRoutes(ctx)
	if err != nil {
		return false, fmt.Errorf("read routes: %w", err)
	}

	out := make([]proxy.Route, 0, len(routes)+1)
	found := false
	changed := false
	for _, r := range routes {
		if r.OwnerPrincipal == desired.OwnerPrincipal || r.SandboxID == desired.SandboxID {
			if r.OwnerPrincipal != desired.OwnerPrincipal {
				return false, fmt.Errorf("%w: route sandbox_id %q owned by %s", ErrOwnershipConflict, r.SandboxID, r.OwnerPrincipal)
			}
			if !found {
				if !routesEqual(r, desired) {
					changed = true
				}
				// Preserve existing collaborators unless switching to admin_only (Track A forbids collaborators).
				if !desired.AdminOnly && len(desired.Collaborators) == 0 && len(r.Collaborators) > 0 {
					desired.Collaborators = append([]string(nil), r.Collaborators...)
				}
				out = append(out, desired)
				found = true
			} else {
				changed = true
			}
			continue
		}
		out = append(out, r)
	}
	if !found {
		out = append(out, desired)
		changed = true
	}
	if !changed {
		return false, nil
	}
	if err := p.cfg.Routes.WriteRoutes(ctx, out); err != nil {
		return false, fmt.Errorf("write routes: %w", err)
	}
	return true, nil
}

func (p *Provisioner) removeRouteByOwner(ctx context.Context, principalID string) (bool, error) {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()

	routes, err := p.cfg.Routes.ReadRoutes(ctx)
	if err != nil {
		return false, fmt.Errorf("read routes: %w", err)
	}
	out := make([]proxy.Route, 0, len(routes))
	removed := false
	for _, r := range routes {
		if r.OwnerPrincipal == principalID {
			removed = true
			continue
		}
		out = append(out, r)
	}
	if !removed {
		return false, nil
	}
	if err := p.cfg.Routes.WriteRoutes(ctx, out); err != nil {
		return false, fmt.Errorf("write routes after removal: %w", err)
	}
	return true, nil
}

func routesEqual(a, b proxy.Route) bool {
	return a.SandboxID == b.SandboxID &&
		a.OwnerPrincipal == b.OwnerPrincipal &&
		a.OwnerUsername == b.OwnerUsername &&
		a.Upstream == b.Upstream &&
		a.AdminOnly == b.AdminOnly
}

func (p *Provisioner) sendControlRevoke(ctx context.Context, principalID, sandboxID, reason string) error {
	ttl := p.cfg.RevocationTTLSeconds
	req := proxy.ControlRequest{
		Action:     "revoke",
		Sub:        principalID,
		SandboxID:  sandboxID,
		TTLSeconds: &ttl,
		Reason:     reason,
	}
	resp, err := p.cfg.Control.Revoke(ctx, req)
	if err != nil {
		return fmt.Errorf("control.sock revoke %s: %w", principalID, err)
	}
	if !resp.OK {
		return fmt.Errorf("control.sock revoke %s rejected: %s (%s)", principalID, resp.Error, resp.Message)
	}
	return nil
}

func (p *Provisioner) reloadProxy(ctx context.Context) error {
	resp, err := p.cfg.Control.Reload(ctx)
	if err != nil {
		return fmt.Errorf("control.sock reload: %w", err)
	}
	if !resp.OK {
		return fmt.Errorf("control.sock reload rejected: %s (%s)", resp.Error, resp.Message)
	}
	return nil
}

func (p *Provisioner) buildRouterProviderSpec(res RouterKeyResult) sandbox.ProviderSpec {
	name := strings.TrimSpace(res.ProviderName)
	if name == "" {
		name = DefaultRouterProviderName
	}
	endpoint := strings.TrimSpace(res.Endpoint)
	if endpoint == "" {
		endpoint = p.cfg.RouterURL
	}
	credEnv := strings.TrimSpace(res.CredentialEnv)
	if credEnv == "" {
		credEnv = DefaultRouterCredentialEnv
	}
	return sandbox.ProviderSpec{
		Name:             name,
		Endpoint:         endpoint,
		Protocol:         sandbox.ProviderProtocolREST,
		Enforcement:      sandbox.ProviderEnforcementEnforce,
		CredentialEnv:    credEnv,
		CredentialFile:   strings.TrimSpace(res.CredentialFile),
		CredentialDigest: strings.TrimSpace(res.CredentialDigest),
	}
}

func (p *Provisioner) buildMemoryProviderSpec(res MemoryEnrollment) sandbox.ProviderSpec {
	name := strings.TrimSpace(res.ProviderName)
	if name == "" {
		name = DefaultMemoryProviderName
	}
	endpoint := strings.TrimSpace(res.Endpoint)
	if endpoint == "" {
		endpoint = p.cfg.MemoryURL
	}
	credEnv := strings.TrimSpace(res.CredentialEnv)
	if credEnv == "" {
		credEnv = DefaultMemoryCredentialEnv
	}
	return sandbox.ProviderSpec{
		Name:             name,
		Endpoint:         endpoint,
		Protocol:         sandbox.ProviderProtocolREST,
		Enforcement:      sandbox.ProviderEnforcementEnforce,
		CredentialEnv:    credEnv,
		CredentialFile:   strings.TrimSpace(res.CredentialFile),
		CredentialDigest: strings.TrimSpace(res.CredentialDigest),
	}
}

// --- Provider digest state (SHA-256 digests only, never raw secrets) ---

type providerDigestFile struct {
	Schema    string            `json:"schema"`
	SandboxID string            `json:"sandbox_id"`
	Digests   map[string]string `json:"digests"`
}

func (p *Provisioner) readProviderDigestState(sandboxID string) map[string]string {
	out := make(map[string]string)
	if strings.TrimSpace(p.cfg.ProviderStateDir) == "" {
		return out
	}
	filePath := filepath.Join(p.cfg.ProviderStateDir, sandboxID+".json")
	if verifyNoSymlinkFilePath(filePath) != nil {
		return out
	}
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return out
	}
	var doc providerDigestFile
	if json.Unmarshal(data, &doc) != nil || doc.Schema != ProviderStateSchemaVersion {
		return out
	}
	for k, v := range doc.Digests {
		if reSHA256Hex.MatchString(v) {
			out[k] = v
		}
	}
	return out
}

func (p *Provisioner) writeProviderDigestState(sandboxID string, digests map[string]string) error {
	if strings.TrimSpace(p.cfg.ProviderStateDir) == "" || len(digests) == 0 {
		return nil
	}
	cleanDigests := make(map[string]string, len(digests))
	for k, v := range digests {
		if !reSHA256Hex.MatchString(v) {
			return fmt.Errorf("provider %q digest is not a 64-char SHA-256 hex string", k)
		}
		cleanDigests[k] = v
	}

	dir, err := filepath.Abs(p.cfg.ProviderStateDir)
	if err != nil {
		return err
	}
	if err := verifyNoSymlinkAncestors(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	target := filepath.Join(dir, sandboxID+".json")
	if err := verifyNoSymlinkFilePath(target); err != nil {
		return err
	}

	raw, err := json.MarshalIndent(providerDigestFile{
		Schema:    ProviderStateSchemaVersion,
		SandboxID: sandboxID,
		Digests:   cleanDigests,
	}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	tmp, err := os.CreateTemp(dir, ".pstate-*.tmp")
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
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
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
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// --- SQLite helpers ---

func (p *Provisioner) listBenches(ctx context.Context) ([]db.Bench, error) {
	rows, err := p.cfg.Store.DB().QueryContext(ctx, `
		SELECT sandbox_id, owner_principal, track, workspace_name, port,
		       phase, image_digest, memory_attached, updated_at
		FROM benches
		ORDER BY sandbox_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list benches: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []db.Bench
	for rows.Next() {
		var (
			b              db.Bench
			memoryAttached int
			updatedAt      string
		)
		if err := rows.Scan(
			&b.SandboxID, &b.OwnerPrincipal, &b.Track, &b.WorkspaceName, &b.Port,
			&b.Phase, &b.ImageDigest, &memoryAttached, &updatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan bench: %w", err)
		}
		b.MemoryAttached = memoryAttached != 0
		if parsed, err := time.Parse(time.RFC3339Nano, updatedAt); err == nil {
			b.UpdatedAt = parsed.UTC()
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate benches: %w", err)
	}
	return out, nil
}

func (p *Provisioner) findBenchByOwner(ctx context.Context, ownerPrincipal string) (db.Bench, bool, error) {
	b, err := p.getBenchByOwner(ctx, ownerPrincipal)
	if errors.Is(err, db.ErrNotFound) {
		return db.Bench{}, false, nil
	}
	if err != nil {
		return db.Bench{}, false, err
	}
	return b, true, nil
}

func (p *Provisioner) getBenchByOwner(ctx context.Context, ownerPrincipal string) (db.Bench, error) {
	var (
		b              db.Bench
		memoryAttached int
		updatedAt      string
	)
	err := p.cfg.Store.DB().QueryRowContext(ctx, `
		SELECT sandbox_id, owner_principal, track, workspace_name, port,
		       phase, image_digest, memory_attached, updated_at
		FROM benches
		WHERE owner_principal = ?
	`, ownerPrincipal).Scan(
		&b.SandboxID, &b.OwnerPrincipal, &b.Track, &b.WorkspaceName, &b.Port,
		&b.Phase, &b.ImageDigest, &memoryAttached, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return db.Bench{}, fmt.Errorf("%w: bench for %s", db.ErrNotFound, ownerPrincipal)
	}
	if err != nil {
		return db.Bench{}, fmt.Errorf("get bench by owner %s: %w", ownerPrincipal, err)
	}
	b.MemoryAttached = memoryAttached != 0
	if parsed, err := time.Parse(time.RFC3339Nano, updatedAt); err == nil {
		b.UpdatedAt = parsed.UTC()
	}
	return b, nil
}

func (p *Provisioner) updateBench(ctx context.Context, b db.Bench) error {
	updatedAt := b.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = p.now()
	}
	memInt := 0
	if b.MemoryAttached {
		memInt = 1
	}
	_, err := p.cfg.Store.DB().ExecContext(ctx, `
		UPDATE benches
		SET track = ?, workspace_name = ?, port = ?, phase = ?,
		    image_digest = ?, memory_attached = ?, updated_at = ?
		WHERE sandbox_id = ?
	`,
		b.Track,
		b.WorkspaceName,
		b.Port,
		b.Phase,
		b.ImageDigest,
		memInt,
		updatedAt.UTC().Format(canonicalSQLiteTimeFmt),
		b.SandboxID,
	)
	if err != nil {
		return fmt.Errorf("update bench %q: %w", b.SandboxID, err)
	}
	return nil
}

func (p *Provisioner) markBenchPhaseBestEffort(ctx context.Context, sandboxID, phase string) {
	if p == nil || p.cfg.Store == nil || sandboxID == "" {
		return
	}
	_, _ = p.cfg.Store.DB().ExecContext(ctx, `
		UPDATE benches SET phase = ?, updated_at = ? WHERE sandbox_id = ?
	`, phase, p.now().UTC().Format(canonicalSQLiteTimeFmt), sandboxID)
}

func (p *Provisioner) setPrincipalDisabled(ctx context.Context, principalID string, disabled bool) error {
	val := 0
	if disabled {
		val = 1
	}
	_, err := p.cfg.Store.DB().ExecContext(ctx, `
		UPDATE principals SET disabled = ? WHERE principal_id = ?
	`, val, principalID)
	return err
}

func (p *Provisioner) recordAudit(ctx context.Context, actor, action, sandboxID, outcome string, detail map[string]any) {
	if p == nil || p.cfg.Store == nil {
		return
	}
	if _, err := p.cfg.Store.AppendAuditEvent(ctx, db.AuditEvent{
		At:        p.now(),
		Actor:     actor,
		Action:    action,
		SandboxID: sandboxID,
		Outcome:   outcome,
		Detail:    detail,
	}); err != nil {
		p.logger.Warn("failed to append audit event", "action", action, "error", err)
	}
}

// --- Symlink verification helpers for atomic file writers ---

func verifyNoSymlinkAncestors(dir string) error {
	cur := filepath.Clean(dir)
	for {
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: directory %q is a symlink", ErrSymlinkPath, cur)
			}
			if !fi.IsDir() {
				return fmt.Errorf("%w: %q is not a directory", ErrInvalidConfig, cur)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func verifyNoSymlinkFilePath(filePath string) error {
	if err := verifyNoSymlinkAncestors(filepath.Dir(filePath)); err != nil {
		return err
	}
	fi, err := os.Lstat(filePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: file %q is a symlink", ErrSymlinkPath, filePath)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %q is not a regular file", ErrInvalidConfig, filePath)
	}
	return nil
}
