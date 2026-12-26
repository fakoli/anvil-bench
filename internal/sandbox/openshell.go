package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// DefaultOpenShellBinary is the CLI binary executed by OpenShellDriver when
// OpenShellConfig.Binary is omitted.
const DefaultOpenShellBinary = "openshell"

// CommandRequest describes a subprocess invocation executed by CommandRunner.
type CommandRequest struct {
	Name  string
	Args  []string
	Env   []string
	Stdin []byte
	Dir   string
}

// CommandResult captures subprocess output and exit code.
type CommandResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// CommandRunner abstracts subprocess execution for deterministic offline tests.
type CommandRunner interface {
	Run(ctx context.Context, req CommandRequest) (CommandResult, error)
}

// OSCommandRunner executes commands directly via os/exec without invoking a shell.
type OSCommandRunner struct{}

// Run executes req.Name with req.Args using exec.CommandContext.
func (OSCommandRunner) Run(ctx context.Context, req CommandRequest) (CommandResult, error) {
	if ctx == nil {
		return CommandResult{}, fmt.Errorf("%w: nil context", ErrInvalidSpec)
	}
	if strings.TrimSpace(req.Name) == "" {
		return CommandResult{}, fmt.Errorf("%w: empty command binary", ErrInvalidSpec)
	}

	cmd := exec.CommandContext(ctx, req.Name, req.Args...)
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
	res := CommandResult{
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

// ContainerInspect captures the security-critical runtime attributes returned
// by container/sandbox inspection (e.g., openshell/docker inspect).
type ContainerInspect struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	WorkspaceName  string           `json:"workspace_name,omitempty"`
	State          State            `json:"state"`
	Running        bool             `json:"running"`
	Image          string           `json:"image"`
	ImageDigest    string           `json:"image_digest,omitempty"`
	CPUs           float64          `json:"cpus"`
	NanoCPUs       int64            `json:"nano_cpus"`
	MemoryBytes    int64            `json:"memory_bytes"`
	SwapBytes      int64            `json:"swap_bytes"`
	PidsLimit      int64            `json:"pids_limit"`
	GPUs           []string         `json:"gpus,omitempty"`
	DeviceRequests []DeviceRequest  `json:"device_requests,omitempty"`
	Devices        []DeviceMapping  `json:"devices,omitempty"`
	Privileged     bool             `json:"privileged,omitempty"`
	Mounts         []MountSpec      `json:"mounts,omitempty"`
	Providers      []ProviderStatus `json:"providers,omitempty"`
}

// Inspector retrieves the live runtime inspection record for a workspace.
// Return an error wrapping ErrNotFound when the workspace does not exist.
type Inspector interface {
	Inspect(ctx context.Context, workspaceName string) (ContainerInspect, error)
}

// OpenShellConfig configures OpenShellDriver.
type OpenShellConfig struct {
	// Binary overrides the OpenShell CLI executable (defaults to "openshell").
	Binary string
	// Gateway optionally targets a dedicated guest OpenShell gateway
	// (e.g. "127.0.0.1:17671" or named gateway).
	Gateway string
	// Runner executes OpenShell CLI commands (defaults to OSCommandRunner{}).
	Runner CommandRunner
	// Inspector fetches container inspect fixtures/records (defaults to a CLI
	// inspector backed by Runner).
	Inspector Inspector
	// AllowedBindSourcePrefixes optionally extends the default OpenShell
	// internal bind-mount source allowlist (/.openshell, /run/openshell,
	// /var/lib/openshell, /run/user/<uid>/openshell). Sensitive host prefixes
	// are rejected even if listed here.
	AllowedBindSourcePrefixes []string
	// Now optionally overrides the clock for SandboxStatus.InspectedAt.
	Now func() time.Time
}

// OpenShellDriver implements SandboxBackend for OpenShell v1 guest sandboxes.
type OpenShellDriver struct {
	binary                    string
	gateway                   string
	runner                    CommandRunner
	inspector                 Inspector
	allowedBindSourcePrefixes []string
	now                       func() time.Time
}

// Compile-time assertion that OpenShellDriver implements SandboxBackend.
var _ SandboxBackend = (*OpenShellDriver)(nil)

const cleanupTimeout = 30 * time.Second

// NewOpenShellDriver constructs an OpenShell v1 SandboxBackend driver.
func NewOpenShellDriver(cfg OpenShellConfig) (*OpenShellDriver, error) {
	binary := strings.TrimSpace(cfg.Binary)
	if binary == "" {
		binary = DefaultOpenShellBinary
	}
	if strings.ContainsAny(binary, "\x00\r\n") {
		return nil, fmt.Errorf("%w: invalid openshell binary path", ErrInvalidSpec)
	}

	gateway := strings.TrimSpace(cfg.Gateway)
	if strings.HasPrefix(gateway, "-") || strings.ContainsAny(gateway, "\x00\r\n ") {
		return nil, fmt.Errorf("%w: invalid openshell gateway %q", ErrInvalidSpec, gateway)
	}

	runner := cfg.Runner
	if runner == nil {
		runner = OSCommandRunner{}
	}

	inspector := cfg.Inspector
	if inspector == nil {
		inspector = &cliInspector{
			binary:  binary,
			gateway: gateway,
			runner:  runner,
		}
	}

	var extraBindSources []string
	for _, raw := range cfg.AllowedBindSourcePrefixes {
		clean, err := cleanStrictMountPath(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid allowed bind source prefix %q: %v", ErrForbiddenMount, raw, err)
		}
		if isSensitiveHostPath(clean) {
			return nil, fmt.Errorf("%w: sensitive host prefix %q cannot be allowlisted", ErrForbiddenMount, clean)
		}
		extraBindSources = append(extraBindSources, clean)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &OpenShellDriver{
		binary:                    binary,
		gateway:                   gateway,
		runner:                    runner,
		inspector:                 inspector,
		allowedBindSourcePrefixes: extraBindSources,
		now:                       nowFn,
	}, nil
}

// DeriveWorkspaceName maps sandboxID to a deterministic OpenShell workspace
// name strictly <= 19 characters.
//
// When sandboxID is 1..13 lowercase alphanumeric/hyphen characters starting
// and ending with [a-z0-9], DeriveWorkspaceName returns "guest-" + sandboxID
// (7..19 chars). When len(sandboxID) > 13 or sandboxID contains any invalid
// workspace character (or is empty), it deterministically hashes sandboxID to
// "g-" + sha256(sandboxID)[:12] (14 chars, strictly <= 19).
func DeriveWorkspaceName(sandboxID string) string {
	if isValidShortWorkspaceSlug(sandboxID) {
		return WorkspacePrefixShort + sandboxID
	}
	sum := sha256.Sum256([]byte(sandboxID))
	return WorkspacePrefixHash + hex.EncodeToString(sum[:6])
}

func isValidShortWorkspaceSlug(s string) bool {
	if len(s) == 0 || len(s) > MaxShortSandboxIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		if c == '-' && i > 0 && i < len(s)-1 {
			continue
		}
		return false
	}
	return true
}

var (
	reSandboxID        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)
	reSafeIdentifier   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	reVolumeName       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	reEnvVarName       = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	reSHA256Hex        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reHexSecretRun     = regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`)
	reRunUserOpenShell = regexp.MustCompile(`^/run/user/[0-9]+/openshell(/.*)?$`)

	reLiteralTokenPattern = regexp.MustCompile(
		`(?:\b|^)(?:` +
			`sk-[A-Za-z0-9_-]{8,}|` +
			`(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}|` +
			`gh[pous]_[A-Za-z0-9]{16,}|` +
			`github_pat_[A-Za-z0-9_]{16,}|` +
			`glpat-[A-Za-z0-9_-]{12,}|` +
			`xox[baprs]-[A-Za-z0-9-]{10,}|` +
			`AIza[0-9A-Za-z_-]{20,}|` +
			`(?:AKIA|ASIA)[0-9A-Z]{16}\b|` +
			`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|` +
			`anvil_(?:sk|rk|mk)_[A-Za-z0-9_-]{8,}|` +
			`(?:acai1|ari1|hrt1)\.[A-Za-z0-9._-]{12,}` +
			`)|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`,
	)
	reAuthSchemeLiteral = regexp.MustCompile(`(?i)(?:^|\s)(?:bearer|basic|token)\s+(\S+)`)
)

// ValidateSandboxID checks that sandboxID is non-empty, safe against flag
// injection and path traversal, and bounded in length.
func ValidateSandboxID(sandboxID string) error {
	if sandboxID == "" || !reSandboxID.MatchString(sandboxID) || strings.Contains(sandboxID, "..") {
		return fmt.Errorf("%w: invalid sandbox_id %q", ErrInvalidSpec, sandboxID)
	}
	return nil
}

// NormalizeAndValidateLimits validates requested resource limits and fills
// omitted (zero) CPU, memory, and PID limits with the v1 baseline while
// failing closed on swap, GPU/device requests, privileged mode, or any value
// exceeding the hard ceilings (2 CPU, 4 GiB RAM, 0 swap, 256 PIDs).
func NormalizeAndValidateLimits(in ResourceLimits) (ResourceLimits, error) {
	if err := validateNoForbiddenDevices(in.Privileged, in.GPUs, in.DeviceRequests, in.Devices); err != nil {
		return ResourceLimits{}, err
	}

	out := ResourceLimits{
		CPUs:        in.CPUs,
		MemoryBytes: in.MemoryBytes,
		SwapBytes:   in.SwapBytes,
		PidsLimit:   in.PidsLimit,
	}

	if out.CPUs == 0 {
		out.CPUs = DefaultCPUs
	}
	if out.MemoryBytes == 0 {
		out.MemoryBytes = DefaultMemoryBytes
	}
	if out.PidsLimit == 0 {
		out.PidsLimit = DefaultPidsLimit
	}

	if out.CPUs < 1 || out.CPUs > MaxCPUs {
		return ResourceLimits{}, fmt.Errorf("%w: cpus %d outside allowed range [1, %d]", ErrInvalidSpec, out.CPUs, MaxCPUs)
	}
	if out.MemoryBytes < 1 || out.MemoryBytes > MaxMemoryBytes {
		return ResourceLimits{}, fmt.Errorf("%w: memory_bytes %d outside allowed range [1, %d]", ErrInvalidSpec, out.MemoryBytes, MaxMemoryBytes)
	}
	if out.SwapBytes != MaxSwapBytes {
		return ResourceLimits{}, fmt.Errorf("%w: swap_bytes must be %d, got %d", ErrInvalidSpec, MaxSwapBytes, out.SwapBytes)
	}
	if out.PidsLimit < 1 || out.PidsLimit > MaxPidsLimit {
		return ResourceLimits{}, fmt.Errorf("%w: pids_limit %d outside allowed range [1, %d]", ErrInvalidSpec, out.PidsLimit, MaxPidsLimit)
	}
	return out, nil
}

func validateNoForbiddenDevices(privileged bool, gpus []string, deviceReqs []DeviceRequest, devices []DeviceMapping) error {
	if privileged {
		return fmt.Errorf("%w: privileged containers are forbidden", ErrForbiddenDevice)
	}
	if len(gpus) > 0 {
		return fmt.Errorf("%w: GPU allocation is forbidden in guest sandboxes", ErrForbiddenDevice)
	}
	if len(deviceReqs) > 0 {
		return fmt.Errorf("%w: DeviceRequests are forbidden in guest sandboxes", ErrForbiddenDevice)
	}
	if len(devices) > 0 {
		return fmt.Errorf("%w: host device mappings are forbidden in guest sandboxes", ErrForbiddenDevice)
	}
	return nil
}

type mountValidationContext struct {
	extraBindSources []string
	ownerIDs         []string
}

func ownerIDsForSandbox(sandboxID, ws string) []string {
	var owners []string
	if sandboxID != "" {
		owners = append(owners, sandboxID)
	}
	if ws != "" && ws != sandboxID {
		owners = append(owners, ws)
	}
	return owners
}

func ownerIDsFromInspect(inspect ContainerInspect) []string {
	ws := strings.TrimSpace(inspect.WorkspaceName)
	if ws == "" {
		ws = strings.TrimPrefix(strings.TrimSpace(inspect.Name), "/")
	}
	if ws == "" {
		return nil
	}
	owners := []string{ws}
	if strings.HasPrefix(ws, WorkspacePrefixShort) {
		shortID := strings.TrimPrefix(ws, WorkspacePrefixShort)
		if isValidShortWorkspaceSlug(shortID) {
			owners = append(owners, shortID)
		}
	}
	return owners
}

// ValidateMount verifies a single container mount against Anvil Bench v1
// isolation rules. Host bind mounts are rejected fail-closed with
// ErrForbiddenMount unless strictly inside /.openshell/ from a permitted
// OpenShell runtime source or the exact egress UDS socket.
// Per-sandbox /run/anvil-bench/sandboxes/<id> -> /.openshell/run mounts require
// owner verification via ValidateMountForSandbox or OpenShellDriver methods.
func ValidateMount(m MountSpec) error {
	return validateMountWithContext(m, mountValidationContext{})
}

// ValidateMountForSandbox verifies a single container mount in the context of
// sandboxID, additionally allowing the owner-matched
// /run/anvil-bench/sandboxes/<id|ws> -> /.openshell/run bind mount while
// blocking peer sandbox directories and control-plane sockets.
func ValidateMountForSandbox(m MountSpec, sandboxID string) error {
	if err := ValidateSandboxID(sandboxID); err != nil {
		return err
	}
	ws := DeriveWorkspaceName(sandboxID)
	return validateMountWithContext(m, mountValidationContext{
		ownerIDs: ownerIDsForSandbox(sandboxID, ws),
	})
}

func validateMountWithContext(m MountSpec, mctx mountValidationContext) error {
	dest, err := cleanStrictMountPath(m.Destination)
	if err != nil {
		return fmt.Errorf("%w: invalid mount destination %q: %v", ErrForbiddenMount, m.Destination, err)
	}

	// /etc/pi must stay immutable from the container image layer; reject both
	// mounts inside /etc/pi and ancestor mounts (/, /etc) that would shadow it.
	if hasPathPrefix(dest, "/etc/pi") || hasPathPrefix("/etc/pi", dest) {
		return fmt.Errorf("%w: mount destination %q cannot shadow immutable /etc/pi", ErrForbiddenMount, dest)
	}

	switch m.Type {
	case MountTypeBind:
		if m.Name != "" {
			return fmt.Errorf("%w: bind mount at %q must not specify volume name", ErrForbiddenMount, dest)
		}
		if m.Subpath != "" {
			return fmt.Errorf("%w: bind mount at %q must not specify subpath", ErrForbiddenMount, dest)
		}
		if m.SizeBytes != 0 {
			return fmt.Errorf("%w: bind mount at %q must not specify tmpfs size_bytes", ErrForbiddenMount, dest)
		}
		if !hasPathPrefix(dest, OpenShellMountPrefix) {
			return fmt.Errorf("%w: host bind mount destination %q is outside %s/", ErrForbiddenMount, dest, OpenShellMountPrefix)
		}
		src, err := cleanStrictMountPath(m.Source)
		if err != nil {
			return fmt.Errorf("%w: invalid bind mount source %q: %v", ErrForbiddenMount, m.Source, err)
		}
		if isAllowedAnvilBenchBindMount(src, dest, mctx.ownerIDs) {
			return nil
		}
		if !isAllowedBindSource(src, mctx.extraBindSources) {
			return fmt.Errorf("%w: host bind mount source %q is not an allowed OpenShell runtime path", ErrForbiddenMount, src)
		}
		return nil

	case MountTypeVolume:
		if m.SizeBytes != 0 {
			return fmt.Errorf("%w: volume mount at %q must not specify tmpfs size_bytes", ErrForbiddenMount, dest)
		}
		if m.Name == "" && m.Source == "" {
			return fmt.Errorf("%w: volume mount at %q requires volume name or source", ErrForbiddenMount, dest)
		}
		if m.Name != "" {
			if !reVolumeName.MatchString(m.Name) || strings.Contains(m.Name, "..") {
				return fmt.Errorf("%w: invalid volume name %q", ErrForbiddenMount, m.Name)
			}
		}
		if m.Source != "" {
			if strings.ContainsAny(m.Source, "\x00\r\n\\") || containsMountOptionDelimiter(m.Source) || hasDotDotSegment(m.Source) {
				return fmt.Errorf("%w: invalid volume source %q", ErrForbiddenMount, m.Source)
			}
		}
		if m.Subpath != "" {
			if err := validateRelativeSubpath(m.Subpath); err != nil {
				return fmt.Errorf("%w: invalid volume subpath %q: %v", ErrForbiddenMount, m.Subpath, err)
			}
		}
		return nil

	case MountTypeTmpfs:
		if m.Source != "" {
			return fmt.Errorf("%w: tmpfs mount at %q must not specify host source", ErrForbiddenMount, dest)
		}
		if m.Name != "" {
			return fmt.Errorf("%w: tmpfs mount at %q must not specify volume name", ErrForbiddenMount, dest)
		}
		if m.Subpath != "" {
			return fmt.Errorf("%w: tmpfs mount at %q must not specify subpath", ErrForbiddenMount, dest)
		}
		if m.SizeBytes < 0 {
			return fmt.Errorf("%w: tmpfs mount at %q cannot have negative size_bytes %d", ErrForbiddenMount, dest, m.SizeBytes)
		}
		return nil

	default:
		return fmt.Errorf("%w: unsupported or empty mount type %q at %q", ErrForbiddenMount, m.Type, dest)
	}
}

func isAllowedAnvilBenchBindMount(cleanSrc, cleanDest string, ownerIDs []string) bool {
	if cleanSrc == EgressSocketHostPath && cleanDest == EgressSocketContainerPath {
		return true
	}
	if cleanDest == SandboxRunContainerPath && isOwnerMatchedSandboxRunDir(cleanSrc, ownerIDs) {
		return true
	}
	return false
}

func isOwnerMatchedSandboxRunDir(cleanSrc string, ownerIDs []string) bool {
	if len(ownerIDs) == 0 {
		return false
	}
	prefix := SandboxRunHostDirPrefix + "/"
	if !strings.HasPrefix(cleanSrc, prefix) {
		return false
	}
	seg := strings.TrimPrefix(cleanSrc, prefix)
	if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "/") {
		return false
	}
	for _, owner := range ownerIDs {
		if owner != "" && seg == owner {
			return true
		}
	}
	return false
}

func isAllowedBindSource(cleanSrc string, extraAllowlist []string) bool {
	if isSensitiveHostPath(cleanSrc) {
		return false
	}
	if hasPathPrefix(cleanSrc, OpenShellMountPrefix) ||
		hasPathPrefix(cleanSrc, "/run/openshell") ||
		hasPathPrefix(cleanSrc, "/var/lib/openshell") ||
		reRunUserOpenShell.MatchString(cleanSrc) {
		return true
	}
	for _, prefix := range extraAllowlist {
		if hasPathPrefix(cleanSrc, prefix) {
			return true
		}
	}
	return false
}

var sensitiveHostPrefixes = []string{
	"/home",
	"/root",
	"/etc",
	"/proc",
	"/sys",
	"/dev",
	"/boot",
	"/var/run/docker.sock",
	"/run/docker.sock",
	"/var/run/anvil-bench",
	"/run/anvil-bench",
	"/var/run/pi-roam-provisioner",
	"/run/pi-roam-provisioner",
}

func isSensitiveHostPath(cleanPath string) bool {
	if cleanPath == "/" {
		return true
	}
	for _, p := range sensitiveHostPrefixes {
		if hasPathPrefix(cleanPath, p) || hasPathPrefix(p, cleanPath) {
			return true
		}
	}
	if strings.HasSuffix(cleanPath, "/docker.sock") {
		return true
	}
	return false
}

func normalizeAndValidateDataVolume(dv DataVolumeSpec) (DataVolumeSpec, error) {
	if dv.VolumeName == "" || !reVolumeName.MatchString(dv.VolumeName) || strings.Contains(dv.VolumeName, "..") {
		return DataVolumeSpec{}, fmt.Errorf("%w: invalid data_volume.volume_name %q", ErrForbiddenMount, dv.VolumeName)
	}
	var cleanSource string
	if dv.Source != "" {
		var err error
		cleanSource, err = cleanStrictMountPath(dv.Source)
		if err != nil {
			return DataVolumeSpec{}, fmt.Errorf("%w: invalid data_volume.source %q: %v", ErrForbiddenMount, dv.Source, err)
		}
		if isSensitiveHostPath(cleanSource) {
			return DataVolumeSpec{}, fmt.Errorf("%w: data_volume.source %q points to sensitive host path", ErrForbiddenMount, cleanSource)
		}
	}
	dest := dv.Destination
	if dest == "" {
		dest = DataMountDestination
	}
	cleanDest, err := cleanStrictAbsPath(dest)
	if err != nil || cleanDest != DataMountDestination {
		return DataVolumeSpec{}, fmt.Errorf("%w: data_volume destination must be %s, got %q", ErrForbiddenMount, DataMountDestination, dv.Destination)
	}
	if dv.ReadOnly {
		return DataVolumeSpec{}, fmt.Errorf("%w: %s data volume must be writable", ErrForbiddenMount, DataMountDestination)
	}
	if dv.Subpath != "" {
		if err := validateRelativeSubpath(dv.Subpath); err != nil {
			return DataVolumeSpec{}, fmt.Errorf("%w: invalid data_volume subpath %q: %v", ErrForbiddenMount, dv.Subpath, err)
		}
	}
	return DataVolumeSpec{
		VolumeName:  dv.VolumeName,
		Source:      cleanSource,
		Destination: DataMountDestination,
		Subpath:     dv.Subpath,
		ReadOnly:    false,
	}, nil
}

func normalizeAndValidateTmpfsBytes(raw, maxMemoryBytes int64) (int64, error) {
	if raw == 0 {
		if maxMemoryBytes < DefaultTmpfsBytes {
			return maxMemoryBytes, nil
		}
		return DefaultTmpfsBytes, nil
	}
	if raw < 0 || raw > maxMemoryBytes {
		return 0, fmt.Errorf("%w: tmpfs_bytes %d outside allowed range [1, %d]", ErrInvalidSpec, raw, maxMemoryBytes)
	}
	return raw, nil
}

// ValidateProviderSpec enforces L7 protocol="rest", enforcement="enforce",
// clean endpoint/path syntax, and zero embedded literal API keys or secrets.
func ValidateProviderSpec(spec ProviderSpec) error {
	if containsLiteralSecret(spec.Name) {
		return fmt.Errorf("%w: provider name must not contain a literal credential", ErrInvalidProvider)
	}
	if !reSafeIdentifier.MatchString(spec.Name) || strings.Contains(spec.Name, "..") {
		return fmt.Errorf("%w: invalid provider name", ErrInvalidProvider)
	}

	if spec.Protocol != ProviderProtocolREST {
		return fmt.Errorf("%w: provider %q must set protocol=%q, got %q", ErrInvalidProvider, spec.Name, ProviderProtocolREST, spec.Protocol)
	}
	if spec.Enforcement != ProviderEnforcementEnforce {
		return fmt.Errorf("%w: provider %q must set enforcement=%q, got %q", ErrInvalidProvider, spec.Name, ProviderEnforcementEnforce, spec.Enforcement)
	}

	if err := validateProviderEndpoint(spec.Name, spec.Endpoint); err != nil {
		return err
	}

	if containsLiteralSecret(spec.CredentialEnv) || !reEnvVarName.MatchString(spec.CredentialEnv) {
		return fmt.Errorf("%w: provider %q credential_env must be an uppercase env variable name, not a literal key", ErrInvalidProvider, spec.Name)
	}

	if spec.CredentialFile != "" {
		if containsLiteralSecret(spec.CredentialFile) {
			return fmt.Errorf("%w: provider %q credential_file appears to contain a literal secret", ErrInvalidProvider, spec.Name)
		}
		if _, err := cleanStrictAbsPath(spec.CredentialFile); err != nil {
			return fmt.Errorf("%w: provider %q credential_file must be a clean absolute path", ErrInvalidProvider, spec.Name)
		}
	}

	if spec.CredentialDigest != "" && !reSHA256Hex.MatchString(spec.CredentialDigest) {
		return fmt.Errorf("%w: provider %q credential_digest must be a 64-char lowercase SHA-256 hex digest", ErrInvalidProvider, spec.Name)
	}

	for _, bin := range spec.Binaries {
		if containsLiteralSecret(bin) {
			return fmt.Errorf("%w: provider %q binary path must not contain a literal credential", ErrInvalidProvider, spec.Name)
		}
		if _, err := cleanStrictAbsPath(bin); err != nil {
			return fmt.Errorf("%w: provider %q binary must be a clean absolute path", ErrInvalidProvider, spec.Name)
		}
	}

	for _, ap := range spec.AllowedPaths {
		if containsLiteralSecret(ap) {
			return fmt.Errorf("%w: provider %q allowed_path must not contain a literal credential", ErrInvalidProvider, spec.Name)
		}
		if strings.ContainsAny(ap, " ?#\x00\r\n\\") || hasDotDotSegment(ap) || !strings.HasPrefix(ap, "/") {
			return fmt.Errorf("%w: provider %q allowed_path must be a clean path starting with '/'", ErrInvalidProvider, spec.Name)
		}
	}

	for k, v := range spec.Headers {
		if containsLiteralSecret(k) {
			return fmt.Errorf("%w: provider %q header name must not contain a literal credential", ErrInvalidProvider, spec.Name)
		}
		if strings.TrimSpace(k) == "" || strings.ContainsAny(k, ":\x00\r\n ") {
			return fmt.Errorf("%w: provider %q has invalid header name", ErrInvalidProvider, spec.Name)
		}
		if strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("%w: provider %q header %q contains control characters", ErrInvalidProvider, spec.Name, k)
		}
		if isAuthHeaderName(k) {
			if !isValidAuthPlaceholderValue(v) {
				return fmt.Errorf("%w: provider %q header %q must use an $ENV placeholder and must not embed a literal credential", ErrInvalidProvider, spec.Name, k)
			}
			continue
		}
		if containsLiteralSecret(v) {
			return fmt.Errorf("%w: provider %q header %q must not embed a literal credential", ErrInvalidProvider, spec.Name, k)
		}
	}

	return nil
}

func validateProviderEndpoint(providerName, endpoint string) error {
	if strings.TrimSpace(endpoint) == "" || strings.ContainsAny(endpoint, "\x00\r\n ") {
		return fmt.Errorf("%w: provider %q endpoint is required", ErrInvalidProvider, providerName)
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("%w: provider %q has malformed endpoint URL", ErrInvalidProvider, providerName)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("%w: provider %q endpoint scheme must be http or https, got %q", ErrInvalidProvider, providerName, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("%w: provider %q endpoint host is required", ErrInvalidProvider, providerName)
	}
	if u.User != nil {
		return fmt.Errorf("%w: provider %q endpoint must not embed userinfo credentials", ErrInvalidProvider, providerName)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: provider %q endpoint must not contain query parameters or fragments", ErrInvalidProvider, providerName)
	}
	if containsLiteralSecret(u.Path) {
		return fmt.Errorf("%w: provider %q endpoint path must not embed a literal credential", ErrInvalidProvider, providerName)
	}
	return nil
}

func isAuthHeaderName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization", "x-api-key", "api-key",
		"x-auth-token", "x-access-token", "cookie", "set-cookie":
		return true
	}
	for _, kw := range []string{"auth", "token", "secret", "key", "pass"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

var allowedAuthSchemes = map[string]struct{}{
	"bearer": {},
	"basic":  {},
	"token":  {},
	"apikey": {},
}

// isValidAuthPlaceholderValue accepts strictly "$VAR", "${VAR}",
// "<AllowedScheme> $VAR", or "<AllowedScheme> ${VAR}" where AllowedScheme is
// an explicit HTTP auth scheme (Bearer, Basic, Token, ApiKey) and VAR matches
// reEnvVarName.
func isValidAuthPlaceholderValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return false
	}
	fields := strings.Fields(trimmed)
	var placeholder string
	switch len(fields) {
	case 1:
		placeholder = fields[0]
	case 2:
		if _, ok := allowedAuthSchemes[strings.ToLower(fields[0])]; !ok {
			return false
		}
		placeholder = fields[1]
	default:
		return false
	}
	return isExactEnvPlaceholder(placeholder)
}

func isExactEnvPlaceholder(s string) bool {
	if strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}") {
		name := s[2 : len(s)-1]
		return reEnvVarName.MatchString(name) && !containsLiteralSecret(name)
	}
	if strings.HasPrefix(s, "$") {
		name := s[1:]
		return reEnvVarName.MatchString(name) && !containsLiteralSecret(name)
	}
	return false
}

func containsLiteralSecret(s string) bool {
	return containsLiteralSecretOpts(s, true)
}

func containsLiteralSecretOpts(s string, rejectHexRuns bool) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	if reLiteralTokenPattern.MatchString(trimmed) {
		return true
	}
	for _, match := range reAuthSchemeLiteral.FindAllStringSubmatch(trimmed, -1) {
		if len(match) >= 2 && !isExactEnvPlaceholder(match[1]) {
			return true
		}
	}
	if rejectHexRuns && reHexSecretRun.MatchString(trimmed) {
		return true
	}
	return false
}

var forbiddenGuestEnvNames = map[string]struct{}{
	"ANVIL_ROUTER_KEY":        {},
	"ANVIL_MEMORY_KEY":        {},
	"ANVIL_CONNECT_HMAC_KEY":  {},
	"ACAI1_SECRET":            {},
	"ED25519_PRIVATE_KEY":     {},
	"ROAM_PROXY_PRIVATE_KEY":  {},
	"COOKIE_SECRET":           {},
	"CLOUDFLARE_TUNNEL_TOKEN": {},
}

func isForbiddenGuestEnvName(name string) bool {
	if _, forbidden := forbiddenGuestEnvNames[name]; forbidden {
		return true
	}
	if name == "ANVIL_API_KEY" {
		return true
	}
	if strings.HasPrefix(name, "ANVIL_") && strings.HasSuffix(name, "_API_KEY") {
		return true
	}
	return false
}

var sensitiveEnvSubstrings = []string{
	"token",
	"secret",
	"password",
	"passwd",
	"passphrase",
	"apikey",
	"credential",
	"auth",
	"cookie",
	"hmac",
	"private",
	"signing",
	"bearer",
	"jwt",
}

var sensitiveEnvSegments = map[string]struct{}{
	"key":     {},
	"pass":    {},
	"cred":    {},
	"creds":   {},
	"pat":     {},
	"session": {},
}

func isSensitiveEnvKeyName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, sub := range sensitiveEnvSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	for _, seg := range strings.Split(lower, "_") {
		if _, ok := sensitiveEnvSegments[seg]; ok {
			return true
		}
	}
	return false
}

func validateGuestEnv(env map[string]string) error {
	for k, v := range env {
		if !reEnvVarName.MatchString(k) {
			return fmt.Errorf("%w: invalid env variable name %q", ErrInvalidSpec, k)
		}
		if isForbiddenGuestEnvName(k) {
			return fmt.Errorf("%w: secret env variable %q must not be injected directly into guest container env", ErrInvalidSpec, k)
		}
		if strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("%w: env variable %q contains control characters", ErrInvalidSpec, k)
		}
		// Always block explicit literal token formats (sk-*, ghp_*, JWT, PEM,
		// Bearer <literal>, etc.); apply generic long-hex-run filtering only to
		// sensitive env key names so benign hashes like GIT_SHA=<40-hex> and
		// ANVIL_PRINCIPAL=human:<64-hex> succeed.
		if containsLiteralSecretOpts(v, isSensitiveEnvKeyName(k)) {
			return fmt.Errorf("%w: env variable %q must not contain a literal credential", ErrInvalidSpec, k)
		}
	}
	return nil
}

// VerifyContainerInspect validates a live container inspect record fail-closed
// against all v1 security and resource invariants:
//   - zero GPU / DeviceRequests / host Devices / Privileged mode
//   - CPU <= 2 (and > 0, never unlimited)
//   - Memory <= 4 GiB (and > 0, never unlimited)
//   - Swap == 0 (never positive or -1 unlimited)
//   - PIDs <= 256 (and > 0, never unlimited)
//   - zero host bind mounts outside /.openshell/ (only exact egress.sock and
//     owner-matched /run/anvil-bench/sandboxes/<id|ws> -> /.openshell/run)
//   - every reported provider enforces protocol="rest" and enforcement="enforce"
func VerifyContainerInspect(inspect ContainerInspect) error {
	return verifyContainerInspectWithContext(inspect, mountValidationContext{
		ownerIDs: ownerIDsFromInspect(inspect),
	})
}

func verifyContainerInspectForSandbox(inspect ContainerInspect, sandboxID, ws string, extraBindSources []string) error {
	return verifyContainerInspectWithContext(inspect, mountValidationContext{
		extraBindSources: extraBindSources,
		ownerIDs:         ownerIDsForSandbox(sandboxID, ws),
	})
}

func verifyContainerInspectWithContext(inspect ContainerInspect, mctx mountValidationContext) error {
	if inspect.WorkspaceName != "" && len(inspect.WorkspaceName) > MaxWorkspaceNameLen {
		return fmt.Errorf("%w: workspace_name %q exceeds %d chars", ErrInvalidSpec, inspect.WorkspaceName, MaxWorkspaceNameLen)
	}

	if err := validateNoForbiddenDevices(inspect.Privileged, inspect.GPUs, inspect.DeviceRequests, inspect.Devices); err != nil {
		return err
	}

	if err := verifyInspectCPU(inspect.CPUs, inspect.NanoCPUs); err != nil {
		return err
	}

	if inspect.MemoryBytes <= 0 || inspect.MemoryBytes > MaxMemoryBytes {
		return fmt.Errorf("%w: inspected memory_bytes %d must be in (0, %d]", ErrInvalidSpec, inspect.MemoryBytes, MaxMemoryBytes)
	}
	if inspect.SwapBytes != MaxSwapBytes {
		return fmt.Errorf("%w: inspected swap_bytes must be %d, got %d", ErrInvalidSpec, MaxSwapBytes, inspect.SwapBytes)
	}
	if inspect.PidsLimit <= 0 || inspect.PidsLimit > MaxPidsLimit {
		return fmt.Errorf("%w: inspected pids_limit %d must be in (0, %d]", ErrInvalidSpec, inspect.PidsLimit, MaxPidsLimit)
	}

	for _, m := range inspect.Mounts {
		if err := validateMountWithContext(m, mctx); err != nil {
			return err
		}
		if cleanDest, err := cleanStrictMountPath(m.Destination); err == nil && cleanDest == "/tmp" {
			if m.Type != MountTypeTmpfs {
				return fmt.Errorf("%w: /tmp must be a tmpfs mount, got type %q", ErrForbiddenMount, m.Type)
			}
			if !m.NoExec || !m.NoSUID || !m.NoDev {
				return fmt.Errorf("%w: /tmp tmpfs mount must enforce noexec,nosuid,nodev (got noexec=%t nosuid=%t nodev=%t)", ErrForbiddenMount, m.NoExec, m.NoSUID, m.NoDev)
			}
			if m.SizeBytes <= 0 || m.SizeBytes > inspect.MemoryBytes {
				return fmt.Errorf("%w: /tmp tmpfs size_bytes %d must be in (0, %d]", ErrForbiddenMount, m.SizeBytes, inspect.MemoryBytes)
			}
		}
	}

	for _, p := range inspect.Providers {
		if !p.Attached {
			return fmt.Errorf("%w: inspected provider %q is not attached", ErrInvalidProvider, p.Name)
		}
		if p.Protocol != ProviderProtocolREST {
			return fmt.Errorf("%w: inspected provider %q has protocol %q, want %q", ErrInvalidProvider, p.Name, p.Protocol, ProviderProtocolREST)
		}
		if p.Enforcement != ProviderEnforcementEnforce {
			return fmt.Errorf("%w: inspected provider %q has enforcement %q, want %q", ErrInvalidProvider, p.Name, p.Enforcement, ProviderEnforcementEnforce)
		}
	}

	return nil
}

func verifyInspectCPU(cpus float64, nanoCPUs int64) error {
	if math.IsNaN(cpus) || math.IsInf(cpus, 0) {
		return fmt.Errorf("%w: inspected cpus is not a finite number", ErrInvalidSpec)
	}
	const maxNanoCPUs = int64(MaxCPUs) * 1_000_000_000

	if nanoCPUs < 0 || cpus < 0 {
		return fmt.Errorf("%w: inspected CPU limit cannot be negative", ErrInvalidSpec)
	}
	if nanoCPUs == 0 && cpus == 0 {
		return fmt.Errorf("%w: inspected CPU limit is missing or unlimited", ErrInvalidSpec)
	}
	if nanoCPUs > maxNanoCPUs {
		return fmt.Errorf("%w: inspected nano_cpus %d exceeds ceiling %d", ErrInvalidSpec, nanoCPUs, maxNanoCPUs)
	}
	if cpus > float64(MaxCPUs) {
		return fmt.Errorf("%w: inspected cpus %.3f exceeds ceiling %d", ErrInvalidSpec, cpus, MaxCPUs)
	}
	return nil
}

// Ensure idempotently provisions a sandbox with enforced resource ceilings,
// zero GPU/host bind mounts, persistent /sandbox/data volume, and L7 providers.
func (d *OpenShellDriver) Ensure(ctx context.Context, spec SandboxSpec) (EnsureResult, error) {
	if err := checkContext(ctx); err != nil {
		return EnsureResult{}, err
	}
	if err := ValidateSandboxID(spec.SandboxID); err != nil {
		return EnsureResult{}, err
	}
	if err := validateImageRef(spec.Image); err != nil {
		return EnsureResult{}, err
	}
	if err := validateOptionalAbsPath(spec.PolicyPath, "policy_path"); err != nil {
		return EnsureResult{}, err
	}
	dataVol, err := normalizeAndValidateDataVolume(spec.DataVolume)
	if err != nil {
		return EnsureResult{}, err
	}
	limits, err := NormalizeAndValidateLimits(spec.Limits)
	if err != nil {
		return EnsureResult{}, err
	}
	tmpfsBytes, err := normalizeAndValidateTmpfsBytes(spec.TmpfsBytes, limits.MemoryBytes)
	if err != nil {
		return EnsureResult{}, err
	}
	ws := DeriveWorkspaceName(spec.SandboxID)
	if err := d.validateExtraMountsForSandbox(spec.ExtraMounts, spec.SandboxID, ws); err != nil {
		return EnsureResult{}, err
	}
	if err := validateProviders(spec.Providers); err != nil {
		return EnsureResult{}, err
	}
	if err := validateLabels(spec.Labels); err != nil {
		return EnsureResult{}, err
	}
	if err := validateGuestEnv(spec.Env); err != nil {
		return EnsureResult{}, err
	}

	existing, err := d.inspector.Inspect(ctx, ws)
	if err == nil {
		if err := verifyContainerInspectForSandbox(existing, spec.SandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
			return EnsureResult{}, err
		}
		if err := verifyDataVolumeMount(existing.Mounts, dataVol); err != nil {
			return EnsureResult{}, err
		}
		if err := verifyTmpfsMount(existing.Mounts, tmpfsBytes); err != nil {
			return EnsureResult{}, err
		}
		for _, p := range spec.Providers {
			if err := d.attachProviderValidated(ctx, ws, p); err != nil {
				return EnsureResult{}, err
			}
		}
		if len(spec.Providers) > 0 {
			existing, err = d.inspector.Inspect(ctx, ws)
			if err != nil {
				return EnsureResult{}, fmt.Errorf("sandbox ensure post-provider inspect %q: %w", ws, err)
			}
			if err := verifyContainerInspectForSandbox(existing, spec.SandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
				return EnsureResult{}, err
			}
			if err := verifyDataVolumeMount(existing.Mounts, dataVol); err != nil {
				return EnsureResult{}, err
			}
			if err := verifyTmpfsMount(existing.Mounts, tmpfsBytes); err != nil {
				return EnsureResult{}, err
			}
			if err := verifyExpectedProviders(existing.Providers, spec.Providers); err != nil {
				return EnsureResult{}, err
			}
		}
		return EnsureResult{
			SandboxID:     spec.SandboxID,
			WorkspaceName: ws,
			Created:       false,
			Status:        d.toStatus(spec.SandboxID, ws, existing),
		}, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return EnsureResult{}, fmt.Errorf("sandbox ensure inspect %q: %w", ws, err)
	}

	args := d.baseArgs("sandbox", "create")
	args = append(args,
		"--workspace", ws,
		"--image", spec.Image,
		"--cpus", strconv.Itoa(limits.CPUs),
		"--memory-bytes", strconv.FormatInt(limits.MemoryBytes, 10),
		"--swap-bytes", strconv.FormatInt(MaxSwapBytes, 10),
		"--pids-limit", strconv.FormatInt(limits.PidsLimit, 10),
		"--no-gpu",
		"--tmpfs", fmt.Sprintf("/tmp:rw,noexec,nosuid,nodev,size=%d", tmpfsBytes),
		"--volume", formatDataVolumeFlag(dataVol),
	)
	if spec.PolicyPath != "" {
		args = append(args, "--policy", path.Clean(spec.PolicyPath))
	}
	for _, m := range spec.ExtraMounts {
		args = append(args, "--mount", formatMountFlag(m))
	}
	for _, kv := range sortedMapPairs(spec.Labels) {
		args = append(args, "--label", kv)
	}
	for _, kv := range sortedMapPairs(spec.Env) {
		args = append(args, "--env", kv)
	}

	if _, err := d.run(ctx, args); err != nil {
		return EnsureResult{}, fmt.Errorf("sandbox create %q: %w", ws, err)
	}

	created, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		d.cleanupViolatingSandbox(ctx, ws)
		return EnsureResult{}, fmt.Errorf("sandbox ensure post-create inspect %q: %w", ws, err)
	}
	if err := verifyContainerInspectForSandbox(created, spec.SandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
		d.cleanupViolatingSandbox(ctx, ws)
		return EnsureResult{}, err
	}
	if err := verifyDataVolumeMount(created.Mounts, dataVol); err != nil {
		d.cleanupViolatingSandbox(ctx, ws)
		return EnsureResult{}, err
	}
	if err := verifyTmpfsMount(created.Mounts, tmpfsBytes); err != nil {
		d.cleanupViolatingSandbox(ctx, ws)
		return EnsureResult{}, err
	}

	if len(spec.Providers) > 0 {
		for _, p := range spec.Providers {
			if err := d.attachProviderValidated(ctx, ws, p); err != nil {
				d.cleanupViolatingSandbox(ctx, ws)
				return EnsureResult{}, err
			}
		}
		created, err = d.inspector.Inspect(ctx, ws)
		if err != nil {
			d.cleanupViolatingSandbox(ctx, ws)
			return EnsureResult{}, fmt.Errorf("sandbox ensure post-provider inspect %q: %w", ws, err)
		}
		if err := verifyContainerInspectForSandbox(created, spec.SandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
			d.cleanupViolatingSandbox(ctx, ws)
			return EnsureResult{}, err
		}
		if err := verifyDataVolumeMount(created.Mounts, dataVol); err != nil {
			d.cleanupViolatingSandbox(ctx, ws)
			return EnsureResult{}, err
		}
		if err := verifyTmpfsMount(created.Mounts, tmpfsBytes); err != nil {
			d.cleanupViolatingSandbox(ctx, ws)
			return EnsureResult{}, err
		}
		if err := verifyExpectedProviders(created.Providers, spec.Providers); err != nil {
			d.cleanupViolatingSandbox(ctx, ws)
			return EnsureResult{}, err
		}
	}

	return EnsureResult{
		SandboxID:     spec.SandboxID,
		WorkspaceName: ws,
		Created:       true,
		Status:        d.toStatus(spec.SandboxID, ws, created),
	}, nil
}

// Start verifies the sandbox passes security invariants and starts it if stopped.
func (d *OpenShellDriver) Start(ctx context.Context, sandboxID string) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if err := ValidateSandboxID(sandboxID); err != nil {
		return err
	}
	ws := DeriveWorkspaceName(sandboxID)

	before, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		return err
	}
	if err := verifyContainerInspectForSandbox(before, sandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
		return err
	}
	if normalizeState(before) == StateRunning {
		return nil
	}

	args := d.baseArgs("sandbox", "start", "--workspace", ws)
	if _, err := d.run(ctx, args); err != nil {
		return fmt.Errorf("sandbox start %q: %w", ws, err)
	}

	after, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		return fmt.Errorf("sandbox start post-inspect %q: %w", ws, err)
	}
	if err := verifyContainerInspectForSandbox(after, sandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
		return err
	}
	if normalizeState(after) != StateRunning {
		return fmt.Errorf("sandbox start %q: expected state %q after start, got %q", ws, StateRunning, normalizeState(after))
	}
	return nil
}

// Stop halts a running sandbox without removing its container metadata or
// persistent /sandbox/data volume.
func (d *OpenShellDriver) Stop(ctx context.Context, sandboxID string) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if err := ValidateSandboxID(sandboxID); err != nil {
		return err
	}
	ws := DeriveWorkspaceName(sandboxID)

	existing, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		return err
	}
	if normalizeState(existing) == StateStopped {
		return nil
	}

	args := d.baseArgs("sandbox", "stop", "--workspace", ws)
	if _, err := d.run(ctx, args); err != nil {
		return fmt.Errorf("sandbox stop %q: %w", ws, err)
	}
	return nil
}

// Remove stops (if running) and deletes a sandbox container while preserving
// its persistent /sandbox/data volume. Remove is idempotent when the sandbox
// does not exist and does not gate on security inspection so violating or
// tampered containers can always be cleaned up.
func (d *OpenShellDriver) Remove(ctx context.Context, sandboxID string) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if err := ValidateSandboxID(sandboxID); err != nil {
		return err
	}
	ws := DeriveWorkspaceName(sandboxID)

	var stopErr error
	existing, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		_, _ = d.run(ctx, d.baseArgs("sandbox", "stop", "--workspace", ws))
	} else if normalizeState(existing) != StateStopped {
		_, stopErr = d.run(ctx, d.baseArgs("sandbox", "stop", "--workspace", ws))
	}

	res, rmErr := d.run(ctx, d.baseArgs("sandbox", "rm", "--workspace", ws))
	if rmErr != nil {
		if errors.Is(rmErr, ErrNotFound) || isNotFoundStderr(res.Stderr) {
			return nil
		}
		if stopErr != nil {
			return fmt.Errorf("sandbox rm %q: %w (prior stop error: %v)", ws, rmErr, stopErr)
		}
		return fmt.Errorf("sandbox rm %q: %w", ws, rmErr)
	}
	return nil
}

// cleanupViolatingSandbox issues best-effort stop + rm using a context
// detached from caller cancellation so containers that fail post-create or
// post-upgrade inspection are never left running.
func (d *OpenShellDriver) cleanupViolatingSandbox(ctx context.Context, ws string) {
	base := ctx
	if base == nil {
		base = context.Background()
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(base), cleanupTimeout)
	defer cancel()
	_, _ = d.run(cleanupCtx, d.baseArgs("sandbox", "stop", "--workspace", ws))
	_, _ = d.run(cleanupCtx, d.baseArgs("sandbox", "rm", "--workspace", ws))
}

// Upgrade recreates the container from a new base image/policy while strictly
// preserving the existing /sandbox/data persistent volume mount. It verifies
// volume custody both before and after the upgrade and fails closed if the
// data mount is missing, replaced, or converted to a bind mount.
func (d *OpenShellDriver) Upgrade(ctx context.Context, spec UpgradeSpec) (UpgradeResult, error) {
	if err := checkContext(ctx); err != nil {
		return UpgradeResult{}, err
	}
	if err := ValidateSandboxID(spec.SandboxID); err != nil {
		return UpgradeResult{}, err
	}
	if err := validateImageRef(spec.Image); err != nil {
		return UpgradeResult{}, err
	}
	if err := validateOptionalAbsPath(spec.PolicyPath, "policy_path"); err != nil {
		return UpgradeResult{}, err
	}
	dataVol, err := normalizeAndValidateDataVolume(spec.DataVolume)
	if err != nil {
		return UpgradeResult{}, err
	}
	limits, err := NormalizeAndValidateLimits(spec.Limits)
	if err != nil {
		return UpgradeResult{}, err
	}
	tmpfsBytes, err := normalizeAndValidateTmpfsBytes(spec.TmpfsBytes, limits.MemoryBytes)
	if err != nil {
		return UpgradeResult{}, err
	}
	ws := DeriveWorkspaceName(spec.SandboxID)
	if err := d.validateExtraMountsForSandbox(spec.ExtraMounts, spec.SandboxID, ws); err != nil {
		return UpgradeResult{}, err
	}
	if err := validateProviders(spec.Providers); err != nil {
		return UpgradeResult{}, err
	}
	if err := validateLabels(spec.Labels); err != nil {
		return UpgradeResult{}, err
	}
	if err := validateGuestEnv(spec.Env); err != nil {
		return UpgradeResult{}, err
	}

	before, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		return UpgradeResult{}, err
	}
	if err := verifyDataVolumeMount(before.Mounts, dataVol); err != nil {
		return UpgradeResult{}, fmt.Errorf("pre-upgrade data mount check failed: %w", err)
	}

	args := d.baseArgs("sandbox", "upgrade")
	args = append(args,
		"--workspace", ws,
		"--image", spec.Image,
		"--preserve-data-mount",
		"--cpus", strconv.Itoa(limits.CPUs),
		"--memory-bytes", strconv.FormatInt(limits.MemoryBytes, 10),
		"--swap-bytes", strconv.FormatInt(MaxSwapBytes, 10),
		"--pids-limit", strconv.FormatInt(limits.PidsLimit, 10),
		"--no-gpu",
		"--tmpfs", fmt.Sprintf("/tmp:rw,noexec,nosuid,nodev,size=%d", tmpfsBytes),
		"--volume", formatDataVolumeFlag(dataVol),
	)
	if spec.PolicyPath != "" {
		args = append(args, "--policy", path.Clean(spec.PolicyPath))
	}
	for _, m := range spec.ExtraMounts {
		args = append(args, "--mount", formatMountFlag(m))
	}
	for _, kv := range sortedMapPairs(spec.Labels) {
		args = append(args, "--label", kv)
	}
	for _, kv := range sortedMapPairs(spec.Env) {
		args = append(args, "--env", kv)
	}

	if _, err := d.run(ctx, args); err != nil {
		return UpgradeResult{}, fmt.Errorf("sandbox upgrade %q: %w", ws, err)
	}

	after, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		d.cleanupViolatingSandbox(ctx, ws)
		return UpgradeResult{}, fmt.Errorf("sandbox upgrade post-inspect %q: %w", ws, err)
	}
	if err := verifyContainerInspectForSandbox(after, spec.SandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
		d.cleanupViolatingSandbox(ctx, ws)
		return UpgradeResult{}, err
	}
	if err := verifyDataVolumeMount(after.Mounts, dataVol); err != nil {
		d.cleanupViolatingSandbox(ctx, ws)
		return UpgradeResult{}, fmt.Errorf("post-upgrade data mount preservation check failed: %w", err)
	}
	if err := verifyTmpfsMount(after.Mounts, tmpfsBytes); err != nil {
		d.cleanupViolatingSandbox(ctx, ws)
		return UpgradeResult{}, err
	}

	if len(spec.Providers) > 0 {
		for _, p := range spec.Providers {
			if err := d.attachProviderValidated(ctx, ws, p); err != nil {
				d.cleanupViolatingSandbox(ctx, ws)
				return UpgradeResult{}, err
			}
		}
		after, err = d.inspector.Inspect(ctx, ws)
		if err != nil {
			d.cleanupViolatingSandbox(ctx, ws)
			return UpgradeResult{}, fmt.Errorf("sandbox upgrade post-provider inspect %q: %w", ws, err)
		}
		if err := verifyContainerInspectForSandbox(after, spec.SandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
			d.cleanupViolatingSandbox(ctx, ws)
			return UpgradeResult{}, err
		}
		if err := verifyDataVolumeMount(after.Mounts, dataVol); err != nil {
			d.cleanupViolatingSandbox(ctx, ws)
			return UpgradeResult{}, fmt.Errorf("post-upgrade data mount preservation check failed: %w", err)
		}
		if err := verifyTmpfsMount(after.Mounts, tmpfsBytes); err != nil {
			d.cleanupViolatingSandbox(ctx, ws)
			return UpgradeResult{}, err
		}
		if err := verifyExpectedProviders(after.Providers, spec.Providers); err != nil {
			d.cleanupViolatingSandbox(ctx, ws)
			return UpgradeResult{}, err
		}
	}

	return UpgradeResult{
		SandboxID:           spec.SandboxID,
		WorkspaceName:       ws,
		PreviousImage:       before.Image,
		CurrentImage:        after.Image,
		DataVolumePreserved: true,
		Status:              d.toStatus(spec.SandboxID, ws, after),
	}, nil
}

// Inspect retrieves and verifies runtime security invariants for sandboxID.
// Any GPU/device request, host bind mount outside /.openshell/, ceiling
// violation, or weak L7 provider fails closed.
func (d *OpenShellDriver) Inspect(ctx context.Context, sandboxID string) (SandboxStatus, error) {
	if err := checkContext(ctx); err != nil {
		return SandboxStatus{}, err
	}
	if err := ValidateSandboxID(sandboxID); err != nil {
		return SandboxStatus{}, err
	}
	ws := DeriveWorkspaceName(sandboxID)

	inspected, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		return SandboxStatus{}, err
	}
	if err := verifyContainerInspectForSandbox(inspected, sandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
		return SandboxStatus{}, err
	}
	return d.toStatus(sandboxID, ws, inspected), nil
}

// AttachProvider validates and attaches an L7 credential-injecting provider
// enforcing protocol="rest", enforcement="enforce", and zero literal secrets.
func (d *OpenShellDriver) AttachProvider(ctx context.Context, sandboxID string, spec ProviderSpec) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	if err := ValidateSandboxID(sandboxID); err != nil {
		return err
	}
	if err := ValidateProviderSpec(spec); err != nil {
		return err
	}
	ws := DeriveWorkspaceName(sandboxID)

	before, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		return err
	}
	if err := verifyContainerInspectForSandbox(before, sandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
		return err
	}
	if err := d.attachProviderValidated(ctx, ws, spec); err != nil {
		return err
	}
	after, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		return fmt.Errorf("attach provider post-inspect %q: %w", ws, err)
	}
	if err := verifyContainerInspectForSandbox(after, sandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
		return err
	}
	return verifyExpectedProviders(after.Providers, []ProviderSpec{spec})
}

func (d *OpenShellDriver) attachProviderValidated(ctx context.Context, ws string, spec ProviderSpec) error {
	args := d.baseArgs("provider", "attach")
	args = append(args,
		"--workspace", ws,
		"--name", spec.Name,
		"--endpoint", spec.Endpoint,
		"--protocol", spec.Protocol,
		"--enforcement", spec.Enforcement,
		"--credential-env", spec.CredentialEnv,
	)
	if spec.CredentialFile != "" {
		args = append(args, "--credential-file", path.Clean(spec.CredentialFile))
	}
	if spec.CredentialDigest != "" {
		args = append(args, "--credential-digest", spec.CredentialDigest)
	}
	for _, bin := range spec.Binaries {
		args = append(args, "--binary", path.Clean(bin))
	}
	for _, ap := range spec.AllowedPaths {
		args = append(args, "--allow-path", ap)
	}
	for _, kv := range sortedMapPairs(spec.Headers) {
		args = append(args, "--header", kv)
	}

	if _, err := d.run(ctx, args); err != nil {
		return fmt.Errorf("attach provider %q on %q: %w", spec.Name, ws, err)
	}
	return nil
}

// Exec runs a non-interactive command inside a verified, running sandbox.
func (d *OpenShellDriver) Exec(ctx context.Context, sandboxID string, spec ExecSpec) (ExecResult, error) {
	if err := checkContext(ctx); err != nil {
		return ExecResult{}, err
	}
	if err := ValidateSandboxID(sandboxID); err != nil {
		return ExecResult{}, err
	}
	if len(spec.Command) == 0 || strings.TrimSpace(spec.Command[0]) == "" {
		return ExecResult{}, fmt.Errorf("%w: exec command must not be empty", ErrInvalidSpec)
	}
	for _, arg := range spec.Command {
		if strings.ContainsRune(arg, 0) {
			return ExecResult{}, fmt.Errorf("%w: exec command contains NUL byte", ErrInvalidSpec)
		}
	}
	if spec.Timeout < 0 {
		return ExecResult{}, fmt.Errorf("%w: exec timeout cannot be negative", ErrInvalidSpec)
	}
	if err := validateOptionalAbsPath(spec.WorkDir, "work_dir"); err != nil {
		return ExecResult{}, err
	}
	if err := validateGuestEnv(spec.Env); err != nil {
		return ExecResult{}, err
	}

	ws := DeriveWorkspaceName(sandboxID)
	inspected, err := d.inspector.Inspect(ctx, ws)
	if err != nil {
		return ExecResult{}, err
	}
	if err := verifyContainerInspectForSandbox(inspected, sandboxID, ws, d.allowedBindSourcePrefixes); err != nil {
		return ExecResult{}, err
	}
	if normalizeState(inspected) != StateRunning {
		return ExecResult{}, fmt.Errorf("%w: sandbox %q is in state %q, must be running for exec", ErrInvalidSpec, sandboxID, normalizeState(inspected))
	}

	execCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	args := d.baseArgs("sandbox", "exec", "--workspace", ws)
	if spec.WorkDir != "" {
		args = append(args, "--workdir", path.Clean(spec.WorkDir))
	}
	for _, kv := range sortedMapPairs(spec.Env) {
		args = append(args, "--env", kv)
	}
	args = append(args, "--")
	args = append(args, spec.Command...)

	res, err := d.runner.Run(execCtx, CommandRequest{
		Name:  d.binary,
		Args:  args,
		Stdin: spec.Stdin,
	})
	out := ExecResult{
		Stdout:   append([]byte(nil), res.Stdout...),
		Stderr:   append([]byte(nil), res.Stderr...),
		ExitCode: res.ExitCode,
	}
	if err != nil {
		return out, fmt.Errorf("sandbox exec %q: %w", ws, err)
	}
	return out, nil
}

func (d *OpenShellDriver) baseArgs(subcommands ...string) []string {
	args := make([]string, 0, len(subcommands)+2)
	args = append(args, subcommands...)
	if d.gateway != "" {
		args = append(args, "--gateway", d.gateway)
	}
	return args
}

func (d *OpenShellDriver) run(ctx context.Context, args []string) (CommandResult, error) {
	return d.runner.Run(ctx, CommandRequest{
		Name: d.binary,
		Args: args,
	})
}

func (d *OpenShellDriver) validateExtraMounts(mounts []MountSpec) error {
	return d.validateExtraMountsForSandbox(mounts, "", "")
}

func (d *OpenShellDriver) validateExtraMountsForSandbox(mounts []MountSpec, sandboxID, ws string) error {
	mctx := mountValidationContext{
		extraBindSources: d.allowedBindSourcePrefixes,
		ownerIDs:         ownerIDsForSandbox(sandboxID, ws),
	}
	seen := make(map[string]struct{}, len(mounts))
	for _, m := range mounts {
		if err := validateMountWithContext(m, mctx); err != nil {
			return err
		}
		cleanDest := path.Clean(m.Destination)
		if hasPathPrefix(cleanDest, DataMountDestination) || hasPathPrefix(DataMountDestination, cleanDest) {
			return fmt.Errorf("%w: extra_mounts must not overlap %s", ErrForbiddenMount, DataMountDestination)
		}
		if hasPathPrefix(cleanDest, "/tmp") || hasPathPrefix("/tmp", cleanDest) {
			return fmt.Errorf("%w: extra_mounts must not overlap mandatory noexec /tmp tmpfs", ErrForbiddenMount)
		}
		if _, dup := seen[cleanDest]; dup {
			return fmt.Errorf("%w: duplicate mount destination %q", ErrForbiddenMount, cleanDest)
		}
		seen[cleanDest] = struct{}{}
	}
	return nil
}

func validateProviders(providers []ProviderSpec) error {
	seen := make(map[string]struct{}, len(providers))
	for _, p := range providers {
		if err := ValidateProviderSpec(p); err != nil {
			return err
		}
		if _, dup := seen[p.Name]; dup {
			return fmt.Errorf("%w: duplicate provider %q", ErrInvalidProvider, p.Name)
		}
		seen[p.Name] = struct{}{}
	}
	return nil
}

func verifyExpectedProviders(observed []ProviderStatus, expected []ProviderSpec) error {
	if len(expected) == 0 {
		return nil
	}
	byName := make(map[string]ProviderStatus, len(observed))
	for _, p := range observed {
		byName[p.Name] = p
	}
	for _, want := range expected {
		got, ok := byName[want.Name]
		if !ok {
			return fmt.Errorf("%w: expected provider %q is missing from inspected sandbox", ErrInvalidProvider, want.Name)
		}
		if !got.Attached {
			return fmt.Errorf("%w: expected provider %q is not attached", ErrInvalidProvider, want.Name)
		}
		if got.Protocol != ProviderProtocolREST {
			return fmt.Errorf("%w: expected provider %q has protocol %q, want %q", ErrInvalidProvider, want.Name, got.Protocol, ProviderProtocolREST)
		}
		if got.Enforcement != ProviderEnforcementEnforce {
			return fmt.Errorf("%w: expected provider %q has enforcement %q, want %q", ErrInvalidProvider, want.Name, got.Enforcement, ProviderEnforcementEnforce)
		}
	}
	return nil
}

func verifyTmpfsMount(mounts []MountSpec, maxSizeBytes int64) error {
	var found *MountSpec
	for i := range mounts {
		cleanDest, err := cleanStrictMountPath(mounts[i].Destination)
		if err != nil {
			continue
		}
		if cleanDest == "/tmp" {
			if found != nil {
				return fmt.Errorf("%w: duplicate mount at /tmp", ErrForbiddenMount)
			}
			found = &mounts[i]
		}
	}
	if found == nil {
		return fmt.Errorf("%w: required noexec tmpfs mount /tmp is missing", ErrForbiddenMount)
	}
	if found.Type != MountTypeTmpfs {
		return fmt.Errorf("%w: /tmp must be a tmpfs mount, got type %q", ErrForbiddenMount, found.Type)
	}
	if !found.NoExec || !found.NoSUID || !found.NoDev {
		return fmt.Errorf("%w: /tmp tmpfs mount must enforce noexec,nosuid,nodev (got noexec=%t nosuid=%t nodev=%t)", ErrForbiddenMount, found.NoExec, found.NoSUID, found.NoDev)
	}
	if found.SizeBytes <= 0 || found.SizeBytes > maxSizeBytes {
		return fmt.Errorf("%w: /tmp tmpfs size_bytes %d must be in (0, %d]", ErrForbiddenMount, found.SizeBytes, maxSizeBytes)
	}
	return nil
}

func (d *OpenShellDriver) toStatus(sandboxID, ws string, in ContainerInspect) SandboxStatus {
	cpus := int(math.Round(in.CPUs))
	if in.NanoCPUs > 0 {
		cpus = int(in.NanoCPUs / 1_000_000_000)
	}
	mounts := make([]MountSpec, len(in.Mounts))
	copy(mounts, in.Mounts)
	providers := make([]ProviderStatus, len(in.Providers))
	copy(providers, in.Providers)

	return SandboxStatus{
		SandboxID:     sandboxID,
		WorkspaceName: ws,
		ContainerID:   in.ID,
		State:         normalizeState(in),
		Image:         in.Image,
		ImageDigest:   in.ImageDigest,
		Limits: ResourceLimits{
			CPUs:        cpus,
			MemoryBytes: in.MemoryBytes,
			SwapBytes:   in.SwapBytes,
			PidsLimit:   in.PidsLimit,
		},
		Mounts:      mounts,
		Providers:   providers,
		Verified:    true,
		InspectedAt: d.now(),
	}
}

func verifyDataVolumeMount(mounts []MountSpec, want DataVolumeSpec) error {
	var found *MountSpec
	for i := range mounts {
		cleanDest, err := cleanStrictMountPath(mounts[i].Destination)
		if err != nil {
			continue
		}
		if cleanDest == DataMountDestination {
			if found != nil {
				return fmt.Errorf("%w: duplicate mount at %s", ErrForbiddenMount, DataMountDestination)
			}
			found = &mounts[i]
		}
	}
	if found == nil {
		return fmt.Errorf("%w: required persistent volume mount %s is missing", ErrForbiddenMount, DataMountDestination)
	}
	if found.Type != MountTypeVolume {
		return fmt.Errorf("%w: %s must be a persistent volume mount, got type %q", ErrForbiddenMount, DataMountDestination, found.Type)
	}
	if found.ReadOnly {
		return fmt.Errorf("%w: %s persistent volume mount must be writable", ErrForbiddenMount, DataMountDestination)
	}
	if found.Name != "" && found.Name != want.VolumeName {
		return fmt.Errorf("%w: %s volume name mismatch: got %q, want %q", ErrForbiddenMount, DataMountDestination, found.Name, want.VolumeName)
	}
	if err := verifyDataVolumeSource(found.Source, want); err != nil {
		return err
	}
	if want.Subpath != "" && found.Subpath != "" && found.Subpath != want.Subpath {
		return fmt.Errorf("%w: %s volume subpath mismatch: got %q, want %q", ErrForbiddenMount, DataMountDestination, found.Subpath, want.Subpath)
	}
	return nil
}

func verifyDataVolumeSource(source string, want DataVolumeSpec) error {
	if strings.TrimSpace(source) == "" {
		return fmt.Errorf("%w: %s volume source is empty", ErrForbiddenMount, DataMountDestination)
	}
	if want.Source != "" {
		cleanSrc, err := cleanStrictMountPath(source)
		if err != nil {
			return fmt.Errorf("%w: %s volume source %q is invalid: %v", ErrForbiddenMount, DataMountDestination, source, err)
		}
		if cleanSrc != want.Source {
			return fmt.Errorf("%w: %s volume source mismatch: got %q, want %q", ErrForbiddenMount, DataMountDestination, cleanSrc, want.Source)
		}
		return nil
	}
	if source == want.VolumeName {
		return nil
	}
	cleanSrc, err := cleanStrictMountPath(source)
	if err != nil {
		return fmt.Errorf("%w: %s volume source %q is invalid: %v", ErrForbiddenMount, DataMountDestination, source, err)
	}
	if isSensitiveHostPath(cleanSrc) {
		return fmt.Errorf("%w: %s volume source %q points to sensitive host path", ErrForbiddenMount, DataMountDestination, cleanSrc)
	}
	if strings.HasSuffix(cleanSrc, "/volumes/"+want.VolumeName+"/_data") {
		return nil
	}
	return fmt.Errorf("%w: %s volume source %q does not match expected volume %q", ErrForbiddenMount, DataMountDestination, cleanSrc, want.VolumeName)
}

func normalizeState(in ContainerInspect) State {
	if in.Running {
		return StateRunning
	}
	switch State(strings.ToLower(strings.TrimSpace(string(in.State)))) {
	case StateRunning:
		return StateRunning
	case StateCreated:
		return StateCreated
	case StateStopped, "exited", "dead":
		return StateStopped
	default:
		return StateUnknown
	}
}

func formatDataVolumeFlag(dv DataVolumeSpec) string {
	val := fmt.Sprintf("%s:%s:rw,nosuid,nodev", dv.VolumeName, DataMountDestination)
	if dv.Subpath != "" {
		val += ",subpath=" + dv.Subpath
	}
	return val
}

func formatMountFlag(m MountSpec) string {
	parts := []string{"type=" + string(m.Type)}
	switch m.Type {
	case MountTypeBind:
		parts = append(parts, "src="+path.Clean(m.Source))
		parts = append(parts, "dst="+path.Clean(m.Destination))
	case MountTypeVolume:
		if m.Name != "" {
			parts = append(parts, "src="+m.Name)
		} else {
			parts = append(parts, "src="+m.Source)
		}
		parts = append(parts, "dst="+path.Clean(m.Destination))
		if m.Subpath != "" {
			parts = append(parts, "subpath="+m.Subpath)
		}
	case MountTypeTmpfs:
		parts = append(parts, "dst="+path.Clean(m.Destination))
		if m.SizeBytes > 0 {
			parts = append(parts, "tmpfs-size="+strconv.FormatInt(m.SizeBytes, 10))
		}
	default:
		parts = append(parts, "dst="+path.Clean(m.Destination))
	}
	if m.ReadOnly {
		parts = append(parts, "readonly")
	}
	if m.NoExec {
		parts = append(parts, "noexec")
	}
	if m.NoSUID {
		parts = append(parts, "nosuid")
	}
	if m.NoDev {
		parts = append(parts, "nodev")
	}
	return strings.Join(parts, ",")
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("%w: nil context", ErrInvalidSpec)
	}
	return ctx.Err()
}

func validateImageRef(img string) error {
	if strings.TrimSpace(img) == "" || strings.HasPrefix(img, "-") || strings.ContainsAny(img, " \t\r\n\x00") {
		return fmt.Errorf("%w: invalid image reference %q", ErrInvalidSpec, img)
	}
	return nil
}

func validateOptionalAbsPath(p, field string) error {
	if p == "" {
		return nil
	}
	if _, err := cleanStrictAbsPath(p); err != nil {
		return fmt.Errorf("%w: invalid %s %q: %v", ErrInvalidSpec, field, p, err)
	}
	return nil
}

func validateLabels(labels map[string]string) error {
	for k, v := range labels {
		if strings.TrimSpace(k) == "" || strings.ContainsAny(k, "=\x00\r\n ") {
			return fmt.Errorf("%w: invalid label key %q", ErrInvalidSpec, k)
		}
		if strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("%w: label %q contains control characters", ErrInvalidSpec, k)
		}
		lowerKey := strings.ToLower(k)
		isDigestLabel := strings.Contains(lowerKey, "sha256") || strings.Contains(lowerKey, "digest")
		if containsLiteralSecretOpts(v, !isDigestLabel) {
			return fmt.Errorf("%w: label %q must not contain a literal credential", ErrInvalidSpec, k)
		}
	}
	return nil
}

func cleanStrictAbsPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty path")
	}
	if strings.ContainsAny(raw, "\x00\r\n\\") {
		return "", errors.New("contains forbidden characters")
	}
	if !strings.HasPrefix(raw, "/") {
		return "", errors.New("path must be absolute")
	}
	if hasDotDotSegment(raw) {
		return "", errors.New("path traversal '..' is forbidden")
	}
	return path.Clean(raw), nil
}

func cleanStrictMountPath(raw string) (string, error) {
	if containsMountOptionDelimiter(raw) {
		return "", errors.New("contains forbidden mount delimiter or whitespace")
	}
	return cleanStrictAbsPath(raw)
}

func containsMountOptionDelimiter(s string) bool {
	for _, r := range s {
		if r == ',' || r == '=' || r == ':' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validateRelativeSubpath(sub string) error {
	if strings.HasPrefix(sub, "/") || strings.ContainsAny(sub, "\x00\r\n\\") || containsMountOptionDelimiter(sub) || hasDotDotSegment(sub) {
		return errors.New("must be a clean relative path without '..', delimiters, or whitespace")
	}
	return nil
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func hasPathPrefix(cleanPath, prefix string) bool {
	if prefix == "/" {
		return strings.HasPrefix(cleanPath, "/")
	}
	return cleanPath == prefix || strings.HasPrefix(cleanPath, prefix+"/")
}

func sortedMapPairs(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = k + "=" + m[k]
	}
	return out
}

// cliInspector implements Inspector using the OpenShell CLI and supports both
// native ContainerInspect JSON and Docker-compatible inspect JSON.
type cliInspector struct {
	binary  string
	gateway string
	runner  CommandRunner
}

func (c *cliInspector) Inspect(ctx context.Context, workspaceName string) (ContainerInspect, error) {
	args := []string{"sandbox", "inspect"}
	if c.gateway != "" {
		args = append(args, "--gateway", c.gateway)
	}
	args = append(args, "--workspace", workspaceName, "--format", "json")

	res, err := c.runner.Run(ctx, CommandRequest{
		Name: c.binary,
		Args: args,
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) || isNotFoundStderr(res.Stderr) {
			return ContainerInspect{}, fmt.Errorf("%w: workspace %q", ErrNotFound, workspaceName)
		}
		return ContainerInspect{}, fmt.Errorf("inspect workspace %q: %w", workspaceName, err)
	}
	return ParseContainerInspectJSON(res.Stdout)
}

func isNotFoundStderr(stderr []byte) bool {
	s := strings.ToLower(string(stderr))
	return strings.Contains(s, "not found") || strings.Contains(s, "no such")
}

type dockerInspectRecord struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	Image string `json:"Image"`
	State struct {
		Status  string `json:"Status"`
		Running bool   `json:"Running"`
	} `json:"State"`
	Config struct {
		Image string `json:"Image"`
	} `json:"Config"`
	HostConfig *struct {
		NanoCPUs       int64             `json:"NanoCpus"`
		CPUQuota       int64             `json:"CpuQuota"`
		CPUPeriod      int64             `json:"CpuPeriod"`
		Memory         int64             `json:"Memory"`
		MemorySwap     int64             `json:"MemorySwap"`
		PidsLimit      int64             `json:"PidsLimit"`
		Privileged     bool              `json:"Privileged"`
		DeviceRequests []DeviceRequest   `json:"DeviceRequests"`
		Devices        []DeviceMapping   `json:"Devices"`
		Tmpfs          map[string]string `json:"Tmpfs"`
		Mounts         []struct {
			Type         string `json:"Type"`
			Source       string `json:"Source"`
			Target       string `json:"Target"`
			ReadOnly     bool   `json:"ReadOnly"`
			TmpfsOptions *struct {
				SizeBytes int64      `json:"SizeBytes"`
				Options   [][]string `json:"Options"`
			} `json:"TmpfsOptions"`
		} `json:"Mounts"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		Mode        string `json:"Mode"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
}

func parseTmpfsOptionString(opts string, dst *MountSpec) {
	for _, rawTok := range strings.Split(opts, ",") {
		tok := strings.TrimSpace(rawTok)
		if tok == "" {
			continue
		}
		lower := strings.ToLower(tok)
		switch {
		case lower == "noexec":
			dst.NoExec = true
		case lower == "exec":
			dst.NoExec = false
		case lower == "nosuid":
			dst.NoSUID = true
		case lower == "suid":
			dst.NoSUID = false
		case lower == "nodev":
			dst.NoDev = true
		case lower == "dev":
			dst.NoDev = false
		case lower == "ro" || lower == "readonly":
			dst.ReadOnly = true
		case lower == "rw":
			dst.ReadOnly = false
		case strings.HasPrefix(lower, "size="):
			if sz, ok := parseByteSize(strings.TrimPrefix(lower, "size=")); ok {
				dst.SizeBytes = sz
			} else {
				dst.SizeBytes = 0
			}
		}
	}
}

func parseByteSize(raw string) (int64, bool) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, false
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "gib"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "gib")
	case strings.HasSuffix(s, "mib"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "mib")
	case strings.HasSuffix(s, "kib"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "kib")
	case strings.HasSuffix(s, "gi"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "gi")
	case strings.HasSuffix(s, "mi"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "mi")
	case strings.HasSuffix(s, "ki"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "ki")
	case strings.HasSuffix(s, "gb"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "gb")
	case strings.HasSuffix(s, "mb"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "mb")
	case strings.HasSuffix(s, "kb"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "kb")
	case strings.HasSuffix(s, "g"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "g")
	case strings.HasSuffix(s, "m"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "m")
	case strings.HasSuffix(s, "k"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "k")
	case strings.HasSuffix(s, "b"):
		s = strings.TrimSuffix(s, "b")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > math.MaxInt64/mult {
		return 0, false
	}
	return n * mult, true
}

// ParseContainerInspectJSON parses either canonical ContainerInspect JSON or
// standard Docker `docker inspect` JSON (object or single-element array) into
// ContainerInspect with accurate swap accounting.
func ParseContainerInspectJSON(raw []byte) (ContainerInspect, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ContainerInspect{}, fmt.Errorf("%w: empty inspect payload", ErrInvalidSpec)
	}

	// Unwrap Docker-style single-element JSON array.
	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return ContainerInspect{}, fmt.Errorf("%w: malformed inspect JSON array: %v", ErrInvalidSpec, err)
		}
		if len(arr) == 0 {
			return ContainerInspect{}, fmt.Errorf("%w: empty inspect result", ErrNotFound)
		}
		trimmed = bytes.TrimSpace(arr[0])
	}

	var dockerRec dockerInspectRecord
	if err := json.Unmarshal(trimmed, &dockerRec); err == nil && dockerRec.HostConfig != nil {
		hc := dockerRec.HostConfig
		var swapBytes int64
		switch {
		case hc.MemorySwap < 0:
			swapBytes = -1 // Docker -1 = unlimited swap -> fails closed
		case hc.MemorySwap == 0:
			if hc.Memory > 0 {
				// Docker defaults unset MemorySwap to 2x Memory (Memory bytes of swap).
				swapBytes = hc.Memory
			}
		default:
			swapBytes = hc.MemorySwap - hc.Memory
		}

		var cpus float64
		if hc.NanoCPUs > 0 {
			cpus = float64(hc.NanoCPUs) / 1_000_000_000
		} else if hc.CPUQuota > 0 && hc.CPUPeriod > 0 {
			cpus = float64(hc.CPUQuota) / float64(hc.CPUPeriod)
		} else if hc.CPUQuota < 0 {
			cpus = -1
		}

		mounts := make([]MountSpec, len(dockerRec.Mounts))
		tmpfsIdx := make(map[string]int)
		for i, m := range dockerRec.Mounts {
			ms := MountSpec{
				Type:        MountType(strings.ToLower(m.Type)),
				Name:        m.Name,
				Source:      m.Source,
				Destination: m.Destination,
				ReadOnly:    !m.RW,
			}
			if ms.Type == MountTypeTmpfs {
				parseTmpfsOptionString(m.Mode, &ms)
				if ms.Destination != "" {
					tmpfsIdx[path.Clean(ms.Destination)] = i
				}
			}
			mounts[i] = ms
		}

		if len(hc.Tmpfs) > 0 {
			tmpfsDests := make([]string, 0, len(hc.Tmpfs))
			for dst := range hc.Tmpfs {
				tmpfsDests = append(tmpfsDests, dst)
			}
			sort.Strings(tmpfsDests)
			for _, dst := range tmpfsDests {
				opts := hc.Tmpfs[dst]
				key := dst
				if key != "" {
					key = path.Clean(key)
				}
				if idx, ok := tmpfsIdx[key]; ok {
					parseTmpfsOptionString(opts, &mounts[idx])
				} else {
					ms := MountSpec{
						Type:        MountTypeTmpfs,
						Destination: dst,
					}
					parseTmpfsOptionString(opts, &ms)
					tmpfsIdx[key] = len(mounts)
					mounts = append(mounts, ms)
				}
			}
		}

		for _, hm := range hc.Mounts {
			if MountType(strings.ToLower(hm.Type)) != MountTypeTmpfs {
				continue
			}
			key := hm.Target
			if key != "" {
				key = path.Clean(key)
			}
			var target *MountSpec
			if idx, ok := tmpfsIdx[key]; ok {
				target = &mounts[idx]
			} else {
				mounts = append(mounts, MountSpec{
					Type:        MountTypeTmpfs,
					Destination: hm.Target,
					ReadOnly:    hm.ReadOnly,
				})
				tmpfsIdx[key] = len(mounts) - 1
				target = &mounts[len(mounts)-1]
			}
			if hm.TmpfsOptions != nil {
				if hm.TmpfsOptions.SizeBytes != 0 {
					target.SizeBytes = hm.TmpfsOptions.SizeBytes
				}
				for _, optPair := range hm.TmpfsOptions.Options {
					switch len(optPair) {
					case 1:
						parseTmpfsOptionString(optPair[0], target)
					case 2:
						parseTmpfsOptionString(optPair[0]+"="+optPair[1], target)
					}
				}
			}
		}

		img := dockerRec.Config.Image
		if img == "" {
			img = dockerRec.Image
		}

		return ContainerInspect{
			ID:             dockerRec.ID,
			Name:           strings.TrimPrefix(dockerRec.Name, "/"),
			State:          State(strings.ToLower(dockerRec.State.Status)),
			Running:        dockerRec.State.Running,
			Image:          img,
			ImageDigest:    dockerRec.Image,
			CPUs:           cpus,
			NanoCPUs:       hc.NanoCPUs,
			MemoryBytes:    hc.Memory,
			SwapBytes:      swapBytes,
			PidsLimit:      hc.PidsLimit,
			DeviceRequests: hc.DeviceRequests,
			Devices:        hc.Devices,
			Privileged:     hc.Privileged,
			Mounts:         mounts,
		}, nil
	}

	var out ContainerInspect
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return ContainerInspect{}, fmt.Errorf("%w: malformed inspect JSON: %v", ErrInvalidSpec, err)
	}
	return out, nil
}
