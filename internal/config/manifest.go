package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
)

// Contract constants, enums, defaults, and bounds matching contracts/bench-manifest.schema.json.
const (
	SchemaVersion = "anvil-bench-manifest/v1"

	EdgeModeCloudflare = "cloudflare"
	EdgeModeDirectACME = "direct-acme"
	DefaultEdgeMode    = EdgeModeCloudflare

	IdentityModeBundledConnect = "bundled-connect"
	IdentityModeSharedConnect  = "shared-connect"
	DefaultIdentityMode        = IdentityModeBundledConnect

	EgressTransportUnixSocket    = "unix-socket"
	EgressTransportHostBridge    = "host-bridge"
	DefaultEgressTransport       = EgressTransportUnixSocket
	DefaultAllowDirectRegistries = false

	RuntimeAdapterPiRoam = "pi-roam"
	RuntimeAdapterHermes = "hermes"

	SandboxBackendOpenShell   = "openshell"
	SandboxBackendFirecracker = "firecracker"
	SandboxBackendKata        = "kata"

	BackupMethodXFSReflink = "xfs-reflink"
	BackupMethodRestic     = "restic"
	BackupMethodBorg       = "borg"
	DefaultBackupMethod    = BackupMethodRestic

	MinVolumeSizeBytes     int64 = 4294967296
	MinVolumeInodeLimit    int64 = 65536
	MinTmpSizeBytes        int64 = 67108864
	MinHostFreeBytes       int64 = 10737418240
	MinMaxSandboxes        int   = 1
	MaxMaxSandboxes        int   = 128
	MinRuntimePort         int   = 1024
	MaxRuntimePort         int   = 65535
	MinRuntimeCPUs          int   = 1
	MaxRuntimeCPUs          int   = 64
	MaxOpenShellCPUs        int   = 2
	MinRuntimeMemoryBytes   int64 = 1073741824
	MaxOpenShellMemoryBytes int64 = 4294967296 // 4 GiB
	MaxUnixSocketPathBytes  int   = 104
	MinBackupRetentionDays  int   = 1
	MaxBackupRetentionDays  int   = 365
	MinZoneNameLength       int   = 3

	DefaultMaxManifestBytes int64 = 1 << 20 // 1 MiB
	maxJSONNestingDepth           = 32
	unixSocketURLPrefix           = "unix://"
)

// Schema regex patterns kept exported for contract parity tests.
const (
	PatternHTTPSOrigin        = `^https://[a-z0-9.-]+$`
	PatternCloudflareAccount  = `^[0-9a-f]{32}$`
	PatternCloudflareTunnelID = `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
	PatternTokenCredential    = `^[a-zA-Z0-9._-]{1,64}$`
	PatternHumanPrincipal     = `^human:[0-9a-f]{64}$`
	PatternRouterURL          = `^https?://(\[[0-9a-f:]+\]|[a-z0-9.-]+)(:[0-9]{1,5})?(/.*)?$`
)

var (
	reHTTPSOrigin        = regexp.MustCompile(PatternHTTPSOrigin)
	reCloudflareAccount  = regexp.MustCompile(PatternCloudflareAccount)
	reCloudflareTunnelID = regexp.MustCompile(PatternCloudflareTunnelID)
	reTokenCredential    = regexp.MustCompile(PatternTokenCredential)
	reHumanPrincipal     = regexp.MustCompile(PatternHumanPrincipal)
	reRouterURL          = regexp.MustCompile(PatternRouterURL)
	reRawTokenJWT        = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	reRawTokenHex        = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)
	reRawTokenBase64     = regexp.MustCompile(`^[A-Za-z0-9+/_=-]{40,}$`)

	// reservedLoopbackPorts lists control-plane and host-service loopback ports
	// that guest runtime port pools must not collide with.
	reservedLoopbackPorts = map[int]string{
		8461:  "anvil-connect",
		8799:  "operator-bench",
		9091:  "authelia",
		17670: "anvil-service",
		17671: "anvil-service",
		18468: "bench-api",
		18469: "bench-control",
		18470: "bench-proxy",
		18471: "connect-origin-proxy",
		18472: "anvil-rs-web",
		19443: "caddy-edge",
		30345: "anvil-service",
	}
)

// Sentinel errors wrapped by structured ValidationError values where applicable.
var (
	ErrSymlinkPath      = errors.New("manifest path traverses or targets a symlink")
	ErrNotRegularFile   = errors.New("manifest path is not a regular file")
	ErrManifestTooLarge = errors.New("manifest exceeds maximum allowed size")
)

// ValidationIssue describes a single contract violation at a specific manifest field path.
type ValidationIssue struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (v ValidationIssue) Error() string {
	if v.Field == "" {
		return fmt.Sprintf("[%s] %s", v.Code, v.Message)
	}
	return fmt.Sprintf("%s [%s]: %s", v.Field, v.Code, v.Message)
}

// ValidationError aggregates one or more structured manifest contract violations.
type ValidationError struct {
	Issues []ValidationIssue `json:"issues"`
	cause  error
}

func (e *ValidationError) Error() string {
	if e == nil || len(e.Issues) == 0 {
		return "manifest validation failed"
	}
	if len(e.Issues) == 1 {
		return fmt.Sprintf("manifest validation failed: %s", e.Issues[0].Error())
	}
	parts := make([]string, len(e.Issues))
	for i, issue := range e.Issues {
		parts[i] = issue.Error()
	}
	return fmt.Sprintf("manifest validation failed (%d issues): %s", len(e.Issues), strings.Join(parts, "; "))
}

// Unwrap exposes an underlying sentinel or OS error when present.
func (e *ValidationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

func newSingleIssueError(field, code, message string, cause error) *ValidationError {
	return &ValidationError{
		Issues: []ValidationIssue{{
			Field:   field,
			Code:    code,
			Message: message,
		}},
		cause: cause,
	}
}

// Manifest represents the unified Anvil Bench v1 deployment manifest.
type Manifest struct {
	Schema       string          `json:"schema"`
	PublicOrigin string          `json:"public_origin"`
	Edge         EdgeConfig      `json:"edge"`
	Identity     IdentityConfig  `json:"identity"`
	Storage      StorageConfig   `json:"storage"`
	Egress       EgressConfig    `json:"egress"`
	Runtime      RuntimeConfig   `json:"runtime"`
	AIEngines    AIEnginesConfig `json:"ai_engines"`
	Backup       BackupConfig    `json:"backup"`
}

// EdgeConfig configures Caddy ingress and optional Cloudflare Tunnel behavior.
type EdgeConfig struct {
	Mode                          string            `json:"mode"`
	CaddyListen                   string            `json:"caddy_listen"`
	LocalTunnelEnabled            bool              `json:"local_tunnel_enabled"`
	TrustCFConnectingIPOnLoopback bool              `json:"trust_cf_connecting_ip_on_loopback,omitempty"`
	Cloudflare                    *CloudflareConfig `json:"cloudflare,omitempty"`
}

// CloudflareConfig holds non-secret Cloudflare Tunnel identifiers and credential references.
type CloudflareConfig struct {
	AccountID           string `json:"account_id"`
	ZoneName            string `json:"zone_name"`
	TunnelID            string `json:"tunnel_id"`
	CAPoolPath          string `json:"ca_pool_path"`
	TokenCredentialName string `json:"token_credential_name"`
}

// IdentityConfig configures Anvil Connect and authentication origin settings.
type IdentityConfig struct {
	Mode                string `json:"mode"`
	ConnectManifestPath string `json:"connect_manifest_path"`
	AuthOrigin          string `json:"auth_origin"`
	AdminHostPrincipal  string `json:"admin_host_principal,omitempty"`
}

// StorageConfig defines host disk ceilings and per-tenant volume quotas.
type StorageConfig struct {
	DataRoot         string `json:"data_root"`
	VolumeSizeBytes  int64  `json:"volume_size_bytes"`
	VolumeInodeLimit int64  `json:"volume_inode_limit"`
	TmpSizeBytes     int64  `json:"tmp_size_bytes"`
	MinHostFreeBytes int64  `json:"min_host_free_bytes"`
	MaxSandboxes     int    `json:"max_sandboxes"`
}

// EgressConfig configures the SSRF-hardened outbound egress proxy boundary.
type EgressConfig struct {
	Transport             string `json:"transport"`
	BindAddr              string `json:"bind_addr"`
	AllowedPorts          []int  `json:"allowed_ports"`
	AllowDirectRegistries bool   `json:"allow_direct_registries"`
}

// RuntimeConfig defines the runtime adapter, sandbox backend, and per-bench resources.
type RuntimeConfig struct {
	Adapter           string `json:"adapter"`
	SandboxBackend    string `json:"sandbox_backend"`
	PortMin           int    `json:"port_min"`
	PortMax           int    `json:"port_max"`
	CPUs              int    `json:"cpus"`
	MemoryBytes       int64  `json:"memory_bytes"`
	AnvilStateEnabled bool   `json:"anvil_state_enabled,omitempty"`
	SwarmEnabled      bool   `json:"swarm_enabled,omitempty"`
}

// AIEnginesConfig defines upstream model router and memory enrollment settings.
type AIEnginesConfig struct {
	RouterURL        string `json:"router_url"`
	DefaultModel     string `json:"default_model"`
	AutoEnrollMemory bool   `json:"auto_enroll_memory"`
}

// BackupConfig defines crash-consistent backup scheduling and retention policy.
type BackupConfig struct {
	Enabled       bool   `json:"enabled"`
	Method        string `json:"method"`
	Schedule      string `json:"schedule"`
	RetentionDays int    `json:"retention_days"`
	TargetDir     string `json:"target_dir"`
	PasswordFile  string `json:"password_file,omitempty"`
}

// LoadManifest reads, parses, and validates a manifest file strictly against
// contracts/bench-manifest.schema.json.
//
// Security: every ancestor directory component from root ("/") is traversed
// using descriptor-relative openat(2) with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC,
// and the final manifest component is opened relative to the verified parent
// descriptor with O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK before verifying
// f.Stat().Mode().IsRegular(). Any symlink along the path, any non-regular
// file (directory, FIFO, socket, device), or any manifest exceeding
// DefaultMaxManifestBytes fails closed with a structured *ValidationError.
func LoadManifest(path string) (*Manifest, error) {
	data, err := readRegularNoSymlinkFile(path, DefaultMaxManifestBytes)
	if err != nil {
		return nil, err
	}
	return ParseManifest(data)
}

func readRegularNoSymlinkFile(path string, maxBytes int64) ([]byte, error) {
	f, err := openRegularNoSymlinkFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fstatInfo, err := f.Stat()
	if err != nil {
		return nil, newSingleIssueError("path", "read_error", fmt.Sprintf("failed to stat opened manifest %q: %v", path, err), err)
	}
	if !fstatInfo.Mode().IsRegular() {
		return nil, newSingleIssueError("path", "not_regular_file", fmt.Sprintf("manifest path %q is not a regular file", path), ErrNotRegularFile)
	}
	if fstatInfo.Size() > maxBytes {
		return nil, newSingleIssueError("path", "too_large", fmt.Sprintf("manifest size %d exceeds maximum %d bytes", fstatInfo.Size(), maxBytes), ErrManifestTooLarge)
	}

	limited := io.LimitReader(f, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, newSingleIssueError("path", "read_error", fmt.Sprintf("failed to read manifest %q: %v", path, err), err)
	}
	if int64(len(data)) > maxBytes {
		return nil, newSingleIssueError("path", "too_large", fmt.Sprintf("manifest exceeds maximum size of %d bytes", maxBytes), ErrManifestTooLarge)
	}
	return data, nil
}

// openRegularNoSymlinkFile opens path without following symlinks at any
// ancestor or target component by traversing from "/" with descriptor-relative
// openat(2) calls (O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC for ancestors and
// O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK for the target).
func openRegularNoSymlinkFile(path string) (*os.File, error) {
	if strings.TrimSpace(path) == "" {
		return nil, newSingleIssueError("path", "required", "manifest path must not be empty", nil)
	}
	if strings.IndexByte(path, 0) >= 0 {
		return nil, newSingleIssueError("path", "invalid_path", "manifest path must not contain NUL bytes", nil)
	}
	if strings.HasSuffix(path, string(os.PathSeparator)) {
		return nil, newSingleIssueError("path", "not_regular_file", fmt.Sprintf("manifest path %q ends with path separator", path), ErrNotRegularFile)
	}

	var segments []string
	if filepath.IsAbs(path) {
		segments = splitPathSegments(path)
	} else {
		// Use syscall.Getwd() (raw getcwd(2)) rather than os.Getwd() so a
		// symlinked or spoofed $PWD environment variable can never redirect
		// or break ancestor symlink verification.
		wd, err := syscall.Getwd()
		if err != nil {
			return nil, newSingleIssueError("path", "read_error", fmt.Sprintf("failed to resolve working directory: %v", err), err)
		}
		if !filepath.IsAbs(wd) {
			return nil, newSingleIssueError("path", "read_error", fmt.Sprintf("kernel working directory %q is not absolute", wd), nil)
		}
		segments = append(splitPathSegments(wd), splitPathSegments(path)...)
	}
	if len(segments) == 0 {
		return nil, newSingleIssueError("path", "not_regular_file", fmt.Sprintf("manifest path %q is not a regular file", path), ErrNotRegularFile)
	}

	dirFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dirFD, err := openNoEINTR(string(os.PathSeparator), dirFlags, 0)
	if err != nil {
		return nil, newSingleIssueError("path", "read_error", fmt.Sprintf("failed to open root directory: %v", err), err)
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()

	curPath := string(os.PathSeparator)
	for _, seg := range segments[:len(segments)-1] {
		curPath = filepath.Join(curPath, seg)
		nextFD, err := openatNoEINTR(dirFD, seg, dirFlags, 0)
		if err != nil {
			// On Linux, openat(O_DIRECTORY|O_NOFOLLOW) returns ENOTDIR (not ELOOP)
			// when the component is a symlink. Probe via descriptor-relative O_NOFOLLOW
			// on the already-rejected error path to distinguish symlinks from non-directories.
			if errors.Is(err, syscall.ENOTDIR) {
				probeFD, probeErr := openatNoEINTR(dirFD, seg, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
				if probeErr == nil {
					_ = syscall.Close(probeFD)
				} else if errors.Is(probeErr, syscall.ELOOP) {
					return nil, newSingleIssueError("path", "symlink_path", fmt.Sprintf("path component %q is a symlink", curPath), ErrSymlinkPath)
				}
			}
			return nil, classifyOpenError(curPath, err, false)
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}

	lastSeg := segments[len(segments)-1]
	curPath = filepath.Join(curPath, lastSeg)
	fileFlags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK | syscall.O_NOCTTY
	fileFD, err := openatNoEINTR(dirFD, lastSeg, fileFlags, 0)
	if err != nil {
		return nil, classifyOpenError(curPath, err, true)
	}
	_ = syscall.Close(dirFD)
	dirFD = -1
	f := os.NewFile(uintptr(fileFD), curPath)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, newSingleIssueError("path", "read_error", fmt.Sprintf("failed to stat opened manifest %q: %v", curPath, err), err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, newSingleIssueError("path", "not_regular_file", fmt.Sprintf("manifest path %q is not a regular file", curPath), ErrNotRegularFile)
	}
	return f, nil
}

func openNoEINTR(path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Open(path, flags, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fd, err
	}
}

func openatNoEINTR(dirFD int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Openat(dirFD, name, flags, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fd, err
	}
}

func classifyOpenError(displayPath string, err error, isFinal bool) *ValidationError {
	switch {
	case errors.Is(err, syscall.ELOOP):
		return newSingleIssueError("path", "symlink_path", fmt.Sprintf("path component %q is a symlink", displayPath), ErrSymlinkPath)
	case errors.Is(err, syscall.ENOTDIR):
		return newSingleIssueError("path", "not_regular_file", fmt.Sprintf("ancestor %q is not a directory", displayPath), ErrNotRegularFile)
	case isFinal && errors.Is(err, syscall.ENXIO):
		return newSingleIssueError("path", "not_regular_file", fmt.Sprintf("manifest path %q is not a regular file", displayPath), ErrNotRegularFile)
	default:
		pathErr := &os.PathError{Op: "openat", Path: displayPath, Err: err}
		return newSingleIssueError("path", "read_error", fmt.Sprintf("failed to open manifest component %q: %v", displayPath, err), pathErr)
	}
}

func splitPathSegments(p string) []string {
	raw := strings.Split(p, string(os.PathSeparator))
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

// ParseManifest strictly parses JSON bytes into a Manifest, applying schema
// defaults where allowed and validating all schema and security invariants.
func ParseManifest(data []byte) (*Manifest, error) {
	if int64(len(data)) > DefaultMaxManifestBytes {
		return nil, newSingleIssueError("path", "too_large", fmt.Sprintf("manifest size %d exceeds maximum %d bytes", len(data), DefaultMaxManifestBytes), ErrManifestTooLarge)
	}

	root, err := parseStrictJSON(data)
	if err != nil {
		return nil, err
	}
	if root.kind != jsonKindObject {
		return nil, newSingleIssueError("", "invalid_type", "manifest root must be a JSON object", nil)
	}

	m := &Manifest{}
	var issues []ValidationIssue

	rejectUnknownKeys("", root, map[string]struct{}{
		"schema":        {},
		"public_origin": {},
		"edge":          {},
		"identity":      {},
		"storage":       {},
		"egress":        {},
		"runtime":       {},
		"ai_engines":    {},
		"backup":        {},
	}, &issues)

	if s, ok := decodeRequiredString("", root, "schema", &issues); ok {
		m.Schema = s
		validateSchemaVersion(m.Schema, &issues)
	}
	if s, ok := decodeRequiredString("", root, "public_origin", &issues); ok {
		m.PublicOrigin = s
		validateHTTPSOrigin("public_origin", m.PublicOrigin, &issues)
	}
	if obj, ok := decodeRequiredObject("", root, "edge", &issues); ok {
		decodeEdge(obj, &m.Edge, &issues)
	}
	if obj, ok := decodeRequiredObject("", root, "identity", &issues); ok {
		decodeIdentity(obj, &m.Identity, &issues)
	}
	if obj, ok := decodeRequiredObject("", root, "storage", &issues); ok {
		decodeStorage(obj, &m.Storage, &issues)
	}
	if obj, ok := decodeRequiredObject("", root, "egress", &issues); ok {
		decodeEgress(obj, &m.Egress, &issues)
	}
	if obj, ok := decodeRequiredObject("", root, "runtime", &issues); ok {
		decodeRuntime(obj, &m.Runtime, &issues)
	}
	if obj, ok := decodeRequiredObject("", root, "ai_engines", &issues); ok {
		decodeAIEngines(obj, &m.AIEngines, &issues)
	}
	if obj, ok := decodeRequiredObject("", root, "backup", &issues); ok {
		decodeBackup(obj, &m.Backup, &issues)
	}

	validateCrossSection(m, &issues)

	if len(issues) > 0 {
		return nil, &ValidationError{Issues: issues}
	}
	return m, nil
}

// Validate validates an in-memory Manifest against all schema and security
// invariants without mutating the receiver.
func (m *Manifest) Validate() error {
	if m == nil {
		return newSingleIssueError("", "required", "manifest must not be nil", nil)
	}
	var issues []ValidationIssue

	validateSchemaVersion(m.Schema, &issues)
	validateHTTPSOrigin("public_origin", m.PublicOrigin, &issues)
	validateEdge(&m.Edge, &issues)
	validateIdentity(&m.Identity, &issues)
	validateStorage(&m.Storage, &issues)
	validateEgress(&m.Egress, &issues)
	validateRuntime(&m.Runtime, &issues)
	validateAIEngines(&m.AIEngines, &issues)
	validateBackup(&m.Backup, &issues)
	validateCrossSection(m, &issues)

	if len(issues) > 0 {
		return &ValidationError{Issues: issues}
	}
	return nil
}

// --- Section decoders (enforce strict presence, types, unknown keys, and defaults) ---

func decodeEdge(obj *jsonValue, dst *EdgeConfig, issues *[]ValidationIssue) {
	rejectUnknownKeys("edge", obj, map[string]struct{}{
		"mode":                               {},
		"caddy_listen":                       {},
		"local_tunnel_enabled":               {},
		"trust_cf_connecting_ip_on_loopback": {},
		"cloudflare":                         {},
	}, issues)

	modeOK := false
	if val, present := obj.fields["mode"]; !present {
		dst.Mode = DefaultEdgeMode
		modeOK = true
	} else if s, ok := expectString("edge.mode", val, issues); ok {
		dst.Mode = s
		modeOK = validateEdgeMode("edge.mode", dst.Mode, issues)
	}

	if s, ok := decodeRequiredString("edge", obj, "caddy_listen", issues); ok {
		dst.CaddyListen = s
		validateCaddyListen("edge.caddy_listen", dst.Mode, modeOK, dst.CaddyListen, issues)
	}
	if b, ok := decodeRequiredBool("edge", obj, "local_tunnel_enabled", issues); ok {
		dst.LocalTunnelEnabled = b
	}
	if b, present, ok := decodeOptionalBool("edge", obj, "trust_cf_connecting_ip_on_loopback", issues); present && ok {
		dst.TrustCFConnectingIPOnLoopback = b
	}

	cfPresent := false
	if val, present := obj.fields["cloudflare"]; present {
		cfPresent = true
		if val.kind != jsonKindObject {
			*issues = append(*issues, ValidationIssue{
				Field:   "edge.cloudflare",
				Code:    "invalid_type",
				Message: "must be a JSON object",
			})
		} else {
			cf := &CloudflareConfig{}
			decodeCloudflare(val, cf, issues)
			dst.Cloudflare = cf
		}
	}

	if modeOK {
		if dst.Mode == EdgeModeCloudflare && !cfPresent {
			*issues = append(*issues, ValidationIssue{
				Field:   "edge.cloudflare",
				Code:    "required",
				Message: `edge.cloudflare is required when edge.mode is "cloudflare"`,
			})
		}
		if dst.Mode == EdgeModeDirectACME && dst.TrustCFConnectingIPOnLoopback {
			*issues = append(*issues, ValidationIssue{
				Field:   "edge.trust_cf_connecting_ip_on_loopback",
				Code:    "insecure_combination",
				Message: `edge.trust_cf_connecting_ip_on_loopback must not be true when edge.mode is "direct-acme"`,
			})
		}
	}
}

func decodeCloudflare(obj *jsonValue, dst *CloudflareConfig, issues *[]ValidationIssue) {
	const prefix = "edge.cloudflare"
	rejectUnknownKeys(prefix, obj, map[string]struct{}{
		"account_id":            {},
		"zone_name":             {},
		"tunnel_id":             {},
		"ca_pool_path":          {},
		"token_credential_name": {},
	}, issues)

	if s, ok := decodeRequiredString(prefix, obj, "account_id", issues); ok {
		dst.AccountID = s
		validateRegex(prefix+".account_id", dst.AccountID, reCloudflareAccount, "32 lowercase hexadecimal characters", issues)
	}
	if s, ok := decodeRequiredString(prefix, obj, "zone_name", issues); ok {
		dst.ZoneName = s
		validateMinTrimmedLength(prefix+".zone_name", dst.ZoneName, MinZoneNameLength, issues)
	}
	if s, ok := decodeRequiredString(prefix, obj, "tunnel_id", issues); ok {
		dst.TunnelID = s
		validateRegex(prefix+".tunnel_id", dst.TunnelID, reCloudflareTunnelID, "canonical lowercase UUID (8-4-4-4-12 hex)", issues)
	}
	if s, ok := decodeRequiredString(prefix, obj, "ca_pool_path", issues); ok {
		dst.CAPoolPath = s
		validateCleanAbsolutePath(prefix+".ca_pool_path", dst.CAPoolPath, issues)
	}
	if s, ok := decodeRequiredString(prefix, obj, "token_credential_name", issues); ok {
		dst.TokenCredentialName = s
		validateTokenCredentialName(prefix+".token_credential_name", dst.TokenCredentialName, issues)
	}
}

func decodeIdentity(obj *jsonValue, dst *IdentityConfig, issues *[]ValidationIssue) {
	const prefix = "identity"
	rejectUnknownKeys(prefix, obj, map[string]struct{}{
		"mode":                  {},
		"connect_manifest_path": {},
		"auth_origin":           {},
		"admin_host_principal":  {},
	}, issues)

	if val, present := obj.fields["mode"]; !present {
		dst.Mode = DefaultIdentityMode
	} else if s, ok := expectString(prefix+".mode", val, issues); ok {
		dst.Mode = s
		validateIdentityMode(prefix+".mode", dst.Mode, issues)
	}

	if s, ok := decodeRequiredString(prefix, obj, "connect_manifest_path", issues); ok {
		dst.ConnectManifestPath = s
		validateCleanAbsolutePath(prefix+".connect_manifest_path", dst.ConnectManifestPath, issues)
	}
	if s, ok := decodeRequiredString(prefix, obj, "auth_origin", issues); ok {
		dst.AuthOrigin = s
		validateHTTPSOrigin(prefix+".auth_origin", dst.AuthOrigin, issues)
	}
	if s, present, ok := decodeOptionalString(prefix, obj, "admin_host_principal", issues); present && ok {
		dst.AdminHostPrincipal = s
		validateRegex(prefix+".admin_host_principal", dst.AdminHostPrincipal, reHumanPrincipal, "human:<64-lowercase-hex>", issues)
	}
}

func decodeStorage(obj *jsonValue, dst *StorageConfig, issues *[]ValidationIssue) {
	const prefix = "storage"
	rejectUnknownKeys(prefix, obj, map[string]struct{}{
		"data_root":           {},
		"volume_size_bytes":   {},
		"volume_inode_limit":  {},
		"tmp_size_bytes":      {},
		"min_host_free_bytes": {},
		"max_sandboxes":       {},
	}, issues)

	if s, ok := decodeRequiredString(prefix, obj, "data_root", issues); ok {
		dst.DataRoot = s
		validateCleanAbsolutePath(prefix+".data_root", dst.DataRoot, issues)
	}
	if n, ok := decodeRequiredInt64(prefix, obj, "volume_size_bytes", issues); ok {
		dst.VolumeSizeBytes = n
		validateInt64Min(prefix+".volume_size_bytes", dst.VolumeSizeBytes, MinVolumeSizeBytes, issues)
	}
	if n, ok := decodeRequiredInt64(prefix, obj, "volume_inode_limit", issues); ok {
		dst.VolumeInodeLimit = n
		validateInt64Min(prefix+".volume_inode_limit", dst.VolumeInodeLimit, MinVolumeInodeLimit, issues)
	}
	if n, ok := decodeRequiredInt64(prefix, obj, "tmp_size_bytes", issues); ok {
		dst.TmpSizeBytes = n
		validateInt64Min(prefix+".tmp_size_bytes", dst.TmpSizeBytes, MinTmpSizeBytes, issues)
	}
	if n, ok := decodeRequiredInt64(prefix, obj, "min_host_free_bytes", issues); ok {
		dst.MinHostFreeBytes = n
		validateInt64Min(prefix+".min_host_free_bytes", dst.MinHostFreeBytes, MinHostFreeBytes, issues)
	}
	if n, ok := decodeRequiredInt64(prefix, obj, "max_sandboxes", issues); ok {
		if validateIntRange(prefix+".max_sandboxes", n, MinMaxSandboxes, MaxMaxSandboxes, issues) {
			dst.MaxSandboxes = int(n)
		}
	}
}

func decodeEgress(obj *jsonValue, dst *EgressConfig, issues *[]ValidationIssue) {
	const prefix = "egress"
	rejectUnknownKeys(prefix, obj, map[string]struct{}{
		"transport":               {},
		"bind_addr":               {},
		"allowed_ports":           {},
		"allow_direct_registries": {},
	}, issues)

	transportOK := false
	if val, present := obj.fields["transport"]; !present {
		dst.Transport = DefaultEgressTransport
		transportOK = true
	} else if s, ok := expectString(prefix+".transport", val, issues); ok {
		dst.Transport = s
		transportOK = validateEgressTransport(prefix+".transport", dst.Transport, issues)
	}

	if s, ok := decodeRequiredString(prefix, obj, "bind_addr", issues); ok {
		dst.BindAddr = s
		validateBindAddr(prefix+".bind_addr", dst.Transport, transportOK, dst.BindAddr, issues)
	}

	if val, present := obj.fields["allowed_ports"]; !present {
		*issues = append(*issues, ValidationIssue{
			Field:   prefix + ".allowed_ports",
			Code:    "required",
			Message: "field is required",
		})
	} else if val.kind != jsonKindArray {
		*issues = append(*issues, ValidationIssue{
			Field:   prefix + ".allowed_ports",
			Code:    "invalid_type",
			Message: "must be an array of integers",
		})
	} else if len(val.elems) == 0 {
		*issues = append(*issues, ValidationIssue{
			Field:   prefix + ".allowed_ports",
			Code:    "invalid_length",
			Message: "must contain at least 1 port",
		})
	} else {
		ports := make([]int, 0, len(val.elems))
		seen := make(map[int]struct{}, len(val.elems))
		for i, elem := range val.elems {
			elemField := fmt.Sprintf("%s.allowed_ports[%d]", prefix, i)
			n, ok := expectInt64(elemField, elem, issues)
			if !ok {
				continue
			}
			if n != 80 && n != 443 {
				*issues = append(*issues, ValidationIssue{
					Field:   elemField,
					Code:    "invalid_enum",
					Message: fmt.Sprintf("invalid port %d: must be 80 or 443", n),
				})
				continue
			}
			p := int(n)
			if _, dup := seen[p]; dup {
				*issues = append(*issues, ValidationIssue{
					Field:   elemField,
					Code:    "duplicate_item",
					Message: fmt.Sprintf("duplicate allowed port %d", p),
				})
				continue
			}
			seen[p] = struct{}{}
			ports = append(ports, p)
		}
		dst.AllowedPorts = ports
	}

	if val, present := obj.fields["allow_direct_registries"]; !present {
		dst.AllowDirectRegistries = DefaultAllowDirectRegistries
	} else if b, ok := expectBool(prefix+".allow_direct_registries", val, issues); ok {
		dst.AllowDirectRegistries = b
	}
}

func decodeRuntime(obj *jsonValue, dst *RuntimeConfig, issues *[]ValidationIssue) {
	const prefix = "runtime"
	rejectUnknownKeys(prefix, obj, map[string]struct{}{
		"adapter":             {},
		"sandbox_backend":     {},
		"port_min":            {},
		"port_max":            {},
		"cpus":                {},
		"memory_bytes":        {},
		"anvil_state_enabled": {},
		"swarm_enabled":       {},
	}, issues)

	if s, ok := decodeRequiredString(prefix, obj, "adapter", issues); ok {
		dst.Adapter = s
		validateRuntimeAdapter(prefix+".adapter", dst.Adapter, issues)
	}
	if s, ok := decodeRequiredString(prefix, obj, "sandbox_backend", issues); ok {
		dst.SandboxBackend = s
		validateSandboxBackend(prefix+".sandbox_backend", dst.SandboxBackend, issues)
	}

	var portMinValid, portMaxValid bool
	if n, ok := decodeRequiredInt64(prefix, obj, "port_min", issues); ok {
		if validateIntRange(prefix+".port_min", n, MinRuntimePort, MaxRuntimePort, issues) {
			dst.PortMin = int(n)
			portMinValid = true
		}
	}
	if n, ok := decodeRequiredInt64(prefix, obj, "port_max", issues); ok {
		if validateIntRange(prefix+".port_max", n, MinRuntimePort, MaxRuntimePort, issues) {
			dst.PortMax = int(n)
			portMaxValid = true
		}
	}
	if portMinValid && portMaxValid && dst.PortMin > dst.PortMax {
		*issues = append(*issues, ValidationIssue{
			Field:   prefix + ".port_max",
			Code:    "invalid_range",
			Message: fmt.Sprintf("must be greater than or equal to runtime.port_min (%d)", dst.PortMin),
		})
	}

	cpusValid := false
	if n, ok := decodeRequiredInt64(prefix, obj, "cpus", issues); ok {
		if validateIntRange(prefix+".cpus", n, MinRuntimeCPUs, MaxRuntimeCPUs, issues) {
			dst.CPUs = int(n)
			cpusValid = true
		}
	}
	memValid := false
	if n, ok := decodeRequiredInt64(prefix, obj, "memory_bytes", issues); ok {
		dst.MemoryBytes = n
		memValid = validateInt64Min(prefix+".memory_bytes", dst.MemoryBytes, MinRuntimeMemoryBytes, issues)
	}
	if dst.SandboxBackend == SandboxBackendOpenShell {
		validateOpenShellCeilings(prefix, dst.CPUs, cpusValid, dst.MemoryBytes, memValid, issues)
	}
	if b, present, ok := decodeOptionalBool(prefix, obj, "anvil_state_enabled", issues); present && ok {
		dst.AnvilStateEnabled = b
	}
	if b, present, ok := decodeOptionalBool(prefix, obj, "swarm_enabled", issues); present && ok {
		dst.SwarmEnabled = b
	}
}

func decodeAIEngines(obj *jsonValue, dst *AIEnginesConfig, issues *[]ValidationIssue) {
	const prefix = "ai_engines"
	rejectUnknownKeys(prefix, obj, map[string]struct{}{
		"router_url":         {},
		"default_model":      {},
		"auto_enroll_memory": {},
	}, issues)

	if s, ok := decodeRequiredString(prefix, obj, "router_url", issues); ok {
		dst.RouterURL = s
		validateRouterURL(prefix+".router_url", dst.RouterURL, issues)
	}
	if s, ok := decodeRequiredString(prefix, obj, "default_model", issues); ok {
		dst.DefaultModel = s
		validateNonEmptyString(prefix+".default_model", dst.DefaultModel, issues)
	}
	if b, ok := decodeRequiredBool(prefix, obj, "auto_enroll_memory", issues); ok {
		dst.AutoEnrollMemory = b
	}
}

func decodeBackup(obj *jsonValue, dst *BackupConfig, issues *[]ValidationIssue) {
	const prefix = "backup"
	rejectUnknownKeys(prefix, obj, map[string]struct{}{
		"enabled":        {},
		"method":         {},
		"schedule":       {},
		"retention_days": {},
		"target_dir":     {},
		"password_file":  {},
	}, issues)

	if b, ok := decodeRequiredBool(prefix, obj, "enabled", issues); ok {
		dst.Enabled = b
	}
	if val, present := obj.fields["method"]; !present {
		dst.Method = DefaultBackupMethod
	} else if s, ok := expectString(prefix+".method", val, issues); ok {
		dst.Method = s
		validateBackupMethod(prefix+".method", dst.Method, issues)
	}
	if s, ok := decodeRequiredString(prefix, obj, "schedule", issues); ok {
		dst.Schedule = s
		validateNonEmptyString(prefix+".schedule", dst.Schedule, issues)
	}
	if n, ok := decodeRequiredInt64(prefix, obj, "retention_days", issues); ok {
		if validateIntRange(prefix+".retention_days", n, MinBackupRetentionDays, MaxBackupRetentionDays, issues) {
			dst.RetentionDays = int(n)
		}
	}
	if s, ok := decodeRequiredString(prefix, obj, "target_dir", issues); ok {
		dst.TargetDir = s
		validateCleanAbsolutePath(prefix+".target_dir", dst.TargetDir, issues)
	}
	if s, present, ok := decodeOptionalString(prefix, obj, "password_file", issues); present && ok {
		dst.PasswordFile = s
		validateCleanAbsolutePath(prefix+".password_file", dst.PasswordFile, issues)
	}
}

// --- Struct-level validators used by Manifest.Validate() ---

func validateEdge(e *EdgeConfig, issues *[]ValidationIssue) {
	modeOK := validateEdgeMode("edge.mode", e.Mode, issues)
	validateCaddyListen("edge.caddy_listen", e.Mode, modeOK, e.CaddyListen, issues)

	if e.Cloudflare != nil {
		validateCloudflare(e.Cloudflare, issues)
	}
	if modeOK {
		if e.Mode == EdgeModeCloudflare && e.Cloudflare == nil {
			*issues = append(*issues, ValidationIssue{
				Field:   "edge.cloudflare",
				Code:    "required",
				Message: `edge.cloudflare is required when edge.mode is "cloudflare"`,
			})
		}
		if e.Mode == EdgeModeDirectACME && e.TrustCFConnectingIPOnLoopback {
			*issues = append(*issues, ValidationIssue{
				Field:   "edge.trust_cf_connecting_ip_on_loopback",
				Code:    "insecure_combination",
				Message: `edge.trust_cf_connecting_ip_on_loopback must not be true when edge.mode is "direct-acme"`,
			})
		}
	}
}

func validateCloudflare(cf *CloudflareConfig, issues *[]ValidationIssue) {
	const prefix = "edge.cloudflare"
	validateRegex(prefix+".account_id", cf.AccountID, reCloudflareAccount, "32 lowercase hexadecimal characters", issues)
	validateMinTrimmedLength(prefix+".zone_name", cf.ZoneName, MinZoneNameLength, issues)
	validateRegex(prefix+".tunnel_id", cf.TunnelID, reCloudflareTunnelID, "canonical lowercase UUID (8-4-4-4-12 hex)", issues)
	validateCleanAbsolutePath(prefix+".ca_pool_path", cf.CAPoolPath, issues)
	validateTokenCredentialName(prefix+".token_credential_name", cf.TokenCredentialName, issues)
}

func validateIdentity(id *IdentityConfig, issues *[]ValidationIssue) {
	const prefix = "identity"
	validateIdentityMode(prefix+".mode", id.Mode, issues)
	validateCleanAbsolutePath(prefix+".connect_manifest_path", id.ConnectManifestPath, issues)
	validateHTTPSOrigin(prefix+".auth_origin", id.AuthOrigin, issues)
	if id.AdminHostPrincipal != "" {
		validateRegex(prefix+".admin_host_principal", id.AdminHostPrincipal, reHumanPrincipal, "human:<64-lowercase-hex>", issues)
	}
}

func validateStorage(s *StorageConfig, issues *[]ValidationIssue) {
	const prefix = "storage"
	validateCleanAbsolutePath(prefix+".data_root", s.DataRoot, issues)
	validateInt64Min(prefix+".volume_size_bytes", s.VolumeSizeBytes, MinVolumeSizeBytes, issues)
	validateInt64Min(prefix+".volume_inode_limit", s.VolumeInodeLimit, MinVolumeInodeLimit, issues)
	validateInt64Min(prefix+".tmp_size_bytes", s.TmpSizeBytes, MinTmpSizeBytes, issues)
	validateInt64Min(prefix+".min_host_free_bytes", s.MinHostFreeBytes, MinHostFreeBytes, issues)
	validateIntRange(prefix+".max_sandboxes", int64(s.MaxSandboxes), MinMaxSandboxes, MaxMaxSandboxes, issues)
}

func validateEgress(e *EgressConfig, issues *[]ValidationIssue) {
	const prefix = "egress"
	transportOK := validateEgressTransport(prefix+".transport", e.Transport, issues)
	validateBindAddr(prefix+".bind_addr", e.Transport, transportOK, e.BindAddr, issues)
	if len(e.AllowedPorts) == 0 {
		*issues = append(*issues, ValidationIssue{
			Field:   prefix + ".allowed_ports",
			Code:    "invalid_length",
			Message: "must contain at least 1 port",
		})
	} else {
		seen := make(map[int]struct{}, len(e.AllowedPorts))
		for i, p := range e.AllowedPorts {
			if p != 80 && p != 443 {
				*issues = append(*issues, ValidationIssue{
					Field:   fmt.Sprintf("%s.allowed_ports[%d]", prefix, i),
					Code:    "invalid_enum",
					Message: fmt.Sprintf("invalid port %d: must be 80 or 443", p),
				})
				continue
			}
			if _, dup := seen[p]; dup {
				*issues = append(*issues, ValidationIssue{
					Field:   fmt.Sprintf("%s.allowed_ports[%d]", prefix, i),
					Code:    "duplicate_item",
					Message: fmt.Sprintf("duplicate allowed port %d", p),
				})
				continue
			}
			seen[p] = struct{}{}
		}
	}
}

func validateRuntime(r *RuntimeConfig, issues *[]ValidationIssue) {
	const prefix = "runtime"
	validateRuntimeAdapter(prefix+".adapter", r.Adapter, issues)
	validateSandboxBackend(prefix+".sandbox_backend", r.SandboxBackend, issues)
	minOK := validateIntRange(prefix+".port_min", int64(r.PortMin), MinRuntimePort, MaxRuntimePort, issues)
	maxOK := validateIntRange(prefix+".port_max", int64(r.PortMax), MinRuntimePort, MaxRuntimePort, issues)
	if minOK && maxOK && r.PortMin > r.PortMax {
		*issues = append(*issues, ValidationIssue{
			Field:   prefix + ".port_max",
			Code:    "invalid_range",
			Message: fmt.Sprintf("must be greater than or equal to runtime.port_min (%d)", r.PortMin),
		})
	}
	cpusValid := validateIntRange(prefix+".cpus", int64(r.CPUs), MinRuntimeCPUs, MaxRuntimeCPUs, issues)
	memValid := validateInt64Min(prefix+".memory_bytes", r.MemoryBytes, MinRuntimeMemoryBytes, issues)
	if r.SandboxBackend == SandboxBackendOpenShell {
		validateOpenShellCeilings(prefix, r.CPUs, cpusValid, r.MemoryBytes, memValid, issues)
	}
}

func validateAIEngines(ai *AIEnginesConfig, issues *[]ValidationIssue) {
	const prefix = "ai_engines"
	validateRouterURL(prefix+".router_url", ai.RouterURL, issues)
	validateNonEmptyString(prefix+".default_model", ai.DefaultModel, issues)
}

func validateBackup(b *BackupConfig, issues *[]ValidationIssue) {
	const prefix = "backup"
	validateBackupMethod(prefix+".method", b.Method, issues)
	validateNonEmptyString(prefix+".schedule", b.Schedule, issues)
	validateIntRange(prefix+".retention_days", int64(b.RetentionDays), MinBackupRetentionDays, MaxBackupRetentionDays, issues)
	validateCleanAbsolutePath(prefix+".target_dir", b.TargetDir, issues)
	if b.PasswordFile != "" {
		validateCleanAbsolutePath(prefix+".password_file", b.PasswordFile, issues)
	}
}

func validateOpenShellCeilings(prefix string, cpus int, cpusValid bool, memBytes int64, memValid bool, issues *[]ValidationIssue) {
	if cpusValid && cpus > MaxOpenShellCPUs {
		*issues = append(*issues, ValidationIssue{
			Field:   prefix + ".cpus",
			Code:    "out_of_range",
			Message: fmt.Sprintf("openshell backend supports at most %d CPUs (got %d)", MaxOpenShellCPUs, cpus),
		})
	}
	if memValid && memBytes > MaxOpenShellMemoryBytes {
		*issues = append(*issues, ValidationIssue{
			Field:   prefix + ".memory_bytes",
			Code:    "out_of_range",
			Message: fmt.Sprintf("openshell backend supports at most %d bytes (4 GiB) memory (got %d)", MaxOpenShellMemoryBytes, memBytes),
		})
	}
}

// validateCrossSection checks invariants that span multiple manifest sections:
// non-overlapping filesystem paths and runtime port-pool capacity / collisions.
func validateCrossSection(m *Manifest, issues *[]ValidationIssue) {
	validateNonOverlappingPaths(m, issues)
	validatePortPoolCapacityAndCollisions(m, issues)
}

func validateNonOverlappingPaths(m *Manifest, issues *[]ValidationIssue) {
	dataRoot, dataRootOK := cleanAbsolutePathIfValid(m.Storage.DataRoot)
	targetDir, targetDirOK := cleanAbsolutePathIfValid(m.Backup.TargetDir)

	if dataRootOK && targetDirOK && pathsOverlap(dataRoot, targetDir) {
		*issues = append(*issues, ValidationIssue{
			Field:   "backup.target_dir",
			Code:    "overlapping_path",
			Message: fmt.Sprintf("backup.target_dir %q must not overlap storage.data_root %q", targetDir, dataRoot),
		})
	}

	type namedPath struct {
		field string
		path  string
	}
	var filePaths []namedPath
	if p, ok := cleanAbsolutePathIfValid(m.Backup.PasswordFile); ok {
		filePaths = append(filePaths, namedPath{field: "backup.password_file", path: p})
	}
	if p, ok := cleanAbsolutePathIfValid(m.Identity.ConnectManifestPath); ok {
		filePaths = append(filePaths, namedPath{field: "identity.connect_manifest_path", path: p})
	}
	if m.Edge.Cloudflare != nil {
		if p, ok := cleanAbsolutePathIfValid(m.Edge.Cloudflare.CAPoolPath); ok {
			filePaths = append(filePaths, namedPath{field: "edge.cloudflare.ca_pool_path", path: p})
		}
	}
	if m.Egress.Transport == EgressTransportUnixSocket {
		if p, _, ok := normalizeManifestUnixSocketPath(m.Egress.BindAddr); ok {
			filePaths = append(filePaths, namedPath{field: "egress.bind_addr", path: p})
		}
	}

	for _, fp := range filePaths {
		if dataRootOK && pathsOverlap(fp.path, dataRoot) {
			*issues = append(*issues, ValidationIssue{
				Field:   fp.field,
				Code:    "overlapping_path",
				Message: fmt.Sprintf("%s %q must not overlap storage.data_root %q", fp.field, fp.path, dataRoot),
			})
		}
		if targetDirOK && pathsOverlap(fp.path, targetDir) {
			*issues = append(*issues, ValidationIssue{
				Field:   fp.field,
				Code:    "overlapping_path",
				Message: fmt.Sprintf("%s %q must not overlap backup.target_dir %q", fp.field, fp.path, targetDir),
			})
		}
	}

	for i := 0; i < len(filePaths); i++ {
		for j := i + 1; j < len(filePaths); j++ {
			if pathsOverlap(filePaths[i].path, filePaths[j].path) {
				*issues = append(*issues, ValidationIssue{
					Field:   filePaths[j].field,
					Code:    "overlapping_path",
					Message: fmt.Sprintf("%s %q must not overlap %s %q", filePaths[j].field, filePaths[j].path, filePaths[i].field, filePaths[i].path),
				})
			}
		}
	}
}

func validatePortPoolCapacityAndCollisions(m *Manifest, issues *[]ValidationIssue) {
	if m.Runtime.PortMin < MinRuntimePort || m.Runtime.PortMin > MaxRuntimePort ||
		m.Runtime.PortMax < MinRuntimePort || m.Runtime.PortMax > MaxRuntimePort ||
		m.Runtime.PortMin > m.Runtime.PortMax {
		return
	}

	reserved := make(map[int]string, len(reservedLoopbackPorts)+3)
	for port, owner := range reservedLoopbackPorts {
		reserved[port] = owner
	}
	if p, ok := extractLoopbackPortFromHostPort(m.Edge.CaddyListen); ok {
		if _, exists := reserved[p]; !exists {
			reserved[p] = "edge.caddy_listen"
		}
	}
	if m.Egress.Transport == EgressTransportHostBridge {
		if p, ok := extractLoopbackPortFromHostPort(m.Egress.BindAddr); ok {
			if _, exists := reserved[p]; !exists {
				reserved[p] = "egress.bind_addr"
			}
		}
	}
	if p, ok := extractLoopbackPortFromURL(m.AIEngines.RouterURL); ok {
		if _, exists := reserved[p]; !exists {
			reserved[p] = "ai_engines.router_url"
		}
	}

	var colliding []int
	for port := range reserved {
		if port >= m.Runtime.PortMin && port <= m.Runtime.PortMax {
			colliding = append(colliding, port)
		}
	}
	sort.Ints(colliding)
	if len(colliding) > 0 {
		parts := make([]string, len(colliding))
		for i, p := range colliding {
			parts[i] = fmt.Sprintf("%d (%s)", p, reserved[p])
		}
		*issues = append(*issues, ValidationIssue{
			Field:   "runtime.port_max",
			Code:    "port_collision",
			Message: fmt.Sprintf("runtime port range %d..%d collides with reserved loopback port(s): %s", m.Runtime.PortMin, m.Runtime.PortMax, strings.Join(parts, ", ")),
		})
	}

	if m.Storage.MaxSandboxes >= MinMaxSandboxes && m.Storage.MaxSandboxes <= MaxMaxSandboxes {
		usable := (m.Runtime.PortMax - m.Runtime.PortMin + 1) - len(colliding)
		if usable < m.Storage.MaxSandboxes {
			*issues = append(*issues, ValidationIssue{
				Field:   "runtime.port_max",
				Code:    "insufficient_capacity",
				Message: fmt.Sprintf("usable port pool capacity (%d) is smaller than storage.max_sandboxes (%d)", usable, m.Storage.MaxSandboxes),
			})
		}
	}
}

func extractLoopbackPortFromHostPort(raw string) (int, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return 0, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsValid() || !addr.IsLoopback() {
		return 0, false
	}
	return parseStrictPort(portStr)
}

func extractLoopbackPortFromURL(raw string) (int, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Port() == "" {
		return 0, false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !addr.IsValid() || !addr.IsLoopback() {
		return 0, false
	}
	return parseStrictPort(u.Port())
}

// --- Field value validation helpers ---

func validateSchemaVersion(val string, issues *[]ValidationIssue) {
	if val != SchemaVersion {
		*issues = append(*issues, ValidationIssue{
			Field:   "schema",
			Code:    "invalid_const",
			Message: fmt.Sprintf("must equal %q (got %q)", SchemaVersion, val),
		})
	}
}

func validateEdgeMode(field, val string, issues *[]ValidationIssue) bool {
	switch val {
	case EdgeModeCloudflare, EdgeModeDirectACME:
		return true
	default:
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_enum",
			Message: fmt.Sprintf("invalid value %q: must be %q or %q", val, EdgeModeCloudflare, EdgeModeDirectACME),
		})
		return false
	}
}

func validateIdentityMode(field, val string, issues *[]ValidationIssue) {
	switch val {
	case IdentityModeSharedConnect, IdentityModeBundledConnect:
	default:
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_enum",
			Message: fmt.Sprintf("invalid value %q: must be %q or %q", val, IdentityModeSharedConnect, IdentityModeBundledConnect),
		})
	}
}

func validateEgressTransport(field, val string, issues *[]ValidationIssue) bool {
	switch val {
	case EgressTransportHostBridge, EgressTransportUnixSocket:
		return true
	default:
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_enum",
			Message: fmt.Sprintf("invalid value %q: must be %q or %q", val, EgressTransportHostBridge, EgressTransportUnixSocket),
		})
		return false
	}
}

func validateRuntimeAdapter(field, val string, issues *[]ValidationIssue) {
	switch val {
	case RuntimeAdapterPiRoam, RuntimeAdapterHermes:
	default:
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_enum",
			Message: fmt.Sprintf("invalid value %q: must be %q or %q", val, RuntimeAdapterPiRoam, RuntimeAdapterHermes),
		})
	}
}

func validateSandboxBackend(field, val string, issues *[]ValidationIssue) {
	switch val {
	case SandboxBackendOpenShell, SandboxBackendFirecracker, SandboxBackendKata:
	default:
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_enum",
			Message: fmt.Sprintf("invalid value %q: must be %q, %q, or %q", val, SandboxBackendOpenShell, SandboxBackendFirecracker, SandboxBackendKata),
		})
	}
}

func validateBackupMethod(field, val string, issues *[]ValidationIssue) {
	switch val {
	case BackupMethodXFSReflink, BackupMethodRestic, BackupMethodBorg:
	default:
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_enum",
			Message: fmt.Sprintf("invalid value %q: must be %q, %q, or %q", val, BackupMethodXFSReflink, BackupMethodRestic, BackupMethodBorg),
		})
	}
}

func validateHTTPSOrigin(field, raw string, issues *[]ValidationIssue) {
	if u, err := url.Parse(raw); err == nil && isLocalhostHostname(u.Hostname()) {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "forbidden_localhost",
			Message: "localhost URLs are forbidden; use 127.0.0.1 or a non-localhost domain",
		})
		return
	}
	if !reHTTPSOrigin.MatchString(raw) {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_pattern",
			Message: fmt.Sprintf("must match %s", PatternHTTPSOrigin),
		})
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !isValidRouterHost(u.Host, u.Hostname()) || u.Port() != "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_url",
			Message: fmt.Sprintf("invalid HTTPS origin %q", raw),
		})
	}
}

func validateRouterURL(field, raw string, issues *[]ValidationIssue) {
	if u, err := url.Parse(raw); err == nil && isLocalhostHostname(u.Hostname()) {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "forbidden_localhost",
			Message: "localhost URLs are forbidden; use 127.0.0.1, [::1], or a non-localhost host",
		})
		return
	}
	if !reRouterURL.MatchString(raw) {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_pattern",
			Message: fmt.Sprintf("must match %s", PatternRouterURL),
		})
		return
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || !isValidRouterHost(u.Host, u.Hostname()) || strings.HasSuffix(u.Host, ":") {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_url",
			Message: fmt.Sprintf("invalid router URL %q", raw),
		})
		return
	}
	if portStr := u.Port(); portStr != "" {
		if _, ok := parseStrictPort(portStr); !ok {
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_url",
				Message: fmt.Sprintf("invalid port %q in router URL", portStr),
			})
		}
	}
}

func validateCaddyListen(field, mode string, modeOK bool, raw string, issues *[]ValidationIssue) {
	if !validateNonEmptyString(field, raw, issues) {
		return
	}
	if containsLocalhostHost(raw) {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "forbidden_localhost",
			Message: "localhost addresses are forbidden; use 127.0.0.1",
		})
		return
	}
	if strings.TrimSpace(raw) != raw {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_listen",
			Message: "must not have surrounding whitespace",
		})
		return
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_listen",
			Message: fmt.Sprintf("must be host:port or :port (got %q)", raw),
		})
		return
	}
	port, ok := parseStrictPort(portStr)
	if !ok {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_listen",
			Message: fmt.Sprintf("invalid listen port %q", portStr),
		})
		return
	}
	if !modeOK {
		return
	}
	switch mode {
	case EdgeModeCloudflare:
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.IsValid() || addr.Zone() != "" || !addr.IsLoopback() {
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_listen",
				Message: fmt.Sprintf(`cloudflare mode caddy_listen %q must bind a loopback IP literal (e.g. "127.0.0.1:19443")`, raw),
			})
		}
	case EdgeModeDirectACME:
		if port != 443 {
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_listen",
				Message: fmt.Sprintf(`direct-acme mode caddy_listen %q must use port 443 (e.g. ":443")`, raw),
			})
			return
		}
		if host != "" {
			addr, err := netip.ParseAddr(host)
			if err != nil || !addr.IsValid() || addr.Zone() != "" || addr.IsLoopback() {
				*issues = append(*issues, ValidationIssue{
					Field:   field,
					Code:    "invalid_listen",
					Message: fmt.Sprintf(`direct-acme mode caddy_listen host %q must be empty (":443") or a non-loopback IP literal`, host),
				})
			}
		}
	}
}

func validateBindAddr(field, transport string, transportOK bool, raw string, issues *[]ValidationIssue) {
	if !validateNonEmptyString(field, raw, issues) {
		return
	}
	trimmed := strings.TrimSpace(raw)
	isUnixCandidate := strings.HasPrefix(trimmed, "/") ||
		(len(trimmed) >= len(unixSocketURLPrefix) && strings.EqualFold(trimmed[:len(unixSocketURLPrefix)], unixSocketURLPrefix))
	if !isUnixCandidate && containsLocalhostHost(trimmed) {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "forbidden_localhost",
			Message: "localhost addresses are forbidden; use 127.0.0.1 or a Unix socket path",
		})
		return
	}
	if !transportOK {
		return
	}
	switch transport {
	case EgressTransportUnixSocket:
		if _, msg, ok := normalizeManifestUnixSocketPath(raw); !ok {
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_bind_addr",
				Message: msg,
			})
		}
	case EgressTransportHostBridge:
		if trimmed != raw {
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_bind_addr",
				Message: "host-bridge bind address must not have surrounding whitespace",
			})
			return
		}
		host, portStr, err := net.SplitHostPort(raw)
		if err != nil {
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_bind_addr",
				Message: fmt.Sprintf("host-bridge bind address %q must be ip:port", raw),
			})
			return
		}
		if isLocalhostHostname(host) {
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "forbidden_localhost",
				Message: "localhost addresses are forbidden; use 127.0.0.1 or a literal IP",
			})
			return
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.IsValid() || addr.Zone() != "" || addr.IsUnspecified() {
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_bind_addr",
				Message: fmt.Sprintf("host-bridge bind host %q must be a specific literal IP address", host),
			})
			return
		}
		if _, ok := parseStrictPort(portStr); !ok {
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_bind_addr",
				Message: fmt.Sprintf("invalid port %q in host-bridge bind address", portStr),
			})
		}
	}
}

func validateCleanAbsolutePath(field, val string, issues *[]ValidationIssue) (string, bool) {
	if strings.TrimSpace(val) == "" {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_length",
			Message: "must be a non-empty absolute path",
		})
		return "", false
	}
	if strings.TrimSpace(val) != val {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_path",
			Message: "must not have leading or trailing whitespace",
		})
		return "", false
	}
	for i := 0; i < len(val); i++ {
		if c := val[i]; c < 0x20 || c == 0x7f {
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_path",
				Message: "must not contain NUL or control characters",
			})
			return "", false
		}
	}
	if !strings.HasPrefix(val, "/") {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_path",
			Message: fmt.Sprintf("must be an absolute path starting with '/' (got %q)", val),
		})
		return "", false
	}
	if val == "/" {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_path",
			Message: "must not be root directory '/'",
		})
		return "", false
	}
	if strings.HasSuffix(val, "/") {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_path",
			Message: fmt.Sprintf("must be a clean path without trailing '/' (got %q)", val),
		})
		return "", false
	}
	for _, seg := range strings.Split(val[1:], "/") {
		switch seg {
		case "":
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_path",
				Message: fmt.Sprintf("must not contain empty path segments '//' (got %q)", val),
			})
			return "", false
		case ".", "..":
			*issues = append(*issues, ValidationIssue{
				Field:   field,
				Code:    "invalid_path",
				Message: fmt.Sprintf("must not contain '.' or '..' traversal segments (got %q)", val),
			})
			return "", false
		}
	}
	return val, true
}

func cleanAbsolutePathIfValid(val string) (string, bool) {
	if val == "" || strings.TrimSpace(val) != val || !strings.HasPrefix(val, "/") || val == "/" || strings.HasSuffix(val, "/") {
		return "", false
	}
	for i := 0; i < len(val); i++ {
		if c := val[i]; c < 0x20 || c == 0x7f {
			return "", false
		}
	}
	for _, seg := range strings.Split(val[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return val, true
}

func pathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func normalizeManifestUnixSocketPath(raw string) (string, string, bool) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", "must be non-empty without surrounding whitespace", false
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c < 0x20 || c == 0x7f {
			return "", "must not contain NUL or control characters", false
		}
	}
	p := raw
	if len(p) >= len(unixSocketURLPrefix) && strings.EqualFold(p[:len(unixSocketURLPrefix)], unixSocketURLPrefix) {
		p = p[len(unixSocketURLPrefix):]
		if !strings.HasPrefix(p, "/") {
			return "", fmt.Sprintf("unix socket URL %q must use unix:///absolute/path form", raw), false
		}
	} else if strings.Contains(p, "://") {
		return "", fmt.Sprintf("unsupported URL scheme in unix socket path %q", raw), false
	}
	if strings.ContainsAny(p, "?#% \t") {
		return "", fmt.Sprintf("unix socket path %q contains forbidden characters", raw), false
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Sprintf("unix socket path %q must be an absolute path (or unix:///abs/path)", raw), false
	}
	if p == "/" {
		return "", "unix socket path must not be root directory '/'", false
	}
	if strings.HasSuffix(p, "/") {
		return "", fmt.Sprintf("unix socket path %q must not end with '/'", raw), false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		switch seg {
		case "":
			return "", fmt.Sprintf("unix socket path %q must not contain empty segments '//'", raw), false
		case ".", "..":
			return "", fmt.Sprintf("unix socket path %q must not contain '.' or '..' traversal segments", raw), false
		}
	}
	if len(p) > MaxUnixSocketPathBytes {
		return "", fmt.Sprintf("unix socket path length %d exceeds portable maximum %d bytes", len(p), MaxUnixSocketPathBytes), false
	}
	return p, "", true
}

func validateTokenCredentialName(field, val string, issues *[]ValidationIssue) {
	if val == "" || strings.TrimSpace(val) != val {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_pattern",
			Message: fmt.Sprintf("must match %s without surrounding whitespace", PatternTokenCredential),
		})
		return
	}
	if looksLikeRawToken(val) {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "raw_token_rejected",
			Message: "must be a systemd LoadCredential name, not a raw token or secret value",
		})
		return
	}
	if !reTokenCredential.MatchString(val) {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_pattern",
			Message: fmt.Sprintf("must match %s (1-64 characters matching [a-zA-Z0-9._-])", PatternTokenCredential),
		})
		return
	}
	if val == "." || val == ".." || strings.Contains(val, "..") {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_credential_name",
			Message: "must not be '.' or '..' or contain path traversal ('..')",
		})
	}
}

func looksLikeRawToken(s string) bool {
	if strings.HasPrefix(s, "eyJ") && len(s) >= 20 {
		return true
	}
	if reRawTokenJWT.MatchString(s) {
		return true
	}
	if reRawTokenHex.MatchString(s) {
		return true
	}
	if len(s) >= 20 && strings.Contains(s, "=") {
		return true
	}
	if len(s) >= 40 && reRawTokenBase64.MatchString(s) && !strings.Contains(s, "-") {
		return true
	}
	return false
}

func parseStrictPort(s string) (int, bool) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func isValidRouterHost(rawHost, host string) bool {
	if host == "" {
		return false
	}
	if strings.HasPrefix(rawHost, "[") || strings.Contains(host, ":") {
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.IsValid() && addr.Is6() && addr.Zone() == "" && !addr.IsUnspecified()
	}
	if looksNumericHost(host) {
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.IsValid() && addr.Is4() && !addr.IsUnspecified()
	}
	return isValidHostLabel(host)
}

func looksNumericHost(host string) bool {
	if host == "" {
		return false
	}
	allDigitOrDot := true
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c < '0' || c > '9') && c != '.' {
			allDigitOrDot = false
			break
		}
	}
	if allDigitOrDot {
		return true
	}
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	if last == "" {
		return false
	}
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return false
		}
	}
	return true
}

func containsLocalhostHost(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil {
			return isLocalhostHostname(u.Hostname())
		}
	}
	for _, netPrefix := range []string{"tcp/", "tcp4/", "tcp6/"} {
		if len(trimmed) > len(netPrefix) && strings.EqualFold(trimmed[:len(netPrefix)], netPrefix) {
			trimmed = trimmed[len(netPrefix):]
			break
		}
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return isLocalhostHostname(host)
	}
	return isLocalhostHostname(trimmed)
}

func isLocalhostHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

func isValidHostLabel(host string) bool {
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

func validateRegex(field, val string, re *regexp.Regexp, expected string, issues *[]ValidationIssue) {
	if !re.MatchString(val) {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_pattern",
			Message: fmt.Sprintf("must match %s (%s)", re.String(), expected),
		})
	}
}

func validateNonEmptyString(field, val string, issues *[]ValidationIssue) bool {
	if strings.TrimSpace(val) == "" {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_length",
			Message: "must be a non-empty string",
		})
		return false
	}
	return true
}

func validateMinTrimmedLength(field, val string, minLen int, issues *[]ValidationIssue) {
	if utf8.RuneCountInString(strings.TrimSpace(val)) < minLen {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_length",
			Message: fmt.Sprintf("must be at least %d non-whitespace characters", minLen),
		})
	}
}

func validateInt64Min(field string, val, minVal int64, issues *[]ValidationIssue) bool {
	if val < minVal {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "out_of_range",
			Message: fmt.Sprintf("must be >= %d (got %d)", minVal, val),
		})
		return false
	}
	return true
}

func validateIntRange(field string, val int64, minVal, maxVal int, issues *[]ValidationIssue) bool {
	if val < int64(minVal) || val > int64(maxVal) {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "out_of_range",
			Message: fmt.Sprintf("must be between %d and %d (got %d)", minVal, maxVal, val),
		})
		return false
	}
	return true
}

// --- Strict JSON AST parser (rejects duplicate keys, trailing data, excessive depth) ---

type jsonKind uint8

const (
	jsonKindNull jsonKind = iota
	jsonKindBool
	jsonKindNumber
	jsonKindString
	jsonKindArray
	jsonKindObject
)

type jsonValue struct {
	kind   jsonKind
	b      bool
	num    json.Number
	str    string
	elems  []*jsonValue
	fields map[string]*jsonValue
}

func parseStrictJSON(data []byte) (*jsonValue, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	val, err := readJSONValue(dec, "", 0)
	if err != nil {
		var valErr *ValidationError
		if errors.As(err, &valErr) {
			return nil, valErr
		}
		return nil, newSingleIssueError("", "invalid_json", fmt.Sprintf("invalid JSON: %v", err), err)
	}

	// Ensure no trailing tokens or garbage follow the root JSON value.
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, newSingleIssueError("", "trailing_data", "unexpected trailing JSON token after root object", nil)
		}
		return nil, newSingleIssueError("", "trailing_data", fmt.Sprintf("unexpected trailing data after root object: %v", err), err)
	}
	return val, nil
}

func readJSONValue(dec *json.Decoder, path string, depth int) (*jsonValue, error) {
	if depth > maxJSONNestingDepth {
		return nil, newSingleIssueError(path, "invalid_json", fmt.Sprintf("JSON nesting exceeds maximum depth %d", maxJSONNestingDepth), nil)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, newSingleIssueError(path, "invalid_json", fmt.Sprintf("invalid JSON: %v", err), err)
	}

	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			obj := &jsonValue{
				kind:   jsonKindObject,
				fields: make(map[string]*jsonValue),
			}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, newSingleIssueError(path, "invalid_json", fmt.Sprintf("invalid JSON object key: %v", err), err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, newSingleIssueError(path, "invalid_json", "expected string object key", nil)
				}
				childPath := joinFieldPath(path, key)
				if _, exists := obj.fields[key]; exists {
					return nil, newSingleIssueError(childPath, "duplicate_key", fmt.Sprintf("duplicate JSON key %q", key), nil)
				}
				childVal, err := readJSONValue(dec, childPath, depth+1)
				if err != nil {
					return nil, err
				}
				obj.fields[key] = childVal
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, newSingleIssueError(path, "invalid_json", fmt.Sprintf("unterminated JSON object: %v", err), err)
			}
			if d, ok := endTok.(json.Delim); !ok || d != '}' {
				return nil, newSingleIssueError(path, "invalid_json", "expected closing '}' for JSON object", nil)
			}
			return obj, nil

		case '[':
			arr := &jsonValue{kind: jsonKindArray}
			for i := 0; dec.More(); i++ {
				elemPath := fmt.Sprintf("%s[%d]", path, i)
				elemVal, err := readJSONValue(dec, elemPath, depth+1)
				if err != nil {
					return nil, err
				}
				arr.elems = append(arr.elems, elemVal)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, newSingleIssueError(path, "invalid_json", fmt.Sprintf("unterminated JSON array: %v", err), err)
			}
			if d, ok := endTok.(json.Delim); !ok || d != ']' {
				return nil, newSingleIssueError(path, "invalid_json", "expected closing ']' for JSON array", nil)
			}
			return arr, nil

		default:
			return nil, newSingleIssueError(path, "invalid_json", fmt.Sprintf("unexpected JSON delimiter %q", string(v)), nil)
		}

	case string:
		return &jsonValue{kind: jsonKindString, str: v}, nil
	case json.Number:
		return &jsonValue{kind: jsonKindNumber, num: v}, nil
	case bool:
		return &jsonValue{kind: jsonKindBool, b: v}, nil
	case nil:
		return &jsonValue{kind: jsonKindNull}, nil
	default:
		return nil, newSingleIssueError(path, "invalid_json", fmt.Sprintf("unexpected JSON token %T", tok), nil)
	}
}

// --- Typed extraction helpers on jsonValue ---

func joinFieldPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func rejectUnknownKeys(prefix string, obj *jsonValue, allowed map[string]struct{}, issues *[]ValidationIssue) {
	var unknown []string
	for k := range obj.fields {
		if _, ok := allowed[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	for _, k := range unknown {
		*issues = append(*issues, ValidationIssue{
			Field:   joinFieldPath(prefix, k),
			Code:    "unknown_field",
			Message: fmt.Sprintf("unknown field %q is not allowed", k),
		})
	}
}

func decodeRequiredObject(prefix string, obj *jsonValue, key string, issues *[]ValidationIssue) (*jsonValue, bool) {
	field := joinFieldPath(prefix, key)
	val, ok := obj.fields[key]
	if !ok {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "required",
			Message: "required section is missing",
		})
		return nil, false
	}
	if val.kind != jsonKindObject {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_type",
			Message: "must be a JSON object",
		})
		return nil, false
	}
	return val, true
}

func decodeRequiredString(prefix string, obj *jsonValue, key string, issues *[]ValidationIssue) (string, bool) {
	field := joinFieldPath(prefix, key)
	val, ok := obj.fields[key]
	if !ok {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "required",
			Message: "field is required",
		})
		return "", false
	}
	return expectString(field, val, issues)
}

func decodeOptionalString(prefix string, obj *jsonValue, key string, issues *[]ValidationIssue) (string, bool, bool) {
	field := joinFieldPath(prefix, key)
	val, ok := obj.fields[key]
	if !ok {
		return "", false, true
	}
	s, valid := expectString(field, val, issues)
	return s, true, valid
}

func expectString(field string, val *jsonValue, issues *[]ValidationIssue) (string, bool) {
	if val.kind != jsonKindString {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_type",
			Message: "must be a string",
		})
		return "", false
	}
	return val.str, true
}

func decodeRequiredBool(prefix string, obj *jsonValue, key string, issues *[]ValidationIssue) (bool, bool) {
	field := joinFieldPath(prefix, key)
	val, ok := obj.fields[key]
	if !ok {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "required",
			Message: "field is required",
		})
		return false, false
	}
	return expectBool(field, val, issues)
}

func decodeOptionalBool(prefix string, obj *jsonValue, key string, issues *[]ValidationIssue) (bool, bool, bool) {
	field := joinFieldPath(prefix, key)
	val, ok := obj.fields[key]
	if !ok {
		return false, false, true
	}
	b, valid := expectBool(field, val, issues)
	return b, true, valid
}

func expectBool(field string, val *jsonValue, issues *[]ValidationIssue) (bool, bool) {
	if val.kind != jsonKindBool {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_type",
			Message: "must be a boolean",
		})
		return false, false
	}
	return val.b, true
}

func decodeRequiredInt64(prefix string, obj *jsonValue, key string, issues *[]ValidationIssue) (int64, bool) {
	field := joinFieldPath(prefix, key)
	val, ok := obj.fields[key]
	if !ok {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "required",
			Message: "field is required",
		})
		return 0, false
	}
	return expectInt64(field, val, issues)
}

func expectInt64(field string, val *jsonValue, issues *[]ValidationIssue) (int64, bool) {
	if val.kind != jsonKindNumber {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_type",
			Message: "must be an integer",
		})
		return 0, false
	}
	n, err := strconv.ParseInt(string(val.num), 10, 64)
	if err != nil {
		*issues = append(*issues, ValidationIssue{
			Field:   field,
			Code:    "invalid_type",
			Message: fmt.Sprintf("must be a base-10 64-bit integer (got %s)", val.num),
		})
		return 0, false
	}
	return n, true
}
