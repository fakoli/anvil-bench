package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/provisioner"
	"github.com/fakoli/anvil-bench/internal/sandbox"
	"github.com/fakoli/anvil-bench/internal/storage"
)

const (
	// DefaultGrantService is the default Anvil Connect application service name
	// queried by DBGrantRoster.
	DefaultGrantService = "bench"

	// DefaultIdentityImageRepo is the default local repository prefix for per-bench
	// offline identity layers.
	DefaultIdentityImageRepo = "anvil-bench-identity"

	// DefaultMemoryEnrollTimeout bounds HTTP calls to the host-local Hindsight memory service.
	DefaultMemoryEnrollTimeout = 10 * time.Second

	// DefaultMemoryMaxResponseBytes bounds HTTP response bodies read from Hindsight.
	DefaultMemoryMaxResponseBytes int64 = 64 * 1024

	maxPublicKeyPEMBytes int64 = 16 * 1024
)

var (
	reSafeImageRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$`)
	reSafeBankID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	reSHA256Hex64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ============================================================================
// 1. DBGrantRoster — concrete provisioner.GrantRoster backed by control.db
// ============================================================================

// DBGrantRosterConfig configures the SQLite-backed provisioner.GrantRoster.
type DBGrantRosterConfig struct {
	Store   *db.Store
	Service string
}

// DBGrantRoster implements provisioner.GrantRoster backed by control.db's
// grants and principals tables, failing closed for ungranted or disabled principals.
type DBGrantRoster struct {
	store   *db.Store
	service string
}

var _ provisioner.GrantRoster = (*DBGrantRoster)(nil)

// NewDBGrantRoster constructs a validated SQLite-backed GrantRoster.
func NewDBGrantRoster(cfg DBGrantRosterConfig) (*DBGrantRoster, error) {
	if cfg.Store == nil || cfg.Store.DB() == nil {
		return nil, fmt.Errorf("%w: db.Store is required for DBGrantRoster", provisioner.ErrInvalidConfig)
	}
	svc := strings.TrimSpace(cfg.Service)
	if svc == "" {
		svc = DefaultGrantService
	}
	if len(svc) > 128 || hasControlChars(svc) || strings.ContainsAny(svc, " \t%") {
		return nil, fmt.Errorf("%w: invalid grant service name %q", provisioner.ErrInvalidConfig, cfg.Service)
	}
	return &DBGrantRoster{
		store:   cfg.Store,
		service: svc,
	}, nil
}

// ListGrants returns all active, enabled principals holding a valid bench grant.
// Disabled principals, ungranted principals, and malformed rows are excluded fail-closed.
func (r *DBGrantRoster) ListGrants(ctx context.Context) ([]provisioner.Grant, error) {
	return r.queryGrants(ctx, "")
}

// CheckGrant verifies that principalID holds an active enabled grant directly via
// an indexed SQL lookup, failing closed with provisioner.ErrNotGranted for ungranted,
// disabled, or invalid principals.
func (r *DBGrantRoster) CheckGrant(ctx context.Context, principalID string) (provisioner.Grant, error) {
	if !db.IsValidPrincipalID(principalID) {
		return provisioner.Grant{}, fmt.Errorf("%w: invalid principal", provisioner.ErrNotGranted)
	}
	grants, err := r.queryGrants(ctx, principalID)
	if err != nil {
		return provisioner.Grant{}, err
	}
	for _, g := range grants {
		if g.PrincipalID == principalID && !g.Disabled {
			return g, nil
		}
	}
	return provisioner.Grant{}, fmt.Errorf("%w: principal %s has no active %q grant", provisioner.ErrNotGranted, principalID, r.service)
}

func (r *DBGrantRoster) queryGrants(ctx context.Context, principalFilter string) ([]provisioner.Grant, error) {
	if r == nil || r.store == nil || r.store.DB() == nil {
		return nil, fmt.Errorf("%w: DBGrantRoster not initialized", provisioner.ErrInvalidConfig)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Exact case-sensitive prefix check avoids SQLite LIKE '%'/'_' wildcards and case-folding.
	baseQuery := `
		SELECT p.principal_id, p.username, p.role, g.service, g.role, p.disabled
		FROM grants g
		JOIN principals p ON p.principal_id = g.principal_id
		WHERE p.disabled = 0
		  AND (g.service = ? OR substr(g.service, 1, length(?) + 1) = ? || ':')
	`
	args := []any{r.service, r.service, r.service}
	if principalFilter != "" {
		baseQuery += " AND p.principal_id = ?\n"
		args = append(args, principalFilter)
	}
	baseQuery += `
		ORDER BY p.principal_id ASC,
		         CASE WHEN g.service = ? THEN 0 ELSE 1 END ASC,
		         g.service ASC
	`
	args = append(args, r.service)

	rows, err := r.store.DB().QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("query active grants: %w", err)
	}
	defer func() { _ = rows.Close() }()

	seen := make(map[string]int)
	out := make([]provisioner.Grant, 0)
	for rows.Next() {
		var (
			principalID string
			username    string
			pRole       string
			gService    string
			gRole       string
			disabled    int
		)
		if err := rows.Scan(&principalID, &username, &pRole, &gService, &gRole, &disabled); err != nil {
			return nil, fmt.Errorf("scan grant row: %w", err)
		}
		if disabled != 0 {
			continue
		}
		if !db.IsValidPrincipalID(principalID) {
			continue
		}
		username = strings.TrimSpace(username)
		if username == "" || len(username) > 64 || hasControlChars(username) {
			continue
		}

		role := resolveEffectiveGrantRole(pRole, gRole, gService, r.service)
		if role != "member" && role != "admin" {
			continue
		}

		if idx, exists := seen[principalID]; exists {
			// Never elevate a member principal beyond its principal role, and never emit duplicates.
			if role == "admin" && pRole == "admin" {
				out[idx].Role = "admin"
			}
			continue
		}
		seen[principalID] = len(out)
		out = append(out, provisioner.Grant{
			PrincipalID: principalID,
			Username:    username,
			Role:        role,
			Disabled:    false,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active grants: %w", err)
	}
	return out, nil
}

func resolveEffectiveGrantRole(principalRole, grantRole, grantService, targetService string) string {
	role := strings.TrimSpace(grantRole)
	if role == "" && strings.HasPrefix(grantService, targetService+":") {
		role = strings.TrimSpace(strings.TrimPrefix(grantService, targetService+":"))
	}
	if role == "" {
		role = strings.TrimSpace(principalRole)
	}
	// Fail closed: never allow a grant row to elevate a non-admin principal to admin.
	if role == "admin" && strings.TrimSpace(principalRole) != "admin" {
		return "member"
	}
	return role
}

// ============================================================================
// 2. StorageVolumeEnsurer — concrete provisioner.VolumeEnsurer wrapping storage.Manager
// ============================================================================

// StorageVolumeEnsurerConfig configures the concrete storage-backed VolumeEnsurer.
type StorageVolumeEnsurerConfig struct {
	Manager          *storage.Manager
	DataRoot         string
	OwnersPath       string
	UnitsDir         string
	MinHostFreeBytes int64
	MountOptions     string
}

// StorageVolumeEnsurer implements provisioner.VolumeEnsurer by delegating to
// internal/storage.Manager with strict custody and free-space floor enforcement.
type StorageVolumeEnsurer struct {
	manager          *storage.Manager
	dataRoot         string
	ownersPath       string
	unitsDir         string
	minHostFreeBytes int64
	mountOptions     string
}

var _ provisioner.VolumeEnsurer = (*StorageVolumeEnsurer)(nil)

// NewStorageVolumeEnsurer constructs a validated StorageVolumeEnsurer.
func NewStorageVolumeEnsurer(cfg StorageVolumeEnsurerConfig) (*StorageVolumeEnsurer, error) {
	mgr := cfg.Manager
	if mgr == nil {
		mgr = storage.NewManager(nil)
	}
	dataRoot := strings.TrimSpace(cfg.DataRoot)
	if dataRoot != "" && (!filepath.IsAbs(dataRoot) || hasControlChars(dataRoot)) {
		return nil, fmt.Errorf("%w: invalid DataRoot %q", provisioner.ErrInvalidConfig, cfg.DataRoot)
	}
	ownersPath := strings.TrimSpace(cfg.OwnersPath)
	if ownersPath != "" && (!filepath.IsAbs(ownersPath) || hasControlChars(ownersPath)) {
		return nil, fmt.Errorf("%w: invalid OwnersPath %q", provisioner.ErrInvalidConfig, cfg.OwnersPath)
	}
	unitsDir := strings.TrimSpace(cfg.UnitsDir)
	if unitsDir != "" && (!filepath.IsAbs(unitsDir) || hasControlChars(unitsDir)) {
		return nil, fmt.Errorf("%w: invalid UnitsDir %q", provisioner.ErrInvalidConfig, cfg.UnitsDir)
	}
	minFree := cfg.MinHostFreeBytes
	if minFree <= 0 {
		minFree = storage.DefaultMinHostFreeBytes
	}
	mountOpts := strings.TrimSpace(cfg.MountOptions)
	if mountOpts == "" {
		mountOpts = storage.RequiredMountOptions
	}
	return &StorageVolumeEnsurer{
		manager:          mgr,
		dataRoot:         dataRoot,
		ownersPath:       ownersPath,
		unitsDir:         unitsDir,
		minHostFreeBytes: minFree,
		mountOptions:     mountOpts,
	}, nil
}

// EnsureVolume idempotently creates, verifies, mounts, and registers the persistent
// guest ext4 volume via storage.Manager.
func (e *StorageVolumeEnsurer) EnsureVolume(ctx context.Context, spec provisioner.VolumeSpec) (provisioner.VolumeInfo, error) {
	if e == nil || e.manager == nil {
		return provisioner.VolumeInfo{}, fmt.Errorf("%w: StorageVolumeEnsurer not initialized", provisioner.ErrInvalidConfig)
	}
	dataRoot := strings.TrimSpace(spec.DataRoot)
	if dataRoot == "" {
		dataRoot = e.dataRoot
	}
	if dataRoot == "" {
		return provisioner.VolumeInfo{}, fmt.Errorf("%w: DataRoot is required", provisioner.ErrInvalidConfig)
	}
	ownersPath := e.ownersPath
	if ownersPath == "" {
		ownersPath = filepath.Join(dataRoot, "owners.json")
	}

	receipt, err := e.manager.EnsureVolume(ctx, storage.VolumeRequest{
		SandboxID:        spec.SandboxID,
		OwnerPrincipal:   spec.OwnerPrincipal,
		VolumeName:       "bench-" + spec.SandboxID,
		DataRoot:         dataRoot,
		OwnersPath:       ownersPath,
		UnitsDir:         e.unitsDir,
		SizeBytes:        spec.SizeBytes,
		InodeLimit:       spec.InodeLimit,
		MinHostFreeBytes: e.minHostFreeBytes,
		MountOptions:     e.mountOptions,
	})
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrOwnershipConflict):
			return provisioner.VolumeInfo{}, fmt.Errorf("%w: %w", provisioner.ErrOwnershipConflict, err)
		case errors.Is(err, storage.ErrInsufficientSpace):
			return provisioner.VolumeInfo{}, fmt.Errorf("%w: %w", provisioner.ErrInsufficientDiskSpace, err)
		default:
			return provisioner.VolumeInfo{}, err
		}
	}

	return provisioner.VolumeInfo{
		SandboxID:   receipt.SandboxID,
		VolumeName:  receipt.VolumeName,
		FSUUID:      receipt.FSUUID,
		ImagePath:   receipt.ImagePath,
		MountTarget: receipt.MountTarget,
		SizeBytes:   receipt.SizeBytes,
		InodeLimit:  receipt.InodeLimit,
		Created:     receipt.Created,
	}, nil
}

// ============================================================================
// 3. OfflineIdentityLayerBuilder — concrete provisioner.IdentityLayerBuilder
// ============================================================================

// OfflineIdentityLayerBuilderConfig configures the offline per-bench identity layer builder.
type OfflineIdentityLayerBuilderConfig struct {
	// PublicKeyPEM supplies the Ed25519 SPKI PUBLIC KEY PEM baked at /etc/pi/roam-proxy.pub.
	// Private keys are strictly rejected fail-closed.
	PublicKeyPEM []byte

	// PublicKeyPath optionally loads the Ed25519 SPKI PUBLIC KEY PEM from disk when PublicKeyPEM is empty.
	PublicKeyPath string

	// ImageRepo sets the local image repository prefix (default "anvil-bench-identity").
	ImageRepo string

	// DockerBinary sets the OCI builder binary (default "docker").
	DockerBinary string

	// Runner executes `docker build --network=none` and `docker image inspect` without a shell
	// (e.g. provisioner.DroppedSandboxRunner for UID-1000 execution, or a mock in unit tests).
	Runner sandbox.CommandRunner

	// StageRoot optionally overrides the parent temp directory used for isolated build contexts.
	StageRoot string
}

// OfflineIdentityLayerBuilder builds deterministic, content-hashed, network-disabled
// per-bench identity container layers containing strictly non-secret /etc/pi/sandbox.json
// and /etc/pi/roam-proxy.pub (zero private keys or control-plane secrets).
type OfflineIdentityLayerBuilder struct {
	pubKeyPEM    []byte
	imageRepo    string
	dockerBinary string
	runner       sandbox.CommandRunner
	stageRoot    string
}

var _ provisioner.IdentityLayerBuilder = (*OfflineIdentityLayerBuilder)(nil)

// NewOfflineIdentityLayerBuilder validates the Ed25519 public key PEM fail-closed
// (refusing private keys or non-Ed25519 keys) and returns a builder.
func NewOfflineIdentityLayerBuilder(cfg OfflineIdentityLayerBuilderConfig) (*OfflineIdentityLayerBuilder, error) {
	rawPEM := cfg.PublicKeyPEM
	if len(rawPEM) == 0 && strings.TrimSpace(cfg.PublicKeyPath) != "" {
		var err error
		rawPEM, err = readRegularPublicKeyFile(cfg.PublicKeyPath)
		if err != nil {
			return nil, fmt.Errorf("%w: read PublicKeyPath: %v", provisioner.ErrInvalidConfig, err)
		}
	}
	canonicalPEM, err := validateEd25519PublicKeyPEM(rawPEM)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", provisioner.ErrInvalidConfig, err)
	}

	repo := strings.TrimSpace(cfg.ImageRepo)
	if repo == "" {
		repo = DefaultIdentityImageRepo
	}
	if !reSafeImageRef.MatchString(repo) || strings.Contains(repo, ":") {
		return nil, fmt.Errorf("%w: invalid ImageRepo %q", provisioner.ErrInvalidConfig, cfg.ImageRepo)
	}

	dockerBin := strings.TrimSpace(cfg.DockerBinary)
	if dockerBin == "" {
		dockerBin = "docker"
	}
	if hasControlChars(dockerBin) || strings.ContainsAny(dockerBin, " \t") {
		return nil, fmt.Errorf("%w: invalid DockerBinary %q", provisioner.ErrInvalidConfig, cfg.DockerBinary)
	}

	runner := cfg.Runner
	if runner == nil {
		runner = sandbox.OSCommandRunner{}
	}

	return &OfflineIdentityLayerBuilder{
		pubKeyPEM:    canonicalPEM,
		imageRepo:    repo,
		dockerBinary: dockerBin,
		runner:       runner,
		stageRoot:    strings.TrimSpace(cfg.StageRoot),
	}, nil
}

// EnsureIdentityLayer stages strictly non-secret sandbox.json + roam-proxy.pub and
// builds a content-addressed offline OCI layer (`--network=none`) on top of spec.BaseImage.
func (b *OfflineIdentityLayerBuilder) EnsureIdentityLayer(ctx context.Context, spec provisioner.IdentityLayerSpec) (provisioner.IdentityLayerResult, error) {
	if b == nil || b.runner == nil || len(b.pubKeyPEM) == 0 {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("%w: OfflineIdentityLayerBuilder not initialized", provisioner.ErrInvalidConfig)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if err := sandbox.ValidateSandboxID(spec.SandboxID); err != nil {
		return provisioner.IdentityLayerResult{}, err
	}
	if !db.IsValidPrincipalID(spec.OwnerPrincipal) {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("%w: invalid owner_principal %q", provisioner.ErrInvalidConfig, spec.OwnerPrincipal)
	}
	ownerUsername := strings.TrimSpace(spec.OwnerUsername)
	if ownerUsername == "" || len(ownerUsername) > 64 || hasControlChars(ownerUsername) {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("%w: invalid owner_username", provisioner.ErrInvalidConfig)
	}
	publicOrigin, err := validateHTTPSOrigin(spec.PublicOrigin)
	if err != nil {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("%w: public_origin: %v", provisioner.ErrInvalidConfig, err)
	}
	baseImage := strings.TrimSpace(spec.BaseImage)
	if baseImage == "" || !reSafeImageRef.MatchString(baseImage) || hasControlChars(baseImage) {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("%w: invalid BaseImage %q", provisioner.ErrInvalidConfig, spec.BaseImage)
	}

	// Strictly matches adapters/pi-roam/plugin/server.ts SANDBOX_ALLOWED_KEYS (zero secrets).
	sandboxCfg := struct {
		SandboxID      string `json:"sandbox_id"`
		OwnerPrincipal string `json:"owner_principal"`
		OwnerUsername  string `json:"owner_username"`
		PublicOrigin   string `json:"public_origin"`
		AdminOnly      bool   `json:"admin_only"`
	}{
		SandboxID:      spec.SandboxID,
		OwnerPrincipal: spec.OwnerPrincipal,
		OwnerUsername:  ownerUsername,
		PublicOrigin:   publicOrigin,
		AdminOnly:      spec.AdminOnly,
	}
	sandboxJSON, err := json.MarshalIndent(sandboxCfg, "", "  ")
	if err != nil {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("marshal sandbox.json: %w", err)
	}
	sandboxJSON = append(sandboxJSON, '\n')

	dockerfile := fmt.Sprintf(
		"FROM %s\nCOPY --chown=root:root --chmod=0444 sandbox.json /etc/pi/sandbox.json\nCOPY --chown=root:root --chmod=0444 roam-proxy.pub /etc/pi/roam-proxy.pub\n",
		baseImage,
	)

	// Deterministic content hash binds tag to base image + sandbox identity + public key.
	h := sha256.New()
	h.Write([]byte(baseImage))
	h.Write([]byte{0})
	h.Write(sandboxJSON)
	h.Write([]byte{0})
	h.Write(b.pubKeyPEM)
	contentHash := hex.EncodeToString(h.Sum(nil))
	imageRef := fmt.Sprintf("%s/%s:%s", b.imageRepo, strings.ToLower(spec.SandboxID), contentHash[:16])

	stageDir, err := os.MkdirTemp(b.stageRoot, "ab-idlayer-*")
	if err != nil {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("create identity layer staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("chmod identity layer staging dir: %w", err)
	}

	if err := os.WriteFile(filepath.Join(stageDir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("write identity Dockerfile: %w", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "sandbox.json"), sandboxJSON, 0o644); err != nil {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("write sandbox.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "roam-proxy.pub"), b.pubKeyPEM, 0o644); err != nil {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("write roam-proxy.pub: %w", err)
	}

	if _, err := b.runner.Run(ctx, sandbox.CommandRequest{
		Name: b.dockerBinary,
		Args: []string{
			"build",
			"--network=none",
			"--pull=false",
			"-t", imageRef,
			stageDir,
		},
	}); err != nil {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("build offline identity layer for %q: %w", spec.SandboxID, err)
	}

	inspRes, inspErr := b.runner.Run(ctx, sandbox.CommandRequest{
		Name: b.dockerBinary,
		Args: []string{"image", "inspect", "--format", "{{.Id}}", imageRef},
	})
	if inspErr != nil {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("inspect built identity layer %q: %w", imageRef, inspErr)
	}
	digest := strings.TrimSpace(string(inspRes.Stdout))
	if !strings.HasPrefix(digest, "sha256:") || !reSHA256Hex64.MatchString(strings.TrimPrefix(digest, "sha256:")) {
		return provisioner.IdentityLayerResult{}, fmt.Errorf("inspect built identity layer %q returned invalid digest %q", imageRef, digest)
	}

	return provisioner.IdentityLayerResult{
		ImageRef:    imageRef,
		ImageDigest: digest,
	}, nil
}

func validateEd25519PublicKeyPEM(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("Ed25519 public key PEM is required")
	}
	if int64(len(trimmed)) > maxPublicKeyPEMBytes {
		return nil, errors.New("public key PEM exceeds maximum size")
	}
	if bytes.Contains(bytes.ToUpper(trimmed), []byte("PRIVATE KEY")) {
		return nil, errors.New("refusing private key material in guest identity layer")
	}
	block, rest := pem.Decode(trimmed)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid PEM encoding for Ed25519 public key")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("PEM block type %q forbidden; expected \"PUBLIC KEY\"", block.Type)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse SPKI public key: %w", err)
	}
	edPub, ok := pub.(ed25519.PublicKey)
	if !ok || len(edPub) != ed25519.PublicKeySize {
		return nil, errors.New("public key must be an Ed25519 public key")
	}
	der, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		return nil, fmt.Errorf("marshal Ed25519 SPKI public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}), nil
}

func readRegularPublicKeyFile(filePath string) ([]byte, error) {
	if strings.TrimSpace(filePath) == "" || strings.IndexByte(filePath, 0) >= 0 {
		return nil, errors.New("invalid public key path")
	}
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}
	if err := verifyNoSymlinkPath(filepath.Dir(absPath)); err != nil {
		return nil, err
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("public key path must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("public key path must be a regular file")
	}
	if info.Size() > maxPublicKeyPEMBytes {
		return nil, errors.New("public key file exceeds maximum size")
	}
	return os.ReadFile(absPath)
}

// ============================================================================
// 4. HTTPMemoryEnroller — concrete provisioner.MemoryEnroller for Hindsight
// ============================================================================

// HTTPMemoryEnrollerConfig configures the loopback-validated Hindsight MemoryEnroller.
type HTTPMemoryEnrollerConfig struct {
	// BaseURL is the host-local loopback Hindsight base URL (default http://127.0.0.1:8888).
	// Strictly restricted to literal 127.0.0.1 or [::1] addresses (zero SSRF).
	BaseURL string

	// EnrollPath overrides the enrollment endpoint path (default "/v1/memory/banks/enroll").
	EnrollPath string

	// AdminTokenFile optionally supplies a 0600 non-symlink control-plane bearer token
	// used to authenticate enrollment requests to Hindsight. Never logged or returned.
	AdminTokenFile string

	// KeyDir is the host-only root-owned directory where minted per-sandbox memory keys
	// are persisted atomically as 0600 (<KeyDir>/<sandbox_id>.memory.key).
	KeyDir string

	// ProviderName overrides the L7 provider name (default "anvil-pi-roam-memory").
	ProviderName string

	// CredentialEnv overrides the L7 credential env var (default "ANVIL_MEMORY_KEY").
	CredentialEnv string

	// Timeout bounds HTTP enrollment requests (default 10s).
	Timeout time.Duration

	// MaxResponseBytes bounds Hindsight HTTP response bodies (default 64 KiB).
	MaxResponseBytes int64

	// HTTPClient optionally overrides the bounded loopback HTTP client.
	HTTPClient *http.Client

	// ChownFunc optionally overrides os.Chown(0, 0) on written key files for unit tests.
	ChownFunc func(path string, uid, gid int) error
}

// HTTPMemoryEnroller implements provisioner.MemoryEnroller against host-local
// Hindsight with strict literal-loopback validation, bounded HTTP timeouts/reads,
// zero redirect following, and atomic 0600 key persistence.
type HTTPMemoryEnroller struct {
	baseURL          string
	enrollPath       string
	adminTokenFile   string
	keyDir           string
	providerName     string
	credentialEnv    string
	timeout          time.Duration
	maxResponseBytes int64
	httpClient       *http.Client
	chownFn          func(path string, uid, gid int) error
}

var _ provisioner.MemoryEnroller = (*HTTPMemoryEnroller)(nil)

// NewHTTPMemoryEnroller constructs a validated loopback-only Hindsight MemoryEnroller.
func NewHTTPMemoryEnroller(cfg HTTPMemoryEnrollerConfig) (*HTTPMemoryEnroller, error) {
	rawBase := strings.TrimSpace(cfg.BaseURL)
	if rawBase == "" {
		rawBase = provisioner.DefaultMemoryURL
	}
	baseURL, err := validateLoopbackHTTPURL(rawBase)
	if err != nil {
		return nil, fmt.Errorf("%w: BaseURL: %v", provisioner.ErrInvalidConfig, err)
	}

	enrollPath := strings.TrimSpace(cfg.EnrollPath)
	if enrollPath == "" {
		enrollPath = "/v1/memory/banks/enroll"
	}
	if !strings.HasPrefix(enrollPath, "/") || strings.Contains(enrollPath, "..") || hasControlChars(enrollPath) {
		return nil, fmt.Errorf("%w: invalid EnrollPath %q", provisioner.ErrInvalidConfig, cfg.EnrollPath)
	}

	keyDir := strings.TrimSpace(cfg.KeyDir)
	if keyDir != "" && (!filepath.IsAbs(keyDir) || hasControlChars(keyDir) || strings.Contains(keyDir, "..")) {
		return nil, fmt.Errorf("%w: invalid KeyDir %q", provisioner.ErrInvalidConfig, cfg.KeyDir)
	}

	providerName := strings.TrimSpace(cfg.ProviderName)
	if providerName == "" {
		providerName = provisioner.DefaultMemoryProviderName
	}
	credEnv := strings.TrimSpace(cfg.CredentialEnv)
	if credEnv == "" {
		credEnv = provisioner.DefaultMemoryCredentialEnv
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultMemoryEnrollTimeout
	}
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = DefaultMemoryMaxResponseBytes
	}

	client := cfg.HTTPClient
	if client == nil {
		client = newBoundedLoopbackHTTPClient(timeout)
	}

	return &HTTPMemoryEnroller{
		baseURL:          baseURL,
		enrollPath:       enrollPath,
		adminTokenFile:   strings.TrimSpace(cfg.AdminTokenFile),
		keyDir:           keyDir,
		providerName:     providerName,
		credentialEnv:    credEnv,
		timeout:          timeout,
		maxResponseBytes: maxResp,
		httpClient:       client,
		chownFn:          cfg.ChownFunc,
	}, nil
}

// EnrollMemory enrolls or synchronizes a user's personal Hindsight memory bank ID
// and scoped credential over the validated host-local loopback endpoint.
// Transient or upstream failures return wrapped provisioner.ErrMemoryDeferred without
// leaking any credentials or response secrets.
func (m *HTTPMemoryEnroller) EnrollMemory(ctx context.Context, principalID, username, sandboxID string) (provisioner.MemoryEnrollment, error) {
	if m == nil || m.httpClient == nil {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: HTTPMemoryEnroller not initialized", provisioner.ErrInvalidConfig)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !db.IsValidPrincipalID(principalID) {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: invalid principal_id", provisioner.ErrInvalidConfig)
	}
	username = strings.TrimSpace(username)
	if username == "" || len(username) > 64 || hasControlChars(username) {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: invalid username", provisioner.ErrInvalidConfig)
	}
	if err := sandbox.ValidateSandboxID(sandboxID); err != nil {
		return provisioner.MemoryEnrollment{}, err
	}

	// Re-validate loopback target on every request (defense in depth).
	if _, err := validateLoopbackHTTPURL(m.baseURL); err != nil {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: %v", provisioner.ErrInvalidConfig, err)
	}

	reqPayload, err := json.Marshal(struct {
		PrincipalID string `json:"principal_id"`
		Username    string `json:"username"`
		SandboxID   string `json:"sandbox_id"`
	}{
		PrincipalID: principalID,
		Username:    username,
		SandboxID:   sandboxID,
	})
	if err != nil {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("marshal memory enrollment request: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, m.baseURL+m.enrollPath, bytes.NewReader(reqPayload))
	if err != nil {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: build enrollment request: %v", provisioner.ErrMemoryDeferred, err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Accept", "application/json")

	if m.adminTokenFile != "" {
		rawTok, tErr := readStrictSecretFile(m.adminTokenFile, maxSecretFileBytes)
		if tErr != nil {
			return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: unable to read memory admin token file", provisioner.ErrMemoryDeferred)
		}
		tok := strings.TrimSpace(string(rawTok))
		zeroBytes(rawTok)
		if tok == "" || hasControlChars(tok) {
			return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: invalid memory admin token", provisioner.ErrMemoryDeferred)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: memory service unreachable", provisioner.ErrMemoryDeferred)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: memory service redirect rejected (HTTP %d)", provisioner.ErrMemoryDeferred, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: memory service returned HTTP %d", provisioner.ErrMemoryDeferred, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, m.maxResponseBytes+1))
	if err != nil {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: read memory enrollment response", provisioner.ErrMemoryDeferred)
	}
	if int64(len(body)) > m.maxResponseBytes {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: memory enrollment response exceeds maximum size", provisioner.ErrMemoryDeferred)
	}

	var parsed struct {
		BankID           string `json:"bank_id"`
		APIKey           string `json:"api_key"`
		Key              string `json:"key"`
		Token            string `json:"token"`
		CredentialFile   string `json:"credential_file"`
		CredentialDigest string `json:"credential_digest"`
		SHA256           string `json:"sha256"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		zeroBytes(body)
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: malformed memory enrollment JSON", provisioner.ErrMemoryDeferred)
	}
	zeroBytes(body)

	bankID := strings.TrimSpace(parsed.BankID)
	if !reSafeBankID.MatchString(bankID) {
		return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: invalid memory bank_id returned", provisioner.ErrMemoryDeferred)
	}

	var rawKey string
	for _, cand := range []string{parsed.APIKey, parsed.Key, parsed.Token} {
		if trimmed := strings.TrimSpace(cand); trimmed != "" {
			rawKey = trimmed
			break
		}
	}

	digest := strings.TrimSpace(parsed.CredentialDigest)
	if digest == "" {
		digest = strings.TrimSpace(parsed.SHA256)
	}
	if digest != "" && !reSHA256Hex64.MatchString(digest) {
		digest = ""
	}

	var credFile string
	if rawKey != "" {
		if strings.ContainsAny(rawKey, "\x00\r\n") {
			return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: minted memory credential contains control characters", provisioner.ErrMemoryDeferred)
		}
		if m.keyDir == "" {
			return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: KeyDir must be configured to persist minted memory credential", provisioner.ErrMemoryDeferred)
		}
		sum := sha256.Sum256([]byte(rawKey))
		if digest == "" {
			digest = hex.EncodeToString(sum[:])
		}
		credFile = filepath.Join(filepath.Clean(m.keyDir), sandboxID+".memory.key")
		if err := writeSecretKeyAtomically(credFile, rawKey, m.chownFn); err != nil {
			return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: persist memory credential: %v", provisioner.ErrMemoryDeferred, err)
		}
	} else if cf := strings.TrimSpace(parsed.CredentialFile); cf != "" {
		if m.keyDir == "" {
			return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: refusing server-supplied credential_file without configured KeyDir", provisioner.ErrMemoryDeferred)
		}
		contained, cErr := validateContainedFilePath(m.keyDir, cf)
		if cErr != nil {
			return provisioner.MemoryEnrollment{}, fmt.Errorf("%w: %v", provisioner.ErrMemoryDeferred, cErr)
		}
		credFile = contained
	}

	return provisioner.MemoryEnrollment{
		ProviderName:     m.providerName,
		Endpoint:         m.baseURL,
		CredentialEnv:    m.credentialEnv,
		CredentialFile:   credFile,
		CredentialDigest: digest,
		BankID:           bankID,
	}, nil
}

// validateLoopbackHTTPURL enforces http://127.0.0.1:<port> or http://[::1]:<port>
// (rejecting hostnames including localhost, non-loopback IPs, userinfo, queries, and paths).
func validateLoopbackHTTPURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlChars(trimmed) {
		return "", errors.New("loopback URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse URL: %w", err)
	}
	if u.Scheme != "http" {
		return "", fmt.Errorf("scheme must be http, got %q", u.Scheme)
	}
	if u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("userinfo, query, and fragment are forbidden")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("base URL must not include a non-empty path")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return "", errors.New("host must be literal loopback IP with explicit port")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() || addr.Zone() != "" {
		return "", fmt.Errorf("host %q must be a literal loopback IP (127.0.0.1 or ::1)", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("port %q out of range 1..65535", portStr)
	}
	return "http://" + net.JoinHostPort(addr.String(), strconv.Itoa(port)), nil
}

func newBoundedLoopbackHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy: nil, // Never follow ambient HTTP_PROXY/HTTPS_PROXY for host-local loopback calls.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, errors.New("refusing invalid dial target")
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || !ip.IsLoopback() || ip.Zone() != "" {
				return nil, fmt.Errorf("refusing non-loopback memory dial target %q", host)
			}
			if p, pErr := strconv.Atoi(portStr); pErr != nil || p < 1 || p > 65535 {
				return nil, errors.New("refusing invalid memory dial port")
			}
			return dialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:      false,
		MaxIdleConns:           8,
		MaxIdleConnsPerHost:    4,
		IdleConnTimeout:        30 * time.Second,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 32 * 1024,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func writeSecretKeyAtomically(targetPath, rawKey string, chownFn func(path string, uid, gid int) error) error {
	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		return fmt.Errorf("resolve key path: %w", err)
	}
	dir := filepath.Dir(absPath)
	if err := verifyNoSymlinkPath(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create key dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("chmod key dir: %w", err)
	}
	if fi, err := os.Lstat(absPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing symlink at key file target")
		}
		if !fi.Mode().IsRegular() {
			return errors.New("refusing non-regular file at key file target")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	shouldChown := os.Geteuid() == 0 || chownFn != nil
	if chownFn == nil {
		chownFn = os.Chown
	}
	if shouldChown {
		if err := chownFn(dir, 0, 0); err != nil {
			return fmt.Errorf("chown key dir: %w", err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".memory.key.tmp-*")
	if err != nil {
		return fmt.Errorf("create temp key file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	payload := []byte(rawKey + "\n")
	defer zeroBytes(payload)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if shouldChown {
		if err := chownFn(tmpPath, 0, 0); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(payload); err != nil {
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
	if err := os.Rename(tmpPath, absPath); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func validateContainedFilePath(rootDir, candidate string) (string, error) {
	if strings.TrimSpace(rootDir) == "" || hasControlChars(rootDir) || !filepath.IsAbs(rootDir) {
		return "", errors.New("KeyDir must be a clean absolute path")
	}
	if strings.TrimSpace(candidate) == "" || hasControlChars(candidate) || !filepath.IsAbs(candidate) {
		return "", errors.New("credential_file must be a clean absolute path")
	}
	cleanRoot := filepath.Clean(rootDir)
	cleanCand := filepath.Clean(candidate)
	rel, err := filepath.Rel(cleanRoot, cleanCand)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("credential_file escapes configured KeyDir")
	}
	if err := verifyNoSymlinkPath(cleanRoot); err != nil {
		return "", fmt.Errorf("KeyDir symlink check failed: %w", err)
	}
	if err := verifyNoSymlinkPath(cleanCand); err != nil {
		return "", fmt.Errorf("credential_file symlink check failed: %w", err)
	}
	if fi, err := os.Lstat(cleanCand); err == nil {
		if !fi.Mode().IsRegular() {
			return "", errors.New("credential_file must be a regular file")
		}
		evalRoot, rErr := filepath.EvalSymlinks(cleanRoot)
		if rErr != nil {
			return "", fmt.Errorf("resolve KeyDir: %w", rErr)
		}
		evalCand, cErr := filepath.EvalSymlinks(cleanCand)
		if cErr != nil {
			return "", fmt.Errorf("resolve credential_file: %w", cErr)
		}
		evalRel, relErr := filepath.Rel(evalRoot, evalCand)
		if relErr != nil || evalRel == "." || evalRel == ".." || strings.HasPrefix(evalRel, ".."+string(filepath.Separator)) {
			return "", errors.New("resolved credential_file escapes configured KeyDir")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat credential_file: %w", err)
	}
	return cleanCand, nil
}

func verifyNoSymlinkPath(dir string) error {
	clean := filepath.Clean(dir)
	cur := string(os.PathSeparator)
	for _, seg := range splitPathSegments(clean) {
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink component %q is forbidden", cur)
		}
	}
	return nil
}
