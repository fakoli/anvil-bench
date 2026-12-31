// Package api implements the authenticated loopback HTTP/SSE Control API and
// embedded static frontend server for anvil-bench api (127.0.0.1:18468).
package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/fakoli/anvil-bench/internal/crypto"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/swarmbridge"
	"github.com/fakoli/anvil-bench/web"
)

const (
	// DefaultListenAddr is the canonical loopback bind address for anvil-bench api.
	DefaultListenAddr = "127.0.0.1:18468"

	// DefaultResourceID is the canonical Anvil Connect resource identifier for bench.
	DefaultResourceID = "bench"

	// DefaultRuntimeOrigin is the default single-origin runtime viewport origin for CSP frame-src.
	DefaultRuntimeOrigin = "https://bench.example.test"

	// DefaultMaxBodyBytes bounds JSON request bodies handled directly by bench-api.
	DefaultMaxBodyBytes int64 = 64 * 1024

	// DefaultSSEHeartbeatInterval is the keepalive comment interval on /api/v1/me/bench/events.
	DefaultSSEHeartbeatInterval = 15 * time.Second

	apiBasePath              = "/api/v1"
	cspNoncePlaceholder      = "__ANVIL_CSP_NONCE__"
	runtimeOriginPlaceholder = "__ANVIL_RUNTIME_ORIGIN__"
	maxKeyFileBytes          = 4096
	maxLastEventIDLen        = 128
	maxMemoryContentBytes    = 32 * 1024
)

var (
	// ErrInvalidConfig indicates invalid server configuration or unsafe listen address.
	ErrInvalidConfig = errors.New("api: invalid configuration")

	// ErrNotFound indicates a requested resource does not exist.
	ErrNotFound = errors.New("api: not found")

	// ErrConflict indicates a uniqueness or state conflict.
	ErrConflict = errors.New("api: conflict")

	// ErrForbidden indicates the authenticated caller is not authorized for the operation.
	ErrForbidden = errors.New("api: forbidden")

	// ErrInvalidInput indicates a caller-supplied argument failed validation.
	ErrInvalidInput = errors.New("api: invalid input")

	// ErrBackendUnavailable indicates an upstream or local dependency is unavailable.
	ErrBackendUnavailable = errors.New("api: backend unavailable")

	// ErrConfirmationMismatch indicates a required destructive confirmation did not match.
	ErrConfirmationMismatch = errors.New("api: confirmation mismatch")

	// ErrProtectedPrincipal indicates an operation targeted a protected operator account.
	ErrProtectedPrincipal = errors.New("api: protected principal")
)

// Caller carries the authenticated caller identity verified from acai1.
type Caller struct {
	Principal  string
	Username   string
	Role       string
	SID        string
	Epoch      string
	PG         int64
	SG         int64
	SessionExp int64
}

// AuditRecorder records control-plane mutations and admin actions.
// *db.Store satisfies AuditRecorder directly.
type AuditRecorder interface {
	AppendAuditEvent(ctx context.Context, evt db.AuditEvent) (int64, error)
}

// StorageMetrics reports per-bench ext4 storage and inode usage.
type StorageMetrics struct {
	UsedBytes   int64 `json:"used_bytes"`
	LimitBytes  int64 `json:"limit_bytes"`
	UsedInodes  int64 `json:"used_inodes"`
	LimitInodes int64 `json:"limit_inodes"`
}

// RuntimeCapabilityFlags matches RuntimeUICapabilities.capabilities in contracts/control-api.v1.json.
type RuntimeCapabilityFlags struct {
	EmbeddedViewport     bool `json:"embedded_viewport"`
	DeepLinkConversation bool `json:"deep_link_conversation"`
	NativeSwarmBoard     bool `json:"native_swarm_board"`
	GuestInvites         bool `json:"guest_invites"`
	HostManagedGuests    bool `json:"host_managed_guests,omitempty"`
	StateUnavailable     bool `json:"state_unavailable,omitempty"`
	ThemeSync            bool `json:"theme_sync"`
}

// RuntimeUICapabilities matches $defs.RuntimeUICapabilities in contracts/control-api.v1.json.
type RuntimeUICapabilities struct {
	Adapter      string                 `json:"adapter"`
	DisplayName  string                 `json:"display_name"`
	Version      string                 `json:"version"`
	EmbedURL     string                 `json:"embed_url"`
	Capabilities RuntimeCapabilityFlags `json:"capabilities"`
}

// RuntimeInfo describes the active runtime adapter and installed toolchains.
type RuntimeInfo struct {
	Adapter      string                `json:"adapter"`
	Version      string                `json:"version"`
	ImageCurrent bool                  `json:"image_current"`
	Toolchains   []string              `json:"toolchains"`
	UI           RuntimeUICapabilities `json:"ui"`
}

// BenchCapabilities describes enabled capabilities for a user's bench.
type BenchCapabilities struct {
	InferenceAttached bool `json:"inference_attached"`
	MemoryEnrolled    bool `json:"memory_enrolled"`
	InternetEgress    bool `json:"internet_egress"`
}

// BenchResponse is returned by GET /api/v1/me/bench.
type BenchResponse struct {
	Principal         string            `json:"principal"`
	Username          string            `json:"username"`
	Role              string            `json:"role"`
	Track             string            `json:"track"`
	SandboxID         string            `json:"sandbox_id"`
	Status            string            `json:"status"`
	ProvisioningStage string            `json:"provisioning_stage,omitempty"`
	OpenURL           string            `json:"open_url"`
	Storage           StorageMetrics    `json:"storage"`
	Runtime           RuntimeInfo       `json:"runtime"`
	Capabilities      BenchCapabilities `json:"capabilities"`
}

// BenchEvent is one SSE event emitted on GET /api/v1/me/bench/events.
type BenchEvent struct {
	ID         string `json:"-"`
	Event      string `json:"event"`
	SandboxID  string `json:"sandbox_id"`
	Stage      string `json:"stage"`
	Step       int    `json:"step"`
	TotalSteps int    `json:"total_steps"`
	Message    string `json:"message"`
}

// BenchSummary describes an owned or invited bench in GET /api/v1/me/benches.
type BenchSummary struct {
	SandboxID      string          `json:"sandbox_id"`
	OwnerPrincipal string          `json:"owner_principal"`
	OwnerUsername  string          `json:"owner_username"`
	Track          string          `json:"track"`
	Status         string          `json:"status"`
	Relationship   string          `json:"relationship"` // "owner" or "collaborator"
	SwitchPath     string          `json:"switch_path"`
	Storage        *StorageMetrics `json:"storage,omitempty"`
	Toolchains     []string        `json:"toolchains,omitempty"`
}

// InviteRecord describes an active single-origin invite link.
type InviteRecord struct {
	ChannelAccess string `json:"channel_access,omitempty"`
	UntilRevoked  bool   `json:"until_revoked,omitempty"`
	ChannelID     string `json:"channel_id,omitempty"`
	Recipient     string `json:"recipient,omitempty"`
	OwnerUsername string `json:"owner_username,omitempty"`
	Outgoing      bool   `json:"outgoing,omitempty"`

	InviteID  string    `json:"invite_id"`
	SandboxID string    `json:"sandbox_id"`
	JoinPath  string    `json:"join_path"`
	Label     string    `json:"label,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	MaxUses   int       `json:"max_uses"`
	Uses      int       `json:"uses"`
}

// BenchesResponse is returned by GET /api/v1/me/benches.
type BenchesResponse struct {
	ChatResume      *ChatLocation     `json:"chat_resume,omitempty"`
	Collaborators   map[string]string `json:"collaborators,omitempty"`
	ChannelInvites  []InviteRecord    `json:"channel_invites,omitempty"`
	ActiveSandboxID string            `json:"active_sandbox_id,omitempty"`
	Owned           []BenchSummary    `json:"owned"`
	Invited         []BenchSummary    `json:"invited"`
	Invites         []InviteRecord    `json:"invites"`
}

// CreateInviteRequest is accepted by POST /api/v1/me/invites.
type CreateInviteRequest struct {
	ChannelAccess string `json:"channel_access,omitempty"`
	ChannelExpiry string `json:"channel_expiry,omitempty"`
	ChannelID     string `json:"channel_id,omitempty"`
	Recipient     string `json:"recipient,omitempty"`
	Label         string `json:"label,omitempty"`
	TTLSeconds    int    `json:"ttl_seconds,omitempty"`
	MaxUses       int    `json:"max_uses,omitempty"`
}

// RouterKeySummary exposes non-secret metadata for a user's scoped router API key.
type RouterKeySummary struct {
	KeyID         string     `json:"key_id"`
	Label         string     `json:"label"`
	AllowedModels []string   `json:"allowed_models"`
	Status        string     `json:"status"`
	CreatedAt     time.Time  `json:"created_at"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
}

// CapabilitiesResponse is returned by GET /api/v1/me/capabilities.
type CapabilitiesResponse struct {
	MemoryEnrolled  bool               `json:"memory_enrolled"`
	MemoryBankID    string             `json:"memory_bank_id,omitempty"`
	AvailableModels []string           `json:"available_models"`
	RouterKeys      []RouterKeySummary `json:"router_keys"`
	DeviceLoginURL  string             `json:"device_login_url,omitempty"`
	AccountURL      string             `json:"account_url,omitempty"`
	CLIDownloadURL  string             `json:"cli_download_url,omitempty"`
}

// SessionResponse is returned by GET /api/v1/me/session.
type SessionResponse struct {
	Principal  string    `json:"principal"`
	Username   string    `json:"username"`
	Role       string    `json:"role"`
	SID        string    `json:"sid"`
	Epoch      string    `json:"epoch"`
	SessionExp int64     `json:"session_exp"`
	CSRFToken  string    `json:"csrf_token"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// SignOutResponse is returned by POST /api/v1/me/signout.
type SignOutResponse struct {
	SignedOut bool   `json:"signed_out"`
	LogoutURL string `json:"logout_url,omitempty"`
}

// CreateRouterKeyRequest is accepted by POST /api/v1/me/capabilities/router-keys.
type CreateRouterKeyRequest struct {
	Label         string   `json:"label"`
	AllowedModels []string `json:"allowed_models"`
}

// CreateRouterKeyResponse is returned by POST /api/v1/me/capabilities/router-keys.
type CreateRouterKeyResponse struct {
	Key          RouterKeySummary `json:"key"`
	PlaintextKey string           `json:"plaintext_key"`
}

// UpdateRouterKeyModelsRequest is accepted by PATCH /api/v1/me/capabilities/router-keys/{key_id}.
type UpdateRouterKeyModelsRequest struct {
	AllowedModels []string `json:"allowed_models"`
}

// RevokeRouterKeyResponse is returned by DELETE /api/v1/me/capabilities/router-keys/{key_id}.
type RevokeRouterKeyResponse struct {
	KeyID  string `json:"key_id"`
	Status string `json:"status"`
}

// MemoryProfileResponse is returned by GET and PUT /api/v1/me/capabilities/memory.
type MemoryProfileResponse struct {
	BankID    string     `json:"bank_id,omitempty"`
	Enrolled  bool       `json:"enrolled"`
	Content   string     `json:"content"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// UpdateMemoryProfileRequest is accepted by PUT /api/v1/me/capabilities/memory.
type UpdateMemoryProfileRequest struct {
	BankID  string `json:"bank_id,omitempty"`
	Content string `json:"content"`
}

// BenchService implements backend operations for /api/v1/me/* bench endpoints.
type BenchService interface {
	GetMyBench(ctx context.Context, caller Caller) (BenchResponse, error)
	SubscribeBenchEvents(ctx context.Context, caller Caller, lastEventID string) (<-chan BenchEvent, error)
	ListMyBenches(ctx context.Context, caller Caller) (BenchesResponse, error)
	JoinBench(ctx context.Context, caller Caller, sandboxID, code string) error
	RemoveCollaborator(ctx context.Context, caller Caller, principal string) error
	CreateInvite(ctx context.Context, caller Caller, req CreateInviteRequest) (InviteRecord, error)
	RevokeInvite(ctx context.Context, caller Caller, inviteID string) error
	GetMyCapabilities(ctx context.Context, caller Caller) (CapabilitiesResponse, error)
}

// CapabilitiesMutationService is an optional extension interface implemented by
// BenchService backends that support router key and personal memory mutations.
type CapabilitiesMutationService interface {
	CreateRouterKey(ctx context.Context, caller Caller, req CreateRouterKeyRequest) (CreateRouterKeyResponse, error)
	UpdateRouterKeyModels(ctx context.Context, caller Caller, keyID string, req UpdateRouterKeyModelsRequest) (RouterKeySummary, error)
	RevokeRouterKey(ctx context.Context, caller Caller, keyID string) (RevokeRouterKeyResponse, error)
	GetMyMemory(ctx context.Context, caller Caller) (MemoryProfileResponse, error)
	UpdateMyMemory(ctx context.Context, caller Caller, req UpdateMemoryProfileRequest) (MemoryProfileResponse, error)
}

// ScopedBenchService is an optional extension interface implemented by BenchService
// backends that resolve an explicitly authorized target bench (?bench_id= or verified cookie).
type ScopedBenchService interface {
	GetBenchByID(ctx context.Context, caller Caller, benchID string) (BenchResponse, error)
	SubscribeBenchEventsForBench(ctx context.Context, caller Caller, benchID, lastEventID string) (<-chan BenchEvent, error)
}

type apiRouteSpec struct {
	Method    string
	Path      string
	Scope     string
	Transport string
	CSRF      bool
}

var meAPIRoutes = []apiRouteSpec{
	{Method: http.MethodPost, Path: "/me/chat-state", Scope: "member", CSRF: true},
	{Method: http.MethodGet, Path: "/me/session", Scope: "member"},
	{Method: http.MethodPost, Path: "/me/signout", Scope: "member", CSRF: true},
	{Method: http.MethodGet, Path: "/me/bench", Scope: "member"},
	{Method: http.MethodGet, Path: "/me/bench/events", Scope: "member", Transport: "sse"},
	{Method: http.MethodGet, Path: "/me/benches", Scope: "member"},
	{Method: http.MethodDelete, Path: "/me/benches/collaborators/{principal}", Scope: "member", CSRF: true},
	{Method: http.MethodPost, Path: "/me/benches/join", Scope: "member", CSRF: true},
	{Method: http.MethodPost, Path: "/me/invites", Scope: "member", CSRF: true},
	{Method: http.MethodDelete, Path: "/me/invites/{invite_id}", Scope: "member", CSRF: true},
	{Method: http.MethodGet, Path: "/me/capabilities", Scope: "member"},
	{Method: http.MethodPost, Path: "/me/capabilities/router-keys", Scope: "member", CSRF: true},
	{Method: http.MethodPatch, Path: "/me/capabilities/router-keys/{key_id}", Scope: "member", CSRF: true},
	{Method: http.MethodDelete, Path: "/me/capabilities/router-keys/{key_id}", Scope: "member", CSRF: true},
	{Method: http.MethodGet, Path: "/me/capabilities/memory", Scope: "member"},
	{Method: http.MethodPut, Path: "/me/capabilities/memory", Scope: "member", CSRF: true},
	{Method: http.MethodGet, Path: "/me/state/prds", Scope: "member"},
	{Method: http.MethodGet, Path: "/me/state/tasks", Scope: "member"},
	{Method: http.MethodGet, Path: "/me/swarms", Scope: "member"},
	{Method: http.MethodPost, Path: "/me/swarms", Scope: "member", CSRF: true},
	{Method: http.MethodGet, Path: "/me/swarms/{swarm_id}", Scope: "member"},
	{Method: http.MethodGet, Path: "/me/swarms/{swarm_id}/board/events", Scope: "member", Transport: "sse"},
	{Method: http.MethodPost, Path: "/me/swarms/{swarm_id}/board/posts", Scope: "member", CSRF: true},
	{Method: http.MethodPost, Path: "/me/swarms/{swarm_id}/members", Scope: "member", CSRF: true},
	{Method: http.MethodGet, Path: "/me/swarms/{swarm_id}/project", Scope: "member"},
	{Method: http.MethodPost, Path: "/me/swarms/{swarm_id}/project", Scope: "member", CSRF: true},
	{Method: http.MethodGet, Path: "/me/swarms/{swarm_id}/replay", Scope: "member"},
}

func registeredAPIRoutes() []apiRouteSpec {
	out := make([]apiRouteSpec, 0, len(meAPIRoutes)+len(adminAPIRoutes))
	out = append(out, meAPIRoutes...)
	out = append(out, adminAPIRoutes...)
	return out
}

// Config configures the Anvil Bench Control API and embedded static web server.
type Config struct {
	ChatState *ChatStateStore
	// PublicOrigin is the canonical HTTPS origin serving the Operate shell (e.g. https://bench.example.test).
	PublicOrigin string

	// PublicHost optionally specifies the expected Host header; must match PublicOrigin if both are set.
	PublicHost string

	// RuntimeOrigin is the runtime viewport origin permitted in CSP frame-src.
	// Defaults to PublicOrigin (single-origin /_runtime/ with frame-src 'self').
	RuntimeOrigin string

	// LogoutURL optionally specifies an HTTPS logout URL returned by POST /api/v1/me/signout.
	LogoutURL string

	// ResourceID is the expected acai1 resource claim (default "bench").
	ResourceID string

	// ACAIVerifier verifies X-Anvil-Connect-Identity headers using the dedicated per-resource key (required).
	ACAIVerifier *crypto.ACAI1Verifier

	// TargetCookieCodec optionally verifies HMAC-SHA256 signatures on __Host-roam-target (hrt1)
	// fallback cookies when ?bench_id= is omitted.
	TargetCookieCodec *crypto.HRT1Codec

	// CSRFSecret optionally supplies a >=32-byte HMAC-SHA256 secret for CSRF tokens.
	// If empty, a fresh 32-byte CSPRNG secret is generated at startup.
	CSRFSecret []byte

	// CSRFTTL bounds CSRF token lifetime (default 12h, always capped by acai1 session_exp).
	CSRFTTL time.Duration

	// ProtectedOperatorPrincipal optionally names the primary operator principal that
	// cannot be deleted, disabled, or demoted through admin endpoints.
	ProtectedOperatorPrincipal string

	// BenchService handles /api/v1/me/{bench,bench/events,benches,invites,capabilities}.
	BenchService BenchService

	// CapabilitiesService optionally handles router-key and personal-memory mutations.
	// When nil, BenchService is checked for CapabilitiesMutationService implementation.
	CapabilitiesService CapabilitiesMutationService

	// AdminService handles /api/v1/admin/{users,approvals,fleet,sandboxes/*/action}.
	AdminService AdminService

	// HealthService handles /api/v1/admin/health.
	HealthService HealthService

	// SwarmBridge proxies /api/v1/me/state/* and /api/v1/me/swarms* to the caller's bench.
	SwarmBridge *swarmbridge.Bridge

	// AuditRecorder records mutations and admin actions (e.g. *db.Store).
	AuditRecorder AuditRecorder

	// RevocationChecker optionally checks whether a verified principal is revoked.
	RevocationChecker func(ctx context.Context, principal string) (revoked bool, reason string)

	// UsernameLookup optionally resolves a verified principal to a display username.
	UsernameLookup func(ctx context.Context, principal string) string

	// WebFS optionally overrides the embedded web/dist filesystem (defaults to web.SubDistFS()).
	WebFS fs.FS

	// AllowAnonymousStatic permits unauthenticated GET/HEAD requests to non-/api/* static files
	// when explicitly enabled (e.g. local static preview). Defaults to false (fail-closed acai1 everywhere).
	// /api/* routes ALWAYS require valid acai1 regardless of this setting.
	AllowAnonymousStatic bool

	// MaxBodyBytes bounds JSON mutation bodies handled directly by bench-api (default 64 KiB, 200 KiB for escaped chat state).
	MaxBodyBytes int64

	// SSEHeartbeatInterval sets the keepalive interval for /api/v1/me/bench/events (default 15s).
	SSEHeartbeatInterval time.Duration

	// Now overrides time.Now for deterministic testing.
	Now func() time.Time

	// Logger receives internal diagnostic logs without exposing secrets to clients.
	Logger *slog.Logger
}

// Server implements the anvil-bench api HTTP/SSE handler and embedded static UI server.
type Server struct {
	chatState     *ChatStateStore
	publicOrigin  string
	publicHost    string
	runtimeOrigin string
	logoutURL     string
	resourceID    string

	acaiVerifier      *crypto.ACAI1Verifier
	targetCookieCodec *crypto.HRT1Codec
	csrf              *CSRFManager

	protectedOperatorPrincipal string
	benchService               BenchService
	capabilitiesService        CapabilitiesMutationService
	scopedBenchService         ScopedBenchService
	adminService               AdminService
	healthService              HealthService
	swarmBridge                *swarmbridge.Bridge
	audit                      AuditRecorder
	revocationChecker          func(ctx context.Context, principal string) (bool, string)
	usernameLookup             func(ctx context.Context, principal string) string

	webFS                fs.FS
	allowAnonymousStatic bool
	maxBodyBytes         int64
	chatBodyBytes        int64
	sseHeartbeatInterval time.Duration
	now                  func() time.Time
	logger               *slog.Logger

	baseCtx       context.Context
	baseCancel    context.CancelFunc
	closeOnce     sync.Once
	activeStreams atomic.Int64
}

// ValidateLoopbackListenAddr strictly validates that addr binds only a literal
// loopback IP address (127.0.0.1 or ::1) and an explicit port in 1..65535.
// Wildcard binds (0.0.0.0, ::, empty host), hostnames (including "localhost"),
// and non-loopback IPs are rejected fail-closed.
func ValidateLoopbackListenAddr(addr string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", fmt.Errorf("%w: listen address is required", ErrInvalidConfig)
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid listen address %q: %v", ErrInvalidConfig, addr, err)
	}
	if host == "" {
		return "", fmt.Errorf("%w: listen address %q must specify an explicit loopback IP (127.0.0.1 or ::1)", ErrInvalidConfig, addr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("%w: listen host %q must be a literal loopback IP (127.0.0.1 or ::1)", ErrInvalidConfig, host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("%w: listen port %q must be in 1..65535", ErrInvalidConfig, portStr)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

// NewHTTPServer constructs a hardened loopback-only *http.Server for anvil-bench api.
func NewHTTPServer(listenAddr string, handler http.Handler) (*http.Server, error) {
	if handler == nil {
		return nil, fmt.Errorf("%w: HTTP handler is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = DefaultListenAddr
	}
	validatedAddr, err := ValidateLoopbackListenAddr(listenAddr)
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Addr:              validatedAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}, nil
}

// LoadPerResourceHMACKey securely reads a dedicated 0600 per-resource HMAC key file
// without following symlinks, refusing group/world-readable permissions and rejecting
// shared multi-resource gateway.env files.
func LoadPerResourceHMACKey(filePath string) ([]byte, error) {
	if strings.TrimSpace(filePath) == "" || strings.IndexByte(filePath, 0) >= 0 {
		return nil, fmt.Errorf("%w: invalid HMAC key path", ErrInvalidConfig)
	}
	if strings.EqualFold(filepath.Base(filePath), "gateway.env") {
		return nil, fmt.Errorf("%w: shared gateway.env is forbidden; use a dedicated per-resource 0600 key file", ErrInvalidConfig)
	}

	raw, err := readStrictSecretFile(filePath, maxKeyFileBytes)
	if err != nil {
		return nil, err
	}
	return parsePerResourceKeyMaterial(raw)
}

// NewServer constructs a validated anvil-bench api Server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.ACAIVerifier == nil {
		return nil, fmt.Errorf("%w: ACAIVerifier is required", ErrInvalidConfig)
	}

	publicOrigin, publicHost, err := normalizeOriginAndHost(cfg.PublicOrigin, cfg.PublicHost)
	if err != nil {
		return nil, err
	}

	runtimeOrigin := strings.TrimSpace(cfg.RuntimeOrigin)
	if runtimeOrigin == "" {
		runtimeOrigin = publicOrigin
	}
	runtimeOrigin, _, err = normalizeOriginAndHost(runtimeOrigin, "")
	if err != nil {
		return nil, fmt.Errorf("%w: invalid RuntimeOrigin: %v", ErrInvalidConfig, err)
	}

	logoutURL, err := validateOptionalHTTPSURL("LogoutURL", cfg.LogoutURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}

	resourceID := strings.TrimSpace(cfg.ResourceID)
	if resourceID == "" {
		resourceID = DefaultResourceID
	}
	if !isSafeIdentifier(resourceID, 128) {
		return nil, fmt.Errorf("%w: invalid ResourceID %q", ErrInvalidConfig, resourceID)
	}

	if cfg.ProtectedOperatorPrincipal != "" && !db.IsValidPrincipalID(cfg.ProtectedOperatorPrincipal) {
		return nil, fmt.Errorf("%w: ProtectedOperatorPrincipal must match human:<64-lowercase-hex>", ErrInvalidConfig)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	csrfMgr, err := NewCSRFManager(cfg.CSRFSecret, publicOrigin, cfg.CSRFTTL, nowFn)
	if err != nil {
		return nil, err
	}

	webFS := cfg.WebFS
	if webFS == nil {
		sub, err := web.SubDistFS()
		if err != nil {
			return nil, fmt.Errorf("%w: load embedded web/dist: %v", ErrInvalidConfig, err)
		}
		webFS = sub
	}

	maxBodyBytes, chatBodyBytes := cfg.MaxBodyBytes, cfg.MaxBodyBytes
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
		// Up to six JSON bytes per decoded byte, plus navigation fields.
		chatBodyBytes = 200 << 10
	}

	heartbeat := cfg.SSEHeartbeatInterval
	if heartbeat <= 0 {
		heartbeat = DefaultSSEHeartbeatInterval
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	capSvc := cfg.CapabilitiesService
	if capSvc == nil && cfg.BenchService != nil {
		if impl, ok := cfg.BenchService.(CapabilitiesMutationService); ok {
			capSvc = impl
		}
	}
	var scopedBenchSvc ScopedBenchService
	if cfg.BenchService != nil {
		if impl, ok := cfg.BenchService.(ScopedBenchService); ok {
			scopedBenchSvc = impl
		}
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())

	return &Server{
		publicOrigin:               publicOrigin,
		publicHost:                 publicHost,
		runtimeOrigin:              runtimeOrigin,
		logoutURL:                  logoutURL,
		resourceID:                 resourceID,
		acaiVerifier:               cfg.ACAIVerifier,
		targetCookieCodec:          cfg.TargetCookieCodec,
		csrf:                       csrfMgr,
		protectedOperatorPrincipal: cfg.ProtectedOperatorPrincipal,
		chatState:                  cfg.ChatState,
		benchService:               cfg.BenchService,
		capabilitiesService:        capSvc,
		scopedBenchService:         scopedBenchSvc,
		adminService:               cfg.AdminService,
		healthService:              cfg.HealthService,
		swarmBridge:                cfg.SwarmBridge,
		audit:                      cfg.AuditRecorder,
		revocationChecker:          cfg.RevocationChecker,
		usernameLookup:             cfg.UsernameLookup,
		webFS:                      webFS,
		allowAnonymousStatic:       cfg.AllowAnonymousStatic,
		maxBodyBytes:               maxBodyBytes,
		chatBodyBytes:              chatBodyBytes,
		sseHeartbeatInterval:       heartbeat,
		now:                        nowFn,
		logger:                     logger,
		baseCtx:                    baseCtx,
		baseCancel:                 baseCancel,
	}, nil
}

// Close cancels active SSE streams owned by the server.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.baseCancel()
	})
	return nil
}

// ActiveSSEStreams returns the number of currently active /api/v1/me/bench/events SSE streams.
func (s *Server) ActiveSSEStreams() int64 {
	if s == nil {
		return 0
	}
	return s.activeStreams.Load()
}

// ServeHTTP authenticates every request via acai1, enforces CSRF on all mutations,
// enforces server-side admin authorization on /api/v1/admin/*, routes Control API
// and swarmbridge endpoints, and serves embedded web/dist/ with strict single-origin CSP.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Require exact public Host match before touching the replay cache.
	if r.Host != s.publicHost {
		writeAPIError(w, http.StatusUnauthorized, "invalid_host", "request host does not match configured public host")
		return
	}

	// 2. Validate canonical origin-form request target before verification.
	rawTarget := extractRawRequestTarget(r)
	if err := validateRequestTarget(rawTarget); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_target", "unsafe or malformed request target")
		return
	}

	apiPath := isAPIPath(r.URL.Path)
	internalProxyPath := isInternalProxyPath(r.URL.Path)

	// 3. Verify X-Anvil-Connect-Identity (acai1) unless static anonymous access is explicitly enabled.
	var claims *crypto.ACAI1Claims
	acaiValues := r.Header.Values(crypto.ACAI1HeaderName)
	if apiPath || internalProxyPath || !s.allowAnonymousStatic || len(acaiValues) > 0 {
		if len(acaiValues) != 1 {
			writeAPIError(w, http.StatusUnauthorized, "missing_identity", "missing or duplicate connect identity header")
			return
		}
		verified, err := s.acaiVerifier.Verify(acaiValues[0], crypto.ACAI1VerifyRequest{
			Resource:     s.resourceID,
			Host:         r.Host,
			Method:       r.Method,
			TargetSHA256: crypto.TargetSHA256(rawTarget),
		})
		if err != nil {
			if errors.Is(err, crypto.ErrReplayCacheFull) {
				w.Header().Set("Retry-After", "5")
				writeAPIError(w, http.StatusServiceUnavailable, "replay_cache_full", "identity replay protection temporarily saturated")
				return
			}
			if errors.Is(err, crypto.ErrReplayScopeQuotaExceeded) {
				w.Header().Set("Retry-After", "5")
				writeAPIError(w, http.StatusTooManyRequests, "replay_quota_exceeded", "too many live identity assertions for this subject")
				return
			}
			writeAPIError(w, http.StatusUnauthorized, "invalid_identity", "identity verification failed")
			return
		}
		claims = verified
	}

	// 4. Unconditionally strip connect/roam identity headers immediately after verification.
	r.Header.Del(crypto.ACAI1HeaderName)
	r.Header.Del(crypto.ARI1HeaderName)

	// 5. Enforce revocation checks when authenticated.
	var caller Caller
	if claims != nil {
		if s.revocationChecker != nil {
			if revoked, _ := s.revocationChecker(r.Context(), claims.Sub); revoked {
				writeAPIError(w, http.StatusForbidden, "revoked", "session has been revoked")
				return
			}
		}
		username := ""
		if s.usernameLookup != nil {
			username = strings.TrimSpace(s.usernameLookup(r.Context(), claims.Sub))
		}
		if username == "" {
			username = fallbackUsernameFromSub(claims.Sub)
		}
		caller = Caller{
			Principal:  claims.Sub,
			Username:   username,
			Role:       claims.Role,
			SID:        claims.SID,
			Epoch:      claims.Epoch,
			PG:         claims.PG,
			SG:         claims.SG,
			SessionExp: claims.SessionExp,
		}
	}

	// 6. Never serve /_anvil/*, /_pi-roam/*, /_runtime/*, or /chord/* via SPA fallback.
	if internalProxyPath {
		writeAPIError(w, http.StatusNotFound, "not_found", "unknown API endpoint")
		return
	}

	// 7. Route /api/* exclusively through the Control API (never SPA fallback).
	if apiPath {
		s.serveAPI(w, r, claims, caller)
		return
	}

	// 8. Serve embedded web/dist/ static files and SPA fallback.
	// CSRF cookies/headers are attached strictly on non-cacheable HTML responses
	// (never on publicly cacheable /assets/* responses).
	s.serveStatic(w, r, claims)
}

func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims, caller Caller) {
	// Baseline strict security headers on EVERY /api/* response.
	setAPISecurityHeaders(w)

	if claims == nil {
		writeAPIError(w, http.StatusUnauthorized, "missing_identity", "authenticated identity is required")
		return
	}

	if !strings.HasPrefix(r.URL.Path, apiBasePath+"/") {
		writeAPIError(w, http.StatusNotFound, "not_found", "unknown API endpoint")
		return
	}

	// Server-side admin gate BEFORE CSRF or body parsing so non-admin callers on
	// ANY /api/v1/admin/* route always receive 403 admin_required with zero leaks.
	if r.URL.Path == apiBasePath+"/admin" || strings.HasPrefix(r.URL.Path, apiBasePath+"/admin/") {
		if caller.Role != "admin" {
			s.recordAudit(r.Context(), caller.Principal, "admin.access", "", "denied", map[string]any{
				"method": r.Method,
				"path":   r.URL.Path,
				"reason": "admin_role_required",
			})
			writeAPIError(w, http.StatusForbidden, "admin_required", "administrator privileges are required")
			return
		}
	}

	// Enforce CSRF on ALL mutating methods (POST/PATCH/PUT/DELETE) BEFORE dispatching any handler.
	if isMutatingMethod(r.Method) {
		if errCode, errMsg, err := s.csrf.ValidateRequest(r, claims); err != nil {
			s.recordAudit(r.Context(), caller.Principal, "csrf.reject", "", "denied", map[string]any{
				"method": r.Method,
				"path":   r.URL.Path,
				"reason": errCode,
			})
			writeAPIError(w, http.StatusForbidden, errCode, errMsg)
			return
		}
	} else if r.Method == http.MethodGet || r.Method == http.MethodHead {
		// Expose signed CSRF token via header and cookie on safe GET requests
		// (skip SSE routes and /me/session, which attaches once in handleMe).
		if !isSSERoute(r.URL.Path) && r.URL.Path != apiBasePath+"/me/session" {
			_, _, _ = s.csrf.Attach(w, r, claims)
		}
	}

	// Dispatch /api/v1/admin/*
	if strings.HasPrefix(r.URL.Path, apiBasePath+"/admin/") {
		s.handleAdmin(w, r, caller)
		return
	}

	// Dispatch /api/v1/me/*
	if strings.HasPrefix(r.URL.Path, apiBasePath+"/me/") {
		s.handleMe(w, r, claims, caller)
		return
	}

	writeAPIError(w, http.StatusNotFound, "not_found", "unknown API endpoint")
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims, caller Caller) {
	rel := strings.TrimPrefix(r.URL.Path, apiBasePath+"/me")

	// Delegate /api/v1/me/state/* and /api/v1/me/swarms* to injected swarmbridge.Bridge.
	if strings.HasPrefix(rel, "/state/") || rel == "/swarms" || strings.HasPrefix(rel, "/swarms/") {
		s.handleSwarmBridge(w, r, caller)
		return
	}

	switch {
	case rel == "/chat-state":
		s.handleChatState(w, r, caller)
	case rel == "/session":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/session")
			return
		}
		token, exp, err := s.csrf.Attach(w, r, claims)
		if err != nil {
			writeAPIError(w, http.StatusUnauthorized, "session_expired", "session has expired")
			return
		}
		writeAPIJSON(w, r, http.StatusOK, SessionResponse{
			Principal:  caller.Principal,
			Username:   caller.Username,
			Role:       caller.Role,
			SID:        caller.SID,
			Epoch:      caller.Epoch,
			SessionExp: caller.SessionExp,
			CSRFToken:  token,
			ExpiresAt:  exp,
		})

	case rel == "/signout":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/signout")
			return
		}
		s.handleMeSignOut(w, r, caller)

	case rel == "/bench":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/bench")
			return
		}
		s.handleMeBench(w, r, caller)

	case rel == "/bench/events":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/bench/events")
			return
		}
		s.handleMeBenchEvents(w, r, caller)

	case strings.HasPrefix(rel, "/benches/collaborators/"):
		principal := strings.TrimPrefix(rel, "/benches/collaborators/")
		if !db.IsValidPrincipalID(principal) {
			writeAPIError(w, 400, "invalid_request", "Invalid collaborator.")
			return
		}
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", http.MethodDelete)
			writeAPIError(w, 405, "method_not_allowed", "Expected DELETE.")
			return
		}
		if s.benchService == nil {
			writeAPIError(w, 503, "backend_unavailable", "Bench service unavailable.")
			return
		}
		if err := s.benchService.RemoveCollaborator(r.Context(), caller, principal); err != nil {
			s.writeBackendError(w, err)
			return
		}
		writeAPIJSON(w, r, http.StatusOK, map[string]bool{"removed": true})
	case rel == "/benches/join":
		if s.benchService == nil {
			writeAPIError(w, 503, "backend_unavailable", "Bench service unavailable.")
			return
		}
		if r.Method != http.MethodPost {
			writeAPIError(w, 405, "method_not_allowed", "Expected POST")
			return
		}
		fields, ok := s.readStrictJSONBody(w, r, map[string]struct{}{"join_path": {}}, false)
		if !ok {
			return
		}
		path, err := decodeStrictString(fields["join_path"])
		parts := strings.Split(path, "/")
		if err != nil || len(parts) != 5 || parts[0] != "" || parts[1] != "_anvil" || parts[2] != "join" || !isSafeSandboxID(parts[3]) || len(parts[4]) != 32 || !isSafePathSegment(parts[4]) {
			writeAPIError(w, 400, "invalid_request", "Choose a valid bench invitation.")
			return
		}
		if err := s.benchService.JoinBench(r.Context(), caller, parts[3], parts[4]); err != nil {
			s.writeBackendError(w, err)
			return
		}
		writeAPIJSON(w, r, http.StatusOK, map[string]string{"sandbox_id": parts[3]})
	case rel == "/benches":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/benches")
			return
		}
		s.handleMeBenches(w, r, caller)

	case rel == "/invites":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/invites")
			return
		}
		s.handleMeCreateInvite(w, r, caller)

	case strings.HasPrefix(rel, "/invites/"):
		inviteID := strings.TrimPrefix(rel, "/invites/")
		if strings.Contains(inviteID, "/") || !isSafePathSegment(inviteID) {
			writeAPIError(w, http.StatusBadRequest, "invalid_invite_id", "invalid invite identifier")
			return
		}
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/invites/{invite_id}")
			return
		}
		s.handleMeRevokeInvite(w, r, caller, inviteID)

	case rel == "/capabilities":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/capabilities")
			return
		}
		s.handleMeCapabilities(w, r, caller)

	case rel == "/capabilities/router-keys":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/capabilities/router-keys")
			return
		}
		s.handleMeCreateRouterKey(w, r, caller)

	case strings.HasPrefix(rel, "/capabilities/router-keys/"):
		keyID := strings.TrimPrefix(rel, "/capabilities/router-keys/")
		if strings.Contains(keyID, "/") || !isSafePathSegment(keyID) {
			writeAPIError(w, http.StatusBadRequest, "invalid_key_id", "invalid router key identifier")
			return
		}
		switch r.Method {
		case http.MethodPatch:
			s.handleMeUpdateRouterKeyModels(w, r, caller, keyID)
		case http.MethodDelete:
			s.handleMeRevokeRouterKey(w, r, caller, keyID)
		default:
			w.Header().Set("Allow", "PATCH, DELETE")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/capabilities/router-keys/{key_id}")
		}

	case rel == "/capabilities/memory":
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.handleMeGetMemory(w, r, caller)
		case http.MethodPut:
			s.handleMeUpdateMemory(w, r, caller)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/me/capabilities/memory")
		}

	default:
		writeAPIError(w, http.StatusNotFound, "not_found", "unknown member API endpoint")
	}
}

func (s *Server) handleMeSignOut(w http.ResponseWriter, r *http.Request, caller Caller) {
	if _, ok := s.readStrictJSONBody(w, r, map[string]struct{}{}, false); !ok {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: false,
		SameSite: http.SameSiteStrictMode,
	})
	s.recordAudit(r.Context(), caller.Principal, "session.signout", "", "success", map[string]any{
		"sid": caller.SID,
	})
	writeAPIJSON(w, r, http.StatusOK, SignOutResponse{
		SignedOut: true,
		LogoutURL: s.logoutURL,
	})
}

func (s *Server) handleMeBench(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.benchService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "bench service is not configured")
		return
	}

	targetBenchID, matchedSummary, ok := s.resolveAuthorizedTargetBench(w, r, caller)
	if !ok {
		return
	}

	var (
		resp BenchResponse
		err  error
	)
	if targetBenchID != "" {
		if s.scopedBenchService != nil {
			resp, err = s.scopedBenchService.GetBenchByID(r.Context(), caller, targetBenchID)
		} else if matchedSummary != nil && matchedSummary.OwnerPrincipal == caller.Principal {
			resp, err = s.benchService.GetMyBench(r.Context(), caller)
		} else if matchedSummary != nil {
			resp = s.benchResponseFromSummary(caller, *matchedSummary)
		} else {
			err = ErrForbidden
		}
	} else {
		resp, err = s.benchService.GetMyBench(r.Context(), caller)
	}
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	if resp.Principal == "" {
		resp.Principal = caller.Principal
	}
	if resp.Username == "" {
		resp.Username = caller.Username
	}
	if resp.Role == "" {
		resp.Role = caller.Role
	}
	if resp.OpenURL == "" {
		resp.OpenURL = s.publicOrigin + "/"
	}
	if resp.Runtime.Toolchains == nil {
		resp.Runtime.Toolchains = []string{}
	}
	if resp.Runtime.UI.EmbedURL == "" {
		resp.Runtime.UI.EmbedURL = s.runtimeOrigin + "/_runtime/"
	}
	writeAPIJSON(w, r, http.StatusOK, resp)
}

func (s *Server) handleMeBenchEvents(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.benchService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "bench service is not configured")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeAPIError(w, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support SSE streaming")
		return
	}

	rawIDs := r.Header.Values("Last-Event-ID")
	if len(rawIDs) > 1 {
		writeAPIError(w, http.StatusBadRequest, "invalid_header", "duplicate Last-Event-ID header")
		return
	}
	lastEventID := ""
	if len(rawIDs) == 1 {
		id, err := sanitizeLastEventID(rawIDs[0])
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_header", err.Error())
			return
		}
		lastEventID = id
	}

	targetBenchID, matchedSummary, ok := s.resolveAuthorizedTargetBench(w, r, caller)
	if !ok {
		return
	}

	streamCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stopBridge := context.AfterFunc(s.baseCtx, cancel)
	defer stopBridge()

	var (
		events <-chan BenchEvent
		err    error
	)
	if targetBenchID != "" && s.scopedBenchService != nil {
		events, err = s.scopedBenchService.SubscribeBenchEventsForBench(streamCtx, caller, targetBenchID, lastEventID)
	} else if targetBenchID != "" && matchedSummary != nil && matchedSummary.OwnerPrincipal != caller.Principal {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "scoped bench event streaming is not configured")
		return
	} else {
		events, err = s.benchService.SubscribeBenchEvents(streamCtx, caller, lastEventID)
	}
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	if events == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "bench event stream unavailable")
		return
	}

	s.activeStreams.Add(1)
	defer s.activeStreams.Add(-1)

	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream")
	hdr.Set("Cache-Control", "no-cache, no-store")
	hdr.Set("X-Accel-Buffering", "no")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ticker := time.NewTicker(s.sseHeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-streamCtx.Done():
			return
		case evt, open := <-events:
			if !open {
				return
			}
			if err := writeSSEEvent(w, evt); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeSSEEvent(w io.Writer, evt BenchEvent) error {
	eventName := strings.TrimSpace(evt.Event)
	if eventName == "" {
		eventName = "provisioning_progress"
		evt.Event = eventName
	}
	if strings.ContainsAny(eventName, "\r\n") {
		eventName = "provisioning_progress"
		evt.Event = eventName
	}

	payload, err := json.Marshal(evt)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	if id, idErr := sanitizeLastEventID(evt.ID); idErr == nil && id != "" {
		buf.WriteString("id: ")
		buf.WriteString(id)
		buf.WriteByte('\n')
	}
	buf.WriteString("event: ")
	buf.WriteString(eventName)
	buf.WriteByte('\n')
	buf.WriteString("data: ")
	buf.Write(payload)
	buf.WriteString("\n\n")
	_, err = w.Write(buf.Bytes())
	return err
}

func (s *Server) handleMeBenches(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.benchService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "bench service is not configured")
		return
	}
	resp, err := s.benchService.ListMyBenches(r.Context(), caller)
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	if resp.Owned == nil {
		resp.Owned = []BenchSummary{}
	}
	if resp.Invited == nil {
		resp.Invited = []BenchSummary{}
	}
	if resp.Invites == nil {
		resp.Invites = []InviteRecord{}
	}
	if cookieBench := s.extractTargetCookieBenchID(r, caller); cookieBench != "" {
		if _, authorized := findAuthorizedBenchSummary(resp, caller, cookieBench); authorized {
			resp.ActiveSandboxID = cookieBench
		}
	}
	if s.chatState != nil {
		resp.ChatResume = &ChatLocation{}
		if account, err := s.chatState.read(caller.Principal); err == nil && account.Location.allowed(resp, caller) {
			resp.ChatResume = &account.Location
		}
	}
	writeAPIJSON(w, r, http.StatusOK, resp)
}

var allowedCreateInviteKeys = map[string]struct{}{
	"channel_id": {}, "recipient": {}, "channel_access": {}, "channel_expiry": {},
	"label":       {},
	"ttl_seconds": {},
	"max_uses":    {},
}

func (s *Server) handleMeCreateInvite(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.benchService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "bench service is not configured")
		return
	}

	fields, ok := s.readStrictJSONBody(w, r, allowedCreateInviteKeys, false)
	if !ok {
		return
	}

	req := CreateInviteRequest{}
	_, channel := fields["channel_id"]
	_, recipient := fields["recipient"]
	if channel || recipient {
		id, idErr := decodeStrictString(fields["channel_id"])
		name, nameErr := decodeStrictString(fields["recipient"])
		if !channel || !recipient || idErr != nil || nameErr != nil || id == "" || strings.TrimSpace(name) == "" || len(name) > 64 || len(id) > 64 || hasControlChars(name) || hasControlChars(id) {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "A channel and registered username are required")
			return
		}
		req.ChannelID = id
		req.Recipient = strings.TrimSpace(name)
	}
	if raw, ok := fields["channel_access"]; ok {
		access, err := decodeStrictString(raw)
		if err != nil || !channel || (access != "read" && access != "post" && access != "agents") {
			writeAPIError(w, 400, "invalid_request", "Choose read, post or agents for channel access")
			return
		}
		req.ChannelAccess = access
	}
	if raw, ok := fields["channel_expiry"]; ok {
		value, err := decodeStrictString(raw)
		_, hasTTL := fields["ttl_seconds"]
		_, parseErr := time.Parse(time.RFC3339, value)
		if err != nil || !channel || hasTTL || (value != "never" && parseErr != nil) {
			writeAPIError(w, 400, "invalid_request", "Use one channel expiration date or never")
			return
		}
		req.ChannelExpiry = value
	}
	if rawLabel, exists := fields["label"]; exists {
		label, err := decodeStrictString(rawLabel)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "label "+err.Error())
			return
		}
		if utf8.RuneCountInString(label) > 120 || hasControlChars(label) {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "label must be <= 120 printable characters")
			return
		}
		req.Label = strings.TrimSpace(label)
	}
	if rawTTL, exists := fields["ttl_seconds"]; exists {
		ttl, err := decodeStrictInt64(rawTTL)
		limit := int64(604800)
		if channel {
			limit = 30 * 86400
		}
		if err != nil || ttl < 60 || ttl > limit {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", fmt.Sprintf("ttl_seconds must be an integer in [60, %d]", limit))
			return
		}
		req.TTLSeconds = int(ttl)
	}
	if rawMax, exists := fields["max_uses"]; exists {
		maxUses, err := decodeStrictInt64(rawMax)
		if err != nil || maxUses < 1 || maxUses > 100 {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "max_uses must be an integer in [1, 100]")
			return
		}
		req.MaxUses = int(maxUses)
	}

	invite, err := s.benchService.CreateInvite(r.Context(), caller, req)
	if err != nil {
		s.recordAudit(r.Context(), caller.Principal, "invite.create", "", "error", map[string]any{
			"label": req.Label,
		})
		s.writeBackendError(w, err)
		return
	}

	s.recordAudit(r.Context(), caller.Principal, "invite.create", invite.SandboxID, "success", map[string]any{
		"invite_id": invite.InviteID,
		"max_uses":  invite.MaxUses,
	})
	writeAPIJSON(w, r, http.StatusCreated, invite)
}

func (s *Server) handleMeRevokeInvite(w http.ResponseWriter, r *http.Request, caller Caller, inviteID string) {
	if s.benchService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "bench service is not configured")
		return
	}

	if err := s.benchService.RevokeInvite(r.Context(), caller, inviteID); err != nil {
		s.recordAudit(r.Context(), caller.Principal, "invite.revoke", "", "error", map[string]any{
			"invite_id": inviteID,
		})
		s.writeBackendError(w, err)
		return
	}

	s.recordAudit(r.Context(), caller.Principal, "invite.revoke", "", "success", map[string]any{
		"invite_id": inviteID,
	})
	writeAPIJSON(w, r, http.StatusOK, map[string]any{
		"invite_id": inviteID,
		"revoked":   true,
	})
}

func (s *Server) handleMeCapabilities(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.benchService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "bench service is not configured")
		return
	}
	resp, err := s.benchService.GetMyCapabilities(r.Context(), caller)
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	if resp.AvailableModels == nil {
		resp.AvailableModels = []string{}
	}
	if resp.RouterKeys == nil {
		resp.RouterKeys = []RouterKeySummary{}
	}
	writeAPIJSON(w, r, http.StatusOK, resp)
}

var (
	allowedCreateRouterKeyKeys = map[string]struct{}{
		"label":          {},
		"allowed_models": {},
	}
	allowedUpdateRouterKeyModelsKeys = map[string]struct{}{
		"allowed_models": {},
	}
	allowedUpdateMemoryKeys = map[string]struct{}{
		"bank_id": {},
		"content": {},
	}
)

func (s *Server) handleMeCreateRouterKey(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.capabilitiesService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "capabilities mutation service is not configured")
		return
	}
	fields, ok := s.readStrictJSONBody(w, r, allowedCreateRouterKeyKeys, true)
	if !ok {
		return
	}

	rawLabel, exists := fields["label"]
	if !exists {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "label is required")
		return
	}
	label, err := decodeStrictString(rawLabel)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "label "+err.Error())
		return
	}
	label = strings.TrimSpace(label)
	if label == "" || utf8.RuneCountInString(label) > 120 || hasControlChars(label) {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "label must be 1..120 printable characters")
		return
	}

	rawModels, exists := fields["allowed_models"]
	if !exists {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "allowed_models is required")
		return
	}
	models, err := decodeStrictStringSlice(rawModels)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "allowed_models "+err.Error())
		return
	}
	if err := ValidateModelList("allowed_models", models, true); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	created, err := s.capabilitiesService.CreateRouterKey(r.Context(), caller, CreateRouterKeyRequest{
		Label:         label,
		AllowedModels: models,
	})
	if err != nil {
		s.recordAudit(r.Context(), caller.Principal, "capabilities.router_key.create", "", "error", map[string]any{
			"label":       label,
			"model_count": len(models),
		})
		s.writeBackendError(w, err)
		return
	}
	if created.Key.AllowedModels == nil {
		created.Key.AllowedModels = []string{}
	}
	s.recordAudit(r.Context(), caller.Principal, "capabilities.router_key.create", "", "success", map[string]any{
		"key_id":      created.Key.KeyID,
		"label":       created.Key.Label,
		"model_count": len(created.Key.AllowedModels),
	})
	writeAPIJSON(w, r, http.StatusCreated, created)
}

func (s *Server) handleMeUpdateRouterKeyModels(w http.ResponseWriter, r *http.Request, caller Caller, keyID string) {
	if s.capabilitiesService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "capabilities mutation service is not configured")
		return
	}
	fields, ok := s.readStrictJSONBody(w, r, allowedUpdateRouterKeyModelsKeys, true)
	if !ok {
		return
	}

	rawModels, exists := fields["allowed_models"]
	if !exists {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "allowed_models is required")
		return
	}
	models, err := decodeStrictStringSlice(rawModels)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "allowed_models "+err.Error())
		return
	}
	if err := ValidateModelList("allowed_models", models, true); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	updated, err := s.capabilitiesService.UpdateRouterKeyModels(r.Context(), caller, keyID, UpdateRouterKeyModelsRequest{
		AllowedModels: models,
	})
	if err != nil {
		s.recordAudit(r.Context(), caller.Principal, "capabilities.router_key.update", "", "error", map[string]any{
			"key_id":      keyID,
			"model_count": len(models),
		})
		s.writeBackendError(w, err)
		return
	}
	if updated.AllowedModels == nil {
		updated.AllowedModels = []string{}
	}
	s.recordAudit(r.Context(), caller.Principal, "capabilities.router_key.update", "", "success", map[string]any{
		"key_id":      updated.KeyID,
		"model_count": len(updated.AllowedModels),
	})
	writeAPIJSON(w, r, http.StatusOK, updated)
}

func (s *Server) handleMeRevokeRouterKey(w http.ResponseWriter, r *http.Request, caller Caller, keyID string) {
	if s.capabilitiesService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "capabilities mutation service is not configured")
		return
	}
	resp, err := s.capabilitiesService.RevokeRouterKey(r.Context(), caller, keyID)
	if err != nil {
		s.recordAudit(r.Context(), caller.Principal, "capabilities.router_key.revoke", "", "error", map[string]any{
			"key_id": keyID,
		})
		s.writeBackendError(w, err)
		return
	}
	if resp.KeyID == "" {
		resp.KeyID = keyID
	}
	if resp.Status == "" {
		resp.Status = "revoked"
	}
	s.recordAudit(r.Context(), caller.Principal, "capabilities.router_key.revoke", "", "success", map[string]any{
		"key_id": resp.KeyID,
	})
	writeAPIJSON(w, r, http.StatusOK, resp)
}

func (s *Server) handleMeGetMemory(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.capabilitiesService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "capabilities mutation service is not configured")
		return
	}
	resp, err := s.capabilitiesService.GetMyMemory(r.Context(), caller)
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	writeAPIJSON(w, r, http.StatusOK, resp)
}

func (s *Server) handleMeUpdateMemory(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.capabilitiesService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "capabilities mutation service is not configured")
		return
	}
	fields, ok := s.readStrictJSONBody(w, r, allowedUpdateMemoryKeys, true)
	if !ok {
		return
	}

	var bankID string
	if rawBankID, exists := fields["bank_id"]; exists {
		val, err := decodeStrictString(rawBankID)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "bank_id "+err.Error())
			return
		}
		val = strings.TrimSpace(val)
		if val != "" && !isSafeIdentifier(val, 128) {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "bank_id contains invalid characters")
			return
		}
		bankID = val
	}

	rawContent, exists := fields["content"]
	if !exists {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "content is required")
		return
	}
	content, err := decodeStrictString(rawContent)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "content "+err.Error())
		return
	}
	if len(content) > maxMemoryContentBytes || !utf8.ValidString(content) || strings.IndexByte(content, 0) >= 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "content must be valid UTF-8 <= 32768 bytes without NUL")
		return
	}

	updated, err := s.capabilitiesService.UpdateMyMemory(r.Context(), caller, UpdateMemoryProfileRequest{
		BankID:  bankID,
		Content: content,
	})
	if err != nil {
		s.recordAudit(r.Context(), caller.Principal, "capabilities.memory.update", "", "error", map[string]any{
			"bank_id":       bankID,
			"content_bytes": len(content),
		})
		s.writeBackendError(w, err)
		return
	}
	if updated.UpdatedAt == nil {
		now := s.now().UTC()
		updated.UpdatedAt = &now
	}
	s.recordAudit(r.Context(), caller.Principal, "capabilities.memory.update", "", "success", map[string]any{
		"bank_id":       updated.BankID,
		"content_bytes": len(updated.Content),
	})
	writeAPIJSON(w, r, http.StatusOK, updated)
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Channel invitations are never accepted by the general bench selector, runtime or state routes.
func invitedChannelRequest(r *http.Request, benches BenchesResponse, benchID string) bool {
	for _, inv := range benches.ChannelInvites {
		if inv.SandboxID != benchID || inv.Outgoing || inv.ChannelID == "" || !inv.ExpiresAt.After(time.Now()) {
			continue
		}
		path := "/api/v1/me/swarms/" + inv.ChannelID
		if !strings.HasPrefix(r.URL.Path, path) {
			continue
		}
		switch strings.TrimPrefix(r.URL.Path, path) {
		case "", "/project", "/board/events":
			return r.Method == http.MethodGet
		case "/board/posts", "/members":
			return r.Method == http.MethodGet || (r.Method == http.MethodPost && swarmbridge.ChannelCanWrite(inv.ChannelAccess, r.URL.Path == path+"/members"))
		}
	}
	return false
}

func (s *Server) handleSwarmBridge(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.swarmBridge == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "swarm bridge is not configured")
		return
	}

	explicitBenchID, hasQuerySelector, errCode, errMsg := parseBenchIDQuerySelector(r, true)
	if errCode != "" {
		writeAPIError(w, http.StatusBadRequest, errCode, errMsg)
		return
	}

	ctx := swarmbridge.WithCaller(r.Context(), swarmbridge.Caller{
		Principal: caller.Principal,
		Username:  caller.Username,
		Role:      caller.Role,
	})

	if explicitBenchID != "" {
		if s.benchService == nil {
			writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "bench service is not configured")
			return
		}
		benches, err := s.benchService.ListMyBenches(r.Context(), caller)
		if err != nil {
			s.writeBackendError(w, err)
			return
		}
		if _, authorized := findAuthorizedBenchSummary(benches, caller, explicitBenchID); !authorized && !invitedChannelRequest(r, benches, explicitBenchID) {
			writeAPIError(w, http.StatusForbidden, "forbidden", "not authorized for target bench")
			return
		}
	} else if !hasQuerySelector {
		if cookieBench := s.extractTargetCookieBenchID(r, caller); cookieBench != "" && s.benchService != nil {
			if benches, err := s.benchService.ListMyBenches(r.Context(), caller); err == nil {
				if _, authorized := findAuthorizedBenchSummary(benches, caller, cookieBench); authorized {
					ctx = swarmbridge.WithTargetBenchID(ctx, cookieBench)
				}
			}
		}
	}

	bridgeReq := r.WithContext(ctx)

	if !isMutatingMethod(r.Method) {
		s.swarmBridge.ServeHTTP(w, bridgeReq)
		return
	}

	rec := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
	s.swarmBridge.ServeHTTP(rec, bridgeReq)

	outcome := "success"
	if rec.status >= 400 {
		outcome = "error"
	}
	action := "swarm.mutation"
	switch {
	case strings.Contains(r.URL.Path, "/board/posts"):
		action = "swarm.board.post"
	case strings.Contains(r.URL.Path, "/members"):
		action = "swarm.member.control"
	}
	s.recordAudit(r.Context(), caller.Principal, action, "", outcome, map[string]any{
		"method": r.Method,
		"path":   r.URL.Path,
		"status": rec.status,
	})
}

// serveStatic serves embedded web/dist/ assets with strict single-origin CSP
// and SPA fallback to index.html for extensionless client-side routes.
func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "static shell only supports GET and HEAD")
		return
	}

	cleanPath := path.Clean("/" + r.URL.Path)
	relPath := strings.TrimPrefix(cleanPath, "/")

	// Serve index.html directly for root path.
	if relPath == "" || relPath == "index.html" {
		s.serveIndexHTML(w, r, claims)
		return
	}

	// Attempt to open exact static asset inside webFS.
	if data, ok := s.readStaticFile(relPath); ok {
		if strings.HasSuffix(strings.ToLower(relPath), ".html") {
			s.writeHTMLWithCSP(w, r, claims, data)
			return
		}
		s.setStaticAssetHeaders(w, relPath)
		ct := mime.TypeByExtension(path.Ext(relPath))
		if ct == "" {
			ct = http.DetectContentType(data)
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}
		return
	}

	// Missing file with an explicit asset extension must return 404, not index.html.
	if path.Ext(relPath) != "" || strings.HasPrefix(relPath, "assets/") {
		setAPISecurityHeaders(w)
		writeAPIError(w, http.StatusNotFound, "asset_not_found", "requested static asset was not found")
		return
	}

	// SPA fallback for extensionless client-side routes (e.g. /bench, /swarm, /operator).
	s.serveIndexHTML(w, r, claims)
}

func (s *Server) serveIndexHTML(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims) {
	data, ok := s.readStaticFile("index.html")
	if !ok {
		writeAPIError(w, http.StatusServiceUnavailable, "frontend_unavailable", "embedded frontend index.html is unavailable")
		return
	}
	s.writeHTMLWithCSP(w, r, claims, data)
}

func (s *Server) writeHTMLWithCSP(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims, htmlBytes []byte) {
	// Never emit a CSP nonce into the DOM; strip legacy placeholder if present in web/dist/index.html.
	rendered := bytes.ReplaceAll(htmlBytes, []byte(cspNoncePlaceholder), []byte(""))
	rendered = bytes.ReplaceAll(rendered, []byte(runtimeOriginPlaceholder), []byte(html.EscapeString(s.runtimeOrigin)))
	csp := buildHTMLCSP(s.publicOrigin, s.runtimeOrigin)

	if claims != nil {
		_, _, _ = s.csrf.Attach(w, r, claims)
	}

	hdr := w.Header()
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Content-Security-Policy", csp)
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(rendered)
	}
}

func (s *Server) setStaticAssetHeaders(w http.ResponseWriter, relPath string) {
	hdr := w.Header()
	hdr.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	if strings.HasPrefix(relPath, "assets/") {
		hdr.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		hdr.Set("Cache-Control", "no-cache")
	}
}

func (s *Server) readStaticFile(relPath string) ([]byte, bool) {
	if s.webFS == nil || !fs.ValidPath(relPath) {
		return nil, false
	}
	info, err := fs.Stat(s.webFS, relPath)
	if err != nil || info.IsDir() {
		return nil, false
	}
	data, err := fs.ReadFile(s.webFS, relPath)
	if err != nil {
		return nil, false
	}
	return data, true
}

func buildHTMLCSP(publicOrigin, runtimeOrigin string) string {
	frameSrc := "'self'"
	rt := strings.TrimSpace(runtimeOrigin)
	pub := strings.TrimSpace(publicOrigin)
	if rt != "" && rt != pub {
		frameSrc = rt
	}
	return fmt.Sprintf(
		"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src %s; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'",
		frameSrc,
	)
}

func isAPIPath(reqPath string) bool {
	lower := strings.ToLower(reqPath)
	return lower == "/api" || strings.HasPrefix(lower, "/api/")
}

func isInternalProxyPath(reqPath string) bool {
	lower := strings.ToLower(reqPath)
	return lower == "/_anvil" || strings.HasPrefix(lower, "/_anvil/") ||
		lower == "/_pi-roam" || strings.HasPrefix(lower, "/_pi-roam/") ||
		lower == "/_runtime" || strings.HasPrefix(lower, "/_runtime/") ||
		lower == "/chord" || strings.HasPrefix(lower, "/chord/")
}

func (s *Server) resolveAuthorizedTargetBench(
	w http.ResponseWriter,
	r *http.Request,
	caller Caller,
) (string, *BenchSummary, bool) {
	explicitBenchID, _, errCode, errMsg := parseBenchIDQuerySelector(r, false)
	if errCode != "" {
		writeAPIError(w, http.StatusBadRequest, errCode, errMsg)
		return "", nil, false
	}

	if explicitBenchID != "" {
		// When ScopedBenchService is wired, delegate authorization directly to
		// GetBenchByID / SubscribeBenchEventsForBench (avoiding a redundant ListMyBenches RPC).
		if s.scopedBenchService != nil {
			return explicitBenchID, nil, true
		}
		benches, err := s.benchService.ListMyBenches(r.Context(), caller)
		if err != nil {
			s.writeBackendError(w, err)
			return "", nil, false
		}
		matched, authorized := findAuthorizedBenchSummary(benches, caller, explicitBenchID)
		if !authorized {
			writeAPIError(w, http.StatusForbidden, "forbidden", "not authorized for target bench")
			return "", nil, false
		}
		return explicitBenchID, matched, true
	}

	cookieBenchID := s.extractTargetCookieBenchID(r, caller)
	if cookieBenchID == "" {
		return "", nil, true
	}

	benches, err := s.benchService.ListMyBenches(r.Context(), caller)
	if err != nil {
		// Fail closed on cookie fallback lookup error rather than trusting an unverified target.
		return "", nil, true
	}
	matched, authorized := findAuthorizedBenchSummary(benches, caller, cookieBenchID)
	if !authorized {
		// Ignore stale/unauthorized cookie rather than routing to an unauthorized bench.
		return "", nil, true
	}
	return cookieBenchID, matched, true
}

func parseBenchIDQuerySelector(r *http.Request, allowSandboxAlias bool) (benchID string, hasSelector bool, errCode string, errMsg string) {
	rawQ := r.URL.RawQuery
	if rawQ == "" {
		return "", false, "", ""
	}
	if !utf8.ValidString(rawQ) || hasControlChars(rawQ) {
		return "", false, "invalid_bench_id", "query string contains invalid characters"
	}
	vals, err := url.ParseQuery(rawQ)
	if err != nil {
		return "", false, "invalid_bench_id", "malformed query string"
	}

	benchVals, hasBench := vals["bench_id"]
	sandboxVals, hasSandbox := vals["sandbox_id"]
	if !allowSandboxAlias {
		hasSandbox = false
		sandboxVals = nil
	}
	if !hasBench && !hasSandbox {
		return "", false, "", ""
	}
	if len(benchVals) > 1 || len(sandboxVals) > 1 {
		return "", true, "invalid_bench_id", "duplicate bench_id query parameter"
	}

	var bVal, sVal string
	if hasBench {
		bVal = benchVals[0]
		if !isStrictBenchID(bVal) {
			return "", true, "invalid_bench_id", "invalid bench_id parameter"
		}
	}
	if hasSandbox {
		sVal = sandboxVals[0]
		if !isStrictBenchID(sVal) {
			return "", true, "invalid_bench_id", "invalid sandbox_id parameter"
		}
	}
	if bVal != "" && sVal != "" && bVal != sVal {
		return "", true, "invalid_bench_id", "conflicting bench_id and sandbox_id parameters"
	}
	if bVal != "" {
		return bVal, true, "", ""
	}
	return sVal, true, "", ""
}

func isStrictBenchID(id string) bool {
	if !db.IsValidSandboxID(id) || strings.Contains(id, "..") {
		return false
	}
	return true
}

// extractTargetCookieBenchID reads __Host-roam-target and cryptographically verifies it
// via TargetCookieCodec (HMAC-SHA256 + sub/epoch/pg/exp bindings). When TargetCookieCodec
// is not configured, it fails closed returning "". Callers MUST still authorize the
// returned sandbox_id against ListMyBenches before routing.
func (s *Server) extractTargetCookieBenchID(r *http.Request, caller Caller) string {
	if r == nil || s.targetCookieCodec == nil || !db.IsValidPrincipalID(caller.Principal) {
		return ""
	}
	var values []string
	for _, c := range r.Cookies() {
		if c.Name == crypto.HRT1CookieName {
			values = append(values, c.Value)
		}
	}
	if len(values) != 1 {
		return ""
	}
	raw := values[0]
	if raw == "" || len(raw) > crypto.MaxHRT1TokenBytes {
		return ""
	}

	claims, err := s.targetCookieCodec.Verify(raw, crypto.HRT1Binding{
		Sub:   caller.Principal,
		Epoch: caller.Epoch,
		PG:    caller.PG,
	})
	if err != nil || !isStrictBenchID(claims.TargetSandboxID) {
		return ""
	}
	return claims.TargetSandboxID
}

func findAuthorizedBenchSummary(benches BenchesResponse, caller Caller, targetBenchID string) (*BenchSummary, bool) {
	for i := range benches.Owned {
		b := &benches.Owned[i]
		if b.SandboxID != targetBenchID {
			continue
		}
		if b.OwnerPrincipal != caller.Principal {
			continue
		}
		if b.Track == "operator" && caller.Role != "admin" {
			return nil, false
		}
		cp := *b
		return &cp, true
	}
	for i := range benches.Invited {
		b := &benches.Invited[i]
		if b.SandboxID != targetBenchID {
			continue
		}
		if b.Track == "operator" {
			return nil, false
		}
		cp := *b
		return &cp, true
	}
	return nil, false
}

func (s *Server) benchResponseFromSummary(caller Caller, summary BenchSummary) BenchResponse {
	storage := StorageMetrics{}
	if summary.Storage != nil {
		storage = *summary.Storage
	}
	toolchains := append([]string(nil), summary.Toolchains...)
	if toolchains == nil {
		toolchains = []string{}
	}
	username := summary.OwnerUsername
	if username == "" {
		username = caller.Username
	}
	guestInvites := summary.Track != "operator" && summary.OwnerPrincipal == caller.Principal
	return BenchResponse{
		Principal: caller.Principal,
		Username:  username,
		Role:      caller.Role,
		Track:     summary.Track,
		SandboxID: summary.SandboxID,
		Status:    summary.Status,
		OpenURL:   s.publicOrigin + "/",
		Storage:   storage,
		Runtime: RuntimeInfo{
			Adapter:      "pi-roam",
			Version:      "1.11.0",
			ImageCurrent: true,
			Toolchains:   toolchains,
			UI: RuntimeUICapabilities{
				Adapter:     "pi-roam",
				DisplayName: "Pi Roam",
				Version:     "1.11.0",
				EmbedURL:    s.runtimeOrigin + "/_runtime/",
				Capabilities: RuntimeCapabilityFlags{
					EmbeddedViewport:     true,
					DeepLinkConversation: true,
					NativeSwarmBoard:     true,
					GuestInvites:         guestInvites,
					ThemeSync:            true,
				},
			},
		},
		Capabilities: BenchCapabilities{
			InferenceAttached: summary.Status == "ready" || summary.Status == "running",
			MemoryEnrolled:    false,
			InternetEgress:    true,
		},
	}
}

func validateOptionalHTTPSURL(field, raw string) (string, error) {
	if hasControlChars(raw) {
		return "", fmt.Errorf("invalid %s: contains control characters", field)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("invalid %s: must be a clean https:// URL without userinfo", field)
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return "", fmt.Errorf("invalid %s: must not use localhost", field)
	}
	return trimmed, nil
}

func setAPISecurityHeaders(w http.ResponseWriter) {
	hdr := w.Header()
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
}

func writeAPIJSON(w http.ResponseWriter, r *http.Request, status int, payload any) {
	setAPISecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if r != nil && r.Method == http.MethodHead {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	setAPISecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}

func (s *Server) writeBackendError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, db.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "requested resource was not found")
	case errors.Is(err, ErrConflict), errors.Is(err, db.ErrConflict):
		writeAPIError(w, http.StatusConflict, "conflict", "resource already exists or conflicts with current state")
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrProtectedPrincipal):
		writeAPIError(w, http.StatusForbidden, "forbidden", "operation is not permitted")
	case errors.Is(err, ErrConfirmationMismatch):
		writeAPIError(w, http.StatusBadRequest, "confirmation_mismatch", "confirmation value did not match")
	case errors.Is(err, ErrInvalidInput), errors.Is(err, db.ErrInvalidInput), errors.Is(err, db.ErrInvalidPrincipal):
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "invalid request parameters")
	case errors.Is(err, ErrBackendUnavailable):
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "backend service is temporarily unavailable")
	default:
		s.logger.Warn("api backend error", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "internal control-plane error")
	}
}

func (s *Server) recordAudit(ctx context.Context, actor, action, sandboxID, outcome string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	if _, err := s.audit.AppendAuditEvent(ctx, db.AuditEvent{
		At:        s.now().UTC(),
		Actor:     actor,
		Action:    action,
		SandboxID: sandboxID,
		Outcome:   outcome,
		Detail:    detail,
	}); err != nil {
		s.logger.Warn("failed to record audit event", "action", action, "error", err)
	}
}

func (s *Server) readStrictJSONBody(
	w http.ResponseWriter,
	r *http.Request,
	allowedKeys map[string]struct{},
	required bool,
) (map[string]json.RawMessage, bool) {
	return readLimitedJSONBody(w, r, allowedKeys, required, s.maxBodyBytes)
}

func readLimitedJSONBody(w http.ResponseWriter, r *http.Request, allowedKeys map[string]struct{}, required bool, limit int64) (map[string]json.RawMessage, bool) {
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || !strings.EqualFold(mt, "application/json") {
			writeAPIError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return nil, false
		}
	}

	if r.ContentLength > limit {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds maximum allowed size")
		return nil, false
	}

	if r.Body == nil {
		if required {
			writeAPIError(w, http.StatusBadRequest, "invalid_json", "JSON request body is required")
			return nil, false
		}
		return map[string]json.RawMessage{}, true
	}

	limited := http.MaxBytesReader(w, r.Body, limit)
	raw, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds maximum allowed size")
			return nil, false
		}
		writeAPIError(w, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return nil, false
	}

	if !utf8.Valid(raw) {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", "request body must be valid UTF-8")
		return nil, false
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if required {
			writeAPIError(w, http.StatusBadRequest, "invalid_json", "JSON request body is required")
			return nil, false
		}
		return map[string]json.RawMessage{}, true
	}

	fields, err := decodeStrictJSONObject(trimmed, allowedKeys)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return nil, false
	}
	return fields, true
}

func isSSERoute(reqPath string) bool {
	return strings.HasSuffix(reqPath, "/events")
}

func normalizeOriginAndHost(origin, host string) (string, string, error) {
	origin = strings.TrimSpace(origin)
	host = strings.TrimSpace(host)

	if origin == "" && host == "" {
		return "", "", fmt.Errorf("%w: PublicOrigin or PublicHost is required", ErrInvalidConfig)
	}
	if origin == "" {
		origin = "https://" + host
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("%w: origin must be a clean https://<host> URL", ErrInvalidConfig)
	}
	if strings.ContainsAny(u.Host, " \t\r\n;") {
		return "", "", fmt.Errorf("%w: origin host contains forbidden characters", ErrInvalidConfig)
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return "", "", fmt.Errorf("%w: origin must not use localhost", ErrInvalidConfig)
	}
	canonicalOrigin := "https://" + u.Host
	if host == "" {
		host = u.Host
	} else if host != u.Host {
		return "", "", fmt.Errorf("%w: PublicHost %q does not match PublicOrigin host %q", ErrInvalidConfig, host, u.Host)
	}
	return canonicalOrigin, host, nil
}

func extractRawRequestTarget(r *http.Request) string {
	if r.RequestURI != "" {
		return r.RequestURI
	}
	if r.URL != nil {
		return r.URL.RequestURI()
	}
	return ""
}

func validateRequestTarget(rawTarget string) error {
	if rawTarget == "" || rawTarget[0] != '/' {
		return errors.New("request target must be origin-form starting with '/'")
	}
	if strings.HasPrefix(rawTarget, "//") {
		return errors.New("double leading slash is forbidden")
	}
	for i := 0; i < len(rawTarget); i++ {
		c := rawTarget[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return errors.New("control character or backslash in request target")
		}
	}
	pathPart := rawTarget
	if q := strings.IndexByte(pathPart, '?'); q >= 0 {
		pathPart = pathPart[:q]
	}
	if strings.Contains(pathPart, "//") {
		return errors.New("repeated slash in path")
	}

	// Reject malformed percent-encodings or encoded slash/backslash/dot/NUL.
	for i := 0; i < len(pathPart); i++ {
		if pathPart[i] != '%' {
			continue
		}
		if i+2 >= len(pathPart) {
			return errors.New("incomplete percent encoding")
		}
		hi, ok1 := fromHex(pathPart[i+1])
		lo, ok2 := fromHex(pathPart[i+2])
		if !ok1 || !ok2 {
			return errors.New("invalid percent encoding")
		}
		decoded := (hi << 4) | lo
		if decoded == 0x00 || decoded == '/' || decoded == '\\' || decoded == '.' {
			return errors.New("encoded traversal or separator character in path")
		}
		i += 2
	}

	for _, seg := range strings.Split(pathPart, "/") {
		if seg == "." || seg == ".." {
			return errors.New("dot traversal segment in path")
		}
	}
	return nil
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func isSafeIdentifier(s string, maxLen int) bool {
	if len(s) == 0 || (maxLen > 0 && len(s) > maxLen) || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f || s[i] == '/' || s[i] == '\\' {
			return false
		}
	}
	return true
}

func isSafePathSegment(seg string) bool {
	if len(seg) == 0 || len(seg) > 128 || seg == "." || seg == ".." {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func isSafeSandboxID(id string) bool {
	if len(id) == 0 || len(id) > 48 || id == "." || id == ".." {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func sanitizeLastEventID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", nil
	}
	if len(id) > maxLastEventIDLen || !utf8.ValidString(id) || hasControlChars(id) {
		return "", errors.New("invalid Last-Event-ID header")
	}
	return id, nil
}

func fallbackUsernameFromSub(sub string) string {
	if strings.HasPrefix(sub, "human:") && len(sub) >= 18 {
		return "user-" + sub[6:18]
	}
	return "user-unknown"
}

// readStrictSecretFile opens filePath via descriptor-relative openat(O_NOFOLLOW)
// from "/", verifying every component is non-symlink, the target is a regular
// file with 0600 (or stricter) permissions, and size <= maxBytes.
func readStrictSecretFile(filePath string, maxBytes int64) ([]byte, error) {
	if strings.HasSuffix(filePath, string(os.PathSeparator)) {
		return nil, fmt.Errorf("%w: secret path is a directory", ErrInvalidConfig)
	}
	var segments []string
	if filepath.IsAbs(filePath) {
		segments = splitPathSegments(filePath)
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("%w: resolve cwd: %v", ErrInvalidConfig, err)
		}
		segments = append(splitPathSegments(wd), splitPathSegments(filePath)...)
	}
	if len(segments) == 0 {
		return nil, fmt.Errorf("%w: empty secret path", ErrInvalidConfig)
	}

	dirFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dirFD, err := openNoEINTR(string(os.PathSeparator), dirFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open root: %v", ErrInvalidConfig, err)
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()

	for _, seg := range segments[:len(segments)-1] {
		nextFD, err := openatNoEINTR(dirFD, seg, dirFlags, 0)
		if err != nil {
			return nil, fmt.Errorf("%w: traverse secret dir %q: %v", ErrInvalidConfig, seg, err)
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}

	lastSeg := segments[len(segments)-1]
	fileFlags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	fileFD, err := openatNoEINTR(dirFD, lastSeg, fileFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open secret file: %v", ErrInvalidConfig, err)
	}
	_ = syscall.Close(dirFD)
	dirFD = -1

	f := os.NewFile(uintptr(fileFD), filePath)
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat secret file: %v", ErrInvalidConfig, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: secret path is not a regular file", ErrInvalidConfig)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: secret file permissions %#o are too permissive; require 0600 or stricter", ErrInvalidConfig, fi.Mode().Perm())
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("%w: secret file exceeds %d bytes", ErrInvalidConfig, maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read secret file: %v", ErrInvalidConfig, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: secret file exceeds %d bytes", ErrInvalidConfig, maxBytes)
	}
	return data, nil
}

func parsePerResourceKeyMaterial(raw []byte) ([]byte, error) {
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var nonEmpty []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		nonEmpty = append(nonEmpty, trimmed)
	}
	if len(nonEmpty) == 0 {
		return nil, fmt.Errorf("%w: HMAC key file is empty", ErrInvalidConfig)
	}
	if len(nonEmpty) > 1 {
		return nil, fmt.Errorf("%w: multi-entry secret file rejected; provide a single per-resource HMAC key", ErrInvalidConfig)
	}

	val := nonEmpty[0]
	if eq := strings.IndexByte(val, '='); eq >= 0 {
		keyName := strings.TrimSpace(val[:eq])
		switch keyName {
		case "BENCH_API_HMAC_KEY", "ANVIL_CONNECT_IDENTITY_KEY", "ANVIL_BENCH_API_HMAC_KEY":
			val = strings.TrimSpace(val[eq+1:])
			val = strings.Trim(val, `"'`)
		default:
			return nil, fmt.Errorf("%w: unexpected env key %q in per-resource HMAC key file", ErrInvalidConfig, keyName)
		}
	}

	// If pure hex of even length >= 64, decode hex bytes; otherwise use raw secret bytes.
	if len(val) >= 64 && len(val)%2 == 0 {
		if decoded, err := hex.DecodeString(val); err == nil && len(decoded) >= crypto.MinHMACKeyBytes {
			return decoded, nil
		}
	}

	secret := []byte(val)
	if len(secret) < crypto.MinHMACKeyBytes {
		return nil, fmt.Errorf("%w: per-resource HMAC key must be at least %d bytes", ErrInvalidConfig, crypto.MinHMACKeyBytes)
	}
	return secret, nil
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

func openNoEINTR(p string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Open(p, flags, mode)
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
