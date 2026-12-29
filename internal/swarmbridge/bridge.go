// Package swarmbridge implements the authenticated loopback proxy bridging
// bench-api user-scoped /api/v1/me/state/* and /api/v1/me/swarms/* routes
// (including live Agent Message Board SSE streams, idempotent request_id POST
// messages, persistent bot member controls, and replay exports) strictly to
// the authenticated caller's authorized bench backends.
package swarmbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	// DefaultBasePath is the default user-scoped Control API prefix mounted by bench-api.
	DefaultBasePath = "/api/v1/me"

	// DefaultStateUpstreamPrefix is the upstream anvil-rs web API v2 path prefix.
	DefaultStateUpstreamPrefix = "/api/v2"

	// DefaultSwarmUpstreamPrefix is the upstream anvil.swarm HTTP/SSE path prefix.
	DefaultSwarmUpstreamPrefix = "/api/v1/swarms"

	// DefaultMaxBodyBytes bounds request bodies (512 KiB comfortably accommodates
	// max 64,000-rune multilingual UTF-8 board posts plus JSON escaping and metadata
	// while blocking oversized payloads).
	DefaultMaxBodyBytes int64 = 512 * 1024

	// DefaultMaxResponseHeaderBytes bounds upstream response headers.
	DefaultMaxResponseHeaderBytes int64 = 64 * 1024

	// DefaultDialTimeout bounds loopback TCP connect latency.
	DefaultDialTimeout = 5 * time.Second

	// DefaultRequestTimeout bounds non-SSE upstream HTTP round-trips.
	DefaultRequestTimeout = 30 * time.Second

	// DefaultSSEResponseHeaderTimeout bounds how long an SSE upstream has to
	// accept the stream and send response headers before failing closed with 503.
	DefaultSSEResponseHeaderTimeout = 10 * time.Second

	// DefaultMaxSSELineBytes bounds any single SSE line relayed from upstream
	// (512 KiB accommodates max 64,000-rune multilingual UTF-8 BoardPost events).
	DefaultMaxSSELineBytes = 512 * 1024

	// DefaultMaxSSEEventBytes bounds any single accumulated SSE event block (1 MiB).
	DefaultMaxSSEEventBytes = 1024 * 1024

	// DefaultRetryAfterSeconds is sent on structured 503 backend_unavailable responses.
	DefaultRetryAfterSeconds = 3

	// Contract limits aligned with contracts/control-api.v1.json and contracts/swarm-board.v1.json.
	MaxBoardPostBodyRunes = 64000
	MaxRequestIDRunes     = 128
	MaxMemberNameRunes    = 32
	MaxRoleIDRunes        = 48
	MaxProviderRunes      = 64
	MaxModelRunes         = 160
	MaxConversationRunes  = 128
	MaxWorktreePathRunes  = 512
	MaxSwarmIDLen         = 128
	MaxBenchIDLen         = 48
	MaxLastEventIDBytes   = 128

	// Verified caller metadata headers injected strictly by the bridge after
	// stripping all client-supplied X-Anvil-* headers.
	HeaderCallerPrincipal = "X-Anvil-Caller-Principal"
	HeaderCallerUsername  = "X-Anvil-Caller-Username"
	HeaderCallerRole      = "X-Anvil-Caller-Role"
	HeaderCallerSandboxID = "X-Anvil-Sandbox-ID"
)

var (
	// ErrInvalidConfig indicates invalid Bridge configuration.
	ErrInvalidConfig = errors.New("swarmbridge: invalid configuration")

	// ErrUnauthenticated indicates the request lacks a verified caller identity.
	ErrUnauthenticated = errors.New("swarmbridge: unauthenticated caller")

	// ErrForbidden indicates the caller is not authorized to access the target bench.
	ErrForbidden = errors.New("swarmbridge: forbidden target bench")

	// ErrNotFound indicates a target bench was not found; mapped fail-closed to HTTP 403
	// so cross-tenant probes cannot distinguish sibling existence.
	ErrNotFound = errors.New("swarmbridge: target bench not found")

	// ErrBenchStopped indicates the target bench or its state/swarm backend is stopped.
	ErrBenchStopped = errors.New("swarmbridge: bench backend stopped")

	// ErrUpstreamUnavailable indicates the loopback bench backend could not be reached.
	ErrUpstreamUnavailable = errors.New("swarmbridge: upstream backend unavailable")

	// ErrInvalidUpstream indicates a RouteResolver returned an unsafe or non-loopback upstream URL.
	ErrInvalidUpstream = errors.New("swarmbridge: invalid loopback upstream URL")
)

// Caller carries the authenticated caller identity verified upstream by bench-api (acai1).
type Caller struct {
	ChannelID           string // derived from the matched route only
	channelOnly         bool
	ownsBench           bool
	channelParticipants string
	Principal           string
	Username            string
	Role                string
}

type callerContextKey struct{}
type targetBenchContextKey struct{}

// WithCaller attaches a verified Caller identity to ctx.
func WithCaller(ctx context.Context, caller Caller) context.Context {
	return context.WithValue(ctx, callerContextKey{}, caller)
}

// CallerFromContext extracts a verified Caller identity from ctx.
func CallerFromContext(ctx context.Context) (Caller, bool) {
	if ctx == nil {
		return Caller{}, false
	}
	c, ok := ctx.Value(callerContextKey{}).(Caller)
	return c, ok
}

// WithTargetBenchID attaches an optional target bench/sandbox selector to ctx.
func WithTargetBenchID(ctx context.Context, benchID string) context.Context {
	return context.WithValue(ctx, targetBenchContextKey{}, benchID)
}

// TargetBenchIDFromContext extracts an optional target bench selector from ctx.
func TargetBenchIDFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	id, ok := ctx.Value(targetBenchContextKey{}).(string)
	return id, ok
}

// BenchRoute describes the authorized loopback upstream endpoints for a user's bench.
type BenchRoute struct {
	ChannelOnly         string // empty for full membership
	ChannelAccess       string
	ChannelParticipants string // channel-scoped roster of authorized agent owners
	SandboxID           string
	OwnerPrincipal      string
	StateUpstream       string // Loopback anvil-rs web API v2 base URL, e.g. http://127.0.0.1:18472
	SwarmUpstream       string // Loopback anvil.swarm server base URL, e.g. http://127.0.0.1:18473
}

// RouteResolver resolves the authenticated caller's authorized loopback bench route.
// benchID is empty when targeting the caller's default/own bench, or the requested
// bench/sandbox ID when targeting an owned or collaborated bench.
// Implementations MUST enforce tenant authorization for caller.Principal and return
// ErrForbidden on unauthorized/cross-tenant access, and ErrBenchStopped or
// ErrUpstreamUnavailable when the target backend is stopped or not ready.
type RouteResolver interface {
	Resolve(ctx context.Context, caller Caller, benchID string) (BenchRoute, error)
}

// RouteResolverFunc adapts a function to the RouteResolver interface.
type RouteResolverFunc func(ctx context.Context, caller Caller, benchID string) (BenchRoute, error)

// Resolve calls f(ctx, caller, benchID).
func (f RouteResolverFunc) Resolve(ctx context.Context, caller Caller, benchID string) (BenchRoute, error) {
	return f(ctx, caller, benchID)
}

// CreateBoardPostRequest matches $defs.CreateBoardPostRequest in contracts/control-api.v1.json.
type CreateBoardPostRequest struct {
	Body      string `json:"body"`
	Kind      string `json:"kind,omitempty"`
	RequestID string `json:"request_id"`
}

// ErrorResponse is the structured JSON error payload returned by the bridge.
type ErrorResponse struct {
	Error     string `json:"error"`
	Message   string `json:"message"`
	Status    string `json:"status,omitempty"`
	Service   string `json:"service,omitempty"`
	Retryable bool   `json:"retryable,omitempty"`
}

// Config configures a Bridge instance.
type Config struct {
	// Resolver resolves the authenticated caller's authorized loopback bench route (required).
	Resolver RouteResolver

	// CallerExtractor extracts the verified Caller for each request.
	// Defaults to CallerFromContext(r.Context()).
	CallerExtractor func(r *http.Request) (Caller, error)

	// BasePath is the mounted user-scoped Control API prefix (default "/api/v1/me").
	BasePath string

	// StateUpstreamPrefix is the upstream anvil-rs web path prefix (default "/api/v2").
	StateUpstreamPrefix string

	// SwarmUpstreamPrefix is the upstream anvil.swarm path prefix (default "/api/v1/swarms").
	SwarmUpstreamPrefix string

	// MaxBodyBytes bounds incoming request bodies (default 512 KiB).
	MaxBodyBytes int64

	// MaxSSELineBytes bounds any single SSE line relayed from upstream (default 512 KiB).
	MaxSSELineBytes int

	// MaxSSEEventBytes bounds any single SSE event block relayed from upstream (default 1 MiB).
	MaxSSEEventBytes int

	// DialTimeout bounds TCP dial time to loopback bench upstreams (default 5s).
	DialTimeout time.Duration

	// RequestTimeout bounds non-SSE upstream HTTP requests (default 30s).
	RequestTimeout time.Duration

	// SSEResponseHeaderTimeout bounds upstream SSE handshake/header latency (default 10s).
	SSEResponseHeaderTimeout time.Duration

	// SSEKeepaliveInterval controls how often ": keepalive\n\n" is emitted on quiet SSE streams (default 15s).
	SSEKeepaliveInterval time.Duration

	// SSEWriteTimeout bounds each downstream SSE write/flush via ResponseController.SetWriteDeadline (default 10s).
	SSEWriteTimeout time.Duration

	// AllowedSocketRoots restricts unix:// upstream socket paths to files strictly beneath
	// one of these absolute directory prefixes (verified via openat(O_NOFOLLOW)).
	// Defaults to ["/run/anvil-bench/sandboxes", "/run/anvil-bench/operator"].
	AllowedSocketRoots []string

	// UDSStateHost sets the Host header sent when dialing state.sock over UDS (default "127.0.0.1:18472").
	UDSStateHost string

	// UDSSwarmHost sets the Host header sent when dialing swarm.sock over UDS (default "127.0.0.1:18473").
	UDSSwarmHost string

	// RetryAfterSeconds sets the Retry-After header on 503 responses (default 3).
	RetryAfterSeconds int

	// HTTPTransport optionally overrides the non-SSE upstream RoundTripper (primarily for tests).
	HTTPTransport http.RoundTripper

	// SSETransport optionally overrides the SSE upstream RoundTripper (primarily for tests).
	SSETransport http.RoundTripper

	// Logger receives internal diagnostic logs without leaking details to HTTP clients.
	Logger *slog.Logger
}

type backendService string

const (
	serviceState backendService = "state"
	serviceSwarm backendService = "swarm"
)

type routeKind int

const (
	routeStandard routeKind = iota
	routeStatePRDs
	routeStateTasks
	routeBoardSSE
	routeStateSSE
	routeBoardPost
	routeMemberControl
	routeMemberAction
	routeReplayExport
)

type matchedRoute struct {
	service      backendService
	kind         routeKind
	upstreamPath string
	swarmID      string
	memberName   string
	memberAction string
}

// Bridge proxies user-scoped /api/v1/me/state/* and /api/v1/me/swarms/*
// requests strictly to the authenticated caller's authorized bench over
// validated per-sandbox UDS sockets or loopback HTTP.
type Bridge struct {
	resolver            RouteResolver
	callerExtractor     func(r *http.Request) (Caller, error)
	basePath            string
	stateUpstreamPrefix string
	swarmUpstreamPrefix string

	allowedSocketRoots []string
	udsStateHost       string
	udsSwarmHost       string

	maxBodyBytes             int64
	maxSSELineBytes          int
	maxSSEEventBytes         int
	requestTimeout           time.Duration
	sseResponseHeaderTimeout time.Duration
	sseKeepaliveInterval     time.Duration
	sseWriteTimeout          time.Duration
	retryAfterStr            string

	httpTransport  http.RoundTripper
	sseTransport   http.RoundTripper
	ownedHTTPTrans *http.Transport
	ownedSSETrans  *http.Transport

	baseCtx       context.Context
	baseCancel    context.CancelFunc
	closeOnce     sync.Once
	activeStreams atomic.Int64

	logger *slog.Logger
}

// New constructs a validated Bridge handler. Missing Resolver or invalid path
// prefixes fail closed immediately.
func New(cfg Config) (*Bridge, error) {
	if cfg.Resolver == nil {
		return nil, fmt.Errorf("%w: Resolver is required", ErrInvalidConfig)
	}

	basePath := cfg.BasePath
	if basePath == "" {
		basePath = DefaultBasePath
	}
	basePath, err := normalizeCleanPrefix(basePath, "BasePath")
	if err != nil {
		return nil, err
	}

	statePrefix := cfg.StateUpstreamPrefix
	if statePrefix == "" {
		statePrefix = DefaultStateUpstreamPrefix
	}
	statePrefix, err = normalizeCleanPrefix(statePrefix, "StateUpstreamPrefix")
	if err != nil {
		return nil, err
	}

	swarmPrefix := cfg.SwarmUpstreamPrefix
	if swarmPrefix == "" {
		swarmPrefix = DefaultSwarmUpstreamPrefix
	}
	swarmPrefix, err = normalizeCleanPrefix(swarmPrefix, "SwarmUpstreamPrefix")
	if err != nil {
		return nil, err
	}

	maxBodyBytes := cfg.MaxBodyBytes
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
	}

	maxSSELineBytes := cfg.MaxSSELineBytes
	if maxSSELineBytes <= 0 {
		maxSSELineBytes = DefaultMaxSSELineBytes
	}

	maxSSEEventBytes := cfg.MaxSSEEventBytes
	if maxSSEEventBytes <= 0 {
		maxSSEEventBytes = DefaultMaxSSEEventBytes
	}
	if maxSSEEventBytes < maxSSELineBytes {
		maxSSEEventBytes = maxSSELineBytes
	}

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}

	requestTimeout := cfg.RequestTimeout
	if requestTimeout <= 0 {
		requestTimeout = DefaultRequestTimeout
	}

	sseHeaderTimeout := cfg.SSEResponseHeaderTimeout
	if sseHeaderTimeout <= 0 {
		sseHeaderTimeout = DefaultSSEResponseHeaderTimeout
	}

	sseKeepaliveInterval := cfg.SSEKeepaliveInterval
	if sseKeepaliveInterval <= 0 {
		sseKeepaliveInterval = DefaultSSEKeepaliveInterval
	}

	sseWriteTimeout := cfg.SSEWriteTimeout
	if sseWriteTimeout <= 0 {
		sseWriteTimeout = DefaultSSEWriteTimeout
	}

	allowedSocketRoots, err := normalizeAllowedSocketRoots(cfg.AllowedSocketRoots)
	if err != nil {
		return nil, err
	}

	udsStateHost, err := normalizeUDSHost(cfg.UDSStateHost, DefaultUDSStateHost, "UDSStateHost")
	if err != nil {
		return nil, err
	}

	udsSwarmHost, err := normalizeUDSHost(cfg.UDSSwarmHost, DefaultUDSSwarmHost, "UDSSwarmHost")
	if err != nil {
		return nil, err
	}

	retryAfter := cfg.RetryAfterSeconds
	if retryAfter <= 0 {
		retryAfter = DefaultRetryAfterSeconds
	}

	callerExtractor := cfg.CallerExtractor
	if callerExtractor == nil {
		callerExtractor = defaultCallerExtractor
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	var ownedHTTP, ownedSSE *http.Transport
	httpRT := cfg.HTTPTransport
	if httpRT == nil {
		ownedHTTP = newUpstreamTransport(dialTimeout, requestTimeout, false, allowedSocketRoots)
		httpRT = ownedHTTP
	}

	sseRT := cfg.SSETransport
	if sseRT == nil {
		ownedSSE = newUpstreamTransport(dialTimeout, sseHeaderTimeout, true, allowedSocketRoots)
		sseRT = ownedSSE
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())

	return &Bridge{
		resolver:                 cfg.Resolver,
		callerExtractor:          callerExtractor,
		basePath:                 basePath,
		stateUpstreamPrefix:      statePrefix,
		swarmUpstreamPrefix:      swarmPrefix,
		allowedSocketRoots:       allowedSocketRoots,
		udsStateHost:             udsStateHost,
		udsSwarmHost:             udsSwarmHost,
		maxBodyBytes:             maxBodyBytes,
		maxSSELineBytes:          maxSSELineBytes,
		maxSSEEventBytes:         maxSSEEventBytes,
		requestTimeout:           requestTimeout,
		sseResponseHeaderTimeout: sseHeaderTimeout,
		sseKeepaliveInterval:     sseKeepaliveInterval,
		sseWriteTimeout:          sseWriteTimeout,
		retryAfterStr:            strconv.Itoa(retryAfter),
		httpTransport:            httpRT,
		sseTransport:             sseRT,
		ownedHTTPTrans:           ownedHTTP,
		ownedSSETrans:            ownedSSE,
		baseCtx:                  baseCtx,
		baseCancel:               baseCancel,
		logger:                   logger,
	}, nil
}

// Close cancels active SSE streams and closes idle upstream connections.
func (b *Bridge) Close() error {
	if b == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		b.baseCancel()
		if b.ownedHTTPTrans != nil {
			b.ownedHTTPTrans.CloseIdleConnections()
		}
		if b.ownedSSETrans != nil {
			b.ownedSSETrans.CloseIdleConnections()
		}
	})
	return nil
}

// ActiveStreams returns the number of currently open SSE streams relayed by the bridge.
func (b *Bridge) ActiveStreams() int64 {
	if b == nil {
		return 0
	}
	return b.activeStreams.Load()
}

// ServeHTTP authenticates the caller, validates the request path/query/body,
// resolves and validates the caller's authorized loopback bench route, and
// proxies the HTTP or SSE request fail-closed.
func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Require a verified caller identity (never derived from raw client headers).
	caller, err := b.callerExtractor(r)
	if err != nil || !isValidCaller(caller) {
		writeJSONError(w, http.StatusUnauthorized, ErrorResponse{
			Error:   "unauthenticated",
			Message: "authenticated caller identity is required",
		})
		return
	}

	// 2. Validate canonical origin-form request target (reject .., //, \, NUL, encoded traversal).
	rawTarget := extractRawRequestTarget(r)
	if err := validateRequestTarget(rawTarget); err != nil {
		writeJSONError(w, http.StatusBadRequest, ErrorResponse{
			Error:   "invalid_target",
			Message: "unsafe or malformed request path",
		})
		return
	}

	// 3. Match route under /api/v1/me/state/* or /api/v1/me/swarms*.
	route, statusCode, routeErrCode, routeErrMsg := b.matchRoute(r)
	if statusCode != 0 {
		writeJSONError(w, statusCode, ErrorResponse{
			Error:   routeErrCode,
			Message: routeErrMsg,
		})
		return
	}

	// 4. Parse and sanitize query parameters; extract optional target bench selector.
	benchID, sanitizedQuery, queryErr := parseAndSanitizeQuery(r, route.kind == routeBoardSSE || route.kind == routeStateSSE)
	if queryErr != nil {
		writeJSONError(w, http.StatusBadRequest, ErrorResponse{
			Error:   "invalid_query",
			Message: queryErr.Error(),
		})
		return
	}
	if benchID == "" {
		if ctxBenchID, ok := TargetBenchIDFromContext(r.Context()); ok && ctxBenchID != "" {
			if !isSafeBenchID(ctxBenchID) {
				writeJSONError(w, http.StatusBadRequest, ErrorResponse{
					Error:   "invalid_bench_id",
					Message: "invalid target bench identifier",
				})
				return
			}
			benchID = ctxBenchID
		}
	}

	// 5. Enforce fast body-size bound before reading or dialing upstream.
	if r.ContentLength > b.maxBodyBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, ErrorResponse{
			Error:   "request_too_large",
			Message: "request body exceeds maximum allowed size",
		})
		return
	}

	// 6. Validate SSE resumption header early if SSE route.
	var lastEventID string
	if route.kind == routeBoardSSE || route.kind == routeStateSSE {
		rawIDs := r.Header.Values("Last-Event-ID")
		if len(rawIDs) > 1 {
			writeJSONError(w, http.StatusBadRequest, ErrorResponse{
				Error:   "invalid_header",
				Message: "duplicate Last-Event-ID header",
			})
			return
		}
		if len(rawIDs) == 1 {
			id, idErr := sanitizeLastEventID(rawIDs[0])
			if idErr != nil {
				writeJSONError(w, http.StatusBadRequest, ErrorResponse{
					Error:   "invalid_header",
					Message: idErr.Error(),
				})
				return
			}
			lastEventID = id
		}
	}

	// 7. Read and strictly validate request body for mutations BEFORE resolving/dialing upstream.
	var forwardBody []byte
	var idempotencyKey string
	if methodAllowsBody(r.Method) {
		bodyBytes, idemKey, bodyStatus, bodyErrCode, bodyErrMsg := b.readAndValidateBody(w, r, route)
		if bodyStatus != 0 {
			writeJSONError(w, bodyStatus, ErrorResponse{
				Error:   bodyErrCode,
				Message: bodyErrMsg,
			})
			return
		}
		forwardBody = bodyBytes
		idempotencyKey = idemKey
	}

	// 8. Resolve authorized bench route strictly from injected RouteResolver.
	caller.ChannelID = ""
	if route.service == serviceSwarm && route.swarmID != "" {
		base := b.swarmUpstreamPrefix + "/" + route.swarmID
		if route.kind == routeBoardSSE || route.kind == routeBoardPost || route.kind == routeMemberControl ||
			(r.Method == http.MethodGet && (route.upstreamPath == base || route.upstreamPath == base+"/project" || route.upstreamPath == base+"/members" || route.upstreamPath == base+"/board/posts")) {
			caller.ChannelID = route.swarmID
		}
	}
	resolved, err := b.resolver.Resolve(r.Context(), caller, benchID)
	if err != nil {
		b.writeResolveError(w, route.service, err)
		return
	}

	// Defense in depth: verify resolved route metadata matches any explicitly requested benchID.
	if !isSafeBenchID(resolved.SandboxID) {
		b.logger.Warn("swarmbridge rejected route with invalid sandbox_id")
		writeJSONError(w, http.StatusForbidden, ErrorResponse{
			Error:   "forbidden",
			Message: "not authorized for target bench",
		})
		return
	}
	if benchID != "" && resolved.SandboxID != benchID {
		b.logger.Warn("swarmbridge rejected mismatched resolved sandbox_id", "requested", benchID, "resolved", resolved.SandboxID)
		writeJSONError(w, http.StatusForbidden, ErrorResponse{
			Error:   "forbidden",
			Message: "not authorized for target bench",
		})
		return
	}

	// 9. Select service-specific upstream and strictly validate as either
	// unix:///... under AllowedSocketRoots (verified via openat O_NOFOLLOW) or
	// http://127.0.0.1:<port>.
	rawUpstream := resolved.StateUpstream
	if route.service == serviceSwarm {
		rawUpstream = resolved.SwarmUpstream
	}
	if strings.TrimSpace(rawUpstream) == "" {
		b.writeBackendUnavailable(w, route.service)
		return
	}
	upstream, err := b.resolveUpstream(rawUpstream, route.service)
	if err != nil {
		switch {
		case errors.Is(err, ErrForbiddenSocketPath):
			b.logger.Warn("swarmbridge rejected forbidden unix socket upstream", "service", route.service, "error", err)
			writeJSONError(w, http.StatusForbidden, ErrorResponse{
				Error:   "forbidden_upstream",
				Message: "bench upstream socket failed security validation",
				Service: string(route.service),
			})
		case errors.Is(err, ErrUpstreamUnavailable):
			b.writeBackendUnavailable(w, route.service)
		default:
			b.logger.Warn("swarmbridge rejected unsafe upstream URL", "service", route.service, "error", err)
			writeJSONError(w, http.StatusBadGateway, ErrorResponse{
				Error:   "invalid_upstream",
				Message: "bench upstream route failed safety validation",
				Service: string(route.service),
			})
		}
		return
	}

	if resolved.ChannelOnly != "" {
		if caller.ChannelID != resolved.ChannelOnly || resolved.OwnerPrincipal == caller.Principal {
			b.writeResolveError(w, route.service, ErrForbidden)
			return
		}
		if r.Method != http.MethodGet && (r.Method != http.MethodPost || (route.kind != routeBoardPost && route.kind != routeMemberControl) || !ChannelCanWrite(resolved.ChannelAccess, route.kind == routeMemberControl)) {
			b.writeResolveError(w, route.service, ErrForbidden)
			return
		}
		caller.channelOnly = true
	}
	caller.ownsBench = resolved.OwnerPrincipal == caller.Principal
	if r.Method == http.MethodPost {
		caller.channelParticipants = resolved.ChannelParticipants
	}

	// 10. Dispatch SSE stream, anvil-rs v2 state adapter, or standard HTTP proxy.
	if route.kind == routeBoardSSE || route.kind == routeStateSSE {
		b.proxySSE(w, r, upstream, caller, resolved.SandboxID, route, sanitizedQuery, lastEventID)
		return
	}
	if route.kind == routeStatePRDs || route.kind == routeStateTasks {
		b.proxyStateAdapter(w, r, upstream, caller, resolved.SandboxID, route, sanitizedQuery)
		return
	}
	b.proxyHTTP(w, r, upstream, caller, resolved.SandboxID, route, sanitizedQuery, forwardBody, idempotencyKey)
}

// ChannelCanWrite is checked against the current grant at both routing boundaries.
func ChannelCanWrite(access string, members bool) bool {
	return access == "agents" || (!members && access == "post")
}

type bytesReaderOrNil = bytes.Reader

func (b *Bridge) proxyHTTP(
	w http.ResponseWriter,
	r *http.Request,
	upstream resolvedUpstream,
	caller Caller,
	sandboxID string,
	route matchedRoute,
	sanitizedQuery string,
	bodyBytes []byte,
	idempotencyKey string,
) {
	reqCtx, cancel := context.WithTimeout(r.Context(), b.requestTimeout)
	defer cancel()

	var bodyReader *bytes.Reader
	if len(bodyBytes) > 0 {
		bodyReader = bytes.NewReader(bodyBytes)
	}

	outReq, err := upstream.buildRequest(reqCtx, r.Method, route.upstreamPath, sanitizedQuery, bodyReader)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, ErrorResponse{
			Error:   "invalid_request",
			Message: "failed to construct upstream request",
		})
		return
	}

	populateSafeRequestHeaders(outReq.Header, r.Header, caller, sandboxID, len(bodyBytes) > 0, idempotencyKey)

	// Use RoundTrip directly so upstream 3xx redirects are NEVER followed (prevents SSRF).
	resp, err := b.httpTransport.RoundTrip(outReq)
	if err != nil {
		if errors.Is(r.Context().Err(), context.Canceled) {
			return
		}
		if errors.Is(err, ErrForbiddenSocketPath) {
			writeJSONError(w, http.StatusForbidden, ErrorResponse{
				Error:   "forbidden_upstream",
				Message: "bench upstream socket failed security validation",
				Service: string(route.service),
			})
			return
		}
		if errors.Is(err, ErrInvalidUpstream) {
			writeJSONError(w, http.StatusBadGateway, ErrorResponse{
				Error:   "invalid_upstream",
				Message: "bench upstream route failed safety validation",
				Service: string(route.service),
			})
			return
		}
		b.logger.Warn("swarmbridge upstream HTTP request failed", "service", route.service, "error", err)
		b.writeBackendUnavailable(w, route.service)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// Normalize upstream 503 into structured readiness JSON when upstream body is empty or non-JSON.
	if resp.StatusCode == http.StatusServiceUnavailable && !isJSONContentType(resp.Header.Get("Content-Type")) {
		b.writeBackendUnavailable(w, route.service)
		return
	}

	// Refuse upstream HTTP redirects (301/302/303/307/308) fail-closed so neither
	// the bridge nor the browser follows untrusted redirect targets.
	if isRedirectStatus(resp.StatusCode) {
		b.logger.Warn("swarmbridge rejected upstream redirect", "service", route.service, "status", resp.StatusCode)
		writeJSONError(w, http.StatusBadGateway, ErrorResponse{
			Error:   "invalid_upstream_response",
			Message: "bench upstream attempted a disallowed redirect",
			Service: string(route.service),
		})
		return
	}

	dst := w.Header()
	copySafeResponseHeaders(dst, resp.Header, route.kind == routeReplayExport)
	dst.Set("Cache-Control", "no-store")
	dst.Set("X-Content-Type-Options", "nosniff")
	dst.Set("Content-Security-Policy", "default-src 'none'")

	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	if _, copyErr := io.Copy(w, resp.Body); copyErr != nil {
		b.logger.Warn("swarmbridge response body copy interrupted; aborting response", "service", route.service, "error", copyErr)
		// Abort the downstream response so truncated chunked exports/bodies never
		// finalize as complete HTTP responses.
		panic(http.ErrAbortHandler)
	}
}

func (b *Bridge) writeResolveError(w http.ResponseWriter, service backendService, err error) {
	switch {
	case errors.Is(err, ErrUnauthenticated):
		writeJSONError(w, http.StatusUnauthorized, ErrorResponse{
			Error:   "unauthenticated",
			Message: "authenticated caller identity is required",
		})
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrNotFound):
		// Always return uniform 403 with zero sibling/existence details.
		writeJSONError(w, http.StatusForbidden, ErrorResponse{
			Error:   "forbidden",
			Message: "not authorized for target bench",
		})
	case errors.Is(err, ErrBenchStopped), errors.Is(err, ErrUpstreamUnavailable):
		b.writeBackendUnavailable(w, service)
	case errors.Is(err, ErrInvalidUpstream):
		writeJSONError(w, http.StatusBadGateway, ErrorResponse{
			Error:   "invalid_upstream",
			Message: "bench upstream route failed safety validation",
			Service: string(service),
		})
	default:
		b.logger.Warn("swarmbridge route resolver failed", "service", service, "error", err)
		b.writeBackendUnavailable(w, service)
	}
}

func (b *Bridge) writeBackendUnavailable(w http.ResponseWriter, service backendService) {
	w.Header().Set("Retry-After", b.retryAfterStr)
	msg := "bench backend is stopped or unreachable"
	if service == serviceState {
		msg = "bench state backend (anvil-rs) is stopped or unreachable"
	} else if service == serviceSwarm {
		msg = "bench swarm backend is stopped or unreachable"
	}
	writeJSONError(w, http.StatusServiceUnavailable, ErrorResponse{
		Error:     "backend_unavailable",
		Message:   msg,
		Status:    "unavailable",
		Service:   string(service),
		Retryable: true,
	})
}

func writeJSONError(w http.ResponseWriter, status int, payload ErrorResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (b *Bridge) matchRoute(r *http.Request) (matchedRoute, int, string, string) {
	p := r.URL.Path
	if !strings.HasPrefix(p, b.basePath+"/") {
		return matchedRoute{}, http.StatusNotFound, "not_found", "unknown swarmbridge route"
	}
	rel := strings.TrimPrefix(p, b.basePath)

	// /api/v1/me/state/*
	if strings.HasPrefix(rel, "/state/") {
		subpath := strings.TrimPrefix(rel, "/state/")
		if subpath == "" || strings.HasSuffix(subpath, "/") {
			return matchedRoute{}, http.StatusNotFound, "not_found", "missing state resource path"
		}
		if !validateSafeSubpathSegments(subpath) {
			return matchedRoute{}, http.StatusBadRequest, "invalid_path", "invalid state resource path"
		}
		if !isAllowedStandardMethod(r.Method) {
			return matchedRoute{}, http.StatusMethodNotAllowed, "method_not_allowed", "HTTP method not allowed on state endpoint"
		}
		kind := routeStandard
		if r.Method == http.MethodGet && (subpath == "events" || strings.HasSuffix(subpath, "/events")) && acceptsEventStream(r.Header) {
			kind = routeStateSSE
		} else if (r.Method == http.MethodGet || r.Method == http.MethodHead) && subpath == "prds" {
			kind = routeStatePRDs
		} else if (r.Method == http.MethodGet || r.Method == http.MethodHead) && subpath == "tasks" {
			kind = routeStateTasks
		}
		return matchedRoute{
			service:      serviceState,
			kind:         kind,
			upstreamPath: b.stateUpstreamPrefix + "/" + subpath,
		}, 0, "", ""
	}

	// /api/v1/me/swarms (exact)
	if rel == "/swarms" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			return matchedRoute{}, http.StatusMethodNotAllowed, "method_not_allowed", "HTTP method not allowed on swarms endpoint"
		}
		return matchedRoute{
			service:      serviceSwarm,
			kind:         routeStandard,
			upstreamPath: b.swarmUpstreamPrefix,
		}, 0, "", ""
	}

	// /api/v1/me/swarms/{swarm_id}...
	if strings.HasPrefix(rel, "/swarms/") {
		subpath := strings.TrimPrefix(rel, "/swarms/")
		if subpath == "" || strings.HasSuffix(subpath, "/") {
			return matchedRoute{}, http.StatusNotFound, "not_found", "missing swarm identifier"
		}
		segments := strings.Split(subpath, "/")
		swarmID := segments[0]
		if !isSafePathSegment(swarmID) {
			return matchedRoute{}, http.StatusBadRequest, "invalid_swarm_id", "invalid swarm identifier"
		}
		rest := segments[1:]
		for _, seg := range rest {
			if !isSafePathSegment(seg) {
				return matchedRoute{}, http.StatusBadRequest, "invalid_path", "invalid swarm subpath segment"
			}
		}

		upstreamPath := b.swarmUpstreamPrefix + "/" + subpath

		// /swarms/{swarm_id}/board/events (SSE)
		if len(rest) == 2 && rest[0] == "board" && rest[1] == "events" {
			if r.Method != http.MethodGet {
				return matchedRoute{}, http.StatusMethodNotAllowed, "method_not_allowed", "board/events requires GET"
			}
			return matchedRoute{
				service:      serviceSwarm,
				kind:         routeBoardSSE,
				upstreamPath: upstreamPath,
				swarmID:      swarmID,
			}, 0, "", ""
		}

		// /swarms/{swarm_id}/board/posts
		if len(rest) == 2 && rest[0] == "board" && rest[1] == "posts" {
			switch r.Method {
			case http.MethodPost:
				return matchedRoute{
					service:      serviceSwarm,
					kind:         routeBoardPost,
					upstreamPath: upstreamPath,
					swarmID:      swarmID,
				}, 0, "", ""
			case http.MethodGet, http.MethodHead:
				return matchedRoute{
					service:      serviceSwarm,
					kind:         routeStandard,
					upstreamPath: upstreamPath,
					swarmID:      swarmID,
				}, 0, "", ""
			default:
				return matchedRoute{}, http.StatusMethodNotAllowed, "method_not_allowed", "board/posts requires GET or POST"
			}
		}

		// /swarms/{swarm_id}/members
		if len(rest) == 1 && rest[0] == "members" {
			switch r.Method {
			case http.MethodPost:
				return matchedRoute{
					service:      serviceSwarm,
					kind:         routeMemberControl,
					upstreamPath: upstreamPath,
					swarmID:      swarmID,
				}, 0, "", ""
			case http.MethodGet, http.MethodHead:
				return matchedRoute{
					service:      serviceSwarm,
					kind:         routeStandard,
					upstreamPath: upstreamPath,
					swarmID:      swarmID,
				}, 0, "", ""
			default:
				return matchedRoute{}, http.StatusMethodNotAllowed, "method_not_allowed", "members endpoint requires GET or POST"
			}
		}

		// /swarms/{swarm_id}/members/{member_name}[/{action}]
		if len(rest) >= 2 && rest[0] == "members" {
			if len(rest) > 3 {
				return matchedRoute{}, http.StatusNotFound, "not_found", "unknown swarm member route"
			}
			if !isSafeMemberName(rest[1]) {
				return matchedRoute{}, http.StatusBadRequest, "invalid_member_name", "invalid swarm member name"
			}
			if len(rest) == 3 {
				if !isAllowedMemberAction(rest[2]) {
					return matchedRoute{}, http.StatusBadRequest, "invalid_member_action", "unsupported member control action"
				}
				if r.Method != http.MethodPost && r.Method != http.MethodPatch {
					return matchedRoute{}, http.StatusMethodNotAllowed, "method_not_allowed", "member action requires POST or PATCH"
				}
				return matchedRoute{
					service:      serviceSwarm,
					kind:         routeMemberAction,
					upstreamPath: upstreamPath,
					swarmID:      swarmID,
					memberName:   rest[1],
					memberAction: rest[2],
				}, 0, "", ""
			}
			if !isAllowedStandardMethod(r.Method) {
				return matchedRoute{}, http.StatusMethodNotAllowed, "method_not_allowed", "HTTP method not allowed on member endpoint"
			}
			kind := routeStandard
			if r.Method == http.MethodPost || r.Method == http.MethodPatch || r.Method == http.MethodPut {
				kind = routeMemberAction
			}
			return matchedRoute{
				service:      serviceSwarm,
				kind:         kind,
				upstreamPath: upstreamPath,
				swarmID:      swarmID,
				memberName:   rest[1],
			}, 0, "", ""
		}

		// /swarms/{swarm_id}/replay
		if len(rest) == 1 && rest[0] == "replay" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				return matchedRoute{}, http.StatusMethodNotAllowed, "method_not_allowed", "replay export requires GET"
			}
			return matchedRoute{
				service:      serviceSwarm,
				kind:         routeReplayExport,
				upstreamPath: upstreamPath,
				swarmID:      swarmID,
			}, 0, "", ""
		}

		// Other subpaths under /swarms/{swarm_id} (e.g. /swarms/{id}, /roles, /policy)
		if !isAllowedStandardMethod(r.Method) {
			return matchedRoute{}, http.StatusMethodNotAllowed, "method_not_allowed", "HTTP method not allowed on swarm endpoint"
		}
		return matchedRoute{
			service:      serviceSwarm,
			kind:         routeStandard,
			upstreamPath: upstreamPath,
			swarmID:      swarmID,
		}, 0, "", ""
	}

	return matchedRoute{}, http.StatusNotFound, "not_found", "unknown swarmbridge route"
}

func (b *Bridge) readAndValidateBody(
	w http.ResponseWriter,
	r *http.Request,
	route matchedRoute,
) (body []byte, idempotencyKey string, errStatus int, errCode string, errMsg string) {
	kind := route.kind
	ctVals := r.Header.Values("Content-Type")
	if len(ctVals) > 1 {
		return nil, "", http.StatusUnsupportedMediaType, "unsupported_media_type", "duplicate Content-Type header is not allowed"
	}
	hasContentType := len(ctVals) == 1
	if hasContentType {
		ct := strings.TrimSpace(ctVals[0])
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || !strings.EqualFold(mediaType, "application/json") {
			return nil, "", http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json"
		}
	}

	requiresBody := kind == routeBoardPost || kind == routeMemberControl || (kind == routeMemberAction && route.memberAction == "")

	if r.Body == nil {
		if requiresBody {
			return nil, "", http.StatusBadRequest, "invalid_json", "JSON request body is required"
		}
		return nil, "", 0, "", ""
	}

	limited := http.MaxBytesReader(w, r.Body, b.maxBodyBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, "", http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds maximum allowed size"
		}
		return nil, "", http.StatusBadRequest, "invalid_body", "failed to read request body"
	}

	if !utf8.Valid(raw) {
		return nil, "", http.StatusBadRequest, "invalid_json", "request body must be valid UTF-8"
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if requiresBody {
			return nil, "", http.StatusBadRequest, "invalid_json", "JSON request body is required"
		}
		return nil, "", 0, "", ""
	}

	if !hasContentType {
		return nil, "", http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type: application/json header is required"
	}

	switch kind {
	case routeBoardPost:
		validated, reqID, vErr := validateBoardPostBody(trimmed)
		if vErr != nil {
			return nil, "", http.StatusBadRequest, "invalid_request", vErr.Error()
		}
		return validated, reqID, 0, "", ""

	case routeMemberControl, routeMemberAction:
		validated, reqID, vErr := validateMemberControlBody(trimmed, route.memberName, route.memberAction)
		if vErr != nil {
			return nil, "", http.StatusBadRequest, "invalid_request", vErr.Error()
		}
		return validated, reqID, 0, "", ""

	default:
		if err := validateSingleJSONValue(trimmed); err != nil {
			return nil, "", http.StatusBadRequest, "invalid_json", err.Error()
		}
		return trimmed, "", 0, "", ""
	}
}

var (
	allowedBoardPostFields = map[string]struct{}{
		"body":       {},
		"kind":       {},
		"request_id": {},
	}
	allowedMemberControlFields = map[string]struct{}{
		"action":         {},
		"enabled":        {},
		"name":           {},
		"member":         {},
		"memberName":     {},
		"roleId":         {},
		"specialty":      {},
		"role_id":        {},
		"workspaceMode":  {},
		"workspace_mode": {},
		"worktreePath":   {},
		"worktree_path":  {},
		"conversation":   {},
		"model":          {},
		"budget":         {},
		"meteredOptIn":   {},
		"metered_opt_in": {},
		"force":          {},
		"request_id":     {},
		"requestId":      {},
	}
	allowedMemberBudgetFields = map[string]struct{}{
		"instructions":            {},
		"trigger":                 {},
		"thinking":                {},
		"participation":           {},
		"guestParticipationLimit": {},
		"responseLength":          {},
		"askFollowUps":            {},
		"cooldownSeconds":         {},
		"workTools":               {},
		"contextTokens":           {},
		"memoryMessages":          {},
		"lifetimeMinutes":         {},
		"allowedProviders":        {},
		"allowed_providers":       {},
		"maxTokens":               {},
		"max_tokens":              {},
		"onLimit":                 {},
		"on_limit":                {},
	}
)

// decodeStrictJSONObject parses raw as a single JSON object using exact
// case-sensitive key matching, rejecting unknown keys, duplicate keys,
// non-object roots, and trailing JSON data.
func decodeStrictJSONObject(raw []byte, allowed map[string]struct{}) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("malformed JSON object: %v", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("payload must be a JSON object")
	}

	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("malformed JSON object key: %v", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("JSON object key must be a string")
		}
		if _, permitted := allowed[key]; !permitted {
			return nil, fmt.Errorf("unknown field %q", key)
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("duplicate field %q", key)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, fmt.Errorf("malformed value for field %q: %v", key, err)
		}
		fields[key] = val
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("malformed JSON object terminator: %v", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errors.New("expected closing brace for JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected trailing JSON data")
	}
	return fields, nil
}

func decodeStrictString(raw json.RawMessage) (string, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", errors.New("must be a string, not null")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", errors.New("must be a string")
	}
	return s, nil
}

func decodeNullableString(raw json.RawMessage) (val string, isNull bool, err error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", true, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false, errors.New("must be a string or null")
	}
	return s, false, nil
}

func decodeStrictInt64(raw json.RawMessage) (int64, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return 0, errors.New("must be an integer, not null")
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, errors.New("must be an integer")
	}
	return n, nil
}

func decodeStrictBool(raw json.RawMessage) (bool, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false, errors.New("must be a boolean, not null")
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, errors.New("must be a boolean")
	}
	return b, nil
}

func decodeStrictStringSlice(raw json.RawMessage) ([]string, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, errors.New("must be an array of strings, not null")
	}
	var rawElems []json.RawMessage
	if err := json.Unmarshal(raw, &rawElems); err != nil {
		return nil, errors.New("must be an array of strings")
	}
	out := make([]string, len(rawElems))
	for i, elem := range rawElems {
		s, err := decodeStrictString(elem)
		if err != nil {
			return nil, fmt.Errorf("element %d %v", i, err)
		}
		out[i] = s
	}
	return out, nil
}

func validateBoardPostBody(raw []byte) ([]byte, string, error) {
	fields, err := decodeStrictJSONObject(raw, allowedBoardPostFields)
	if err != nil {
		return nil, "", fmt.Errorf("malformed board post JSON: %v", err)
	}

	rawReqID, ok := fields["request_id"]
	if !ok {
		return nil, "", errors.New("request_id is required")
	}
	reqID, err := decodeStrictString(rawReqID)
	if err != nil {
		return nil, "", fmt.Errorf("request_id %v", err)
	}
	if err := validateRequestID(reqID); err != nil {
		return nil, "", err
	}

	rawBody, ok := fields["body"]
	if !ok {
		return nil, "", errors.New("body is required")
	}
	body, err := decodeStrictString(rawBody)
	if err != nil {
		return nil, "", fmt.Errorf("body %v", err)
	}
	bodyRunes := utf8.RuneCountInString(body)
	if bodyRunes < 1 || bodyRunes > MaxBoardPostBodyRunes {
		return nil, "", fmt.Errorf("body length must be between 1 and %d characters", MaxBoardPostBodyRunes)
	}
	if strings.IndexByte(body, 0) >= 0 {
		return nil, "", errors.New("body must not contain NUL bytes")
	}

	req := CreateBoardPostRequest{
		Body:      body,
		RequestID: reqID,
	}
	if rawKind, hasKind := fields["kind"]; hasKind {
		kind, err := decodeStrictString(rawKind)
		if err != nil {
			return nil, "", fmt.Errorf("kind %v", err)
		}
		if !isValidBoardPostKind(kind) {
			return nil, "", fmt.Errorf("invalid post kind %q", kind)
		}
		req.Kind = kind
	}

	canonical, err := json.Marshal(req)
	if err != nil {
		return nil, "", errors.New("failed to encode validated board post")
	}
	return canonical, req.RequestID, nil
}

func canonicalMemberAction(action string) string {
	switch action {
	case "model":
		return "set_model"
	case "budget", "set_budget":
		return "update_budget"
	default:
		return action
	}
}

func validateMemberControlBody(raw []byte, urlMemberName, urlAction string) ([]byte, string, error) {
	fields, err := decodeStrictJSONObject(raw, allowedMemberControlFields)
	if err != nil {
		return nil, "", fmt.Errorf("malformed member control JSON: %v", err)
	}

	canonical := make(map[string]any, len(fields)+2)

	var bodyAction string
	if rawAction, ok := fields["action"]; ok {
		action, err := decodeStrictString(rawAction)
		if err != nil || (action != "set_owner_budgets" && !isAllowedMemberAction(action)) {
			return nil, "", errors.New("unsupported or invalid member control action")
		}
		bodyAction = canonicalMemberAction(action)
	}
	if urlAction != "" {
		wantAction := canonicalMemberAction(urlAction)
		if bodyAction != "" && bodyAction != wantAction {
			return nil, "", errors.New("body action does not match URL action")
		}
		canonical["action"] = wantAction
	} else {
		if bodyAction == "" {
			return nil, "", errors.New("action is required for member mutations")
		}
		canonical["action"] = bodyAction
	}

	if canonical["action"] == "set_owner_budgets" {
		enabled, err := decodeStrictBool(fields["enabled"])
		if urlMemberName != "" || urlAction != "" || len(fields) != 2 || err != nil {
			return nil, "", errors.New("set_owner_budgets requires only action and a boolean enabled")
		}
		canonical["enabled"] = enabled
		payload, err := json.Marshal(canonical)
		return payload, "", err
	}
	if _, ok := fields["enabled"]; ok {
		return nil, "", errors.New("enabled requires set_owner_budgets")
	}
	if bodyAction == "join" {
		if urlMemberName != "" || len(fields) != 1 {
			return nil, "", errors.New("join accepts only the action field")
		}
		return []byte(`{"action":"join"}`), "", nil
	}
	if raw, ok := fields["specialty"]; ok {
		value, err := decodeStrictString(raw)
		if err != nil || value == "" || strings.TrimSpace(value) != value || utf8.RuneCountInString(value) > 80 || hasControlChars(value) {
			return nil, "", errors.New("invalid specialty")
		}
		canonical["specialty"] = value
	}

	var memberName string
	nameAliasCount := 0
	for _, key := range []string{"name", "member", "memberName"} {
		rawName, ok := fields[key]
		if !ok {
			continue
		}
		nameAliasCount++
		name, err := decodeStrictString(rawName)
		if err != nil || !isSafeMemberName(name) {
			return nil, "", fmt.Errorf("invalid %s value", key)
		}
		memberName = name
	}
	if nameAliasCount > 1 {
		return nil, "", errors.New("conflicting member name alias fields")
	}
	if urlMemberName != "" {
		if memberName != "" && memberName != urlMemberName {
			return nil, "", errors.New("body member name does not match URL member name")
		}
		canonical["name"] = urlMemberName
	} else {
		if memberName == "" {
			return nil, "", errors.New("name is required for member mutations")
		}
		canonical["name"] = memberName
	}

	if err := validateAliasBoundedString(fields, canonical, "roleId", "role_id", "roleId", MaxRoleIDRunes); err != nil {
		return nil, "", err
	}

	if _, hasA := fields["workspaceMode"]; hasA {
		if _, hasB := fields["workspace_mode"]; hasB {
			return nil, "", errors.New("conflicting workspaceMode and workspace_mode fields")
		}
	}
	for _, key := range []string{"workspaceMode", "workspace_mode"} {
		rawMode, ok := fields[key]
		if !ok {
			continue
		}
		mode, err := decodeStrictString(rawMode)
		if err != nil || !isValidWorkspaceMode(mode) {
			return nil, "", fmt.Errorf("invalid %s value", key)
		}
		canonical["workspaceMode"] = mode
	}

	if _, hasA := fields["worktreePath"]; hasA {
		if _, hasB := fields["worktree_path"]; hasB {
			return nil, "", errors.New("conflicting worktreePath and worktree_path fields")
		}
	}
	for _, key := range []string{"worktreePath", "worktree_path"} {
		if err := validateNullableFieldAs(fields, canonical, key, "worktreePath", MaxWorktreePathRunes); err != nil {
			return nil, "", err
		}
	}

	if err := validateNullableFieldAs(fields, canonical, "conversation", "conversation", MaxConversationRunes); err != nil {
		return nil, "", err
	}
	if err := validateNullableFieldAs(fields, canonical, "model", "model", MaxModelRunes); err != nil {
		return nil, "", err
	}

	if _, hasA := fields["meteredOptIn"]; hasA {
		if _, hasB := fields["metered_opt_in"]; hasB {
			return nil, "", errors.New("conflicting meteredOptIn and metered_opt_in fields")
		}
	}
	for _, key := range []string{"meteredOptIn", "metered_opt_in"} {
		rawBool, ok := fields[key]
		if !ok {
			continue
		}
		v, err := decodeStrictBool(rawBool)
		if err != nil {
			return nil, "", fmt.Errorf("%s %v", key, err)
		}
		canonical["meteredOptIn"] = v
	}

	if rawForce, ok := fields["force"]; ok {
		v, err := decodeStrictBool(rawForce)
		if err != nil {
			return nil, "", fmt.Errorf("force %v", err)
		}
		canonical["force"] = v
	}

	if _, hasA := fields["request_id"]; hasA {
		if _, hasB := fields["requestId"]; hasB {
			return nil, "", errors.New("conflicting request_id and requestId fields")
		}
	}
	var reqID string
	for _, key := range []string{"request_id", "requestId"} {
		rawID, ok := fields[key]
		if !ok {
			continue
		}
		id, err := decodeStrictString(rawID)
		if err != nil {
			return nil, "", fmt.Errorf("%s %v", key, err)
		}
		if err := validateRequestID(id); err != nil {
			return nil, "", err
		}
		reqID = id
		canonical["request_id"] = id
	}

	if rawBudget, ok := fields["budget"]; ok {
		budgetCanonical, err := validateMemberBudgetPatch(rawBudget)
		if err != nil {
			return nil, "", err
		}
		canonical["budget"] = budgetCanonical
	}

	encoded, err := json.Marshal(canonical)
	if err != nil {
		return nil, "", errors.New("failed to encode validated member control payload")
	}
	return encoded, reqID, nil
}

var workToolID = regexp.MustCompile(`^(plugin|skill|mcp):[a-z0-9][a-z0-9._-]{0,62}$`)

var triggerDescription = regexp.MustCompile(`^[\pL\pN .,+&()_-]{0,80}$`)

func validateMemberBudgetPatch(raw json.RawMessage) (map[string]any, error) {
	fields, err := decodeStrictJSONObject(raw, allowedMemberBudgetFields)
	if err != nil {
		return nil, fmt.Errorf("invalid budget object: %v", err)
	}

	canonical := make(map[string]any, len(fields))

	if raw, ok := fields["instructions"]; ok {
		value, err := decodeStrictString(raw)
		if err != nil || len(value) > 2048 || strings.ContainsRune(value, 0) {
			return nil, errors.New("invalid agent instructions")
		}
		canonical["instructions"] = value
	}
	if raw, ok := fields["trigger"]; ok {
		value, err := decodeStrictString(raw)
		if err != nil || !triggerDescription.MatchString(value) {
			return nil, errors.New("invalid agent trigger")
		}
		canonical["trigger"] = value
	}
	if raw, ok := fields["thinking"]; ok {
		level, err := decodeStrictString(raw)
		if err != nil || (level != "auto" && level != "low" && level != "medium" && level != "high" && level != "xhigh") {
			return nil, errors.New("invalid thinking level")
		}
		canonical["thinking"] = level
	}
	for _, key := range []string{"participation", "guestParticipationLimit"} {
		if raw, ok := fields[key]; ok {
			level, err := decodeStrictString(raw)
			if err != nil || (level != "direct" && level != "reserved" && level != "balanced" && level != "proactive" && level != "collaborative") {
				return nil, errors.New("invalid participation level")
			}
			canonical[key] = level
		}
	}
	if raw, ok := fields["responseLength"]; ok {
		length, err := decodeStrictString(raw)
		if err != nil || (length != "brief" && length != "standard" && length != "detailed") {
			return nil, errors.New("invalid response length")
		}
		canonical["responseLength"] = length
	}
	if raw, ok := fields["askFollowUps"]; ok {
		enabled, err := decodeStrictBool(raw)
		if err != nil {
			return nil, errors.New("invalid follow-up setting")
		}
		canonical["askFollowUps"] = enabled
	}
	if raw, ok := fields["workTools"]; ok {
		tools, err := decodeStrictStringSlice(raw)
		if err != nil || len(tools) > 16 {
			return nil, errors.New("invalid work tool selection")
		}
		seen := make(map[string]bool, len(tools))
		for _, id := range tools {
			if seen[id] || !workToolID.MatchString(id) {
				return nil, errors.New("invalid or duplicate work tool ID")
			}
			seen[id] = true
		}
		canonical["workTools"] = tools
	}

	for key, limits := range map[string][2]int64{
		"contextTokens":   {1024, 1048576},
		"memoryMessages":  {0, 200},
		"cooldownSeconds": {0, 3600},
		"lifetimeMinutes": {0, 525600},
	} {
		if rawValue, ok := fields[key]; ok {
			value, err := decodeStrictInt64(rawValue)
			if err != nil || value < limits[0] || value > limits[1] {
				return nil, fmt.Errorf("budget.%s must be an integer from %d to %d", key, limits[0], limits[1])
			}
			canonical[key] = value
		}
	}

	if _, hasA := fields["maxTokens"]; hasA {
		if _, hasB := fields["max_tokens"]; hasB {
			return nil, errors.New("conflicting budget.maxTokens and budget.max_tokens fields")
		}
	}
	for _, key := range []string{"maxTokens", "max_tokens"} {
		rawMax, ok := fields[key]
		if !ok {
			continue
		}
		v, err := decodeStrictInt64(rawMax)
		if err != nil || v < 0 {
			return nil, fmt.Errorf("budget.%s must be a non-negative integer", key)
		}
		canonical["maxTokens"] = v
	}

	if _, hasA := fields["onLimit"]; hasA {
		if _, hasB := fields["on_limit"]; hasB {
			return nil, errors.New("conflicting budget.onLimit and budget.on_limit fields")
		}
	}
	for _, key := range []string{"onLimit", "on_limit"} {
		rawLim, ok := fields[key]
		if !ok {
			continue
		}
		s, err := decodeStrictString(rawLim)
		if err != nil || (s != "pause" && s != "fallback-local") {
			return nil, fmt.Errorf("budget.%s must be pause or fallback-local", key)
		}
		canonical["onLimit"] = s
	}

	if _, hasA := fields["allowedProviders"]; hasA {
		if _, hasB := fields["allowed_providers"]; hasB {
			return nil, errors.New("conflicting budget.allowedProviders and budget.allowed_providers fields")
		}
	}
	for _, key := range []string{"allowedProviders", "allowed_providers"} {
		rawProviders, ok := fields[key]
		if !ok {
			continue
		}
		providers, err := decodeStrictStringSlice(rawProviders)
		if err != nil {
			return nil, fmt.Errorf("budget.%s %v", key, err)
		}
		for i, provider := range providers {
			n := utf8.RuneCountInString(provider)
			if n < 1 || n > MaxProviderRunes || strings.TrimSpace(provider) != provider || hasControlChars(provider) {
				return nil, fmt.Errorf("budget.%s[%d] is invalid", key, i)
			}
		}
		canonical["allowedProviders"] = providers
	}

	return canonical, nil
}

func validateAliasBoundedString(fields map[string]json.RawMessage, canonical map[string]any, nameA, nameB, canonicalKey string, maxRunes int) error {
	_, hasA := fields[nameA]
	_, hasB := fields[nameB]
	if hasA && hasB {
		return fmt.Errorf("conflicting %s and %s fields", nameA, nameB)
	}
	for _, name := range []string{nameA, nameB} {
		rawVal, ok := fields[name]
		if !ok {
			continue
		}
		s, err := decodeStrictString(rawVal)
		if err != nil {
			return fmt.Errorf("invalid %s value", name)
		}
		n := utf8.RuneCountInString(s)
		if n < 1 || n > maxRunes || strings.TrimSpace(s) != s || hasControlChars(s) {
			return fmt.Errorf("invalid %s value", name)
		}
		canonical[canonicalKey] = s
	}
	return nil
}

func validateNullableFieldAs(fields map[string]json.RawMessage, canonical map[string]any, name, canonicalKey string, maxRunes int) error {
	rawVal, ok := fields[name]
	if !ok {
		return nil
	}
	val, isNull, err := decodeNullableString(rawVal)
	if err != nil {
		return fmt.Errorf("invalid %s value", name)
	}
	if isNull {
		canonical[canonicalKey] = nil
		return nil
	}
	n := utf8.RuneCountInString(val)
	if n < 1 || n > maxRunes || hasControlChars(val) {
		return fmt.Errorf("invalid %s value", name)
	}
	canonical[canonicalKey] = val
	return nil
}

func isValidWorkspaceMode(mode string) bool {
	return mode == "inherit" || mode == "branch" || mode == "share"
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func validateSingleJSONValue(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("malformed JSON body: %v", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

// ValidateLoopbackURL strictly validates that raw is an exact loopback HTTP base URL
// of the form http://127.0.0.1:<port> with no userinfo, path, query, or fragment.
func ValidateLoopbackURL(raw string) (*url.URL, error) {
	if raw == "" || !utf8.ValidString(raw) {
		return nil, fmt.Errorf("%w: empty or invalid UTF-8 upstream URL", ErrInvalidUpstream)
	}
	if strings.TrimSpace(raw) != raw {
		return nil, fmt.Errorf("%w: upstream URL must not have surrounding whitespace", ErrInvalidUpstream)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f || c == '\\' {
			return nil, fmt.Errorf("%w: upstream URL contains forbidden byte", ErrInvalidUpstream)
		}
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: parse error: %v", ErrInvalidUpstream, err)
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("%w: scheme must be http, got %q", ErrInvalidUpstream, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo is forbidden", ErrInvalidUpstream)
	}
	if u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("%w: opaque, query, and fragment components are forbidden", ErrInvalidUpstream)
	}
	if u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("%w: non-empty upstream path is forbidden", ErrInvalidUpstream)
	}

	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return nil, fmt.Errorf("%w: authority must be 127.0.0.1:<port>", ErrInvalidUpstream)
	}
	if host != "127.0.0.1" {
		return nil, fmt.Errorf("%w: host must be literal 127.0.0.1, got %q", ErrInvalidUpstream, host)
	}
	port, err := parseStrictPort(portStr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidUpstream, err)
	}

	return &url.URL{
		Scheme: "http",
		Host:   "127.0.0.1:" + strconv.Itoa(port),
	}, nil
}

func validateLoopbackDialAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return fmt.Errorf("%w: refusing non-loopback dial target %q", ErrInvalidUpstream, addr)
	}
	if _, err := parseStrictPort(portStr); err != nil {
		return fmt.Errorf("%w: invalid dial port %q", ErrInvalidUpstream, portStr)
	}
	return nil
}

func parseStrictPort(portStr string) (int, error) {
	if portStr == "" {
		return 0, errors.New("empty port")
	}
	if len(portStr) > 1 && portStr[0] == '0' {
		return 0, errors.New("port must not have leading zeros")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, errors.New("port must be numeric")
		}
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, errors.New("port out of range 1..65535")
	}
	return p, nil
}

func defaultCallerExtractor(r *http.Request) (Caller, error) {
	c, ok := CallerFromContext(r.Context())
	if !ok {
		return Caller{}, ErrUnauthenticated
	}
	return c, nil
}

func isValidCaller(c Caller) bool {
	if c.Principal == "" || strings.TrimSpace(c.Principal) != c.Principal || len(c.Principal) > 128 {
		return false
	}
	if !utf8.ValidString(c.Principal) || hasControlChars(c.Principal) {
		return false
	}
	if c.Username != "" && (len(c.Username) > 64 || !utf8.ValidString(c.Username) || hasControlChars(c.Username)) {
		return false
	}
	if c.Role != "" && (len(c.Role) > 32 || !utf8.ValidString(c.Role) || hasControlChars(c.Role)) {
		return false
	}
	return true
}

func normalizeCleanPrefix(prefix, field string) (string, error) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || prefix[0] != '/' || prefix == "/" {
		return "", fmt.Errorf("%w: %s must be a non-root absolute path prefix", ErrInvalidConfig, field)
	}
	if strings.Contains(prefix, "//") || strings.Contains(prefix, "..") || strings.Contains(prefix, "\\") || hasControlChars(prefix) {
		return "", fmt.Errorf("%w: invalid %s %q", ErrInvalidConfig, field, prefix)
	}
	return strings.TrimRight(prefix, "/"), nil
}

func extractRawRequestTarget(r *http.Request) string {
	if r.RequestURI != "" {
		return r.RequestURI
	}
	return r.URL.RequestURI()
}

// validateRequestTarget enforces origin-form targets and rejects //, \, NUL,
// CR/LF, fragments, dot-segment traversals, and percent-encoded traversal delimiters.
func validateRequestTarget(rawTarget string) error {
	if len(rawTarget) == 0 || rawTarget[0] != '/' {
		return errors.New("request target must be origin-form starting with /")
	}
	if !utf8.ValidString(rawTarget) {
		return errors.New("request target is not valid UTF-8")
	}
	for i := 0; i < len(rawTarget); i++ {
		c := rawTarget[i]
		if c == 0 || c == '\r' || c == '\n' || c == '#' || c < 0x20 || c == 0x7f {
			return errors.New("request target contains forbidden control or fragment byte")
		}
	}

	pathPart := rawTarget
	if qIdx := strings.IndexByte(rawTarget, '?'); qIdx >= 0 {
		pathPart = rawTarget[:qIdx]
	}

	if strings.Contains(pathPart, "//") || strings.Contains(pathPart, "\\") {
		return errors.New("request path contains forbidden double slash or backslash")
	}

	for i := 0; i < len(pathPart); i++ {
		if pathPart[i] != '%' {
			continue
		}
		if i+2 >= len(pathPart) {
			return errors.New("malformed percent-encoding in request path")
		}
		hi, okHi := fromHex(pathPart[i+1])
		lo, okLo := fromHex(pathPart[i+2])
		if !okHi || !okLo {
			return errors.New("invalid hex digit in percent-encoding")
		}
		decoded := (hi << 4) | lo
		if decoded == '.' || decoded == '/' || decoded == '\\' || decoded < 0x20 || decoded == 0x7f {
			return errors.New("forbidden percent-encoded traversal or control byte in path")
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

func parseAndSanitizeQuery(r *http.Request, validateSince bool) (benchID string, sanitizedQuery string, err error) {
	rawQ := r.URL.RawQuery
	if rawQ == "" {
		return "", "", nil
	}
	if !utf8.ValidString(rawQ) || hasControlChars(rawQ) {
		return "", "", errors.New("query string contains invalid characters")
	}
	vals, err := url.ParseQuery(rawQ)
	if err != nil {
		return "", "", errors.New("malformed query string")
	}

	benchVals := vals["bench_id"]
	sandboxVals := vals["sandbox_id"]
	if len(benchVals) > 1 || len(sandboxVals) > 1 {
		return "", "", errors.New("duplicate bench identifier query parameter")
	}
	var bVal, sVal string
	if len(benchVals) == 1 {
		bVal = benchVals[0]
		if !isSafeBenchID(bVal) {
			return "", "", errors.New("invalid bench_id parameter")
		}
	}
	if len(sandboxVals) == 1 {
		sVal = sandboxVals[0]
		if !isSafeBenchID(sVal) {
			return "", "", errors.New("invalid sandbox_id parameter")
		}
	}
	if bVal != "" && sVal != "" && bVal != sVal {
		return "", "", errors.New("conflicting bench_id and sandbox_id parameters")
	}
	if bVal != "" {
		benchID = bVal
	} else {
		benchID = sVal
	}

	// Never forward routing selector parameters or client-supplied upstream overrides.
	vals.Del("bench_id")
	vals.Del("sandbox_id")

	if validateSince {
		if sinceVals, ok := vals["since"]; ok {
			if len(sinceVals) != 1 {
				return "", "", errors.New("duplicate since query parameter")
			}
			if !isNonNegativeDecimalInt(sinceVals[0]) {
				return "", "", errors.New("since must be a non-negative integer")
			}
		}
	}

	for k, list := range vals {
		if hasControlChars(k) {
			return "", "", errors.New("query key contains control characters")
		}
		for _, v := range list {
			if hasControlChars(v) {
				return "", "", errors.New("query value contains control characters")
			}
		}
	}

	return benchID, vals.Encode(), nil
}

func isNonNegativeDecimalInt(s string) bool {
	if s == "" || len(s) > 19 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseInt(s, 10, 64)
	return err == nil
}

func validateRequestID(id string) error {
	if id == "" || strings.TrimSpace(id) != id {
		return errors.New("request_id is required and must not have leading/trailing whitespace")
	}
	if !utf8.ValidString(id) || hasControlChars(id) {
		return errors.New("request_id contains invalid characters")
	}
	if utf8.RuneCountInString(id) > MaxRequestIDRunes {
		return fmt.Errorf("request_id length must be between 1 and %d characters", MaxRequestIDRunes)
	}
	return nil
}

func sanitizeLastEventID(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	id := strings.TrimSpace(raw)
	if len(id) > MaxLastEventIDBytes {
		return "", fmt.Errorf("Last-Event-ID exceeds %d bytes", MaxLastEventIDBytes)
	}
	if !utf8.ValidString(id) || hasControlChars(id) {
		return "", errors.New("Last-Event-ID contains forbidden control characters")
	}
	return id, nil
}

func isValidBoardPostKind(k string) bool {
	switch k {
	case "message", "brief", "decision", "review", "budget", "system":
		return true
	default:
		return false
	}
}

func isAllowedMemberAction(action string) bool {
	switch action {
	case "join", "hire", "pause", "resume", "archive", "restore", "model", "set_model", "budget", "set_budget", "update_budget":
		return true
	default:
		return false
	}
}

func isAllowedStandardMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func methodAllowsBody(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isSafeBenchID(id string) bool {
	if len(id) == 0 || len(id) > MaxBenchIDLen || id == "." || id == ".." {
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

func isSafeMemberName(name string) bool {
	if len(name) == 0 || len(name) > MaxMemberNameRunes {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	first := name[0]
	return (first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')
}

func validateSafeSubpathSegments(subpath string) bool {
	for _, seg := range strings.Split(subpath, "/") {
		if !isSafePathSegment(seg) {
			return false
		}
	}
	return true
}

func isSafePathSegment(seg string) bool {
	if len(seg) == 0 || len(seg) > MaxSwarmIDLen || seg == "." || seg == ".." {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':') {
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

func acceptsEventStream(h http.Header) bool {
	for _, v := range h.Values("Accept") {
		for _, part := range strings.Split(v, ",") {
			mt, _, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err == nil && strings.EqualFold(mt, "text/event-stream") {
				return true
			}
		}
	}
	return false
}

func isJSONContentType(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mt, "application/json") || strings.HasSuffix(strings.ToLower(mt), "+json")
}

// Standard hop-by-hop headers (RFC 9110 §7.6.1).
var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Proxy-Connection":    {},
	"Te":                  {},
	"Trailer":             {},
	"Trailers":            {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

func connectionNominatedHeaders(h http.Header) map[string]struct{} {
	var nominated map[string]struct{}
	for _, val := range h.Values("Connection") {
		for _, tok := range strings.Split(val, ",") {
			name := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(tok))
			if name == "" {
				continue
			}
			if nominated == nil {
				nominated = make(map[string]struct{})
			}
			nominated[name] = struct{}{}
		}
	}
	return nominated
}

// populateSafeRequestHeaders copies ONLY explicitly allowlisted, non-hop-by-hop
// client headers to dst and injects verified caller metadata from the trusted
// Caller struct (never forwarding client X-Anvil-*, Authorization, Cookie, or
// routing/forwarded headers).
func populateSafeRequestHeaders(
	dst, src http.Header,
	caller Caller,
	sandboxID string,
	hasJSONBody bool,
	idempotencyKey string,
) {
	nominated := connectionNominatedHeaders(src)

	allowedClientHeaders := []string{
		"Accept",
		"Accept-Language",
		"If-None-Match",
		"If-Modified-Since",
	}
	for _, key := range allowedClientHeaders {
		if _, isHop := nominated[key]; isHop {
			continue
		}
		for _, val := range src.Values(key) {
			if !hasControlChars(val) {
				dst.Add(key, val)
			}
		}
	}

	if hasJSONBody {
		dst.Set("Content-Type", "application/json; charset=utf-8")
	}

	if idempotencyKey != "" {
		dst.Set("Idempotency-Key", idempotencyKey)
	} else if rawKey := strings.TrimSpace(src.Get("Idempotency-Key")); rawKey != "" {
		if _, isHop := nominated["Idempotency-Key"]; !isHop && validateRequestID(rawKey) == nil {
			dst.Set("Idempotency-Key", rawKey)
		}
	}

	// Inject verified caller metadata (strictly from verified Caller, never client headers).
	if caller.channelOnly {
		dst.Set("X-Anvil-Channel-Only", caller.ChannelID)
	}
	if caller.channelParticipants != "" {
		dst.Set("X-Anvil-Channel-Participants", caller.channelParticipants)
	}
	dst.Set("X-Anvil-Bench-Owner", strconv.FormatBool(caller.ownsBench))
	dst.Set(HeaderCallerPrincipal, caller.Principal)
	if caller.Username != "" {
		dst.Set(HeaderCallerUsername, caller.Username)
	}
	if caller.Role != "" {
		dst.Set(HeaderCallerRole, caller.Role)
	}
	dst.Set(HeaderCallerSandboxID, sandboxID)
}

// copySafeResponseHeaders copies safe upstream response headers while stripping
// hop-by-hop headers, Set-Cookie, authentication/server headers, and any
// upstream-emitted X-Anvil-* headers.
func copySafeResponseHeaders(dst, src http.Header, allowContentDisposition bool) {
	nominated := connectionNominatedHeaders(src)

	for k, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if _, isHop := hopByHopHeaders[canon]; isHop {
			continue
		}
		if _, isNom := nominated[canon]; isNom {
			continue
		}
		if strings.HasPrefix(canon, "X-Anvil-") {
			continue
		}
		switch canon {
		case "Set-Cookie",
			"Www-Authenticate",
			"Server",
			"X-Powered-By",
			"Cache-Control",
			"X-Content-Type-Options",
			"Content-Security-Policy":
			continue
		case "Content-Disposition":
			if !allowContentDisposition {
				continue
			}
		}
		for _, v := range vals {
			if !hasControlChars(v) {
				dst.Add(canon, v)
			}
		}
	}
}
