// Package proxy implements the Anvil Bench authenticating reverse proxy
// (anvil-bench proxy). It verifies and strips X-Anvil-Connect-Identity (acai1),
// preserves the public Host header, mints short-lived Ed25519
// X-Anvil-Roam-Identity (ari1) assertions bound to the target sandbox_id,
// enforces single-origin __Host-roam-target (hrt1) switching, admin_only
// isolation, WebSocket path restrictions, active WebSocket revocation, and
// on-demand provisioning over provision.sock.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/fakoli/anvil-bench/internal/crypto"
	"github.com/fakoli/anvil-bench/internal/db"
)

const (
	// DefaultListenAddr is the default loopback listen address for bench-proxy.
	DefaultListenAddr = "127.0.0.1:18470"

	// DefaultResourceID is the canonical Anvil Connect resource identifier for bench.
	DefaultResourceID = "bench"

	// DefaultWebSocketPathPrefix is the default adapter-declared WebSocket path prefix.
	DefaultWebSocketPathPrefix = "/chord"

	// DefaultSignInPrefix is the default runtime sign-in prefix from sso-contract.v1.json.
	DefaultSignInPrefix = "/_pi-roam/sign-in/anvil-connect/"

	// DefaultLocalStorageKey is the default runtime localStorage session key cleared on switch.
	DefaultLocalStorageKey = "pi.sign-in"

	// RouteMine clears __Host-roam-target and returns the caller to their own bench.
	RouteMine = "/_anvil/mine"

	// RouteSwitchPrefix sets __Host-roam-target for a target sandbox_id.
	RouteSwitchPrefix = "/_anvil/switch/"

	// RouteJoinPrefix sets __Host-roam-target and redirects into the runtime invite redeem flow.
	RouteJoinPrefix = "/_anvil/join/"

	// RuntimePrefix is the single-origin runtime path prefix stripped before forwarding HTTP upstream.
	RuntimePrefix = "/_runtime"

	// DefaultRuntimeReturnPath is the default in-iframe return_to path for /_anvil/switch and /_anvil/mine.
	DefaultRuntimeReturnPath = "/_runtime/"

	// DefaultJoinReturnPath is the default top-level return_to path for /_anvil/join.
	DefaultJoinReturnPath = "/#active"

	// RouteHealthz is the loopback-only liveness probe path served ahead of acai1 auth.
	RouteHealthz = "/healthz"

	// DefaultTargetCookieTTL is the default lifetime for __Host-roam-target cookies
	// (always capped by the verified acai1 session_exp).
	DefaultTargetCookieTTL = 12 * time.Hour

	// DefaultProvisionTimeout is the bounded timeout for on-demand provision.sock calls.
	DefaultProvisionTimeout = 3 * time.Second

	// DefaultProvisionRetryAfter is the default Retry-After duration in seconds for HTTP 202.
	DefaultProvisionRetryAfter = 3

	// DefaultDialTimeout is the default TCP dial timeout to loopback bench upstreams.
	DefaultDialTimeout = 5 * time.Second

	// DefaultWSIdleTimeout is the default rolling idle timeout for hijacked WebSocket relays.
	DefaultWSIdleTimeout = 5 * time.Minute

	// RoutesSchemaVersion is the canonical schema identifier for routes.json.
	RoutesSchemaVersion = "anvil-bench-routes/v1"

	maxRoutesFileBytes        int64 = 1 << 20 // 1 MiB
	maxProvisionResponseBytes int64 = 16 * 1024
	maxWSNon101BodyBytes      int64 = 64 * 1024
)

var (
	// DefaultBlockedPrefixes are blocked with HTTP 403 at bench-proxy.
	DefaultBlockedPrefixes = []string{
		"/_pi-roam/invite/",
		"/_p4/",
	}

	// ErrInvalidConfig indicates invalid proxy startup configuration.
	ErrInvalidConfig = errors.New("proxy: invalid configuration")

	// ErrRoutesMissing indicates routes.json does not exist.
	ErrRoutesMissing = errors.New("proxy: routes file missing")

	// ErrRoutesMalformed indicates routes.json failed strict parsing or validation.
	ErrRoutesMalformed = errors.New("proxy: routes file malformed")

	// ErrSymlinkPath indicates a routes.json path traversed or targeted a symlink.
	ErrSymlinkPath = errors.New("proxy: symlink path is forbidden")
)

// Route describes a single bench routing target in routes.json.
type Route struct {
	SandboxID      string   `json:"sandbox_id"`
	OwnerPrincipal string   `json:"owner_principal"`
	OwnerUsername  string   `json:"owner_username"`
	Upstream       string   `json:"upstream"`
	AdminOnly      bool     `json:"admin_only,omitempty"`
	Collaborators  []string `json:"collaborators,omitempty"`

	upstreamURL *url.URL
	collabSet   map[string]struct{}
}

// RouteFile is the on-disk JSON format for routes.json.
type RouteFile struct {
	Schema string  `json:"schema,omitempty"`
	Routes []Route `json:"routes"`
}

// RouteTable is an immutable, validated lookup table of bench routes.
type RouteTable struct {
	bySandbox map[string]*Route
	byOwner   map[string]*Route
}

// NewRouteTable validates and indexes a slice of routes into an immutable RouteTable.
func NewRouteTable(routes []Route) (*RouteTable, error) {
	t := &RouteTable{
		bySandbox: make(map[string]*Route, len(routes)),
		byOwner:   make(map[string]*Route, len(routes)),
	}
	for i := range routes {
		r := routes[i]
		if !isSafeSandboxID(r.SandboxID) {
			return nil, fmt.Errorf("%w: routes[%d]: invalid sandbox_id %q", ErrRoutesMalformed, i, r.SandboxID)
		}
		if !db.IsValidPrincipalID(r.OwnerPrincipal) {
			return nil, fmt.Errorf("%w: routes[%d]: invalid owner_principal %q", ErrRoutesMalformed, i, r.OwnerPrincipal)
		}
		if !isSafeUsername(r.OwnerUsername) {
			return nil, fmt.Errorf("%w: routes[%d]: invalid owner_username", ErrRoutesMalformed, i)
		}
		parsedURL, err := validateLoopbackUpstream(r.Upstream)
		if err != nil {
			return nil, fmt.Errorf("%w: routes[%d]: %v", ErrRoutesMalformed, i, err)
		}
		if _, dup := t.bySandbox[r.SandboxID]; dup {
			return nil, fmt.Errorf("%w: duplicate sandbox_id %q", ErrRoutesMalformed, r.SandboxID)
		}
		if _, dup := t.byOwner[r.OwnerPrincipal]; dup {
			return nil, fmt.Errorf("%w: duplicate owner_principal %q", ErrRoutesMalformed, r.OwnerPrincipal)
		}

		copied := Route{
			SandboxID:      r.SandboxID,
			OwnerPrincipal: r.OwnerPrincipal,
			OwnerUsername:  r.OwnerUsername,
			Upstream:       parsedURL.String(),
			AdminOnly:      r.AdminOnly,
			upstreamURL:    parsedURL,
		}
		if len(r.Collaborators) > 0 {
			copied.Collaborators = make([]string, len(r.Collaborators))
			copied.collabSet = make(map[string]struct{}, len(r.Collaborators))
			for j, c := range r.Collaborators {
				if !db.IsValidPrincipalID(c) {
					return nil, fmt.Errorf("%w: routes[%d].collaborators[%d]: invalid principal %q", ErrRoutesMalformed, i, j, c)
				}
				copied.Collaborators[j] = c
				copied.collabSet[c] = struct{}{}
			}
		}

		t.bySandbox[copied.SandboxID] = &copied
		t.byOwner[copied.OwnerPrincipal] = &copied
	}
	return t, nil
}

// ParseRouteTable strictly parses JSON bytes into a validated RouteTable.
func ParseRouteTable(data []byte) (*RouteTable, error) {
	if int64(len(data)) > maxRoutesFileBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrRoutesMalformed, maxRoutesFileBytes)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrRoutesMalformed)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var rf RouteFile
	if err := dec.Decode(&rf); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRoutesMalformed, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing JSON data", ErrRoutesMalformed)
	}
	if rf.Schema != "" && rf.Schema != RoutesSchemaVersion {
		return nil, fmt.Errorf("%w: unsupported schema %q", ErrRoutesMalformed, rf.Schema)
	}
	if rf.Routes == nil {
		return nil, fmt.Errorf("%w: routes must be a JSON array", ErrRoutesMalformed)
	}
	return NewRouteTable(rf.Routes)
}

// LoadRouteTable securely reads and strictly validates a routes.json file from disk,
// rejecting symlinks, non-regular files, oversized files, and malformed JSON.
func LoadRouteTable(path string) (*RouteTable, error) {
	data, err := readRegularNoSymlinkFile(path, maxRoutesFileBytes)
	if err != nil {
		return nil, err
	}
	return ParseRouteTable(data)
}

// BySandboxID returns a shallow copy of the route for sandboxID, if present.
func (t *RouteTable) BySandboxID(sandboxID string) (*Route, bool) {
	if t == nil {
		return nil, false
	}
	r, ok := t.bySandbox[sandboxID]
	if !ok {
		return nil, false
	}
	return cloneRoute(r), true
}

// ByOwner returns a shallow copy of the route owned by ownerPrincipal, if present.
func (t *RouteTable) ByOwner(ownerPrincipal string) (*Route, bool) {
	if t == nil {
		return nil, false
	}
	r, ok := t.byOwner[ownerPrincipal]
	if !ok {
		return nil, false
	}
	return cloneRoute(r), true
}

func cloneRoute(r *Route) *Route {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Collaborators != nil {
		cp.Collaborators = append([]string(nil), r.Collaborators...)
	}
	if r.collabSet != nil {
		cp.collabSet = make(map[string]struct{}, len(r.collabSet))
		for k := range r.collabSet {
			cp.collabSet[k] = struct{}{}
		}
	}
	if r.upstreamURL != nil {
		u := *r.upstreamURL
		cp.upstreamURL = &u
	}
	return &cp
}

// Len returns the number of routes in the table.
func (t *RouteTable) Len() int {
	if t == nil {
		return 0
	}
	return len(t.bySandbox)
}

// ProvisionRequest is the JSON request sent over provision.sock to ensure a caller's bench exists.
type ProvisionRequest struct {
	Action string `json:"action"`
	Sub    string `json:"sub"`
}

// ProvisionResponse is the JSON response returned by bench-provisioner over provision.sock.
type ProvisionResponse struct {
	Status     string `json:"status"`
	RetryAfter int    `json:"retry_after,omitempty"`
	Message    string `json:"message,omitempty"`
}

// ProvisionerClient triggers on-demand bench provisioning for verified unrouted principals.
type ProvisionerClient interface {
	EnsureBench(ctx context.Context, sub string) (ProvisionResponse, error)
}

// UnixProvisionerClient talks NDJSON over the bench-provisioner Unix domain socket.
type UnixProvisionerClient struct {
	socketPath string
	timeout    time.Duration
}

// NewUnixProvisionerClient creates a bounded Unix-socket client for provision.sock.
func NewUnixProvisionerClient(socketPath string, timeout time.Duration) *UnixProvisionerClient {
	if timeout <= 0 {
		timeout = DefaultProvisionTimeout
	}
	return &UnixProvisionerClient{
		socketPath: socketPath,
		timeout:    timeout,
	}
}

// EnsureBench sends {"action":"ensure","sub":"human:..."} over the Unix socket and parses the reply.
func (c *UnixProvisionerClient) EnsureBench(ctx context.Context, sub string) (ProvisionResponse, error) {
	if c == nil || strings.TrimSpace(c.socketPath) == "" {
		return ProvisionResponse{}, fmt.Errorf("%w: empty provision socket path", ErrInvalidConfig)
	}
	if !db.IsValidPrincipalID(sub) {
		return ProvisionResponse{}, fmt.Errorf("%w: invalid principal for provisioning", ErrInvalidConfig)
	}

	dialCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "unix", c.socketPath)
	if err != nil {
		return ProvisionResponse{}, fmt.Errorf("dial provision socket: %w", err)
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(c.timeout)
	if ctxDeadline, ok := dialCtx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	reqBytes, err := json.Marshal(ProvisionRequest{
		Action: "ensure",
		Sub:    sub,
	})
	if err != nil {
		return ProvisionResponse{}, fmt.Errorf("marshal provision request: %w", err)
	}
	reqBytes = append(reqBytes, '\n')
	if _, err := conn.Write(reqBytes); err != nil {
		return ProvisionResponse{}, fmt.Errorf("write provision request: %w", err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}

	limited := io.LimitReader(conn, maxProvisionResponseBytes+1)
	rawResp, err := io.ReadAll(limited)
	if err != nil {
		return ProvisionResponse{}, fmt.Errorf("read provision response: %w", err)
	}
	if int64(len(rawResp)) > maxProvisionResponseBytes {
		return ProvisionResponse{}, errors.New("provision response exceeds maximum size")
	}

	rawResp = bytes.TrimSpace(rawResp)
	if len(rawResp) == 0 {
		return ProvisionResponse{}, errors.New("empty provision response")
	}

	var resp ProvisionResponse
	dec := json.NewDecoder(bytes.NewReader(rawResp))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		return ProvisionResponse{}, fmt.Errorf("decode provision response: %w", err)
	}
	return resp, nil
}

type trackedConn struct {
	sub       string
	sandboxID string
	closer    io.Closer
}

// ConnRegistry tracks active hijacked WebSocket connections so control.sock
// revocations can immediately close matching sockets without affecting unrelated tenants.
type ConnRegistry struct {
	mu    sync.Mutex
	next  uint64
	conns map[uint64]trackedConn
}

// NewConnRegistry constructs an empty active WebSocket connection registry.
func NewConnRegistry() *ConnRegistry {
	return &ConnRegistry{
		conns: make(map[uint64]trackedConn),
	}
}

// TrackConn registers an active connection tagged with sub and sandboxID and
// returns an idempotent untrack function to call when the connection finishes.
func (r *ConnRegistry) TrackConn(sub, sandboxID string, conn io.Closer) (untrack func()) {
	if r == nil || conn == nil {
		return func() {}
	}
	r.mu.Lock()
	r.next++
	id := r.next
	r.conns[id] = trackedConn{
		sub:       sub,
		sandboxID: sandboxID,
		closer:    conn,
	}
	r.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.conns, id)
			r.mu.Unlock()
		})
	}
}

// RevokeBySub immediately closes all active tracked connections belonging to sub
// and returns the number of connections closed.
func (r *ConnRegistry) RevokeBySub(sub string) int {
	if r == nil || sub == "" {
		return 0
	}
	return r.revokeMatching(func(tc trackedConn) bool {
		return tc.sub == sub
	})
}

// RevokeBySandbox immediately closes all active tracked connections targeting
// sandboxID and returns the number of connections closed.
func (r *ConnRegistry) RevokeBySandbox(sandboxID string) int {
	if r == nil || sandboxID == "" {
		return 0
	}
	return r.revokeMatching(func(tc trackedConn) bool {
		return tc.sandboxID == sandboxID
	})
}

// RevokeMatching closes active tracked connections matching sub and/or sandboxID.
// When both are non-empty, both must match; when one is empty, the other matches.
func (r *ConnRegistry) RevokeMatching(sub, sandboxID string) int {
	if r == nil || (sub == "" && sandboxID == "") {
		return 0
	}
	return r.revokeMatching(func(tc trackedConn) bool {
		if sub != "" && tc.sub != sub {
			return false
		}
		if sandboxID != "" && tc.sandboxID != sandboxID {
			return false
		}
		return true
	})
}

// ActiveCount returns the current number of tracked active connections.
func (r *ConnRegistry) ActiveCount() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

// CloseAll closes every tracked active connection and returns the count closed.
func (r *ConnRegistry) CloseAll() int {
	if r == nil {
		return 0
	}
	return r.revokeMatching(func(trackedConn) bool { return true })
}

func (r *ConnRegistry) revokeMatching(match func(trackedConn) bool) int {
	r.mu.Lock()
	var toClose []io.Closer
	for id, tc := range r.conns {
		if match(tc) {
			toClose = append(toClose, tc.closer)
			delete(r.conns, id)
		}
	}
	r.mu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
	}
	return len(toClose)
}

type tunnelCloser struct {
	once     sync.Once
	client   io.Closer
	upstream io.Closer
}

func (t *tunnelCloser) Close() error {
	var err error
	t.once.Do(func() {
		if t.client != nil {
			if e := t.client.Close(); e != nil && err == nil {
				err = e
			}
		}
		if t.upstream != nil {
			if e := t.upstream.Close(); e != nil && err == nil {
				err = e
			}
		}
	})
	return err
}

type cancelCloser struct {
	cancel context.CancelFunc
}

func (c cancelCloser) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}

type wsIdleWatcher struct {
	timeout time.Duration
	onIdle  func()
	mu      sync.Mutex
	timer   *time.Timer
	stopped bool
}

func newWSIdleWatcher(timeout time.Duration, onIdle func()) *wsIdleWatcher {
	w := &wsIdleWatcher{
		timeout: timeout,
		onIdle:  onIdle,
	}
	if timeout > 0 && onIdle != nil {
		w.timer = time.AfterFunc(timeout, onIdle)
	}
	return w
}

func (w *wsIdleWatcher) touch() {
	if w == nil || w.timeout <= 0 {
		return
	}
	w.mu.Lock()
	if !w.stopped && w.timer != nil {
		w.timer.Reset(w.timeout)
	}
	w.mu.Unlock()
}

func (w *wsIdleWatcher) stop() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.stopped = true
	if w.timer != nil {
		w.timer.Stop()
	}
	w.mu.Unlock()
}

type idleActivityReader struct {
	r     io.Reader
	touch func()
}

func (ir *idleActivityReader) Read(p []byte) (int, error) {
	n, err := ir.r.Read(p)
	if n > 0 && ir.touch != nil {
		ir.touch()
	}
	return n, err
}

type activeRevocation struct {
	seq       uint64
	sub       string
	sandboxID string
	expiresAt time.Time
	reason    string
	localOnly bool
}

type revocationTable struct {
	mu      sync.RWMutex
	nextSeq uint64
	entries []activeRevocation
}

func (rt *revocationTable) add(sub, sandboxID string, expiresAt time.Time, reason string) {
	rt.addEntry(sub, sandboxID, expiresAt, reason, false)
}

func (rt *revocationTable) addEntry(sub, sandboxID string, expiresAt time.Time, reason string, localOnly bool) uint64 {
	if sub == "" && sandboxID == "" {
		return 0
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.nextSeq++
	seq := rt.nextSeq
	rt.entries = append(rt.entries, activeRevocation{
		seq:       seq,
		sub:       sub,
		sandboxID: sandboxID,
		expiresAt: expiresAt.UTC(),
		reason:    reason,
		localOnly: localOnly,
	})
	return seq
}

func (rt *revocationTable) markPersisted(seq uint64) {
	if seq == 0 {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for i := range rt.entries {
		if rt.entries[i].seq == seq {
			rt.entries[i].localOnly = false
			return
		}
	}
}

func (rt *revocationTable) replaceFromDB(revs []db.Revocation, now time.Time) {
	nowUTC := now.UTC()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	next := make([]activeRevocation, 0, len(revs))
	for _, r := range revs {
		next = append(next, activeRevocation{
			sub:       r.Sub,
			sandboxID: r.SandboxID,
			expiresAt: r.ExpiresAt.UTC(),
			reason:    r.Reason,
		})
	}
	// Preserve unexpired local-only entries whose persistence failed (or had no store)
	// so a subsequent reload/SIGHUP never re-admits a revoked principal or sandbox.
	for _, e := range rt.entries {
		if e.localOnly && e.expiresAt.After(nowUTC) {
			next = append(next, e)
		}
	}
	rt.entries = next
}

// isRevoked checks whether any unexpired revocation blocks (sub, sandboxID).
// When sandboxID is empty, only global revocations for sub (entry.sandboxID == "") match.
// When sandboxID is non-empty, global sub revocations, sandbox-wide revocations,
// and exact (sub, sandboxID) revocations match.
func (rt *revocationTable) isRevoked(now time.Time, sub, sandboxID string) (bool, string) {
	nowUTC := now.UTC()
	rt.mu.RLock()
	hasExpired := false
	for _, e := range rt.entries {
		if !e.expiresAt.After(nowUTC) {
			hasExpired = true
			continue
		}
		if revocationMatches(e, sub, sandboxID) {
			reason := e.reason
			rt.mu.RUnlock()
			return true, reason
		}
	}
	rt.mu.RUnlock()

	if hasExpired {
		rt.prune(nowUTC)
	}
	return false, ""
}

func (rt *revocationTable) prune(nowUTC time.Time) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	kept := rt.entries[:0]
	for _, e := range rt.entries {
		if e.expiresAt.After(nowUTC) {
			kept = append(kept, e)
		}
	}
	rt.entries = kept
}

func revocationMatches(e activeRevocation, sub, sandboxID string) bool {
	if sandboxID == "" {
		return e.sub != "" && e.sub == sub && e.sandboxID == ""
	}
	switch {
	case e.sub != "" && e.sandboxID == "":
		return e.sub == sub
	case e.sub == "" && e.sandboxID != "":
		return e.sandboxID == sandboxID
	case e.sub != "" && e.sandboxID != "":
		return e.sub == sub && e.sandboxID == sandboxID
	default:
		return false
	}
}

// Config configures the Anvil Bench authenticating reverse proxy.
type Config struct {
	PublicOrigin string
	PublicHost   string
	ResourceID   string

	ACAIVerifier *crypto.ACAI1Verifier
	ARISigner    *crypto.ARI1Signer
	HRTCodec     *crypto.HRT1Codec

	Routes     *RouteTable
	RoutesPath string

	WebSocketPathPrefix string
	SignInPrefix        string
	LocalStorageKey     string
	BlockedPrefixes     []string

	TargetCookieTTL time.Duration

	ProvisionSocketPath string
	Provisioner         ProvisionerClient
	ProvisionTimeout    time.Duration

	Store             *db.Store
	RevocationStore   *db.RevocationStore
	RevocationChecker func(ctx context.Context, sub, sandboxID string) (revoked bool, reason string)
	UsernameLookup    func(ctx context.Context, sub string) string

	Now               func() time.Time
	UpstreamTransport *http.Transport
	OperatorSocket    string
	GuestSocketRoot   string
	OperatorPrincipal string
	DialTimeout       time.Duration
	WSIdleTimeout     time.Duration
	Logger            *slog.Logger
}

// Proxy is the core HTTP/WebSocket authenticating reverse proxy handler for anvil-bench proxy.
type Proxy struct {
	publicOrigin string
	publicHost   string
	resourceID   string

	acaiVerifier *crypto.ACAI1Verifier
	ariSigner    *crypto.ARI1Signer
	hrtCodec     *crypto.HRT1Codec

	wsPrefix        string
	signInPrefix    string
	localStorageKey string
	blockedPrefixes []string
	targetCookieTTL time.Duration

	routesMu   sync.RWMutex
	routesPath string
	routes     *RouteTable
	routesErr  error

	provisioner ProvisionerClient

	store             *db.Store
	revStore          *db.RevocationStore
	revocations       revocationTable
	revocationChecker func(ctx context.Context, sub, sandboxID string) (bool, string)
	usernameLookup    func(ctx context.Context, sub string) string

	conns       *ConnRegistry
	httpStreams *ConnRegistry

	now               func() time.Time
	transport         *http.Transport
	operatorPrincipal string
	guestSocketRoot   string
	dialTimeout       time.Duration
	wsIdleTimeout     time.Duration
	logger            *slog.Logger
}

// New constructs a validated Proxy handler. Missing cryptographic primitives or
// invalid origin/prefix configuration fail closed immediately.
func New(cfg Config) (*Proxy, error) {
	if cfg.ACAIVerifier == nil {
		return nil, fmt.Errorf("%w: ACAIVerifier is required", ErrInvalidConfig)
	}
	if cfg.ARISigner == nil {
		return nil, fmt.Errorf("%w: ARISigner is required", ErrInvalidConfig)
	}
	if cfg.HRTCodec == nil {
		return nil, fmt.Errorf("%w: HRTCodec is required", ErrInvalidConfig)
	}

	publicOrigin, publicHost, err := normalizePublicOriginAndHost(cfg.PublicOrigin, cfg.PublicHost)
	if err != nil {
		return nil, err
	}

	resourceID := cfg.ResourceID
	if resourceID == "" {
		resourceID = DefaultResourceID
	}

	wsPrefix := cfg.WebSocketPathPrefix
	if wsPrefix == "" {
		wsPrefix = DefaultWebSocketPathPrefix
	}
	wsPrefix, err = normalizePathPrefix(wsPrefix, "WebSocketPathPrefix")
	if err != nil {
		return nil, err
	}

	signInPrefix := cfg.SignInPrefix
	if signInPrefix == "" {
		signInPrefix = DefaultSignInPrefix
	}
	if !strings.HasPrefix(signInPrefix, "/") || strings.Contains(signInPrefix, "..") || strings.Contains(signInPrefix, "//") {
		return nil, fmt.Errorf("%w: invalid SignInPrefix %q", ErrInvalidConfig, signInPrefix)
	}
	if !strings.HasSuffix(signInPrefix, "/") {
		signInPrefix += "/"
	}

	localStorageKey := cfg.LocalStorageKey
	if localStorageKey == "" {
		localStorageKey = DefaultLocalStorageKey
	}

	blocked := cfg.BlockedPrefixes
	if len(blocked) == 0 {
		blocked = append([]string(nil), DefaultBlockedPrefixes...)
	} else {
		blocked = append([]string(nil), blocked...)
	}

	targetCookieTTL := cfg.TargetCookieTTL
	if targetCookieTTL <= 0 {
		targetCookieTTL = DefaultTargetCookieTTL
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}

	wsIdleTimeout := cfg.WSIdleTimeout
	if wsIdleTimeout <= 0 {
		wsIdleTimeout = DefaultWSIdleTimeout
	}

	transport := cfg.UpstreamTransport
	if transport == nil {
		transport = &http.Transport{
			Proxy: nil, // Never consult ambient proxy env vars for loopback upstreams.
			DialContext: (&net.Dialer{
				Timeout:   dialTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          128,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}

	// Socket deployments pin the operator and optionally isolate member desktops. Keep every transport off
	// the host loopback, even during route refresh or a container restart.
	if root := cfg.GuestSocketRoot; root != "" && (cfg.OperatorSocket == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/") {
		return nil, fmt.Errorf("%w: guest sockets require the operator socket and a dedicated absolute root", ErrInvalidConfig)
	}
	operatorPrincipal := ""
	if cfg.OperatorSocket != "" {
		if !filepath.IsAbs(cfg.OperatorSocket) || filepath.Clean(cfg.OperatorSocket) != cfg.OperatorSocket || !crypto.IsHumanPrincipal(cfg.OperatorPrincipal) || cfg.UpstreamTransport != nil {
			return nil, fmt.Errorf("%w: operator socket requires a clean absolute path, a pinned owner and the built-in transport", ErrInvalidConfig)
		}
		operatorPrincipal = cfg.OperatorPrincipal
		dialer := &net.Dialer{Timeout: dialTimeout}
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", cfg.OperatorSocket)
		}
	}
	provisioner := cfg.Provisioner
	if operatorPrincipal != "" {
		provisioner = nil
	} else if provisioner == nil && strings.TrimSpace(cfg.ProvisionSocketPath) != "" {
		provisioner = NewUnixProvisionerClient(cfg.ProvisionSocketPath, cfg.ProvisionTimeout)
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	p := &Proxy{
		publicOrigin:      publicOrigin,
		publicHost:        publicHost,
		resourceID:        resourceID,
		acaiVerifier:      cfg.ACAIVerifier,
		ariSigner:         cfg.ARISigner,
		hrtCodec:          cfg.HRTCodec,
		wsPrefix:          wsPrefix,
		signInPrefix:      signInPrefix,
		localStorageKey:   localStorageKey,
		blockedPrefixes:   blocked,
		targetCookieTTL:   targetCookieTTL,
		routesPath:        cfg.RoutesPath,
		routes:            cfg.Routes,
		provisioner:       provisioner,
		store:             cfg.Store,
		revStore:          cfg.RevocationStore,
		revocationChecker: cfg.RevocationChecker,
		usernameLookup:    cfg.UsernameLookup,
		conns:             NewConnRegistry(),
		httpStreams:       NewConnRegistry(),
		now:               nowFn,
		transport:         transport,
		operatorPrincipal: operatorPrincipal, guestSocketRoot: cfg.GuestSocketRoot,
		dialTimeout:   dialTimeout,
		wsIdleTimeout: wsIdleTimeout,
		logger:        logger,
	}

	if p.routes == nil && strings.TrimSpace(p.routesPath) != "" {
		// Record missing/malformed error so ServeHTTP fails closed with 403/404
		// rather than falling back to another user's bench.
		_ = p.ReloadRoutes()
	}

	if p.revStore != nil {
		if err := p.LoadRevocationStore(context.Background(), p.revStore); err != nil {
			return nil, fmt.Errorf("load persisted revocations: %w", err)
		}
	} else if p.store != nil {
		if err := p.LoadRevocations(context.Background(), p.store); err != nil {
			return nil, fmt.Errorf("load persisted revocations: %w", err)
		}
	}

	return p, nil
}

// ReloadRoutes atomically reloads routes.json from the configured RoutesPath.
// If routes.json is missing or malformed, the active route table is cleared
// fail-closed and the error is returned.
func (p *Proxy) ReloadRoutes() error {
	p.routesMu.RLock()
	path := p.routesPath
	p.routesMu.RUnlock()

	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%w: no routes path configured", ErrInvalidConfig)
	}

	table, err := LoadRouteTable(path)
	p.routesMu.Lock()
	defer p.routesMu.Unlock()
	if err != nil {
		p.routes = nil
		p.routesErr = err
		return err
	}
	p.routes = table
	p.routesErr = nil
	return nil
}

// SetRoutes atomically replaces the active route table and clears any prior load error.
func (p *Proxy) SetRoutes(table *RouteTable) {
	p.routesMu.Lock()
	defer p.routesMu.Unlock()
	p.routes = table
	p.routesErr = nil
}

// RoutesPath returns the configured routes.json file path, if any.
func (p *Proxy) RoutesPath() string {
	p.routesMu.RLock()
	defer p.routesMu.RUnlock()
	return p.routesPath
}

// RoutesError returns the most recent routes.json load error, if any.
func (p *Proxy) RoutesError() error {
	p.routesMu.RLock()
	defer p.routesMu.RUnlock()
	return p.routesErr
}

// TrackConn registers an active hijacked connection in the proxy's connection registry.
func (p *Proxy) TrackConn(sub, sandboxID string, conn io.Closer) func() {
	return p.conns.TrackConn(sub, sandboxID, conn)
}

// RevokeBySub immediately closes all live WebSocket connections and cancels
// active HTTP streams belonging to sub without affecting unrelated tenants.
func (p *Proxy) RevokeBySub(sub string) int {
	return p.conns.RevokeBySub(sub) + p.httpStreams.RevokeBySub(sub)
}

// RevokeBySandbox immediately closes all live WebSocket connections and cancels
// active HTTP streams targeting sandboxID without affecting unrelated tenants.
func (p *Proxy) RevokeBySandbox(sandboxID string) int {
	return p.conns.RevokeBySandbox(sandboxID) + p.httpStreams.RevokeBySandbox(sandboxID)
}

// Revoke records an in-memory TTL revocation for (sub, sandboxID) and immediately
// closes matching active WebSocket connections and cancels matching active HTTP streams.
func (p *Proxy) Revoke(sub, sandboxID string, ttl time.Duration, reason string) int {
	if ttl > 0 && (sub != "" || sandboxID != "") {
		p.revocations.add(sub, sandboxID, p.now().UTC().Add(ttl), reason)
	}
	return p.conns.RevokeMatching(sub, sandboxID) + p.httpStreams.RevokeMatching(sub, sandboxID)
}

// revokeUntilPending records an in-memory local-only revocation until expiresAt
// (when in the future), immediately closes matching live WebSockets and active HTTP
// streams, and returns a callback to promote the entry to persisted once SQLite commits.
func (p *Proxy) revokeUntilPending(sub, sandboxID string, expiresAt time.Time, reason string) (int, func()) {
	var seq uint64
	if expiresAt.UTC().After(p.now().UTC()) && (sub != "" || sandboxID != "") {
		seq = p.revocations.addEntry(sub, sandboxID, expiresAt, reason, true)
	}
	closed := p.conns.RevokeMatching(sub, sandboxID) + p.httpStreams.RevokeMatching(sub, sandboxID)
	return closed, func() {
		p.revocations.markPersisted(seq)
	}
}

// AddRevocation registers an in-memory revocation cutoff until expiresAt.
func (p *Proxy) AddRevocation(sub, sandboxID string, expiresAt time.Time, reason string) {
	p.revocations.add(sub, sandboxID, expiresAt, reason)
}

// LoadRevocations replaces the in-memory revocation table with all unexpired
// revocations persisted in SQLite while preserving unexpired local-only entries.
func (p *Proxy) LoadRevocations(ctx context.Context, store *db.Store) error {
	if store == nil {
		return nil
	}
	now := p.now().UTC()
	revs, err := store.ListActiveRevocations(ctx, now)
	if err != nil {
		return err
	}
	p.revocations.replaceFromDB(revs, now)
	return nil
}

// LoadRevocationStore replaces the in-memory revocation table with all unexpired
// revocations persisted in bench-proxy's standalone FK-free revocations.db store
// while preserving unexpired local-only entries.
func (p *Proxy) LoadRevocationStore(ctx context.Context, store *db.RevocationStore) error {
	if store == nil {
		return nil
	}
	now := p.now().UTC()
	revs, err := store.ListActiveRevocations(ctx, now)
	if err != nil {
		return err
	}
	p.revocations.replaceFromDB(revs, now)
	return nil
}

// IsRevoked reports whether (sub, sandboxID) is currently blocked by an active revocation.
func (p *Proxy) IsRevoked(ctx context.Context, sub, sandboxID string) bool {
	if revoked, _ := p.revocations.isRevoked(p.now(), sub, sandboxID); revoked {
		return true
	}
	if p.revocationChecker != nil {
		if revoked, _ := p.revocationChecker(ctx, sub, sandboxID); revoked {
			return true
		}
	}
	return false
}

// ActiveWebSockets returns the number of currently tracked active WebSocket tunnels.
func (p *Proxy) ActiveWebSockets() int {
	return p.conns.ActiveCount()
}

// CloseActiveWebSockets closes all tracked active WebSocket tunnels.
func (p *Proxy) CloseActiveWebSockets() int {
	return p.conns.CloseAll()
}

// ServeHTTP handles every incoming HTTP and WebSocket request from Anvil Connect.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	errW := wrapNegotiatingWriter(w, r)

	// 0. Validate canonical safe request target first, then handle loopback-only
	// GET /healthz ahead of public Host and acai1 identity checks.
	rawTarget := extractRawRequestTarget(r)
	if err := validateRequestTarget(rawTarget); err != nil {
		writeProxyError(errW, http.StatusBadRequest, "invalid_target", "unsafe request target")
		return
	}

	// Only dispatch /healthz ahead of Host + acai1 verification for direct
	// (non-forwarded, unauthenticated) loopback-Host requests. Proxied requests
	// carrying the public Host or forwarding/identity headers fall through to
	// standard Host + acai1 verification.
	if r.URL.Path == RouteHealthz && isLoopbackHostHeader(r.Host) && !hasForwardedOrIdentityHeaders(r.Header) {
		p.handleHealthz(w, r)
		return
	}

	// 1. Normalize Host to lowercase and require exact public Host match before
	// touching the replay cache.
	reqHost := strings.ToLower(strings.TrimSpace(r.Host))
	if reqHost != p.publicHost {
		writeProxyError(errW, http.StatusUnauthorized, "invalid_host", "request host does not match configured public host")
		return
	}

	// 2. Require exactly one X-Anvil-Connect-Identity header and verify acai1
	// over the unmodified inbound request target (before any /_runtime stripping).
	acaiValues := r.Header.Values(crypto.ACAI1HeaderName)
	if len(acaiValues) != 1 {
		writeProxyError(errW, http.StatusUnauthorized, "missing_identity", "missing or duplicate connect identity header")
		return
	}

	claims, err := p.acaiVerifier.Verify(acaiValues[0], crypto.ACAI1VerifyRequest{
		Resource:     p.resourceID,
		Host:         reqHost,
		Method:       r.Method,
		TargetSHA256: crypto.TargetSHA256(rawTarget),
	})
	if err != nil {
		if errors.Is(err, crypto.ErrReplayCacheFull) {
			errW.Header().Set("Retry-After", "5")
			writeProxyError(errW, http.StatusServiceUnavailable, "replay_cache_full", "identity replay protection temporarily saturated")
			return
		}
		if errors.Is(err, crypto.ErrReplayScopeQuotaExceeded) {
			errW.Header().Set("Retry-After", "5")
			writeProxyError(errW, http.StatusTooManyRequests, "replay_quota_exceeded", "too many live identity assertions for this subject")
			return
		}
		writeProxyError(errW, http.StatusUnauthorized, "invalid_identity", "identity verification failed")
		return
	}

	// 3. Unconditionally strip acai1 and any caller-supplied ari1 header.
	r.Header.Del(crypto.ACAI1HeaderName)
	r.Header.Del(crypto.ARI1HeaderName)

	// 4. Enforce global sub revocations immediately after identity verification.
	if p.IsRevoked(r.Context(), claims.Sub, "") {
		writeProxyError(errW, http.StatusForbidden, "revoked", "session has been revoked")
		return
	}

	if p.operatorPrincipal != "" {
		owner := claims.Sub == p.operatorPrincipal && claims.Role == "admin"
		guest := p.guestSocketRoot != "" && claims.Sub != p.operatorPrincipal && claims.Role == "member"
		if (!owner && !guest) || r.URL.Path == "/_anvil" || strings.HasPrefix(r.URL.Path, "/_anvil/") {
			writeProxyError(errW, http.StatusForbidden, "forbidden", "private desktop only")
			return
		}
		// Ignore target cookies before resolving the owner's route.
		r.Header.Del("Cookie")
	}
	// 5. Block direct unrelayed invite and legacy prefixes unconditionally
	// (both directly and if nested beneath /_runtime).
	strippedPath, _, isRuntimeStripped := stripRuntimePrefix(r.URL)
	if p.isBlockedPath(r.URL.Path) || (isRuntimeStripped && p.isBlockedPath(strippedPath)) {
		writeProxyError(errW, http.StatusForbidden, "blocked_path", "direct path access is forbidden")
		return
	}

	// 6. Handle single-origin switching and invite join routes.
	switch {
	case r.URL.Path == RouteMine:
		p.handleMine(errW, r, claims)
		return
	case strings.HasPrefix(r.URL.Path, RouteSwitchPrefix):
		p.handleSwitch(errW, r, claims)
		return
	case strings.HasPrefix(r.URL.Path, RouteJoinPrefix):
		p.handleJoin(errW, r, claims)
		return
	case r.URL.Path == "/_anvil" || strings.HasPrefix(r.URL.Path, "/_anvil/"):
		writeProxyError(errW, http.StatusNotFound, "unknown_control_route", "unknown proxy control route")
		return
	}

	// 7. Check WebSocket / Upgrade classification before forwarding.
	isWS, upgradeInvalid := classifyUpgrade(r)
	if upgradeInvalid {
		writeProxyError(errW, http.StatusForbidden, "unsupported_upgrade", "unsupported upgrade protocol")
		return
	}
	if isWS {
		if r.Method != http.MethodGet || !isAllowedWebSocketPath(r.URL.Path, p.wsPrefix) {
			writeProxyError(errW, http.StatusForbidden, "websocket_path_forbidden", "websocket upgrade not allowed on this path")
			return
		}
	}

	// 8. Resolve target bench (via __Host-roam-target or caller's own route).
	table, routesErr := p.currentRoutes()
	if routesErr != nil {
		writeRoutesError(errW, routesErr)
		return
	}

	targetRoute, handled := p.resolveTargetRoute(errW, r, claims, table, isWS)
	if handled {
		return
	}

	// 9. Enforce per-route revocations, admin_only isolation, and fail-closed authorization.
	if p.IsRevoked(r.Context(), claims.Sub, targetRoute.SandboxID) {
		writeProxyError(errW, http.StatusForbidden, "revoked", "access to target bench is revoked")
		return
	}
	if !p.authorizeRoute(claims, targetRoute, r.URL.Path) || (isRuntimeStripped && targetRoute.AdminOnly && p.isRedeemPath(strippedPath)) {
		writeProxyError(errW, http.StatusForbidden, "forbidden", "caller is not authorized for target bench")
		return
	}

	if p.operatorPrincipal != "" {
		if targetRoute.OwnerPrincipal != claims.Sub || targetRoute.AdminOnly != (claims.Sub == p.operatorPrincipal) {
			writeProxyError(errW, http.StatusForbidden, "forbidden", "operator desktop only")
			return
		}
	}
	// 10. Mint 30s Ed25519 ari1 assertion bound to target sandbox_id.
	username := p.resolveUsername(r.Context(), claims.Sub, table, targetRoute)
	ariToken, err := p.ariSigner.Sign(crypto.ARI1Claims{
		SandboxID: targetRoute.SandboxID,
		Sub:       claims.Sub,
		Username:  username,
		Role:      claims.Role,
	})
	if err != nil {
		writeProxyError(errW, http.StatusInternalServerError, "signing_error", "failed to sign bench identity assertion")
		return
	}

	// 11. Forward WebSocket or HTTP request to loopback upstream, preserving public Host,
	// stripping /_runtime (HTTP only), client IP headers, __Host-roam-target,
	// upstream Set-Cookie, and Service-Worker-Allowed, and setting frame-ancestors 'self'.
	if isWS {
		p.proxyWebSocket(w, r, claims, targetRoute, ariToken)
		return
	}
	p.proxyHTTP(w, r, claims, targetRoute, ariToken)
}

func (p *Proxy) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRemoteAddr(r.RemoteAddr) {
		writeProxyError(w, http.StatusForbidden, "forbidden", "healthz is restricted to loopback callers")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeProxyError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}
	if isWS, invalid := classifyUpgrade(r); isWS || invalid {
		writeProxyError(w, http.StatusForbidden, "websocket_path_forbidden", "websocket upgrade not allowed on this path")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

func (p *Proxy) currentRoutes() (*RouteTable, error) {
	p.routesMu.RLock()
	defer p.routesMu.RUnlock()
	if p.routesErr != nil {
		return nil, p.routesErr
	}
	if p.routes == nil {
		return nil, ErrRoutesMissing
	}
	return p.routes, nil
}

func (p *Proxy) resolveUsername(ctx context.Context, sub string, table *RouteTable, targetRoute *Route) string {
	if table != nil {
		if own, ok := table.ByOwner(sub); ok && isSafeUsername(own.OwnerUsername) {
			return own.OwnerUsername
		}
	}
	if targetRoute != nil && targetRoute.OwnerPrincipal == sub && isSafeUsername(targetRoute.OwnerUsername) {
		return targetRoute.OwnerUsername
	}
	if p.usernameLookup != nil {
		if u := strings.TrimSpace(p.usernameLookup(ctx, sub)); isSafeUsername(u) {
			return u
		}
	}
	if p.store != nil {
		if principal, err := p.store.GetPrincipal(ctx, sub); err == nil && isSafeUsername(principal.Username) {
			return principal.Username
		}
	}
	return fallbackUsernameFromSub(sub)
}

// Never pool connections between tenants, even if a reserved port is reused.
func (p *Proxy) desktopTransport(route *Route) *http.Transport {
	if p.guestSocketRoot == "" || route.AdminOnly {
		return p.transport
	}
	socket := filepath.Join(p.guestSocketRoot, route.SandboxID, "io", "roam.sock")
	transport := p.transport.Clone()
	transport.DisableKeepAlives = true
	dialer := net.Dialer{Timeout: p.dialTimeout}
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", socket)
	}
	return transport
}

func (p *Proxy) proxyHTTP(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims, targetRoute *Route, ariToken string) {
	reqCtx, cancel := context.WithCancel(r.Context())
	untrack := p.httpStreams.TrackConn(claims.Sub, targetRoute.SandboxID, cancelCloser{cancel: cancel})
	defer func() {
		untrack()
		cancel()
	}()

	// Re-check revocations after tracking to close any TOCTOU window with concurrent revokes.
	if p.IsRevoked(reqCtx, claims.Sub, targetRoute.SandboxID) {
		writeProxyError(wrapNegotiatingWriter(w, r), http.StatusForbidden, "revoked", "access to target bench is revoked")
		return
	}

	targetURL := targetRoute.upstreamURL
	rp := &httputil.ReverseProxy{
		Transport: p.desktopTransport(targetRoute),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
			if strippedPath, strippedRawPath, stripped := stripRuntimePrefix(pr.In.URL); stripped {
				pr.Out.URL.Path = strippedPath
				pr.Out.URL.RawPath = strippedRawPath
			}
			// Preserve public Host (e.g. bench.example.test) so upstream CSP matches public origin.
			pr.Out.Host = p.publicHost
			pr.Out.Header.Del(crypto.ACAI1HeaderName)
			pr.Out.Header.Set(crypto.ARI1HeaderName, ariToken)
			stripTargetCookieFromHeader(pr.Out.Header)
			stripForwardedClientHeaders(pr.Out.Header)
		},
		ModifyResponse: func(resp *http.Response) error {
			// Strip upstream Set-Cookie and Service-Worker-Allowed headers so guest benches
			// cannot poison __Host-roam-target or register root-scoped Service Workers.
			resp.Header.Del("Set-Cookie")
			if p.operatorPrincipal != "" {
				resp.Header.Set("Cache-Control", "private, no-store")
			}
			resp.Header.Del("Service-Worker-Allowed")
			enforceFrameAncestorsSelf(resp.Header)
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
			if reqCtx.Err() != nil && r.Context().Err() == nil {
				writeProxyError(wrapNegotiatingWriter(rw, r), http.StatusForbidden, "revoked", "access to target bench is revoked")
				return
			}
			writeProxyError(wrapNegotiatingWriter(rw, r), http.StatusBadGateway, "upstream_error", "bench upstream unavailable")
		},
	}
	rp.ServeHTTP(w, r.WithContext(reqCtx))
}

func (p *Proxy) proxyWebSocket(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims, targetRoute *Route, ariToken string) {
	dialer := &net.Dialer{
		Timeout:   p.dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	dial := dialer.DialContext
	if p.operatorPrincipal != "" {
		dial = p.desktopTransport(targetRoute).DialContext
	}
	upstreamConn, err := dial(r.Context(), "tcp", targetRoute.upstreamURL.Host)
	if err != nil {
		writeProxyError(w, http.StatusBadGateway, "upstream_error", "bench upstream unavailable")
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL = &url.URL{
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	outReq.Host = p.publicHost
	outReq.Body = nil
	outReq.ContentLength = 0
	outReq.Header.Set("Connection", "Upgrade")
	outReq.Header.Set("Upgrade", "websocket")
	outReq.Header.Del(crypto.ACAI1HeaderName)
	outReq.Header.Set(crypto.ARI1HeaderName, ariToken)
	stripTargetCookieFromHeader(outReq.Header)
	stripForwardedClientHeaders(outReq.Header)

	_ = upstreamConn.SetDeadline(time.Now().Add(p.dialTimeout))
	if err := outReq.Write(upstreamConn); err != nil {
		_ = upstreamConn.Close()
		writeProxyError(w, http.StatusBadGateway, "upstream_error", "failed to forward websocket upgrade")
		return
	}

	upstreamBR := bufio.NewReader(upstreamConn)
	upResp, err := http.ReadResponse(upstreamBR, outReq)
	if err != nil {
		_ = upstreamConn.Close()
		writeProxyError(w, http.StatusBadGateway, "upstream_error", "failed to read websocket upgrade response")
		return
	}

	// Always strip upstream Set-Cookie and Service-Worker-Allowed headers on upgrade replies.
	upResp.Header.Del("Set-Cookie")
	upResp.Header.Del("Service-Worker-Allowed")

	if upResp.StatusCode != http.StatusSwitchingProtocols {
		defer func() {
			if upResp.Body != nil {
				_ = upResp.Body.Close()
			}
			_ = upstreamConn.Close()
		}()
		_ = upstreamConn.SetReadDeadline(time.Now().Add(p.dialTimeout))
		var body []byte
		if upResp.Body != nil {
			var readErr error
			body, readErr = io.ReadAll(io.LimitReader(upResp.Body, maxWSNon101BodyBytes))
			if readErr != nil {
				writeProxyError(w, http.StatusBadGateway, "upstream_error", "failed to read websocket upgrade error response")
				return
			}
		}
		stripHopByHopHeaders(upResp.Header)
		upResp.Header.Del("Content-Length")
		copyHeaders(w.Header(), upResp.Header)
		enforceFrameAncestorsSelf(w.Header())
		w.WriteHeader(upResp.StatusCode)
		if len(body) > 0 {
			_, _ = w.Write(body)
		}
		return
	}

	_ = upstreamConn.SetDeadline(time.Time{})

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		writeProxyError(w, http.StatusInternalServerError, "hijack_unsupported", "websocket hijacking unsupported")
		return
	}

	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}

	tunnel := &tunnelCloser{
		client:   clientConn,
		upstream: upstreamConn,
	}
	untrack := p.conns.TrackConn(claims.Sub, targetRoute.SandboxID, tunnel)
	defer func() {
		untrack()
		_ = tunnel.Close()
	}()

	// Re-check revocations after TrackConn to close any TOCTOU window with concurrent control.sock revokes.
	if p.IsRevoked(r.Context(), claims.Sub, targetRoute.SandboxID) {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	// Write the 101 Switching Protocols response (with Set-Cookie/Service-Worker-Allowed stripped) to the client.
	var hdrBuf bytes.Buffer
	hdrBuf.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	if err := upResp.Header.Write(&hdrBuf); err != nil {
		return
	}
	hdrBuf.WriteString("\r\n")
	if _, err := clientConn.Write(hdrBuf.Bytes()); err != nil {
		return
	}

	idle := newWSIdleWatcher(p.wsIdleTimeout, func() {
		_ = tunnel.Close()
	})
	defer idle.stop()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, &idleActivityReader{r: upstreamBR, touch: idle.touch})
		_ = tunnel.Close()
	}()

	_, _ = io.Copy(upstreamConn, &idleActivityReader{r: clientRW.Reader, touch: idle.touch})
	_ = tunnel.Close()
	wg.Wait()
}

func extractRawRequestTarget(r *http.Request) string {
	if r.RequestURI != "" {
		return r.RequestURI
	}
	return r.URL.RequestURI()
}

// validateRequestTarget enforces origin-form request targets and rejects //, \,
// NUL, CR/LF, fragments, dot-segment traversals, and percent-encoded path traversals.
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

	// Reject percent-encoded '.', '/', '\', or NUL and malformed percent escapes in path.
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
		if decoded == '.' || decoded == '/' || decoded == '\\' || decoded == 0 {
			return errors.New("forbidden percent-encoded traversal or delimiter in path")
		}
		i += 2
	}

	// Reject dot segments ('.' or '..') in path.
	segments := strings.Split(pathPart, "/")
	for _, seg := range segments {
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

func classifyUpgrade(r *http.Request) (isWebSocket bool, invalid bool) {
	upgradeVals := r.Header.Values("Upgrade")
	hasConnUpgrade := headerContainsToken(r.Header, "Connection", "upgrade")
	if len(upgradeVals) == 0 && !hasConnUpgrade {
		return false, false
	}
	if len(upgradeVals) == 0 {
		return false, true
	}
	for _, val := range upgradeVals {
		for _, tok := range strings.Split(val, ",") {
			if !strings.EqualFold(strings.TrimSpace(tok), "websocket") {
				return false, true
			}
		}
	}
	if !hasConnUpgrade {
		return false, true
	}
	return true, false
}

func headerContainsToken(h http.Header, key, want string) bool {
	for _, v := range h.Values(key) {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), want) {
				return true
			}
		}
	}
	return false
}

func isAllowedWebSocketPath(path, prefix string) bool {
	if prefix == "" || prefix == "/" {
		return false
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func normalizePublicOriginAndHost(origin, host string) (string, string, error) {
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
		return "", "", fmt.Errorf("%w: PublicOrigin must be a clean https://<host> origin", ErrInvalidConfig)
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return "", "", fmt.Errorf("%w: PublicOrigin must not use localhost", ErrInvalidConfig)
	}
	canonicalHost := strings.ToLower(u.Host)
	canonicalOrigin := "https://" + canonicalHost
	if host == "" {
		host = canonicalHost
	} else if strings.ToLower(host) != canonicalHost {
		return "", "", fmt.Errorf("%w: PublicHost %q does not match PublicOrigin host %q", ErrInvalidConfig, host, canonicalHost)
	} else {
		host = canonicalHost
	}
	return canonicalOrigin, host, nil
}

func normalizePathPrefix(prefix, field string) (string, error) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || prefix[0] != '/' || prefix == "/" {
		return "", fmt.Errorf("%w: %s must be a non-root absolute path prefix", ErrInvalidConfig, field)
	}
	if strings.Contains(prefix, "//") || strings.Contains(prefix, "..") || strings.Contains(prefix, "\\") {
		return "", fmt.Errorf("%w: invalid %s %q", ErrInvalidConfig, field, prefix)
	}
	prefix = strings.TrimRight(prefix, "/")
	if prefix == "" {
		return "", fmt.Errorf("%w: %s must be a non-root absolute path prefix", ErrInvalidConfig, field)
	}
	return prefix, nil
}

func validateLoopbackUpstream(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("upstream is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL: %v", err)
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("upstream scheme must be http, got %q", u.Scheme)
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("upstream URL must not include userinfo, path, query, or fragment")
	}
	host := u.Hostname()
	portStr := u.Port()
	if host == "" || portStr == "" {
		return nil, errors.New("upstream URL must specify an explicit loopback IP and port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("upstream host %q must be a literal loopback IP (127.0.0.1 or ::1)", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("upstream port %q out of range 1..65535", portStr)
	}
	return &url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(ip.String(), strconv.Itoa(port)),
	}, nil
}

func isSafeSandboxID(id string) bool {
	return db.IsValidSandboxID(id)
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return false
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	if zoneIdx := strings.IndexByte(host, '%'); zoneIdx >= 0 {
		host = host[:zoneIdx]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isLoopbackHostHeader(rawHost string) bool {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return false
	}
	host := rawHost
	if h, portStr, err := net.SplitHostPort(rawHost); err == nil {
		port, pErr := strconv.Atoi(portStr)
		if pErr != nil || port < 1 || port > 65535 {
			return false
		}
		host = h
	} else if strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]") {
		host = rawHost[1 : len(rawHost)-1]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hasForwardedOrIdentityHeaders(h http.Header) bool {
	if h == nil {
		return false
	}
	if len(h.Values("Forwarded")) > 0 ||
		len(h.Values("Cf-Connecting-Ip")) > 0 ||
		len(h.Values(crypto.ACAI1HeaderName)) > 0 {
		return true
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
			return true
		}
	}
	return false
}

func stripRuntimePrefix(u *url.URL) (path, rawPath string, stripped bool) {
	if u == nil {
		return "", "", false
	}
	p := u.Path
	if p == RuntimePrefix {
		return "/", "", true
	}
	if !strings.HasPrefix(p, RuntimePrefix+"/") {
		return p, u.RawPath, false
	}
	newPath := strings.TrimPrefix(p, RuntimePrefix)
	newRawPath := ""
	if u.RawPath != "" {
		if u.RawPath == RuntimePrefix {
			newRawPath = ""
		} else if strings.HasPrefix(u.RawPath, RuntimePrefix+"/") {
			newRawPath = strings.TrimPrefix(u.RawPath, RuntimePrefix)
		}
	}
	return newPath, newRawPath, true
}

func stripForwardedClientHeaders(h http.Header) {
	if h == nil {
		return
	}
	h.Del("Cf-Connecting-Ip")
	h.Del("X-Real-IP")
	h.Del("Forwarded")
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
			delete(h, k)
		}
	}
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	if h == nil {
		return
	}
	for _, connVal := range h.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

func enforceFrameAncestorsSelf(h http.Header) {
	if h == nil {
		return
	}
	vals := h.Values("Content-Security-Policy")
	if len(vals) == 0 {
		h.Set("Content-Security-Policy", "frame-ancestors 'self'")
		return
	}
	h.Del("Content-Security-Policy")
	for _, val := range vals {
		h.Add("Content-Security-Policy", rewriteCSPFrameAncestorsSelf(val))
	}
}

func rewriteCSPFrameAncestorsSelf(csp string) string {
	parts := strings.Split(csp, ";")
	out := make([]string, 0, len(parts)+1)
	replaced := false
	for _, raw := range parts {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		fields := strings.Fields(d)
		if len(fields) > 0 && strings.EqualFold(fields[0], "frame-ancestors") {
			if !replaced {
				out = append(out, "frame-ancestors 'self'")
				replaced = true
			}
			continue
		}
		out = append(out, d)
	}
	if !replaced {
		out = append(out, "frame-ancestors 'self'")
	}
	return strings.Join(out, "; ")
}

func isSafeUsername(u string) bool {
	if len(u) == 0 || len(u) > 64 || !utf8.ValidString(u) || strings.TrimSpace(u) != u {
		return false
	}
	for i := 0; i < len(u); i++ {
		if u[i] < 0x20 || u[i] == 0x7f {
			return false
		}
	}
	return true
}

func fallbackUsernameFromSub(sub string) string {
	if strings.HasPrefix(sub, "human:") && len(sub) >= 18 {
		return "user-" + sub[6:18]
	}
	clean := strings.TrimSpace(sub)
	if len(clean) > 64 {
		clean = clean[:64]
	}
	if isSafeUsername(clean) {
		return clean
	}
	return "user-unknown"
}

func writeProxyError(w http.ResponseWriter, status int, code, message string) {
	if writeNegotiatedErrorHTML(w, status, code) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}

func writeRoutesError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrRoutesMissing) {
		writeProxyError(w, http.StatusNotFound, "routes_missing", "routing table is unavailable")
		return
	}
	writeProxyError(w, http.StatusForbidden, "routes_malformed", "routing table is invalid")
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func readRegularNoSymlinkFile(path string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(path) == "" || strings.IndexByte(path, 0) >= 0 {
		return nil, fmt.Errorf("%w: invalid routes path", ErrRoutesMalformed)
	}
	if strings.HasSuffix(path, string(os.PathSeparator)) {
		return nil, fmt.Errorf("%w: path is a directory", ErrRoutesMalformed)
	}

	var segments []string
	if filepath.IsAbs(path) {
		segments = splitPathSegments(path)
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("%w: resolve cwd: %v", ErrRoutesMalformed, err)
		}
		segments = append(splitPathSegments(wd), splitPathSegments(path)...)
	}
	if len(segments) == 0 {
		return nil, fmt.Errorf("%w: empty routes path", ErrRoutesMalformed)
	}

	dirFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dirFD, err := openNoEINTR(string(os.PathSeparator), dirFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open root: %v", ErrRoutesMalformed, err)
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()

	for _, seg := range segments[:len(segments)-1] {
		nextFD, err := openatNoEINTR(dirFD, seg, dirFlags, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return nil, fmt.Errorf("%w: %v", ErrRoutesMissing, err)
			}
			if errors.Is(err, syscall.ELOOP) {
				return nil, fmt.Errorf("%w: %w", ErrRoutesMalformed, ErrSymlinkPath)
			}
			if errors.Is(err, syscall.ENOTDIR) {
				probeFD, probeErr := openatNoEINTR(dirFD, seg, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
				if probeErr == nil {
					_ = syscall.Close(probeFD)
				} else if errors.Is(probeErr, syscall.ELOOP) {
					return nil, fmt.Errorf("%w: %w", ErrRoutesMalformed, ErrSymlinkPath)
				}
			}
			return nil, fmt.Errorf("%w: %v", ErrRoutesMalformed, err)
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}

	lastSeg := segments[len(segments)-1]
	fileFlags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	fileFD, err := openatNoEINTR(dirFD, lastSeg, fileFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, fmt.Errorf("%w: %v", ErrRoutesMissing, err)
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %w", ErrRoutesMalformed, ErrSymlinkPath)
		}
		return nil, fmt.Errorf("%w: %v", ErrRoutesMalformed, err)
	}
	_ = syscall.Close(dirFD)
	dirFD = -1

	f := os.NewFile(uintptr(fileFD), path)
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat routes file: %v", ErrRoutesMalformed, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: routes path is not a regular file", ErrRoutesMalformed)
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("%w: routes file exceeds %d bytes", ErrRoutesMalformed, maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read routes file: %v", ErrRoutesMalformed, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: routes file exceeds %d bytes", ErrRoutesMalformed, maxBytes)
	}
	return data, nil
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
