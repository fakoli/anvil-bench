package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/fakoli/anvil-bench/internal/db"
)

const (
	// DefaultControlSocketPath is the default private Unix control socket path for bench-proxy.
	DefaultControlSocketPath = "/run/anvil-bench/proxy/control.sock"

	// DefaultControlReadTimeout bounds how long control.sock waits to read a single command.
	DefaultControlReadTimeout = 5 * time.Second

	// DefaultControlWriteTimeout bounds how long control.sock waits to write a response.
	DefaultControlWriteTimeout = 5 * time.Second

	// DefaultControlReloadTimeout bounds SIGHUP reload operations.
	DefaultControlReloadTimeout = 5 * time.Second

	// DefaultRevocationTTL is the default revocation lifetime when neither ttl_seconds nor expires_at is specified.
	DefaultRevocationTTL = 300 * time.Second

	// MaxRevocationTTL caps revocation lifetime to prevent duration overflow or unbounded retention.
	MaxRevocationTTL = 365 * 24 * time.Hour

	// DefaultRevocationReason is recorded when a revoke command omits reason.
	DefaultRevocationReason = "control.sock revocation"

	defaultMaxControlRequestBytes  = 16 * 1024
	defaultMaxControlResponseBytes = 16 * 1024
	defaultMaxControlConns         = 32
	defaultMaxCommandsPerConn      = 64
	maxControlActionLen            = 64
	maxUnixSocketPathLen           = 107

	acceptBackoffInitial   = 5 * time.Millisecond
	acceptBackoffMax       = 1 * time.Second
	busyRejectWriteTimeout = 250 * time.Millisecond
	canonicalSQLiteTimeFmt = "2006-01-02T15:04:05.000000Z"
)

var (
	// ErrControlSocketPath indicates an invalid, unsafe, or occupied control socket path.
	ErrControlSocketPath = errors.New("proxy: invalid control socket path")

	// controlBindMu serializes process-wide umask fallback during Unix socket binding.
	controlBindMu sync.Mutex

	// controlOpMu serializes mutating revocation and reload operations across control.sock
	// and SIGHUP so a concurrent reload reading an older SQLite snapshot can never clobber
	// a newly persisted revocation in memory.
	controlOpMu sync.Mutex
)

// ControlConfig configures the private 0600 Unix control.sock server.
type ControlConfig struct {
	SocketPath         string
	Proxy              *Proxy
	RevocationStore    *db.RevocationStore
	Store              *db.Store
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	MaxRequestBytes    int
	MaxConcurrentConns int
	MaxCommandsPerConn int
	Logger             *slog.Logger
}

// ControlFilter selects target principals and/or sandboxes for revocation.
type ControlFilter struct {
	Sub       string `json:"sub,omitempty"`
	SandboxID string `json:"sandbox_id,omitempty"`
}

// ControlRequest is a single JSON/NDJSON command sent over control.sock.
type ControlRequest struct {
	Action     string         `json:"action"`
	ID         string         `json:"id,omitempty"`
	Sub        string         `json:"sub,omitempty"`
	SandboxID  string         `json:"sandbox_id,omitempty"`
	Filter     *ControlFilter `json:"filter,omitempty"`
	TTLSeconds *int64         `json:"ttl_seconds,omitempty"`
	ExpiresAt  string         `json:"expires_at,omitempty"`
	Reason     string         `json:"reason,omitempty"`
}

// ControlResponse is the structured JSON reply returned over control.sock.
type ControlResponse struct {
	OK                bool   `json:"ok"`
	Action            string `json:"action,omitempty"`
	Error             string `json:"error,omitempty"`
	Message           string `json:"message,omitempty"`
	ID                string `json:"id,omitempty"`
	Sub               string `json:"sub,omitempty"`
	SandboxID         string `json:"sandbox_id,omitempty"`
	ExpiresAt         string `json:"expires_at,omitempty"`
	ClosedConnections *int   `json:"closed_connections,omitempty"`
	ActiveWebSockets  *int   `json:"active_websockets,omitempty"`
	ActiveRevocations *int   `json:"active_revocations,omitempty"`
	RoutesCount       *int   `json:"routes_count,omitempty"`
}

// ReloadResult summarizes the outcome of a control reload operation.
type ReloadResult struct {
	RoutesCount       int
	ActiveRevocations int
	ClosedConnections int
}

// ControlServer serves bounded JSON/NDJSON control commands over a 0600 Unix socket.
type ControlServer struct {
	socketPath         string
	sockInfo           os.FileInfo
	ln                 net.Listener
	proxy              *Proxy
	revStore           *db.RevocationStore
	store              *db.Store
	readTimeout        time.Duration
	writeTimeout       time.Duration
	maxRequestBytes    int
	maxCommandsPerConn int
	logger             *slog.Logger

	sem     chan struct{}
	busySem chan struct{}

	ctx    context.Context
	cancel context.CancelFunc

	mu          sync.Mutex
	closed      bool
	activeConns map[net.Conn]struct{}

	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// StartControlServer validates the socket path (rejecting symlinks and non-socket files),
// binds a 0600 Unix socket with zero group/world access window, and starts serving requests.
func StartControlServer(cfg ControlConfig) (*ControlServer, error) {
	if cfg.Proxy == nil {
		return nil, fmt.Errorf("%w: Proxy is required", ErrInvalidConfig)
	}
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return nil, fmt.Errorf("%w: SocketPath is required", ErrControlSocketPath)
	}

	absPath, err := resolveAndVerifyControlSocketPath(sockPath)
	if err != nil {
		return nil, err
	}

	readTimeout := cfg.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultControlReadTimeout
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultControlWriteTimeout
	}
	maxReqBytes := cfg.MaxRequestBytes
	if maxReqBytes <= 0 {
		maxReqBytes = defaultMaxControlRequestBytes
	}
	maxConns := cfg.MaxConcurrentConns
	if maxConns <= 0 {
		maxConns = defaultMaxControlConns
	}
	maxCmds := cfg.MaxCommandsPerConn
	if maxCmds <= 0 {
		maxCmds = defaultMaxCommandsPerConn
	}

	revStore := cfg.RevocationStore
	if revStore == nil {
		revStore = cfg.Proxy.revStore
	}
	store := cfg.Store
	if store == nil {
		store = cfg.Proxy.store
	}

	logger := cfg.Logger
	if logger == nil {
		logger = cfg.Proxy.logger
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	ln, sockInfo, err := bindPrivateUnixSocket(absPath)
	if err != nil {
		return nil, err
	}

	busySlots := maxConns
	if busySlots < 16 {
		busySlots = 16
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &ControlServer{
		socketPath:         absPath,
		sockInfo:           sockInfo,
		ln:                 ln,
		proxy:              cfg.Proxy,
		revStore:           revStore,
		store:              store,
		readTimeout:        readTimeout,
		writeTimeout:       writeTimeout,
		maxRequestBytes:    maxReqBytes,
		maxCommandsPerConn: maxCmds,
		logger:             logger,
		sem:                make(chan struct{}, maxConns),
		busySem:            make(chan struct{}, busySlots),
		ctx:                ctx,
		cancel:             cancel,
		activeConns:        make(map[net.Conn]struct{}),
	}

	s.wg.Add(1)
	go s.acceptLoop()

	return s, nil
}

// SocketPath returns the canonical path of the bound control.sock listener.
func (s *ControlServer) SocketPath() string {
	if s == nil {
		return ""
	}
	return s.socketPath
}

// Close gracefully shuts down the control socket server, waits for active handlers,
// and removes the socket path if it still refers to this server's socket inode.
func (s *ControlServer) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.cancel()

		s.mu.Lock()
		s.closed = true
		conns := make([]net.Conn, 0, len(s.activeConns))
		for c := range s.activeConns {
			conns = append(conns, c)
		}
		s.mu.Unlock()

		var errs []error
		if s.ln != nil {
			if err := s.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		for _, c := range conns {
			_ = c.Close()
		}

		s.wg.Wait()

		if err := removeOwnedSocket(s.socketPath, s.sockInfo); err != nil {
			errs = append(errs, err)
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

// Reload reloads routes.json (if configured) and persisted SQLite revocations (if configured)
// without dropping existing revocations on failure.
func (s *ControlServer) Reload(ctx context.Context) (ReloadResult, error) {
	if s == nil || s.proxy == nil {
		return ReloadResult{}, fmt.Errorf("%w: control server is nil", ErrInvalidConfig)
	}
	return reloadProxyStores(ctx, s.proxy, s.revStore, s.store)
}

// InstallSIGHUPHandler registers a SIGHUP handler invoking this control server's Reload
// and returns an idempotent stop function that unregisters the signal and waits for exit.
func (s *ControlServer) InstallSIGHUPHandler(ctx context.Context, onReload func(ReloadResult, error)) func() {
	if s == nil {
		return func() {}
	}
	if s.revStore != nil {
		return InstallSIGHUPHandlerWithRevocationStore(ctx, s.proxy, s.revStore, onReload)
	}
	return InstallSIGHUPHandler(ctx, s.proxy, s.store, onReload)
}

func (s *ControlServer) acceptLoop() {
	defer s.wg.Done()
	var backoff time.Duration
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			backoff = nextAcceptBackoff(backoff)
			s.logger.Warn("control.sock accept error; retrying", "error", err, "backoff", backoff)
			timer := time.NewTimer(backoff)
			select {
			case <-s.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		backoff = 0

		select {
		case s.sem <- struct{}{}:
		default:
			s.rejectBusyConn(conn)
			continue
		}

		if !s.trackConn(conn) {
			<-s.sem
			_ = conn.Close()
			return
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() {
				s.untrackConn(c)
				_ = c.Close()
				<-s.sem
			}()
			s.handleConn(c)
		}(conn)
	}
}

func nextAcceptBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		return acceptBackoffInitial
	}
	next := current * 2
	if next > acceptBackoffMax {
		return acceptBackoffMax
	}
	return next
}

func (s *ControlServer) rejectBusyConn(conn net.Conn) {
	select {
	case s.busySem <- struct{}{}:
	default:
		_ = conn.Close()
		return
	}

	if !s.trackConn(conn) {
		<-s.busySem
		_ = conn.Close()
		return
	}

	s.wg.Add(1)
	go func(c net.Conn) {
		defer s.wg.Done()
		defer func() {
			s.untrackConn(c)
			_ = c.Close()
			<-s.busySem
		}()
		timeout := s.writeTimeout
		if timeout <= 0 || timeout > busyRejectWriteTimeout {
			timeout = busyRejectWriteTimeout
		}
		writeErrorAndDrainWithTimeout(c, timeout, ControlResponse{
			OK:      false,
			Error:   "server_busy",
			Message: "too many concurrent control connections",
		})
	}(conn)
}

func (s *ControlServer) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *ControlServer) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.activeConns[c] = struct{}{}
	return true
}

func (s *ControlServer) untrackConn(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.activeConns, c)
}

func (s *ControlServer) handleConn(conn net.Conn) {
	// Size bufio.Reader to maxRequestBytes+2 so ReadSlice detects oversized frames
	// without allocating unbounded memory.
	br := bufio.NewReaderSize(conn, s.maxRequestBytes+2)

	for cmdCount := 0; cmdCount < s.maxCommandsPerConn; cmdCount++ {
		if err := conn.SetReadDeadline(time.Now().Add(s.readTimeout)); err != nil {
			return
		}

		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			s.writeErrorAndDrain(conn, ControlResponse{
				OK:      false,
				Error:   "request_too_large",
				Message: fmt.Sprintf("control request exceeds %d bytes", s.maxRequestBytes),
			})
			return
		}

		eof := errors.Is(err, io.EOF)
		if err != nil && !eof {
			return
		}

		// Strip optional trailing newline / CRLF before size enforcement.
		raw := bytes.TrimSuffix(line, []byte{'\n'})
		raw = bytes.TrimSuffix(raw, []byte{'\r'})

		if len(raw) > s.maxRequestBytes {
			s.writeErrorAndDrain(conn, ControlResponse{
				OK:      false,
				Error:   "request_too_large",
				Message: fmt.Sprintf("control request exceeds %d bytes", s.maxRequestBytes),
			})
			return
		}

		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			if eof {
				return
			}
			s.writeErrorAndDrain(conn, ControlResponse{
				OK:      false,
				Error:   "invalid_request",
				Message: "empty control command",
			})
			return
		}

		req, parseErr := parseControlRequest(trimmed)
		if parseErr != nil {
			s.writeErrorAndDrain(conn, ControlResponse{
				OK:      false,
				Error:   "invalid_request",
				Message: parseErr.Error(),
			})
			return
		}

		cmdCtx, cancel := context.WithTimeout(s.ctx, s.readTimeout+s.writeTimeout)
		resp := s.dispatch(cmdCtx, req)
		cancel()

		if err := conn.SetWriteDeadline(time.Now().Add(s.writeTimeout)); err != nil {
			return
		}
		if err := writeControlResponse(conn, resp); err != nil {
			return
		}

		if eof {
			return
		}
	}
}

func (s *ControlServer) writeErrorAndDrain(conn net.Conn, resp ControlResponse) {
	writeErrorAndDrainWithTimeout(conn, s.writeTimeout, resp)
}

func writeErrorAndDrainWithTimeout(conn net.Conn, writeTimeout time.Duration, resp ControlResponse) {
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_ = writeControlResponse(conn, resp)
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	// Drain a bounded tail briefly so closing the Unix socket with unread bytes
	// does not trigger ECONNRESET before the peer reads the JSON error response.
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, _ = io.CopyN(io.Discard, conn, 64*1024)
}

func parseControlRequest(data []byte) (ControlRequest, error) {
	if !utf8.Valid(data) {
		return ControlRequest{}, errors.New("request must be valid UTF-8")
	}

	var req ControlRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return ControlRequest{}, fmt.Errorf("malformed JSON command: %v", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ControlRequest{}, errors.New("unexpected trailing JSON data")
	}

	req.Action = strings.TrimSpace(req.Action)
	if req.Action == "" {
		return ControlRequest{}, errors.New("action is required")
	}
	if len(req.Action) > maxControlActionLen {
		return ControlRequest{}, fmt.Errorf("action exceeds %d bytes", maxControlActionLen)
	}
	for i := 0; i < len(req.Action); i++ {
		if req.Action[i] < 0x20 || req.Action[i] == 0x7f {
			return ControlRequest{}, errors.New("action must not contain control characters")
		}
	}
	return req, nil
}

func (s *ControlServer) dispatch(ctx context.Context, req ControlRequest) ControlResponse {
	switch req.Action {
	case "revoke":
		return s.handleRevoke(ctx, req)
	case "reload":
		return s.handleReload(ctx, req)
	case "status":
		return s.handleStatus(req)
	default:
		return ControlResponse{
			OK:      false,
			Error:   "unknown_action",
			Message: fmt.Sprintf("unsupported control action %q", req.Action),
		}
	}
}

func (s *ControlServer) handleRevoke(ctx context.Context, req ControlRequest) ControlResponse {
	sub, sandboxID, err := extractRevokeTarget(req)
	if err != nil {
		return ControlResponse{
			OK:      false,
			Action:  "revoke",
			Error:   "invalid_request",
			Message: err.Error(),
		}
	}

	now := s.proxy.now().UTC()
	expiresAt, err := computeRevocationExpiry(now, req.TTLSeconds, req.ExpiresAt)
	if err != nil {
		return ControlResponse{
			OK:      false,
			Action:  "revoke",
			Error:   "invalid_request",
			Message: err.Error(),
		}
	}

	reason, err := normalizeRevocationReason(req.Reason)
	if err != nil {
		return ControlResponse{
			OK:      false,
			Action:  "revoke",
			Error:   "invalid_request",
			Message: err.Error(),
		}
	}

	revID, err := normalizeOrGenerateRevocationID(req.ID)
	if err != nil {
		return ControlResponse{
			OK:      false,
			Action:  "revoke",
			Error:   "invalid_request",
			Message: err.Error(),
		}
	}

	controlOpMu.Lock()
	defer controlOpMu.Unlock()

	// Always cut matching live WebSockets and active HTTP request contexts AND
	// enforce in-memory revocation immediately (fail closed), even if persistence fails.
	// Entries remain marked local-only on persistence failure so reload/SIGHUP never
	// re-admits a revoked principal or sandbox before TTL expiry.
	closed, markPersisted := s.proxy.revokeUntilPending(sub, sandboxID, expiresAt, reason)

	if s.revStore == nil && s.store == nil {
		return ControlResponse{
			OK:                false,
			Action:            "revoke",
			Error:             "store_unavailable",
			Message:           "revocation persistence store is not configured",
			ClosedConnections: intPtr(closed),
		}
	}

	if err := s.persistRevocation(ctx, revID, sub, sandboxID, expiresAt, reason); err != nil {
		return ControlResponse{
			OK:                false,
			Action:            "revoke",
			Error:             "persistence_failed",
			Message:           fmt.Sprintf("failed to persist revocation: %v", err),
			ClosedConnections: intPtr(closed),
		}
	}
	markPersisted()

	return ControlResponse{
		OK:                true,
		Action:            "revoke",
		ID:                revID,
		Sub:               sub,
		SandboxID:         sandboxID,
		ExpiresAt:         expiresAt.UTC().Format(time.RFC3339Nano),
		ClosedConnections: intPtr(closed),
	}
}

func (s *ControlServer) persistRevocation(
	ctx context.Context,
	revID, sub, sandboxID string,
	expiresAt time.Time,
	reason string,
) error {
	if s.revStore != nil {
		return s.revStore.AddRevocation(ctx, db.Revocation{
			ID:        revID,
			Sub:       sub,
			SandboxID: sandboxID,
			ExpiresAt: expiresAt,
			Reason:    reason,
		})
	}
	if sub != "" {
		return s.store.AddRevocation(ctx, db.Revocation{
			ID:        revID,
			Sub:       sub,
			SandboxID: sandboxID,
			ExpiresAt: expiresAt,
			Reason:    reason,
		})
	}

	// Schema enforces revocations.sub NOT NULL REFERENCES principals(principal_id).
	// For sandbox_id-only revocations, resolve the bench owner from SQLite and persist
	// owner + route-declared collaborator rows atomically in a single SQLite transaction.
	bench, err := s.store.GetBench(ctx, sandboxID)
	if err != nil {
		return fmt.Errorf("resolve bench %q for sandbox revocation: %w", sandboxID, err)
	}

	table, rErr := s.proxy.currentRoutes()
	if rErr != nil {
		return fmt.Errorf("resolve route collaborators for sandbox %q: %w", sandboxID, rErr)
	}

	rows := []db.Revocation{
		{
			ID:        revID,
			Sub:       bench.OwnerPrincipal,
			SandboxID: sandboxID,
			ExpiresAt: expiresAt,
			Reason:    reason,
		},
	}

	if route, ok := table.BySandboxID(sandboxID); ok {
		seen := map[string]struct{}{bench.OwnerPrincipal: {}}
		for _, collab := range route.Collaborators {
			if _, dup := seen[collab]; dup {
				continue
			}
			seen[collab] = struct{}{}
			if _, pErr := s.store.GetPrincipal(ctx, collab); pErr != nil {
				if errors.Is(pErr, db.ErrNotFound) {
					continue
				}
				return fmt.Errorf("lookup collaborator principal %q: %w", collab, pErr)
			}
			collabRevID, idErr := generateRevocationID()
			if idErr != nil {
				return idErr
			}
			rows = append(rows, db.Revocation{
				ID:        collabRevID,
				Sub:       collab,
				SandboxID: sandboxID,
				ExpiresAt: expiresAt,
				Reason:    reason,
			})
		}
	}

	sqlDB := s.store.DB()
	if sqlDB == nil {
		return errors.New("revocation store database handle is nil")
	}

	tx, err := sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sandbox revocation tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	expFormatted := expiresAt.UTC().Format(canonicalSQLiteTimeFmt)
	for _, row := range rows {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO revocations (id, sub, sandbox_id, expires_at, reason)
			VALUES (?, ?, ?, ?, ?)
		`, row.ID, row.Sub, row.SandboxID, expFormatted, row.Reason); err != nil {
			return fmt.Errorf("insert sandbox revocation %q: %w", row.ID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sandbox revocations: %w", err)
	}
	return nil
}

func (s *ControlServer) handleReload(ctx context.Context, req ControlRequest) ControlResponse {
	if req.ID != "" || req.Sub != "" || req.SandboxID != "" || req.Filter != nil || req.TTLSeconds != nil || req.ExpiresAt != "" || req.Reason != "" {
		return ControlResponse{
			OK:      false,
			Action:  "reload",
			Error:   "invalid_request",
			Message: "reload does not accept revocation parameters",
		}
	}

	res, err := reloadProxyStores(ctx, s.proxy, s.revStore, s.store)
	if err != nil {
		return ControlResponse{
			OK:      false,
			Action:  "reload",
			Error:   "reload_failed",
			Message: err.Error(),
		}
	}

	return ControlResponse{
		OK:                true,
		Action:            "reload",
		RoutesCount:       intPtr(res.RoutesCount),
		ActiveRevocations: intPtr(res.ActiveRevocations),
		ClosedConnections: intPtr(res.ClosedConnections),
	}
}

func (s *ControlServer) handleStatus(req ControlRequest) ControlResponse {
	if req.ID != "" || req.Sub != "" || req.SandboxID != "" || req.Filter != nil || req.TTLSeconds != nil || req.ExpiresAt != "" || req.Reason != "" {
		return ControlResponse{
			OK:      false,
			Action:  "status",
			Error:   "invalid_request",
			Message: "status does not accept parameters",
		}
	}

	return ControlResponse{
		OK:                true,
		Action:            "status",
		ActiveWebSockets:  intPtr(s.proxy.ActiveWebSockets()),
		ActiveRevocations: intPtr(s.proxy.activeRevocationCount()),
		RoutesCount:       intPtr(s.proxy.routeCount()),
	}
}

// ReloadProxy atomically reloads routes.json (via Proxy.ReloadRoutes when configured)
// and reloads persisted SQLite revocations (via Proxy.LoadRevocationStore or Proxy.LoadRevocations).
// Existing in-memory revocations are never dropped if the SQLite query or route reload fails.
func ReloadProxy(ctx context.Context, p *Proxy, store *db.Store) (ReloadResult, error) {
	if p == nil {
		return ReloadResult{}, fmt.Errorf("%w: Proxy is required", ErrInvalidConfig)
	}
	if store != nil {
		return reloadProxyStores(ctx, p, nil, store)
	}
	return reloadProxyStores(ctx, p, p.revStore, p.store)
}

// ReloadProxyWithRevocationStore atomically reloads routes.json and bench-proxy's
// standalone FK-free revocations.db store without dropping existing revocations on failure.
func ReloadProxyWithRevocationStore(ctx context.Context, p *Proxy, revStore *db.RevocationStore) (ReloadResult, error) {
	return reloadProxyStores(ctx, p, revStore, nil)
}

func reloadProxyStores(ctx context.Context, p *Proxy, revStore *db.RevocationStore, store *db.Store) (ReloadResult, error) {
	if p == nil {
		return ReloadResult{}, fmt.Errorf("%w: Proxy is required", ErrInvalidConfig)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if revStore == nil && store == nil {
		revStore = p.revStore
		if revStore == nil {
			store = p.store
		}
	}

	hasRoutesPath := strings.TrimSpace(p.RoutesPath()) != ""
	if !hasRoutesPath && revStore == nil && store == nil {
		return ReloadResult{}, fmt.Errorf("%w: neither routes path nor revocation store is configured", ErrInvalidConfig)
	}

	controlOpMu.Lock()
	defer controlOpMu.Unlock()

	var (
		revErr   error
		routeErr error
		closed   int
	)

	if revStore != nil {
		revErr = p.LoadRevocationStore(ctx, revStore)
		if revErr == nil {
			closed = p.enforceActiveRevocationsOnLiveConns()
		}
	} else if store != nil {
		revErr = p.LoadRevocations(ctx, store)
		if revErr == nil {
			closed = p.enforceActiveRevocationsOnLiveConns()
		}
	}

	if hasRoutesPath {
		routeErr = p.ReloadRoutes()
	}

	res := ReloadResult{
		RoutesCount:       p.routeCount(),
		ActiveRevocations: p.activeRevocationCount(),
		ClosedConnections: closed,
	}

	if err := errors.Join(routeErr, revErr); err != nil {
		return res, err
	}
	return res, nil
}

// InstallSIGHUPHandler registers an OS SIGHUP listener that invokes ReloadProxy cleanly.
// The returned stop function is idempotent, unregisters the signal handler, and waits
// for the background handler goroutine to exit.
func InstallSIGHUPHandler(
	ctx context.Context,
	p *Proxy,
	store *db.Store,
	onReload func(ReloadResult, error),
) func() {
	return installSIGHUPHandlerStores(ctx, p, nil, store, onReload)
}

// InstallSIGHUPHandlerWithRevocationStore registers an OS SIGHUP listener backed
// by bench-proxy's standalone FK-free revocations.db store.
func InstallSIGHUPHandlerWithRevocationStore(
	ctx context.Context,
	p *Proxy,
	revStore *db.RevocationStore,
	onReload func(ReloadResult, error),
) func() {
	return installSIGHUPHandlerStores(ctx, p, revStore, nil, onReload)
}

func installSIGHUPHandlerStores(
	ctx context.Context,
	p *Proxy,
	revStore *db.RevocationStore,
	store *db.Store,
	onReload func(ReloadResult, error),
) func() {
	if ctx == nil {
		ctx = context.Background()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)

	stopCh := make(chan struct{})
	done := make(chan struct{})
	var stopOnce sync.Once

	go func() {
		defer close(done)
		defer signal.Stop(sigCh)
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-sigCh:
				reloadCtx, cancel := context.WithTimeout(ctx, DefaultControlReloadTimeout)
				res, err := reloadProxyStores(reloadCtx, p, revStore, store)
				cancel()
				if p != nil && p.logger != nil {
					if err != nil {
						p.logger.Warn("sighup reload failed", "error", err)
					} else {
						p.logger.Info(
							"sighup reload complete",
							"routes", res.RoutesCount,
							"revocations", res.ActiveRevocations,
							"closed_connections", res.ClosedConnections,
						)
					}
				}
				if onReload != nil {
					onReload(res, err)
				}
			}
		}
	}()

	return func() {
		stopOnce.Do(func() {
			signal.Stop(sigCh)
			close(stopCh)
			<-done
		})
	}
}

// SendControlCommand sends a single JSON command over control.sock and parses the reply.
func SendControlCommand(ctx context.Context, socketPath string, req ControlRequest) (ControlResponse, error) {
	if strings.TrimSpace(socketPath) == "" {
		return ControlResponse{}, fmt.Errorf("%w: empty control socket path", ErrControlSocketPath)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultControlReadTimeout+DefaultControlWriteTimeout)
		defer cancel()
		deadline, _ = ctx.Deadline()
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return ControlResponse{}, fmt.Errorf("dial control socket: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if !deadline.IsZero() {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	payload, err := json.Marshal(req)
	if err != nil {
		return ControlResponse{}, fmt.Errorf("marshal control request: %w", err)
	}
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		return ControlResponse{}, fmt.Errorf("write control request: %w", err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}

	raw, err := io.ReadAll(io.LimitReader(conn, defaultMaxControlResponseBytes+1))
	if err != nil {
		return ControlResponse{}, fmt.Errorf("read control response: %w", err)
	}
	if len(raw) > defaultMaxControlResponseBytes {
		return ControlResponse{}, errors.New("control response exceeds maximum size")
	}

	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return ControlResponse{}, errors.New("empty control response")
	}

	var resp ControlResponse
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		return ControlResponse{}, fmt.Errorf("decode control response: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ControlResponse{}, errors.New("unexpected trailing data in control response")
	}
	return resp, nil
}

func (p *Proxy) activeRevocationCount() int {
	nowUTC := p.now().UTC()
	p.revocations.mu.RLock()
	defer p.revocations.mu.RUnlock()
	count := 0
	for _, e := range p.revocations.entries {
		if e.expiresAt.After(nowUTC) {
			count++
		}
	}
	return count
}

func (p *Proxy) routeCount() int {
	p.routesMu.RLock()
	defer p.routesMu.RUnlock()
	return p.routes.Len()
}

func (p *Proxy) enforceActiveRevocationsOnLiveConns() int {
	nowUTC := p.now().UTC()
	p.revocations.mu.RLock()
	active := make([]activeRevocation, 0, len(p.revocations.entries))
	for _, e := range p.revocations.entries {
		if e.expiresAt.After(nowUTC) {
			active = append(active, e)
		}
	}
	p.revocations.mu.RUnlock()

	closed := 0
	for _, e := range active {
		closed += p.conns.RevokeMatching(e.sub, e.sandboxID)
		closed += p.httpStreams.RevokeMatching(e.sub, e.sandboxID)
	}
	return closed
}

func extractRevokeTarget(req ControlRequest) (sub, sandboxID string, err error) {
	topSub := strings.TrimSpace(req.Sub)
	topSandbox := strings.TrimSpace(req.SandboxID)

	var filterSub, filterSandbox string
	if req.Filter != nil {
		filterSub = strings.TrimSpace(req.Filter.Sub)
		filterSandbox = strings.TrimSpace(req.Filter.SandboxID)
	}

	if topSub != "" && filterSub != "" && topSub != filterSub {
		return "", "", errors.New("conflicting sub values in top-level request and filter")
	}
	if topSandbox != "" && filterSandbox != "" && topSandbox != filterSandbox {
		return "", "", errors.New("conflicting sandbox_id values in top-level request and filter")
	}

	sub = topSub
	if sub == "" {
		sub = filterSub
	}
	sandboxID = topSandbox
	if sandboxID == "" {
		sandboxID = filterSandbox
	}

	if sub == "" && sandboxID == "" {
		return "", "", errors.New("revoke requires sub and/or sandbox_id")
	}
	if sub != "" && !db.IsValidPrincipalID(sub) {
		return "", "", fmt.Errorf("invalid principal sub %q", sub)
	}
	if sandboxID != "" && !isSafeSandboxID(sandboxID) {
		return "", "", fmt.Errorf("invalid sandbox_id %q", sandboxID)
	}
	return sub, sandboxID, nil
}

func computeRevocationExpiry(now time.Time, ttlSeconds *int64, expiresAtStr string) (time.Time, error) {
	expiresAtStr = strings.TrimSpace(expiresAtStr)
	if ttlSeconds != nil && expiresAtStr != "" {
		return time.Time{}, errors.New("specify either ttl_seconds or expires_at, not both")
	}

	if ttlSeconds != nil {
		sec := *ttlSeconds
		maxSec := int64(MaxRevocationTTL / time.Second)
		if sec <= 0 || sec > maxSec {
			return time.Time{}, fmt.Errorf("ttl_seconds must be between 1 and %d", maxSec)
		}
		return now.UTC().Add(time.Duration(sec) * time.Second), nil
	}

	if expiresAtStr != "" {
		parsed, err := time.Parse(time.RFC3339Nano, expiresAtStr)
		if err != nil {
			return time.Time{}, fmt.Errorf("invalid expires_at timestamp: %v", err)
		}
		parsedUTC := parsed.UTC()
		ttl := parsedUTC.Sub(now.UTC())
		if ttl <= 0 {
			return time.Time{}, errors.New("expires_at must be in the future")
		}
		if ttl > MaxRevocationTTL {
			return time.Time{}, fmt.Errorf("expires_at exceeds maximum TTL of %s", MaxRevocationTTL)
		}
		return parsedUTC, nil
	}

	return now.UTC().Add(DefaultRevocationTTL), nil
}

func normalizeRevocationReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return DefaultRevocationReason, nil
	}
	if len(reason) > 512 || !utf8.ValidString(reason) {
		return "", errors.New("reason must be 1..512 valid UTF-8 bytes")
	}
	for i := 0; i < len(reason); i++ {
		if reason[i] < 0x20 || reason[i] == 0x7f {
			return "", errors.New("reason must not contain control characters")
		}
	}
	return reason, nil
}

func normalizeOrGenerateRevocationID(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return generateRevocationID()
	}
	if len(id) > 128 || !utf8.ValidString(id) {
		return "", errors.New("revocation id must be 1..128 valid UTF-8 bytes")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c <= 0x20 || c == 0x7f {
			return "", errors.New("revocation id must not contain whitespace or control characters")
		}
	}
	return id, nil
}

func generateRevocationID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate revocation id: %w", err)
	}
	return "rev-" + hex.EncodeToString(raw[:]), nil
}

func writeControlResponse(w io.Writer, resp ControlResponse) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func intPtr(v int) *int {
	return &v
}

// resolveAndVerifyControlSocketPath validates that socketPath has no traversal segments,
// no symlinks anywhere in its parent hierarchy or leaf, and is not occupied by a non-socket
// file or an already-active Unix listener. Stale sockets are removed safely.
func resolveAndVerifyControlSocketPath(socketPath string) (string, error) {
	if strings.TrimSpace(socketPath) == "" || strings.IndexByte(socketPath, 0) >= 0 {
		return "", fmt.Errorf("%w: empty or NUL-containing socket path", ErrControlSocketPath)
	}
	if strings.HasSuffix(socketPath, string(os.PathSeparator)) {
		return "", fmt.Errorf("%w: socket path cannot end with separator", ErrControlSocketPath)
	}

	var rawSegs []string
	if filepath.IsAbs(socketPath) {
		rawSegs = splitPathSegments(socketPath)
	} else {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("%w: resolve cwd: %v", ErrControlSocketPath, err)
		}
		rawSegs = append(splitPathSegments(wd), splitPathSegments(socketPath)...)
	}
	if len(rawSegs) == 0 {
		return "", fmt.Errorf("%w: empty socket path", ErrControlSocketPath)
	}
	for _, seg := range rawSegs {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: dot traversal segment forbidden", ErrControlSocketPath)
		}
	}

	absPath := string(os.PathSeparator) + filepath.Join(rawSegs...)
	if len(absPath) > maxUnixSocketPathLen {
		return "", fmt.Errorf("%w: socket path length %d exceeds %d bytes", ErrControlSocketPath, len(absPath), maxUnixSocketPathLen)
	}

	dirFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dirFD, err := openNoEINTR(string(os.PathSeparator), dirFlags, 0)
	if err != nil {
		return "", fmt.Errorf("%w: open root: %v", ErrControlSocketPath, err)
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()

	for _, seg := range rawSegs[:len(rawSegs)-1] {
		nextFD, err := openatNoEINTR(dirFD, seg, dirFlags, 0)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) {
				return "", fmt.Errorf("%w: %w", ErrControlSocketPath, ErrSymlinkPath)
			}
			if errors.Is(err, syscall.ENOTDIR) {
				probeFD, probeErr := openatNoEINTR(dirFD, seg, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
				if probeErr == nil {
					_ = syscall.Close(probeFD)
				} else if errors.Is(probeErr, syscall.ELOOP) {
					return "", fmt.Errorf("%w: %w", ErrControlSocketPath, ErrSymlinkPath)
				}
			}
			return "", fmt.Errorf("%w: verify parent directory: %v", ErrControlSocketPath, err)
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}

	lastSeg := rawSegs[len(rawSegs)-1]
	leafFlags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	leafFD, err := openatNoEINTR(dirFD, lastSeg, leafFlags, 0)
	switch {
	case err == nil:
		_ = syscall.Close(leafFD)
		return "", fmt.Errorf("%w: path already exists and is not a Unix socket", ErrControlSocketPath)
	case errors.Is(err, syscall.ENOENT):
		return absPath, nil
	case errors.Is(err, syscall.ELOOP):
		return "", fmt.Errorf("%w: %w", ErrControlSocketPath, ErrSymlinkPath)
	case errors.Is(err, syscall.ENXIO):
		// ENXIO on O_NOFOLLOW|O_NONBLOCK open indicates a Unix domain socket.
		// Verify via Lstat and check whether an active listener already owns it.
		fi, lstatErr := os.Lstat(absPath)
		if lstatErr != nil {
			if errors.Is(lstatErr, os.ErrNotExist) {
				return absPath, nil
			}
			return "", fmt.Errorf("%w: lstat existing socket: %v", ErrControlSocketPath, lstatErr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: %w", ErrControlSocketPath, ErrSymlinkPath)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return "", fmt.Errorf("%w: path is not a Unix socket", ErrControlSocketPath)
		}
		probeConn, dialErr := net.DialTimeout("unix", absPath, 100*time.Millisecond)
		if dialErr == nil {
			_ = probeConn.Close()
			return "", fmt.Errorf("%w: control socket is already active", ErrControlSocketPath)
		}
		if errors.Is(dialErr, syscall.ENOENT) {
			return absPath, nil
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return "", fmt.Errorf("%w: probe existing socket: %v", ErrControlSocketPath, dialErr)
		}
		if rmErr := os.Remove(absPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return "", fmt.Errorf("%w: remove stale socket: %v", ErrControlSocketPath, rmErr)
		}
		return absPath, nil
	default:
		return "", fmt.Errorf("%w: inspect socket leaf: %v", ErrControlSocketPath, err)
	}
}

// bindPrivateUnixSocket creates a 0600 Unix domain socket with zero group/world access window.
// When the parent path leaves room for a short staging directory, it binds inside a 0700
// private directory, sets mode 0600, and atomically renames the socket into place.
// Otherwise it falls back to a serialized umask(0077) bind followed by chmod 0600.
func bindPrivateUnixSocket(absPath string) (*net.UnixListener, os.FileInfo, error) {
	parentDir := filepath.Dir(absPath)

	var randBuf [6]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return nil, nil, fmt.Errorf("generate staging socket name: %w", err)
	}
	stageDir := filepath.Join(parentDir, ".cs-"+hex.EncodeToString(randBuf[:]))
	stageSock := filepath.Join(stageDir, "s")

	if len(stageSock) <= maxUnixSocketPathLen-2 {
		if err := os.Mkdir(stageDir, 0o700); err == nil {
			if err := os.Chmod(stageDir, 0o700); err != nil {
				_ = os.Remove(stageDir)
				return nil, nil, fmt.Errorf("chmod staging control dir 0700: %w", err)
			}
			ln, err := net.Listen("unix", stageSock)
			if err != nil {
				_ = os.Remove(stageDir)
				return nil, nil, fmt.Errorf("listen staging control socket: %w", err)
			}
			ul, ok := ln.(*net.UnixListener)
			if !ok {
				_ = ln.Close()
				_ = os.Remove(stageSock)
				_ = os.Remove(stageDir)
				return nil, nil, fmt.Errorf("%w: unexpected listener type", ErrControlSocketPath)
			}
			ul.SetUnlinkOnClose(false)

			if err := os.Chmod(stageSock, 0o600); err != nil {
				_ = ul.Close()
				_ = os.Remove(stageSock)
				_ = os.Remove(stageDir)
				return nil, nil, fmt.Errorf("chmod staging control socket 0600: %w", err)
			}

			if err := os.Rename(stageSock, absPath); err != nil {
				_ = ul.Close()
				_ = os.Remove(stageSock)
				_ = os.Remove(stageDir)
				return nil, nil, fmt.Errorf("publish control socket: %w", err)
			}
			_ = os.Remove(stageDir)

			fi, err := verifyBoundSocketPermissions(absPath)
			if err != nil {
				_ = ul.Close()
				_ = os.Remove(absPath)
				return nil, nil, err
			}
			return ul, fi, nil
		}
	}

	// Fallback when path length leaves no room for a staging subdirectory:
	// bind directly under a serialized 0077 umask (zero group/world bits) then chmod 0600.
	controlBindMu.Lock()
	oldUmask := syscall.Umask(0o077)
	ln, err := net.Listen("unix", absPath)
	syscall.Umask(oldUmask)
	controlBindMu.Unlock()
	if err != nil {
		return nil, nil, fmt.Errorf("listen control socket: %w", err)
	}

	ul, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		_ = os.Remove(absPath)
		return nil, nil, fmt.Errorf("%w: unexpected listener type", ErrControlSocketPath)
	}
	ul.SetUnlinkOnClose(false)

	if err := os.Chmod(absPath, 0o600); err != nil {
		_ = ul.Close()
		_ = os.Remove(absPath)
		return nil, nil, fmt.Errorf("chmod control socket 0600: %w", err)
	}

	fi, err := verifyBoundSocketPermissions(absPath)
	if err != nil {
		_ = ul.Close()
		_ = os.Remove(absPath)
		return nil, nil, err
	}
	return ul, fi, nil
}

func verifyBoundSocketPermissions(absPath string) (os.FileInfo, error) {
	fi, err := os.Lstat(absPath)
	if err != nil {
		return nil, fmt.Errorf("lstat bound control socket: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %w", ErrControlSocketPath, ErrSymlinkPath)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return nil, fmt.Errorf("%w: bound path is not a Unix socket", ErrControlSocketPath)
	}
	if fi.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("%w: bound control socket mode %04o != 0600", ErrControlSocketPath, fi.Mode().Perm())
	}
	return fi, nil
}

func removeOwnedSocket(absPath string, owned os.FileInfo) error {
	if absPath == "" || owned == nil {
		return nil
	}
	fi, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !os.SameFile(fi, owned) {
		return nil
	}
	if err := os.Remove(absPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
