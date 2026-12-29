package provisioner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/proxy"
	"github.com/fakoli/anvil-bench/internal/sandbox"
)

const (
	// DefaultAdminSocketPath is the canonical Unix socket path bridging bench-api
	// (UID bench-api) to bench-provisioner (UID root) without bench-api ever opening
	// control.db directly (Owner Decision A2).
	DefaultAdminSocketPath = "/run/anvil-bench/api-bridge/admin.sock"

	// DefaultAdminSocketMode enforces 0660 (root:bench-api) with zero world access.
	DefaultAdminSocketMode os.FileMode = 0o660

	// DefaultAdminSocketGroup is the Unix group granted access to admin.sock.
	DefaultAdminSocketGroup = "bench-api"

	// DefaultAdminReadTimeout bounds how long admin.sock waits for a request line.
	DefaultAdminReadTimeout = 10 * time.Second

	// DefaultAdminWriteTimeout bounds how long admin.sock waits to write a reply.
	DefaultAdminWriteTimeout = 30 * time.Second

	// DefaultAdminClientTimeout is the default client RPC timeout for admin.sock calls.
	DefaultAdminClientTimeout = 30 * time.Second

	defaultMaxAdminRequestBytes    = 256 * 1024
	defaultMaxAdminResponseBytes   = 1 << 20 // 1 MiB
	defaultMaxAdminConns           = 32
	defaultMaxAdminCommandsPerConn = 64

	defaultInviteTTLSeconds = 3600
	maxInviteTTLSeconds     = 7 * 24 * 3600
	defaultInviteMaxUses    = 1
	maxInviteMaxUses        = 100
)

// AdminBackupFunc executes an on-demand backup for sandboxID (or all sandboxes if empty).
type AdminBackupFunc func(ctx context.Context, sandboxID string) (AdminBackupRecord, error)

// AdminSocketConfig configures the 0660 root:bench-api Unix admin.sock NDJSON RPC server.
type AdminSocketConfig struct {
	SocketPath         string
	Provisioner        *Provisioner
	SocketMode         os.FileMode
	SocketGroup        string
	RequireGroupChown  bool
	ChownFunc          func(path string, uid, gid int) error
	GroupLookupFunc    func(name string) (int, error)
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	MaxRequestBytes    int
	MaxConcurrentConns int
	MaxCommandsPerConn int
	BackupFunc         AdminBackupFunc
	Logger             *slog.Logger
}

// AdminRequest is one bounded NDJSON RPC command sent over admin.sock.
type AdminRequest struct {
	ChannelAccess          string         `json:"channel_access,omitempty"`
	ChannelExpiry          string         `json:"channel_expiry,omitempty"`
	InviteDigest           string         `json:"invite_digest,omitempty"`
	ChannelID              string         `json:"channel_id,omitempty"`
	Action                 string         `json:"action"`
	Actor                  string         `json:"actor,omitempty"`
	PrincipalID            string         `json:"principal_id,omitempty"`
	SandboxID              string         `json:"sandbox_id,omitempty"`
	CollaboratorID         string         `json:"collaborator_id,omitempty"`
	InviteID               string         `json:"invite_id,omitempty"`
	KeyID                  string         `json:"key_id,omitempty"`
	ApprovalID             string         `json:"approval_id,omitempty"`
	Username               string         `json:"username,omitempty"`
	Email                  string         `json:"email,omitempty"`
	Role                   string         `json:"role,omitempty"`
	Service                string         `json:"service,omitempty"`
	Grants                 []string       `json:"grants,omitempty"`
	HasGrants              bool           `json:"has_grants,omitempty"`
	Disabled               *bool          `json:"disabled,omitempty"`
	Protected              *bool          `json:"protected,omitempty"`
	PasswordSetupRequested *bool          `json:"password_setup_requested,omitempty"`
	Label                  string         `json:"label,omitempty"`
	AllowedModels          []string       `json:"allowed_models,omitempty"`
	Content                string         `json:"content,omitempty"`
	TTLSeconds             int            `json:"ttl_seconds,omitempty"`
	MaxUses                int            `json:"max_uses,omitempty"`
	Decision               string         `json:"decision,omitempty"`
	ApprovedModels         []string       `json:"approved_models,omitempty"`
	Reason                 string         `json:"reason,omitempty"`
	Async                  bool           `json:"async,omitempty"`
	LastEventID            string         `json:"last_event_id,omitempty"`
	AuditAction            string         `json:"audit_action,omitempty"`
	AuditOutcome           string         `json:"audit_outcome,omitempty"`
	AuditDetail            map[string]any `json:"audit_detail,omitempty"`
}

// AdminStatusData reports provisioner health, capacity, and desired runtime config.
type AdminStatusData struct {
	Healthy           bool   `json:"healthy"`
	ActiveGuests      int    `json:"active_guests"`
	MaxSandboxes      int    `json:"max_sandboxes"`
	DataFreeBytes     int64  `json:"data_free_bytes"`
	DataMinFreeBytes  int64  `json:"data_min_free_bytes"`
	BaseImage         string `json:"base_image"`
	BaseImageDigest   string `json:"base_image_digest,omitempty"`
	DefaultModel      string `json:"default_model"`
	OperatorSandboxID string `json:"operator_sandbox_id,omitempty"`
}

// AdminBenchRecord is the enriched bench projection returned over admin.sock.
type AdminBenchRecord struct {
	SandboxID         string              `json:"sandbox_id"`
	RouteSandboxID    string              `json:"route_sandbox_id,omitempty"`
	OwnerPrincipal    string              `json:"owner_principal"`
	OwnerUsername     string              `json:"owner_username,omitempty"`
	OwnerRole         string              `json:"owner_role,omitempty"`
	Track             string              `json:"track"`
	WorkspaceName     string              `json:"workspace_name"`
	Port              int                 `json:"port"`
	Phase             string              `json:"phase"`
	ImageDigest       string              `json:"image_digest,omitempty"`
	ImageCurrent      bool                `json:"image_current"`
	MemoryAttached    bool                `json:"memory_attached"`
	MemoryBankID      string              `json:"memory_bank_id,omitempty"`
	ProvisioningStage string              `json:"provisioning_stage,omitempty"`
	Relationship      string              `json:"relationship,omitempty"`
	VolumeName        string              `json:"volume_name,omitempty"`
	MountTarget       string              `json:"mount_target,omitempty"`
	VolumeSizeBytes   int64               `json:"volume_size_bytes,omitempty"`
	VolumeInodeLimit  int64               `json:"volume_inode_limit,omitempty"`
	Collaborators     []string            `json:"collaborators,omitempty"`
	Invites           []AdminInviteRecord `json:"invites,omitempty"`
	UpdatedAt         time.Time           `json:"updated_at"`
}

// AdminInviteRecord describes a single-origin invite link record.
// JoinPath contains the raw invite token ONLY in the creation response.
type AdminInviteRecord struct {
	ChannelAccess string `json:"channel_access,omitempty"`
	UntilRevoked  bool   `json:"until_revoked,omitempty"`
	ChannelID     string `json:"channel_id,omitempty"`
	Recipient     string `json:"recipient,omitempty"`
	OwnerUsername string `json:"owner_username,omitempty"`
	Outgoing      bool   `json:"outgoing,omitempty"`

	InviteID  string     `json:"invite_id"`
	SandboxID string     `json:"sandbox_id"`
	JoinPath  string     `json:"join_path,omitempty"`
	Label     string     `json:"label,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	MaxUses   int        `json:"max_uses"`
	Uses      int        `json:"uses"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// AdminUserRecord describes one principal and its grants in control.db.
type AdminUserRecord struct {
	PrincipalID            string    `json:"principal_id"`
	Username               string    `json:"username"`
	Email                  string    `json:"email,omitempty"`
	Role                   string    `json:"role"`
	Track                  string    `json:"track,omitempty"`
	Grants                 []string  `json:"grants"`
	Disabled               bool      `json:"disabled"`
	Protected              bool      `json:"protected,omitempty"`
	SandboxID              string    `json:"sandbox_id,omitempty"`
	PasswordSetupRequested bool      `json:"password_setup_requested,omitempty"`
	CreatedAt              time.Time `json:"created_at"`
}

// AdminApprovalRecord describes a router model access approval row.
type AdminApprovalRecord struct {
	ApprovalID      string     `json:"approval_id"`
	PrincipalID     string     `json:"principal_id"`
	Username        string     `json:"username,omitempty"`
	RequestedModels []string   `json:"requested_models"`
	ApprovedModels  []string   `json:"approved_models,omitempty"`
	Status          string     `json:"status"`
	RequestedAt     time.Time  `json:"requested_at"`
	DecidedBy       string     `json:"decided_by,omitempty"`
	DecidedAt       *time.Time `json:"decided_at,omitempty"`
}

// AdminRouterKeyRecord exposes non-secret metadata for a principal's router key.
type AdminRouterKeyRecord struct {
	KeyID         string     `json:"key_id"`
	Owner         string     `json:"owner_principal"`
	Prefix        string     `json:"prefix"`
	AllowedModels []string   `json:"allowed_models"`
	CreatedAt     time.Time  `json:"created_at"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
}

// AdminMemoryDraftRecord describes a principal's durable personal memory draft in control.db.
type AdminMemoryDraftRecord struct {
	OwnerPrincipal string     `json:"owner_principal"`
	Content        string     `json:"content"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
}

// AdminBackupRecord describes a recorded crash-consistent backup snapshot.
type AdminBackupRecord struct {
	SnapshotID string     `json:"snapshot_id"`
	SandboxID  string     `json:"sandbox_id"`
	Method     string     `json:"method"`
	CreatedAt  time.Time  `json:"created_at"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	SizeBytes  int64      `json:"size_bytes"`
	Checksum   string     `json:"checksum"`
	Status     string     `json:"status"`
}

// AdminResponse is the structured NDJSON reply returned over admin.sock.
type AdminResponse struct {
	ChannelInvites      []AdminInviteRecord      `json:"channel_invites,omitempty"`
	ChannelParticipants []string                 `json:"channel_participants,omitempty"`
	OK                  bool                     `json:"ok"`
	Action              string                   `json:"action,omitempty"`
	Error               string                   `json:"error,omitempty"`
	Message             string                   `json:"message,omitempty"`
	Status              *AdminStatusData         `json:"status,omitempty"`
	Bench               *AdminBenchRecord        `json:"bench,omitempty"`
	Benches             []AdminBenchRecord       `json:"benches,omitempty"`
	Ensure              *EnsureOutcome           `json:"ensure,omitempty"`
	Provision           *proxy.ProvisionResponse `json:"provision,omitempty"`
	Invite              *AdminInviteRecord       `json:"invite,omitempty"`
	Invites             []AdminInviteRecord      `json:"invites,omitempty"`
	User                *AdminUserRecord         `json:"user,omitempty"`
	Users               []AdminUserRecord        `json:"users,omitempty"`
	Approval            *AdminApprovalRecord     `json:"approval,omitempty"`
	Approvals           []AdminApprovalRecord    `json:"approvals,omitempty"`
	RouterKey           *AdminRouterKeyRecord    `json:"router_key,omitempty"`
	PlaintextKey        string                   `json:"plaintext_key,omitempty"`
	RouterKeys          []AdminRouterKeyRecord   `json:"router_keys,omitempty"`
	MemoryDraft         *AdminMemoryDraftRecord  `json:"memory_draft,omitempty"`
	Backup              *AdminBackupRecord       `json:"backup,omitempty"`
	Backups             []AdminBackupRecord      `json:"backups,omitempty"`
	Progress            *ProgressEvent           `json:"progress,omitempty"`
	Events              []ProgressEvent          `json:"events,omitempty"`
	Revoked             *bool                    `json:"revoked,omitempty"`
	RevokeReason        string                   `json:"revoke_reason,omitempty"`
	Upgrade             *UpgradeReport           `json:"upgrade,omitempty"`
	AuditSeq            *int64                   `json:"audit_seq,omitempty"`
}

// AdminSocketServer serves bounded scoped NDJSON RPC over /run/anvil-bench/api-bridge/admin.sock.
type AdminSocketServer struct {
	socketPath         string
	sockInfo           os.FileInfo
	ln                 net.Listener
	provisioner        *Provisioner
	backupFn           AdminBackupFunc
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

// StartAdminSocketServer validates socketPath with openat(O_NOFOLLOW) traversal,
// binds a 0660 (root:bench-api) Unix socket inside an atomic 0700 staging directory,
// and starts serving scoped NDJSON RPC commands.
func StartAdminSocketServer(cfg AdminSocketConfig) (*AdminSocketServer, error) {
	if cfg.Provisioner == nil {
		return nil, fmt.Errorf("%w: Provisioner is required", ErrInvalidConfig)
	}
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return nil, fmt.Errorf("%w: SocketPath is required", ErrSocketPath)
	}

	mode := cfg.SocketMode
	if mode == 0 {
		mode = DefaultAdminSocketMode
	}
	if mode&^os.FileMode(0o660) != 0 || mode&0o600 != 0o600 {
		return nil, fmt.Errorf("%w: unsafe admin socket mode %04o (must be owner rw, no world/exec bits)", ErrSocketPath, mode)
	}

	absPath, err := resolveAndVerifyProvisionSocketPath(sockPath)
	if err != nil {
		return nil, err
	}

	readTimeout := cfg.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultAdminReadTimeout
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultAdminWriteTimeout
	}
	maxReqBytes := cfg.MaxRequestBytes
	if maxReqBytes <= 0 {
		maxReqBytes = defaultMaxAdminRequestBytes
	}
	maxConns := cfg.MaxConcurrentConns
	if maxConns <= 0 {
		maxConns = defaultMaxAdminConns
	}
	maxCmds := cfg.MaxCommandsPerConn
	if maxCmds <= 0 {
		maxCmds = defaultMaxAdminCommandsPerConn
	}

	logger := cfg.Logger
	if logger == nil {
		logger = cfg.Provisioner.logger
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	chownFn := cfg.ChownFunc
	if chownFn == nil {
		chownFn = os.Chown
	}
	groupLookupFn := cfg.GroupLookupFunc
	if groupLookupFn == nil {
		groupLookupFn = lookupUnixGroupID
	}

	targetGID := -1
	groupName := strings.TrimSpace(cfg.SocketGroup)
	if groupName == "" {
		groupName = DefaultAdminSocketGroup
	}
	shouldApplyGroup := cfg.RequireGroupChown || os.Geteuid() == 0 || cfg.ChownFunc != nil
	if shouldApplyGroup {
		gid, gErr := groupLookupFn(groupName)
		if gErr != nil {
			return nil, fmt.Errorf("%w: lookup admin socket group %q: %v", ErrSocketPath, groupName, gErr)
		}
		targetGID = gid
	}

	ln, sockInfo, err := bindProvisionUnixSocket(absPath, mode, targetGID, chownFn)
	if err != nil {
		return nil, err
	}

	busySlots := maxConns
	if busySlots < 16 {
		busySlots = 16
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &AdminSocketServer{
		socketPath:         absPath,
		sockInfo:           sockInfo,
		ln:                 ln,
		provisioner:        cfg.Provisioner,
		backupFn:           cfg.BackupFunc,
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

// SocketPath returns the canonical bound path of admin.sock.
func (s *AdminSocketServer) SocketPath() string {
	if s == nil {
		return ""
	}
	return s.socketPath
}

// Close gracefully stops accepting connections, closes active sockets, waits for handlers,
// and unlinks admin.sock only if it still references this server's inode.
func (s *AdminSocketServer) Close() error {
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

		if err := removeOwnedProvisionSocket(s.socketPath, s.sockInfo); err != nil {
			errs = append(errs, err)
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

func (s *AdminSocketServer) acceptLoop() {
	defer s.wg.Done()
	var backoff time.Duration
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			backoff = nextSocketAcceptBackoff(backoff)
			s.logger.Warn("admin.sock accept error; retrying", "error", err, "backoff", backoff)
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

func (s *AdminSocketServer) rejectBusyConn(conn net.Conn) {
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
		if timeout <= 0 || timeout > socketBusyWriteTimeout {
			timeout = socketBusyWriteTimeout
		}
		writeAdminErrorAndDrain(c, timeout, AdminResponse{
			OK:      false,
			Error:   "server_busy",
			Message: "too many concurrent admin.sock connections",
		})
	}(conn)
}

func (s *AdminSocketServer) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *AdminSocketServer) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.activeConns[c] = struct{}{}
	return true
}

func (s *AdminSocketServer) untrackConn(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.activeConns, c)
}

func (s *AdminSocketServer) handleConn(conn net.Conn) {
	br := bufio.NewReaderSize(conn, s.maxRequestBytes+2)

	for cmdCount := 0; cmdCount < s.maxCommandsPerConn; cmdCount++ {
		if err := conn.SetReadDeadline(time.Now().Add(s.readTimeout)); err != nil {
			return
		}

		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			writeAdminErrorAndDrain(conn, s.writeTimeout, AdminResponse{
				OK:      false,
				Error:   "request_too_large",
				Message: fmt.Sprintf("admin request exceeds %d bytes", s.maxRequestBytes),
			})
			return
		}

		eof := errors.Is(err, io.EOF)
		if err != nil && !eof {
			return
		}

		raw := bytes.TrimSuffix(line, []byte{'\n'})
		raw = bytes.TrimSuffix(raw, []byte{'\r'})

		if len(raw) > s.maxRequestBytes {
			writeAdminErrorAndDrain(conn, s.writeTimeout, AdminResponse{
				OK:      false,
				Error:   "request_too_large",
				Message: fmt.Sprintf("admin request exceeds %d bytes", s.maxRequestBytes),
			})
			return
		}

		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			if eof {
				return
			}
			writeAdminErrorAndDrain(conn, s.writeTimeout, AdminResponse{
				OK:      false,
				Error:   "invalid_request",
				Message: "empty admin command",
			})
			return
		}

		req, parseErr := parseAdminRequest(trimmed)
		if parseErr != nil {
			writeAdminErrorAndDrain(conn, s.writeTimeout, AdminResponse{
				OK:      false,
				Error:   "invalid_request",
				Message: parseErr.Error(),
			})
			return
		}

		if req.Action == "subscribe_events" {
			s.handleSubscribeEventsStream(conn, req)
			return
		}

		cmdCtx, cancel := context.WithTimeout(s.ctx, s.readTimeout+s.writeTimeout)
		resp := s.dispatch(cmdCtx, req)
		cancel()

		if err := conn.SetWriteDeadline(time.Now().Add(s.writeTimeout)); err != nil {
			return
		}
		if err := writeAdminResponse(conn, resp); err != nil {
			return
		}
		if eof {
			return
		}
	}
}

func parseAdminRequest(data []byte) (AdminRequest, error) {
	if !utf8.Valid(data) {
		return AdminRequest{}, errors.New("request must be valid UTF-8")
	}
	var req AdminRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return AdminRequest{}, fmt.Errorf("malformed JSON command: %v", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return AdminRequest{}, errors.New("unexpected trailing JSON data")
	}

	req.Action = strings.TrimSpace(req.Action)
	req.Actor = strings.TrimSpace(req.Actor)
	req.PrincipalID = strings.TrimSpace(req.PrincipalID)
	req.SandboxID = strings.TrimSpace(req.SandboxID)
	req.CollaboratorID = strings.TrimSpace(req.CollaboratorID)
	req.InviteID = strings.TrimSpace(req.InviteID)
	req.ApprovalID = strings.TrimSpace(req.ApprovalID)
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	req.Role = strings.TrimSpace(req.Role)
	req.Service = strings.TrimSpace(req.Service)
	req.Label = strings.TrimSpace(req.Label)
	req.Decision = strings.TrimSpace(req.Decision)
	req.Reason = strings.TrimSpace(req.Reason)
	req.LastEventID = strings.TrimSpace(req.LastEventID)

	if req.Action == "" {
		return AdminRequest{}, errors.New("action is required")
	}
	if len(req.Action) > maxSocketActionLen {
		return AdminRequest{}, fmt.Errorf("action exceeds %d bytes", maxSocketActionLen)
	}
	for i := 0; i < len(req.Action); i++ {
		if req.Action[i] < 0x20 || req.Action[i] == 0x7f {
			return AdminRequest{}, errors.New("action must not contain control characters")
		}
	}
	return req, nil
}

func (s *AdminSocketServer) handleSubscribeEventsStream(conn net.Conn, req AdminRequest) {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		writeAdminErrorAndDrain(conn, s.writeTimeout, AdminResponse{
			OK:      false,
			Action:  "subscribe_events",
			Error:   "invalid_request",
			Message: "valid principal_id is required for subscribe_events",
		})
		return
	}

	streamCtx, cancel := context.WithCancel(s.ctx)
	defer cancel()

	// Clear read deadline and watch for client disconnect so subscriptions end promptly.
	_ = conn.SetReadDeadline(time.Time{})
	go func() {
		buf := make([]byte, 1)
		for {
			_, err := conn.Read(buf)
			if err != nil {
				cancel()
				return
			}
		}
	}()

	ch, unsub := s.provisioner.SubscribeProgress(streamCtx, req.PrincipalID, req.LastEventID)
	defer unsub()

	for {
		select {
		case <-streamCtx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			evCopy := ev
			_ = conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
			if err := writeAdminResponse(conn, AdminResponse{
				OK:       true,
				Action:   "subscribe_events",
				Progress: &evCopy,
			}); err != nil {
				return
			}
		}
	}
}

func (s *AdminSocketServer) dispatch(ctx context.Context, req AdminRequest) AdminResponse {
	switch req.Action {
	case "status":
		return s.handleStatus(ctx)
	case "ensure_bench":
		return s.handleEnsureBench(ctx, req)
	case "list_benches":
		return s.handleListBenches(ctx, req)
	case "get_bench":
		return s.handleGetBench(ctx, req)
	case "get_progress":
		return s.handleGetProgress(req)
	case "join_bench":
		return s.joinBench(ctx, req)
	case "create_invite":
		return s.handleCreateInvite(ctx, req)
	case "list_invites":
		return s.handleListInvites(ctx, req)
	case "revoke_invite":
		return s.handleRevokeInvite(ctx, req)
	case "add_collaborator":
		return s.handleAddCollaborator(ctx, req)
	case "revoke_collaborator":
		return s.handleRevokeCollaborator(ctx, req)
	case "revoke_grant":
		return s.handleRevokeGrant(ctx, req)
	case "set_grant":
		return s.handleSetGrant(ctx, req)
	case "upgrade_bench":
		return s.handleUpgradeBench(ctx, req)
	case "restart_bench":
		return s.handleRestartBench(ctx, req)
	case "start_bench":
		return s.handleStartBench(ctx, req)
	case "stop_bench":
		return s.handleStopBench(ctx, req)
	case "backup_now":
		return s.handleBackupNow(ctx, req)
	case "list_backups":
		return s.handleListBackups(ctx, req)
	case "list_users":
		return s.handleListUsers(ctx)
	case "get_user":
		return s.handleGetUser(ctx, req)
	case "upsert_user":
		return s.handleUpsertUser(ctx, req)
	case "update_user":
		return s.handleUpdateUser(ctx, req)
	case "delete_user":
		return s.handleDeleteUser(ctx, req)
	case "list_approvals":
		return s.handleListApprovals(ctx)
	case "decide_approval":
		return s.handleDecideApproval(ctx, req)
	case "list_router_keys":
		return s.handleListRouterKeys(ctx, req)
	case "create_router_key":
		return s.handleCreateRouterKey(ctx, req)
	case "update_router_key":
		return s.handleUpdateRouterKey(ctx, req)
	case "revoke_router_key":
		return s.handleRevokeRouterKey(ctx, req)
	case "get_memory_draft":
		return s.handleGetMemoryDraft(ctx, req)
	case "upsert_memory_draft":
		return s.handleUpsertMemoryDraft(ctx, req)
	case "check_revocation":
		return s.handleCheckRevocation(ctx, req)
	case "append_audit":
		return s.handleAppendAudit(ctx, req)
	default:
		return AdminResponse{
			OK:      false,
			Action:  req.Action,
			Error:   "unknown_action",
			Message: fmt.Sprintf("unsupported admin action %q", req.Action),
		}
	}
}

func (s *AdminSocketServer) actorOrDefault(actor string) string {
	if actor != "" {
		return actor
	}
	return "admin-socket"
}

func (s *AdminSocketServer) handleStatus(ctx context.Context) AdminResponse {
	p := s.provisioner
	p.stateMu.Lock()
	p.inFlightMu.Lock()
	activeGuests, err := p.countActiveGuestsLockedHoldingInFlight(ctx, "")
	p.inFlightMu.Unlock()
	p.stateMu.Unlock()
	if err != nil {
		return AdminResponse{OK: false, Action: "status", Error: "internal_error", Message: err.Error()}
	}

	freeBytes, _ := p.cfg.HostFreeBytes(p.cfg.DataRoot)
	baseImg, baseDigest, _ := p.desiredImageConfig()
	opID, _ := p.resolveTrackASandboxID()

	return AdminResponse{
		OK:     true,
		Action: "status",
		Status: &AdminStatusData{
			Healthy:           true,
			ActiveGuests:      activeGuests,
			MaxSandboxes:      p.cfg.MaxSandboxes,
			DataFreeBytes:     freeBytes,
			DataMinFreeBytes:  p.cfg.MinHostFreeBytes,
			BaseImage:         baseImg,
			BaseImageDigest:   baseDigest,
			DefaultModel:      p.cfg.DefaultModel,
			OperatorSandboxID: opID,
		},
	}
}

func (s *AdminSocketServer) handleEnsureBench(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "ensure_bench", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	if req.Async {
		resp, err := s.provisioner.QueueEnsure(ctx, req.PrincipalID)
		if err != nil && resp.Status == "" {
			return AdminResponse{OK: false, Action: "ensure_bench", Error: "internal_error", Message: err.Error()}
		}
		ok := resp.Status == "ready" || resp.Status == "provisioning"
		errCode := ""
		if !ok {
			errCode = resp.Status
		}
		return AdminResponse{
			OK:        ok,
			Action:    "ensure_bench",
			Error:     errCode,
			Message:   resp.Message,
			Provision: &resp,
		}
	}

	outcome, err := s.provisioner.EnsureNow(ctx, req.PrincipalID)
	if err != nil {
		return mapProvisionerError("ensure_bench", err)
	}
	rec, bErr := s.buildBenchRecordByOwner(ctx, req.PrincipalID)
	if bErr != nil {
		return AdminResponse{OK: true, Action: "ensure_bench", Ensure: &outcome}
	}
	return AdminResponse{
		OK:     true,
		Action: "ensure_bench",
		Ensure: &outcome,
		Bench:  &rec,
	}
}

func (s *AdminSocketServer) handleListBenches(ctx context.Context, req AdminRequest) AdminResponse {
	if req.PrincipalID != "" && !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "list_benches", Error: "invalid_request", Message: "invalid principal_id"}
	}
	benches, err := s.provisioner.listBenches(ctx)
	if err != nil {
		return AdminResponse{OK: false, Action: "list_benches", Error: "internal_error", Message: err.Error()}
	}

	routeByOwner := s.readRouteByOwner(ctx)

	out := make([]AdminBenchRecord, 0, len(benches))
	for _, b := range benches {
		rec := s.enrichBenchRecord(ctx, b, routeByOwner)
		if req.PrincipalID != "" {
			if b.OwnerPrincipal == req.PrincipalID {
				rec.Relationship = "owner"
				out = append(out, rec)
				continue
			}
			isCollab := false
			for _, c := range rec.Collaborators {
				if c == req.PrincipalID {
					isCollab = true
					break
				}
			}
			if !isCollab {
				continue
			}
			rec.Relationship = "collaborator"
		}
		out = append(out, rec)
	}
	grants, err := s.channelInvites(ctx, req.PrincipalID)
	if err != nil {
		return AdminResponse{Action: req.Action, Error: "internal_error"}
	}
	return AdminResponse{OK: true, Action: "list_benches", Benches: out, ChannelInvites: grants}
}

func (s *AdminSocketServer) handleGetBench(ctx context.Context, req AdminRequest) AdminResponse {
	if req.SandboxID == "" && req.PrincipalID == "" {
		return AdminResponse{OK: false, Action: "get_bench", Error: "invalid_request", Message: "sandbox_id or principal_id is required"}
	}
	if req.PrincipalID != "" && !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "get_bench", Error: "invalid_request", Message: "invalid principal_id"}
	}
	if req.SandboxID != "" && !db.IsValidSandboxID(req.SandboxID) {
		return AdminResponse{OK: false, Action: "get_bench", Error: "invalid_request", Message: "invalid sandbox_id"}
	}

	var (
		rec AdminBenchRecord
		err error
	)
	if req.SandboxID != "" {
		rec, err = s.buildBenchRecordBySandboxID(ctx, req.SandboxID)
	} else {
		rec, err = s.buildBenchRecordByOwner(ctx, req.PrincipalID)
	}
	if err != nil {
		return mapProvisionerError("get_bench", err)
	}
	resp := AdminResponse{OK: true, Action: "get_bench", Bench: &rec}
	if req.ChannelID != "" {
		resp.ChannelParticipants, err = s.channelParticipants(ctx, rec.SandboxID, req.ChannelID)
		if err != nil {
			return AdminResponse{Action: req.Action, Error: "internal_error"}
		}
	}
	if req.ChannelID != "" && req.Actor != "" && req.Actor != rec.OwnerPrincipal {
		grants, err := s.channelInvites(ctx, req.Actor)
		if err != nil {
			return AdminResponse{Action: req.Action, Error: "internal_error"}
		}
		for _, grant := range grants {
			if !grant.Outgoing && grant.SandboxID == rec.SandboxID && grant.ChannelID == req.ChannelID {
				resp.ChannelInvites = []AdminInviteRecord{grant}
				break
			}
		}
	}
	return resp
}

func (s *AdminSocketServer) handleGetProgress(req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "get_progress", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	events := s.provisioner.ProgressSince(req.PrincipalID, req.LastEventID)
	resp := AdminResponse{
		OK:     true,
		Action: "get_progress",
		Events: events,
	}
	if latest, ok := s.provisioner.LatestProgress(req.PrincipalID); ok {
		resp.Progress = &latest
	}
	return resp
}

func (s *AdminSocketServer) handleCreateInvite(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidSandboxID(req.SandboxID) {
		return AdminResponse{OK: false, Action: "create_invite", Error: "invalid_request", Message: "valid sandbox_id is required"}
	}
	if req.Actor != "" && !db.IsValidPrincipalID(req.Actor) {
		return AdminResponse{OK: false, Action: "create_invite", Error: "invalid_request", Message: "invalid actor principal"}
	}
	if len(req.Label) > 128 || strings.ContainsAny(req.Label, "\x00\r\n") {
		return AdminResponse{OK: false, Action: "create_invite", Error: "invalid_request", Message: "invalid invite label"}
	}

	bench, err := s.provisioner.cfg.Store.GetBench(ctx, req.SandboxID)
	if err != nil {
		return mapProvisionerError("create_invite", err)
	}
	if bench.Track == TrackOperator && (req.ChannelID == "" || req.Username == "" || req.Actor != bench.OwnerPrincipal) {
		return AdminResponse{OK: false, Action: "create_invite", Error: "forbidden", Message: "operator benches only allow named channel invitations"}
	}
	if req.Actor != "" && req.Actor != bench.OwnerPrincipal {
		return AdminResponse{OK: false, Action: "create_invite", Error: "forbidden", Message: "only the bench owner may create invites"}
	}
	if bench.Phase == PhaseRevoked {
		return AdminResponse{OK: false, Action: "create_invite", Error: "conflict", Message: "cannot create invite for a revoked bench"}
	}

	ttl := req.TTLSeconds
	if req.ChannelID != "" || req.Username != "" {
		return s.inviteChannel(ctx, req, ttl)
	}
	if req.ChannelAccess != "" || req.ChannelExpiry != "" {
		return AdminResponse{Action: "create_invite", Error: "invalid_request", Message: "Channel required"}
	}
	if ttl == 0 {
		ttl = defaultInviteTTLSeconds
	}
	if ttl < 60 || ttl > maxInviteTTLSeconds {
		return AdminResponse{OK: false, Action: "create_invite", Error: "invalid_request", Message: fmt.Sprintf("ttl_seconds must be between 60 and %d", maxInviteTTLSeconds)}
	}
	maxUses := req.MaxUses
	if maxUses <= 0 {
		maxUses = defaultInviteMaxUses
	}
	if maxUses > maxInviteMaxUses {
		return AdminResponse{OK: false, Action: "create_invite", Error: "invalid_request", Message: fmt.Sprintf("max_uses must be between 1 and %d", maxInviteMaxUses)}
	}

	inviteID, err := randomHexID("inv-", 12)
	if err != nil {
		return AdminResponse{OK: false, Action: "create_invite", Error: "internal_error", Message: err.Error()}
	}
	var tokenBuf [24]byte
	if _, err := rand.Read(tokenBuf[:]); err != nil {
		return AdminResponse{OK: false, Action: "create_invite", Error: "internal_error", Message: err.Error()}
	}
	rawToken := base64.RawURLEncoding.EncodeToString(tokenBuf[:])
	sum := sha256.Sum256([]byte(rawToken))
	tokenSHA := hex.EncodeToString(sum[:])

	now := s.provisioner.now().UTC()
	exp := now.Add(time.Duration(ttl) * time.Second)

	if _, err := s.provisioner.cfg.Store.DB().ExecContext(ctx, `
		INSERT INTO invites (invite_id, sandbox_id, token_sha256, label, created_at, expires_at, max_uses, uses)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0)
	`, inviteID, bench.SandboxID, tokenSHA, req.Label, now.Format(canonicalSQLiteTimeFmt), exp.Format(canonicalSQLiteTimeFmt), maxUses); err != nil {
		return AdminResponse{OK: false, Action: "create_invite", Error: "internal_error", Message: err.Error()}
	}

	s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "create_invite", bench.SandboxID, "ok", map[string]any{
		"invite_id": inviteID,
		"max_uses":  maxUses,
		"ttl_sec":   ttl,
	})

	rec := AdminInviteRecord{
		InviteID:  inviteID,
		SandboxID: bench.SandboxID,
		JoinPath:  "/_anvil/join/" + bench.SandboxID + "/" + rawToken,
		Label:     req.Label,
		CreatedAt: now,
		ExpiresAt: exp,
		MaxUses:   maxUses,
		Uses:      0,
	}
	return AdminResponse{OK: true, Action: "create_invite", Invite: &rec}
}

func (s *AdminSocketServer) handleListInvites(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidSandboxID(req.SandboxID) {
		return AdminResponse{OK: false, Action: "list_invites", Error: "invalid_request", Message: "valid sandbox_id is required"}
	}
	invites, err := s.listInvitesForSandbox(ctx, req.SandboxID)
	if err != nil {
		return AdminResponse{OK: false, Action: "list_invites", Error: "internal_error", Message: err.Error()}
	}
	return AdminResponse{OK: true, Action: "list_invites", Invites: invites}
}

func (s *AdminSocketServer) handleRevokeInvite(ctx context.Context, req AdminRequest) AdminResponse {
	if req.InviteID == "" || len(req.InviteID) > 128 {
		return AdminResponse{OK: false, Action: "revoke_invite", Error: "invalid_request", Message: "valid invite_id is required"}
	}
	if strings.HasPrefix(req.InviteID, "channel-") {
		return s.revokeChannelInvite(ctx, req)
	}
	var sandboxID, ownerPrincipal string
	err := s.provisioner.cfg.Store.DB().QueryRowContext(ctx, `
		SELECT i.sandbox_id, b.owner_principal
		FROM invites i
		JOIN benches b ON b.sandbox_id = i.sandbox_id
		WHERE i.invite_id = ?
	`, req.InviteID).Scan(&sandboxID, &ownerPrincipal)
	if errors.Is(err, sql.ErrNoRows) {
		return AdminResponse{OK: false, Action: "revoke_invite", Error: "not_found", Message: "invite not found"}
	}
	if err != nil {
		return AdminResponse{OK: false, Action: "revoke_invite", Error: "internal_error", Message: err.Error()}
	}
	if req.Actor != "" && req.Actor != ownerPrincipal {
		return AdminResponse{OK: false, Action: "revoke_invite", Error: "forbidden", Message: "only the bench owner may revoke this invite"}
	}
	if req.SandboxID != "" && req.SandboxID != sandboxID {
		return AdminResponse{OK: false, Action: "revoke_invite", Error: "forbidden", Message: "invite does not belong to sandbox"}
	}

	nowStr := s.provisioner.now().UTC().Format(canonicalSQLiteTimeFmt)
	if _, err := s.provisioner.cfg.Store.DB().ExecContext(ctx, `
		UPDATE invites SET revoked_at = COALESCE(revoked_at, ?) WHERE invite_id = ?
	`, nowStr, req.InviteID); err != nil {
		return AdminResponse{OK: false, Action: "revoke_invite", Error: "internal_error", Message: err.Error()}
	}
	s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "revoke_invite", sandboxID, "ok", map[string]any{
		"invite_id": req.InviteID,
	})
	return AdminResponse{OK: true, Action: "revoke_invite"}
}

func (s *AdminSocketServer) handleAddCollaborator(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidSandboxID(req.SandboxID) || !db.IsValidPrincipalID(req.CollaboratorID) {
		return AdminResponse{OK: false, Action: "add_collaborator", Error: "invalid_request", Message: "valid sandbox_id and collaborator_id are required"}
	}
	bench, err := s.provisioner.cfg.Store.GetBench(ctx, req.SandboxID)
	if err != nil {
		return mapProvisionerError("add_collaborator", err)
	}
	if bench.Track == TrackOperator {
		return AdminResponse{OK: false, Action: "add_collaborator", Error: "forbidden", Message: "collaborators are forbidden on Track A admin_only benches"}
	}
	if req.Actor != "" && req.Actor != bench.OwnerPrincipal {
		return AdminResponse{OK: false, Action: "add_collaborator", Error: "forbidden", Message: "only the bench owner may add collaborators"}
	}
	if req.CollaboratorID == bench.OwnerPrincipal {
		return AdminResponse{OK: false, Action: "add_collaborator", Error: "invalid_request", Message: "owner cannot be added as collaborator"}
	}

	// Ensure collaborator principal exists in SQLite (or fail closed if unknown).
	if _, err := s.provisioner.cfg.Store.GetPrincipal(ctx, req.CollaboratorID); err != nil {
		return mapProvisionerError("add_collaborator", err)
	}

	role := req.Role
	if role == "" {
		role = "collaborator"
	}
	nowStr := s.provisioner.now().UTC().Format(canonicalSQLiteTimeFmt)
	if _, err := s.provisioner.cfg.Store.DB().ExecContext(ctx, `
		INSERT INTO bench_collaborators (sandbox_id, principal_id, role, redeemed_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(sandbox_id, principal_id) DO UPDATE SET role = excluded.role
	`, bench.SandboxID, req.CollaboratorID, role, nowStr); err != nil {
		return AdminResponse{OK: false, Action: "add_collaborator", Error: "internal_error", Message: err.Error()}
	}

	if err := s.syncRouteCollaborators(ctx, bench.SandboxID); err != nil {
		return AdminResponse{OK: false, Action: "add_collaborator", Error: "internal_error", Message: err.Error()}
	}
	s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "add_collaborator", bench.SandboxID, "ok", map[string]any{
		"collaborator_id": req.CollaboratorID,
	})
	return AdminResponse{OK: true, Action: "add_collaborator"}
}

func (s *AdminSocketServer) handleRevokeCollaborator(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidSandboxID(req.SandboxID) || !db.IsValidPrincipalID(req.CollaboratorID) {
		return AdminResponse{OK: false, Action: "revoke_collaborator", Error: "invalid_request", Message: "valid sandbox_id and collaborator_id are required"}
	}
	bench, err := s.provisioner.cfg.Store.GetBench(ctx, req.SandboxID)
	if err != nil {
		return mapProvisionerError("revoke_collaborator", err)
	}
	if req.Actor != "" && req.Actor != bench.OwnerPrincipal && req.Actor != req.CollaboratorID {
		return AdminResponse{OK: false, Action: "revoke_collaborator", Error: "forbidden", Message: "not authorized to revoke collaborator"}
	}

	reason := req.Reason
	if reason == "" {
		reason = "collaborator access revoked"
	}

	// Cut collaborator's live sessions targeting this sandbox FIRST, then remove DB + route.
	if err := s.provisioner.sendControlRevoke(ctx, req.CollaboratorID, bench.SandboxID, reason); err != nil {
		return AdminResponse{OK: false, Action: "revoke_collaborator", Error: "internal_error", Message: err.Error()}
	}
	if _, err := s.provisioner.cfg.Store.DB().ExecContext(ctx, `
		DELETE FROM bench_collaborators WHERE sandbox_id = ? AND principal_id = ?
	`, bench.SandboxID, req.CollaboratorID); err != nil {
		return AdminResponse{OK: false, Action: "revoke_collaborator", Error: "internal_error", Message: err.Error()}
	}
	if err := s.syncRouteCollaborators(ctx, bench.SandboxID); err != nil {
		return AdminResponse{OK: false, Action: "revoke_collaborator", Error: "internal_error", Message: err.Error()}
	}
	s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "revoke_collaborator", bench.SandboxID, "ok", map[string]any{
		"collaborator_id": req.CollaboratorID,
		"reason":          reason,
	})
	return AdminResponse{OK: true, Action: "revoke_collaborator"}
}

func (s *AdminSocketServer) handleRevokeGrant(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "revoke_grant", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	if req.Service != "" && (len(req.Service) > 128 || strings.ContainsAny(req.Service, "\x00\r\n ")) {
		return AdminResponse{OK: false, Action: "revoke_grant", Error: "invalid_request", Message: "invalid grant service name"}
	}

	revokesBenchAccess := req.Service == "" || req.Service == "bench"
	if revokesBenchAccess && s.isProtectedPrincipal(ctx, req.PrincipalID) {
		return AdminResponse{OK: false, Action: "revoke_grant", Error: "forbidden", Message: "cannot revoke protected operator principal"}
	}

	if req.Service != "" {
		if _, err := s.provisioner.cfg.Store.DB().ExecContext(ctx, `
			DELETE FROM grants WHERE principal_id = ? AND service = ?
		`, req.PrincipalID, req.Service); err != nil {
			return AdminResponse{OK: false, Action: "revoke_grant", Error: "internal_error", Message: err.Error()}
		}
	} else {
		if _, err := s.provisioner.cfg.Store.DB().ExecContext(ctx, `
			DELETE FROM grants WHERE principal_id = ?
		`, req.PrincipalID); err != nil {
			return AdminResponse{OK: false, Action: "revoke_grant", Error: "internal_error", Message: err.Error()}
		}
	}

	reason := req.Reason
	if reason == "" {
		reason = "admin grant revoked"
	}

	// Only trigger full principal teardown (dual control.sock revokes, container/forward stop,
	// route removal, principals.disabled=1) when revoking all grants or revoking bench access
	// (or when zero bench grants remain after a bench-scoped deletion).
	if !revokesBenchAccess {
		s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "revoke_grant", "", "ok", map[string]any{
			"principal_id": req.PrincipalID,
			"service":      req.Service,
			"reason":       reason,
		})
		return AdminResponse{OK: true, Action: "revoke_grant"}
	}

	if err := s.provisioner.revokePrincipal(ctx, req.PrincipalID, reason); err != nil {
		return AdminResponse{OK: false, Action: "revoke_grant", Error: "internal_error", Message: err.Error()}
	}
	return AdminResponse{OK: true, Action: "revoke_grant"}
}

func (s *AdminSocketServer) handleSetGrant(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "set_grant", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	role := req.Role
	if role == "" {
		role = "member"
	}
	if role != "member" && role != "admin" {
		return AdminResponse{OK: false, Action: "set_grant", Error: "invalid_request", Message: "role must be \"member\" or \"admin\""}
	}
	service := req.Service
	if service == "" {
		service = "bench"
	}
	if len(service) > 128 || strings.ContainsAny(service, "\x00\r\n ") {
		return AdminResponse{OK: false, Action: "set_grant", Error: "invalid_request", Message: "invalid grant service name"}
	}

	// Ensure principal exists before granting.
	if _, err := s.provisioner.cfg.Store.GetPrincipal(ctx, req.PrincipalID); err != nil {
		if !errors.Is(err, db.ErrNotFound) {
			return AdminResponse{OK: false, Action: "set_grant", Error: "internal_error", Message: err.Error()}
		}
		if req.Username == "" {
			return AdminResponse{OK: false, Action: "set_grant", Error: "invalid_request", Message: "username is required when creating a new principal"}
		}
		if _, err := s.provisioner.cfg.Store.EnsurePrincipal(ctx, req.PrincipalID, req.Username); err != nil {
			return mapProvisionerError("set_grant", err)
		}
	}

	if s.isProtectedPrincipal(ctx, req.PrincipalID) && role != "admin" {
		return AdminResponse{OK: false, Action: "set_grant", Error: "forbidden", Message: "cannot demote protected operator principal"}
	}

	nowStr := s.provisioner.now().UTC().Format(canonicalSQLiteTimeFmt)
	if _, err := s.provisioner.cfg.Store.DB().ExecContext(ctx, `
		INSERT INTO grants (principal_id, service, role, granted_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(principal_id, service) DO UPDATE SET role = excluded.role, granted_at = excluded.granted_at
	`, req.PrincipalID, service, role, nowStr); err != nil {
		return AdminResponse{OK: false, Action: "set_grant", Error: "internal_error", Message: err.Error()}
	}
	if _, err := s.provisioner.cfg.Store.DB().ExecContext(ctx, `
		UPDATE principals SET role = ?, disabled = 0 WHERE principal_id = ?
	`, role, req.PrincipalID); err != nil {
		return AdminResponse{OK: false, Action: "set_grant", Error: "internal_error", Message: err.Error()}
	}
	s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "set_grant", "", "ok", map[string]any{
		"principal_id": req.PrincipalID,
		"service":      service,
		"role":         role,
	})
	return AdminResponse{OK: true, Action: "set_grant"}
}

func (s *AdminSocketServer) handleUpgradeBench(ctx context.Context, req AdminRequest) AdminResponse {
	if s.provisioner.cfg.GuestUnits {
		return AdminResponse{Action: "upgrade_bench", Error: "forbidden", Message: "unit images are maintained by the host"}
	}
	if !db.IsValidSandboxID(req.SandboxID) {
		return AdminResponse{OK: false, Action: "upgrade_bench", Error: "invalid_request", Message: "valid sandbox_id is required"}
	}
	bench, err := s.provisioner.cfg.Store.GetBench(ctx, req.SandboxID)
	if err != nil {
		return mapProvisionerError("upgrade_bench", err)
	}
	if bench.Track != TrackGuest {
		return AdminResponse{OK: false, Action: "upgrade_bench", Error: "forbidden", Message: "cannot container-upgrade Track A operator bench"}
	}
	grant, err := s.provisioner.lookupActiveGrant(ctx, bench.OwnerPrincipal)
	if err != nil {
		return mapProvisionerError("upgrade_bench", err)
	}
	var report UpgradeReport
	if err := s.provisioner.upgradeGuestBench(ctx, grant, bench.SandboxID, &report); err != nil {
		return mapProvisionerError("upgrade_bench", err)
	}
	return AdminResponse{OK: true, Action: "upgrade_bench", Upgrade: &report}
}

func (s *AdminSocketServer) handleRestartBench(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidSandboxID(req.SandboxID) {
		return AdminResponse{OK: false, Action: "restart_bench", Error: "invalid_request", Message: "valid sandbox_id is required"}
	}
	bench, err := s.provisioner.cfg.Store.GetBench(ctx, req.SandboxID)
	if err != nil {
		return mapProvisionerError("restart_bench", err)
	}
	if bench.Track != TrackGuest {
		return AdminResponse{OK: false, Action: "restart_bench", Error: "forbidden", Message: "cannot container-restart Track A host-native operator bench"}
	}
	unlock := s.provisioner.lockPrincipal(bench.OwnerPrincipal)
	defer unlock()

	if _, err := s.provisioner.lookupActiveGrant(ctx, bench.OwnerPrincipal); err != nil {
		return mapProvisionerError("restart_bench", err)
	}
	if err := ValidateRuntimeCredential(s.provisioner.cred); err != nil {
		return AdminResponse{OK: false, Action: "restart_bench", Error: "internal_error", Message: err.Error()}
	}
	if err := s.provisioner.stopForwardUnit(ctx, bench.SandboxID); err != nil {
		return AdminResponse{OK: false, Action: "restart_bench", Error: "internal_error", Message: err.Error()}
	}
	if err := s.provisioner.cfg.Sandbox.Stop(ctx, bench.SandboxID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		s.provisioner.markBenchPhaseBestEffort(ctx, bench.SandboxID, PhaseError)
		return AdminResponse{OK: false, Action: "restart_bench", Error: "internal_error", Message: err.Error()}
	}
	if err := s.provisioner.cfg.Sandbox.Start(ctx, bench.SandboxID); err != nil {
		s.provisioner.markBenchPhaseBestEffort(ctx, bench.SandboxID, PhaseError)
		return AdminResponse{OK: false, Action: "restart_bench", Error: "internal_error", Message: err.Error()}
	}
	if err := s.provisioner.ensureForwardUnit(ctx, bench.SandboxID, bench.WorkspaceName, bench.Port); err != nil {
		s.provisioner.markBenchPhaseBestEffort(ctx, bench.SandboxID, PhaseError)
		return AdminResponse{OK: false, Action: "restart_bench", Error: "internal_error", Message: err.Error()}
	}
	bench.Phase = PhaseRunning
	bench.UpdatedAt = s.provisioner.now()
	if err := s.provisioner.updateBench(ctx, bench); err != nil {
		return AdminResponse{OK: false, Action: "restart_bench", Error: "internal_error", Message: err.Error()}
	}
	s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "restart_bench", bench.SandboxID, "ok", map[string]any{
		"principal_id": bench.OwnerPrincipal,
	})
	rec, _ := s.buildBenchRecordBySandboxID(ctx, bench.SandboxID)
	return AdminResponse{OK: true, Action: "restart_bench", Bench: &rec}
}

func (s *AdminSocketServer) handleStartBench(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidSandboxID(req.SandboxID) {
		return AdminResponse{OK: false, Action: "start_bench", Error: "invalid_request", Message: "valid sandbox_id is required"}
	}
	bench, err := s.provisioner.cfg.Store.GetBench(ctx, req.SandboxID)
	if err != nil {
		return mapProvisionerError("start_bench", err)
	}
	outcome, err := s.provisioner.EnsureNow(ctx, bench.OwnerPrincipal)
	if err != nil {
		return mapProvisionerError("start_bench", err)
	}
	rec, _ := s.buildBenchRecordBySandboxID(ctx, bench.SandboxID)
	return AdminResponse{OK: true, Action: "start_bench", Ensure: &outcome, Bench: &rec}
}

func (s *AdminSocketServer) handleStopBench(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidSandboxID(req.SandboxID) {
		return AdminResponse{OK: false, Action: "stop_bench", Error: "invalid_request", Message: "valid sandbox_id is required"}
	}
	bench, err := s.provisioner.cfg.Store.GetBench(ctx, req.SandboxID)
	if err != nil {
		return mapProvisionerError("stop_bench", err)
	}
	if bench.Track != TrackGuest {
		return AdminResponse{OK: false, Action: "stop_bench", Error: "forbidden", Message: "cannot stop Track A host-native operator bench"}
	}
	reason := req.Reason
	if reason == "" {
		reason = "admin stopped sandbox"
	}
	unlock := s.provisioner.lockPrincipal(bench.OwnerPrincipal)
	defer unlock()

	if err := s.provisioner.sendControlRevoke(ctx, "", bench.SandboxID, reason); err != nil {
		return AdminResponse{OK: false, Action: "stop_bench", Error: "internal_error", Message: err.Error()}
	}
	if err := s.provisioner.stopForwardUnit(ctx, bench.SandboxID); err != nil {
		s.provisioner.markBenchPhaseBestEffort(ctx, bench.SandboxID, PhaseError)
		return AdminResponse{OK: false, Action: "stop_bench", Error: "internal_error", Message: err.Error()}
	}
	if err := s.provisioner.cfg.Sandbox.Stop(ctx, bench.SandboxID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		s.provisioner.markBenchPhaseBestEffort(ctx, bench.SandboxID, PhaseError)
		return AdminResponse{OK: false, Action: "stop_bench", Error: "internal_error", Message: err.Error()}
	}
	if _, err := s.provisioner.removeRouteByOwner(ctx, bench.OwnerPrincipal); err != nil {
		s.provisioner.markBenchPhaseBestEffort(ctx, bench.SandboxID, PhaseError)
		return AdminResponse{OK: false, Action: "stop_bench", Error: "internal_error", Message: err.Error()}
	}
	if err := s.provisioner.reloadProxy(ctx); err != nil {
		s.provisioner.markBenchPhaseBestEffort(ctx, bench.SandboxID, PhaseError)
		return AdminResponse{OK: false, Action: "stop_bench", Error: "internal_error", Message: err.Error()}
	}
	bench.Phase = PhaseRevoked
	bench.UpdatedAt = s.provisioner.now()
	if err := s.provisioner.updateBench(ctx, bench); err != nil {
		s.provisioner.markBenchPhaseBestEffort(ctx, bench.SandboxID, PhaseError)
		return AdminResponse{OK: false, Action: "stop_bench", Error: "internal_error", Message: err.Error()}
	}
	s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "stop_bench", bench.SandboxID, "ok", map[string]any{
		"principal_id":     bench.OwnerPrincipal,
		"volume_preserved": true,
	})
	rec, _ := s.buildBenchRecordBySandboxID(ctx, bench.SandboxID)
	return AdminResponse{OK: true, Action: "stop_bench", Bench: &rec}
}

func (s *AdminSocketServer) handleBackupNow(ctx context.Context, req AdminRequest) AdminResponse {
	if req.SandboxID != "" && !db.IsValidSandboxID(req.SandboxID) {
		return AdminResponse{OK: false, Action: "backup_now", Error: "invalid_request", Message: "invalid sandbox_id"}
	}
	if s.backupFn == nil {
		return AdminResponse{OK: false, Action: "backup_now", Error: "not_configured", Message: "on-demand backup runner is not configured"}
	}
	rec, err := s.backupFn(ctx, req.SandboxID)
	if err != nil {
		s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "backup_now", req.SandboxID, "error", map[string]any{
			"error": err.Error(),
		})
		return AdminResponse{OK: false, Action: "backup_now", Error: "internal_error", Message: err.Error()}
	}
	s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "backup_now", rec.SandboxID, "ok", map[string]any{
		"snapshot_id": rec.SnapshotID,
		"method":      rec.Method,
		"status":      rec.Status,
	})
	return AdminResponse{OK: true, Action: "backup_now", Backup: &rec}
}

func (s *AdminSocketServer) handleListBackups(ctx context.Context, req AdminRequest) AdminResponse {
	if req.SandboxID != "" && !db.IsValidSandboxID(req.SandboxID) {
		return AdminResponse{OK: false, Action: "list_backups", Error: "invalid_request", Message: "invalid sandbox_id"}
	}
	var (
		rows *sql.Rows
		err  error
	)
	if req.SandboxID != "" {
		rows, err = s.provisioner.cfg.Store.DB().QueryContext(ctx, `
			SELECT snapshot_id, sandbox_id, method, created_at, verified_at, size_bytes, checksum, status
			FROM backup_snapshots
			WHERE sandbox_id = ?
			ORDER BY created_at DESC, snapshot_id DESC
		`, req.SandboxID)
	} else {
		rows, err = s.provisioner.cfg.Store.DB().QueryContext(ctx, `
			SELECT snapshot_id, sandbox_id, method, created_at, verified_at, size_bytes, checksum, status
			FROM backup_snapshots
			ORDER BY created_at DESC, snapshot_id DESC
			LIMIT 64
		`)
	}
	if err != nil {
		return AdminResponse{OK: false, Action: "list_backups", Error: "internal_error", Message: err.Error()}
	}
	defer func() { _ = rows.Close() }()

	out := make([]AdminBackupRecord, 0)
	for rows.Next() {
		var (
			r          AdminBackupRecord
			createdStr string
			verStr     sql.NullString
		)
		if err := rows.Scan(&r.SnapshotID, &r.SandboxID, &r.Method, &createdStr, &verStr, &r.SizeBytes, &r.Checksum, &r.Status); err != nil {
			return AdminResponse{OK: false, Action: "list_backups", Error: "internal_error", Message: err.Error()}
		}
		r.CreatedAt = parseTimeOrZero(createdStr)
		r.VerifiedAt = parseOptionalTime(verStr)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return AdminResponse{OK: false, Action: "list_backups", Error: "internal_error", Message: err.Error()}
	}
	return AdminResponse{OK: true, Action: "list_backups", Backups: out}
}

func (s *AdminSocketServer) handleListUsers(ctx context.Context) AdminResponse {
	users, err := s.listUserRecords(ctx)
	if err != nil {
		return AdminResponse{OK: false, Action: "list_users", Error: "internal_error", Message: err.Error()}
	}
	return AdminResponse{OK: true, Action: "list_users", Users: users}
}

func (s *AdminSocketServer) handleGetUser(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "get_user", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	u, err := s.getUserRecord(ctx, req.PrincipalID)
	if err != nil {
		return mapProvisionerError("get_user", err)
	}
	return AdminResponse{OK: true, Action: "get_user", User: &u}
}

func (s *AdminSocketServer) handleUpsertUser(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "upsert_user", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	if req.Username == "" || len(req.Username) > 64 {
		return AdminResponse{OK: false, Action: "upsert_user", Error: "invalid_request", Message: "username must be 1..64 characters"}
	}
	role := req.Role
	if role == "" {
		role = "member"
	}
	if role != "member" && role != "admin" {
		return AdminResponse{OK: false, Action: "upsert_user", Error: "invalid_request", Message: "role must be \"member\" or \"admin\""}
	}

	var email any
	if req.Email != "" {
		email = req.Email
	}

	sqlDB := s.provisioner.cfg.Store.DB()
	tx, err := sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return AdminResponse{OK: false, Action: "upsert_user", Error: "internal_error", Message: err.Error()}
	}
	defer func() { _ = tx.Rollback() }()

	// Inspect existing row inside the transaction so omitted pointer fields preserve
	// existing state and existing DB protected=1 cannot be bypassed on upsert.
	var (
		existingProtected int
		existingPWSetup   int
		existingDisabled  int
		rowExists         bool
	)
	err = tx.QueryRowContext(ctx, `
		SELECT protected, password_setup_requested, disabled
		FROM principals
		WHERE principal_id = ?
	`, req.PrincipalID).Scan(&existingProtected, &existingPWSetup, &existingDisabled)
	switch {
	case err == nil:
		rowExists = true
	case errors.Is(err, sql.ErrNoRows):
		rowExists = false
	default:
		return AdminResponse{OK: false, Action: "upsert_user", Error: "internal_error", Message: err.Error()}
	}

	protectedInt := existingProtected
	if (req.Protected != nil && *req.Protected) || (s.provisioner.cfg.AdminHostPrincipal != "" && req.PrincipalID == s.provisioner.cfg.AdminHostPrincipal) {
		protectedInt = 1
	}

	pwSetupInt := existingPWSetup
	if !rowExists {
		pwSetupInt = 0
	}
	if req.PasswordSetupRequested != nil {
		if *req.PasswordSetupRequested {
			pwSetupInt = 1
		} else {
			pwSetupInt = 0
		}
	}

	disabledInt := existingDisabled
	if !rowExists {
		disabledInt = 0
	}
	if req.Disabled != nil {
		if *req.Disabled {
			if protectedInt == 1 {
				return AdminResponse{OK: false, Action: "upsert_user", Error: "forbidden", Message: "cannot disable protected operator principal"}
			}
			disabledInt = 1
		} else {
			disabledInt = 0
		}
	}
	if protectedInt == 1 && role != "admin" {
		return AdminResponse{OK: false, Action: "upsert_user", Error: "forbidden", Message: "cannot demote protected operator principal"}
	}

	nowStr := s.provisioner.now().UTC().Format(canonicalSQLiteTimeFmt)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO principals (principal_id, username, email, role, protected, password_setup_requested, disabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(principal_id) DO UPDATE SET
			username = excluded.username,
			email = COALESCE(excluded.email, principals.email),
			role = excluded.role,
			protected = max(principals.protected, excluded.protected),
			password_setup_requested = excluded.password_setup_requested,
			disabled = excluded.disabled
	`, req.PrincipalID, req.Username, email, role, protectedInt, pwSetupInt, disabledInt, nowStr); err != nil {
		return mapProvisionerError("upsert_user", err)
	}

	if req.HasGrants || len(req.Grants) > 0 {
		if err := s.replacePrincipalGrantsTx(ctx, tx, req.PrincipalID, role, req.Grants); err != nil {
			return AdminResponse{OK: false, Action: "upsert_user", Error: "internal_error", Message: err.Error()}
		}
	}
	if err := tx.Commit(); err != nil {
		return AdminResponse{OK: false, Action: "upsert_user", Error: "internal_error", Message: err.Error()}
	}

	s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "upsert_user", "", "ok", map[string]any{
		"principal_id": req.PrincipalID,
		"username":     req.Username,
		"role":         role,
	})
	u, err := s.getUserRecord(ctx, req.PrincipalID)
	if err != nil {
		return AdminResponse{OK: false, Action: "upsert_user", Error: "internal_error", Message: err.Error()}
	}
	return AdminResponse{OK: true, Action: "upsert_user", User: &u}
}

func (s *AdminSocketServer) handleUpdateUser(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "update_user", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	cur, err := s.provisioner.cfg.Store.GetPrincipal(ctx, req.PrincipalID)
	if err != nil {
		return mapProvisionerError("update_user", err)
	}
	protected := cur.Protected || (s.provisioner.cfg.AdminHostPrincipal != "" && req.PrincipalID == s.provisioner.cfg.AdminHostPrincipal)

	newRole := cur.Role
	if req.Role != "" {
		if req.Role != "member" && req.Role != "admin" {
			return AdminResponse{OK: false, Action: "update_user", Error: "invalid_request", Message: "role must be \"member\" or \"admin\""}
		}
		if protected && req.Role != "admin" {
			return AdminResponse{OK: false, Action: "update_user", Error: "forbidden", Message: "cannot demote protected operator principal"}
		}
		newRole = req.Role
	}
	newDisabled := cur.Disabled
	if req.Disabled != nil {
		if protected && *req.Disabled {
			return AdminResponse{OK: false, Action: "update_user", Error: "forbidden", Message: "cannot disable protected operator principal"}
		}
		newDisabled = *req.Disabled
	}

	disabledInt := 0
	if newDisabled {
		disabledInt = 1
	}

	sqlDB := s.provisioner.cfg.Store.DB()
	tx, err := sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return AdminResponse{OK: false, Action: "update_user", Error: "internal_error", Message: err.Error()}
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE principals SET role = ?, disabled = ? WHERE principal_id = ?
	`, newRole, disabledInt, req.PrincipalID); err != nil {
		return AdminResponse{OK: false, Action: "update_user", Error: "internal_error", Message: err.Error()}
	}
	if req.HasGrants {
		if err := s.replacePrincipalGrantsTx(ctx, tx, req.PrincipalID, newRole, req.Grants); err != nil {
			return AdminResponse{OK: false, Action: "update_user", Error: "internal_error", Message: err.Error()}
		}
	}
	if err := tx.Commit(); err != nil {
		return AdminResponse{OK: false, Action: "update_user", Error: "internal_error", Message: err.Error()}
	}

	if newDisabled {
		if err := s.provisioner.revokePrincipal(ctx, req.PrincipalID, "user disabled by admin"); err != nil {
			return AdminResponse{OK: false, Action: "update_user", Error: "internal_error", Message: err.Error()}
		}
	}
	s.provisioner.recordAudit(ctx, s.actorOrDefault(req.Actor), "update_user", "", "ok", map[string]any{
		"principal_id": req.PrincipalID,
		"role":         newRole,
		"disabled":     newDisabled,
	})
	u, err := s.getUserRecord(ctx, req.PrincipalID)
	if err != nil {
		return AdminResponse{OK: false, Action: "update_user", Error: "internal_error", Message: err.Error()}
	}
	return AdminResponse{OK: true, Action: "update_user", User: &u}
}

func (s *AdminSocketServer) handleDeleteUser(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "delete_user", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	if s.isProtectedPrincipal(ctx, req.PrincipalID) {
		return AdminResponse{OK: false, Action: "delete_user", Error: "forbidden", Message: "cannot delete protected operator principal"}
	}
	if _, err := s.provisioner.cfg.Store.GetPrincipal(ctx, req.PrincipalID); err != nil {
		return mapProvisionerError("delete_user", err)
	}
	// Non-destructive deletion: remove grants, disable principal, and revoke active bench
	// while preserving persistent volumes, volume_receipts, and owners.json custody.
	if _, err := s.provisioner.cfg.Store.DB().ExecContext(ctx, `
		DELETE FROM grants WHERE principal_id = ?
	`, req.PrincipalID); err != nil {
		return AdminResponse{OK: false, Action: "delete_user", Error: "internal_error", Message: err.Error()}
	}
	if err := s.provisioner.revokePrincipal(ctx, req.PrincipalID, "user deleted by admin"); err != nil {
		return AdminResponse{OK: false, Action: "delete_user", Error: "internal_error", Message: err.Error()}
	}
	return AdminResponse{OK: true, Action: "delete_user"}
}

func (s *AdminSocketServer) handleListApprovals(ctx context.Context) AdminResponse {
	rows, err := s.provisioner.cfg.Store.DB().QueryContext(ctx, `
		SELECT a.approval_id, a.principal_id, p.username, a.requested_models_json,
		       a.status, a.requested_at, a.decided_by, a.decided_at
		FROM router_approvals a
		JOIN principals p ON p.principal_id = a.principal_id
		ORDER BY a.requested_at DESC, a.approval_id ASC
	`)
	if err != nil {
		return AdminResponse{OK: false, Action: "list_approvals", Error: "internal_error", Message: err.Error()}
	}
	defer func() { _ = rows.Close() }()

	out := make([]AdminApprovalRecord, 0)
	for rows.Next() {
		r, err := scanApprovalRow(rows)
		if err != nil {
			return AdminResponse{OK: false, Action: "list_approvals", Error: "internal_error", Message: err.Error()}
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return AdminResponse{OK: false, Action: "list_approvals", Error: "internal_error", Message: err.Error()}
	}
	return AdminResponse{OK: true, Action: "list_approvals", Approvals: out}
}

func validateModelList(models []string) ([]string, error) {
	if len(models) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(models))
	out := make([]string, 0, len(models))
	for _, raw := range models {
		m := strings.TrimSpace(raw)
		if m == "" || len(m) > 128 || strings.ContainsAny(m, "\x00\r\n") {
			return nil, fmt.Errorf("invalid model identifier %q", raw)
		}
		if _, dup := seen[m]; dup {
			continue
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	return out, nil
}

func (s *AdminSocketServer) handleDecideApproval(ctx context.Context, req AdminRequest) AdminResponse {
	if req.ApprovalID == "" || len(req.ApprovalID) > 128 {
		return AdminResponse{OK: false, Action: "decide_approval", Error: "invalid_request", Message: "valid approval_id is required"}
	}
	if !db.IsValidPrincipalID(req.Actor) {
		return AdminResponse{OK: false, Action: "decide_approval", Error: "invalid_request", Message: "valid actor principal is required"}
	}
	var newStatus string
	switch req.Decision {
	case "approve", "approved":
		newStatus = "approved"
	case "deny", "denied":
		newStatus = "denied"
	default:
		return AdminResponse{OK: false, Action: "decide_approval", Error: "invalid_request", Message: "decision must be \"approve\" or \"deny\""}
	}

	if newStatus == "denied" && len(req.ApprovedModels) > 0 {
		return AdminResponse{OK: false, Action: "decide_approval", Error: "invalid_request", Message: "approved_models cannot be specified when denying an approval"}
	}
	approvedModels, mErr := validateModelList(req.ApprovedModels)
	if mErr != nil {
		return AdminResponse{OK: false, Action: "decide_approval", Error: "invalid_request", Message: mErr.Error()}
	}

	sqlDB := s.provisioner.cfg.Store.DB()
	tx, err := sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return AdminResponse{OK: false, Action: "decide_approval", Error: "internal_error", Message: err.Error()}
	}
	defer func() { _ = tx.Rollback() }()

	nowStr := s.provisioner.now().UTC().Format(canonicalSQLiteTimeFmt)
	res, err := tx.ExecContext(ctx, `
		UPDATE router_approvals
		SET status = ?, decided_by = ?, decided_at = ?
		WHERE approval_id = ? AND status = 'pending'
	`, newStatus, req.Actor, nowStr, req.ApprovalID)
	if err != nil {
		return AdminResponse{OK: false, Action: "decide_approval", Error: "internal_error", Message: err.Error()}
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		var curStatus string
		if qErr := tx.QueryRowContext(ctx, `SELECT status FROM router_approvals WHERE approval_id = ?`, req.ApprovalID).Scan(&curStatus); errors.Is(qErr, sql.ErrNoRows) {
			return AdminResponse{OK: false, Action: "decide_approval", Error: "not_found", Message: "approval request not found"}
		}
		return AdminResponse{OK: false, Action: "decide_approval", Error: "conflict", Message: "approval request has already been decided"}
	}

	rec, err := scanApprovalRow(tx.QueryRowContext(ctx, `
		SELECT a.approval_id, a.principal_id, p.username, a.requested_models_json,
		       a.status, a.requested_at, a.decided_by, a.decided_at
		FROM router_approvals a
		JOIN principals p ON p.principal_id = a.principal_id
		WHERE a.approval_id = ?
	`, req.ApprovalID))
	if err != nil {
		return AdminResponse{OK: false, Action: "decide_approval", Error: "internal_error", Message: err.Error()}
	}

	if newStatus == "approved" {
		if len(approvedModels) == 0 {
			approvedModels = append([]string(nil), rec.RequestedModels...)
		}
		rec.ApprovedModels = approvedModels
		modelsJSON, jErr := json.Marshal(approvedModels)
		if jErr != nil {
			return AdminResponse{OK: false, Action: "decide_approval", Error: "internal_error", Message: jErr.Error()}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE router_keys
			SET allowed_models_json = ?
			WHERE owner_principal = ? AND revoked_at IS NULL
		`, string(modelsJSON), rec.PrincipalID); err != nil {
			return AdminResponse{OK: false, Action: "decide_approval", Error: "internal_error", Message: err.Error()}
		}
	}

	if err := tx.Commit(); err != nil {
		return AdminResponse{OK: false, Action: "decide_approval", Error: "internal_error", Message: err.Error()}
	}

	detail := map[string]any{
		"approval_id": req.ApprovalID,
		"decision":    newStatus,
	}
	if len(rec.ApprovedModels) > 0 {
		detail["approved_models"] = rec.ApprovedModels
	}
	s.provisioner.recordAudit(ctx, req.Actor, "decide_approval", "", "ok", detail)
	return AdminResponse{OK: true, Action: "decide_approval", Approval: &rec}
}

func (s *AdminSocketServer) handleListRouterKeys(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "list_router_keys", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	rows, err := s.provisioner.cfg.Store.DB().QueryContext(ctx, `
		SELECT key_id, owner_principal, prefix, allowed_models_json, created_at, revoked_at
		FROM router_keys
		WHERE owner_principal = ?
		ORDER BY created_at DESC, key_id ASC
	`, req.PrincipalID)
	if err != nil {
		return AdminResponse{OK: false, Action: "list_router_keys", Error: "internal_error", Message: err.Error()}
	}
	defer func() { _ = rows.Close() }()

	out := make([]AdminRouterKeyRecord, 0)
	for rows.Next() {
		var (
			r          AdminRouterKeyRecord
			modelsJSON string
			createdStr string
			revStr     sql.NullString
		)
		if err := rows.Scan(&r.KeyID, &r.Owner, &r.Prefix, &modelsJSON, &createdStr, &revStr); err != nil {
			return AdminResponse{OK: false, Action: "list_router_keys", Error: "internal_error", Message: err.Error()}
		}
		_ = json.Unmarshal([]byte(modelsJSON), &r.AllowedModels)
		if r.AllowedModels == nil {
			r.AllowedModels = []string{}
		}
		r.CreatedAt = parseTimeOrZero(createdStr)
		r.RevokedAt = parseOptionalTime(revStr)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return AdminResponse{OK: false, Action: "list_router_keys", Error: "internal_error", Message: err.Error()}
	}
	return AdminResponse{OK: true, Action: "list_router_keys", RouterKeys: out}
}

func (s *AdminSocketServer) handleCreateRouterKey(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "create_router_key", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	label := strings.TrimSpace(req.Label)
	if label == "" || utf8.RuneCountInString(label) > 120 || hasControlBytes(label) {
		return AdminResponse{OK: false, Action: "create_router_key", Error: "invalid_request", Message: "label must be 1..120 printable characters"}
	}
	models, err := validateAdminModelList(req.AllowedModels)
	if err != nil {
		return AdminResponse{OK: false, Action: "create_router_key", Error: "invalid_request", Message: err.Error()}
	}

	var idRaw [8]byte
	if _, err := io.ReadFull(rand.Reader, idRaw[:]); err != nil {
		return AdminResponse{OK: false, Action: "create_router_key", Error: "internal_error", Message: "failed to generate key identifier"}
	}
	var secretRaw [24]byte
	if _, err := io.ReadFull(rand.Reader, secretRaw[:]); err != nil {
		return AdminResponse{OK: false, Action: "create_router_key", Error: "internal_error", Message: "failed to generate key secret"}
	}

	keyID := "rk-" + hex.EncodeToString(idRaw[:])
	plaintextKey := "ak_live_" + hex.EncodeToString(secretRaw[:])
	sum := sha256.Sum256([]byte(plaintextKey))
	keySHA256 := hex.EncodeToString(sum[:])
	prefix := sanitizeRouterKeyPrefix(label, plaintextKey)

	created, err := s.provisioner.cfg.Store.CreateRouterKey(ctx, db.RouterKey{
		KeyID:          keyID,
		OwnerPrincipal: req.PrincipalID,
		Prefix:         prefix,
		KeySHA256:      keySHA256,
		AllowedModels:  models,
		CreatedAt:      s.provisioner.now().UTC(),
	})
	if err != nil {
		return mapStoreErrorResponse("create_router_key", err)
	}
	rec := toAdminRouterKeyRecord(created)
	return AdminResponse{
		OK:           true,
		Action:       "create_router_key",
		RouterKey:    &rec,
		PlaintextKey: plaintextKey,
	}
}

func (s *AdminSocketServer) handleUpdateRouterKey(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "update_router_key", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	keyID := strings.TrimSpace(req.KeyID)
	if keyID == "" || len(keyID) > 128 || hasControlBytes(keyID) || strings.Contains(keyID, "/") {
		return AdminResponse{OK: false, Action: "update_router_key", Error: "invalid_request", Message: "valid key_id is required"}
	}
	models, err := validateAdminModelList(req.AllowedModels)
	if err != nil {
		return AdminResponse{OK: false, Action: "update_router_key", Error: "invalid_request", Message: err.Error()}
	}

	updated, err := s.provisioner.cfg.Store.UpdateRouterKeyModels(ctx, req.PrincipalID, keyID, models)
	if err != nil {
		return mapStoreErrorResponse("update_router_key", err)
	}
	rec := toAdminRouterKeyRecord(updated)
	return AdminResponse{
		OK:        true,
		Action:    "update_router_key",
		RouterKey: &rec,
	}
}

func (s *AdminSocketServer) handleRevokeRouterKey(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "revoke_router_key", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	keyID := strings.TrimSpace(req.KeyID)
	if keyID == "" || len(keyID) > 128 || hasControlBytes(keyID) || strings.Contains(keyID, "/") {
		return AdminResponse{OK: false, Action: "revoke_router_key", Error: "invalid_request", Message: "valid key_id is required"}
	}

	revoked, err := s.provisioner.cfg.Store.RevokeRouterKey(ctx, req.PrincipalID, keyID)
	if err != nil {
		return mapStoreErrorResponse("revoke_router_key", err)
	}
	rec := toAdminRouterKeyRecord(revoked)
	return AdminResponse{
		OK:        true,
		Action:    "revoke_router_key",
		RouterKey: &rec,
	}
}

func (s *AdminSocketServer) handleGetMemoryDraft(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "get_memory_draft", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	draft, found, err := s.provisioner.cfg.Store.GetMemoryDraft(ctx, req.PrincipalID)
	if err != nil {
		return mapStoreErrorResponse("get_memory_draft", err)
	}
	rec := AdminMemoryDraftRecord{
		OwnerPrincipal: req.PrincipalID,
		Content:        "",
	}
	if found {
		ts := draft.UpdatedAt.UTC()
		rec.Content = draft.Content
		rec.UpdatedAt = &ts
	}
	return AdminResponse{
		OK:          true,
		Action:      "get_memory_draft",
		MemoryDraft: &rec,
	}
}

func (s *AdminSocketServer) handleUpsertMemoryDraft(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "upsert_memory_draft", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	if len(req.Content) > 32*1024 || !utf8.ValidString(req.Content) || strings.IndexByte(req.Content, 0) >= 0 {
		return AdminResponse{OK: false, Action: "upsert_memory_draft", Error: "invalid_request", Message: "content must be valid UTF-8 <= 32768 bytes without NUL"}
	}
	draft, err := s.provisioner.cfg.Store.UpsertMemoryDraft(ctx, req.PrincipalID, req.Content)
	if err != nil {
		return mapStoreErrorResponse("upsert_memory_draft", err)
	}
	ts := draft.UpdatedAt.UTC()
	return AdminResponse{
		OK:     true,
		Action: "upsert_memory_draft",
		MemoryDraft: &AdminMemoryDraftRecord{
			OwnerPrincipal: draft.OwnerPrincipal,
			Content:        draft.Content,
			UpdatedAt:      &ts,
		},
	}
}

func toAdminRouterKeyRecord(rk db.RouterKey) AdminRouterKeyRecord {
	models := make([]string, len(rk.AllowedModels))
	copy(models, rk.AllowedModels)
	var revAt *time.Time
	if rk.RevokedAt != nil {
		ts := rk.RevokedAt.UTC()
		revAt = &ts
	}
	return AdminRouterKeyRecord{
		KeyID:         rk.KeyID,
		Owner:         rk.OwnerPrincipal,
		Prefix:        rk.Prefix,
		AllowedModels: models,
		CreatedAt:     rk.CreatedAt.UTC(),
		RevokedAt:     revAt,
	}
}

func mapStoreErrorResponse(action string, err error) AdminResponse {
	switch {
	case errors.Is(err, db.ErrNotFound):
		return AdminResponse{OK: false, Action: action, Error: "not_found", Message: err.Error()}
	case errors.Is(err, db.ErrConflict):
		return AdminResponse{OK: false, Action: action, Error: "conflict", Message: err.Error()}
	case errors.Is(err, db.ErrInvalidInput), errors.Is(err, db.ErrInvalidPrincipal):
		return AdminResponse{OK: false, Action: action, Error: "invalid_request", Message: err.Error()}
	default:
		return AdminResponse{OK: false, Action: action, Error: "internal_error", Message: err.Error()}
	}
}

func validateAdminModelList(models []string) ([]string, error) {
	if len(models) == 0 {
		return nil, errors.New("allowed_models must contain at least 1 model")
	}
	if len(models) > 128 {
		return nil, errors.New("allowed_models exceeds maximum 128 entries")
	}
	seen := make(map[string]struct{}, len(models))
	out := make([]string, 0, len(models))
	for i, m := range models {
		if m == "" || len(m) > 160 || strings.TrimSpace(m) != m || hasControlBytes(m) {
			return nil, fmt.Errorf("allowed_models[%d] is invalid", i)
		}
		if _, dup := seen[m]; dup {
			return nil, fmt.Errorf("duplicate model %q in allowed_models", m)
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	return out, nil
}

func sanitizeRouterKeyPrefix(label, plaintextKey string) string {
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(label) && b.Len() < 32; i++ {
		c := label[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
			prevDash = (c == '-')
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	cleaned := strings.Trim(b.String(), "-")
	if len(cleaned) >= 4 && len(cleaned) <= 32 {
		return cleaned
	}
	if len(plaintextKey) >= 16 {
		return plaintextKey[:16]
	}
	return "rk_live_key"
}

func hasControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func (s *AdminSocketServer) handleCheckRevocation(ctx context.Context, req AdminRequest) AdminResponse {
	if !db.IsValidPrincipalID(req.PrincipalID) {
		return AdminResponse{OK: false, Action: "check_revocation", Error: "invalid_request", Message: "valid principal_id is required"}
	}
	revs, err := s.provisioner.cfg.Store.ListActiveRevocations(ctx, s.provisioner.now().UTC())
	if err != nil {
		return AdminResponse{OK: false, Action: "check_revocation", Error: "internal_error", Message: err.Error()}
	}
	revoked := false
	reason := ""
	for _, r := range revs {
		if r.Sub != req.PrincipalID {
			continue
		}
		if r.SandboxID == "" || (req.SandboxID != "" && r.SandboxID == req.SandboxID) {
			revoked = true
			reason = r.Reason
			break
		}
	}
	return AdminResponse{
		OK:           true,
		Action:       "check_revocation",
		Revoked:      &revoked,
		RevokeReason: reason,
	}
}

func (s *AdminSocketServer) handleAppendAudit(ctx context.Context, req AdminRequest) AdminResponse {
	actor := s.actorOrDefault(req.Actor)
	action := strings.TrimSpace(req.AuditAction)
	outcome := strings.TrimSpace(req.AuditOutcome)
	if action == "" || outcome == "" {
		return AdminResponse{OK: false, Action: "append_audit", Error: "invalid_request", Message: "audit_action and audit_outcome are required"}
	}
	seq, err := s.provisioner.cfg.Store.AppendAuditEvent(ctx, db.AuditEvent{
		At:        s.provisioner.now().UTC(),
		Actor:     actor,
		Action:    action,
		SandboxID: req.SandboxID,
		Outcome:   outcome,
		Detail:    req.AuditDetail,
	})
	if err != nil {
		return AdminResponse{OK: false, Action: "append_audit", Error: "internal_error", Message: err.Error()}
	}
	return AdminResponse{OK: true, Action: "append_audit", AuditSeq: &seq}
}

// --- Internal helpers for admin_socket.go ---

func parseTimeOrZero(raw string) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func parseOptionalTime(ns sql.NullString) *time.Time {
	if !ns.Valid {
		return nil
	}
	if t, err := time.Parse(time.RFC3339Nano, ns.String); err == nil {
		tu := t.UTC()
		return &tu
	}
	return nil
}

func scanApprovalRow(scanner interface{ Scan(dest ...any) error }) (AdminApprovalRecord, error) {
	var (
		r          AdminApprovalRecord
		modelsJSON string
		reqAt      string
		decBy      sql.NullString
		decAt      sql.NullString
	)
	if err := scanner.Scan(&r.ApprovalID, &r.PrincipalID, &r.Username, &modelsJSON, &r.Status, &reqAt, &decBy, &decAt); err != nil {
		return AdminApprovalRecord{}, err
	}
	_ = json.Unmarshal([]byte(modelsJSON), &r.RequestedModels)
	if r.RequestedModels == nil {
		r.RequestedModels = []string{}
	}
	r.RequestedAt = parseTimeOrZero(reqAt)
	if decBy.Valid {
		r.DecidedBy = decBy.String
	}
	r.DecidedAt = parseOptionalTime(decAt)
	return r, nil
}

func (s *AdminSocketServer) readRouteByOwner(ctx context.Context) map[string]proxy.Route {
	routes, _ := s.provisioner.cfg.Routes.ReadRoutes(ctx)
	routeByOwner := make(map[string]proxy.Route, len(routes))
	for _, r := range routes {
		routeByOwner[r.OwnerPrincipal] = r
	}
	return routeByOwner
}

func (s *AdminSocketServer) buildBenchRecord(ctx context.Context, b db.Bench) AdminBenchRecord {
	rec := s.enrichBenchRecord(ctx, b, s.readRouteByOwner(ctx))
	rec.Invites, _ = s.listInvitesForSandbox(ctx, b.SandboxID)
	return rec
}

func (s *AdminSocketServer) buildBenchRecordByOwner(ctx context.Context, ownerPrincipal string) (AdminBenchRecord, error) {
	b, err := s.provisioner.getBenchByOwner(ctx, ownerPrincipal)
	if err != nil {
		return AdminBenchRecord{}, err
	}
	return s.buildBenchRecord(ctx, b), nil
}

func (s *AdminSocketServer) buildBenchRecordBySandboxID(ctx context.Context, sandboxID string) (AdminBenchRecord, error) {
	b, err := s.provisioner.cfg.Store.GetBench(ctx, sandboxID)
	if err != nil {
		// Also support resolving Track A bench by its synced route sandbox_id.
		if errors.Is(err, db.ErrNotFound) {
			routes, rErr := s.provisioner.cfg.Routes.ReadRoutes(ctx)
			if rErr == nil {
				for _, r := range routes {
					if r.SandboxID == sandboxID {
						return s.buildBenchRecordByOwner(ctx, r.OwnerPrincipal)
					}
				}
			}
		}
		return AdminBenchRecord{}, err
	}
	return s.buildBenchRecord(ctx, b), nil
}

func (s *AdminSocketServer) enrichBenchRecord(ctx context.Context, b db.Bench, routeByOwner map[string]proxy.Route) AdminBenchRecord {
	_, desiredDigest, _ := s.provisioner.desiredImageConfig()
	imageCurrent := desiredDigest == "" || b.ImageDigest == desiredDigest || b.Track == TrackOperator

	rec := AdminBenchRecord{
		SandboxID:      b.SandboxID,
		RouteSandboxID: b.SandboxID,
		OwnerPrincipal: b.OwnerPrincipal,
		Track:          b.Track,
		WorkspaceName:  b.WorkspaceName,
		Port:           b.Port,
		Phase:          b.Phase,
		ImageDigest:    b.ImageDigest,
		ImageCurrent:   imageCurrent,
		MemoryAttached: b.MemoryAttached,
		MemoryBankID:   b.MemoryBankID,
		UpdatedAt:      b.UpdatedAt,
	}

	if r, ok := routeByOwner[b.OwnerPrincipal]; ok {
		rec.RouteSandboxID = r.SandboxID
		rec.OwnerUsername = r.OwnerUsername
	}
	if p, err := s.provisioner.cfg.Store.GetPrincipal(ctx, b.OwnerPrincipal); err == nil {
		if rec.OwnerUsername == "" {
			rec.OwnerUsername = p.Username
		}
		rec.OwnerRole = p.Role
	}
	if vr, err := s.provisioner.cfg.Store.GetVolumeReceipt(ctx, b.SandboxID); err == nil {
		rec.VolumeName = vr.VolumeName
		rec.MountTarget = vr.MountTarget
		rec.VolumeSizeBytes = vr.SizeBytes
		rec.VolumeInodeLimit = vr.InodeLimit
	}
	if collabs, err := s.listCollaboratorsForSandbox(ctx, b.SandboxID); err == nil && len(collabs) > 0 {
		rec.Collaborators = collabs
	}
	if ev, ok := s.provisioner.LatestProgress(b.OwnerPrincipal); ok {
		rec.ProvisioningStage = ev.Stage
	}
	return rec
}

func (s *AdminSocketServer) listCollaboratorsForSandbox(ctx context.Context, sandboxID string) ([]string, error) {
	rows, err := s.provisioner.cfg.Store.DB().QueryContext(ctx, `
		SELECT principal_id FROM bench_collaborators WHERE sandbox_id = ? ORDER BY principal_id ASC
	`, sandboxID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var pid string
		if err := rows.Scan(&pid); err != nil {
			return nil, err
		}
		out = append(out, pid)
	}
	return out, rows.Err()
}

func (s *AdminSocketServer) listInvitesForSandbox(ctx context.Context, sandboxID string) ([]AdminInviteRecord, error) {
	rows, err := s.provisioner.cfg.Store.DB().QueryContext(ctx, `
		SELECT invite_id, sandbox_id, label, created_at, expires_at, max_uses, uses, revoked_at
		FROM invites
		WHERE sandbox_id = ? AND revoked_at IS NULL
		ORDER BY created_at DESC, invite_id ASC
	`, sandboxID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]AdminInviteRecord, 0)
	for rows.Next() {
		var (
			r          AdminInviteRecord
			createdStr string
			expStr     string
			revStr     sql.NullString
		)
		if err := rows.Scan(&r.InviteID, &r.SandboxID, &r.Label, &createdStr, &expStr, &r.MaxUses, &r.Uses, &revStr); err != nil {
			return nil, err
		}
		r.CreatedAt = parseTimeOrZero(createdStr)
		r.ExpiresAt = parseTimeOrZero(expStr)
		r.RevokedAt = parseOptionalTime(revStr)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *AdminSocketServer) syncRouteCollaborators(ctx context.Context, sandboxID string) error {
	collabs, err := s.listCollaboratorsForSandbox(ctx, sandboxID)
	if err != nil {
		return err
	}
	p := s.provisioner
	p.stateMu.Lock()
	routes, err := p.cfg.Routes.ReadRoutes(ctx)
	if err != nil {
		p.stateMu.Unlock()
		return err
	}
	updated := false
	for i := range routes {
		if routes[i].SandboxID == sandboxID && !routes[i].AdminOnly {
			routes[i].Collaborators = collabs
			updated = true
			break
		}
	}
	if updated {
		if err := p.cfg.Routes.WriteRoutes(ctx, routes); err != nil {
			p.stateMu.Unlock()
			return err
		}
	}
	p.stateMu.Unlock()

	if updated {
		return p.reloadProxy(ctx)
	}
	return nil
}

func (s *AdminSocketServer) isProtectedPrincipal(ctx context.Context, principalID string) bool {
	if s.provisioner.cfg.AdminHostPrincipal != "" && principalID == s.provisioner.cfg.AdminHostPrincipal {
		return true
	}
	p, err := s.provisioner.cfg.Store.GetPrincipal(ctx, principalID)
	if err == nil && p.Protected {
		return true
	}
	return false
}

func (s *AdminSocketServer) replacePrincipalGrantsTx(ctx context.Context, tx *sql.Tx, principalID, role string, grants []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM grants WHERE principal_id = ?`, principalID); err != nil {
		return err
	}
	nowStr := s.provisioner.now().UTC().Format(canonicalSQLiteTimeFmt)
	seen := make(map[string]struct{}, len(grants))
	for _, g := range grants {
		svc := strings.TrimSpace(g)
		if svc == "" {
			continue
		}
		if _, dup := seen[svc]; dup {
			continue
		}
		seen[svc] = struct{}{}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO grants (principal_id, service, role, granted_at)
			VALUES (?, ?, ?, ?)
		`, principalID, svc, role, nowStr); err != nil {
			return err
		}
	}
	return nil
}

func (s *AdminSocketServer) listUserRecords(ctx context.Context) ([]AdminUserRecord, error) {
	rows, err := s.provisioner.cfg.Store.DB().QueryContext(ctx, `
		SELECT principal_id, username, email, role, protected, password_setup_requested, disabled, created_at
		FROM principals
		ORDER BY username ASC, principal_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []AdminUserRecord
	for rows.Next() {
		var (
			u          AdminUserRecord
			email      sql.NullString
			prot       int
			pwSetup    int
			disabled   int
			createdStr string
		)
		if err := rows.Scan(&u.PrincipalID, &u.Username, &email, &u.Role, &prot, &pwSetup, &disabled, &createdStr); err != nil {
			return nil, err
		}
		if email.Valid {
			u.Email = email.String
		}
		u.Protected = prot != 0 || (s.provisioner.cfg.AdminHostPrincipal != "" && u.PrincipalID == s.provisioner.cfg.AdminHostPrincipal)
		u.PasswordSetupRequested = pwSetup != 0
		u.Disabled = disabled != 0
		u.CreatedAt = parseTimeOrZero(createdStr)
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Enrich grants and bench metadata outside the principal rows cursor.
	for i := range out {
		grants, err := s.listGrantsForPrincipal(ctx, out[i].PrincipalID)
		if err != nil {
			return nil, err
		}
		out[i].Grants = grants
		if b, ok, err := s.provisioner.findBenchByOwner(ctx, out[i].PrincipalID); err == nil && ok {
			out[i].Track = b.Track
			out[i].SandboxID = b.SandboxID
		}
	}
	return out, nil
}

func (s *AdminSocketServer) getUserRecord(ctx context.Context, principalID string) (AdminUserRecord, error) {
	p, err := s.provisioner.cfg.Store.GetPrincipal(ctx, principalID)
	if err != nil {
		return AdminUserRecord{}, err
	}
	grants, err := s.listGrantsForPrincipal(ctx, p.PrincipalID)
	if err != nil {
		return AdminUserRecord{}, err
	}
	u := AdminUserRecord{
		PrincipalID:            p.PrincipalID,
		Username:               p.Username,
		Email:                  p.Email,
		Role:                   p.Role,
		Grants:                 grants,
		Disabled:               p.Disabled,
		Protected:              p.Protected || (s.provisioner.cfg.AdminHostPrincipal != "" && p.PrincipalID == s.provisioner.cfg.AdminHostPrincipal),
		PasswordSetupRequested: p.PasswordSetupRequested,
		CreatedAt:              p.CreatedAt,
	}
	if b, ok, err := s.provisioner.findBenchByOwner(ctx, p.PrincipalID); err == nil && ok {
		u.Track = b.Track
		u.SandboxID = b.SandboxID
	}
	return u, nil
}

func (s *AdminSocketServer) listGrantsForPrincipal(ctx context.Context, principalID string) ([]string, error) {
	rows, err := s.provisioner.cfg.Store.DB().QueryContext(ctx, `
		SELECT service FROM grants WHERE principal_id = ? ORDER BY service ASC
	`, principalID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]string, 0)
	for rows.Next() {
		var svc string
		if err := rows.Scan(&svc); err != nil {
			return nil, err
		}
		out = append(out, svc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func mapProvisionerError(action string, err error) AdminResponse {
	code := "internal_error"
	switch {
	case errors.Is(err, db.ErrNotFound), errors.Is(err, sandbox.ErrNotFound):
		code = "not_found"
	case errors.Is(err, db.ErrConflict), errors.Is(err, ErrOwnershipConflict):
		code = "conflict"
	case errors.Is(err, ErrNotGranted), errors.Is(err, ErrTrackADenied):
		code = "forbidden"
	case errors.Is(err, ErrCapacityFull), errors.Is(err, ErrInsufficientDiskSpace):
		code = "denied"
	case errors.Is(err, ErrInvalidConfig), errors.Is(err, db.ErrInvalidInput), errors.Is(err, db.ErrInvalidPrincipal):
		code = "invalid_request"
	}
	return AdminResponse{
		OK:      false,
		Action:  action,
		Error:   code,
		Message: err.Error(),
	}
}

func randomHexID(prefix string, numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}

func writeAdminResponse(w io.Writer, resp AdminResponse) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func writeAdminErrorAndDrain(conn net.Conn, writeTimeout time.Duration, resp AdminResponse) {
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_ = writeAdminResponse(conn, resp)
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, _ = io.CopyN(io.Discard, conn, 64*1024)
}

// UnixAdminClient is a bounded NDJSON client for /run/anvil-bench/api-bridge/admin.sock.
type UnixAdminClient struct {
	socketPath string
	timeout    time.Duration
}

// NewUnixAdminClient creates a bounded Unix-socket client for admin.sock.
func NewUnixAdminClient(socketPath string, timeout time.Duration) *UnixAdminClient {
	if timeout <= 0 {
		timeout = DefaultAdminClientTimeout
	}
	return &UnixAdminClient{
		socketPath: strings.TrimSpace(socketPath),
		timeout:    timeout,
	}
}

// Call sends one NDJSON AdminRequest over admin.sock and decodes the bounded AdminResponse.
func (c *UnixAdminClient) Call(ctx context.Context, req AdminRequest) (AdminResponse, error) {
	if c == nil || c.socketPath == "" {
		return AdminResponse{}, fmt.Errorf("%w: empty admin socket path", ErrInvalidConfig)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dialCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "unix", c.socketPath)
	if err != nil {
		return AdminResponse{}, fmt.Errorf("dial admin socket: %w", err)
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(c.timeout)
	if ctxDeadline, ok := dialCtx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	var reqBuf bytes.Buffer
	enc := json.NewEncoder(&reqBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(req); err != nil {
		return AdminResponse{}, fmt.Errorf("marshal admin request: %w", err)
	}
	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		return AdminResponse{}, fmt.Errorf("write admin request: %w", err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}

	rawResp, err := io.ReadAll(io.LimitReader(conn, defaultMaxAdminResponseBytes+1))
	if err != nil {
		return AdminResponse{}, fmt.Errorf("read admin response: %w", err)
	}
	if len(rawResp) > defaultMaxAdminResponseBytes {
		return AdminResponse{}, errors.New("admin response exceeds maximum size")
	}
	rawResp = bytes.TrimSpace(rawResp)
	if len(rawResp) == 0 {
		return AdminResponse{}, errors.New("empty admin response")
	}

	var resp AdminResponse
	dec := json.NewDecoder(bytes.NewReader(rawResp))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		return AdminResponse{}, fmt.Errorf("decode admin response: %w", err)
	}
	return resp, nil
}

// SubscribeEvents opens a streaming NDJSON subscribe_events connection to admin.sock
// and delivers ProgressEvent items until ctx is cancelled or the server closes.
func (c *UnixAdminClient) SubscribeEvents(ctx context.Context, principalID, lastEventID string) (<-chan ProgressEvent, error) {
	if c == nil || c.socketPath == "" {
		return nil, fmt.Errorf("%w: empty admin socket path", ErrInvalidConfig)
	}
	if !db.IsValidPrincipalID(principalID) {
		return nil, fmt.Errorf("%w: invalid principal_id %q", ErrInvalidConfig, principalID)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	dialCtx, cancel := context.WithTimeout(ctx, c.timeout)
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "unix", c.socketPath)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("dial admin socket for events: %w", err)
	}

	reqBytes, err := json.Marshal(AdminRequest{
		Action:      "subscribe_events",
		PrincipalID: principalID,
		LastEventID: lastEventID,
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	reqBytes = append(reqBytes, '\n')
	_ = conn.SetWriteDeadline(time.Now().Add(c.timeout))
	if _, err := conn.Write(reqBytes); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write subscribe_events request: %w", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})

	out := make(chan ProgressEvent, 64)
	go func() {
		defer close(out)
		defer func() { _ = conn.Close() }()

		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-ctx.Done():
				_ = conn.Close()
			case <-done:
			}
		}()

		scanner := bufio.NewScanner(conn)
		scanner.Buffer(make([]byte, 0, 4096), 64*1024)
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var resp AdminResponse
			if json.Unmarshal(line, &resp) != nil || !resp.OK || resp.Progress == nil {
				continue
			}
			select {
			case out <- *resp.Progress:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

// Consume a use and add the collaborator in the same transaction. A rejected
// grant, duplicate membership or competing redemption cannot spend a use.
func (s *AdminSocketServer) joinBench(ctx context.Context, req AdminRequest) AdminResponse {
	deny := AdminResponse{Action: "join_bench", Error: "forbidden", Message: "Invitation unavailable"}
	fail := AdminResponse{Action: "join_bench", Error: "internal_error", Message: "Could not join bench"}
	if !db.IsValidPrincipalID(req.Actor) || !db.IsValidSandboxID(req.SandboxID) || len(req.InviteDigest) != 64 {
		return deny
	}
	tx, err := s.provisioner.cfg.Store.DB().BeginTx(ctx, nil)
	if err != nil {
		return fail
	}
	defer tx.Rollback()
	now := s.provisioner.now().UTC().Format(canonicalSQLiteTimeFmt)
	var inviteID string
	err = tx.QueryRowContext(ctx, `UPDATE invites SET uses=uses+1 WHERE sandbox_id=? AND token_sha256=?
 AND revoked_at IS NULL AND uses<max_uses AND expires_at>?
 AND EXISTS (SELECT 1 FROM benches b WHERE b.sandbox_id=invites.sandbox_id AND b.track=? AND b.phase=? AND b.owner_principal<>?)
 AND EXISTS (SELECT 1 FROM principals WHERE principal_id=? AND disabled=0)
 AND NOT EXISTS (SELECT 1 FROM bench_collaborators c WHERE c.sandbox_id=invites.sandbox_id AND c.principal_id=?)
 RETURNING invite_id`, req.SandboxID, req.InviteDigest, now, TrackGuest, PhaseRunning, req.Actor, req.Actor, req.Actor).Scan(&inviteID)
	if errors.Is(err, sql.ErrNoRows) {
		return deny
	}
	if err != nil {
		return fail
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO bench_collaborators(sandbox_id,principal_id,role,redeemed_at) VALUES(?,?,'collaborator',?)`, req.SandboxID, req.Actor, now)
	if err != nil || tx.Commit() != nil {
		return fail
	}
	if err := s.syncRouteCollaborators(ctx, req.SandboxID); err != nil {
		return fail
	}
	s.provisioner.recordAudit(ctx, req.Actor, "invite.redeem", req.SandboxID, "ok", map[string]any{"invite_id": inviteID})
	return AdminResponse{Action: "join_bench", OK: true}
}
