package provisioner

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
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/proxy"
)

const (
	// DefaultProvisionSocketPath is the canonical Unix socket path served by bench-provisioner.
	DefaultProvisionSocketPath = "/run/anvil-bench/provisioner/provision.sock"

	// DefaultProvisionSocketMode enforces 0660 (root:bench-proxy) with zero world access.
	DefaultProvisionSocketMode os.FileMode = 0o660

	// DefaultProvisionSocketGroup is the Unix group granted access to provision.sock.
	DefaultProvisionSocketGroup = "bench-proxy"

	// DefaultSocketReadTimeout bounds how long provision.sock waits for a single request line.
	DefaultSocketReadTimeout = 5 * time.Second

	// DefaultSocketWriteTimeout bounds how long provision.sock waits to write a reply.
	DefaultSocketWriteTimeout = 5 * time.Second

	defaultMaxSocketRequestBytes = 16 * 1024
	defaultMaxSocketConns        = 32
	defaultMaxCommandsPerConn    = 16
	maxSocketActionLen           = 64
	maxUnixSocketPathLen         = 107

	socketAcceptBackoffInitial = 5 * time.Millisecond
	socketAcceptBackoffMax     = 1 * time.Second
	socketBusyWriteTimeout     = 250 * time.Millisecond
)

var (
	// ErrSocketPath indicates an invalid, unsafe, non-socket, or already-active provision.sock path.
	ErrSocketPath = errors.New("provisioner: invalid provision socket path")

	// ErrSymlinkPath indicates a path traversed or targeted a symlink.
	ErrSymlinkPath = errors.New("provisioner: symlink path is forbidden")

	// socketBindMu serializes process-wide umask fallback when a short staging dir cannot fit.
	socketBindMu sync.Mutex
)

// SocketConfig configures the 0660 root:bench-proxy Unix provision.sock server.
type SocketConfig struct {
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
	Logger             *slog.Logger
}

// SocketServer serves bounded NDJSON on-demand provisioning commands over provision.sock.
type SocketServer struct {
	socketPath         string
	sockInfo           os.FileInfo
	ln                 net.Listener
	provisioner        *Provisioner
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

// StartSocketServer validates socketPath using descriptor-relative openat(O_NOFOLLOW)
// traversal (rejecting symlinks, non-socket files, and active listeners while removing
// ECONNREFUSED-only stale sockets), binds a 0660 (root:bench-proxy) Unix socket without
// any world-accessible race window, and starts serving requests.
func StartSocketServer(cfg SocketConfig) (*SocketServer, error) {
	if cfg.Provisioner == nil {
		return nil, fmt.Errorf("%w: Provisioner is required", ErrInvalidConfig)
	}
	sockPath := strings.TrimSpace(cfg.SocketPath)
	if sockPath == "" {
		return nil, fmt.Errorf("%w: SocketPath is required", ErrSocketPath)
	}

	mode := cfg.SocketMode
	if mode == 0 {
		mode = DefaultProvisionSocketMode
	}
	// Never allow world-accessible permissions or special bits on provision.sock.
	if mode&^os.FileMode(0o660) != 0 || mode&0o600 != 0o600 {
		return nil, fmt.Errorf("%w: unsafe socket mode %04o (must be owner rw, no world/exec bits)", ErrSocketPath, mode)
	}

	absPath, err := resolveAndVerifyProvisionSocketPath(sockPath)
	if err != nil {
		return nil, err
	}

	readTimeout := cfg.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultSocketReadTimeout
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultSocketWriteTimeout
	}
	maxReqBytes := cfg.MaxRequestBytes
	if maxReqBytes <= 0 {
		maxReqBytes = defaultMaxSocketRequestBytes
	}
	maxConns := cfg.MaxConcurrentConns
	if maxConns <= 0 {
		maxConns = defaultMaxSocketConns
	}
	maxCmds := cfg.MaxCommandsPerConn
	if maxCmds <= 0 {
		maxCmds = defaultMaxCommandsPerConn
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
		groupName = DefaultProvisionSocketGroup
	}
	shouldApplyGroup := cfg.RequireGroupChown || os.Geteuid() == 0 || cfg.ChownFunc != nil
	if shouldApplyGroup {
		gid, gErr := groupLookupFn(groupName)
		if gErr != nil {
			return nil, fmt.Errorf("%w: lookup socket group %q: %v", ErrSocketPath, groupName, gErr)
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
	s := &SocketServer{
		socketPath:         absPath,
		sockInfo:           sockInfo,
		ln:                 ln,
		provisioner:        cfg.Provisioner,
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

// SocketPath returns the canonical bound path of provision.sock.
func (s *SocketServer) SocketPath() string {
	if s == nil {
		return ""
	}
	return s.socketPath
}

// Close gracefully stops accepting connections, closes active client sockets,
// waits for handler goroutines to exit, and unlinks provision.sock only if the
// path still references this server's socket inode.
func (s *SocketServer) Close() error {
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

func (s *SocketServer) acceptLoop() {
	defer s.wg.Done()
	var backoff time.Duration
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			backoff = nextSocketAcceptBackoff(backoff)
			s.logger.Warn("provision.sock accept error; retrying", "error", err, "backoff", backoff)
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

func nextSocketAcceptBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		return socketAcceptBackoffInitial
	}
	next := current * 2
	if next > socketAcceptBackoffMax {
		return socketAcceptBackoffMax
	}
	return next
}

func (s *SocketServer) rejectBusyConn(conn net.Conn) {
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
		writeProvisionErrorAndDrain(c, timeout, proxy.ProvisionResponse{
			Status:  "error",
			Message: "too many concurrent provision connections",
		})
	}(conn)
}

func (s *SocketServer) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *SocketServer) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.activeConns[c] = struct{}{}
	return true
}

func (s *SocketServer) untrackConn(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.activeConns, c)
}

func (s *SocketServer) handleConn(conn net.Conn) {
	br := bufio.NewReaderSize(conn, s.maxRequestBytes+2)

	for cmdCount := 0; cmdCount < s.maxCommandsPerConn; cmdCount++ {
		if err := conn.SetReadDeadline(time.Now().Add(s.readTimeout)); err != nil {
			return
		}

		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			writeProvisionErrorAndDrain(conn, s.writeTimeout, proxy.ProvisionResponse{
				Status:  "error",
				Message: fmt.Sprintf("provision request exceeds %d bytes", s.maxRequestBytes),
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
			writeProvisionErrorAndDrain(conn, s.writeTimeout, proxy.ProvisionResponse{
				Status:  "error",
				Message: fmt.Sprintf("provision request exceeds %d bytes", s.maxRequestBytes),
			})
			return
		}

		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			if eof {
				return
			}
			writeProvisionErrorAndDrain(conn, s.writeTimeout, proxy.ProvisionResponse{
				Status:  "error",
				Message: "empty provision command",
			})
			return
		}

		req, parseErr := parseProvisionRequest(trimmed)
		if parseErr != nil {
			writeProvisionErrorAndDrain(conn, s.writeTimeout, proxy.ProvisionResponse{
				Status:  "error",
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
		if err := writeProvisionResponse(conn, resp); err != nil {
			return
		}
		if eof {
			return
		}
	}
}

func parseProvisionRequest(data []byte) (proxy.ProvisionRequest, error) {
	if !utf8.Valid(data) {
		return proxy.ProvisionRequest{}, errors.New("request must be valid UTF-8")
	}
	var req proxy.ProvisionRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return proxy.ProvisionRequest{}, fmt.Errorf("malformed JSON command: %v", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return proxy.ProvisionRequest{}, errors.New("unexpected trailing JSON data")
	}

	req.Action = strings.TrimSpace(req.Action)
	req.Sub = strings.TrimSpace(req.Sub)
	if req.Action == "" {
		return proxy.ProvisionRequest{}, errors.New("action is required")
	}
	if len(req.Action) > maxSocketActionLen {
		return proxy.ProvisionRequest{}, fmt.Errorf("action exceeds %d bytes", maxSocketActionLen)
	}
	for i := 0; i < len(req.Action); i++ {
		if req.Action[i] < 0x20 || req.Action[i] == 0x7f {
			return proxy.ProvisionRequest{}, errors.New("action must not contain control characters")
		}
	}
	return req, nil
}

func (s *SocketServer) dispatch(ctx context.Context, req proxy.ProvisionRequest) proxy.ProvisionResponse {
	switch req.Action {
	case "ensure":
		if !db.IsValidPrincipalID(req.Sub) {
			return proxy.ProvisionResponse{
				Status:  "denied",
				Message: "invalid principal sub",
			}
		}
		resp, err := s.provisioner.QueueEnsure(ctx, req.Sub)
		if err != nil {
			if resp.Status != "" {
				return resp
			}
			return proxy.ProvisionResponse{
				Status:  "error",
				Message: "provision ensure failed",
			}
		}
		return resp

	case "status":
		if req.Sub != "" {
			return proxy.ProvisionResponse{
				Status:  "error",
				Message: "status does not accept sub parameter",
			}
		}
		return proxy.ProvisionResponse{
			Status: "ok",
		}

	default:
		return proxy.ProvisionResponse{
			Status:  "error",
			Message: fmt.Sprintf("unsupported provision action %q", req.Action),
		}
	}
}

func writeProvisionResponse(w io.Writer, resp proxy.ProvisionResponse) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func writeProvisionErrorAndDrain(conn net.Conn, writeTimeout time.Duration, resp proxy.ProvisionResponse) {
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_ = writeProvisionResponse(conn, resp)
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, _ = io.CopyN(io.Discard, conn, 64*1024)
}

func lookupUnixGroupID(name string) (int, error) {
	grp, err := user.LookupGroup(name)
	if err != nil {
		return -1, err
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil || gid < 0 {
		return -1, fmt.Errorf("invalid gid %q for group %q", grp.Gid, name)
	}
	return gid, nil
}

// resolveAndVerifyProvisionSocketPath validates socketPath using descriptor-relative
// openat(O_NOFOLLOW) traversal from "/" so symlinks in any ancestor or leaf fail closed.
// Existing non-socket files and active Unix listeners fail closed; stale sockets are
// removed ONLY when probing fails specifically with ECONNREFUSED.
func resolveAndVerifyProvisionSocketPath(socketPath string) (string, error) {
	if strings.TrimSpace(socketPath) == "" || strings.IndexByte(socketPath, 0) >= 0 {
		return "", fmt.Errorf("%w: empty or NUL-containing socket path", ErrSocketPath)
	}
	if strings.HasSuffix(socketPath, string(os.PathSeparator)) {
		return "", fmt.Errorf("%w: socket path cannot end with separator", ErrSocketPath)
	}

	var rawSegs []string
	if filepath.IsAbs(socketPath) {
		rawSegs = splitPathSegments(socketPath)
	} else {
		wd, err := syscall.Getwd()
		if err != nil {
			return "", fmt.Errorf("%w: resolve cwd: %v", ErrSocketPath, err)
		}
		rawSegs = append(splitPathSegments(wd), splitPathSegments(socketPath)...)
	}
	if len(rawSegs) == 0 {
		return "", fmt.Errorf("%w: empty socket path", ErrSocketPath)
	}
	for _, seg := range rawSegs {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: dot traversal segment forbidden", ErrSocketPath)
		}
	}

	absPath := string(os.PathSeparator) + filepath.Join(rawSegs...)
	if len(absPath) > maxUnixSocketPathLen {
		return "", fmt.Errorf("%w: socket path length %d exceeds %d bytes", ErrSocketPath, len(absPath), maxUnixSocketPathLen)
	}

	dirFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dirFD, err := openNoEINTR(string(os.PathSeparator), dirFlags, 0)
	if err != nil {
		return "", fmt.Errorf("%w: open root: %v", ErrSocketPath, err)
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
				return "", fmt.Errorf("%w: %w", ErrSocketPath, ErrSymlinkPath)
			}
			if errors.Is(err, syscall.ENOTDIR) {
				probeFD, probeErr := openatNoEINTR(dirFD, seg, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
				if probeErr == nil {
					_ = syscall.Close(probeFD)
				} else if errors.Is(probeErr, syscall.ELOOP) {
					return "", fmt.Errorf("%w: %w", ErrSocketPath, ErrSymlinkPath)
				}
			}
			return "", fmt.Errorf("%w: verify parent directory: %v", ErrSocketPath, err)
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
		return "", fmt.Errorf("%w: path already exists and is not a Unix socket", ErrSocketPath)
	case errors.Is(err, syscall.ENOENT):
		return absPath, nil
	case errors.Is(err, syscall.ELOOP):
		return "", fmt.Errorf("%w: %w", ErrSocketPath, ErrSymlinkPath)
	case errors.Is(err, syscall.ENXIO):
		// ENXIO on O_NOFOLLOW|O_NONBLOCK open indicates a Unix domain socket.
		fi, lstatErr := os.Lstat(absPath)
		if lstatErr != nil {
			if errors.Is(lstatErr, os.ErrNotExist) {
				return absPath, nil
			}
			return "", fmt.Errorf("%w: lstat existing socket: %v", ErrSocketPath, lstatErr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: %w", ErrSocketPath, ErrSymlinkPath)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return "", fmt.Errorf("%w: path is not a Unix socket", ErrSocketPath)
		}
		probeConn, dialErr := net.DialTimeout("unix", absPath, 100*time.Millisecond)
		if dialErr == nil {
			_ = probeConn.Close()
			return "", fmt.Errorf("%w: provision socket is already active", ErrSocketPath)
		}
		if errors.Is(dialErr, syscall.ENOENT) {
			return absPath, nil
		}
		// Stale socket cleanup is permitted ONLY on ECONNREFUSED.
		if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return "", fmt.Errorf("%w: probe existing socket: %v", ErrSocketPath, dialErr)
		}
		if rmErr := os.Remove(absPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return "", fmt.Errorf("%w: remove stale socket: %v", ErrSocketPath, rmErr)
		}
		return absPath, nil
	default:
		return "", fmt.Errorf("%w: inspect socket leaf: %v", ErrSocketPath, err)
	}
}

// bindProvisionUnixSocket binds a Unix socket with target mode (default 0660) and optional
// group ownership atomically inside a 0700 staging directory before renaming into absPath
// so there is never a window with overly permissive mode or wrong group.
func bindProvisionUnixSocket(
	absPath string,
	mode os.FileMode,
	targetGID int,
	chownFn func(path string, uid, gid int) error,
) (*net.UnixListener, os.FileInfo, error) {
	parentDir := filepath.Dir(absPath)

	var randBuf [6]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return nil, nil, fmt.Errorf("generate staging socket name: %w", err)
	}
	stageDir := filepath.Join(parentDir, ".ps-"+hex.EncodeToString(randBuf[:]))
	stageSock := filepath.Join(stageDir, "s")

	if len(stageSock) <= maxUnixSocketPathLen-2 {
		if err := os.Mkdir(stageDir, 0o700); err == nil {
			if err := os.Chmod(stageDir, 0o700); err != nil {
				_ = os.Remove(stageDir)
				return nil, nil, fmt.Errorf("chmod staging socket dir 0700: %w", err)
			}
			ln, err := net.Listen("unix", stageSock)
			if err != nil {
				_ = os.Remove(stageDir)
				return nil, nil, fmt.Errorf("listen staging provision socket: %w", err)
			}
			ul, ok := ln.(*net.UnixListener)
			if !ok {
				_ = ln.Close()
				_ = os.Remove(stageSock)
				_ = os.Remove(stageDir)
				return nil, nil, fmt.Errorf("%w: unexpected listener type", ErrSocketPath)
			}
			ul.SetUnlinkOnClose(false)

			if targetGID >= 0 {
				if err := chownFn(stageSock, -1, targetGID); err != nil {
					_ = ul.Close()
					_ = os.Remove(stageSock)
					_ = os.Remove(stageDir)
					return nil, nil, fmt.Errorf("chown staging provision socket group %d: %w", targetGID, err)
				}
			}
			if err := os.Chmod(stageSock, mode); err != nil {
				_ = ul.Close()
				_ = os.Remove(stageSock)
				_ = os.Remove(stageDir)
				return nil, nil, fmt.Errorf("chmod staging provision socket %04o: %w", mode, err)
			}
			if err := os.Rename(stageSock, absPath); err != nil {
				_ = ul.Close()
				_ = os.Remove(stageSock)
				_ = os.Remove(stageDir)
				return nil, nil, fmt.Errorf("publish provision socket: %w", err)
			}
			_ = os.Remove(stageDir)

			fi, err := verifyBoundProvisionSocket(absPath, mode)
			if err != nil {
				_ = ul.Close()
				_ = os.Remove(absPath)
				return nil, nil, err
			}
			return ul, fi, nil
		}
	}

	// Fallback when path length leaves no room for a staging directory:
	// bind under serialized 0077 umask, chown group, then chmod target mode.
	socketBindMu.Lock()
	oldUmask := syscall.Umask(0o077)
	ln, err := net.Listen("unix", absPath)
	syscall.Umask(oldUmask)
	socketBindMu.Unlock()
	if err != nil {
		return nil, nil, fmt.Errorf("listen provision socket: %w", err)
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		_ = os.Remove(absPath)
		return nil, nil, fmt.Errorf("%w: unexpected listener type", ErrSocketPath)
	}
	ul.SetUnlinkOnClose(false)

	if targetGID >= 0 {
		if err := chownFn(absPath, -1, targetGID); err != nil {
			_ = ul.Close()
			_ = os.Remove(absPath)
			return nil, nil, fmt.Errorf("chown provision socket group %d: %w", targetGID, err)
		}
	}
	if err := os.Chmod(absPath, mode); err != nil {
		_ = ul.Close()
		_ = os.Remove(absPath)
		return nil, nil, fmt.Errorf("chmod provision socket %04o: %w", mode, err)
	}
	fi, err := verifyBoundProvisionSocket(absPath, mode)
	if err != nil {
		_ = ul.Close()
		_ = os.Remove(absPath)
		return nil, nil, err
	}
	return ul, fi, nil
}

func verifyBoundProvisionSocket(absPath string, wantMode os.FileMode) (os.FileInfo, error) {
	fi, err := os.Lstat(absPath)
	if err != nil {
		return nil, fmt.Errorf("lstat bound provision socket: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %w", ErrSocketPath, ErrSymlinkPath)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return nil, fmt.Errorf("%w: bound path is not a Unix socket", ErrSocketPath)
	}
	if fi.Mode().Perm() != wantMode {
		return nil, fmt.Errorf("%w: bound provision socket mode %04o != %04o", ErrSocketPath, fi.Mode().Perm(), wantMode)
	}
	return fi, nil
}

func removeOwnedProvisionSocket(absPath string, owned os.FileInfo) error {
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
