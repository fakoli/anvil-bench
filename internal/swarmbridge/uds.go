package swarmbridge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	// MaxUnixSocketPathBytes is the portable POSIX sun_path limit for AF_UNIX sockets.
	MaxUnixSocketPathBytes = 104

	// DefaultUDSStateHost is the loopback Host header sent over per-sandbox state.sock
	// so anvil-rs web (bound to 127.0.0.1:18472 inside the guest) accepts the Host check.
	DefaultUDSStateHost = "127.0.0.1:18472"

	// DefaultUDSSwarmHost is the loopback Host header sent over per-sandbox swarm.sock.
	DefaultUDSSwarmHost = "127.0.0.1:18473"

	// linuxOPath opens an inode reference without opening the target object itself
	// (010000000 octal == 0x200000 on Linux amd64/arm64/386/arm/riscv64). Combined
	// with O_NOFOLLOW|O_CLOEXEC it lets us pin the exact leaf inode relative to an
	// openat-walked dirFD, inspect S_IFSOCK via fstat(2), and dial /proc/self/fd/<fd>
	// with zero verification-to-dial pathname TOCTOU window.
	linuxOPath = 0x200000
)

// ErrForbiddenSocketPath indicates a unix:// upstream violated path safety rules
// (outside AllowedSocketRoots, symlink ancestor/leaf, non-socket leaf, traversal,
// or >104-byte path) and MUST fail closed with HTTP 403.
var ErrForbiddenSocketPath = errors.New("swarmbridge: forbidden unix socket path")

// DefaultAllowedSocketRoots returns a fresh copy of the default allowed host
// Unix domain socket root directories (Track B per-sandbox and Track A operator).
func DefaultAllowedSocketRoots() []string {
	return []string{
		"/run/anvil-bench/sandboxes",
		"/run/anvil-bench/operator",
	}
}

type upstreamKind int

const (
	upstreamLoopbackHTTP upstreamKind = iota
	upstreamUnixSocket
)

type resolvedUpstream struct {
	kind       upstreamKind
	urlHost    string // http.Request.URL.Host (unique pool key for UDS, 127.0.0.1:<port> for HTTP)
	httpHost   string // http.Request.Host header on the wire
	socketPath string // verified absolute AF_UNIX path when kind == upstreamUnixSocket
}

type udsDialContextKey struct{}

type udsDialTarget struct {
	socketPath string
	poolAddr   string
}

func withUDSDialTarget(ctx context.Context, target udsDialTarget) context.Context {
	return context.WithValue(ctx, udsDialContextKey{}, target)
}

func udsDialTargetFromContext(ctx context.Context) (udsDialTarget, bool) {
	if ctx == nil {
		return udsDialTarget{}, false
	}
	t, ok := ctx.Value(udsDialContextKey{}).(udsDialTarget)
	return t, ok
}

func udsPoolHost(socketPath string) string {
	sum := sha256.Sum256([]byte(socketPath))
	return "uds-" + hex.EncodeToString(sum[:16]) + ".anvil.invalid"
}

func (u resolvedUpstream) buildRequest(
	ctx context.Context,
	method string,
	path string,
	rawQuery string,
	bodyReader *bytesReaderOrNil,
) (*http.Request, error) {
	reqCtx := ctx
	if u.kind == upstreamUnixSocket {
		reqCtx = withUDSDialTarget(ctx, udsDialTarget{
			socketPath: u.socketPath,
			poolAddr:   u.urlHost + ":80",
		})
	}

	targetURL := &url.URL{
		Scheme:   "http",
		Host:     u.urlHost,
		Path:     path,
		RawQuery: rawQuery,
	}

	var req *http.Request
	var err error
	if bodyReader != nil && bodyReader.Len() > 0 {
		req, err = http.NewRequestWithContext(reqCtx, method, targetURL.String(), bodyReader)
		if err != nil {
			return nil, err
		}
		req.ContentLength = int64(bodyReader.Len())
	} else {
		req, err = http.NewRequestWithContext(reqCtx, method, targetURL.String(), nil)
		if err != nil {
			return nil, err
		}
		req.ContentLength = 0
	}
	req.Host = u.httpHost
	return req, nil
}

func normalizeAllowedSocketRoots(roots []string) ([]string, error) {
	if len(roots) == 0 {
		return DefaultAllowedSocketRoots(), nil
	}
	out := make([]string, 0, len(roots))
	seen := make(map[string]struct{}, len(roots))
	for _, raw := range roots {
		if raw == "" || strings.TrimSpace(raw) != raw || !utf8.ValidString(raw) || hasControlChars(raw) {
			return nil, fmt.Errorf("%w: invalid AllowedSocketRoots entry %q", ErrInvalidConfig, raw)
		}
		if raw[0] != '/' || strings.Contains(raw, "\\") || strings.Contains(raw, "//") {
			return nil, fmt.Errorf("%w: AllowedSocketRoots entry must be a clean absolute path: %q", ErrInvalidConfig, raw)
		}
		for _, seg := range splitPathSegments(raw) {
			if seg == "." || seg == ".." {
				return nil, fmt.Errorf("%w: AllowedSocketRoots entry must not contain dot segments: %q", ErrInvalidConfig, raw)
			}
		}
		clean := filepath.Clean(raw)
		if clean == "/" || clean == "." {
			return nil, fmt.Errorf("%w: AllowedSocketRoots entry must not be filesystem root", ErrInvalidConfig)
		}
		if _, dup := seen[clean]; !dup {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: AllowedSocketRoots must not be empty", ErrInvalidConfig)
	}
	return out, nil
}

func normalizeUDSHost(raw, fallback, field string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	u, err := ValidateLoopbackURL("http://" + raw)
	if err != nil {
		return "", fmt.Errorf("%w: %s must be 127.0.0.1:<port>: %v", ErrInvalidConfig, field, err)
	}
	return u.Host, nil
}

// ValidateUnixSocketURL parses and syntactically validates a unix:// upstream URL
// against allowedRoots and POSIX's 104-byte AF_UNIX path limit.
func ValidateUnixSocketURL(raw string, allowedRoots []string) (string, error) {
	if raw == "" || !utf8.ValidString(raw) {
		return "", fmt.Errorf("%w: empty or invalid UTF-8 unix upstream URL", ErrForbiddenSocketPath)
	}
	if strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("%w: unix upstream URL must not have surrounding whitespace", ErrForbiddenSocketPath)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f || c == '\\' {
			return "", fmt.Errorf("%w: unix upstream URL contains forbidden byte", ErrForbiddenSocketPath)
		}
	}
	if !strings.HasPrefix(raw, "unix:///") {
		return "", fmt.Errorf("%w: unix upstream URL must start with unix:///", ErrForbiddenSocketPath)
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: parse unix URL: %v", ErrForbiddenSocketPath, err)
	}
	if u.Scheme != "unix" || u.Host != "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return "", fmt.Errorf("%w: unix upstream URL must contain only an absolute path", ErrForbiddenSocketPath)
	}

	sockPath := strings.TrimPrefix(raw, "unix://")
	if sockPath != u.Path || strings.Contains(sockPath, "%") {
		return "", fmt.Errorf("%w: percent-encoding is forbidden in unix socket path", ErrForbiddenSocketPath)
	}

	if err := validateUnixSocketPathSyntax(sockPath, allowedRoots); err != nil {
		return "", err
	}
	return sockPath, nil
}

func validateUnixSocketPathSyntax(sockPath string, allowedRoots []string) error {
	if sockPath == "" || sockPath[0] != '/' || strings.HasSuffix(sockPath, "/") {
		return fmt.Errorf("%w: unix socket path must be a non-trailing absolute path", ErrForbiddenSocketPath)
	}
	if strings.Contains(sockPath, "//") || strings.Contains(sockPath, "\\") || hasControlChars(sockPath) {
		return fmt.Errorf("%w: unix socket path contains forbidden sequence", ErrForbiddenSocketPath)
	}
	segs := splitPathSegments(sockPath)
	if len(segs) == 0 {
		return fmt.Errorf("%w: empty unix socket path", ErrForbiddenSocketPath)
	}
	for _, seg := range segs {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: dot traversal segment forbidden in unix socket path", ErrForbiddenSocketPath)
		}
	}
	if len(sockPath) > MaxUnixSocketPathBytes {
		return fmt.Errorf("%w: unix socket path length %d exceeds %d bytes", ErrForbiddenSocketPath, len(sockPath), MaxUnixSocketPathBytes)
	}
	if !isUnderAllowedSocketRoot(sockPath, allowedRoots) {
		return fmt.Errorf("%w: unix socket path is outside AllowedSocketRoots", ErrForbiddenSocketPath)
	}
	return nil
}

func isUnderAllowedSocketRoot(sockPath string, allowedRoots []string) bool {
	for _, root := range allowedRoots {
		prefix := root + "/"
		if strings.HasPrefix(sockPath, prefix) && len(sockPath) > len(prefix) {
			return true
		}
	}
	return false
}

// VerifyUnixSocketPath validates sockPath against allowedRoots and performs a
// descriptor-relative openat(O_NOFOLLOW) component traversal from "/" verifying
// that every ancestor is a real directory (never a symlink) and that the leaf
// entry is an actual AF_UNIX socket via O_PATH|O_NOFOLLOW + fstat(S_IFSOCK),
// rejecting symlinks, regular files, dirs, and FIFOs fail-closed with
// ErrForbiddenSocketPath. Missing ancestors or leaf strictly inside allowedRoots
// return ErrUpstreamUnavailable.
func VerifyUnixSocketPath(sockPath string, allowedRoots []string) error {
	leafFD, err := openPinnedUnixSocket(sockPath, allowedRoots)
	if err != nil {
		return err
	}
	_ = syscall.Close(leafFD)
	return nil
}

// openPinnedUnixSocket validates sockPath against allowedRoots, traverses every
// ancestor component from "/" using openat(O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),
// opens the leaf relative to dirFD using openat(O_PATH|O_NOFOLLOW|O_CLOEXEC),
// verifies S_IFSOCK strictly via fstat(leafFD) (zero pathname Lstat fallback),
// and returns the pinned leafFD for race-free dialing via /proc/self/fd/<leafFD>.
// Caller MUST close the returned fd.
func openPinnedUnixSocket(sockPath string, allowedRoots []string) (int, error) {
	if err := validateUnixSocketPathSyntax(sockPath, allowedRoots); err != nil {
		return -1, err
	}

	segs := splitPathSegments(sockPath)
	// The sandbox parent permits traversal (0711), never directory listing.
	dirFlags := linuxOPath | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dirFD, err := openNoEINTR("/", dirFlags, 0)
	if err != nil {
		return -1, fmt.Errorf("%w: open root directory: %v", ErrForbiddenSocketPath, err)
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()

	for _, seg := range segs[:len(segs)-1] {
		nextFD, openErr := openatNoEINTR(dirFD, seg, dirFlags, 0)
		if openErr != nil {
			if errors.Is(openErr, syscall.ENOENT) {
				return -1, fmt.Errorf("%w: socket parent directory not ready", ErrUpstreamUnavailable)
			}
			if errors.Is(openErr, syscall.ELOOP) {
				return -1, fmt.Errorf("%w: symlink forbidden in unix socket ancestor", ErrForbiddenSocketPath)
			}
			if errors.Is(openErr, syscall.ENOTDIR) {
				probeFD, probeErr := openatNoEINTR(dirFD, seg, linuxOPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
				if probeErr == nil {
					var st syscall.Stat_t
					isLink := syscall.Fstat(probeFD, &st) == nil && (st.Mode&syscall.S_IFMT) == syscall.S_IFLNK
					_ = syscall.Close(probeFD)
					if isLink {
						return -1, fmt.Errorf("%w: symlink forbidden in unix socket ancestor", ErrForbiddenSocketPath)
					}
				} else if errors.Is(probeErr, syscall.ELOOP) {
					return -1, fmt.Errorf("%w: symlink forbidden in unix socket ancestor", ErrForbiddenSocketPath)
				}
				return -1, fmt.Errorf("%w: non-directory ancestor in unix socket path", ErrForbiddenSocketPath)
			}
			return -1, fmt.Errorf("%w: verify unix socket ancestor: %v", ErrForbiddenSocketPath, openErr)
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}

	lastSeg := segs[len(segs)-1]
	leafFlags := linuxOPath | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	leafFD, leafErr := openatNoEINTR(dirFD, lastSeg, leafFlags, 0)
	if leafErr != nil {
		if errors.Is(leafErr, syscall.ENOENT) {
			return -1, fmt.Errorf("%w: unix socket not present", ErrUpstreamUnavailable)
		}
		if errors.Is(leafErr, syscall.ELOOP) {
			return -1, fmt.Errorf("%w: symlink forbidden at unix socket leaf", ErrForbiddenSocketPath)
		}
		return -1, fmt.Errorf("%w: open unix socket leaf: %v", ErrForbiddenSocketPath, leafErr)
	}

	var leafStat syscall.Stat_t
	if err := syscall.Fstat(leafFD, &leafStat); err != nil {
		_ = syscall.Close(leafFD)
		return -1, fmt.Errorf("%w: fstat unix socket leaf: %v", ErrForbiddenSocketPath, err)
	}
	switch leafStat.Mode & syscall.S_IFMT {
	case syscall.S_IFSOCK:
		return leafFD, nil
	case syscall.S_IFLNK:
		_ = syscall.Close(leafFD)
		return -1, fmt.Errorf("%w: symlink forbidden at unix socket leaf", ErrForbiddenSocketPath)
	default:
		_ = syscall.Close(leafFD)
		return -1, fmt.Errorf("%w: target path is not a Unix domain socket", ErrForbiddenSocketPath)
	}
}

func dialPinnedUnixSocket(ctx context.Context, dialer *net.Dialer, sockPath string, allowedRoots []string) (net.Conn, error) {
	leafFD, err := openPinnedUnixSocket(sockPath, allowedRoots)
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Close(leafFD) }()
	return dialer.DialContext(ctx, "unix", "/proc/self/fd/"+strconv.Itoa(leafFD))
}

func (b *Bridge) resolveUpstream(rawUpstream string, service backendService) (resolvedUpstream, error) {
	if strings.HasPrefix(rawUpstream, "unix://") {
		sockPath, err := ValidateUnixSocketURL(rawUpstream, b.allowedSocketRoots)
		if err != nil {
			return resolvedUpstream{}, err
		}
		if err := VerifyUnixSocketPath(sockPath, b.allowedSocketRoots); err != nil {
			return resolvedUpstream{}, err
		}
		httpHost := b.udsStateHost
		if service == serviceSwarm {
			httpHost = b.udsSwarmHost
		}
		return resolvedUpstream{
			kind:       upstreamUnixSocket,
			urlHost:    udsPoolHost(sockPath),
			httpHost:   httpHost,
			socketPath: sockPath,
		}, nil
	}

	upstreamBase, err := ValidateLoopbackURL(rawUpstream)
	if err != nil {
		return resolvedUpstream{}, err
	}
	return resolvedUpstream{
		kind:     upstreamLoopbackHTTP,
		urlHost:  upstreamBase.Host,
		httpHost: upstreamBase.Host,
	}, nil
}

func newUpstreamTransport(
	dialTimeout time.Duration,
	responseHeaderTimeout time.Duration,
	isSSE bool,
	allowedRoots []string,
) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	rootsCopy := append([]string(nil), allowedRoots...)
	return &http.Transport{
		Proxy: nil, // Never consult ambient HTTP_PROXY/HTTPS_PROXY env vars for bench upstreams.
		DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			if target, ok := udsDialTargetFromContext(ctx); ok {
				if addr != target.poolAddr {
					return nil, fmt.Errorf("%w: dial target mismatch", ErrForbiddenSocketPath)
				}
				return dialPinnedUnixSocket(ctx, dialer, target.socketPath, rootsCopy)
			}
			if err := validateLoopbackDialAddr(addr); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		ForceAttemptHTTP2:      false,
		DisableCompression:     isSSE,
		MaxIdleConns:           64,
		MaxIdleConnsPerHost:    16,
		IdleConnTimeout:        60 * time.Second,
		ResponseHeaderTimeout:  responseHeaderTimeout,
		ExpectContinueTimeout:  1 * time.Second,
		MaxResponseHeaderBytes: DefaultMaxResponseHeaderBytes,
	}
}

func splitPathSegments(p string) []string {
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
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
