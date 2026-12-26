package egress

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/fakoli/anvil-bench/internal/config"
)

// Transport constants mirroring contracts/bench-manifest.schema.json.
const (
	TransportUnixSocket = config.EgressTransportUnixSocket // "unix-socket" (default)
	TransportHostBridge = config.EgressTransportHostBridge // "host-bridge" (optional)

	DefaultUnixSocketMode os.FileMode = 0o660

	// maxUnixSocketPathLen is the portable sun_path budget for configured
	// socket paths (BSD/macOS sockaddr_un holds 104 bytes).
	maxUnixSocketPathLen = 104
	// linuxSunPathMax is the Linux sun_path limit (108 bytes incl. NUL) used
	// only for internal staging paths.
	linuxSunPathMax = 107
	// unixSocketURLPrefix is the optional manifest scheme (unix:///abs/path).
	unixSocketURLPrefix = "unix://"
	// staleSocketProbeTimeout bounds the liveness probe of an existing socket.
	staleSocketProbeTimeout = 250 * time.Millisecond

	// DefaultMaxConcurrentTunnels bounds simultaneous CONNECT tunnels so a
	// flood cannot exhaust file descriptors; saturation returns HTTP 503.
	DefaultMaxConcurrentTunnels = 512
	// MaxDialCandidates caps how many validated A/AAAA addresses are dialed
	// for a single request, all within one overall DialTimeout budget.
	MaxDialCandidates = 4

	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = 1 * time.Second

	DefaultDialTimeout           = 10 * time.Second
	DefaultReadHeaderTimeout     = 10 * time.Second
	DefaultResponseHeaderTimeout = 30 * time.Second
	DefaultIdleTimeout           = 60 * time.Second
	DefaultTunnelIdleTimeout     = 5 * time.Minute
	DefaultMaxHeaderBytes        = 64 << 10 // 64 KiB
)

// DialFunc dials an outbound TCP connection to an already-validated IP literal
// address (never a DNS hostname).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Config configures the SSRF-hardened egress proxy.
type Config struct {
	// Transport selects "unix-socket" (default) or "host-bridge".
	Transport string

	// BindAddr is an absolute Unix socket path in "unix-socket" mode or a
	// literal IP:port address (never "localhost") in "host-bridge" mode.
	BindAddr string

	// AllowedPorts restricts destination ports. Must be a subset of {80, 443};
	// defaults to {80, 443} when empty.
	AllowedPorts []int

	// AllowDirectRegistries MUST be false (D001). Setting true fails closed.
	AllowDirectRegistries bool

	// AllowedPeerIPs is required and must be non-empty in "host-bridge" mode.
	// Ignored in "unix-socket" mode where kernel 0660 permissions control access.
	AllowedPeerIPs []string

	// SocketGroup optionally names the Unix group (or numeric GID) granted
	// access to the 0660 socket in "unix-socket" mode. The group is applied
	// inside a 0700 staging directory before the socket is published.
	SocketGroup string

	// MaxConcurrentTunnels bounds simultaneous CONNECT tunnels (default 512).
	// Requests beyond the limit fail fast with HTTP 503.
	MaxConcurrentTunnels int

	// Resolver injects DNS A/AAAA resolution (defaults to net.DefaultResolver).
	Resolver Resolver

	// DialContext injects outbound TCP dialing of validated IP literals
	// (defaults to a net.Dialer configured with DialTimeout).
	DialContext DialFunc

	// LogOutput receives single-line structured JSON access logs (defaults to
	// os.Stderr). Never includes query strings, tokens, cookies, or headers.
	LogOutput io.Writer

	// Optional timeout and header size bounds. DialTimeout is the overall
	// budget for dialing up to MaxDialCandidates addresses of one target.
	DialTimeout           time.Duration
	DNSLookupTimeout      time.Duration
	ReadHeaderTimeout     time.Duration
	ResponseHeaderTimeout time.Duration
	IdleTimeout           time.Duration
	TunnelIdleTimeout     time.Duration
	MaxHeaderBytes        int
}

// ConfigFromManifest builds an egress Config from the unified manifest's
// egress section and an optional peer IP allowlist (e.g. from ALLOWED_PEER_IPS).
func ConfigFromManifest(cfg config.EgressConfig, allowedPeerIPs []string) Config {
	return Config{
		Transport:             cfg.Transport,
		BindAddr:              cfg.BindAddr,
		AllowedPorts:          append([]int(nil), cfg.AllowedPorts...),
		AllowDirectRegistries: cfg.AllowDirectRegistries,
		AllowedPeerIPs:        append([]string(nil), allowedPeerIPs...),
	}
}

// AccessLogEntry is the secret-free structured JSON record written for every
// allowed or denied egress request. It intentionally omits URL paths, query
// strings, userinfo, tokens, cookies, and raw headers.
type AccessLogEntry struct {
	Timestamp  string `json:"timestamp"`
	Method     string `json:"method"`
	Transport  string `json:"transport"`
	Peer       string `json:"peer,omitempty"`
	DestHost   string `json:"dest_host,omitempty"`
	DestPort   int    `json:"dest_port"`
	ResolvedIP string `json:"resolved_ip,omitempty"`
	Action     string `json:"action"`
	StatusCode int    `json:"status_code"`
	DenyReason string `json:"deny_reason,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// Proxy is the host-local SSRF-hardened HTTP forward and CONNECT egress proxy.
type Proxy struct {
	cfg           Config
	filter        *Filter
	peerAllowlist *PeerAllowlist
	dialFn        DialFunc
	transport     *http.Transport
	server        *http.Server

	logMu  sync.Mutex
	logOut io.Writer

	// tunnelSem bounds concurrent CONNECT tunnels (MaxConcurrentTunnels).
	tunnelSem chan struct{}

	// lookupGroup and chownFn are injectable for tests.
	lookupGroup func(name string) (int, error)
	chownFn     func(path string, uid, gid int) error

	mu                sync.Mutex
	listener          net.Listener
	createdSocket     string
	createdSocketInfo os.FileInfo
	activeConns       map[net.Conn]struct{}
	closed            bool
	tunnelWG          sync.WaitGroup
}

type dialTargetContextKey struct{}

type resolvedDialContext struct {
	target   *Target
	mu       sync.Mutex
	dialedIP string
}

func (r *resolvedDialContext) setDialedIP(ip string) {
	r.mu.Lock()
	r.dialedIP = ip
	r.mu.Unlock()
}

func (r *resolvedDialContext) getDialedIP() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dialedIP
}

// New validates cfg strictly (failing closed on allow_direct_registries: true,
// empty ALLOWED_PEER_IPS in host-bridge mode, invalid ports, or invalid bind
// addresses) and constructs a ready-to-serve Proxy.
func New(cfg Config) (*Proxy, error) {
	if cfg.AllowDirectRegistries {
		return nil, ErrDirectRegistriesForbidden
	}

	if strings.TrimSpace(cfg.Transport) == "" {
		cfg.Transport = TransportUnixSocket
	}

	var peerAllowlist *PeerAllowlist
	switch cfg.Transport {
	case TransportUnixSocket:
		normalized, err := NormalizeUnixSocketPath(cfg.BindAddr)
		if err != nil {
			return nil, err
		}
		cfg.BindAddr = normalized
		if cfg.SocketGroup != strings.TrimSpace(cfg.SocketGroup) || strings.ContainsAny(cfg.SocketGroup, "/:\x00") {
			return nil, fmt.Errorf("%w: invalid socket group %q", ErrInvalidBindAddr, cfg.SocketGroup)
		}
	case TransportHostBridge:
		if err := validateBridgeBindAddr(cfg.BindAddr); err != nil {
			return nil, err
		}
		al, err := NewPeerAllowlist(cfg.AllowedPeerIPs)
		if err != nil {
			return nil, err
		}
		peerAllowlist = al
	default:
		return nil, fmt.Errorf("%w: %q (must be %q or %q)", ErrInvalidTransport, cfg.Transport, TransportUnixSocket, TransportHostBridge)
	}

	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.DNSLookupTimeout <= 0 {
		cfg.DNSLookupTimeout = DefaultDNSLookupTimeout
	}
	if cfg.ReadHeaderTimeout <= 0 {
		cfg.ReadHeaderTimeout = DefaultReadHeaderTimeout
	}
	if cfg.ResponseHeaderTimeout <= 0 {
		cfg.ResponseHeaderTimeout = DefaultResponseHeaderTimeout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.TunnelIdleTimeout <= 0 {
		cfg.TunnelIdleTimeout = DefaultTunnelIdleTimeout
	}
	if cfg.MaxHeaderBytes <= 0 {
		cfg.MaxHeaderBytes = DefaultMaxHeaderBytes
	}
	if cfg.MaxConcurrentTunnels <= 0 {
		cfg.MaxConcurrentTunnels = DefaultMaxConcurrentTunnels
	}

	filter, err := NewFilter(cfg.AllowedPorts, cfg.Resolver, cfg.DNSLookupTimeout)
	if err != nil {
		return nil, err
	}

	dialFn := cfg.DialContext
	if dialFn == nil {
		d := &net.Dialer{
			Timeout:   cfg.DialTimeout,
			KeepAlive: 30 * time.Second,
		}
		dialFn = d.DialContext
	}

	logOut := cfg.LogOutput
	if logOut == nil {
		logOut = os.Stderr
	}

	p := &Proxy{
		cfg:           cfg,
		filter:        filter,
		peerAllowlist: peerAllowlist,
		dialFn:        dialFn,
		logOut:        logOut,
		tunnelSem:     make(chan struct{}, cfg.MaxConcurrentTunnels),
		lookupGroup:   lookupSocketGroupGID,
		chownFn:       os.Lchown,
		activeConns:   make(map[net.Conn]struct{}),
	}

	// Upstream HTTP transport:
	// - DisableKeepAlives prevents reusing upstream sockets across DNS changes.
	// - Proxy is nil so ambient HTTP_PROXY/HTTPS_PROXY never create a proxy loop.
	// - DialContext ignores addr and dials ONLY validated public unicast IP literals.
	p.transport = &http.Transport{
		Proxy:                  nil,
		DialContext:            p.dialValidatedFromContext,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		ForceAttemptHTTP2:      false,
		ResponseHeaderTimeout:  cfg.ResponseHeaderTimeout,
		IdleConnTimeout:        cfg.IdleTimeout,
		MaxResponseHeaderBytes: int64(cfg.MaxHeaderBytes),
	}

	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
		TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
	}

	return p, nil
}

// Config returns a defensive copy of the proxy's effective configuration.
func (p *Proxy) Config() Config {
	cp := p.cfg
	cp.AllowedPorts = append([]int(nil), p.cfg.AllowedPorts...)
	cp.AllowedPeerIPs = append([]string(nil), p.cfg.AllowedPeerIPs...)
	return cp
}

// Filter returns the proxy's SSRF destination filter.
func (p *Proxy) Filter() *Filter {
	return p.filter
}

// Listen binds the configured Unix domain socket (mode 0660) or host-bridge
// TCP listener without starting the accept loop yet.
func (p *Proxy) Listen() (net.Listener, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil, errors.New("egress: proxy is closed")
	}
	if p.listener != nil {
		return p.listener, nil
	}

	switch p.cfg.Transport {
	case TransportUnixSocket:
		ln, info, err := p.bindUnixSocket(p.cfg.BindAddr, DefaultUnixSocketMode)
		if err != nil {
			return nil, err
		}
		p.listener = ln
		p.createdSocket = p.cfg.BindAddr
		p.createdSocketInfo = info
		return ln, nil

	case TransportHostBridge:
		ln, err := net.Listen("tcp", p.cfg.BindAddr)
		if err != nil {
			return nil, fmt.Errorf("egress: listen host-bridge %s: %w", p.cfg.BindAddr, err)
		}
		p.listener = ln
		return ln, nil

	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidTransport, p.cfg.Transport)
	}
}

// Addr returns the bound listener address, or nil if not listening yet.
func (p *Proxy) Addr() net.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listener == nil {
		return nil
	}
	return p.listener.Addr()
}

// Serve serves proxy requests on ln until Shutdown or Close is called.
func (p *Proxy) Serve(ln net.Listener) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return errors.New("egress: proxy is closed")
	}
	if p.listener == nil {
		p.listener = ln
	}
	p.mu.Unlock()

	err := p.server.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ListenAndServe binds the configured listener and serves proxy requests.
func (p *Proxy) ListenAndServe() error {
	ln, err := p.Listen()
	if err != nil {
		return err
	}
	return p.Serve(ln)
}

// Shutdown gracefully shuts down the HTTP server, closes any pre-Serve bound
// listener, terminates active CONNECT tunnels, waits for tunnel goroutines
// within ctx, and removes any created UDS.
func (p *Proxy) Shutdown(ctx context.Context) error {
	p.mu.Lock()
	p.closed = true
	ln := p.listener
	p.listener = nil
	socketPath := p.createdSocket
	p.createdSocket = ""
	socketInfo := p.createdSocketInfo
	p.createdSocketInfo = nil
	p.mu.Unlock()

	srvErr := p.server.Shutdown(ctx)
	var lnErr error
	if ln != nil {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			lnErr = err
		}
	}
	p.closeActiveConns()
	p.transport.CloseIdleConnections()

	done := make(chan struct{})
	go func() {
		p.tunnelWG.Wait()
		close(done)
	}()

	var waitErr error
	select {
	case <-done:
	case <-ctx.Done():
		waitErr = ctx.Err()
	}

	if socketPath != "" {
		removeOwnedUnixSocket(socketPath, socketInfo)
	}

	if srvErr != nil {
		return srvErr
	}
	if lnErr != nil {
		return lnErr
	}
	return waitErr
}

// Close immediately closes the proxy listener (even if Serve was never called),
// active tunnels, and UDS file.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	ln := p.listener
	p.listener = nil
	socketPath := p.createdSocket
	p.createdSocket = ""
	socketInfo := p.createdSocketInfo
	p.createdSocketInfo = nil
	p.mu.Unlock()

	srvErr := p.server.Close()
	var lnErr error
	if ln != nil {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			lnErr = err
		}
	}
	p.closeActiveConns()
	p.transport.CloseIdleConnections()
	p.tunnelWG.Wait()

	if socketPath != "" {
		removeOwnedUnixSocket(socketPath, socketInfo)
	}
	if srvErr != nil {
		return srvErr
	}
	return lnErr
}

// tryAcquireTunnelSlot reserves one CONNECT tunnel slot without blocking.
func (p *Proxy) tryAcquireTunnelSlot() bool {
	select {
	case p.tunnelSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (p *Proxy) releaseTunnelSlot() {
	<-p.tunnelSem
}

func (p *Proxy) beginTunnel(clientConn, upstreamConn net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.activeConns[clientConn] = struct{}{}
	p.activeConns[upstreamConn] = struct{}{}
	p.tunnelWG.Add(1)
	return true
}

func (p *Proxy) endTunnel(clientConn, upstreamConn net.Conn) {
	p.mu.Lock()
	delete(p.activeConns, clientConn)
	delete(p.activeConns, upstreamConn)
	p.mu.Unlock()
	_ = clientConn.Close()
	_ = upstreamConn.Close()
	p.tunnelWG.Done()
}

func (p *Proxy) closeActiveConns() {
	p.mu.Lock()
	conns := make([]net.Conn, 0, len(p.activeConns))
	for c := range p.activeConns {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// ServeHTTP handles both HTTP forward proxy requests and CONNECT tunnels.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	peer := sanitizePeerForLog(p.cfg.Transport, r.RemoteAddr)

	if p.cfg.Transport == TransportHostBridge {
		if !p.peerAllowlist.Allows(r.RemoteAddr) {
			w.Header().Set("Connection", "close")
			p.writeDeny(w, r.Method, peer, "", 0, http.StatusForbidden, DenyReasonPeerUnauthorized, start)
			return
		}
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, peer, start)
		return
	}
	p.handleHTTP(w, r, peer, start)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request, peer string, start time.Time) {
	// Bound concurrent tunnels before any DNS lookup or upstream dial so a
	// flood fails fast with 503 instead of exhausting file descriptors.
	if !p.tryAcquireTunnelSlot() {
		w.Header().Set("Retry-After", "1")
		w.Header().Set("Connection", "close")
		p.writeDeny(w, r.Method, peer, "", 0, http.StatusServiceUnavailable, DenyReasonTunnelLimit, start)
		return
	}
	defer p.releaseTunnelSlot()

	if r.URL == nil || r.URL.Scheme != "" || r.URL.User != nil || r.URL.Path != "" || r.URL.RawQuery != "" || r.URL.Fragment != "" {
		p.writeDeny(w, r.Method, peer, "", 0, http.StatusBadRequest, DenyReasonInvalidRequest, start)
		return
	}
	if len(r.Header.Values("Host")) > 1 {
		p.writeDeny(w, r.Method, peer, "", 0, http.StatusBadRequest, DenyReasonInvalidRequest, start)
		return
	}
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 || r.Header.Get("Transfer-Encoding") != "" {
		p.writeDeny(w, r.Method, peer, "", 0, http.StatusBadRequest, DenyReasonInvalidRequest, start)
		return
	}

	authority := strings.TrimSpace(r.URL.Host)
	if authority == "" {
		authority = strings.TrimSpace(r.Host)
	}
	if authority == "" {
		p.writeDeny(w, r.Method, peer, "", 0, http.StatusBadRequest, DenyReasonInvalidRequest, start)
		return
	}

	rawHost, port, denyErr := parseConnectAuthority(authority)
	if denyErr != nil {
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, denyErr.StatusCode, denyErr.Reason, start)
		return
	}

	// Enforce port and host syntax before checking Host header mismatch or DNS.
	if !p.filter.IsAllowedPort(port) {
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, http.StatusForbidden, DenyReasonDisallowedPort, start)
		return
	}
	if _, _, _, hostErr := parseAndValidateHost(rawHost); hostErr != nil {
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, http.StatusBadRequest, DenyReasonInvalidHost, start)
		return
	}

	// Reject Host header smuggling where Host disagrees with CONNECT authority.
	if hdrHostRaw := strings.TrimSpace(r.Host); hdrHostRaw != "" && r.URL.Host != "" {
		hHost, hPort, hErr := parseConnectAuthority(hdrHostRaw)
		if hErr != nil || !canonicalHostPortEqual(rawHost, port, hHost, hPort) {
			p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, http.StatusBadRequest, DenyReasonHostMismatch, start)
			return
		}
	}

	target, err := p.filter.ResolveTarget(r.Context(), rawHost, port)
	if err != nil {
		var de *DenyError
		if errors.As(err, &de) {
			p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, de.StatusCode, de.Reason, start)
			return
		}
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, http.StatusForbidden, DenyReasonDisallowedIP, start)
		return
	}

	upstreamConn, dialedIP, err := p.dialValidatedTarget(r.Context(), target)
	if err != nil {
		p.writeDeny(w, r.Method, peer, target.Host, target.Port, http.StatusBadGateway, DenyReasonDialFailed, start)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		p.writeDeny(w, r.Method, peer, target.Host, target.Port, http.StatusBadGateway, DenyReasonUpstreamFailed, start)
		return
	}

	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		p.logAccess(AccessLogEntry{
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
			Method:     r.Method,
			Transport:  p.cfg.Transport,
			Peer:       peer,
			DestHost:   target.Host,
			DestPort:   target.Port,
			ResolvedIP: dialedIP,
			Action:     "deny",
			StatusCode: http.StatusBadGateway,
			DenyReason: string(DenyReasonUpstreamFailed),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	// Register both connections and increment tunnelWG atomically under p.mu
	// before writing the 200 response or logging so Shutdown/Close always wait
	// for hijacked CONNECT cleanup.
	if !p.beginTunnel(clientConn, upstreamConn) {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		p.logAccess(AccessLogEntry{
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
			Method:     r.Method,
			Transport:  p.cfg.Transport,
			Peer:       peer,
			DestHost:   target.Host,
			DestPort:   target.Port,
			ResolvedIP: dialedIP,
			Action:     "deny",
			StatusCode: http.StatusServiceUnavailable,
			DenyReason: string(DenyReasonProxyClosed),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	defer p.endTunnel(clientConn, upstreamConn)

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		p.logAccess(AccessLogEntry{
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
			Method:     r.Method,
			Transport:  p.cfg.Transport,
			Peer:       peer,
			DestHost:   target.Host,
			DestPort:   target.Port,
			ResolvedIP: dialedIP,
			Action:     "deny",
			StatusCode: http.StatusBadGateway,
			DenyReason: string(DenyReasonTransferInterrupted),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}

	p.logAccess(AccessLogEntry{
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Method:     r.Method,
		Transport:  p.cfg.Transport,
		Peer:       peer,
		DestHost:   target.Host,
		DestPort:   target.Port,
		ResolvedIP: dialedIP,
		Action:     "allow",
		StatusCode: http.StatusOK,
		DurationMS: time.Since(start).Milliseconds(),
	})

	var src io.ReadWriteCloser = clientConn
	if bufrw != nil && bufrw.Reader != nil && bufrw.Reader.Buffered() > 0 {
		src = &bufferedConn{Conn: clientConn, reader: bufrw.Reader}
	}

	relayBidirectional(src, upstreamConn, p.cfg.TunnelIdleTimeout)
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request, peer string, start time.Time) {
	if r.URL == nil || r.URL.Host == "" || r.URL.Scheme == "" {
		p.writeDeny(w, r.Method, peer, "", 0, http.StatusBadRequest, DenyReasonInvalidRequest, start)
		return
	}
	if r.URL.User != nil {
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(r.URL.Hostname()), 0, http.StatusBadRequest, DenyReasonInvalidRequest, start)
		return
	}
	if len(r.Header.Values("Host")) > 1 {
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(r.URL.Hostname()), 0, http.StatusBadRequest, DenyReasonInvalidRequest, start)
		return
	}
	if r.Header.Get("Transfer-Encoding") != "" && r.Header.Get("Content-Length") != "" {
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(r.URL.Hostname()), 0, http.StatusBadRequest, DenyReasonInvalidRequest, start)
		return
	}

	if !strings.EqualFold(r.URL.Scheme, "http") {
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(r.URL.Hostname()), 0, http.StatusForbidden, DenyReasonUnsupportedScheme, start)
		return
	}

	rawHost, port, denyErr := parseHTTPAuthority(r.URL.Host)
	if denyErr != nil {
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, denyErr.StatusCode, denyErr.Reason, start)
		return
	}

	// Enforce port and host syntax before checking Host header mismatch or DNS.
	if !p.filter.IsAllowedPort(port) {
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, http.StatusForbidden, DenyReasonDisallowedPort, start)
		return
	}
	if _, _, _, hostErr := parseAndValidateHost(rawHost); hostErr != nil {
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, http.StatusBadRequest, DenyReasonInvalidHost, start)
		return
	}

	// Reject Host header smuggling where Host disagrees with request-target authority.
	if hdrHostRaw := strings.TrimSpace(r.Host); hdrHostRaw != "" {
		hHost, hPort, hErr := parseHTTPAuthority(hdrHostRaw)
		if hErr != nil || !canonicalHostPortEqual(rawHost, port, hHost, hPort) {
			p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, http.StatusBadRequest, DenyReasonHostMismatch, start)
			return
		}
	}

	target, err := p.filter.ResolveTarget(r.Context(), rawHost, port)
	if err != nil {
		var de *DenyError
		if errors.As(err, &de) {
			p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, de.StatusCode, de.Reason, start)
			return
		}
		p.writeDeny(w, r.Method, peer, sanitizeHostForLog(rawHost), port, http.StatusForbidden, DenyReasonDisallowedIP, start)
		return
	}

	hostHeader := FormatHostHeader(target.Host, target.Port)

	dialCtxVal := &resolvedDialContext{target: target}
	outCtx := context.WithValue(r.Context(), dialTargetContextKey{}, dialCtxVal)

	outURL := &url.URL{
		Scheme:   "http",
		Host:     hostHeader,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	if outURL.Path == "" {
		outURL.Path = "/"
	}

	outReq, err := http.NewRequestWithContext(outCtx, r.Method, outURL.String(), r.Body)
	if err != nil {
		p.writeDeny(w, r.Method, peer, target.Host, target.Port, http.StatusBadRequest, DenyReasonInvalidRequest, start)
		return
	}
	outReq.Host = hostHeader
	outReq.ContentLength = r.ContentLength
	outReq.Header = cloneAndStripHopByHop(r.Header)
	outReq.Header.Del("Host")

	// RoundTrip never follows redirects automatically (prevents SSRF via 30x Location).
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		reason := DenyReasonUpstreamFailed
		if dialCtxVal.getDialedIP() == "" {
			reason = DenyReasonDialFailed
		}
		p.writeDeny(w, r.Method, peer, target.Host, target.Port, http.StatusBadGateway, reason, start)
		return
	}
	defer resp.Body.Close()

	cleanRespHeaders := cloneAndStripHopByHop(resp.Header)
	dst := w.Header()
	for k, vals := range cleanRespHeaders {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if _, copyErr := io.Copy(w, resp.Body); copyErr != nil {
		p.logAccess(AccessLogEntry{
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
			Method:     sanitizeMethodForLog(r.Method),
			Transport:  p.cfg.Transport,
			Peer:       peer,
			DestHost:   target.Host,
			DestPort:   target.Port,
			ResolvedIP: dialCtxVal.getDialedIP(),
			Action:     "deny",
			StatusCode: resp.StatusCode,
			DenyReason: string(DenyReasonTransferInterrupted),
			DurationMS: time.Since(start).Milliseconds(),
		})
		// Abort the downstream response so truncated chunked bodies never
		// finalize as complete HTTP responses.
		panic(http.ErrAbortHandler)
	}

	p.logAccess(AccessLogEntry{
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Method:     sanitizeMethodForLog(r.Method),
		Transport:  p.cfg.Transport,
		Peer:       peer,
		DestHost:   target.Host,
		DestPort:   target.Port,
		ResolvedIP: dialCtxVal.getDialedIP(),
		Action:     "allow",
		StatusCode: resp.StatusCode,
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *Proxy) dialValidatedFromContext(ctx context.Context, _, _ string) (net.Conn, error) {
	val, ok := ctx.Value(dialTargetContextKey{}).(*resolvedDialContext)
	if !ok || val == nil || val.target == nil {
		return nil, errors.New("egress: missing validated target in dial context")
	}
	conn, dialedIP, err := p.dialValidatedTarget(ctx, val.target)
	if err != nil {
		return nil, err
	}
	val.setDialedIP(dialedIP)
	return conn, nil
}

// dialValidatedTarget dials ONLY the pre-validated public unicast IP literals
// in target.ResolvedAddrs, never passing a DNS hostname to DialContext.
//
// At most MaxDialCandidates addresses are attempted, sequentially, within a
// single overall DialTimeout budget: each attempt receives an equal share of
// the remaining budget, so N blackholed records can never stall a request for
// N * DialTimeout.
func (p *Proxy) dialValidatedTarget(ctx context.Context, target *Target) (net.Conn, string, error) {
	if target == nil || len(target.ResolvedAddrs) == 0 {
		return nil, "", ErrDNSEmpty
	}
	if !p.filter.IsAllowedPort(target.Port) {
		return nil, "", ErrDisallowedPort
	}

	candidates := target.ResolvedAddrs
	if len(candidates) > MaxDialCandidates {
		candidates = candidates[:MaxDialCandidates]
	}
	// Defense in depth: re-check every candidate before dialing any of them.
	for _, addr := range candidates {
		if !IsPublicUnicastIP(addr) {
			return nil, "", ErrDisallowedIP
		}
	}

	budget := p.cfg.DialTimeout
	if budget <= 0 {
		budget = DefaultDialTimeout
	}
	budgetCtx, cancelBudget := context.WithTimeout(ctx, budget)
	defer cancelBudget()
	deadline, _ := budgetCtx.Deadline()

	portStr := strconv.Itoa(target.Port)
	var lastErr error
	for i, addr := range candidates {
		if err := budgetCtx.Err(); err != nil {
			if lastErr == nil {
				lastErr = err
			}
			break
		}
		network := "tcp4"
		if addr.Is6() {
			network = "tcp6"
		}
		literalAddr := net.JoinHostPort(addr.String(), portStr)

		share := time.Until(deadline) / time.Duration(len(candidates)-i)
		if share <= 0 {
			if lastErr == nil {
				lastErr = context.DeadlineExceeded
			}
			break
		}
		attemptCtx, cancelAttempt := context.WithTimeout(budgetCtx, share)
		conn, err := p.dialFn(attemptCtx, network, literalAddr)
		cancelAttempt()
		if err == nil {
			return conn, addr.String(), nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return nil, "", lastErr
}

func (p *Proxy) writeDeny(w http.ResponseWriter, method, peer, destHost string, destPort, statusCode int, reason DenyReason, start time.Time) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(statusCode)
	_, _ = fmt.Fprintf(w, "egress denied: %s\n", reason)

	p.logAccess(AccessLogEntry{
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Method:     sanitizeMethodForLog(method),
		Transport:  p.cfg.Transport,
		Peer:       peer,
		DestHost:   destHost,
		DestPort:   destPort,
		Action:     "deny",
		StatusCode: statusCode,
		DenyReason: string(reason),
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *Proxy) logAccess(entry AccessLogEntry) {
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	p.logMu.Lock()
	_, _ = p.logOut.Write(raw)
	p.logMu.Unlock()
}

// --- Authority parsing & hop-by-hop header scrubbing ---

func parseConnectAuthority(authority string) (string, int, *DenyError) {
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		return authority, 0, &DenyError{
			Reason:     DenyReasonInvalidRequest,
			StatusCode: http.StatusBadRequest,
			Err:        fmt.Errorf("CONNECT target must be host:port: %w", err),
		}
	}
	port, denyErr := parseTargetPort(portStr)
	if denyErr != nil {
		return host, port, denyErr
	}
	// Preserve bracketed form when authority contained an IPv6 literal so
	// parseAndValidateHost validates brackets properly.
	if strings.HasPrefix(authority, "[") {
		return "[" + host + "]", port, nil
	}
	return host, port, nil
}

func parseHTTPAuthority(authority string) (string, int, *DenyError) {
	if authority == "" {
		return "", 0, &DenyError{
			Reason:     DenyReasonInvalidRequest,
			StatusCode: http.StatusBadRequest,
			Err:        errors.New("empty HTTP authority"),
		}
	}
	// Bracketed IPv6 without port: "[2606:4700:4700::1111]"
	if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
		return authority, 80, nil
	}
	if strings.ContainsRune(authority, ':') {
		host, portStr, err := net.SplitHostPort(authority)
		if err != nil {
			return authority, 0, &DenyError{
				Reason:     DenyReasonInvalidRequest,
				StatusCode: http.StatusBadRequest,
				Err:        fmt.Errorf("invalid HTTP authority %q: %w", authority, err),
			}
		}
		port, denyErr := parseTargetPort(portStr)
		if denyErr != nil {
			return host, port, denyErr
		}
		if strings.HasPrefix(authority, "[") {
			return "[" + host + "]", port, nil
		}
		return host, port, nil
	}
	return authority, 80, nil
}

func parseTargetPort(portStr string) (int, *DenyError) {
	if portStr == "0" {
		return 0, &DenyError{
			Reason:     DenyReasonDisallowedPort,
			StatusCode: http.StatusForbidden,
			Err:        fmt.Errorf("%w: port 0", ErrDisallowedPort),
		}
	}
	p, err := ParsePortStrict(portStr)
	if err != nil {
		return 0, &DenyError{
			Reason:     DenyReasonInvalidRequest,
			StatusCode: http.StatusBadRequest,
			Err:        err,
		}
	}
	return p, nil
}

func canonicalHostPortEqual(hostA string, portA int, hostB string, portB int) bool {
	if portA != portB {
		return false
	}
	aClean, aLit, aAddr, aErr := parseAndValidateHost(hostA)
	bClean, bLit, bAddr, bErr := parseAndValidateHost(hostB)
	if aErr != nil || bErr != nil {
		return false
	}
	if aLit != bLit {
		return false
	}
	if aLit {
		return aAddr == bAddr
	}
	return strings.EqualFold(aClean, bClean)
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

func cloneAndStripHopByHop(src http.Header) http.Header {
	dst := make(http.Header, len(src))
	// Collect every header token listed in Connection headers first.
	connectionTokens := make(map[string]struct{})
	for _, connVal := range src.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := http.CanonicalHeaderKey(strings.TrimSpace(tok)); name != "" {
				connectionTokens[name] = struct{}{}
			}
		}
	}

	for k, vals := range src {
		canon := http.CanonicalHeaderKey(k)
		if _, drop := connectionTokens[canon]; drop {
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		dst[canon] = cp
	}

	for _, h := range hopByHopHeaders {
		dst.Del(h)
	}
	return dst
}

// --- Bind address validation & Unix socket setup ---

// NormalizeUnixSocketPath accepts either an absolute filesystem path
// ("/run/anvil-bench/egress/egress.sock") or the manifest URL form
// ("unix:///run/anvil-bench/egress/egress.sock") and returns the canonical
// absolute path. It fails closed (ErrInvalidBindAddr) on relative paths,
// "unix://host/..." authorities, empty, "." or ".." segments, trailing
// separators, whitespace, control bytes, '?', '#', '%', and paths longer than
// the portable 104-byte sun_path budget.
func NormalizeUnixSocketPath(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("%w: unix socket path must be non-empty without surrounding whitespace", ErrInvalidBindAddr)
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("%w: unix socket path must not contain control or NUL bytes", ErrInvalidBindAddr)
		}
	}
	p := raw
	if len(p) >= len(unixSocketURLPrefix) && strings.EqualFold(p[:len(unixSocketURLPrefix)], unixSocketURLPrefix) {
		p = p[len(unixSocketURLPrefix):]
		if !strings.HasPrefix(p, "/") {
			return "", fmt.Errorf("%w: unix socket URL %q must be unix:///absolute/path", ErrInvalidBindAddr, raw)
		}
	} else if strings.Contains(p, "://") {
		return "", fmt.Errorf("%w: unsupported socket URL scheme in %q", ErrInvalidBindAddr, raw)
	}
	if strings.ContainsAny(p, "?#% \t") {
		return "", fmt.Errorf("%w: unix socket path %q contains forbidden characters", ErrInvalidBindAddr, raw)
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%w: unix socket path %q must be absolute", ErrInvalidBindAddr, raw)
	}
	if strings.HasSuffix(p, "/") {
		return "", fmt.Errorf("%w: unix socket path %q must not end with separator", ErrInvalidBindAddr, raw)
	}
	for _, seg := range strings.Split(p[1:], "/") {
		switch seg {
		case "":
			return "", fmt.Errorf("%w: unix socket path %q must not contain empty segments", ErrInvalidBindAddr, raw)
		case ".", "..":
			return "", fmt.Errorf("%w: unix socket path %q must not contain dot or parent traversal", ErrInvalidBindAddr, raw)
		}
	}
	if len(p) > maxUnixSocketPathLen {
		return "", fmt.Errorf("%w: unix socket path length %d exceeds maximum %d bytes", ErrInvalidBindAddr, len(p), maxUnixSocketPathLen)
	}
	return p, nil
}

func validateBridgeBindAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" || trimmed != addr {
		return fmt.Errorf("%w: host-bridge bind address must be non-empty", ErrInvalidBindAddr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: host-bridge bind address %q must be ip:port: %v", ErrInvalidBindAddr, addr, err)
	}
	if isLocalhostName(host) {
		return fmt.Errorf("%w: localhost is forbidden in bind address; use 127.0.0.1 or a bridge IP literal", ErrInvalidBindAddr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsValid() || ip.Zone() != "" {
		return fmt.Errorf("%w: host-bridge bind host %q must be a literal IP address", ErrInvalidBindAddr, host)
	}
	if portStr != "0" {
		if _, err := ParsePortStrict(portStr); err != nil {
			return fmt.Errorf("%w: invalid port %q", ErrInvalidBindAddr, portStr)
		}
	}
	return nil
}

// socketUmaskMu serializes the process-wide umask change used by the
// fallback bind path when no staging directory fits inside sun_path.
var socketUmaskMu sync.Mutex

// lookupSocketGroupGID resolves a group name (or numeric GID) to a GID.
func lookupSocketGroupGID(name string) (int, error) {
	if g, err := user.LookupGroup(name); err == nil {
		return strconv.Atoi(g.Gid)
	}
	if isAllDigits(name) {
		gid, err := strconv.Atoi(name)
		if err == nil && gid >= 0 {
			return gid, nil
		}
	}
	return -1, fmt.Errorf("unknown group %q", name)
}

// bindUnixSocket securely binds absPath (already normalized) with the given
// mode and optional SocketGroup:
//
//  1. Every ancestor directory is opened from "/" with openat(O_NOFOLLOW|
//     O_DIRECTORY), so a symlinked ancestor fails closed.
//  2. An existing leaf is replaced only when it is a Unix socket whose
//     liveness probe returns ECONNREFUSED; a live listener, symlink, regular
//     file, or any other probe error fails closed without unlinking.
//  3. The socket is bound inside a fresh 0700 staging directory, chowned to
//     SocketGroup, chmodded to mode, and only then published at absPath with
//     a no-replace link (so it is never world-accessible, never has the wrong
//     group, and never clobbers a concurrently created socket).
//
// The returned FileInfo identifies the published inode for os.SameFile-checked
// removal on shutdown.
func (p *Proxy) bindUnixSocket(absPath string, mode os.FileMode) (*net.UnixListener, os.FileInfo, error) {
	gid := -1
	if group := p.cfg.SocketGroup; group != "" {
		resolved, err := p.lookupGroup(group)
		if err != nil || resolved < 0 {
			return nil, nil, fmt.Errorf("%w: resolve socket group %q: %v", ErrInvalidBindAddr, group, err)
		}
		gid = resolved
	}

	dirFD, leaf, err := openVerifiedSocketParent(absPath)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = syscall.Close(dirFD) }()

	existing, err := inspectSocketLeaf(dirFD, leaf, absPath)
	if err != nil {
		return nil, nil, err
	}
	if existing != nil {
		if err := removeStaleSocket(dirFD, leaf, absPath, existing); err != nil {
			return nil, nil, err
		}
	}

	var randBuf [4]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return nil, nil, fmt.Errorf("egress: generate staging name: %w", err)
	}
	stageName := ".e" + hex.EncodeToString(randBuf[:])
	parentDir := filepath.Dir(absPath)
	stageDir := filepath.Join(parentDir, stageName)
	stageSock := filepath.Join(stageDir, "s")

	if len(stageSock) <= linuxSunPathMax {
		return p.bindViaStagingDir(dirFD, leaf, absPath, stageName, stageSock, mode, gid)
	}
	return p.bindWithRestrictiveUmask(absPath, mode, gid)
}

func (p *Proxy) bindViaStagingDir(dirFD int, leaf, absPath, stageName, stageSock string, mode os.FileMode, gid int) (*net.UnixListener, os.FileInfo, error) {
	if err := syscall.Mkdirat(dirFD, stageName, 0o700); err != nil {
		return nil, nil, fmt.Errorf("egress: create 0700 staging dir: %w", err)
	}
	const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	stageFD, err := openatNoEINTR(dirFD, stageName, dirFlags)
	if err != nil {
		_ = unlinkatFlags(dirFD, stageName, atRemoveDir)
		return nil, nil, fmt.Errorf("egress: open staging dir: %w", err)
	}
	// All staging cleanup is anchored to the verified directory fds.
	cleanupStage := func() {
		_ = unlinkatFlags(stageFD, "s", 0)
		_ = syscall.Close(stageFD)
		_ = unlinkatFlags(dirFD, stageName, atRemoveDir)
	}
	// umask can only narrow Mkdirat's mode; enforce exactly 0700.
	if err := syscall.Fchmodat(dirFD, stageName, 0o700, 0); err != nil {
		cleanupStage()
		return nil, nil, fmt.Errorf("egress: chmod staging dir 0700: %w", err)
	}

	ul, err := listenUnixNoUnlink(stageSock)
	if err != nil {
		cleanupStage()
		return nil, nil, err
	}
	fail := func(format string, err error) (*net.UnixListener, os.FileInfo, error) {
		_ = ul.Close()
		cleanupStage()
		return nil, nil, fmt.Errorf(format, err)
	}

	if gid >= 0 {
		if err := p.chownFn(stageSock, -1, gid); err != nil {
			return fail("egress: chown staging socket group: %w", err)
		}
	}
	if err := syscall.Fchmodat(stageFD, "s", uint32(mode.Perm()), 0); err != nil {
		return fail("egress: chmod staging socket: %w", err)
	}
	stageInfo, err := os.Lstat(stageSock)
	if err != nil {
		return fail("egress: lstat staging socket: %w", err)
	}

	// Publish atomically without replacing: linkat(2) fails with EEXIST if
	// anything appeared at the leaf after the stale check. Filesystems that
	// cannot hard-link sockets fail closed rather than falling back to a
	// replacing rename.
	if err := linkatNoReplace(stageFD, "s", dirFD, leaf); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return fail("%w: socket path was created concurrently", ErrSocketInUse)
		}
		return fail("egress: publish socket (atomic no-replace link): %w", err)
	}
	cleanupStage()

	info, err := verifyPublishedSocket(absPath, stageInfo, mode, gid)
	if err != nil {
		_ = ul.Close()
		removeOwnedUnixSocket(absPath, stageInfo)
		return nil, nil, err
	}
	return ul, info, nil
}

// atRemoveDir is Linux AT_REMOVEDIR (identical on every Linux architecture).
const atRemoveDir = 0x200

// linkatNoReplace hard-links olddirfd/oldname to newdirfd/newname without
// following symlinks; it never replaces an existing newname (EEXIST).
func linkatNoReplace(olddirfd int, oldname string, newdirfd int, newname string) error {
	oldp, err := syscall.BytePtrFromString(oldname)
	if err != nil {
		return err
	}
	newp, err := syscall.BytePtrFromString(newname)
	if err != nil {
		return err
	}
	for {
		_, _, errno := syscall.Syscall6(syscall.SYS_LINKAT,
			uintptr(olddirfd), uintptr(unsafe.Pointer(oldp)),
			uintptr(newdirfd), uintptr(unsafe.Pointer(newp)), 0, 0)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

// unlinkatFlags wraps unlinkat(2) with flags (0 or atRemoveDir).
func unlinkatFlags(dirfd int, name string, flags int) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	for {
		_, _, errno := syscall.Syscall(syscall.SYS_UNLINKAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(flags))
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

// bindWithRestrictiveUmask binds directly at absPath under a serialized 0077
// umask (socket born 0700) when sun_path leaves no room for a staging dir.
func (p *Proxy) bindWithRestrictiveUmask(absPath string, mode os.FileMode, gid int) (*net.UnixListener, os.FileInfo, error) {
	socketUmaskMu.Lock()
	oldUmask := syscall.Umask(0o077)
	ul, err := listenUnixNoUnlink(absPath)
	syscall.Umask(oldUmask)
	socketUmaskMu.Unlock()
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, nil, fmt.Errorf("%w: %v", ErrSocketInUse, err)
		}
		return nil, nil, err
	}
	bound, err := os.Lstat(absPath)
	if err != nil {
		_ = ul.Close()
		return nil, nil, fmt.Errorf("egress: lstat bound socket: %w", err)
	}
	fail := func(format string, err error) (*net.UnixListener, os.FileInfo, error) {
		_ = ul.Close()
		removeOwnedUnixSocket(absPath, bound)
		return nil, nil, fmt.Errorf(format, err)
	}
	if gid >= 0 {
		if err := p.chownFn(absPath, -1, gid); err != nil {
			return fail("egress: chown socket group: %w", err)
		}
	}
	if err := os.Chmod(absPath, mode); err != nil {
		return fail("egress: chmod socket: %w", err)
	}
	info, err := verifyPublishedSocket(absPath, bound, mode, gid)
	if err != nil {
		return fail("%w", err)
	}
	return ul, info, nil
}

func listenUnixNoUnlink(path string) (*net.UnixListener, error) {
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("egress: listen unix %q: %w", path, err)
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return nil, fmt.Errorf("%w: unexpected listener type %T", ErrInvalidBindAddr, ln)
	}
	// Removal is handled by removeOwnedUnixSocket with inode verification.
	ul.SetUnlinkOnClose(false)
	return ul, nil
}

func verifyPublishedSocket(absPath string, want os.FileInfo, mode os.FileMode, gid int) (os.FileInfo, error) {
	info, err := os.Lstat(absPath)
	if err != nil {
		return nil, fmt.Errorf("egress: lstat published socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: published path %q is not a Unix socket", ErrInvalidBindAddr, absPath)
	}
	if want != nil && !os.SameFile(want, info) {
		return nil, fmt.Errorf("%w: published socket inode mismatch at %q", ErrInvalidBindAddr, absPath)
	}
	if info.Mode().Perm() != mode {
		return nil, fmt.Errorf("%w: published socket mode %#o != %#o", ErrInvalidBindAddr, info.Mode().Perm(), mode)
	}
	if gid >= 0 {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Gid) != gid {
			return nil, fmt.Errorf("%w: published socket gid %d != %d", ErrInvalidBindAddr, st.Gid, gid)
		}
	}
	return info, nil
}

// openVerifiedSocketParent walks every directory segment of absPath from "/"
// with openat(O_NOFOLLOW|O_DIRECTORY) and returns an fd for the parent
// directory plus the leaf name. Any symlinked or non-directory ancestor
// fails closed.
func openVerifiedSocketParent(absPath string) (int, string, error) {
	segs := strings.Split(strings.TrimPrefix(absPath, "/"), "/")
	if len(segs) == 0 || segs[len(segs)-1] == "" {
		return -1, "", fmt.Errorf("%w: empty socket leaf in %q", ErrInvalidBindAddr, absPath)
	}
	const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dirFD, err := openatNoEINTR(-1, "/", dirFlags)
	if err != nil {
		return -1, "", fmt.Errorf("%w: open /: %v", ErrInvalidBindAddr, err)
	}
	for _, seg := range segs[:len(segs)-1] {
		next, err := openatNoEINTR(dirFD, seg, dirFlags)
		if err != nil {
			symlink := errors.Is(err, syscall.ELOOP)
			if !symlink && errors.Is(err, syscall.ENOTDIR) {
				// Distinguish a symlink from a plain non-directory.
				probe, probeErr := openatNoEINTR(dirFD, seg, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOCTTY)
				if probeErr == nil {
					_ = syscall.Close(probe)
				}
				symlink = errors.Is(probeErr, syscall.ELOOP)
			}
			_ = syscall.Close(dirFD)
			if symlink {
				return -1, "", fmt.Errorf("%w: %w: ancestor %q of %q", ErrInvalidBindAddr, ErrSymlinkInSocketPath, seg, absPath)
			}
			return -1, "", fmt.Errorf("%w: ancestor %q of %q: %v", ErrInvalidBindAddr, seg, absPath, err)
		}
		_ = syscall.Close(dirFD)
		dirFD = next
	}
	return dirFD, segs[len(segs)-1], nil
}

// inspectSocketLeaf returns (nil, nil) when leaf is absent, the FileInfo when
// leaf is an existing Unix socket, and an error for symlinks or any other
// file type.
func inspectSocketLeaf(dirFD int, leaf, absPath string) (os.FileInfo, error) {
	fd, err := openatNoEINTR(dirFD, leaf, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOCTTY)
	switch {
	case err == nil:
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("%w: refusing to replace non-socket path %q", ErrInvalidBindAddr, absPath)
	case errors.Is(err, syscall.ENOENT):
		return nil, nil
	case errors.Is(err, syscall.ELOOP):
		return nil, fmt.Errorf("%w: %w: refusing to replace symlink at %q", ErrInvalidBindAddr, ErrSymlinkInSocketPath, absPath)
	case errors.Is(err, syscall.ENXIO):
		// open(2) on a Unix socket fails with ENXIO; confirm via lstat.
		info, lerr := os.Lstat(absPath)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("%w: lstat %q: %v", ErrInvalidBindAddr, absPath, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %w: refusing to replace symlink at %q", ErrInvalidBindAddr, ErrSymlinkInSocketPath, absPath)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%w: refusing to replace non-socket path %q", ErrInvalidBindAddr, absPath)
		}
		return info, nil
	default:
		return nil, fmt.Errorf("%w: inspect %q: %v", ErrInvalidBindAddr, absPath, err)
	}
}

// removeStaleSocket unlinks an existing socket ONLY when a connect probe
// returns ECONNREFUSED (no listener). A live listener returns ErrSocketInUse
// and any other probe failure fails closed; neither unlinks anything.
func removeStaleSocket(dirFD int, leaf, absPath string, existing os.FileInfo) error {
	conn, err := net.DialTimeout("unix", absPath, staleSocketProbeTimeout)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("%w: %q has an active listener", ErrSocketInUse, absPath)
	}
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("%w: probe existing socket %q: %v", ErrSocketInUse, absPath, err)
	}
	current, lerr := os.Lstat(absPath)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("%w: re-lstat stale socket %q: %v", ErrInvalidBindAddr, absPath, lerr)
	}
	if !os.SameFile(existing, current) || current.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%w: socket %q changed during stale probe", ErrInvalidBindAddr, absPath)
	}
	if err := syscall.Unlinkat(dirFD, leaf); err != nil && !errors.Is(err, syscall.ENOENT) {
		return fmt.Errorf("egress: remove stale socket %q: %w", absPath, err)
	}
	return nil
}

// removeOwnedUnixSocket unlinks socketPath only if it is still the exact
// socket inode this process published (os.SameFile), so a socket created by
// a successor process at the same path is never removed.
func removeOwnedUnixSocket(socketPath string, owned os.FileInfo) {
	if socketPath == "" || owned == nil {
		return
	}
	info, err := os.Lstat(socketPath)
	if err != nil {
		return
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 || !os.SameFile(owned, info) {
		return
	}
	_ = os.Remove(socketPath)
}

// openatNoEINTR wraps openat(2), retrying on EINTR. dirFD -1 with an
// absolute path opens relative to "/".
func openatNoEINTR(dirFD int, name string, flags int) (int, error) {
	for {
		var fd int
		var err error
		if dirFD < 0 {
			fd, err = syscall.Open(name, flags, 0)
		} else {
			fd, err = syscall.Openat(dirFD, name, flags, 0)
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fd, err
	}
}

// --- Bidirectional tunnel relay & idle timeout helpers ---

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.reader.Read(p)
}

type closeWriter interface {
	CloseWrite() error
}

type deadlineRW struct {
	rw          io.ReadWriteCloser
	conn        net.Conn
	idleTimeout time.Duration
}

func (d *deadlineRW) Read(p []byte) (int, error) {
	if d.conn != nil && d.idleTimeout > 0 {
		_ = d.conn.SetReadDeadline(time.Now().Add(d.idleTimeout))
	}
	return d.rw.Read(p)
}

func (d *deadlineRW) Write(p []byte) (int, error) {
	if d.conn != nil && d.idleTimeout > 0 {
		_ = d.conn.SetWriteDeadline(time.Now().Add(d.idleTimeout))
	}
	return d.rw.Write(p)
}

func underlyingConn(rw io.ReadWriteCloser) net.Conn {
	switch v := rw.(type) {
	case *bufferedConn:
		return v.Conn
	case net.Conn:
		return v
	default:
		return nil
	}
}

func closeWriteSide(rw io.ReadWriteCloser) {
	c := underlyingConn(rw)
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = rw.Close()
}

func relayBidirectional(a, b io.ReadWriteCloser, idleTimeout time.Duration) {
	aWrap := &deadlineRW{rw: a, conn: underlyingConn(a), idleTimeout: idleTimeout}
	bWrap := &deadlineRW{rw: b, conn: underlyingConn(b), idleTimeout: idleTimeout}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(bWrap, aWrap)
		closeWriteSide(b)
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(aWrap, bWrap)
		closeWriteSide(a)
	}()

	wg.Wait()
}

// --- In-container loopback-to-UDS relay (D002 / R003) ---

// LoopbackUDSRelay accepts TCP connections exclusively on a loopback IP
// literal (127.0.0.1:<port> or [::1]:<port>) inside a guest container and
// relays each stream transparently to the host bench-egress Unix domain socket.
type LoopbackUDSRelay struct {
	listenAddr  string
	udsPath     string
	dialTimeout time.Duration
	idleTimeout time.Duration

	mu          sync.Mutex
	listener    net.Listener
	activeConns map[net.Conn]struct{}
	closed      bool
	done        chan struct{} // closed by Close; wakes Accept backoff sleeps
	wg          sync.WaitGroup
}

// NewLoopbackUDSRelay validates listenAddr (must be a loopback IP literal,
// never localhost or a non-loopback address) and udsPath (must be an absolute
// Unix socket path) and binds the loopback TCP listener.
func NewLoopbackUDSRelay(listenAddr, udsPath string) (*LoopbackUDSRelay, error) {
	if err := validateLoopbackListenAddr(listenAddr); err != nil {
		return nil, err
	}
	normalizedUDS, err := NormalizeUnixSocketPath(udsPath)
	if err != nil {
		return nil, err
	}
	udsPath = normalizedUDS

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("egress relay: listen loopback %s: %w", listenAddr, err)
	}

	return &LoopbackUDSRelay{
		listenAddr:  listenAddr,
		udsPath:     udsPath,
		dialTimeout: DefaultDialTimeout,
		idleTimeout: DefaultTunnelIdleTimeout,
		listener:    ln,
		activeConns: make(map[net.Conn]struct{}),
		done:        make(chan struct{}),
	}, nil
}

// Addr returns the bound loopback TCP address (useful when binding port 0).
func (r *LoopbackUDSRelay) Addr() net.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.listener == nil {
		return nil
	}
	return r.listener.Addr()
}

// Serve accepts loopback TCP connections and relays them to udsPath until ctx
// is canceled or Close is called.
func (r *LoopbackUDSRelay) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = r.Close()
		case <-stopDone:
		}
	}()
	defer close(stopDone)

	r.mu.Lock()
	ln := r.listener
	r.mu.Unlock()

	var backoff time.Duration
	for {
		clientConn, err := ln.Accept()
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				r.wg.Wait()
				return nil
			}
			// Transient failures (EMFILE, ENFILE, ECONNABORTED, ...) must not
			// kill the relay: back off exponentially (5ms..1s) and retry.
			// Permanent errors stop the relay.
			if !isTransientAcceptError(err) {
				r.wg.Wait()
				return err
			}
			backoff = nextAcceptBackoff(backoff)
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
				continue
			case <-ctx.Done():
			case <-r.done:
			}
			timer.Stop()
			_ = r.Close()
			r.wg.Wait()
			return nil
		}
		backoff = 0

		// Defense in depth: ensure accepted peer is strictly loopback.
		if !isLoopbackRemoteAddr(clientConn.RemoteAddr()) {
			_ = clientConn.Close()
			continue
		}

		if !r.trackConn(clientConn) {
			_ = clientConn.Close()
			continue
		}

		r.wg.Add(1)
		go func(c net.Conn) {
			defer r.wg.Done()
			defer func() {
				r.untrackConn(c)
				_ = c.Close()
			}()

			dialer := net.Dialer{Timeout: r.dialTimeout}
			udsConn, dialErr := dialer.DialContext(ctx, "unix", r.udsPath)
			if dialErr != nil {
				return
			}
			if !r.trackConn(udsConn) {
				_ = udsConn.Close()
				return
			}
			defer func() {
				r.untrackConn(udsConn)
				_ = udsConn.Close()
			}()

			relayBidirectional(c, udsConn, r.idleTimeout)
		}(clientConn)
	}
}

// Close stops accepting new connections and closes all active relay streams.
func (r *LoopbackUDSRelay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	if r.done != nil {
		close(r.done)
	}
	ln := r.listener
	conns := make([]net.Conn, 0, len(r.activeConns))
	for c := range r.activeConns {
		conns = append(conns, c)
	}
	r.mu.Unlock()

	var lnErr error
	if ln != nil {
		lnErr = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return lnErr
}

// transientAcceptErrnos are accept(2) failures that clear on their own
// (descriptor or memory pressure, aborted handshakes, interrupts).
var transientAcceptErrnos = []syscall.Errno{
	syscall.EMFILE,
	syscall.ENFILE,
	syscall.ECONNABORTED,
	syscall.EAGAIN,
	syscall.EWOULDBLOCK,
	syscall.EINTR,
	syscall.ENOBUFS,
	syscall.ENOMEM,
}

// isTransientAcceptError reports whether an Accept error is worth retrying.
func isTransientAcceptError(err error) bool {
	if err == nil {
		return false
	}
	for _, errno := range transientAcceptErrnos {
		if errors.Is(err, errno) {
			return true
		}
	}
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return true
	}
	var temporary interface{ Temporary() bool }
	return errors.As(err, &temporary) && temporary.Temporary()
}

// nextAcceptBackoff doubles prev within [acceptBackoffMin, acceptBackoffMax].
func nextAcceptBackoff(prev time.Duration) time.Duration {
	if prev <= 0 {
		return acceptBackoffMin
	}
	next := prev * 2
	if next > acceptBackoffMax {
		return acceptBackoffMax
	}
	return next
}

func (r *LoopbackUDSRelay) trackConn(c net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.activeConns[c] = struct{}{}
	return true
}

func (r *LoopbackUDSRelay) untrackConn(c net.Conn) {
	r.mu.Lock()
	delete(r.activeConns, c)
	r.mu.Unlock()
}

// RunLoopbackToUDSRelay runs an in-container loopback TCP-to-UDS relay that
// forwards connections accepted on listenAddr (e.g. "127.0.0.1:18469") to the
// host-mounted Unix domain socket at udsPath until ctx is canceled.
func RunLoopbackToUDSRelay(ctx context.Context, listenAddr, udsPath string) error {
	relay, err := NewLoopbackUDSRelay(listenAddr, udsPath)
	if err != nil {
		return err
	}
	defer func() {
		_ = relay.Close()
	}()
	return relay.Serve(ctx)
}

func validateLoopbackListenAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" || trimmed != addr {
		return fmt.Errorf("%w: relay listen address must be non-empty", ErrInvalidBindAddr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: relay listen address %q must be loopback_ip:port: %v", ErrInvalidBindAddr, addr, err)
	}
	if isLocalhostName(host) {
		return fmt.Errorf("%w: localhost is forbidden; use 127.0.0.1 or [::1]", ErrInvalidBindAddr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || !ip.IsLoopback() {
		return fmt.Errorf("%w: relay listen host %q must be a loopback IP literal (127.0.0.1 or ::1)", ErrInvalidBindAddr, host)
	}
	if portStr != "0" {
		if _, err := ParsePortStrict(portStr); err != nil {
			return fmt.Errorf("%w: invalid relay port %q", ErrInvalidBindAddr, portStr)
		}
	}
	return nil
}

func isLoopbackRemoteAddr(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(stripSingleBrackets(host))
	if err != nil || !ip.IsValid() {
		return false
	}
	return ip.Unmap().IsLoopback()
}

// --- Log field sanitizers (zero secrets, zero control chars) ---

func sanitizePeerForLog(transport, remoteAddr string) string {
	if transport == TransportUnixSocket {
		return "unix"
	}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr)); err == nil {
		return sanitizePrintable(stripSingleBrackets(host), 64)
	}
	return sanitizePrintable(remoteAddr, 64)
}

func sanitizeHostForLog(host string) string {
	// Never log query strings, paths, or userinfo even on malformed inputs.
	s := host
	for _, sep := range []string{"?", "#", "/", "@"} {
		if idx := strings.Index(s, sep); idx >= 0 {
			s = s[:idx]
		}
	}
	return sanitizePrintable(s, 255)
}

func sanitizeMethodForLog(method string) string {
	return sanitizePrintable(method, 16)
}

func sanitizePrintable(s string, maxLen int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		if c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}
