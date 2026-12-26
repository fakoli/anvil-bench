package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakoli/anvil-bench/internal/config"
)

// Transport constants mirroring contracts/bench-manifest.schema.json.
const (
	TransportUnixSocket = config.EgressTransportUnixSocket // "unix-socket" (default)
	TransportHostBridge = config.EgressTransportHostBridge // "host-bridge" (optional)

	DefaultUnixSocketMode os.FileMode = 0o660
	maxUnixSocketPathLen              = 107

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

	// Resolver injects DNS A/AAAA resolution (defaults to net.DefaultResolver).
	Resolver Resolver

	// DialContext injects outbound TCP dialing of validated IP literals
	// (defaults to a net.Dialer configured with DialTimeout).
	DialContext DialFunc

	// LogOutput receives single-line structured JSON access logs (defaults to
	// os.Stderr). Never includes query strings, tokens, cookies, or headers.
	LogOutput io.Writer

	// Optional timeout and header size bounds.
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

	mu            sync.Mutex
	listener      net.Listener
	createdSocket string
	activeConns   map[net.Conn]struct{}
	closed        bool
	tunnelWG      sync.WaitGroup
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
		if err := validateUnixSocketPath(cfg.BindAddr); err != nil {
			return nil, err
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
		ln, err := listenUnixSocket(p.cfg.BindAddr, DefaultUnixSocketMode)
		if err != nil {
			return nil, err
		}
		p.listener = ln
		p.createdSocket = p.cfg.BindAddr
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
		removeSocketIfSocket(socketPath)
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
		removeSocketIfSocket(socketPath)
	}
	if srvErr != nil {
		return srvErr
	}
	return lnErr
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
func (p *Proxy) dialValidatedTarget(ctx context.Context, target *Target) (net.Conn, string, error) {
	if target == nil || len(target.ResolvedAddrs) == 0 {
		return nil, "", ErrDNSEmpty
	}
	if !p.filter.IsAllowedPort(target.Port) {
		return nil, "", ErrDisallowedPort
	}

	portStr := strconv.Itoa(target.Port)
	var lastErr error
	for _, addr := range target.ResolvedAddrs {
		// Defense in depth: re-check before every dial attempt.
		if !IsPublicUnicastIP(addr) {
			return nil, "", ErrDisallowedIP
		}
		network := "tcp4"
		if addr.Is6() {
			network = "tcp6"
		}
		literalAddr := net.JoinHostPort(addr.String(), portStr)

		dialCtx := ctx
		var cancel context.CancelFunc
		if p.cfg.DialTimeout > 0 {
			dialCtx, cancel = context.WithTimeout(ctx, p.cfg.DialTimeout)
		}
		conn, err := p.dialFn(dialCtx, network, literalAddr)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, addr.String(), nil
		}
		lastErr = err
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

func validateUnixSocketPath(p string) error {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" || trimmed != p {
		return fmt.Errorf("%w: unix socket path must be non-empty without surrounding whitespace", ErrInvalidBindAddr)
	}
	if strings.IndexByte(p, 0) >= 0 {
		return fmt.Errorf("%w: unix socket path must not contain NUL bytes", ErrInvalidBindAddr)
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%w: unix socket path %q must be absolute", ErrInvalidBindAddr, p)
	}
	if strings.HasSuffix(p, string(os.PathSeparator)) {
		return fmt.Errorf("%w: unix socket path %q must not end with separator", ErrInvalidBindAddr, p)
	}
	if len(p) > maxUnixSocketPathLen {
		return fmt.Errorf("%w: unix socket path length %d exceeds maximum %d bytes", ErrInvalidBindAddr, len(p), maxUnixSocketPathLen)
	}
	for _, seg := range strings.Split(p, string(os.PathSeparator)) {
		if seg == ".." {
			return fmt.Errorf("%w: unix socket path %q must not contain parent traversal", ErrInvalidBindAddr, p)
		}
	}
	return nil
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

func listenUnixSocket(socketPath string, mode os.FileMode) (net.Listener, error) {
	info, err := os.Lstat(socketPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: refusing to replace symlink at %q", ErrInvalidBindAddr, socketPath)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%w: refusing to replace non-socket path %q", ErrInvalidBindAddr, socketPath)
		}
		if rmErr := os.Remove(socketPath); rmErr != nil {
			return nil, fmt.Errorf("egress: remove stale socket %q: %w", socketPath, rmErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("egress: stat socket path %q: %w", socketPath, err)
	}

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("egress: listen unix %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, mode); err != nil {
		_ = ln.Close()
		removeSocketIfSocket(socketPath)
		return nil, fmt.Errorf("egress: chmod unix socket %q to %#o: %w", socketPath, mode, err)
	}
	return ln, nil
}

func removeSocketIfSocket(socketPath string) {
	info, err := os.Lstat(socketPath)
	if err != nil {
		return
	}
	if info.Mode()&os.ModeSocket != 0 && info.Mode()&os.ModeSymlink == 0 {
		_ = os.Remove(socketPath)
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
	wg          sync.WaitGroup
}

// NewLoopbackUDSRelay validates listenAddr (must be a loopback IP literal,
// never localhost or a non-loopback address) and udsPath (must be an absolute
// Unix socket path) and binds the loopback TCP listener.
func NewLoopbackUDSRelay(listenAddr, udsPath string) (*LoopbackUDSRelay, error) {
	if err := validateLoopbackListenAddr(listenAddr); err != nil {
		return nil, err
	}
	if err := validateUnixSocketPath(udsPath); err != nil {
		return nil, err
	}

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

	for {
		clientConn, err := r.listener.Accept()
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				r.wg.Wait()
				return nil
			}
			r.wg.Wait()
			return err
		}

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
