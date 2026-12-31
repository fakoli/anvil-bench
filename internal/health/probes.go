// Package health implements bounded, concurrent, read-only health probes for
// Anvil Bench edge ingress, TLS certificates, identity services, and local
// control-plane daemons.
//
// All probes enforce independent per-probe timeouts, bounded I/O reads, and
// secret-free structured error reporting so a hanging or malformed endpoint
// never blocks sibling probes or leaks raw headers, tokens, or response bodies.
package health

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Status represents the health state of a single probe or aggregate report.
type Status string

const (
	// StatusHealthy indicates the probed target is operational and within thresholds.
	StatusHealthy Status = "healthy"
	// StatusDegraded indicates partial readiness (e.g. fewer connectors than desired)
	// or an aggregate report containing expiring/degraded probes without hard failures.
	StatusDegraded Status = "degraded"
	// StatusExpiring indicates a valid certificate within its warning or restart window.
	StatusExpiring Status = "expiring"
	// StatusExpired indicates a certificate whose NotAfter timestamp has passed.
	StatusExpired Status = "expired"
	// StatusUnhealthy indicates a failed, unreachable, timed-out, or malformed probe.
	StatusUnhealthy Status = "unhealthy"
)

// Machine-readable, secret-free error codes emitted in ProbeResult.ErrorCode.
const (
	ErrCodeNone              = ""
	ErrCodeInvalidConfig     = "invalid_config"
	ErrCodeTimeout           = "timeout"
	ErrCodeCanceled          = "canceled"
	ErrCodeDialFailed        = "dial_failed"
	ErrCodeTLSFailed         = "tls_failed"
	ErrCodeBadStatus         = "bad_status"
	ErrCodeMalformedResponse = "malformed_response"
	ErrCodeResponseTooLarge  = "response_too_large"
	ErrCodeReadFailed        = "read_failed"
	ErrCodeNoConnectors      = "no_connectors"
	ErrCodeDegradedTunnel    = "degraded_tunnel"
	ErrCodeCertExpired       = "cert_expired"
	ErrCodeCertExpiring      = "cert_expiring"
	ErrCodeCertNotYetValid   = "cert_not_yet_valid"
	ErrCodeCertInvalid       = "cert_invalid"
	ErrCodeNoPeerCert        = "no_peer_cert"
	ErrCodePanic             = "panic"
)

// Default probe limits and thresholds.
const (
	DefaultProbeTimeout           = 3 * time.Second
	DefaultMaxResponseBytes int64 = 64 << 10  // 64 KiB
	DefaultMaxCertFileBytes int64 = 256 << 10 // 256 KiB

	DefaultCaddyLeafWarnThreshold        = 7 * 24 * time.Hour
	DefaultConnectRestartWindowThreshold = 4 * time.Hour
	DefaultMinHealthyConnectors          = 1
)

// Probe is a bounded, read-only health check executed independently by RunAll.
type Probe interface {
	// Name returns the stable identifier for this probe (used for deterministic sorting).
	Name() string
	// Timeout returns the per-probe deadline. Zero falls back to DefaultProbeTimeout.
	Timeout() time.Duration
	// Check executes the read-only check under ctx and returns a secret-free ProbeResult.
	Check(ctx context.Context) ProbeResult
}

// ProbeResult is the structured, secret-free outcome of a single health probe.
type ProbeResult struct {
	Name             string    `json:"name"`
	Status           Status    `json:"status"`
	CheckedAt        time.Time `json:"checked_at"`
	LatencyMS        int64     `json:"latency_ms"`
	SecondsToExpiry  *int64    `json:"seconds_to_expiry,omitempty"`
	ActiveConnectors *int      `json:"active_connectors,omitempty"`
	RestartWindow    *bool     `json:"restart_window,omitempty"`
	ErrorCode        string    `json:"error_code,omitempty"`
	Error            string    `json:"error,omitempty"`
}

// Report is the aggregated result returned by RunAll.
type Report struct {
	Status    Status        `json:"status"`
	CheckedAt time.Time     `json:"checked_at"`
	Probes    []ProbeResult `json:"probes"`
}

// Runner executes a set of health probes concurrently with independent timeouts.
type Runner struct {
	DefaultTimeout time.Duration
	Now            func() time.Time
}

// NewRunner creates a Runner with safe defaults.
func NewRunner() *Runner {
	return &Runner{
		DefaultTimeout: DefaultProbeTimeout,
		Now:            time.Now,
	}
}

// RunAll executes probes concurrently using default Runner settings and returns
// a deterministically sorted aggregate Report.
func RunAll(ctx context.Context, probes ...Probe) Report {
	return NewRunner().RunAll(ctx, probes...)
}

// RunAll executes probes concurrently, enforcing an independent timeout and
// panic boundary per probe so a hanging or panicking probe never blocks sibling
// probes. The returned Probes slice is sorted deterministically by Name.
func (r *Runner) RunAll(ctx context.Context, probes ...Probe) Report {
	if ctx == nil {
		ctx = context.Background()
	}
	nowFn := r.nowFunc()
	defaultTimeout := r.DefaultTimeout
	if defaultTimeout <= 0 {
		defaultTimeout = DefaultProbeTimeout
	}

	results := make([]ProbeResult, len(probes))
	var wg sync.WaitGroup

	for i, p := range probes {
		fallbackName := fmt.Sprintf("probe_%d", i)
		if isNilProbe(p) {
			results[i] = ProbeResult{
				Name:      fallbackName,
				Status:    StatusUnhealthy,
				CheckedAt: nowFn().UTC(),
				ErrorCode: ErrCodeInvalidConfig,
				Error:     "probe is nil",
			}
			continue
		}

		wg.Add(1)
		go func(idx int, probe Probe, fbName string) {
			defer wg.Done()
			results[idx] = executeProbe(ctx, probe, fbName, defaultTimeout, nowFn)
		}(i, p, fallbackName)
	}

	wg.Wait()

	slices.SortFunc(results, func(a, b ProbeResult) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})

	return Report{
		Status:    aggregateStatus(results),
		CheckedAt: nowFn().UTC(),
		Probes:    results,
	}
}

func (r *Runner) nowFunc() func() time.Time {
	if r != nil && r.Now != nil {
		return r.Now
	}
	return time.Now
}

func isNilProbe(p Probe) bool {
	if p == nil {
		return true
	}
	v := reflect.ValueOf(p)
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

func executeProbe(parentCtx context.Context, probe Probe, fallbackName string, defaultTimeout time.Duration, nowFn func() time.Time) (result ProbeResult) {
	start := nowFn()
	name := fallbackName
	if strings.TrimSpace(name) == "" {
		name = "unnamed"
	}

	defer func() {
		if recover() != nil {
			result = ProbeResult{
				Name:      name,
				Status:    StatusUnhealthy,
				CheckedAt: nowFn().UTC(),
				LatencyMS: elapsedMillis(start, nowFn()),
				ErrorCode: ErrCodePanic,
				Error:     "probe panicked during execution",
			}
		}
	}()

	if rawName := strings.TrimSpace(probe.Name()); rawName != "" {
		name = rawName
	}

	timeout := probe.Timeout()
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	probeCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	done := make(chan ProbeResult, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- ProbeResult{
					Name:      name,
					Status:    StatusUnhealthy,
					CheckedAt: nowFn().UTC(),
					LatencyMS: elapsedMillis(start, nowFn()),
					ErrorCode: ErrCodePanic,
					Error:     "probe panicked during execution",
				}
			}
		}()

		res := probe.Check(probeCtx)
		if strings.TrimSpace(res.Name) == "" {
			res.Name = name
		}
		if res.CheckedAt.IsZero() {
			res.CheckedAt = nowFn().UTC()
		}
		if res.LatencyMS < 0 {
			res.LatencyMS = 0
		}
		if res.Status == "" {
			res.Status = StatusUnhealthy
			if res.ErrorCode == "" {
				res.ErrorCode = ErrCodeMalformedResponse
			}
			if res.Error == "" {
				res.Error = "probe returned empty status"
			}
		}
		done <- res
	}()

	select {
	case res := <-done:
		return res
	case <-probeCtx.Done():
		code, msg := classifyContextErr(probeCtx)
		return ProbeResult{
			Name:      name,
			Status:    StatusUnhealthy,
			CheckedAt: nowFn().UTC(),
			LatencyMS: elapsedMillis(start, nowFn()),
			ErrorCode: code,
			Error:     msg,
		}
	}
}

func aggregateStatus(results []ProbeResult) Status {
	overall := StatusHealthy
	for _, res := range results {
		switch res.Status {
		case StatusUnhealthy, StatusExpired:
			return StatusUnhealthy
		case StatusDegraded, StatusExpiring:
			overall = StatusDegraded
		case StatusHealthy:
			// keep current overall
		default:
			return StatusUnhealthy
		}
	}
	return overall
}

// -----------------------------------------------------------------------------
// 1. CloudflareTunnelProbe
// -----------------------------------------------------------------------------

// CloudflareTunnelProbe reports Cloudflare Named Tunnel readiness and active
// connector count from an HTTP JSON endpoint or local JSON fixture file.
type CloudflareTunnelProbe struct {
	ProbeName            string
	Endpoint             string
	FixturePath          string
	MinHealthyConnectors int
	ProbeTimeout         time.Duration
	MaxResponseBytes     int64
	HTTPClient           *http.Client
	Now                  func() time.Time
}

// Name returns the probe name (defaults to "cloudflare_tunnel").
func (p *CloudflareTunnelProbe) Name() string {
	if strings.TrimSpace(p.ProbeName) != "" {
		return p.ProbeName
	}
	return "cloudflare_tunnel"
}

// Timeout returns the per-probe timeout.
func (p *CloudflareTunnelProbe) Timeout() time.Duration {
	if p.ProbeTimeout > 0 {
		return p.ProbeTimeout
	}
	return DefaultProbeTimeout
}

type tunnelPayload struct {
	Status           string            `json:"status"`
	Healthy          *bool             `json:"healthy"`
	ActiveConnectors *int              `json:"active_connectors"`
	Connections      []json.RawMessage `json:"connections"`
	Connectors       []json.RawMessage `json:"connectors"`
	Result           *tunnelResultObj  `json:"result"`
}

type tunnelResultObj struct {
	Status           string            `json:"status"`
	ActiveConnectors *int              `json:"active_connectors"`
	Connections      []json.RawMessage `json:"connections"`
	Connectors       []json.RawMessage `json:"connectors"`
}

// Check executes the bounded Cloudflare tunnel probe.
func (p *CloudflareTunnelProbe) Check(ctx context.Context) ProbeResult {
	nowFn := resolveNow(p.Now)
	start := nowFn()
	res := ProbeResult{
		Name:      p.Name(),
		CheckedAt: start.UTC(),
	}

	hasEndpoint := strings.TrimSpace(p.Endpoint) != ""
	hasFixture := strings.TrimSpace(p.FixturePath) != ""
	if hasEndpoint == hasFixture {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeInvalidConfig
		res.Error = "exactly one of endpoint or fixture_path must be configured"
		res.LatencyMS = elapsedMillis(start, nowFn())
		return res
	}

	maxBytes := p.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}

	var raw []byte
	if hasFixture {
		data, code, msg := readBoundedFile(p.FixturePath, maxBytes)
		if code != ErrCodeNone {
			res.Status = StatusUnhealthy
			res.ErrorCode = code
			res.Error = msg
			res.LatencyMS = elapsedMillis(start, nowFn())
			return res
		}
		raw = data
	} else {
		data, _, code, msg := fetchBoundedHTTP(ctx, p.HTTPClient, p.Endpoint, maxBytes)
		if code != ErrCodeNone {
			res.Status = StatusUnhealthy
			res.ErrorCode = code
			res.Error = msg
			res.LatencyMS = elapsedMillis(start, nowFn())
			return res
		}
		raw = data
	}

	var payload tunnelPayload
	if err := decodeStrictJSON(raw, &payload); err != nil {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeMalformedResponse
		res.Error = "malformed tunnel status JSON"
		res.LatencyMS = elapsedMillis(start, nowFn())
		return res
	}

	count, ok := extractConnectorCount(&payload)
	if !ok || count < 0 {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeMalformedResponse
		res.Error = "tunnel status JSON missing valid connector count"
		res.LatencyMS = elapsedMillis(start, nowFn())
		return res
	}

	minHealthy := p.MinHealthyConnectors
	if minHealthy <= 0 {
		minHealthy = DefaultMinHealthyConnectors
	}

	res.ActiveConnectors = intPtr(count)
	res.LatencyMS = elapsedMillis(start, nowFn())
	res.CheckedAt = nowFn().UTC()

	declaredStatus := strings.ToLower(strings.TrimSpace(payload.Status))
	if declaredStatus == "" && payload.Result != nil {
		declaredStatus = strings.ToLower(strings.TrimSpace(payload.Result.Status))
	}

	if payload.Healthy != nil && !*payload.Healthy {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeNoConnectors
		res.Error = "tunnel reported unhealthy"
		return res
	}

	switch declaredStatus {
	case "", "healthy", "ok", "active", "up", "connected", "ready":
		// Allowed healthy or count-only status; proceed to connector checks.
	case "degraded":
		if count == 0 {
			res.Status = StatusUnhealthy
			res.ErrorCode = ErrCodeNoConnectors
			res.Error = "no active tunnel connectors"
			return res
		}
		res.Status = StatusDegraded
		res.ErrorCode = ErrCodeDegradedTunnel
		res.Error = "tunnel reported degraded status"
		return res
	case "down", "inactive", "unhealthy", "error", "failed", "disconnected":
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeNoConnectors
		res.Error = "tunnel reported unhealthy status"
		return res
	default:
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeMalformedResponse
		res.Error = "unrecognized tunnel status"
		return res
	}

	if count == 0 {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeNoConnectors
		res.Error = "no active tunnel connectors"
		return res
	}

	if count < minHealthy {
		res.Status = StatusDegraded
		res.ErrorCode = ErrCodeDegradedTunnel
		res.Error = fmt.Sprintf("active tunnel connectors (%d) below healthy threshold (%d)", count, minHealthy)
		return res
	}

	res.Status = StatusHealthy
	return res
}

func extractConnectorCount(p *tunnelPayload) (int, bool) {
	if p.ActiveConnectors != nil {
		return *p.ActiveConnectors, true
	}
	if p.Connections != nil {
		return countValidConnectors(p.Connections)
	}
	if p.Connectors != nil {
		return countValidConnectors(p.Connectors)
	}
	if p.Result != nil {
		if p.Result.ActiveConnectors != nil {
			return *p.Result.ActiveConnectors, true
		}
		if p.Result.Connections != nil {
			return countValidConnectors(p.Result.Connections)
		}
		if p.Result.Connectors != nil {
			return countValidConnectors(p.Result.Connectors)
		}
	}
	return 0, false
}

func countValidConnectors(entries []json.RawMessage) (int, bool) {
	for _, entry := range entries {
		var obj map[string]json.RawMessage
		if err := decodeStrictJSON(entry, &obj); err != nil || obj == nil || len(obj) == 0 {
			return 0, false
		}
	}
	return len(entries), true
}

// -----------------------------------------------------------------------------
// 2. CaddyLeafCertProbe
// -----------------------------------------------------------------------------

// CaddyLeafCertProbe inspects the Caddy TLS leaf certificate from a PEM file or
// a live TLS endpoint and reports exact seconds_to_expiry and health status.
type CaddyLeafCertProbe struct {
	ProbeName          string
	CertPath           string
	Address            string
	ServerName         string
	RootCAs            *x509.CertPool
	InsecureSkipVerify bool
	WarnThreshold      time.Duration
	ProbeTimeout       time.Duration
	MaxFileBytes       int64
	Now                func() time.Time
}

// Name returns the probe name (defaults to "caddy_leaf_cert").
func (p *CaddyLeafCertProbe) Name() string {
	if strings.TrimSpace(p.ProbeName) != "" {
		return p.ProbeName
	}
	return "caddy_leaf_cert"
}

// Timeout returns the per-probe timeout.
func (p *CaddyLeafCertProbe) Timeout() time.Duration {
	if p.ProbeTimeout > 0 {
		return p.ProbeTimeout
	}
	return DefaultProbeTimeout
}

// Check inspects the configured Caddy leaf certificate.
func (p *CaddyLeafCertProbe) Check(ctx context.Context) ProbeResult {
	warnThreshold := p.WarnThreshold
	if warnThreshold <= 0 {
		warnThreshold = DefaultCaddyLeafWarnThreshold
	}
	return checkCert(ctx, certCheckSpec{
		name:               p.Name(),
		certPath:           p.CertPath,
		address:            p.Address,
		serverName:         p.ServerName,
		rootCAs:            p.RootCAs,
		insecureSkipVerify: p.InsecureSkipVerify,
		warnThreshold:      warnThreshold,
		maxFileBytes:       p.MaxFileBytes,
		emitRestartWindow:  false,
		nowFn:              resolveNow(p.Now),
	})
}

// -----------------------------------------------------------------------------
// 3. ConnectGatewayCertProbe
// -----------------------------------------------------------------------------

// ConnectGatewayCertProbe inspects the 24-hour Anvil Connect gateway
// certificate from a PEM file or TLS endpoint, reporting exact seconds_to_expiry
// and whether the certificate is inside the restart window.
type ConnectGatewayCertProbe struct {
	ProbeName              string
	CertPath               string
	Address                string
	ServerName             string
	RootCAs                *x509.CertPool
	InsecureSkipVerify     bool
	RestartWindowThreshold time.Duration
	ProbeTimeout           time.Duration
	MaxFileBytes           int64
	Now                    func() time.Time
}

// Name returns the probe name (defaults to "connect_gateway_cert").
func (p *ConnectGatewayCertProbe) Name() string {
	if strings.TrimSpace(p.ProbeName) != "" {
		return p.ProbeName
	}
	return "connect_gateway_cert"
}

// Timeout returns the per-probe timeout.
func (p *ConnectGatewayCertProbe) Timeout() time.Duration {
	if p.ProbeTimeout > 0 {
		return p.ProbeTimeout
	}
	return DefaultProbeTimeout
}

// Check inspects the configured Anvil Connect 24-hour gateway certificate.
func (p *ConnectGatewayCertProbe) Check(ctx context.Context) ProbeResult {
	threshold := p.RestartWindowThreshold
	if threshold <= 0 {
		threshold = DefaultConnectRestartWindowThreshold
	}
	return checkCert(ctx, certCheckSpec{
		name:               p.Name(),
		certPath:           p.CertPath,
		address:            p.Address,
		serverName:         p.ServerName,
		rootCAs:            p.RootCAs,
		insecureSkipVerify: p.InsecureSkipVerify,
		warnThreshold:      threshold,
		maxFileBytes:       p.MaxFileBytes,
		emitRestartWindow:  true,
		nowFn:              resolveNow(p.Now),
	})
}

type certCheckSpec struct {
	name               string
	certPath           string
	address            string
	serverName         string
	rootCAs            *x509.CertPool
	insecureSkipVerify bool
	warnThreshold      time.Duration
	maxFileBytes       int64
	emitRestartWindow  bool
	nowFn              func() time.Time
}

func checkCert(ctx context.Context, spec certCheckSpec) ProbeResult {
	start := spec.nowFn()
	res := ProbeResult{
		Name:      spec.name,
		CheckedAt: start.UTC(),
	}

	hasPath := strings.TrimSpace(spec.certPath) != ""
	hasAddr := strings.TrimSpace(spec.address) != ""
	if hasPath == hasAddr {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeInvalidConfig
		res.Error = "exactly one of cert_path or address must be configured"
		res.LatencyMS = elapsedMillis(start, spec.nowFn())
		return res
	}

	var (
		cert *x509.Certificate
		code string
		msg  string
	)
	if hasPath {
		maxBytes := spec.maxFileBytes
		if maxBytes <= 0 {
			maxBytes = DefaultMaxCertFileBytes
		}
		cert, code, msg = loadLeafCertFromFile(spec.certPath, maxBytes)
	} else {
		cert, code, msg = fetchLeafCertFromTLS(ctx, spec.address, spec.serverName, spec.rootCAs, spec.insecureSkipVerify, spec.nowFn)
	}

	now := spec.nowFn()
	res.CheckedAt = now.UTC()
	res.LatencyMS = elapsedMillis(start, now)

	if code != ErrCodeNone {
		res.Status = StatusUnhealthy
		res.ErrorCode = code
		res.Error = msg
		return res
	}

	return certificateResult(res, now, cert.NotBefore, cert.NotAfter, spec.warnThreshold, spec.emitRestartWindow)
}

func certificateResult(res ProbeResult, now, validFrom, expiry time.Time, warnThreshold time.Duration, emitRestartWindow bool) ProbeResult {
	remaining := expiry.Sub(now)
	// Unix seconds preserve the full certificate range beyond time.Duration.
	secs := expiry.Unix() - now.Unix()
	if expiry.Nanosecond() < now.Nanosecond() {
		secs--
	}
	res.SecondsToExpiry = int64Ptr(secs)

	if !now.Before(expiry) {
		res.Status = StatusExpired
		res.ErrorCode = ErrCodeCertExpired
		res.Error = "certificate has expired"
		if emitRestartWindow {
			res.RestartWindow = boolPtr(true)
		}
		return res
	}

	if now.Before(validFrom) {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeCertNotYetValid
		res.Error = "certificate is not yet valid"
		if emitRestartWindow {
			res.RestartWindow = boolPtr(false)
		}
		return res
	}

	if remaining <= warnThreshold {
		res.Status = StatusExpiring
		res.ErrorCode = ErrCodeCertExpiring
		if emitRestartWindow {
			res.RestartWindow = boolPtr(true)
			res.Error = "certificate is inside restart window"
		} else {
			res.Error = "certificate expiring within threshold"
		}
		return res
	}

	res.Status = StatusHealthy
	if emitRestartWindow {
		res.RestartWindow = boolPtr(false)
	}
	return res
}

func loadLeafCertFromFile(path string, maxBytes int64) (*x509.Certificate, string, string) {
	raw, code, msg := readBoundedFile(path, maxBytes)
	if code != ErrCodeNone {
		return nil, code, msg
	}

	rest := raw
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			return nil, ErrCodeCertInvalid, "no valid PEM certificate block found"
		}
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, ErrCodeCertInvalid, "failed to parse X.509 certificate"
			}
			return cert, ErrCodeNone, ""
		}
		rest = remaining
	}
}

func fetchLeafCertFromTLS(ctx context.Context, addr, serverName string, rootCAs *x509.CertPool, insecureSkipVerify bool, nowFn func() time.Time) (*x509.Certificate, string, string) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" || port == "" {
		return nil, ErrCodeInvalidConfig, "invalid TLS endpoint address"
	}

	sni := strings.TrimSpace(serverName)
	if sni == "" {
		sni = host
	}

	var verifyErr error
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{},
		Config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: sni,
			// Verification is performed explicitly in VerifyConnection so trusted
			// expired or not-yet-valid leaves still report exact expiry diagnostics
			// while untrusted chains or mismatched hostnames fail closed.
			InsecureSkipVerify: true, //nolint:gosec // Verified in VerifyConnection below unless insecureSkipVerify is true.
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					verifyErr = errors.New("no peer certificate")
					return verifyErr
				}
				if insecureSkipVerify {
					return nil
				}
				err := verifyPeerChainAllowingLeafTimeError(cs.PeerCertificates, sni, rootCAs, nowFn())
				if err != nil {
					verifyErr = err
				}
				return err
			},
		},
	}

	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, ErrCodeTimeout, "TLS probe timed out"
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return nil, ErrCodeCanceled, "TLS probe canceled"
		}
		if verifyErr != nil {
			return nil, ErrCodeTLSFailed, "TLS verification failed"
		}
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			return nil, ErrCodeDialFailed, "failed to connect to TLS endpoint"
		}
		return nil, ErrCodeTLSFailed, "TLS handshake failed"
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, ErrCodeTLSFailed, "unexpected non-TLS connection"
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, ErrCodeNoPeerCert, "no peer certificate presented"
	}
	return state.PeerCertificates[0], ErrCodeNone, ""
}

// verifyPeerChainAllowingLeafTimeError verifies the peer certificate chain and
// hostname against rootCAs. If verification fails solely because the leaf
// certificate is expired or not yet valid, it re-verifies the chain and
// hostname at a timestamp inside the leaf's validity window so checkCert can
// still emit exact seconds_to_expiry, StatusExpired, and restart_window flags
// without trusting unverified chains or mismatched hostnames.
func verifyPeerChainAllowingLeafTimeError(certs []*x509.Certificate, sni string, rootCAs *x509.CertPool, now time.Time) error {
	leaf := certs[0]
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}

	opts := x509.VerifyOptions{
		DNSName:       sni,
		Roots:         rootCAs,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	_, err := leaf.Verify(opts)
	if err == nil {
		return nil
	}

	var invalidErr x509.CertificateInvalidError
	if !errors.As(err, &invalidErr) || invalidErr.Reason != x509.Expired {
		return err
	}

	// Only allow the handshake to proceed if the leaf itself is outside its
	// validity window AND the chain + hostname verify cleanly inside that window.
	leafOutOfWindow := !now.Before(leaf.NotAfter) || now.Before(leaf.NotBefore)
	if !leafOutOfWindow || leaf.NotAfter.Before(leaf.NotBefore) {
		return err
	}

	opts.CurrentTime = leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
	if _, reErr := leaf.Verify(opts); reErr != nil {
		return reErr
	}
	return nil
}

// -----------------------------------------------------------------------------
// 4. AutheliaProbe
// -----------------------------------------------------------------------------

// AutheliaProbe performs a bounded HTTP readiness check against Authelia
// (for example http://127.0.0.1:9091/api/health).
type AutheliaProbe struct {
	ProbeName        string
	Endpoint         string
	ProbeTimeout     time.Duration
	MaxResponseBytes int64
	HTTPClient       *http.Client
	Now              func() time.Time
}

// Name returns the probe name (defaults to "authelia").
func (p *AutheliaProbe) Name() string {
	if strings.TrimSpace(p.ProbeName) != "" {
		return p.ProbeName
	}
	return "authelia"
}

// Timeout returns the per-probe timeout.
func (p *AutheliaProbe) Timeout() time.Duration {
	if p.ProbeTimeout > 0 {
		return p.ProbeTimeout
	}
	return DefaultProbeTimeout
}

type autheliaHealthPayload struct {
	Status string `json:"status"`
}

// Check executes the bounded Authelia HTTP readiness probe.
func (p *AutheliaProbe) Check(ctx context.Context) ProbeResult {
	nowFn := resolveNow(p.Now)
	start := nowFn()
	res := ProbeResult{
		Name:      p.Name(),
		CheckedAt: start.UTC(),
	}

	if strings.TrimSpace(p.Endpoint) == "" {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeInvalidConfig
		res.Error = "endpoint must be configured"
		res.LatencyMS = elapsedMillis(start, nowFn())
		return res
	}

	maxBytes := p.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}

	body, contentType, code, msg := fetchBoundedHTTP(ctx, p.HTTPClient, p.Endpoint, maxBytes)
	res.CheckedAt = nowFn().UTC()
	res.LatencyMS = elapsedMillis(start, nowFn())

	if code != ErrCodeNone {
		res.Status = StatusUnhealthy
		res.ErrorCode = code
		res.Error = msg
		return res
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || strings.Contains(strings.ToLower(contentType), "text/html") {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeMalformedResponse
		res.Error = "Authelia health response is empty or not JSON"
		return res
	}
	var payload *autheliaHealthPayload
	if err := decodeStrictJSON(trimmed, &payload); err != nil {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeMalformedResponse
		res.Error = "malformed Authelia health JSON"
		return res
	}
	if payload == nil || strings.TrimSpace(payload.Status) == "" {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeMalformedResponse
		res.Error = "Authelia health JSON missing status"
		return res
	}
	if !strings.EqualFold(strings.TrimSpace(payload.Status), "ok") {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeBadStatus
		res.Error = "Authelia reported non-OK status"
		return res
	}

	res.Status = StatusHealthy
	return res
}

// -----------------------------------------------------------------------------
// 5. DaemonProbe
// -----------------------------------------------------------------------------

// DaemonProbe performs a bounded HTTP or Unix-domain-socket liveness check for
// local control-plane daemons (bench-proxy, bench-egress, bench-provisioner).
type DaemonProbe struct {
	ProbeName      string
	Endpoint       string
	SocketPath     string
	SocketHTTPPath string
	// SocketNDJSON sends {"action":"status"}\n over the Unix socket and expects
	// a single JSON line with "ok": true or a healthy status.
	SocketNDJSON     bool
	ProbeTimeout     time.Duration
	MaxResponseBytes int64
	HTTPClient       *http.Client
	Now              func() time.Time
}

// NewProxyDaemonProbe returns a DaemonProbe configured for bench-proxy.
func NewProxyDaemonProbe(endpoint string, timeout time.Duration) *DaemonProbe {
	return &DaemonProbe{
		ProbeName:    "bench-proxy",
		Endpoint:     endpoint,
		ProbeTimeout: timeout,
	}
}

// NewEgressDaemonProbe returns a DaemonProbe configured for bench-egress over a Unix socket.
func NewEgressDaemonProbe(socketPath string, timeout time.Duration) *DaemonProbe {
	return &DaemonProbe{
		ProbeName:    "bench-egress",
		SocketPath:   socketPath,
		ProbeTimeout: timeout,
	}
}

// NewProvisionerDaemonProbe returns a DaemonProbe configured for bench-provisioner over a Unix socket.
func NewProvisionerDaemonProbe(socketPath string, timeout time.Duration) *DaemonProbe {
	return &DaemonProbe{
		ProbeName:    "bench-provisioner",
		SocketPath:   socketPath,
		ProbeTimeout: timeout,
	}
}

// Name returns the daemon probe name (defaults to "daemon").
func (p *DaemonProbe) Name() string {
	if strings.TrimSpace(p.ProbeName) != "" {
		return p.ProbeName
	}
	return "daemon"
}

// Timeout returns the per-probe timeout.
func (p *DaemonProbe) Timeout() time.Duration {
	if p.ProbeTimeout > 0 {
		return p.ProbeTimeout
	}
	return DefaultProbeTimeout
}

// Check executes the bounded HTTP or Unix-socket liveness probe.
func (p *DaemonProbe) Check(ctx context.Context) ProbeResult {
	nowFn := resolveNow(p.Now)
	start := nowFn()
	res := ProbeResult{
		Name:      p.Name(),
		CheckedAt: start.UTC(),
	}

	hasEndpoint := strings.TrimSpace(p.Endpoint) != ""
	hasSocket := strings.TrimSpace(p.SocketPath) != ""
	if hasEndpoint == hasSocket {
		res.Status = StatusUnhealthy
		res.ErrorCode = ErrCodeInvalidConfig
		res.Error = "exactly one of endpoint or socket_path must be configured"
		res.LatencyMS = elapsedMillis(start, nowFn())
		return res
	}

	maxBytes := p.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}

	var (
		code string
		msg  string
	)
	if hasEndpoint {
		_, _, code, msg = fetchBoundedHTTP(ctx, p.HTTPClient, p.Endpoint, maxBytes)
	} else if p.SocketNDJSON {
		code, msg = checkUnixSocketNDJSON(ctx, p.SocketPath, maxBytes)
	} else if strings.TrimSpace(p.SocketHTTPPath) != "" {
		code, msg = checkUnixSocketHTTP(ctx, p.SocketPath, p.SocketHTTPPath, maxBytes)
	} else {
		code, msg = checkUnixSocketDial(ctx, p.SocketPath)
	}

	res.CheckedAt = nowFn().UTC()
	res.LatencyMS = elapsedMillis(start, nowFn())

	if code != ErrCodeNone {
		res.Status = StatusUnhealthy
		res.ErrorCode = code
		res.Error = msg
		return res
	}

	res.Status = StatusHealthy
	return res
}

func checkUnixSocketDial(ctx context.Context, socketPath string) (string, string) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ErrCodeTimeout, "unix socket probe timed out"
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return ErrCodeCanceled, "unix socket probe canceled"
		}
		return ErrCodeDialFailed, "failed to connect to unix socket"
	}
	_ = conn.Close()
	return ErrCodeNone, ""
}

func checkUnixSocketNDJSON(ctx context.Context, socketPath string, maxBytes int64) (string, string) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ErrCodeTimeout, "unix socket probe timed out"
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return ErrCodeCanceled, "unix socket probe canceled"
		}
		return ErrCodeDialFailed, "failed to connect to unix socket"
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(DefaultProbeTimeout))
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	if _, err := conn.Write([]byte("{\"action\":\"status\"}\n")); err != nil {
		if ctx.Err() != nil {
			return classifyContextErr(ctx)
		}
		return ErrCodeReadFailed, "failed to write status request"
	}
	// Bounded read of exactly one line.
	line := make([]byte, 0, 512)
	buf := make([]byte, 1)
	for {
		n, err := conn.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			line = append(line, buf[0])
			if int64(len(line)) > maxBytes {
				return ErrCodeResponseTooLarge, "status response exceeds maximum allowed size"
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(bytes.TrimSpace(line)) > 0 {
				break
			}
			if ctx.Err() != nil {
				return classifyContextErr(ctx)
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return ErrCodeTimeout, "unix socket probe timed out"
			}
			return ErrCodeReadFailed, "failed to read status response"
		}
	}
	var payload struct {
		OK     *bool  `json:"ok"`
		Status string `json:"status"`
	}
	if err := decodeStrictJSON(bytes.TrimSpace(line), &payload); err != nil {
		return ErrCodeMalformedResponse, "malformed daemon status JSON"
	}
	if payload.OK != nil {
		if *payload.OK {
			return ErrCodeNone, ""
		}
		return ErrCodeBadStatus, "daemon reported not ok"
	}
	switch strings.ToLower(strings.TrimSpace(payload.Status)) {
	case "ok", "healthy", "ready", "up":
		return ErrCodeNone, ""
	case "":
		return ErrCodeMalformedResponse, "daemon status JSON missing ok/status"
	}
	return ErrCodeBadStatus, "daemon reported non-healthy status"
}

func checkUnixSocketHTTP(ctx context.Context, socketPath, httpPath string, maxBytes int64) (string, string) {
	if !strings.HasPrefix(httpPath, "/") {
		return ErrCodeInvalidConfig, "socket HTTP path must start with /"
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "unix", socketPath)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	_, _, code, msg := fetchBoundedHTTP(ctx, client, "http://unix"+httpPath, maxBytes)
	return code, msg
}

// -----------------------------------------------------------------------------
// Shared bounded I/O & helpers
// -----------------------------------------------------------------------------

func fetchBoundedHTTP(ctx context.Context, customClient *http.Client, endpoint string, maxBytes int64) ([]byte, string, string, string) {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, "", ErrCodeInvalidConfig, "invalid HTTP endpoint URL"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, "", ErrCodeInvalidConfig, "failed to construct HTTP request"
	}

	var (
		client         *http.Client
		ownedTransport *http.Transport
	)
	if customClient == nil {
		ownedTransport = &http.Transport{
			DisableKeepAlives: true,
		}
		client = &http.Client{
			Transport: ownedTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		copied := *customClient
		copied.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		client = &copied
	}
	if ownedTransport != nil {
		defer ownedTransport.CloseIdleConnections()
	}

	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, "", ErrCodeTimeout, "HTTP probe timed out"
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return nil, "", ErrCodeCanceled, "HTTP probe canceled"
		}
		return nil, "", ErrCodeDialFailed, "HTTP probe request failed"
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Drain a small bounded amount before closing, never exposing body content.
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		return nil, "", ErrCodeBadStatus, fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, "", ErrCodeTimeout, "HTTP response read timed out"
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return nil, "", ErrCodeCanceled, "HTTP response read canceled"
		}
		return nil, "", ErrCodeReadFailed, "failed to read HTTP response body"
	}
	if int64(len(body)) > maxBytes {
		return nil, "", ErrCodeResponseTooLarge, "HTTP response exceeds maximum allowed size"
	}

	return body, resp.Header.Get("Content-Type"), ErrCodeNone, ""
}

func readBoundedFile(path string, maxBytes int64) ([]byte, string, string) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrCodeReadFailed, "failed to open file"
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, ErrCodeReadFailed, "path is not a regular file"
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, ErrCodeReadFailed, "failed to read file"
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrCodeResponseTooLarge, "file exceeds maximum allowed size"
	}
	return data, ErrCodeNone, ""
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func classifyContextErr(probeCtx context.Context) (string, string) {
	if errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
		return ErrCodeTimeout, "probe timed out"
	}
	if errors.Is(probeCtx.Err(), context.Canceled) {
		return ErrCodeCanceled, "probe canceled"
	}
	return ErrCodeTimeout, "probe timed out"
}

func resolveNow(fn func() time.Time) func() time.Time {
	if fn != nil {
		return fn
	}
	return time.Now
}

func elapsedMillis(start, end time.Time) int64 {
	d := end.Sub(start)
	if d < 0 {
		return 0
	}
	return d.Milliseconds()
}

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }
func boolPtr(v bool) *bool    { return &v }
