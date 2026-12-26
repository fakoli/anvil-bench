package edge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fakoli/anvil-bench/internal/config"
)

// Hardened Caddy defaults and constants.
const (
	DefaultCloudflareListen = "127.0.0.1:19443"
	DefaultDirectACMEListen = ":443"
	DefaultGracePeriod      = "15s"
	DefaultLogOutput        = "stdout"
	DefaultWebSocketPrefix  = "/chord"

	ServerNameEdge        = "edge"
	ServerNameOriginProxy = "anvil_connect_origin_proxy"

	// Single-origin (Owner Decision A3) loopback defaults behind Anvil
	// Connect's origin_proxy on https://bench.example.test.
	DefaultOriginProxyListen  = "127.0.0.1:18471"
	DefaultBenchAPIUpstream   = "127.0.0.1:18468"
	DefaultBenchProxyUpstream = "127.0.0.1:18470"

	// cfConnectingIPHeader carries the original client IP set by cloudflared.
	cfConnectingIPHeader = "Cf-Connecting-Ip"
	// cfConnectingIPPattern only accepts literal IPv4/IPv6 characters so the
	// forwarded value can never inject list separators or arbitrary text.
	cfConnectingIPPattern = `^[0-9A-Fa-f.:]{2,45}$`
)

// loopbackRanges are the only peer ranges trusted to supply Cf-Connecting-Ip
// (the local cloudflared connector) in cloudflare mode.
var loopbackRanges = []string{"127.0.0.1/8", "::1/128"}

// antiSpoofScrubHeaders is the exact 23-header anti-spoof scrub list deleted
// from every inbound request at the Caddy edge before forwarding upstream.
// Keep in sync with deploy/caddy/README.md.
var antiSpoofScrubHeaders = []string{
	"Cf-Access-Jwt-Assertion",
	"Forwarded",
	"Remote-Email",
	"Remote-Groups",
	"Remote-Name",
	"Remote-User",
	"Tailscale-User-Login",
	"X-Amzn-Oidc-Data",
	"X-Amzn-Oidc-Identity",
	"X-Anvil-Connect-Identity",
	"X-Anvil-Connect-User",
	"X-Anvil-Roam-Identity",
	"X-Auth-Request-Email",
	"X-Auth-Request-Groups",
	"X-Auth-Request-Preferred-Username",
	"X-Auth-Request-User",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Port",
	"X-Forwarded-Proto",
	"X-Goog-Authenticated-User-Email",
	"X-Goog-Authenticated-User-Id",
	"X-Real-IP",
}

// filteredLogFields are explicitly deleted by Caddy's filter log encoder so
// bearer tokens, cookies, signed identity assertions, and OIDC callback URIs
// never reach disk logs.
var filteredLogFields = []string{
	"headers",
	"request>headers",
	"request>headers>Authorization",
	"request>headers>Cookie",
	"request>headers>Proxy-Authorization",
	"request>headers>Set-Cookie",
	"request>headers>X-Anvil-Connect-Identity",
	"request>headers>X-Anvil-Roam-Identity",
	"request>headers>X-Api-Key",
	"request>uri",
	"resp_headers",
	"resp_headers>Set-Cookie",
	"uri",
}

// AntiSpoofScrubHeaders returns a fresh sorted copy of the exact 23 headers
// scrubbed at the Caddy edge.
func AntiSpoofScrubHeaders() []string {
	out := make([]string, len(antiSpoofScrubHeaders))
	copy(out, antiSpoofScrubHeaders)
	return out
}

// FilteredLogFields returns a fresh sorted copy of the JSON log fields
// deleted by the secret-free log filter.
func FilteredLogFields() []string {
	out := make([]string, len(filteredLogFields))
	copy(out, filteredLogFields)
	return out
}

// TLSConfig configures edge TLS termination according to Mode.
type TLSConfig struct {
	// CertFile and KeyFile are required absolute paths in "cloudflare" mode
	// (provided TLS leaf certificate) and must be empty in "direct-acme" mode.
	CertFile string `json:"cert_file,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`

	// ACMEEmail and ACMECA are optional settings for "direct-acme" mode and
	// must be empty in "cloudflare" mode.
	ACMEEmail string `json:"acme_email,omitempty"`
	ACMECA    string `json:"acme_ca,omitempty"`
}

// OriginProxyRoute describes a single loopback path route handled by
// anvil_connect_origin_proxy.
type OriginProxyRoute struct {
	// PathPrefix is the Caddy path matcher (for example, "/api/v1/*" or "/").
	PathPrefix string `json:"path_prefix"`
	// Upstream is the loopback dial target (for example, "127.0.0.1:18468").
	Upstream string `json:"upstream"`
	// PreserveIdentity must be explicitly true to forward X-Anvil-Connect-Identity.
	// Default false fails closed by deleting X-Anvil-Connect-Identity before proxying.
	PreserveIdentity bool `json:"preserve_identity,omitempty"`
}

// OriginProxyConfig configures the loopback origin path multiplexer server.
type OriginProxyConfig struct {
	Listen string             `json:"listen"`
	Routes []OriginProxyRoute `json:"routes"`
}

// DefaultSingleOriginProxyConfig returns the single-origin (Owner Decision A3)
// origin_proxy path mux served on https://bench.example.test behind Anvil
// Connect. Routes are returned in declared order:
//
//  1. /api/v1*              -> bench-api   (preserve_identity: true)
//  2. /assets/anvil-bench-* -> bench-api   (preserve_identity: false)
//  3. /_anvil*              -> bench-proxy (preserve_identity: true)
//  4. /_pi-roam*            -> bench-proxy (preserve_identity: true)
//  5. /chord*               -> bench-proxy (preserve_identity: true)
//  6. /_runtime*            -> bench-proxy (preserve_identity: true)
//  7. /*                    -> bench-api   (preserve_identity: true)
//
// Empty arguments fall back to DefaultOriginProxyListen,
// DefaultBenchAPIUpstream, and DefaultBenchProxyUpstream. Every upstream must
// still pass loopback-only dial validation when rendered. The six non-root
// prefixes are mutually disjoint, so the renderer's deterministic specificity
// ordering keeps the same routing semantics with the "/*" catch-all last.
func DefaultSingleOriginProxyConfig(listen, apiUpstream, proxyUpstream string) OriginProxyConfig {
	if strings.TrimSpace(listen) == "" {
		listen = DefaultOriginProxyListen
	}
	if strings.TrimSpace(apiUpstream) == "" {
		apiUpstream = DefaultBenchAPIUpstream
	}
	if strings.TrimSpace(proxyUpstream) == "" {
		proxyUpstream = DefaultBenchProxyUpstream
	}
	return OriginProxyConfig{
		Listen: listen,
		Routes: []OriginProxyRoute{
			{PathPrefix: "/api/v1*", Upstream: apiUpstream, PreserveIdentity: true},
			{PathPrefix: "/assets/anvil-bench-*", Upstream: apiUpstream, PreserveIdentity: false},
			{PathPrefix: "/_anvil*", Upstream: proxyUpstream, PreserveIdentity: true},
			{PathPrefix: "/_pi-roam*", Upstream: proxyUpstream, PreserveIdentity: true},
			{PathPrefix: "/chord*", Upstream: proxyUpstream, PreserveIdentity: true},
			{PathPrefix: "/_runtime*", Upstream: proxyUpstream, PreserveIdentity: true},
			{PathPrefix: "/*", Upstream: apiUpstream, PreserveIdentity: true},
		},
	}
}

// CaddyConfig defines the inputs for deterministic hardened Caddy JSON rendering.
type CaddyConfig struct {
	// Mode must match internal/config ("cloudflare" or "direct-acme").
	Mode string `json:"mode"`
	// Listen overrides the default edge bind address ("127.0.0.1:19443" for
	// cloudflare, ":443" for direct-acme).
	Listen string `json:"listen,omitempty"`
	// GracePeriod overrides the default finite HTTP shutdown grace period ("15s").
	GracePeriod string `json:"grace_period,omitempty"`
	// PublicHosts are the public hostnames forwarded to Anvil Connect ingress.sock.
	PublicHosts []string `json:"public_hosts"`
	// ConnectIngressSocket is the absolute path to Anvil Connect's ingress.sock.
	ConnectIngressSocket string `json:"connect_ingress_socket"`
	// WebSocketPaths restricts HTTP/1.1 WebSocket upgrades to adapter-declared
	// path prefixes (defaults to ["/chord", "/chord/*"]).
	WebSocketPaths []string `json:"websocket_paths,omitempty"`
	// AuthHost and AuthUpstream optionally route the Authelia OIDC host directly.
	AuthHost     string `json:"auth_host,omitempty"`
	AuthUpstream string `json:"auth_upstream,omitempty"`
	// TrustCFConnectingIPOnLoopback must be false in direct-acme mode (true
	// fails closed). In cloudflare mode, true forwards a non-empty
	// Cf-Connecting-Ip from a loopback peer (cloudflared) as X-Forwarded-For so
	// Authelia and Anvil Connect rate-limit the real client instead of
	// 127.0.0.1; false deletes Cf-Connecting-Ip.
	TrustCFConnectingIPOnLoopback bool `json:"trust_cf_connecting_ip_on_loopback,omitempty"`
	// TLS holds mode-specific TLS settings.
	TLS TLSConfig `json:"tls"`
	// OriginProxy optionally configures the loopback anvil_connect_origin_proxy mux.
	OriginProxy *OriginProxyConfig `json:"origin_proxy,omitempty"`
	// LogOutput defaults to "stdout"; when set to an absolute path, logs are
	// written as filtered JSON to that file.
	LogOutput string `json:"log_output,omitempty"`
}

// ManifestRenderOptions supplies runtime paths and optional routes when
// constructing a CaddyConfig from a validated config.Manifest.
type ManifestRenderOptions struct {
	ConnectIngressSocket string
	TLS                  TLSConfig
	AuthUpstream         string
	WebSocketPaths       []string
	OriginProxy          *OriginProxyConfig
	LogOutput            string
}

// CaddyConfigFromManifest derives a CaddyConfig from a validated unified
// manifest while enforcing all edge mode invariants.
func CaddyConfigFromManifest(m *config.Manifest, opts ManifestRenderOptions) (CaddyConfig, error) {
	if m == nil {
		return CaddyConfig{}, errors.New("edge: manifest must not be nil")
	}
	if err := m.Validate(); err != nil {
		return CaddyConfig{}, fmt.Errorf("edge: invalid manifest: %w", err)
	}

	publicHost, err := hostFromHTTPSOrigin(m.PublicOrigin)
	if err != nil {
		return CaddyConfig{}, fmt.Errorf("edge: invalid public_origin: %w", err)
	}

	cfg := CaddyConfig{
		Mode:                          m.Edge.Mode,
		Listen:                        m.Edge.CaddyListen,
		GracePeriod:                   DefaultGracePeriod,
		PublicHosts:                   []string{publicHost},
		ConnectIngressSocket:          opts.ConnectIngressSocket,
		WebSocketPaths:                opts.WebSocketPaths,
		TrustCFConnectingIPOnLoopback: m.Edge.TrustCFConnectingIPOnLoopback,
		TLS:                           opts.TLS,
		OriginProxy:                   opts.OriginProxy,
		LogOutput:                     opts.LogOutput,
	}

	if strings.TrimSpace(opts.AuthUpstream) != "" {
		authHost, err := hostFromHTTPSOrigin(m.Identity.AuthOrigin)
		if err != nil {
			return CaddyConfig{}, fmt.Errorf("edge: invalid identity.auth_origin: %w", err)
		}
		cfg.AuthHost = authHost
		cfg.AuthUpstream = opts.AuthUpstream
	}

	return cfg, nil
}

// RenderCaddyJSON validates cfg and renders deterministic, hardened Caddy v2
// JSON bytes with a trailing newline.
func RenderCaddyJSON(cfg CaddyConfig) ([]byte, error) {
	norm, err := normalizeAndValidate(cfg)
	if err != nil {
		return nil, err
	}

	doc := buildCaddyDocument(norm)
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("edge: marshal caddy json: %w", err)
	}
	return append(raw, '\n'), nil
}

type normalizedCaddyConfig struct {
	mode                 string
	listen               string
	gracePeriod          string
	publicHosts          []string
	connectIngressSocket string
	webSocketPaths       []string
	authHost             string
	authUpstream         string
	tls                  TLSConfig
	originProxy          *OriginProxyConfig
	logOutput            string

	trustCFConnectingIPOnLoopback bool
}

func normalizeAndValidate(cfg CaddyConfig) (normalizedCaddyConfig, error) {
	var out normalizedCaddyConfig

	switch cfg.Mode {
	case config.EdgeModeCloudflare, config.EdgeModeDirectACME:
		out.mode = cfg.Mode
	default:
		return out, fmt.Errorf("edge: unsupported edge mode %q (must be %q or %q)", cfg.Mode, config.EdgeModeCloudflare, config.EdgeModeDirectACME)
	}

	// Enforce direct-acme Cf-Connecting-Ip fail-closed invariant.
	if out.mode == config.EdgeModeDirectACME && cfg.TrustCFConnectingIPOnLoopback {
		return out, errors.New("edge: trust_cf_connecting_ip_on_loopback must be false when mode is \"direct-acme\"")
	}
	out.trustCFConnectingIPOnLoopback = out.mode == config.EdgeModeCloudflare && cfg.TrustCFConnectingIPOnLoopback

	// Listen address validation per mode.
	listen := strings.TrimSpace(cfg.Listen)
	if listen == "" {
		if out.mode == config.EdgeModeCloudflare {
			listen = DefaultCloudflareListen
		} else {
			listen = DefaultDirectACMEListen
		}
	}
	if err := validateEdgeListen(out.mode, listen); err != nil {
		return out, err
	}
	out.listen = listen

	// Grace period validation.
	grace := strings.TrimSpace(cfg.GracePeriod)
	if grace == "" {
		grace = DefaultGracePeriod
	}
	d, err := time.ParseDuration(grace)
	if err != nil || d <= 0 {
		return out, fmt.Errorf("edge: grace_period %q must be a positive duration", grace)
	}
	out.gracePeriod = grace

	// TLS validation per mode.
	if err := validateTLS(out.mode, cfg.TLS); err != nil {
		return out, err
	}
	out.tls = cfg.TLS

	// Connect ingress Unix socket validation.
	if err := validateAbsoluteSafePath("connect_ingress_socket", cfg.ConnectIngressSocket); err != nil {
		return out, err
	}
	out.connectIngressSocket = cfg.ConnectIngressSocket

	// Public hosts normalization (deduplicated + sorted).
	publicHosts, err := normalizeHosts("public_hosts", cfg.PublicHosts)
	if err != nil {
		return out, err
	}
	out.publicHosts = publicHosts

	// Optional Authelia host + upstream validation.
	authHost := strings.ToLower(strings.TrimSpace(cfg.AuthHost))
	authUpstream := strings.TrimSpace(cfg.AuthUpstream)
	if (authHost == "") != (authUpstream == "") {
		return out, errors.New("edge: auth_host and auth_upstream must either both be set or both be empty")
	}
	if authHost != "" {
		if err := validateHostname("auth_host", authHost); err != nil {
			return out, err
		}
		for _, h := range out.publicHosts {
			if h == authHost {
				return out, fmt.Errorf("edge: auth_host %q must not collide with public_hosts", authHost)
			}
		}
		if err := validateUpstreamDial("auth_upstream", authUpstream); err != nil {
			return out, err
		}
		out.authHost = authHost
		out.authUpstream = authUpstream
	}

	// WebSocket path prefixes normalization.
	wsPaths, err := normalizeWebSocketPaths(cfg.WebSocketPaths)
	if err != nil {
		return out, err
	}
	out.webSocketPaths = wsPaths

	// Optional loopback origin_proxy validation.
	if cfg.OriginProxy != nil {
		op, err := normalizeOriginProxy(cfg.OriginProxy)
		if err != nil {
			return out, err
		}
		out.originProxy = op
	}

	// Log output validation.
	logOut := strings.TrimSpace(cfg.LogOutput)
	if logOut == "" || logOut == DefaultLogOutput {
		out.logOutput = DefaultLogOutput
	} else {
		if err := validateAbsoluteSafePath("log_output", logOut); err != nil {
			return out, err
		}
		out.logOutput = logOut
	}

	return out, nil
}

func validateEdgeListen(mode, listen string) error {
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("edge: invalid listen address %q: %w", listen, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("edge: invalid listen port in %q", listen)
	}
	switch mode {
	case config.EdgeModeCloudflare:
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("edge: cloudflare mode listen %q must bind a loopback address (e.g. %s)", listen, DefaultCloudflareListen)
		}
	case config.EdgeModeDirectACME:
		if port != 443 {
			return fmt.Errorf("edge: direct-acme mode listen %q must use port 443 (e.g. %s)", listen, DefaultDirectACMEListen)
		}
	}
	return nil
}

func validateTLS(mode string, tls TLSConfig) error {
	switch mode {
	case config.EdgeModeCloudflare:
		if err := validateAbsoluteSafePath("tls.cert_file", tls.CertFile); err != nil {
			return err
		}
		if err := validateAbsoluteSafePath("tls.key_file", tls.KeyFile); err != nil {
			return err
		}
		if strings.TrimSpace(tls.ACMEEmail) != "" || strings.TrimSpace(tls.ACMECA) != "" {
			return errors.New("edge: acme_email and acme_ca must not be set in cloudflare mode")
		}
	case config.EdgeModeDirectACME:
		if strings.TrimSpace(tls.CertFile) != "" || strings.TrimSpace(tls.KeyFile) != "" {
			return errors.New("edge: tls.cert_file and tls.key_file must be empty in direct-acme mode")
		}
		if email := strings.TrimSpace(tls.ACMEEmail); email != "" {
			if err := validateACMEEmail(email); err != nil {
				return err
			}
		}
		if ca := strings.TrimSpace(tls.ACMECA); ca != "" {
			if err := validateACMECA(ca); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateACMEEmail(email string) error {
	if strings.ContainsAny(email, " \t\r\n\x00") {
		return fmt.Errorf("edge: invalid tls.acme_email %q", email)
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Name != "" || addr.Address != email {
		return fmt.Errorf("edge: invalid tls.acme_email %q", email)
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" || !strings.Contains(domain, ".") {
		return fmt.Errorf("edge: invalid tls.acme_email %q", email)
	}
	if err := validateHostname("tls.acme_email", strings.ToLower(domain)); err != nil {
		return err
	}
	return nil
}

func validateACMECA(ca string) error {
	if strings.ContainsAny(ca, " \t\r\n\x00") {
		return fmt.Errorf("edge: tls.acme_ca %q must be a valid https URL", ca)
	}
	u, err := url.Parse(ca)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return fmt.Errorf("edge: tls.acme_ca %q must be a valid https URL", ca)
	}
	if strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("edge: tls.acme_ca %q has invalid empty port", ca)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("edge: tls.acme_ca %q must include a non-empty host", ca)
	}
	if net.ParseIP(host) == nil {
		if err := validateHostname("tls.acme_ca", strings.ToLower(host)); err != nil {
			return err
		}
	}
	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("edge: tls.acme_ca %q has invalid port %q", ca, portStr)
		}
	}
	return nil
}

func validateAbsoluteSafePath(field, p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("edge: %s must not be empty", field)
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return fmt.Errorf("edge: %s must not contain control characters", field)
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("edge: %s %q must be an absolute path", field, p)
	}
	if strings.HasSuffix(p, "/") {
		return fmt.Errorf("edge: %s %q must be a file path, not a directory", field, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("edge: %s %q must not contain parent traversal", field, p)
		}
	}
	return nil
}

func normalizeHosts(field string, hosts []string) ([]string, error) {
	if len(hosts) == 0 {
		return nil, fmt.Errorf("edge: %s must contain at least one host", field)
	}
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, raw := range hosts {
		h := strings.ToLower(strings.TrimSpace(raw))
		if err := validateHostname(field, h); err != nil {
			return nil, err
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

func validateHostname(field, host string) error {
	if host == "" {
		return fmt.Errorf("edge: %s contains an empty hostname", field)
	}
	if strings.ContainsAny(host, " \t\r\n\x00/:@?#*") {
		return fmt.Errorf("edge: %s contains invalid hostname %q", field, host)
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return fmt.Errorf("edge: %s contains malformed hostname %q", field, host)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("edge: %s contains malformed hostname %q", field, host)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return fmt.Errorf("edge: %s contains invalid character in hostname %q", field, host)
			}
		}
	}
	return nil
}

func normalizeWebSocketPaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return []string{DefaultWebSocketPrefix, DefaultWebSocketPrefix + "/*"}, nil
	}
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" || !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("edge: websocket path %q must start with '/'", raw)
		}
		if strings.ContainsAny(p, " \t\r\n\x00") {
			return nil, fmt.Errorf("edge: websocket path %q must not contain whitespace or control characters", raw)
		}
		if p == "/" || p == "/*" {
			return nil, fmt.Errorf("edge: websocket path %q must be restricted to an adapter-declared non-root prefix", raw)
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeOriginProxy(cfg *OriginProxyConfig) (*OriginProxyConfig, error) {
	listen := strings.TrimSpace(cfg.Listen)
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, fmt.Errorf("edge: invalid origin_proxy.listen %q: %w", cfg.Listen, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("edge: invalid origin_proxy.listen port in %q", cfg.Listen)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("edge: origin_proxy.listen %q must bind a loopback address", cfg.Listen)
	}
	if len(cfg.Routes) == 0 {
		return nil, errors.New("edge: origin_proxy.routes must contain at least one route")
	}

	seen := make(map[string]struct{}, len(cfg.Routes))
	routes := make([]OriginProxyRoute, 0, len(cfg.Routes))
	for i, r := range cfg.Routes {
		prefix := strings.TrimSpace(r.PathPrefix)
		if prefix == "" || !strings.HasPrefix(prefix, "/") || strings.ContainsAny(prefix, " \t\r\n\x00") {
			return nil, fmt.Errorf("edge: origin_proxy.routes[%d].path_prefix %q is invalid", i, r.PathPrefix)
		}
		// In Caddy v2 JSON, http.matchers.path is exact unless "*" is present.
		// Normalize catch-all "/" to "/*" so non-root paths match the fallback route.
		if prefix == "/" {
			prefix = "/*"
		}
		if _, dup := seen[prefix]; dup {
			return nil, fmt.Errorf("edge: duplicate origin_proxy path_prefix %q", prefix)
		}
		seen[prefix] = struct{}{}

		upstream := strings.TrimSpace(r.Upstream)
		if err := validateUpstreamDial(fmt.Sprintf("origin_proxy.routes[%d].upstream", i), upstream); err != nil {
			return nil, err
		}
		routes = append(routes, OriginProxyRoute{
			PathPrefix:       prefix,
			Upstream:         upstream,
			PreserveIdentity: r.PreserveIdentity,
		})
	}

	// Deterministic specificity ordering: more specific prefixes first, with
	// lexicographical tie-breaking so catch-all "/" never shadows "/api/v1/*".
	sort.Slice(routes, func(i, j int) bool {
		li := originRouteSpecificity(routes[i].PathPrefix)
		lj := originRouteSpecificity(routes[j].PathPrefix)
		if li != lj {
			return li > lj
		}
		return routes[i].PathPrefix < routes[j].PathPrefix
	})

	return &OriginProxyConfig{
		Listen: listen,
		Routes: routes,
	}, nil
}

func originRouteSpecificity(prefix string) int {
	trimmed := strings.TrimSuffix(prefix, "*")
	if trimmed == "/" {
		return 0
	}
	return len(trimmed)
}

// validateUpstreamDial restricts origin_proxy and auth_upstream dials to a
// literal loopback IP with a valid port ("127.0.0.1:18468", "[::1]:9091") or
// a safe absolute Unix socket ("unix/<abs-path>"). Hostnames (including
// "localhost"), non-loopback IPs, and IPv6 zones fail closed so no DNS
// resolution or off-host dial can ever carry verified identity headers.
func validateUpstreamDial(field, dial string) error {
	if dial == "" {
		return fmt.Errorf("edge: %s must not be empty", field)
	}
	if strings.HasPrefix(dial, "unix/") {
		return validateAbsoluteSafePath(field, strings.TrimPrefix(dial, "unix/"))
	}
	host, portStr, err := net.SplitHostPort(dial)
	if err != nil || host == "" {
		return fmt.Errorf("edge: %s %q must be <loopback-ip>:port or unix/<abs-path>", field, dial)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
		return fmt.Errorf("edge: %s %q has invalid port", field, dial)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("edge: %s %q must dial a literal loopback IP (e.g. 127.0.0.1) or unix/<abs-path>", field, dial)
	}
	return nil
}

func hostFromHTTPSOrigin(origin string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" {
		return "", fmt.Errorf("origin %q must be an https://host URL", origin)
	}
	if strings.Contains(u.Host, ":") {
		return "", fmt.Errorf("origin %q must not include a port", origin)
	}
	return strings.ToLower(u.Host), nil
}

// --- Deterministic Caddy v2 JSON document structures ---

type caddyDocument struct {
	Admin   caddyAdmin   `json:"admin"`
	Logging caddyLogging `json:"logging"`
	Apps    caddyApps    `json:"apps"`
}

type caddyAdmin struct {
	Disabled bool `json:"disabled"`
}

type caddyLogging struct {
	Logs map[string]caddyLog `json:"logs"`
}

type caddyLog struct {
	Writer  caddyLogWriter  `json:"writer"`
	Encoder caddyLogEncoder `json:"encoder"`
	Level   string          `json:"level"`
}

type caddyLogWriter struct {
	Output   string `json:"output"`
	Filename string `json:"filename,omitempty"`
}

type caddyLogEncoder struct {
	Format string                       `json:"format"`
	Wrap   caddyLogWrapEncoder          `json:"wrap"`
	Fields map[string]caddyLogFieldRule `json:"fields"`
}

type caddyLogWrapEncoder struct {
	Format string `json:"format"`
}

type caddyLogFieldRule struct {
	Filter string `json:"filter"`
}

type caddyApps struct {
	HTTP caddyHTTPApp `json:"http"`
	TLS  caddyTLSApp  `json:"tls"`
}

type caddyHTTPApp struct {
	GracePeriod string                     `json:"grace_period"`
	Servers     map[string]caddyHTTPServer `json:"servers"`
}

type caddyHTTPServer struct {
	Listen                []string                 `json:"listen"`
	AutomaticHTTPS        *caddyAutomaticHTTPS     `json:"automatic_https,omitempty"`
	TLSConnectionPolicies []map[string]interface{} `json:"tls_connection_policies,omitempty"`
	TrustedProxies        *caddyTrustedProxies     `json:"trusted_proxies,omitempty"`
	ClientIPHeaders       []string                 `json:"client_ip_headers,omitempty"`
	Logs                  *caddyServerLogs         `json:"logs,omitempty"`
	Routes                []caddyRoute             `json:"routes"`
}

type caddyTrustedProxies struct {
	Source string   `json:"source"`
	Ranges []string `json:"ranges"`
}

type caddyRemoteIP struct {
	Ranges []string `json:"ranges"`
}

type caddyAutomaticHTTPS struct {
	Disable          bool `json:"disable"`
	DisableRedirects bool `json:"disable_redirects"`
}

type caddyServerLogs struct {
	DefaultLoggerName string `json:"default_logger_name"`
}

type caddyRoute struct {
	Match    []caddyMatcher           `json:"match,omitempty"`
	Handle   []map[string]interface{} `json:"handle"`
	Terminal bool                     `json:"terminal,omitempty"`
}

type caddyMatcher struct {
	Host         []string                     `json:"host,omitempty"`
	Path         []string                     `json:"path,omitempty"`
	RemoteIP     *caddyRemoteIP               `json:"remote_ip,omitempty"`
	HeaderRegexp map[string]caddyRegexpFilter `json:"header_regexp,omitempty"`
}

type caddyRegexpFilter struct {
	Pattern string `json:"pattern"`
}

type caddyTLSApp struct {
	Certificates *caddyTLSCertificates `json:"certificates,omitempty"`
	Automation   *caddyTLSAutomation   `json:"automation,omitempty"`
}

type caddyTLSCertificates struct {
	LoadFiles []caddyTLSLoadFile `json:"load_files"`
}

type caddyTLSLoadFile struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

type caddyTLSAutomation struct {
	Policies []caddyTLSAutomationPolicy `json:"policies"`
}

type caddyTLSAutomationPolicy struct {
	Subjects []string         `json:"subjects"`
	Issuers  []caddyACMEIssue `json:"issuers"`
}

type caddyACMEIssue struct {
	Module string `json:"module"`
	Email  string `json:"email,omitempty"`
	CA     string `json:"ca,omitempty"`
}

func buildCaddyDocument(cfg normalizedCaddyConfig) caddyDocument {
	fields := make(map[string]caddyLogFieldRule, len(filteredLogFields))
	for _, f := range filteredLogFields {
		fields[f] = caddyLogFieldRule{Filter: "delete"}
	}

	writer := caddyLogWriter{Output: DefaultLogOutput}
	if cfg.logOutput != DefaultLogOutput {
		writer = caddyLogWriter{
			Output:   "file",
			Filename: cfg.logOutput,
		}
	}

	servers := map[string]caddyHTTPServer{
		ServerNameEdge: buildEdgeServer(cfg),
	}
	if cfg.originProxy != nil {
		servers[ServerNameOriginProxy] = buildOriginProxyServer(cfg.originProxy)
	}

	return caddyDocument{
		Admin: caddyAdmin{Disabled: true},
		Logging: caddyLogging{
			Logs: map[string]caddyLog{
				"default": {
					Writer: writer,
					Encoder: caddyLogEncoder{
						Format: "filter",
						Wrap:   caddyLogWrapEncoder{Format: "json"},
						Fields: fields,
					},
					Level: "INFO",
				},
			},
		},
		Apps: caddyApps{
			HTTP: caddyHTTPApp{
				GracePeriod: cfg.gracePeriod,
				Servers:     servers,
			},
			TLS: buildTLSApp(cfg),
		},
	}
}

func buildEdgeServer(cfg normalizedCaddyConfig) caddyHTTPServer {
	routes := make([]caddyRoute, 0, 8)

	// 1. Exact 23-header anti-spoof scrub before any upstream forwarding.
	routes = append(routes, caddyRoute{
		Handle: []map[string]interface{}{
			{
				"handler": "headers",
				"request": map[string]interface{}{
					"delete": AntiSpoofScrubHeaders(),
					"set": map[string][]string{
						"X-Forwarded-For": {"{http.request.remote.host}"},
					},
				},
			},
		},
	})

	// 2. Cf-Connecting-Ip handling. In cloudflare mode with trust enabled,
	// only a loopback peer (cloudflared) presenting a non-empty IP-shaped
	// Cf-Connecting-Ip may replace the {http.request.remote.host}
	// X-Forwarded-For fallback, so Authelia and Anvil Connect see the real
	// client instead of locking out 127.0.0.1 globally. Afterwards (and always
	// in direct-acme mode or when trust is false) Cf-Connecting-Ip is deleted
	// unconditionally so malformed or untrusted values never reach upstreams
	// and clients cannot poison anonymous rate-limit buckets.
	if cfg.trustCFConnectingIPOnLoopback {
		routes = append(routes, caddyRoute{
			Match: []caddyMatcher{
				{
					RemoteIP: &caddyRemoteIP{Ranges: append([]string(nil), loopbackRanges...)},
					HeaderRegexp: map[string]caddyRegexpFilter{
						cfConnectingIPHeader: {Pattern: cfConnectingIPPattern},
					},
				},
			},
			Handle: []map[string]interface{}{
				{
					"handler": "headers",
					"request": map[string]interface{}{
						"set": map[string][]string{
							"X-Forwarded-For": {"{http.request.header." + cfConnectingIPHeader + "}"},
						},
					},
				},
			},
		})
	}
	routes = append(routes, caddyRoute{
		Handle: []map[string]interface{}{
			{
				"handler": "headers",
				"request": map[string]interface{}{
					"delete": []string{cfConnectingIPHeader},
				},
			},
		},
	})

	// 3. Optional Authelia OIDC host route.
	if cfg.authHost != "" {
		routes = append(routes, caddyRoute{
			Match: []caddyMatcher{
				{Host: []string{cfg.authHost}},
			},
			Handle: []map[string]interface{}{
				{
					"handler": "reverse_proxy",
					"upstreams": []map[string]string{
						{"dial": cfg.authUpstream},
					},
				},
			},
			Terminal: true,
		})
	}

	connectDial := "unix/" + cfg.connectIngressSocket

	// 4. WebSocket upgrade split: HTTP/1.1 transport restricted to adapter-declared path prefix(es).
	routes = append(routes, caddyRoute{
		Match: []caddyMatcher{
			{
				Host: cfg.publicHosts,
				Path: cfg.webSocketPaths,
				HeaderRegexp: map[string]caddyRegexpFilter{
					"Connection": {Pattern: `(?i)(^|[,\s])upgrade([,\s]|$)`},
					"Upgrade":    {Pattern: `(?i)^websocket$`},
				},
			},
		},
		Handle: []map[string]interface{}{
			{
				"flush_interval": -1,
				"handler":        "reverse_proxy",
				"transport": map[string]interface{}{
					"protocol": "http",
					"versions": []string{"1.1"},
				},
				"upstreams": []map[string]string{
					{"dial": connectDial},
				},
			},
		},
		Terminal: true,
	})

	// 5. Ordinary HTTP requests: h2c normalization to Anvil Connect ingress.sock.
	routes = append(routes, caddyRoute{
		Match: []caddyMatcher{
			{Host: cfg.publicHosts},
		},
		Handle: []map[string]interface{}{
			{
				"handler": "reverse_proxy",
				"transport": map[string]interface{}{
					"protocol": "http",
					"versions": []string{"h2c", "2"},
				},
				"upstreams": []map[string]string{
					{"dial": connectDial},
				},
			},
		},
		Terminal: true,
	})

	// 6. Fail-closed catch-all for unmatched hosts.
	routes = append(routes, caddyRoute{
		Handle: []map[string]interface{}{
			{
				"handler":     "static_response",
				"status_code": 404,
			},
		},
		Terminal: true,
	})

	autoHTTPS := &caddyAutomaticHTTPS{
		Disable:          cfg.mode == config.EdgeModeCloudflare,
		DisableRedirects: cfg.mode == config.EdgeModeCloudflare,
	}

	srv := caddyHTTPServer{
		Listen:                []string{cfg.listen},
		AutomaticHTTPS:        autoHTTPS,
		TLSConnectionPolicies: []map[string]interface{}{{}},
		Logs:                  &caddyServerLogs{DefaultLoggerName: "default"},
		Routes:                routes,
	}
	if cfg.trustCFConnectingIPOnLoopback {
		// Caddy's reverse_proxy overwrites X-Forwarded-For with the direct peer
		// unless that peer is a trusted proxy. Trust only loopback (the local
		// cloudflared connector) so the X-Forwarded-For set above (always
		// rewritten after the anti-spoof scrub) is retained for upstreams, and
		// resolve the logged client IP from Cf-Connecting-Ip.
		srv.TrustedProxies = &caddyTrustedProxies{
			Source: "static",
			Ranges: append([]string(nil), loopbackRanges...),
		}
		srv.ClientIPHeaders = []string{cfConnectingIPHeader}
	}
	return srv
}

func buildOriginProxyServer(cfg *OriginProxyConfig) caddyHTTPServer {
	routes := make([]caddyRoute, 0, len(cfg.Routes)+1)
	for _, r := range cfg.Routes {
		handlers := make([]map[string]interface{}, 0, 2)
		if !r.PreserveIdentity {
			handlers = append(handlers, map[string]interface{}{
				"handler": "headers",
				"request": map[string]interface{}{
					"delete": []string{"X-Anvil-Connect-Identity"},
				},
			})
		}
		handlers = append(handlers, map[string]interface{}{
			"handler": "reverse_proxy",
			"upstreams": []map[string]string{
				{"dial": r.Upstream},
			},
		})
		routes = append(routes, caddyRoute{
			Match: []caddyMatcher{
				{Path: []string{r.PathPrefix}},
			},
			Handle:   handlers,
			Terminal: true,
		})
	}

	routes = append(routes, caddyRoute{
		Handle: []map[string]interface{}{
			{
				"handler":     "static_response",
				"status_code": 404,
			},
		},
		Terminal: true,
	})

	return caddyHTTPServer{
		Listen: []string{cfg.Listen},
		AutomaticHTTPS: &caddyAutomaticHTTPS{
			Disable:          true,
			DisableRedirects: true,
		},
		Logs:   &caddyServerLogs{DefaultLoggerName: "default"},
		Routes: routes,
	}
}

func buildTLSApp(cfg normalizedCaddyConfig) caddyTLSApp {
	if cfg.mode == config.EdgeModeCloudflare {
		return caddyTLSApp{
			Certificates: &caddyTLSCertificates{
				LoadFiles: []caddyTLSLoadFile{
					{
						Certificate: cfg.tls.CertFile,
						Key:         cfg.tls.KeyFile,
					},
				},
			},
		}
	}

	subjects := make([]string, 0, len(cfg.publicHosts)+1)
	subjects = append(subjects, cfg.publicHosts...)
	if cfg.authHost != "" {
		subjects = append(subjects, cfg.authHost)
	}
	sort.Strings(subjects)

	return caddyTLSApp{
		Automation: &caddyTLSAutomation{
			Policies: []caddyTLSAutomationPolicy{
				{
					Subjects: subjects,
					Issuers: []caddyACMEIssue{
						{
							Module: "acme",
							Email:  strings.TrimSpace(cfg.tls.ACMEEmail),
							CA:     strings.TrimSpace(cfg.tls.ACMECA),
						},
					},
				},
			},
		},
	}
}
