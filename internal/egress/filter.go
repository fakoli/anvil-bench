package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// DenyReason identifies why an egress request was rejected.
type DenyReason string

const (
	DenyReasonPeerUnauthorized    DenyReason = "peer_unauthorized"
	DenyReasonInvalidRequest      DenyReason = "invalid_request"
	DenyReasonHostMismatch        DenyReason = "host_mismatch"
	DenyReasonUnsupportedScheme   DenyReason = "unsupported_scheme"
	DenyReasonDisallowedPort      DenyReason = "disallowed_port"
	DenyReasonInvalidHost         DenyReason = "invalid_host"
	DenyReasonDisallowedIP        DenyReason = "disallowed_ip"
	DenyReasonDNSFailed           DenyReason = "dns_failed"
	DenyReasonDNSEmpty            DenyReason = "dns_empty"
	DenyReasonDialFailed          DenyReason = "dial_failed"
	DenyReasonUpstreamFailed      DenyReason = "upstream_failed"
	DenyReasonProxyClosed         DenyReason = "proxy_closed"
	DenyReasonTransferInterrupted DenyReason = "transfer_interrupted"
	DenyReasonTunnelLimit         DenyReason = "tunnel_limit_exceeded"
)

// Sentinel errors returned by egress configuration and SSRF filtering.
var (
	ErrDirectRegistriesForbidden = errors.New("egress: allow_direct_registries must be false")
	ErrEmptyAllowedPeerIPs       = errors.New("egress: ALLOWED_PEER_IPS must be non-empty in host-bridge mode")
	ErrInvalidAllowedPeerIP      = errors.New("egress: invalid entry in ALLOWED_PEER_IPS")
	ErrInvalidTransport          = errors.New("egress: unsupported transport")
	ErrInvalidBindAddr           = errors.New("egress: invalid bind address")
	ErrDisallowedPort            = errors.New("egress: destination port is not allowed")
	ErrInvalidHost               = errors.New("egress: invalid destination host")
	ErrDisallowedIP              = errors.New("egress: destination IP is not public unicast")
	ErrDNSFailed                 = errors.New("egress: DNS resolution failed")
	ErrDNSEmpty                  = errors.New("egress: DNS resolution returned no addresses")
	ErrSocketInUse               = errors.New("egress: unix socket path is served by an active listener")
	ErrSymlinkInSocketPath       = errors.New("egress: unix socket path traverses a symlink")
)

// Resolver abstracts DNS resolution for A/AAAA records so tests can inject
// deterministic answers. *net.Resolver implements this interface directly.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Target represents a parsed, policy-validated outbound destination.
type Target struct {
	Host          string       // Clean hostname or unbracketed IP literal.
	Port          int          // Validated destination port (80 or 443).
	ResolvedAddrs []netip.Addr // All validated public unicast IPs to dial directly.
	IsIPLiteral   bool         // True when Host was supplied as a literal IP address.
}

// DenyError represents a structured policy denial with an HTTP status code and
// machine-readable deny reason.
type DenyError struct {
	Reason     DenyReason
	StatusCode int
	Err        error
}

func (e *DenyError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Reason, e.Err)
	}
	return string(e.Reason)
}

func (e *DenyError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Filter enforces destination port policy, host syntax validation, strict
// public-unicast IP classification, and fail-closed DNS validation.
type Filter struct {
	allowedPorts map[int]struct{}
	resolver     Resolver
	dnsTimeout   time.Duration
}

// DefaultDNSLookupTimeout bounds each DNS lookup when no shorter context deadline exists.
const DefaultDNSLookupTimeout = 5 * time.Second

// Non-public IPv4 prefixes denied unconditionally.
var deniedIPv4Prefixes = mustParsePrefixes(
	"0.0.0.0/8",       // Unspecified / "This network" (RFC 1122)
	"10.0.0.0/8",      // RFC 1918 private
	"100.64.0.0/10",   // CGNAT / Shared Address Space / Tailscale (RFC 6598)
	"127.0.0.0/8",     // Loopback (RFC 1122)
	"169.254.0.0/16",  // Link-local / Cloud metadata 169.254.169.254 (RFC 3927)
	"172.16.0.0/12",   // RFC 1918 private
	"192.0.0.0/24",    // IETF Protocol Assignments (RFC 6890)
	"192.0.2.0/24",    // TEST-NET-1 documentation (RFC 5737)
	"192.88.99.0/24",  // 6to4 Relay Anycast deprecated (RFC 7526)
	"192.168.0.0/16",  // RFC 1918 private
	"198.18.0.0/15",   // Benchmarking (RFC 2544)
	"198.51.100.0/24", // TEST-NET-2 documentation (RFC 5737)
	"203.0.113.0/24",  // TEST-NET-3 documentation (RFC 5737)
	"224.0.0.0/4",     // Multicast (RFC 5771)
	"240.0.0.0/4",     // Reserved / Future use + 255.255.255.255 broadcast (RFC 1112)
)

// IPv6 Global Unicast space (RFC 4291 / IANA). Any IPv6 address outside
// 2000::/3 is rejected directly, which excludes:
//   - ::/96 (unspecified ::, loopback ::1, deprecated IPv4-compatible)
//   - ::ffff:0:0/96 (IPv4-mapped IPv6; also explicitly rejected via Is4In6)
//   - ::ffff:0:0:0/96 (IPv4-translated, RFC 2765)
//   - 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64 prefixes, RFC 6052 / RFC 8215)
//   - 100::/64 (discard-only, RFC 6666)
//   - fc00::/7 (ULA, RFC 4193)
//   - fe80::/10 (link-local, RFC 4291) and fec0::/10 (deprecated site-local)
//   - ff00::/8 (multicast, RFC 4291)
var ipv6GlobalUnicastPrefix = netip.MustParsePrefix("2000::/3")

// Non-public / special-purpose / transition IPv6 prefixes carved out of 2000::/3.
var deniedIPv6Prefixes = mustParsePrefixes(
	// IETF Protocol Assignments (RFC 2928 / RFC 6890). Covers Teredo
	// 2001::/32 (RFC 4380), benchmarking 2001:2::/48 (RFC 5180), LISP EID
	// 2001:5::/32 (RFC 9299), ORCHID 2001:10::/28 (RFC 4843), ORCHIDv2
	// 2001:20::/28 (RFC 7343), Drone Remote ID 2001:30::/28 (RFC 9374), and
	// every unallocated sub-block.
	"2001::/23",
	"2001:db8::/32", // Documentation (RFC 3849)
	"2002::/16",     // 6to4 transition (RFC 3056)
	"3fff::/20",     // Documentation (RFC 9637)
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(cidrs))
	for i, c := range cidrs {
		out[i] = netip.MustParsePrefix(c)
	}
	return out
}

// NewFilter constructs a strict SSRF destination filter. AllowedPorts must be
// a non-empty subset of {80, 443}; if nil or empty, it defaults to {80, 443}.
func NewFilter(allowedPorts []int, resolver Resolver, dnsTimeout time.Duration) (*Filter, error) {
	ports, err := buildAllowedPortSet(allowedPorts)
	if err != nil {
		return nil, err
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if dnsTimeout <= 0 {
		dnsTimeout = DefaultDNSLookupTimeout
	}
	return &Filter{
		allowedPorts: ports,
		resolver:     resolver,
		dnsTimeout:   dnsTimeout,
	}, nil
}

func buildAllowedPortSet(ports []int) (map[int]struct{}, error) {
	if len(ports) == 0 {
		return map[int]struct{}{80: {}, 443: {}}, nil
	}
	set := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p != 80 && p != 443 {
			return nil, fmt.Errorf("%w: port %d is forbidden (only 80 and 443 are permitted)", ErrDisallowedPort, p)
		}
		set[p] = struct{}{}
	}
	return set, nil
}

// IsPublicUnicastIP returns true if and only if addr is a valid, unzoned,
// globally routable public unicast IPv4 or IPv6 address.
//
// It strictly rejects:
//   - invalid addresses and any IPv6 address carrying a zone identifier
//   - ALL IPv4-mapped IPv6 addresses (::ffff:0:0/96), even when mapping a public IPv4
//   - RFC1918 private, loopback, link-local/metadata (169.254/16, fe80::/10),
//     CGNAT (100.64/10), unspecified (0.0.0.0/8, ::), multicast, reserved/TEST-NET/
//     benchmarking, IPv6 ULA (fc00::/7), IETF protocol assignments (2001::/23,
//     including EID space 2001:5::/32 and ORCHID/ORCHIDv2 2001:10::/28, 2001:20::/28),
//     documentation (2001:db8::/32, 3fff::/20), and NAT64/6to4/Teredo transition ranges.
func IsPublicUnicastIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	// Reject scoped addresses (e.g., fe80::1%eth0 or 2606:4700::1%eth0).
	if addr.Zone() != "" {
		return false
	}
	// Reject ALL IPv4-mapped IPv6 addresses (::ffff:0:0/96) unconditionally.
	if addr.Is4In6() {
		return false
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}

	if addr.Is4() {
		for _, pfx := range deniedIPv4Prefixes {
			if pfx.Contains(addr) {
				return false
			}
		}
		return true
	}

	if addr.Is6() {
		if !ipv6GlobalUnicastPrefix.Contains(addr) {
			return false
		}
		for _, pfx := range deniedIPv6Prefixes {
			if pfx.Contains(addr) {
				return false
			}
		}
		return true
	}

	return false
}

// IsAllowedPort reports whether port is permitted by this filter.
func (f *Filter) IsAllowedPort(port int) bool {
	if f == nil {
		return false
	}
	_, ok := f.allowedPorts[port]
	return ok
}

// FormatHostHeader formats an HTTP Host header value for host and port.
//
// It brackets ONLY literal IPv6 addresses (e.g. "[2606:4700:4700::1111]:443"
// or "[2606:4700:4700::1111]" for default HTTP port 80) and NEVER brackets
// DNS hostnames (including AAAA-only hostnames) or IPv4 literals.
func FormatHostHeader(host string, port int) string {
	clean := stripSingleBrackets(strings.TrimSpace(host))
	formattedHost := clean
	if addr, err := netip.ParseAddr(clean); err == nil && addr.Is6() {
		formattedHost = "[" + addr.String() + "]"
	}
	if port > 0 && port != 80 {
		return formattedHost + ":" + strconv.Itoa(port)
	}
	return formattedHost
}

func stripSingleBrackets(host string) string {
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		return host[1 : len(host)-1]
	}
	return host
}

// ParsePortStrict parses a base-10 TCP port string without leading zeros,
// signs, or whitespace.
func ParsePortStrict(portStr string) (int, error) {
	if portStr == "" {
		return 0, fmt.Errorf("%w: empty port", ErrDisallowedPort)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, fmt.Errorf("%w: non-numeric port %q", ErrDisallowedPort, portStr)
		}
	}
	if len(portStr) > 1 && portStr[0] == '0' {
		return 0, fmt.Errorf("%w: leading-zero port %q", ErrDisallowedPort, portStr)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("%w: out-of-range port %q", ErrDisallowedPort, portStr)
	}
	return p, nil
}

// ResolveTarget validates rawHost and port, performs DNS lookup when rawHost
// is a DNS name, ensures EVERY resolved A and AAAA address is public unicast
// (failing closed on mixed public+private answers or empty/error results),
// and returns the validated Target ready for direct IP dialing.
func (f *Filter) ResolveTarget(ctx context.Context, rawHost string, port int) (*Target, error) {
	if f == nil {
		return nil, &DenyError{
			Reason:     DenyReasonInvalidRequest,
			StatusCode: 500,
			Err:        errors.New("egress filter is nil"),
		}
	}
	if !f.IsAllowedPort(port) {
		return nil, &DenyError{
			Reason:     DenyReasonDisallowedPort,
			StatusCode: 403,
			Err:        fmt.Errorf("%w: %d", ErrDisallowedPort, port),
		}
	}

	cleanHost, isLiteral, literalAddr, err := parseAndValidateHost(rawHost)
	if err != nil {
		return nil, &DenyError{
			Reason:     DenyReasonInvalidHost,
			StatusCode: 400,
			Err:        err,
		}
	}

	if isLiteral {
		if !IsPublicUnicastIP(literalAddr) {
			return nil, &DenyError{
				Reason:     DenyReasonDisallowedIP,
				StatusCode: 403,
				Err:        fmt.Errorf("%w: %s", ErrDisallowedIP, literalAddr.String()),
			}
		}
		return &Target{
			Host:          literalAddr.String(),
			Port:          port,
			ResolvedAddrs: []netip.Addr{literalAddr},
			IsIPLiteral:   true,
		}, nil
	}

	// Reject localhost and *.localhost before invoking DNS.
	if isLocalhostName(cleanHost) {
		return nil, &DenyError{
			Reason:     DenyReasonDisallowedIP,
			StatusCode: 403,
			Err:        fmt.Errorf("%w: localhost hostname %q is forbidden", ErrDisallowedIP, cleanHost),
		}
	}

	lookupCtx := ctx
	var cancel context.CancelFunc
	if f.dnsTimeout > 0 {
		lookupCtx, cancel = context.WithTimeout(ctx, f.dnsTimeout)
		defer cancel()
	}

	addrs, err := f.resolver.LookupNetIP(lookupCtx, "ip", cleanHost)
	if err != nil {
		return nil, &DenyError{
			Reason:     DenyReasonDNSFailed,
			StatusCode: 502,
			Err:        fmt.Errorf("%w: %v", ErrDNSFailed, err),
		}
	}
	if len(addrs) == 0 {
		return nil, &DenyError{
			Reason:     DenyReasonDNSEmpty,
			StatusCode: 502,
			Err:        ErrDNSEmpty,
		}
	}

	// Fail closed if ANY returned A or AAAA record is non-public unicast.
	validated := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if !IsPublicUnicastIP(addr) {
			return nil, &DenyError{
				Reason:     DenyReasonDisallowedIP,
				StatusCode: 403,
				Err:        fmt.Errorf("%w: DNS record %s for %q rejected", ErrDisallowedIP, addr.String(), cleanHost),
			}
		}
		validated = append(validated, addr)
	}

	return &Target{
		Host:          cleanHost,
		Port:          port,
		ResolvedAddrs: validated,
		IsIPLiteral:   false,
	}, nil
}

// parseAndValidateHost parses rawHost into either a validated IP literal or
// a validated DNS hostname. It rejects bracketed non-IPv6 hosts, zone IDs,
// control characters, whitespace, non-canonical numeric IPv4 aliases
// (octal/hex/decimal/short IPv4), and malformed DNS labels.
func parseAndValidateHost(rawHost string) (cleanHost string, isLiteral bool, addr netip.Addr, err error) {
	if rawHost == "" {
		return "", false, netip.Addr{}, fmt.Errorf("%w: empty host", ErrInvalidHost)
	}
	for i := 0; i < len(rawHost); i++ {
		c := rawHost[i]
		if c <= 0x20 || c >= 0x7f {
			return "", false, netip.Addr{}, fmt.Errorf("%w: host contains control or non-ASCII byte", ErrInvalidHost)
		}
	}
	if strings.ContainsAny(rawHost, "/\\?#@% ") {
		return "", false, netip.Addr{}, fmt.Errorf("%w: host contains forbidden separator or zone character", ErrInvalidHost)
	}

	bracketed := strings.HasPrefix(rawHost, "[") || strings.HasSuffix(rawHost, "]")
	if bracketed {
		if !(strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]")) {
			return "", false, netip.Addr{}, fmt.Errorf("%w: unmatched brackets in host", ErrInvalidHost)
		}
		inner := rawHost[1 : len(rawHost)-1]
		if strings.ContainsAny(inner, "[]") {
			return "", false, netip.Addr{}, fmt.Errorf("%w: nested brackets in host", ErrInvalidHost)
		}
		parsed, parseErr := netip.ParseAddr(inner)
		if parseErr != nil || !parsed.Is6() {
			return "", false, netip.Addr{}, fmt.Errorf("%w: bracketed host must be a literal IPv6 address", ErrInvalidHost)
		}
		return parsed.String(), true, parsed, nil
	}

	if strings.ContainsAny(rawHost, "[]") {
		return "", false, netip.Addr{}, fmt.Errorf("%w: unexpected bracket in host", ErrInvalidHost)
	}

	if parsed, parseErr := netip.ParseAddr(rawHost); parseErr == nil {
		return parsed.String(), true, parsed, nil
	}

	// Reject bare colons outside valid IPv6 literals.
	if strings.ContainsRune(rawHost, ':') {
		return "", false, netip.Addr{}, fmt.Errorf("%w: invalid IPv6 literal or stray colon", ErrInvalidHost)
	}

	// Normalize a single trailing dot on an FQDN for validation while rejecting
	// empty or double-dot names.
	host := strings.ToLower(rawHost)
	if strings.HasSuffix(host, ".") {
		host = strings.TrimSuffix(host, ".")
	}
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return "", false, netip.Addr{}, fmt.Errorf("%w: invalid DNS hostname syntax", ErrInvalidHost)
	}

	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", false, netip.Addr{}, fmt.Errorf("%w: invalid DNS label length", ErrInvalidHost)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", false, netip.Addr{}, fmt.Errorf("%w: DNS label must not start or end with hyphen", ErrInvalidHost)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", false, netip.Addr{}, fmt.Errorf("%w: DNS label contains invalid character", ErrInvalidHost)
			}
		}
	}

	// Reject numeric / octal / hex IPv4 aliases (e.g. 2130706433, 0177.0.0.1,
	// 127.1, 0x7f000001). Per RFC 3696 §2, a valid DNS TLD is never all-numeric,
	// and an all-numeric/hex dotted host can be parsed as an IPv4 alias by resolvers.
	if looksLikeNonCanonicalIPv4(labels) {
		return "", false, netip.Addr{}, fmt.Errorf("%w: non-canonical numeric IPv4 notation is forbidden", ErrInvalidHost)
	}

	return host, false, netip.Addr{}, nil
}

func looksLikeNonCanonicalIPv4(labels []string) bool {
	if len(labels) == 0 {
		return true
	}
	last := labels[len(labels)-1]
	if isAllDigits(last) {
		return true
	}
	if len(labels) <= 4 {
		allNumericLike := true
		for _, label := range labels {
			if !isNumericOrHexLabel(label) {
				allNumericLike = false
				break
			}
		}
		if allNumericLike {
			return true
		}
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isNumericOrHexLabel(s string) bool {
	if isAllDigits(s) {
		return true
	}
	if strings.HasPrefix(s, "0x") && len(s) > 2 {
		for i := 2; i < len(s); i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}
	return false
}

func isLocalhostName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// PeerAllowlist matches accepted TCP peer IPs against configured exact IPs or
// CIDR prefixes in host-bridge mode.
type PeerAllowlist struct {
	prefixes []netip.Prefix
}

// ParseAllowedPeerIPs parses a comma-separated ALLOWED_PEER_IPS environment
// value into trimmed entries. An empty or whitespace-only input returns nil.
func ParseAllowedPeerIPs(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// NewPeerAllowlist builds a fail-closed PeerAllowlist from exact IP strings or
// CIDR prefixes. Empty lists or any malformed entry fail closed.
func NewPeerAllowlist(entries []string) (*PeerAllowlist, error) {
	if len(entries) == 0 {
		return nil, ErrEmptyAllowedPeerIPs
	}
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, fmt.Errorf("%w: empty entry", ErrInvalidAllowedPeerIP)
		}
		if strings.ContainsRune(s, '/') {
			pfx, err := netip.ParsePrefix(s)
			if err != nil || !pfx.IsValid() || pfx.Addr().Zone() != "" {
				return nil, fmt.Errorf("%w: %q", ErrInvalidAllowedPeerIP, raw)
			}
			// Normalize IPv4-mapped prefix if someone wrote an IPv4 CIDR; reject 4-in-6 CIDR.
			if pfx.Addr().Is4In6() {
				return nil, fmt.Errorf("%w: IPv4-mapped IPv6 CIDR %q is not permitted", ErrInvalidAllowedPeerIP, raw)
			}
			prefixes = append(prefixes, pfx.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
			return nil, fmt.Errorf("%w: %q", ErrInvalidAllowedPeerIP, raw)
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return &PeerAllowlist{prefixes: prefixes}, nil
}

// Allows reports whether the remote address string (either "ip:port" or bare IP)
// matches an entry in the allowlist.
func (a *PeerAllowlist) Allows(remoteAddr string) bool {
	if a == nil || len(a.prefixes) == 0 {
		return false
	}
	ipStr := strings.TrimSpace(remoteAddr)
	if ipStr == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(ipStr); err == nil {
		ipStr = host
	}
	ipStr = stripSingleBrackets(ipStr)
	addr, err := netip.ParseAddr(ipStr)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	// Dual-stack TCP listeners on Linux can surface IPv4 peers as ::ffff:a.b.c.d.
	addr = addr.Unmap()
	for _, pfx := range a.prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}
