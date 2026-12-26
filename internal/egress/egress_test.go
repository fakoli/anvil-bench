package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakoli/anvil-bench/internal/config"
)

type stubResolver struct {
	mu      sync.Mutex
	records map[string][]netip.Addr
	errs    map[string]error
	calls   []string
}

func (r *stubResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, host)
	if err, ok := r.errs[host]; ok {
		return nil, err
	}
	addrs, ok := r.records[host]
	if !ok {
		return nil, fmt.Errorf("no DNS record for %s", host)
	}
	out := make([]netip.Addr, len(addrs))
	copy(out, addrs)
	return out, nil
}

func (r *stubResolver) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Entries(t *testing.T) []AccessLogEntry {
	t.Helper()
	raw := strings.TrimSpace(b.String())
	if raw == "" {
		return nil
	}
	lines := strings.Split(raw, "\n")
	entries := make([]AccessLogEntry, 0, len(lines))
	for _, line := range lines {
		var e AccessLogEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("failed to parse access log line %q: %v", line, err)
		}
		entries = append(entries, e)
	}
	return entries
}

// shortSocketPath creates a short Unix socket path inside /tmp to stay well
// under Linux's 107-byte sun_path limit regardless of worktree path depth.
func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ab-egress-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return filepath.Join(dir, "egress.sock")
}

func TestIsPublicUnicastIP(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want bool
	}{
		// Public unicast IPv4 (allowed)
		{name: "public_v4_example", ip: "93.184.216.34", want: true},
		{name: "public_v4_cloudflare", ip: "1.1.1.1", want: true},
		{name: "public_v4_google", ip: "8.8.8.8", want: true},
		{name: "public_v4_before_rfc1918_10", ip: "9.255.255.255", want: true},
		{name: "public_v4_after_rfc1918_10", ip: "11.0.0.0", want: true},
		{name: "public_v4_before_cgnat", ip: "100.63.255.255", want: true},
		{name: "public_v4_after_cgnat", ip: "100.128.0.0", want: true},
		{name: "public_v4_before_172_16", ip: "172.15.255.255", want: true},
		{name: "public_v4_after_172_31", ip: "172.32.0.0", want: true},
		{name: "public_v4_before_benchmark", ip: "198.17.255.255", want: true},
		{name: "public_v4_after_benchmark", ip: "198.20.0.0", want: true},
		{name: "public_v4_before_multicast", ip: "223.255.255.255", want: true},

		// Public unicast IPv6 (allowed)
		{name: "public_v6_example", ip: "2606:2800:220:1:248:1893:25c8:1946", want: true},
		{name: "public_v6_cloudflare", ip: "2606:4700:4700::1111", want: true},
		{name: "public_v6_google", ip: "2001:4860:4860::8888", want: true},

		// Denied IPv4 ranges
		{name: "unspecified_zero", ip: "0.0.0.0", want: false},
		{name: "unspecified_this_net", ip: "0.1.2.3", want: false},
		{name: "rfc1918_10_start", ip: "10.0.0.1", want: false},
		{name: "rfc1918_10_end", ip: "10.255.255.254", want: false},
		{name: "cgnat_tailscale", ip: "100.64.0.10", want: false},
		{name: "cgnat_end", ip: "100.127.255.255", want: false},
		{name: "loopback_v4", ip: "127.0.0.1", want: false},
		{name: "loopback_v4_other", ip: "127.255.255.254", want: false},
		{name: "metadata_imds", ip: "169.254.169.254", want: false},
		{name: "link_local_v4", ip: "169.254.1.1", want: false},
		{name: "rfc1918_172_16", ip: "172.16.0.1", want: false},
		{name: "rfc1918_172_31", ip: "172.31.255.254", want: false},
		{name: "ietf_protocol_192_0_0", ip: "192.0.0.1", want: false},
		{name: "testnet_1", ip: "192.0.2.1", want: false},
		{name: "6to4_relay_anycast", ip: "192.88.99.1", want: false},
		{name: "rfc1918_192_168", ip: "192.168.1.1", want: false},
		{name: "benchmark_198_18", ip: "198.18.0.1", want: false},
		{name: "benchmark_198_19", ip: "198.19.255.254", want: false},
		{name: "testnet_2", ip: "198.51.100.1", want: false},
		{name: "testnet_3", ip: "203.0.113.1", want: false},
		{name: "multicast_v4", ip: "224.0.0.1", want: false},
		{name: "multicast_v4_high", ip: "239.255.255.255", want: false},
		{name: "reserved_240", ip: "240.0.0.1", want: false},
		{name: "broadcast_v4", ip: "255.255.255.255", want: false},

		// Denied IPv6 ranges
		{name: "unspecified_v6", ip: "::", want: false},
		{name: "loopback_v6", ip: "::1", want: false},
		{name: "deprecated_v4_compat", ip: "::127.0.0.1", want: false},
		{name: "v4_mapped_loopback", ip: "::ffff:127.0.0.1", want: false},
		{name: "v4_mapped_metadata", ip: "::ffff:169.254.169.254", want: false},
		{name: "v4_mapped_rfc1918", ip: "::ffff:10.0.0.1", want: false},
		{name: "v4_mapped_public_still_denied", ip: "::ffff:93.184.216.34", want: false},
		{name: "v4_mapped_cloudflare_still_denied", ip: "::ffff:1.1.1.1", want: false},
		{name: "v4_translated", ip: "::ffff:0:93.184.216.34", want: false},
		{name: "nat64_well_known", ip: "64:ff9b::93.184.216.34", want: false},
		{name: "nat64_local_use", ip: "64:ff9b:1::1", want: false},
		{name: "discard_only", ip: "100::1", want: false},
		{name: "teredo", ip: "2001:0:4136:e378:8000:63bf:3fff:fdd2", want: false},
		{name: "benchmark_v6", ip: "2001:2::1", want: false},
		{name: "orchid_v1", ip: "2001:10::1", want: false},
		{name: "orchid_v2", ip: "2001:20::1", want: false},
		{name: "drone_v6", ip: "2001:30::1", want: false},
		{name: "doc_v6", ip: "2001:db8::1", want: false},
		{name: "doc_v6_rfc9637", ip: "3fff::1", want: false},
		{name: "6to4_loopback", ip: "2002:7f00:0001::1", want: false},
		{name: "6to4_public", ip: "2002:5db8:d822::1", want: false},
		{name: "ula_fc00", ip: "fc00::1", want: false},
		{name: "ula_fd00", ip: "fd12:3456:789a::1", want: false},
		{name: "link_local_v6", ip: "fe80::1", want: false},
		{name: "link_local_v6_zoned", ip: "fe80::1%eth0", want: false},
		{name: "public_v6_zoned_denied", ip: "2606:4700:4700::1111%eth0", want: false},
		{name: "site_local_deprecated", ip: "fec0::1", want: false},
		{name: "multicast_v6", ip: "ff02::1", want: false},
		{name: "non_global_4000", ip: "4000::1", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := netip.ParseAddr(tc.ip)
			if err != nil {
				t.Fatalf("ParseAddr(%q) failed: %v", tc.ip, err)
			}
			got := IsPublicUnicastIP(addr)
			if got != tc.want {
				t.Fatalf("IsPublicUnicastIP(%q) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}

	if IsPublicUnicastIP(netip.Addr{}) {
		t.Fatalf("IsPublicUnicastIP(invalid zero Addr) must return false")
	}
}

func TestFormatHostHeader(t *testing.T) {
	tests := []struct {
		name string
		host string
		port int
		want string
	}{
		{name: "dns_port_80", host: "registry.example.test", port: 80, want: "registry.example.test"},
		{name: "dns_port_443", host: "registry.example.test", port: 443, want: "registry.example.test:443"},
		{name: "aaaa_only_dns_never_bracketed_80", host: "ipv6only.example.test", port: 80, want: "ipv6only.example.test"},
		{name: "aaaa_only_dns_never_bracketed_443", host: "ipv6only.example.test", port: 443, want: "ipv6only.example.test:443"},
		{name: "ipv4_port_80", host: "93.184.216.34", port: 80, want: "93.184.216.34"},
		{name: "ipv4_port_443", host: "93.184.216.34", port: 443, want: "93.184.216.34:443"},
		{name: "ipv6_port_80", host: "2606:4700:4700::1111", port: 80, want: "[2606:4700:4700::1111]"},
		{name: "ipv6_port_443", host: "2606:4700:4700::1111", port: 443, want: "[2606:4700:4700::1111]:443"},
		{name: "ipv6_already_bracketed_no_double_bracket", host: "[2606:4700:4700::1111]", port: 443, want: "[2606:4700:4700::1111]:443"},
		{name: "ipv6_canonicalized", host: "2001:4860:4860:0000:0000:0000:0000:8888", port: 443, want: "[2001:4860:4860::8888]:443"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := FormatHostHeader(tc.host, tc.port)
			if got != tc.want {
				t.Fatalf("FormatHostHeader(%q, %d) = %q, want %q", tc.host, tc.port, got, tc.want)
			}
		})
	}
}

func TestConfigValidationFailClosed(t *testing.T) {
	sock := shortSocketPath(t)

	t.Run("default transport is unix-socket", func(t *testing.T) {
		p, err := New(Config{
			BindAddr: sock,
		})
		if err != nil {
			t.Fatalf("New() unexpected error: %v", err)
		}
		if got := p.Config().Transport; got != TransportUnixSocket {
			t.Fatalf("default transport = %q, want %q", got, TransportUnixSocket)
		}
	})

	t.Run("allow_direct_registries true rejected fail closed", func(t *testing.T) {
		_, err := New(Config{
			Transport:             TransportUnixSocket,
			BindAddr:              sock,
			AllowDirectRegistries: true,
		})
		if !errors.Is(err, ErrDirectRegistriesForbidden) {
			t.Fatalf("expected ErrDirectRegistriesForbidden, got %v", err)
		}

		manifestCfg := config.EgressConfig{
			Transport:             config.EgressTransportUnixSocket,
			BindAddr:              sock,
			AllowedPorts:          []int{80, 443},
			AllowDirectRegistries: true,
		}
		_, err = New(ConfigFromManifest(manifestCfg, nil))
		if !errors.Is(err, ErrDirectRegistriesForbidden) {
			t.Fatalf("ConfigFromManifest with allow_direct_registries=true: expected ErrDirectRegistriesForbidden, got %v", err)
		}
	})

	t.Run("host-bridge fails closed when ALLOWED_PEER_IPS is empty", func(t *testing.T) {
		_, err := New(Config{
			Transport:      TransportHostBridge,
			BindAddr:       "127.0.0.1:0",
			AllowedPeerIPs: nil,
		})
		if !errors.Is(err, ErrEmptyAllowedPeerIPs) {
			t.Fatalf("expected ErrEmptyAllowedPeerIPs, got %v", err)
		}

		_, err = New(Config{
			Transport:      TransportHostBridge,
			BindAddr:       "127.0.0.1:0",
			AllowedPeerIPs: ParseAllowedPeerIPs("   "),
		})
		if !errors.Is(err, ErrEmptyAllowedPeerIPs) {
			t.Fatalf("expected ErrEmptyAllowedPeerIPs for whitespace env, got %v", err)
		}
	})

	t.Run("host-bridge rejects malformed ALLOWED_PEER_IPS", func(t *testing.T) {
		badEntries := [][]string{
			{"not-an-ip"},
			{"127.0.0.1", ""},
			{"10.0.0.1/99"},
			{"::ffff:127.0.0.1"},
			{"fe80::1%eth0"},
		}
		for _, entries := range badEntries {
			_, err := New(Config{
				Transport:      TransportHostBridge,
				BindAddr:       "127.0.0.1:0",
				AllowedPeerIPs: entries,
			})
			if !errors.Is(err, ErrInvalidAllowedPeerIP) {
				t.Fatalf("entries %v: expected ErrInvalidAllowedPeerIP, got %v", entries, err)
			}
		}
	})

	t.Run("host-bridge rejects localhost bind addr", func(t *testing.T) {
		_, err := New(Config{
			Transport:      TransportHostBridge,
			BindAddr:       "localhost:18469",
			AllowedPeerIPs: []string{"127.0.0.1"},
		})
		if !errors.Is(err, ErrInvalidBindAddr) {
			t.Fatalf("expected ErrInvalidBindAddr for localhost, got %v", err)
		}
	})

	t.Run("unsupported transport and ports fail closed", func(t *testing.T) {
		_, err := New(Config{
			Transport: "tailscale-magicdns",
			BindAddr:  sock,
		})
		if !errors.Is(err, ErrInvalidTransport) {
			t.Fatalf("expected ErrInvalidTransport, got %v", err)
		}

		for _, badPort := range []int{0, 22, 8080, 65535, -1} {
			_, err := New(Config{
				Transport:    TransportUnixSocket,
				BindAddr:     sock,
				AllowedPorts: []int{80, badPort},
			})
			if !errors.Is(err, ErrDisallowedPort) {
				t.Fatalf("port %d: expected ErrDisallowedPort, got %v", badPort, err)
			}
		}
	})

	t.Run("unix socket path validation and symlink refusal", func(t *testing.T) {
		for _, bad := range []string{"", "relative.sock", "/tmp/../egress.sock", "/tmp/dir/", "/" + strings.Repeat("a", 120)} {
			_, err := New(Config{
				Transport: TransportUnixSocket,
				BindAddr:  bad,
			})
			if !errors.Is(err, ErrInvalidBindAddr) {
				t.Fatalf("bad UDS path %q: expected ErrInvalidBindAddr, got %v", bad, err)
			}
		}

		// Refuse to unlink a regular file at BindAddr.
		regularPath := shortSocketPath(t)
		if err := os.WriteFile(regularPath, []byte("keep"), 0o600); err != nil {
			t.Fatalf("write regular file: %v", err)
		}
		p, err := New(Config{Transport: TransportUnixSocket, BindAddr: regularPath})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		if _, err := p.Listen(); !errors.Is(err, ErrInvalidBindAddr) {
			t.Fatalf("Listen on regular file: expected ErrInvalidBindAddr, got %v", err)
		}

		// Refuse to unlink a symlink at BindAddr.
		linkPath := shortSocketPath(t)
		if err := os.Symlink(regularPath, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		p2, err := New(Config{Transport: TransportUnixSocket, BindAddr: linkPath})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		if _, err := p2.Listen(); !errors.Is(err, ErrInvalidBindAddr) {
			t.Fatalf("Listen on symlink: expected ErrInvalidBindAddr, got %v", err)
		}
	})
}

func TestFilterDNSValidationFailClosed(t *testing.T) {
	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"public.example.test": {
				netip.MustParseAddr("93.184.216.34"),
			},
			"dualstack.example.test": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"),
			},
			"aaaa-only.example.test": {
				netip.MustParseAddr("2606:4700:4700::1111"),
			},
			"mixed-private.example.test": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("10.0.0.5"),
			},
			"mixed-metadata.example.test": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("169.254.169.254"),
			},
			"mixed-v4mapped.example.test": {
				netip.MustParseAddr("2606:4700:4700::1111"),
				netip.MustParseAddr("::ffff:127.0.0.1"),
			},
			"mixed-orchid.example.test": {
				netip.MustParseAddr("2606:4700:4700::1111"),
				netip.MustParseAddr("2001:20::1"),
			},
			"empty.example.test": {},
		},
		errs: map[string]error{
			"error.example.test": errors.New("SERVFAIL"),
		},
	}

	f, err := NewFilter([]int{80, 443}, resolver, 2*time.Second)
	if err != nil {
		t.Fatalf("NewFilter: %v", err)
	}

	ctx := context.Background()

	// Valid public targets.
	tgt, err := f.ResolveTarget(ctx, "dualstack.example.test", 443)
	if err != nil {
		t.Fatalf("ResolveTarget(dualstack): %v", err)
	}
	if len(tgt.ResolvedAddrs) != 2 || tgt.IsIPLiteral {
		t.Fatalf("unexpected dualstack target: %+v", tgt)
	}

	tgt, err = f.ResolveTarget(ctx, "aaaa-only.example.test", 80)
	if err != nil {
		t.Fatalf("ResolveTarget(aaaa-only): %v", err)
	}
	if FormatHostHeader(tgt.Host, tgt.Port) != "aaaa-only.example.test" {
		t.Fatalf("AAAA-only hostname must never be bracketed, got %q", FormatHostHeader(tgt.Host, tgt.Port))
	}

	// Mixed public + private/metadata/v4-mapped/ORCHIDv2 MUST fail closed.
	for _, host := range []string{
		"mixed-private.example.test",
		"mixed-metadata.example.test",
		"mixed-v4mapped.example.test",
		"mixed-orchid.example.test",
	} {
		_, err := f.ResolveTarget(ctx, host, 443)
		var de *DenyError
		if !errors.As(err, &de) || de.Reason != DenyReasonDisallowedIP {
			t.Fatalf("host %q: expected DenyReasonDisallowedIP, got %v", host, err)
		}
	}

	// Empty DNS answer fails closed.
	if _, err := f.ResolveTarget(ctx, "empty.example.test", 443); err == nil {
		t.Fatalf("empty DNS answer must fail closed")
	} else {
		var de *DenyError
		if !errors.As(err, &de) || de.Reason != DenyReasonDNSEmpty {
			t.Fatalf("expected DenyReasonDNSEmpty, got %v", err)
		}
	}

	// DNS error fails closed.
	if _, err := f.ResolveTarget(ctx, "error.example.test", 443); err == nil {
		t.Fatalf("DNS error must fail closed")
	} else {
		var de *DenyError
		if !errors.As(err, &de) || de.Reason != DenyReasonDNSFailed {
			t.Fatalf("expected DenyReasonDNSFailed, got %v", err)
		}
	}

	// Localhost and non-canonical IPv4 aliases must fail BEFORE DNS resolution.
	beforeCalls := resolver.callCount()
	for _, badHost := range []string{
		"localhost",
		"sub.localhost",
		"LOCALHOST.",
		"0177.0.0.1",
		"2130706433",
		"0x7f000001",
		"127.1",
		"[public.example.test]",
		"[93.184.216.34]",
		"fe80::1%eth0",
	} {
		if _, err := f.ResolveTarget(ctx, badHost, 80); err == nil {
			t.Fatalf("badHost %q: expected rejection", badHost)
		}
	}
	if resolver.callCount() != beforeCalls {
		t.Fatalf("bad hosts must never invoke DNS resolver (calls grew from %d to %d)", beforeCalls, resolver.callCount())
	}
}

func TestProxyUDSAndLoopbackRelayEndToEnd(t *testing.T) {
	// Mock public origin HTTP server (only reachable via our injected test dialer).
	var (
		mu             sync.Mutex
		seenHosts      []string
		seenHeaders    []http.Header
		dialedTargets  []string
		dialedNetworks []string
	)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenHosts = append(seenHosts, r.Host)
		seenHeaders = append(seenHeaders, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("X-Upstream", "ok")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("Proxy-Authenticate", "Basic realm=upstream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "hello-from-origin")
	}))
	defer origin.Close()
	originAddr := origin.Listener.Addr().String()

	// Mock CONNECT echo upstream server (also only reachable via injected test dialer).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, acceptErr := echoLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().String()

	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"public.example.test":   {netip.MustParseAddr("93.184.216.34")},
			"ipv6only.example.test": {netip.MustParseAddr("2606:4700:4700::1111")},
		},
	}
	logBuf := &syncBuffer{}
	sockPath := shortSocketPath(t)

	proxy, err := New(Config{
		Transport: TransportUnixSocket,
		BindAddr:  sockPath,
		Resolver:  resolver,
		LogOutput: logBuf,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialedNetworks = append(dialedNetworks, network)
			dialedTargets = append(dialedTargets, addr)
			mu.Unlock()

			// Route port 443 CONNECT test targets to echo server and port 80/443 HTTP tests to origin.
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			// Anti-DNS-rebinding invariant: dialed host MUST ALWAYS be a parsed public IP literal!
			parsed, parseErr := netip.ParseAddr(host)
			if parseErr != nil || !IsPublicUnicastIP(parsed) {
				return nil, fmt.Errorf("BUG: dialer received non-public or non-literal host %q", host)
			}
			var d net.Dialer
			if port == "443" && host == "93.184.216.34" {
				return d.DialContext(ctx, "tcp", echoAddr)
			}
			return d.DialContext(ctx, "tcp", originAddr)
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	ln, err := proxy.Listen()
	if err != nil {
		t.Fatalf("Listen(): %v", err)
	}

	// Verify UDS file permissions are strictly 0660.
	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("Stat(%q): %v", sockPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o660 {
		t.Fatalf("unix socket mode = %#o, want 0660", perm)
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- proxy.Serve(ln)
	}()

	// Start in-container loopback-to-UDS relay forwarding 127.0.0.1:0 -> sockPath.
	relay, err := NewLoopbackUDSRelay("127.0.0.1:0", sockPath)
	if err != nil {
		t.Fatalf("NewLoopbackUDSRelay: %v", err)
	}
	relayCtx, cancelRelay := context.WithCancel(context.Background())
	relayErr := make(chan error, 1)
	go func() {
		relayErr <- relay.Serve(relayCtx)
	}()

	proxyURL, err := url.Parse("http://" + relay.Addr().String())
	if err != nil {
		t.Fatalf("parse relay URL: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
		Timeout: 5 * time.Second,
	}

	// 1. Plain HTTP forward proxy to IPv4 DNS hostname + hop-by-hop scrubbing check.
	req, _ := http.NewRequest(http.MethodGet, "http://public.example.test/pkg?token=secret_query_val", nil)
	req.Header.Set("Proxy-Authorization", "Basic dXNlcjpwYXNz")
	req.Header.Set("Proxy-Connection", "keep-alive")
	req.Header.Set("Connection", "X-Custom-Hop")
	req.Header.Set("X-Custom-Hop", "drop-me")
	req.Header.Set("X-End-To-End", "keep-me")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP via UDS relay failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello-from-origin" {
		t.Fatalf("unexpected HTTP response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Keep-Alive") != "" || resp.Header.Get("Proxy-Authenticate") != "" {
		t.Fatalf("hop-by-hop response headers were not stripped: %+v", resp.Header)
	}
	if resp.Header.Get("X-Upstream") != "ok" {
		t.Fatalf("end-to-end response header missing: %+v", resp.Header)
	}

	// 2. AAAA-only DNS hostname: Host header must NOT be bracketed; dialer MUST get IPv6 literal.
	resp2, err := client.Get("http://ipv6only.example.test/index")
	if err != nil {
		t.Fatalf("AAAA-only HTTP failed: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("AAAA-only status = %d, want 200", resp2.StatusCode)
	}

	// 3. Literal IPv6 on port 443 over HTTP: Host header MUST be bracketed with :443.
	resp3, err := client.Get("http://[2606:4700:4700::1111]:443/v6")
	if err != nil {
		t.Fatalf("literal IPv6 HTTP failed: %v", err)
	}
	_, _ = io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("literal IPv6 status = %d, want 200", resp3.StatusCode)
	}

	// 4. CONNECT tunnel through loopback-to-UDS relay -> UDS proxy -> echo upstream
	// including pipelined payload bytes immediately following CONNECT headers.
	conn, err := net.DialTimeout("tcp", relay.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial relay for CONNECT: %v", err)
	}
	rawConnect := "CONNECT public.example.test:443 HTTP/1.1\r\n" +
		"Host: public.example.test:443\r\n\r\n" +
		"pipelined-tls-hello"
	if _, err := conn.Write([]byte(rawConnect)); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read CONNECT status: %v", err)
	}
	if !strings.Contains(statusLine, "200 Connection Established") {
		t.Fatalf("unexpected CONNECT status line: %q", statusLine)
	}
	// Consume blank line after status.
	for {
		line, readErr := br.ReadString('\n')
		if readErr != nil {
			t.Fatalf("read CONNECT header end: %v", readErr)
		}
		if line == "\r\n" {
			break
		}
	}
	buf := make([]byte, len("pipelined-tls-hello"))
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read echoed pipelined payload: %v", err)
	}
	if string(buf) != "pipelined-tls-hello" {
		t.Fatalf("echoed payload = %q, want %q", string(buf), "pipelined-tls-hello")
	}
	if _, err := conn.Write([]byte("second-chunk")); err != nil {
		t.Fatalf("write second chunk: %v", err)
	}
	buf2 := make([]byte, len("second-chunk"))
	if _, err := io.ReadFull(br, buf2); err != nil {
		t.Fatalf("read second chunk: %v", err)
	}
	if string(buf2) != "second-chunk" {
		t.Fatalf("second chunk = %q, want %q", string(buf2), "second-chunk")
	}
	_ = conn.Close()

	// Verify observed Host headers, scrubbed hop-by-hop headers, and direct IP dialing.
	mu.Lock()
	gotHosts := append([]string(nil), seenHosts...)
	gotHeaders := append([]http.Header(nil), seenHeaders...)
	gotDialed := append([]string(nil), dialedTargets...)
	gotNets := append([]string(nil), dialedNetworks...)
	mu.Unlock()

	wantHosts := []string{
		"public.example.test",
		"ipv6only.example.test",
		"[2606:4700:4700::1111]:443",
	}
	if len(gotHosts) != len(wantHosts) {
		t.Fatalf("seenHosts = %v, want %v", gotHosts, wantHosts)
	}
	for i := range wantHosts {
		if gotHosts[i] != wantHosts[i] {
			t.Fatalf("seenHosts[%d] = %q, want %q", i, gotHosts[i], wantHosts[i])
		}
	}

	// Verify request 1 hop-by-hop headers were scrubbed and end-to-end header preserved.
	if gotHeaders[0].Get("Proxy-Authorization") != "" ||
		gotHeaders[0].Get("Proxy-Connection") != "" ||
		gotHeaders[0].Get("X-Custom-Hop") != "" {
		t.Fatalf("hop-by-hop request headers leaked upstream: %+v", gotHeaders[0])
	}
	if gotHeaders[0].Get("X-End-To-End") != "keep-me" {
		t.Fatalf("end-to-end header missing: %+v", gotHeaders[0])
	}

	wantDialed := []string{
		"93.184.216.34:80",
		"[2606:4700:4700::1111]:80",
		"[2606:4700:4700::1111]:443",
		"93.184.216.34:443",
	}
	if len(gotDialed) != len(wantDialed) {
		t.Fatalf("dialedTargets = %v, want %v", gotDialed, wantDialed)
	}
	for i := range wantDialed {
		if gotDialed[i] != wantDialed[i] {
			t.Fatalf("dialedTargets[%d] = %q, want %q", i, gotDialed[i], wantDialed[i])
		}
	}
	if gotNets[0] != "tcp4" || gotNets[1] != "tcp6" || gotNets[2] != "tcp6" || gotNets[3] != "tcp4" {
		t.Fatalf("unexpected dial networks: %v", gotNets)
	}

	// Shut down relay and proxy cleanly.
	cancelRelay()
	if err := <-relayErr; err != nil {
		t.Fatalf("relay Serve error: %v", err)
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelShutdown()
	if err := proxy.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("proxy Shutdown error: %v", err)
	}
	if err := <-serveErr; err != nil {
		t.Fatalf("proxy Serve error: %v", err)
	}
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected UDS socket file to be removed on Shutdown, got err=%v", err)
	}
}

func TestRunLoopbackToUDSRelayValidation(t *testing.T) {
	sock := shortSocketPath(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	badAddrs := []string{
		"",
		"localhost:18469",
		"0.0.0.0:18469",
		"[::]:18469",
		"10.0.0.1:18469",
		"192.168.1.10:18469",
		"127.0.0.1",
	}
	for _, addr := range badAddrs {
		if err := RunLoopbackToUDSRelay(ctx, addr, sock); !errors.Is(err, ErrInvalidBindAddr) {
			t.Fatalf("RunLoopbackToUDSRelay(%q): expected ErrInvalidBindAddr, got %v", addr, err)
		}
	}
	if err := RunLoopbackToUDSRelay(ctx, "127.0.0.1:0", "relative.sock"); !errors.Is(err, ErrInvalidBindAddr) {
		t.Fatalf("relative udsPath: expected ErrInvalidBindAddr, got %v", err)
	}

	// Valid loopback relay cancels cleanly when ctx is canceled.
	runCtx, runCancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunLoopbackToUDSRelay(runCtx, "127.0.0.1:0", sock)
	}()
	time.Sleep(25 * time.Millisecond)
	runCancel()
	if err := <-done; err != nil {
		t.Fatalf("RunLoopbackToUDSRelay clean cancel returned error: %v", err)
	}
}

func TestProxyHostBridgePeerAllowlist(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "bridge-ok")
	}))
	defer origin.Close()

	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"public.example.test": {netip.MustParseAddr("93.184.216.34")},
		},
	}

	t.Run("permitted peer succeeds over host-bridge", func(t *testing.T) {
		logBuf := &syncBuffer{}
		p, err := New(Config{
			Transport:      TransportHostBridge,
			BindAddr:       "127.0.0.1:0",
			AllowedPeerIPs: ParseAllowedPeerIPs("127.0.0.1, 10.88.0.0/24"),
			Resolver:       resolver,
			LogOutput:      logBuf,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", origin.Listener.Addr().String())
			},
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		ln, err := p.Listen()
		if err != nil {
			t.Fatalf("Listen(): %v", err)
		}
		go func() { _ = p.Serve(ln) }()
		defer p.Close()

		proxyURL, _ := url.Parse("http://" + ln.Addr().String())
		cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		resp, err := cli.Get("http://public.example.test/ok")
		if err != nil {
			t.Fatalf("GET via host-bridge: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "bridge-ok" {
			t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
		}
	})

	t.Run("unauthorized peer fails closed with 403 and zero dials", func(t *testing.T) {
		var dialCount atomic.Int32
		logBuf := &syncBuffer{}
		p, err := New(Config{
			Transport:      TransportHostBridge,
			BindAddr:       "127.0.0.1:0",
			AllowedPeerIPs: []string{"10.88.0.2/32"},
			Resolver:       resolver,
			LogOutput:      logBuf,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialCount.Add(1)
				return nil, errors.New("must not be dialed")
			},
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		ln, err := p.Listen()
		if err != nil {
			t.Fatalf("Listen(): %v", err)
		}
		go func() { _ = p.Serve(ln) }()
		defer p.Close()

		proxyURL, _ := url.Parse("http://" + ln.Addr().String())
		cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		resp, err := cli.Get("http://public.example.test/denied")
		if err != nil {
			t.Fatalf("GET via host-bridge: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unauthorized peer status = %d, want 403", resp.StatusCode)
		}
		if dialCount.Load() != 0 {
			t.Fatalf("unauthorized peer triggered %d dials, want 0", dialCount.Load())
		}
		entries := logBuf.Entries(t)
		if len(entries) != 1 || entries[0].DenyReason != string(DenyReasonPeerUnauthorized) {
			t.Fatalf("unexpected access log for unauthorized peer: %+v", entries)
		}
	})
}

func TestProxySSRFMatrixAndSmuggling(t *testing.T) {
	var dialCount atomic.Int32
	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"public.example.test": {netip.MustParseAddr("93.184.216.34")},
			"mixed.example.test": {
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("169.254.169.254"),
			},
			"mixed-v6.example.test": {
				netip.MustParseAddr("2606:4700:4700::1111"),
				netip.MustParseAddr("::ffff:127.0.0.1"),
			},
			"empty.example.test": {},
		},
		errs: map[string]error{
			"broken-dns.example.test": errors.New("NXDOMAIN"),
		},
	}

	logBuf := &syncBuffer{}
	p, err := New(Config{
		Transport:      TransportHostBridge,
		BindAddr:       "127.0.0.1:0",
		AllowedPeerIPs: []string{"127.0.0.1"},
		Resolver:       resolver,
		LogOutput:      logBuf,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialCount.Add(1)
			return nil, errors.New("SSRF test must never dial")
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	type probe struct {
		name       string
		method     string
		target     string
		hostHeader string
		wantStatus int
		wantReason DenyReason
	}

	probes := []probe{
		// IPv4 / IPv6 SSRF matrix (HTTP forward)
		{name: "http_rfc1918_10", method: http.MethodGet, target: "http://10.0.0.1/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_rfc1918_172", method: http.MethodGet, target: "http://172.16.0.1/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_rfc1918_192", method: http.MethodGet, target: "http://192.168.1.1/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_loopback", method: http.MethodGet, target: "http://127.0.0.1/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_localhost", method: http.MethodGet, target: "http://localhost/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_metadata", method: http.MethodGet, target: "http://169.254.169.254/latest/meta-data/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_cgnat", method: http.MethodGet, target: "http://100.64.0.10/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_ula", method: http.MethodGet, target: "http://[fc00::1]/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_orchidv2", method: http.MethodGet, target: "http://[2001:20::1]/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_doc_v6", method: http.MethodGet, target: "http://[2001:db8::1]/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_v4mapped_loopback", method: http.MethodGet, target: "http://[::ffff:127.0.0.1]/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_v4mapped_public", method: http.MethodGet, target: "http://[::ffff:93.184.216.34]/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_mixed_dns", method: http.MethodGet, target: "http://mixed.example.test/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_mixed_v6_dns", method: http.MethodGet, target: "http://mixed-v6.example.test/", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "http_empty_dns", method: http.MethodGet, target: "http://empty.example.test/", wantStatus: 502, wantReason: DenyReasonDNSEmpty},
		{name: "http_error_dns", method: http.MethodGet, target: "http://broken-dns.example.test/", wantStatus: 502, wantReason: DenyReasonDNSFailed},

		// Disallowed ports
		{name: "http_port_22", method: http.MethodGet, target: "http://public.example.test:22/", wantStatus: 403, wantReason: DenyReasonDisallowedPort},
		{name: "http_port_8080", method: http.MethodGet, target: "http://public.example.test:8080/", wantStatus: 403, wantReason: DenyReasonDisallowedPort},
		{name: "http_port_0", method: http.MethodGet, target: "http://public.example.test:0/", wantStatus: 403, wantReason: DenyReasonDisallowedPort},

		// CONNECT matrix
		{name: "connect_port_22", method: http.MethodConnect, target: "public.example.test:22", wantStatus: 403, wantReason: DenyReasonDisallowedPort},
		{name: "connect_port_8080", method: http.MethodConnect, target: "public.example.test:8080", wantStatus: 403, wantReason: DenyReasonDisallowedPort},
		{name: "connect_port_0", method: http.MethodConnect, target: "public.example.test:0", wantStatus: 403, wantReason: DenyReasonDisallowedPort},
		{name: "connect_metadata", method: http.MethodConnect, target: "169.254.169.254:443", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "connect_cgnat", method: http.MethodConnect, target: "100.64.0.10:443", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "connect_v4mapped", method: http.MethodConnect, target: "[::ffff:127.0.0.1]:443", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "connect_orchidv2", method: http.MethodConnect, target: "[2001:20::1]:443", wantStatus: 403, wantReason: DenyReasonDisallowedIP},
		{name: "connect_mixed_dns", method: http.MethodConnect, target: "mixed.example.test:443", wantStatus: 403, wantReason: DenyReasonDisallowedIP},

		// Scheme / smuggling / malformed requests
		{name: "http_unsupported_scheme_ftp", method: http.MethodGet, target: "ftp://public.example.test/file", wantStatus: 403, wantReason: DenyReasonUnsupportedScheme},
		{name: "http_unsupported_scheme_https", method: http.MethodGet, target: "https://public.example.test/file", wantStatus: 403, wantReason: DenyReasonUnsupportedScheme},
		{name: "http_origin_form_rejected", method: http.MethodGet, target: "/relative/only", wantStatus: 400, wantReason: DenyReasonInvalidRequest},
		{name: "http_userinfo_rejected", method: http.MethodGet, target: "http://user:pass@public.example.test/", wantStatus: 400, wantReason: DenyReasonInvalidRequest},
		{name: "http_host_smuggle", method: http.MethodGet, target: "http://public.example.test/", hostHeader: "169.254.169.254", wantStatus: 400, wantReason: DenyReasonHostMismatch},
		{name: "connect_host_smuggle", method: http.MethodConnect, target: "public.example.test:443", hostHeader: "169.254.169.254:443", wantStatus: 400, wantReason: DenyReasonHostMismatch},
		{name: "http_non_canonical_ip_octal", method: http.MethodGet, target: "http://0177.0.0.1/", wantStatus: 400, wantReason: DenyReasonInvalidHost},
	}

	for _, tc := range probes {
		t.Run(tc.name, func(t *testing.T) {
			var req *http.Request
			if tc.method == http.MethodConnect {
				req = &http.Request{
					Method:     http.MethodConnect,
					URL:        &url.URL{Host: tc.target},
					Host:       tc.target,
					Header:     make(http.Header),
					RemoteAddr: "127.0.0.1:45678",
				}
			} else {
				parsedURL, parseErr := url.Parse(tc.target)
				if parseErr != nil {
					t.Fatalf("url.Parse(%q): %v", tc.target, parseErr)
				}
				req = &http.Request{
					Method:     tc.method,
					URL:        parsedURL,
					Host:       parsedURL.Host,
					Header:     make(http.Header),
					RemoteAddr: "127.0.0.1:45678",
				}
			}
			if tc.hostHeader != "" {
				req.Host = tc.hostHeader
			}

			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d (body=%q), want %d", rec.Code, rec.Body.String(), tc.wantStatus)
			}
			if !strings.Contains(rec.Body.String(), string(tc.wantReason)) {
				t.Fatalf("body %q does not contain expected reason %q", rec.Body.String(), tc.wantReason)
			}
		})
	}

	// CONNECT with Content-Length > 0 must be rejected.
	t.Run("connect_with_body_rejected", func(t *testing.T) {
		req := &http.Request{
			Method:        http.MethodConnect,
			URL:           &url.URL{Host: "public.example.test:443"},
			Host:          "public.example.test:443",
			ContentLength: 5,
			Body:          io.NopCloser(strings.NewReader("hello")),
			Header:        make(http.Header),
			RemoteAddr:    "127.0.0.1:45678",
		}
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("CONNECT with body status = %d, want 400", rec.Code)
		}
	})

	if dialCount.Load() != 0 {
		t.Fatalf("SSRF matrix triggered %d outbound dials, want 0", dialCount.Load())
	}
}

func TestProxyDoesNotFollowRedirectsToMetadata(t *testing.T) {
	var dialCount atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://169.254.169.254/latest/meta-data/")
		w.WriteHeader(http.StatusFound)
	}))
	defer origin.Close()

	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"redirect.example.test": {netip.MustParseAddr("93.184.216.34")},
		},
	}

	p, err := New(Config{
		Transport:      TransportHostBridge,
		BindAddr:       "127.0.0.1:0",
		AllowedPeerIPs: []string{"127.0.0.1"},
		Resolver:       resolver,
		LogOutput:      io.Discard,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dialCount.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, "tcp", origin.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	parsedURL, _ := url.Parse("http://redirect.example.test/start")
	req := &http.Request{
		Method:     http.MethodGet,
		URL:        parsedURL,
		Host:       "redirect.example.test",
		Header:     make(http.Header),
		RemoteAddr: "127.0.0.1:50000",
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("proxy must return 302 untouched, got %d", rec.Code)
	}
	if dialCount.Load() != 1 {
		t.Fatalf("expected exactly 1 dial (never following redirect), got %d", dialCount.Load())
	}
}

func TestStructuredJSONLogsNeverLeakSecrets(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"public.example.test": {netip.MustParseAddr("93.184.216.34")},
		},
	}
	logBuf := &syncBuffer{}

	p, err := New(Config{
		Transport:      TransportHostBridge,
		BindAddr:       "127.0.0.1:0",
		AllowedPeerIPs: []string{"127.0.0.1"},
		Resolver:       resolver,
		LogOutput:      logBuf,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", origin.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	// Allowed request carrying sensitive query params, Authorization, Proxy-Authorization, and Cookie.
	u1, _ := url.Parse("http://public.example.test/v1/secret?access_token=tok_leak_999&api_key=key_leak_888")
	r1 := &http.Request{
		Method:     http.MethodGet,
		URL:        u1,
		Host:       "public.example.test",
		RemoteAddr: "127.0.0.1:51111",
		Header: http.Header{
			"Authorization":       {"Bearer bearer_leak_777"},
			"Proxy-Authorization": {"Basic proxy_leak_666"},
			"Cookie":              {"__Host-session=cookie_leak_555"},
		},
	}
	rec1 := httptest.NewRecorder()
	p.ServeHTTP(rec1, r1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("allowed request status = %d, want 200", rec1.Code)
	}

	// Denied request carrying sensitive query params & headers on disallowed port 22.
	u2, _ := url.Parse("http://public.example.test:22/admin?token=deny_leak_444")
	r2 := &http.Request{
		Method:     http.MethodGet,
		URL:        u2,
		Host:       "public.example.test:22",
		RemoteAddr: "127.0.0.1:51112",
		Header: http.Header{
			"Authorization": {"Bearer deny_bearer_333"},
			"Cookie":        {"sid=deny_cookie_222"},
		},
	}
	rec2 := httptest.NewRecorder()
	p.ServeHTTP(rec2, r2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("denied request status = %d, want 403", rec2.Code)
	}

	entries := logBuf.Entries(t)
	if len(entries) != 2 {
		t.Fatalf("expected 2 log entries, got %d", len(entries))
	}

	if entries[0].Action != "allow" || entries[0].DestPort != 80 || entries[0].ResolvedIP != "93.184.216.34" || entries[0].DenyReason != "" {
		t.Fatalf("unexpected allow log entry: %+v", entries[0])
	}
	if entries[1].Action != "deny" || entries[1].DestPort != 22 || entries[1].DenyReason != string(DenyReasonDisallowedPort) {
		t.Fatalf("unexpected deny log entry: %+v", entries[1])
	}

	rawLogs := logBuf.String()
	for _, secret := range []string{
		"tok_leak_999",
		"key_leak_888",
		"bearer_leak_777",
		"proxy_leak_666",
		"cookie_leak_555",
		"deny_leak_444",
		"deny_bearer_333",
		"deny_cookie_222",
		"access_token",
		"/v1/secret",
		"/admin",
	} {
		if strings.Contains(rawLogs, secret) {
			t.Fatalf("structured access logs leaked forbidden value %q:\n%s", secret, rawLogs)
		}
	}
}

func TestHopByHopConnectionNamedResponseHeaderStripped(t *testing.T) {
	// Raw TCP upstream that writes an explicit Connection: X-Resp-Hop header
	// (avoiding Go's httptest.Server rewriting Connection on close).
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw upstream: %v", err)
	}
	defer rawLn.Close()
	go func() {
		conn, acceptErr := rawLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		_, _ = http.ReadRequest(br)
		_, _ = io.WriteString(conn,
			"HTTP/1.1 200 OK\r\n"+
				"Connection: X-Resp-Hop, X-Second-Hop\r\n"+
				"X-Resp-Hop: secret-hop\r\n"+
				"X-Second-Hop: secret-hop-2\r\n"+
				"Keep-Alive: timeout=5\r\n"+
				"X-Keep-Me: preserved\r\n"+
				"Content-Length: 2\r\n\r\n"+
				"ok")
	}()

	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"public.example.test": {netip.MustParseAddr("93.184.216.34")},
		},
	}
	p, err := New(Config{
		Transport:      TransportHostBridge,
		BindAddr:       "127.0.0.1:0",
		AllowedPeerIPs: []string{"127.0.0.1"},
		Resolver:       resolver,
		LogOutput:      io.Discard,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", rawLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	u, _ := url.Parse("http://public.example.test/raw")
	req := &http.Request{
		Method:     http.MethodGet,
		URL:        u,
		Host:       "public.example.test",
		Header:     make(http.Header),
		RemoteAddr: "127.0.0.1:52222",
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("unexpected response: status=%d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Resp-Hop") != "" || rec.Header().Get("X-Second-Hop") != "" || rec.Header().Get("Keep-Alive") != "" {
		t.Fatalf("Connection-nominated hop-by-hop headers leaked: %+v", rec.Header())
	}
	if rec.Header().Get("X-Keep-Me") != "preserved" {
		t.Fatalf("expected X-Keep-Me=preserved, got %q", rec.Header().Get("X-Keep-Me"))
	}
}

func TestStaleUnixSocketReplacedAndPortSubsetEnforced(t *testing.T) {
	// Create a stale Unix socket file by binding and closing a raw listener
	// while preserving the socket inode on disk via unlink-skipping check, or
	// verify clean replacement when a socket inode already exists.
	sockPath := shortSocketPath(t)
	staleLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("create stale socket: %v", err)
	}
	// Mark UnixListener not to unlink on Close so the stale socket remains on disk.
	staleLn.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = staleLn.Close()

	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("expected stale socket on disk: %v", err)
	}

	p, err := New(Config{
		Transport:    TransportUnixSocket,
		BindAddr:     sockPath,
		AllowedPorts: []int{443},
		Resolver: &stubResolver{
			records: map[string][]netip.Addr{
				"public.example.test": {netip.MustParseAddr("93.184.216.34")},
			},
		},
		LogOutput: io.Discard,
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ln, err := p.Listen()
	if err != nil {
		t.Fatalf("Listen() failed to replace stale Unix socket: %v", err)
	}
	defer func() {
		_ = ln.Close()
		_ = p.Close()
	}()

	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("Stat(%q): %v", sockPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o660 {
		t.Fatalf("replaced socket mode = %#o, want 0660", perm)
	}

	// Verify port 80 is rejected when AllowedPorts is restricted to [443].
	u, _ := url.Parse("http://public.example.test/blocked80")
	req := &http.Request{
		Method: http.MethodGet,
		URL:    u,
		Host:   "public.example.test",
		Header: make(http.Header),
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("port 80 with AllowedPorts=[443] status = %d, want 403", rec.Code)
	}
}

// --- Regression tests for review findings F001-F004 ---

type stubHijackWriter struct {
	httptest.ResponseRecorder
	hijackFn func() (net.Conn, *bufio.ReadWriter, error)
}

func (w *stubHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.hijackFn()
}

type blockingWriteConn struct {
	net.Conn
	writeStarted chan struct{}
	unblockWrite chan struct{}
	writeOnce    sync.Once
	closed       atomic.Bool
}

func (c *blockingWriteConn) Write(p []byte) (int, error) {
	c.writeOnce.Do(func() { close(c.writeStarted) })
	<-c.unblockWrite
	return 0, errors.New("simulated client write failure")
}

func (c *blockingWriteConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestConnectTunnelShutdownWaitsForCleanup(t *testing.T) {
	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"public.example.test": {netip.MustParseAddr("93.184.216.34")},
		},
	}
	logBuf := &syncBuffer{}
	upServer, upClient := net.Pipe()
	defer upServer.Close()

	p, err := New(Config{
		Transport:      TransportHostBridge,
		BindAddr:       "127.0.0.1:0",
		AllowedPeerIPs: []string{"127.0.0.1"},
		Resolver:       resolver,
		LogOutput:      logBuf,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return upClient, nil
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	cliA, cliB := net.Pipe()
	defer cliB.Close()
	blockConn := &blockingWriteConn{
		Conn:         cliA,
		writeStarted: make(chan struct{}),
		unblockWrite: make(chan struct{}),
	}

	hw := &stubHijackWriter{
		hijackFn: func() (net.Conn, *bufio.ReadWriter, error) {
			return blockConn, bufio.NewReadWriter(bufio.NewReader(blockConn), bufio.NewWriter(blockConn)), nil
		},
	}

	connectReq := &http.Request{
		Method:     http.MethodConnect,
		URL:        &url.URL{Host: "public.example.test:443"},
		Host:       "public.example.test:443",
		Header:     make(http.Header),
		RemoteAddr: "127.0.0.1:53001",
	}

	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		p.ServeHTTP(hw, connectReq)
	}()

	// Wait until beginTunnel has succeeded and ServeHTTP is inside clientConn.Write.
	<-blockConn.writeStarted

	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutdownDone <- p.Shutdown(ctx)
	}()

	// Shutdown MUST wait while the hijacked CONNECT handler is still active.
	select {
	case err := <-shutdownDone:
		t.Fatalf("Shutdown returned before hijacked CONNECT handler finished cleanup (err=%v)", err)
	case <-time.After(40 * time.Millisecond):
	}

	// Release Write so endTunnel runs and Shutdown completes cleanly.
	close(blockConn.unblockWrite)
	<-handlerDone
	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown error: %v", err)
	}
	if !blockConn.closed.Load() {
		t.Fatalf("expected clientConn to be closed during cleanup")
	}

	// Verify activeConns is empty after cleanup.
	p.mu.Lock()
	remaining := len(p.activeConns)
	p.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 remaining activeConns, got %d", remaining)
	}
}

func TestHTTPTruncatedChunkedResponseAbortedAndLogged(t *testing.T) {
	// Raw TCP origin sends a chunked 200 response then drops the connection
	// before sending the terminating 0\r\n\r\n chunk.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw upstream: %v", err)
	}
	defer rawLn.Close()
	go func() {
		conn, acceptErr := rawLn.Accept()
		if acceptErr != nil {
			return
		}
		br := bufio.NewReader(conn)
		_, _ = http.ReadRequest(br)
		// Send >4 KiB so the proxy flushes response headers onto the wire before
		// hitting EOF mid-chunked-stream without a terminating 0\r\n\r\n chunk.
		payload := strings.Repeat("a", 16384)
		_, _ = io.WriteString(conn,
			fmt.Sprintf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(payload), payload))
		_ = conn.Close()
	}()

	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"public.example.test": {netip.MustParseAddr("93.184.216.34")},
		},
	}
	logBuf := &syncBuffer{}
	p, err := New(Config{
		Transport:      TransportHostBridge,
		BindAddr:       "127.0.0.1:0",
		AllowedPeerIPs: []string{"127.0.0.1"},
		Resolver:       resolver,
		LogOutput:      logBuf,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", rawLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	ln, err := p.Listen()
	if err != nil {
		t.Fatalf("Listen(): %v", err)
	}
	go func() { _ = p.Serve(ln) }()
	defer p.Close()

	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	cli := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := cli.Get("http://public.example.test/truncated")
	if err != nil {
		t.Fatalf("expected initial 200 headers before body truncation, got err: %v", err)
	}
	_, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if readErr == nil {
		t.Fatalf("truncated chunked response must not finalize cleanly; expected read error")
	}

	// Wait briefly for server handler goroutine to flush access log before reading.
	deadline := time.Now().Add(2 * time.Second)
	for len(logBuf.Entries(t)) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	entries := logBuf.Entries(t)
	if len(entries) != 1 {
		t.Fatalf("expected 1 access log entry, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Action != "deny" || e.DenyReason != string(DenyReasonTransferInterrupted) || e.DestPort != 80 || e.ResolvedIP != "93.184.216.34" {
		t.Fatalf("unexpected truncated-transfer log entry: %+v", e)
	}
}

func TestListenWithoutServeClosedByCloseAndShutdown(t *testing.T) {
	t.Run("Close closes pre-Serve TCP listener", func(t *testing.T) {
		p, err := New(Config{
			Transport:      TransportHostBridge,
			BindAddr:       "127.0.0.1:0",
			AllowedPeerIPs: []string{"127.0.0.1"},
			LogOutput:      io.Discard,
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		ln, err := p.Listen()
		if err != nil {
			t.Fatalf("Listen(): %v", err)
		}
		if err := p.Close(); err != nil {
			t.Fatalf("Close(): %v", err)
		}
		if _, acceptErr := ln.Accept(); !errors.Is(acceptErr, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on pre-Serve listener after Close, got %v", acceptErr)
		}
		if p.Addr() != nil {
			t.Fatalf("expected p.Addr() == nil after Close, got %v", p.Addr())
		}
	})

	t.Run("Shutdown closes pre-Serve UDS listener and removes socket", func(t *testing.T) {
		sockPath := shortSocketPath(t)
		p, err := New(Config{
			Transport: TransportUnixSocket,
			BindAddr:  sockPath,
			LogOutput: io.Discard,
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		ln, err := p.Listen()
		if err != nil {
			t.Fatalf("Listen(): %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := p.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown(): %v", err)
		}
		if _, acceptErr := ln.Accept(); !errors.Is(acceptErr, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed on pre-Serve UDS listener after Shutdown, got %v", acceptErr)
		}
		if _, statErr := os.Lstat(sockPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected UDS socket file removed after Shutdown, got %v", statErr)
		}
		if p.Addr() != nil {
			t.Fatalf("expected p.Addr() == nil after Shutdown, got %v", p.Addr())
		}
	})
}

func TestConnectPostHijackFailureLogsAccessRecord(t *testing.T) {
	resolver := &stubResolver{
		records: map[string][]netip.Addr{
			"public.example.test": {netip.MustParseAddr("93.184.216.34")},
		},
	}

	t.Run("proxy closed before beginTunnel logs deny with resolved IP", func(t *testing.T) {
		logBuf := &syncBuffer{}
		upServer, upClient := net.Pipe()
		defer upServer.Close()

		var p *Proxy
		var err error
		p, err = New(Config{
			Transport:      TransportHostBridge,
			BindAddr:       "127.0.0.1:0",
			AllowedPeerIPs: []string{"127.0.0.1"},
			Resolver:       resolver,
			LogOutput:      logBuf,
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return upClient, nil
			},
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}

		cliA, cliB := net.Pipe()
		defer cliB.Close()
		hw := &stubHijackWriter{
			hijackFn: func() (net.Conn, *bufio.ReadWriter, error) {
				// Simulate proxy closing right before beginTunnel runs.
				_ = p.Close()
				return cliA, bufio.NewReadWriter(bufio.NewReader(cliA), bufio.NewWriter(cliA)), nil
			},
		}

		req := &http.Request{
			Method:     http.MethodConnect,
			URL:        &url.URL{Host: "public.example.test:443"},
			Host:       "public.example.test:443",
			Header:     make(http.Header),
			RemoteAddr: "127.0.0.1:53002",
		}
		p.ServeHTTP(hw, req)

		entries := logBuf.Entries(t)
		if len(entries) != 1 {
			t.Fatalf("expected 1 log entry, got %d: %+v", len(entries), entries)
		}
		e := entries[0]
		if e.Action != "deny" || e.DenyReason != string(DenyReasonProxyClosed) || e.DestHost != "public.example.test" || e.DestPort != 443 || e.ResolvedIP != "93.184.216.34" {
			t.Fatalf("unexpected post-hijack proxy_closed log entry: %+v", e)
		}
	})

	t.Run("clientConn write failure logs deny with resolved IP", func(t *testing.T) {
		logBuf := &syncBuffer{}
		upServer, upClient := net.Pipe()
		defer upServer.Close()

		p, err := New(Config{
			Transport:      TransportHostBridge,
			BindAddr:       "127.0.0.1:0",
			AllowedPeerIPs: []string{"127.0.0.1"},
			Resolver:       resolver,
			LogOutput:      logBuf,
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return upClient, nil
			},
		})
		if err != nil {
			t.Fatalf("New(): %v", err)
		}

		cliA, cliB := net.Pipe()
		_ = cliB.Close() // Causes cliA.Write("HTTP/1.1 200 ...") to fail immediately.
		hw := &stubHijackWriter{
			hijackFn: func() (net.Conn, *bufio.ReadWriter, error) {
				return cliA, bufio.NewReadWriter(bufio.NewReader(cliA), bufio.NewWriter(cliA)), nil
			},
		}

		req := &http.Request{
			Method:     http.MethodConnect,
			URL:        &url.URL{Host: "public.example.test:443"},
			Host:       "public.example.test:443",
			Header:     make(http.Header),
			RemoteAddr: "127.0.0.1:53003",
		}
		p.ServeHTTP(hw, req)

		entries := logBuf.Entries(t)
		if len(entries) != 1 {
			t.Fatalf("expected 1 log entry, got %d: %+v", len(entries), entries)
		}
		e := entries[0]
		if e.Action != "deny" || e.DenyReason != string(DenyReasonTransferInterrupted) || e.DestHost != "public.example.test" || e.DestPort != 443 || e.ResolvedIP != "93.184.216.34" {
			t.Fatalf("unexpected post-hijack write-failure log entry: %+v", e)
		}
	})
}
