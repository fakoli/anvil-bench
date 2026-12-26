package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// abTempDir returns a short /tmp/ab-* directory so UDS paths stay well under
// the 104-byte sun_path budget regardless of worktree depth.
func abTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ab-eg-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newUDSProxy(t *testing.T, cfg Config) *Proxy {
	t.Helper()
	if cfg.Transport == "" {
		cfg.Transport = TransportUnixSocket
	}
	if cfg.LogOutput == nil {
		cfg.LogOutput = io.Discard
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestNormalizeUnixSocketPath(t *testing.T) {
	valid := map[string]string{
		"/run/anvil-bench/egress/egress.sock":             "/run/anvil-bench/egress/egress.sock",
		"unix:///run/anvil-bench/egress/egress.sock":      "/run/anvil-bench/egress/egress.sock",
		"UNIX:///run/anvil-bench/egress.sock":             "/run/anvil-bench/egress.sock",
		"/" + strings.Repeat("a", maxUnixSocketPathLen-1): "/" + strings.Repeat("a", maxUnixSocketPathLen-1),
	}
	for in, want := range valid {
		got, err := NormalizeUnixSocketPath(in)
		if err != nil || got != want {
			t.Errorf("NormalizeUnixSocketPath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	invalid := []string{
		"",
		" /run/egress.sock",
		"relative.sock",
		"unix://relative.sock",
		"unix://host/run/egress.sock",
		"unix://",
		"http:///run/egress.sock",
		"/run/../egress.sock",
		"unix:///run/../egress.sock",
		"/run/./egress.sock",
		"/run//egress.sock",
		"/run/egress/",
		"/",
		"/run/egress.sock?x=1",
		"/run/egress.sock#frag",
		"/run/%2e%2e/egress.sock",
		"/run/egress\x00.sock",
		"/run/egress\n.sock",
		"/" + strings.Repeat("a", maxUnixSocketPathLen),
		"unix:///" + strings.Repeat("a", maxUnixSocketPathLen),
	}
	for _, in := range invalid {
		if got, err := NormalizeUnixSocketPath(in); !errors.Is(err, ErrInvalidBindAddr) {
			t.Errorf("NormalizeUnixSocketPath(%q) = %q, %v; want ErrInvalidBindAddr", in, got, err)
		}
	}
}

func TestNewNormalizesUnixURLAndListens(t *testing.T) {
	dir := abTempDir(t)
	sock := filepath.Join(dir, "egress.sock")
	p := newUDSProxy(t, Config{BindAddr: "unix://" + sock})
	if got := p.Config().BindAddr; got != sock {
		t.Fatalf("Config().BindAddr = %q, want %q", got, sock)
	}
	if _, err := p.Listen(); err != nil {
		t.Fatalf("Listen(): %v", err)
	}
	info, err := os.Lstat(sock)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != DefaultUnixSocketMode {
		t.Fatalf("socket at %q: info=%v err=%v", sock, info, err)
	}
	if names := dirEntries(t, dir); len(names) != 1 || names[0] != "egress.sock" {
		t.Fatalf("staging leftovers in %q: %v", dir, names)
	}

	relay, err := NewLoopbackUDSRelay("127.0.0.1:0", "unix://"+sock)
	if err != nil {
		t.Fatalf("NewLoopbackUDSRelay(unix://): %v", err)
	}
	_ = relay.Close()
	if _, err := NewLoopbackUDSRelay("127.0.0.1:0", "unix://relative.sock"); !errors.Is(err, ErrInvalidBindAddr) {
		t.Fatalf("relay with relative unix URL: want ErrInvalidBindAddr, got %v", err)
	}
}

func TestSecondProxyOnActiveSocketFailsClosedWithoutUnlinking(t *testing.T) {
	dir := abTempDir(t)
	sock := filepath.Join(dir, "egress.sock")

	first := newUDSProxy(t, Config{BindAddr: sock})
	ln, err := first.Listen()
	if err != nil {
		t.Fatalf("first Listen(): %v", err)
	}
	go func() { _ = first.Serve(ln) }()
	before, err := os.Lstat(sock)
	if err != nil {
		t.Fatalf("lstat first socket: %v", err)
	}

	second := newUDSProxy(t, Config{BindAddr: sock})
	if _, err := second.Listen(); !errors.Is(err, ErrSocketInUse) {
		t.Fatalf("second Listen(): want ErrSocketInUse, got %v", err)
	}
	// Closing the failed second proxy must not touch the first socket either.
	_ = second.Close()

	after, err := os.Lstat(sock)
	if err != nil {
		t.Fatalf("active socket was unlinked: %v", err)
	}
	if !os.SameFile(before, after) {
		t.Fatalf("active socket inode was replaced")
	}
	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		t.Fatalf("first proxy no longer reachable: %v", err)
	}
	_ = conn.Close()
	if names := dirEntries(t, dir); len(names) != 1 {
		t.Fatalf("unexpected entries after failed second bind: %v", names)
	}

	// A raw (non-proxy) live listener is protected the same way.
	rawSock := filepath.Join(dir, "raw.sock")
	rawLn, err := net.Listen("unix", rawSock)
	if err != nil {
		t.Fatalf("raw listen: %v", err)
	}
	defer rawLn.Close()
	third := newUDSProxy(t, Config{BindAddr: rawSock})
	if _, err := third.Listen(); !errors.Is(err, ErrSocketInUse) {
		t.Fatalf("Listen over raw live socket: want ErrSocketInUse, got %v", err)
	}
	if _, err := os.Lstat(rawSock); err != nil {
		t.Fatalf("raw live socket was unlinked: %v", err)
	}
}

func TestListenRefusesSymlinkedOrNonDirectoryAncestor(t *testing.T) {
	dir := abTempDir(t)
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	p := newUDSProxy(t, Config{BindAddr: filepath.Join(link, "egress.sock")})
	_, err := p.Listen()
	if !errors.Is(err, ErrInvalidBindAddr) || !errors.Is(err, ErrSymlinkInSocketPath) {
		t.Fatalf("symlinked ancestor: want ErrInvalidBindAddr+ErrSymlinkInSocketPath, got %v", err)
	}
	if names := dirEntries(t, real); len(names) != 0 {
		t.Fatalf("bind through symlinked ancestor created entries: %v", names)
	}

	// Nested symlink deeper in the path is also caught.
	if err := os.Mkdir(filepath.Join(real, "sub"), 0o700); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	p2 := newUDSProxy(t, Config{BindAddr: filepath.Join(link, "sub", "egress.sock")})
	if _, err := p2.Listen(); !errors.Is(err, ErrSymlinkInSocketPath) {
		t.Fatalf("nested symlinked ancestor: want ErrSymlinkInSocketPath, got %v", err)
	}

	// A regular file used as an ancestor directory fails closed.
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	p3 := newUDSProxy(t, Config{BindAddr: filepath.Join(file, "egress.sock")})
	if _, err := p3.Listen(); !errors.Is(err, ErrInvalidBindAddr) || errors.Is(err, ErrSymlinkInSocketPath) {
		t.Fatalf("non-directory ancestor: want plain ErrInvalidBindAddr, got %v", err)
	}

	// A missing ancestor fails closed rather than being created.
	p4 := newUDSProxy(t, Config{BindAddr: filepath.Join(dir, "missing", "egress.sock")})
	if _, err := p4.Listen(); !errors.Is(err, ErrInvalidBindAddr) {
		t.Fatalf("missing ancestor: want ErrInvalidBindAddr, got %v", err)
	}
}

func TestListenRefusesFIFOLeafWithoutBlocking(t *testing.T) {
	dir := abTempDir(t)
	fifo := filepath.Join(dir, "egress.sock")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	p := newUDSProxy(t, Config{BindAddr: fifo})
	done := make(chan error, 1)
	go func() {
		_, err := p.Listen()
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrInvalidBindAddr) {
			t.Fatalf("FIFO leaf: want ErrInvalidBindAddr, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Listen blocked on FIFO leaf")
	}
	if info, err := os.Lstat(fifo); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("FIFO leaf was modified: info=%v err=%v", info, err)
	}
}

func TestStaleSocketReplacedOnlyOnECONNREFUSED(t *testing.T) {
	dir := abTempDir(t)
	sock := filepath.Join(dir, "egress.sock")
	stale, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("stale listen: %v", err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()
	staleInfo, err := os.Lstat(sock)
	if err != nil {
		t.Fatalf("stale socket missing: %v", err)
	}

	p := newUDSProxy(t, Config{BindAddr: sock})
	if _, err := p.Listen(); err != nil {
		t.Fatalf("Listen over stale socket: %v", err)
	}
	fresh, err := os.Lstat(sock)
	if err != nil {
		t.Fatalf("lstat fresh socket: %v", err)
	}
	if os.SameFile(staleInfo, fresh) {
		t.Fatalf("stale socket inode was not replaced")
	}
	if fresh.Mode().Perm() != DefaultUnixSocketMode {
		t.Fatalf("fresh socket mode = %#o, want %#o", fresh.Mode().Perm(), DefaultUnixSocketMode)
	}
	if names := dirEntries(t, dir); len(names) != 1 {
		t.Fatalf("staging leftovers: %v", names)
	}
}

func TestStagedBindAppliesGroupBeforePublish(t *testing.T) {
	dir := abTempDir(t)
	sock := filepath.Join(dir, "egress.sock")
	p := newUDSProxy(t, Config{BindAddr: sock, SocketGroup: "bench-proxy"})

	wantGID := os.Getgid()
	var lookedUp string
	p.lookupGroup = func(name string) (int, error) {
		lookedUp = name
		return wantGID, nil
	}
	var chownPath string
	p.chownFn = func(path string, uid, gid int) error {
		chownPath = path
		// The final path must not exist yet: the socket is only published
		// after group and mode are applied inside the staging directory.
		if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("socket visible at final path before chown: %v", err)
		}
		stageDir := filepath.Dir(path)
		info, err := os.Lstat(stageDir)
		if err != nil {
			t.Errorf("lstat staging dir: %v", err)
		} else if info.Mode().Perm() != 0o700 || !info.IsDir() {
			t.Errorf("staging dir mode = %v, want drwx------", info.Mode())
		}
		if uid != -1 || gid != wantGID {
			t.Errorf("chown(%q, %d, %d): want uid -1 gid %d", path, uid, gid, wantGID)
		}
		return os.Lchown(path, uid, gid)
	}

	if _, err := p.Listen(); err != nil {
		t.Fatalf("Listen(): %v", err)
	}
	if lookedUp != "bench-proxy" {
		t.Fatalf("lookupGroup called with %q", lookedUp)
	}
	if chownPath == "" || chownPath == sock || !strings.HasPrefix(filepath.Base(filepath.Dir(chownPath)), ".e") {
		t.Fatalf("chown was not applied inside a staging dir: %q", chownPath)
	}
	info, err := os.Lstat(sock)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	st := info.Sys().(*syscall.Stat_t)
	if int(st.Gid) != wantGID || info.Mode().Perm() != 0o660 {
		t.Fatalf("published socket gid=%d mode=%#o, want gid=%d mode=0660", st.Gid, info.Mode().Perm(), wantGID)
	}
	if names := dirEntries(t, dir); len(names) != 1 {
		t.Fatalf("staging leftovers: %v", names)
	}
}

func TestSocketGroupFailuresFailClosed(t *testing.T) {
	dir := abTempDir(t)
	sock := filepath.Join(dir, "egress.sock")

	p := newUDSProxy(t, Config{BindAddr: sock, SocketGroup: "no-such-group"})
	p.lookupGroup = func(string) (int, error) { return -1, errors.New("unknown group") }
	if _, err := p.Listen(); !errors.Is(err, ErrInvalidBindAddr) {
		t.Fatalf("unknown group: want ErrInvalidBindAddr, got %v", err)
	}
	if names := dirEntries(t, dir); len(names) != 0 {
		t.Fatalf("entries left after group lookup failure: %v", names)
	}

	p2 := newUDSProxy(t, Config{BindAddr: sock, SocketGroup: "bench-proxy"})
	p2.lookupGroup = func(string) (int, error) { return 4242, nil }
	p2.chownFn = func(string, int, int) error { return syscall.EPERM }
	if _, err := p2.Listen(); err == nil {
		t.Fatal("chown failure: want error")
	}
	if names := dirEntries(t, dir); len(names) != 0 {
		t.Fatalf("entries left after chown failure: %v", names)
	}

	if _, err := New(Config{Transport: TransportUnixSocket, BindAddr: sock, SocketGroup: " bad"}); !errors.Is(err, ErrInvalidBindAddr) {
		t.Fatalf("whitespace socket group: want ErrInvalidBindAddr, got %v", err)
	}
}

func TestLongPathFallsBackToRestrictiveUmaskBind(t *testing.T) {
	base := abTempDir(t)
	// Parent length 98: staging path (parent + 13) exceeds 107 while the
	// final path (parent + 2) fits within 104.
	pad := 98 - len(base) - 1
	if pad < 1 {
		t.Skipf("temp dir %q too long for fallback test", base)
	}
	parent := filepath.Join(base, strings.Repeat("p", pad))
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	sock := filepath.Join(parent, "s")
	if len(filepath.Join(parent, ".e00000000", "s")) <= linuxSunPathMax || len(sock) > maxUnixSocketPathLen {
		t.Fatalf("test setup: parent len %d does not exercise fallback", len(parent))
	}

	p := newUDSProxy(t, Config{BindAddr: sock})
	ln, err := p.Listen()
	if err != nil {
		t.Fatalf("Listen(): %v", err)
	}
	go func() { _ = p.Serve(ln) }()
	info, err := os.Lstat(sock)
	if err != nil || info.Mode().Perm() != 0o660 {
		t.Fatalf("fallback socket: info=%v err=%v", info, err)
	}
	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		t.Fatalf("dial fallback socket: %v", err)
	}
	_ = conn.Close()
	if err := p.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned fallback socket not removed on Close: %v", err)
	}
}

func TestShutdownUnlinksOnlyOwnedSocketInode(t *testing.T) {
	dir := abTempDir(t)
	sock := filepath.Join(dir, "egress.sock")

	// Owned socket is removed on Shutdown.
	p := newUDSProxy(t, Config{BindAddr: sock})
	if _, err := p.Listen(); err != nil {
		t.Fatalf("Listen(): %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := p.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown(): %v", err)
	}
	if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned socket not removed: %v", err)
	}

	// A successor socket at the same path is never removed by the old proxy.
	p2 := newUDSProxy(t, Config{BindAddr: sock})
	if _, err := p2.Listen(); err != nil {
		t.Fatalf("Listen(): %v", err)
	}
	if err := os.Remove(sock); err != nil {
		t.Fatalf("remove: %v", err)
	}
	successor, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("successor listen: %v", err)
	}
	defer successor.Close()
	if err := p2.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("successor socket was unlinked by old proxy: %v", err)
	}
}

func TestDefaultMaxConcurrentTunnels(t *testing.T) {
	p := newUDSProxy(t, Config{BindAddr: shortSocketPath(t)})
	if got := p.Config().MaxConcurrentTunnels; got != DefaultMaxConcurrentTunnels || DefaultMaxConcurrentTunnels != 512 {
		t.Fatalf("MaxConcurrentTunnels = %d, want 512", got)
	}
	if cap(p.tunnelSem) != 512 {
		t.Fatalf("tunnel semaphore capacity = %d, want 512", cap(p.tunnelSem))
	}
}

func readStatusLine(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil || h == "\r\n" {
			break
		}
	}
	return line
}

func TestTunnelConcurrencySaturationReturns503(t *testing.T) {
	resolver := &stubResolver{records: map[string][]netip.Addr{
		"public.example.test": {netip.MustParseAddr("93.184.216.34")},
	}}
	var dials atomic.Int32
	var upstreamMu sync.Mutex
	var upstreams []net.Conn
	logBuf := &syncBuffer{}
	p := newUDSProxy(t, Config{
		BindAddr:             shortSocketPath(t),
		Resolver:             resolver,
		LogOutput:            logBuf,
		MaxConcurrentTunnels: 1,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			a, b := net.Pipe()
			upstreamMu.Lock()
			upstreams = append(upstreams, b)
			upstreamMu.Unlock()
			return a, nil
		},
	})
	t.Cleanup(func() {
		upstreamMu.Lock()
		defer upstreamMu.Unlock()
		for _, c := range upstreams {
			_ = c.Close()
		}
	})
	srv := httptest.NewServer(p)
	defer srv.Close()

	connect := func() (net.Conn, string) {
		conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, "CONNECT public.example.test:443 HTTP/1.1\r\nHost: public.example.test:443\r\n\r\n"); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		return conn, readStatusLine(t, bufio.NewReader(conn))
	}

	first, status := connect()
	if !strings.Contains(status, "200") {
		t.Fatalf("first CONNECT status %q, want 200", status)
	}
	dialsBefore := resolver.callCount()

	second, status := connect()
	_ = second.Close()
	if !strings.Contains(status, "503") {
		t.Fatalf("saturated CONNECT status %q, want 503", status)
	}
	if resolver.callCount() != dialsBefore || dials.Load() != 1 {
		t.Fatalf("saturated CONNECT must not resolve or dial (resolves=%d dials=%d)", resolver.callCount(), dials.Load())
	}
	if !strings.Contains(logBuf.String(), string(DenyReasonTunnelLimit)) {
		t.Fatalf("access log missing %q: %s", DenyReasonTunnelLimit, logBuf.String())
	}

	// Releasing the tunnel frees the slot.
	_ = first.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		third, status := connect()
		_ = third.Close()
		if strings.Contains(status, "200") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not released after tunnel closed; last status %q", status)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func blackholeAddrs(n int) []netip.Addr {
	out := make([]netip.Addr, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, netip.MustParseAddr(fmt.Sprintf("93.184.216.%d", i)))
	}
	return out
}

func TestDialCandidatesCappedWithinOverallBudget(t *testing.T) {
	resolver := &stubResolver{records: map[string][]netip.Addr{
		"blackhole.example.test": blackholeAddrs(20),
	}}
	var mu sync.Mutex
	var dialed []string
	const budget = 400 * time.Millisecond
	p := newUDSProxy(t, Config{
		BindAddr:    shortSocketPath(t),
		Resolver:    resolver,
		DialTimeout: budget,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			<-ctx.Done() // blackholed SYN
			return nil, ctx.Err()
		},
	})

	target, err := p.Filter().ResolveTarget(context.Background(), "blackhole.example.test", 443)
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	if len(target.ResolvedAddrs) != 20 {
		t.Fatalf("expected all 20 records validated, got %d", len(target.ResolvedAddrs))
	}

	start := time.Now()
	conn, _, err := p.dialValidatedTarget(context.Background(), target)
	elapsed := time.Since(start)
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected dial failure for blackholed records")
	}
	if elapsed > budget+300*time.Millisecond {
		t.Fatalf("dial took %v, exceeds overall budget %v", elapsed, budget)
	}
	mu.Lock()
	got := append([]string(nil), dialed...)
	mu.Unlock()
	if len(got) != MaxDialCandidates || MaxDialCandidates != 4 {
		t.Fatalf("dialed %d candidates (%v), want 4", len(got), got)
	}

	// End to end: CONNECT to the blackholed name returns 502 within budget.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://blackhole.example.test:443", nil)
	req.URL.Scheme, req.URL.Path = "", ""
	req.Host = "blackhole.example.test:443"
	req.URL.Host = "blackhole.example.test:443"
	start = time.Now()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("CONNECT to blackhole status = %d, want 502", rec.Code)
	}
	if time.Since(start) > budget+300*time.Millisecond {
		t.Fatalf("CONNECT stalled %v beyond budget", time.Since(start))
	}
}

func TestDialCandidateCapStillReachesFourthAddress(t *testing.T) {
	addrs := blackholeAddrs(6)
	var mu sync.Mutex
	var dialed []string
	p := newUDSProxy(t, Config{
		BindAddr:    shortSocketPath(t),
		DialTimeout: 2 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			if strings.HasPrefix(addr, "93.184.216.4:") {
				a, _ := net.Pipe()
				return a, nil
			}
			return nil, syscall.ECONNREFUSED
		},
	})
	conn, ip, err := p.dialValidatedTarget(context.Background(), &Target{Host: "multi.example.test", Port: 443, ResolvedAddrs: addrs})
	if err != nil {
		t.Fatalf("dialValidatedTarget: %v", err)
	}
	_ = conn.Close()
	if ip != "93.184.216.4" || len(dialed) != 4 {
		t.Fatalf("dialed ip=%q attempts=%v; want 4th address after 4 attempts", ip, dialed)
	}

	// Addresses beyond the cap are never attempted.
	dialed = nil
	p.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		return nil, syscall.ECONNREFUSED
	}
	if _, _, err := p.dialValidatedTarget(context.Background(), &Target{Host: "multi.example.test", Port: 443, ResolvedAddrs: addrs}); err == nil {
		t.Fatal("expected error when all capped candidates refuse")
	}
	if len(dialed) != MaxDialCandidates {
		t.Fatalf("attempted %d addresses, want %d", len(dialed), MaxDialCandidates)
	}

	// A non-public candidate fails closed before any dial.
	dialed = nil
	bad := []netip.Addr{netip.MustParseAddr("93.184.216.1"), netip.MustParseAddr("2001:5::1")}
	if _, _, err := p.dialValidatedTarget(context.Background(), &Target{Host: "x.example.test", Port: 443, ResolvedAddrs: bad}); !errors.Is(err, ErrDisallowedIP) {
		t.Fatalf("non-public candidate: want ErrDisallowedIP, got %v", err)
	}
	if len(dialed) != 0 {
		t.Fatalf("dialed %v despite non-public candidate", dialed)
	}
}

func TestNextAcceptBackoff(t *testing.T) {
	want := []time.Duration{5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000}
	var d time.Duration
	for i, w := range want {
		d = nextAcceptBackoff(d)
		if d != w*time.Millisecond {
			t.Fatalf("step %d: backoff = %v, want %v", i, d, w*time.Millisecond)
		}
	}
}

// flakyListener returns transient Accept errors before delegating.
type flakyListener struct {
	net.Listener
	failures atomic.Int32 // remaining transient failures; <0 means forever
	err      error        // injected error (defaults to EMFILE)
	closed   atomic.Bool
	mu       sync.Mutex
	times    []time.Time
}

func (f *flakyListener) Accept() (net.Conn, error) {
	f.mu.Lock()
	f.times = append(f.times, time.Now())
	f.mu.Unlock()
	if f.closed.Load() {
		return nil, net.ErrClosed
	}
	if n := f.failures.Load(); n != 0 {
		if n > 0 {
			f.failures.Add(-1)
		}
		if f.err != nil {
			return nil, f.err
		}
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	}
	return f.Listener.Accept()
}

func (f *flakyListener) Close() error {
	f.closed.Store(true)
	return f.Listener.Close()
}

func startUnixEcho(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(abTempDir(t), "echo.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return sock
}

func TestRelayBacksOffOnTransientAcceptErrors(t *testing.T) {
	echo := startUnixEcho(t)
	relay, err := NewLoopbackUDSRelay("127.0.0.1:0", echo)
	if err != nil {
		t.Fatalf("NewLoopbackUDSRelay: %v", err)
	}
	flaky := &flakyListener{Listener: relay.listener}
	flaky.failures.Store(4)
	relay.mu.Lock()
	relay.listener = flaky
	relay.mu.Unlock()

	serveErr := make(chan error, 1)
	go func() { serveErr <- relay.Serve(context.Background()) }()

	conn, err := net.DialTimeout("tcp", relay.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("relay echo after transient errors: %q %v", buf, err)
	}
	_ = conn.Close()

	select {
	case err := <-serveErr:
		t.Fatalf("Serve exited on transient Accept errors: %v", err)
	default:
	}

	flaky.mu.Lock()
	times := append([]time.Time(nil), flaky.times...)
	flaky.mu.Unlock()
	if len(times) < 5 {
		t.Fatalf("expected >= 5 Accept calls, got %d", len(times))
	}
	// 4 failures => sleeps of 5+10+20+40ms before the successful Accept.
	if gap := times[4].Sub(times[0]); gap < 70*time.Millisecond {
		t.Fatalf("Accept retries not backed off: first-to-fifth gap %v", gap)
	}

	if err := relay.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve returned %v after Close, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
}

func TestRelayBackoffInterruptedByContextCancel(t *testing.T) {
	echo := startUnixEcho(t)
	relay, err := NewLoopbackUDSRelay("127.0.0.1:0", echo)
	if err != nil {
		t.Fatalf("NewLoopbackUDSRelay: %v", err)
	}
	flaky := &flakyListener{Listener: relay.listener}
	flaky.failures.Store(-1) // fail forever, saturating at 1s backoff
	relay.mu.Lock()
	relay.listener = flaky
	relay.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- relay.Serve(ctx) }()
	time.Sleep(1200 * time.Millisecond) // reach the 1s backoff ceiling
	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve returned %v after cancel, want nil", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Serve did not stop promptly while backing off")
	}
}

func TestRelayReturnsPermanentAcceptErrors(t *testing.T) {
	echo := startUnixEcho(t)
	relay, err := NewLoopbackUDSRelay("127.0.0.1:0", echo)
	if err != nil {
		t.Fatalf("NewLoopbackUDSRelay: %v", err)
	}
	defer relay.Close()
	permanent := &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.EINVAL)}
	flaky := &flakyListener{Listener: relay.listener, err: permanent}
	flaky.failures.Store(-1)
	relay.mu.Lock()
	relay.listener = flaky
	relay.mu.Unlock()

	serveErr := make(chan error, 1)
	go func() { serveErr <- relay.Serve(context.Background()) }()
	select {
	case err := <-serveErr:
		if !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("Serve returned %v, want permanent EINVAL", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve kept retrying a permanent Accept error")
	}
}

func TestIsTransientAcceptError(t *testing.T) {
	wrap := func(errno syscall.Errno) error {
		return &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", errno)}
	}
	for _, errno := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ECONNABORTED, syscall.EAGAIN, syscall.EINTR, syscall.ENOBUFS, syscall.ENOMEM} {
		if !isTransientAcceptError(wrap(errno)) {
			t.Errorf("%v: want transient", errno)
		}
	}
	for _, err := range []error{nil, wrap(syscall.EINVAL), wrap(syscall.EBADF), errors.New("boom"), net.ErrClosed} {
		if isTransientAcceptError(err) {
			t.Errorf("%v: want permanent", err)
		}
	}
}

func TestStagedPublishNeverReplacesConcurrentlyCreatedPath(t *testing.T) {
	dir := abTempDir(t)
	sock := filepath.Join(dir, "egress.sock")
	p := newUDSProxy(t, Config{BindAddr: sock, SocketGroup: "bench-proxy"})
	p.lookupGroup = func(string) (int, error) { return os.Getgid(), nil }
	p.chownFn = func(path string, uid, gid int) error {
		// Simulate a competing creator winning the race after the stale check.
		if err := os.WriteFile(sock, []byte("intruder"), 0o600); err != nil {
			t.Errorf("plant competing file: %v", err)
		}
		return os.Lchown(path, uid, gid)
	}
	if _, err := p.Listen(); !errors.Is(err, ErrSocketInUse) {
		t.Fatalf("concurrent creation: want ErrSocketInUse, got %v", err)
	}
	data, err := os.ReadFile(sock)
	if err != nil || string(data) != "intruder" {
		t.Fatalf("competing file was replaced: %q %v", data, err)
	}
	if names := dirEntries(t, dir); len(names) != 1 {
		t.Fatalf("staging leftovers after failed publish: %v", names)
	}
}

func TestLinkatNoReplace(t *testing.T) {
	dir := abTempDir(t)
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b"), []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := linkatNoReplace(fd, "a", fd, "b"); !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("linkat over existing: want EEXIST, got %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "b")); string(data) != "b" {
		t.Fatalf("existing target replaced: %q", data)
	}
	if err := linkatNoReplace(fd, "a", fd, "c"); err != nil {
		t.Fatalf("linkat new name: %v", err)
	}
	if err := unlinkatFlags(fd, "c", 0); err != nil {
		t.Fatalf("unlinkat: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unlinkatFlags(fd, "d", atRemoveDir); err != nil {
		t.Fatalf("unlinkat AT_REMOVEDIR: %v", err)
	}
}
