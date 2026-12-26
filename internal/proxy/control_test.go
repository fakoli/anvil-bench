package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fakoli/anvil-bench/internal/crypto"
	"github.com/fakoli/anvil-bench/internal/db"
)

func shortControlDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "abctrl-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func openControlTestStore(t *testing.T, dbPath string, f *testFixture) *db.Store {
	t.Helper()
	store, err := db.Open(dbPath,
		db.WithMountDetector(func(string) (string, error) { return "ext4", nil }),
		db.WithClock(f.currentNow),
	)
	if err != nil {
		t.Fatalf("db.Open(%s): %v", dbPath, err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func seedPrincipalAndBench(t *testing.T, store *db.Store, sub, username, sandboxID string, port int) {
	t.Helper()
	ctx := context.Background()
	if _, err := store.EnsurePrincipal(ctx, sub, username); err != nil {
		t.Fatalf("EnsurePrincipal(%s): %v", username, err)
	}
	if err := store.CreateBench(ctx, db.Bench{
		SandboxID:      sandboxID,
		OwnerPrincipal: sub,
		Track:          "guest",
		WorkspaceName:  "ws-" + sandboxID,
		Port:           port,
		Phase:          "ready",
	}); err != nil {
		t.Fatalf("CreateBench(%s): %v", sandboxID, err)
	}
}

func writeRoutesJSON(t *testing.T, path string, routes []Route) {
	t.Helper()
	data, err := json.Marshal(RouteFile{
		Schema: RoutesSchemaVersion,
		Routes: routes,
	})
	if err != nil {
		t.Fatalf("marshal routes: %v", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatalf("write temp routes: %v", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatalf("rename routes: %v", err)
	}
}

func sendRawControl(t *testing.T, sockPath, raw string) ControlResponse {
	t.Helper()
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial control socket: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatalf("write raw control payload: %v", err)
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite()
	}

	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read raw control reply: %v", err)
	}
	var resp ControlResponse
	if err := json.Unmarshal(bytesTrimSpace(reply), &resp); err != nil {
		t.Fatalf("unmarshal control reply %q: %v", string(reply), err)
	}
	return resp
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func int64Ptr(v int64) *int64 {
	return &v
}

func TestControlSocketPermissionsLifecycleAndFallbackBind(t *testing.T) {
	f := newTestFixture(t, 128)
	p := f.newProxy(t, []Route{}, nil)

	dir := shortControlDir(t)
	sockPath := filepath.Join(dir, "control.sock")

	// 1. Start control server and verify exact 0600 permissions and socket type.
	srv, err := StartControlServer(ControlConfig{
		SocketPath: sockPath,
		Proxy:      p,
	})
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}
	if srv.SocketPath() != sockPath {
		t.Fatalf("SocketPath() = %q, want %q", srv.SocketPath(), sockPath)
	}

	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("Lstat control.sock: %v", err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("control.sock is not a Unix socket: mode=%v", fi.Mode())
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("control.sock perm = %04o, want 0600", fi.Mode().Perm())
	}

	// 2. Starting a second server on an active control.sock must fail closed.
	if _, err := StartControlServer(ControlConfig{
		SocketPath: sockPath,
		Proxy:      p,
	}); !errors.Is(err, ErrControlSocketPath) {
		t.Fatalf("duplicate active socket err = %v, want ErrControlSocketPath", err)
	}

	// 3. Status command succeeds over the socket.
	resp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{Action: "status"})
	if err != nil {
		t.Fatalf("SendControlCommand(status): %v", err)
	}
	if !resp.OK || resp.ActiveWebSockets == nil || *resp.ActiveWebSockets != 0 || resp.ActiveRevocations == nil || *resp.ActiveRevocations != 0 {
		t.Fatalf("unexpected status response: %+v", resp)
	}

	// 4. Graceful Close() removes socket cleanly and is idempotent.
	if err := srv.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close(): %v", err)
	}
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected control.sock removed on Close, got err=%v", err)
	}

	// 5. Stale Unix socket left behind on disk is safely replaced on restart.
	staleLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("create stale socket: %v", err)
	}
	staleLn.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = staleLn.Close()

	srv2, err := StartControlServer(ControlConfig{
		SocketPath: sockPath,
		Proxy:      p,
	})
	if err != nil {
		t.Fatalf("StartControlServer replacing stale socket: %v", err)
	}
	if err := srv2.Close(); err != nil {
		t.Fatalf("srv2.Close(): %v", err)
	}

	// 6. Long path near sun_path limit exercises the serialized umask(0077) fallback path
	//    and still produces exact 0600 permissions.
	subDir := filepath.Join(dir, strings.Repeat("a", 40))
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	padLen := 96 - len(subDir) - 1
	if padLen < 12 {
		padLen = 12
	}
	longSock := filepath.Join(subDir, strings.Repeat("b", padLen-5)+".sock")
	if len(longSock) > maxUnixSocketPathLen {
		longSock = longSock[:maxUnixSocketPathLen]
	}
	srvLong, err := StartControlServer(ControlConfig{
		SocketPath: longSock,
		Proxy:      p,
	})
	if err != nil {
		t.Fatalf("StartControlServer(long path %d bytes): %v", len(longSock), err)
	}
	defer func() { _ = srvLong.Close() }()
	longFI, err := os.Lstat(longSock)
	if err != nil {
		t.Fatalf("Lstat long socket: %v", err)
	}
	if longFI.Mode().Perm() != 0o600 {
		t.Fatalf("long socket perm = %04o, want 0600", longFI.Mode().Perm())
	}
}

func TestControlSocketRejectsSymlinksAndUnsafePaths(t *testing.T) {
	f := newTestFixture(t, 128)
	p := f.newProxy(t, []Route{}, nil)

	dir := shortControlDir(t)
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("Mkdir real: %v", err)
	}

	// 1. Symlinked parent directory -> ErrSymlinkPath.
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("Symlink parent: %v", err)
	}
	if _, err := StartControlServer(ControlConfig{
		SocketPath: filepath.Join(linkDir, "control.sock"),
		Proxy:      p,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlinked parent err = %v, want ErrSymlinkPath", err)
	}

	// 2. Symlinked ancestor directory -> ErrSymlinkPath.
	nestedReal := filepath.Join(realDir, "nested")
	if err := os.Mkdir(nestedReal, 0o700); err != nil {
		t.Fatalf("Mkdir nested: %v", err)
	}
	if _, err := StartControlServer(ControlConfig{
		SocketPath: filepath.Join(linkDir, "nested", "control.sock"),
		Proxy:      p,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlinked ancestor err = %v, want ErrSymlinkPath", err)
	}

	// 3. Symlinked leaf pointing to an existing regular file -> ErrSymlinkPath, victim untouched.
	victimPath := filepath.Join(realDir, "victim.txt")
	if err := os.WriteFile(victimPath, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("WriteFile victim: %v", err)
	}
	leafLink := filepath.Join(realDir, "control.sock")
	if err := os.Symlink(victimPath, leafLink); err != nil {
		t.Fatalf("Symlink leaf: %v", err)
	}
	if _, err := StartControlServer(ControlConfig{
		SocketPath: leafLink,
		Proxy:      p,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("symlinked leaf err = %v, want ErrSymlinkPath", err)
	}
	victimData, err := os.ReadFile(victimPath)
	if err != nil || string(victimData) != "keep-me" {
		t.Fatalf("victim file altered: data=%q err=%v", string(victimData), err)
	}

	// 4. Dangling symlink at leaf -> ErrSymlinkPath.
	danglingLink := filepath.Join(realDir, "dangling.sock")
	if err := os.Symlink(filepath.Join(realDir, "nonexistent"), danglingLink); err != nil {
		t.Fatalf("Symlink dangling: %v", err)
	}
	if _, err := StartControlServer(ControlConfig{
		SocketPath: danglingLink,
		Proxy:      p,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("dangling symlink leaf err = %v, want ErrSymlinkPath", err)
	}

	// 5. Existing regular file at socket path -> ErrControlSocketPath, file untouched.
	if _, err := StartControlServer(ControlConfig{
		SocketPath: victimPath,
		Proxy:      p,
	}); !errors.Is(err, ErrControlSocketPath) {
		t.Fatalf("regular file socket path err = %v, want ErrControlSocketPath", err)
	}
	victimData, err = os.ReadFile(victimPath)
	if err != nil || string(victimData) != "keep-me" {
		t.Fatalf("regular file unexpectedly modified: data=%q err=%v", string(victimData), err)
	}

	// 6. Traversal, empty, trailing slash, NUL, nil Proxy, and overlong path -> rejected.
	for _, bad := range []string{
		"",
		realDir + "/",
		realDir + "/../real/control.sock",
		realDir + "/bad\x00.sock",
		filepath.Join(realDir, strings.Repeat("x", 120)+".sock"),
	} {
		if _, err := StartControlServer(ControlConfig{
			SocketPath: bad,
			Proxy:      p,
		}); !errors.Is(err, ErrControlSocketPath) {
			t.Fatalf("unsafe path %q err = %v, want ErrControlSocketPath", bad, err)
		}
	}
	if _, err := StartControlServer(ControlConfig{
		SocketPath: filepath.Join(realDir, "ok.sock"),
		Proxy:      nil,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil Proxy err = %v, want ErrInvalidConfig", err)
	}
}

func TestControlRevokeClosesOnlyMatchingLiveWebSocketsAndPersists(t *testing.T) {
	f := newTestFixture(t, 256)
	aliceWSUp, _ := startMockWSUpstream(t, "alice", f)
	bobWSUp, _ := startMockWSUpstream(t, "bob", f)
	charlieWSUp, _ := startMockWSUpstream(t, "charlie", f)

	dbPath := filepath.Join(t.TempDir(), "control.db")
	store := openControlTestStore(t, dbPath, f)
	seedPrincipalAndBench(t, store, aliceSub, "alice", "alice", 19101)
	seedPrincipalAndBench(t, store, bobSub, "bob", "bob", 19102)
	seedPrincipalAndBench(t, store, charlieSub, "charlie", "charlie", 19103)

	routes := []Route{
		{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       aliceWSUp.URL,
			Collaborators:  []string{bobSub},
		},
		{
			SandboxID:      "bob",
			OwnerPrincipal: bobSub,
			OwnerUsername:  "bob",
			Upstream:       bobWSUp.URL,
		},
		{
			SandboxID:      "charlie",
			OwnerPrincipal: charlieSub,
			OwnerUsername:  "charlie",
			Upstream:       charlieWSUp.URL,
		},
	}

	p := f.newProxy(t, routes, func(cfg *Config) {
		cfg.Store = store
	})
	proxySrv := httptest.NewServer(p)
	t.Cleanup(proxySrv.Close)
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	sockPath := filepath.Join(shortControlDir(t), "control.sock")
	ctrl, err := StartControlServer(ControlConfig{
		SocketPath: sockPath,
		Proxy:      p,
		Store:      store,
	})
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	// Open 4 live WebSockets:
	// 1. Alice on alice
	// 2. Bob collaborating on alice (via __Host-roam-target)
	// 3. Bob on bob
	// 4. Charlie on charlie
	bobOnAliceHRT, err := f.hrtCodec.Sign(crypto.HRT1Claims{
		Sub:             bobSub,
		Epoch:           testEpoch,
		PG:              1,
		TargetSandboxID: "alice",
		Exp:             f.currentNow().Unix() + 600,
	})
	if err != nil {
		t.Fatalf("sign hrt1: %v", err)
	}

	aliceConn, aliceBR, aliceResp := dialProxyWebSocket(t, proxyAddr, "/chord", f.signACAI(t, aliceSub, "member", http.MethodGet, "/chord"), "")
	defer func() { _ = aliceConn.Close() }()
	if aliceResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("alice WS = %d, want 101", aliceResp.StatusCode)
	}

	bobOnAliceConn, bobOnAliceBR, bobOnAliceResp := dialProxyWebSocket(
		t, proxyAddr, "/chord/collab",
		f.signACAI(t, bobSub, "member", http.MethodGet, "/chord/collab"),
		fmt.Sprintf("%s=%s", crypto.HRT1CookieName, bobOnAliceHRT),
	)
	defer func() { _ = bobOnAliceConn.Close() }()
	if bobOnAliceResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("bob-on-alice WS = %d, want 101", bobOnAliceResp.StatusCode)
	}

	bobOwnConn, bobOwnBR, bobOwnResp := dialProxyWebSocket(t, proxyAddr, "/chord", f.signACAI(t, bobSub, "member", http.MethodGet, "/chord"), "")
	defer func() { _ = bobOwnConn.Close() }()
	if bobOwnResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("bob-own WS = %d, want 101", bobOwnResp.StatusCode)
	}

	charlieConn, charlieBR, charlieResp := dialProxyWebSocket(t, proxyAddr, "/chord", f.signACAI(t, charlieSub, "member", http.MethodGet, "/chord"), "")
	defer func() { _ = charlieConn.Close() }()
	if charlieResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("charlie WS = %d, want 101", charlieResp.StatusCode)
	}

	// Verify status reports 4 active WebSockets and 0 revocations.
	st, err := SendControlCommand(context.Background(), sockPath, ControlRequest{Action: "status"})
	if err != nil || !st.OK || *st.ActiveWebSockets != 4 || *st.ActiveRevocations != 0 {
		t.Fatalf("status before revoke = %+v, err=%v", st, err)
	}

	// 1. Targeted revoke by (sub=bob, sandbox_id=alice):
	//    MUST close ONLY bob-on-alice; alice, bob-own, and charlie MUST stay open!
	revResp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{
		Action:     "revoke",
		Sub:        bobSub,
		SandboxID:  "alice",
		TTLSeconds: int64Ptr(300),
		Reason:     "removed collaborator from alice",
	})
	if err != nil {
		t.Fatalf("revoke (bob, alice): %v", err)
	}
	if !revResp.OK || revResp.ClosedConnections == nil || *revResp.ClosedConnections != 1 {
		t.Fatalf("unexpected revoke (bob, alice) response: %+v", revResp)
	}

	_ = bobOnAliceConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := bobOnAliceBR.ReadString('\n'); err == nil {
		t.Fatal("expected bob-on-alice WS to close immediately")
	}

	// Confirm alice, bob-own, and charlie remain open and echo cleanly.
	assertWSEcho(t, aliceConn, aliceBR, "alice", "ping1")
	assertWSEcho(t, bobOwnConn, bobOwnBR, "bob", "ping1")
	assertWSEcho(t, charlieConn, charlieBR, "charlie", "ping1")

	// 2. Targeted revoke by nested filter {"sub": aliceSub}:
	//    MUST close ONLY Alice's WS; bob-own and charlie MUST stay open!
	revAlice, err := SendControlCommand(context.Background(), sockPath, ControlRequest{
		Action:     "revoke",
		Filter:     &ControlFilter{Sub: aliceSub},
		TTLSeconds: int64Ptr(300),
		Reason:     "alice grant removed",
	})
	if err != nil {
		t.Fatalf("revoke alice sub: %v", err)
	}
	if !revAlice.OK || revAlice.ClosedConnections == nil || *revAlice.ClosedConnections != 1 {
		t.Fatalf("unexpected revoke alice response: %+v", revAlice)
	}

	_ = aliceConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := aliceBR.ReadString('\n'); err == nil {
		t.Fatal("expected alice WS to close immediately")
	}
	assertWSEcho(t, bobOwnConn, bobOwnBR, "bob", "ping2")
	assertWSEcho(t, charlieConn, charlieBR, "charlie", "ping2")

	// 3. Targeted revoke by nested filter {"sandbox_id": "bob"} with explicit expires_at:
	//    MUST close ONLY Bob's WS; Charlie MUST stay open!
	expAt := f.currentNow().Add(4 * time.Minute).UTC().Format(time.RFC3339)
	revBobSandbox, err := SendControlCommand(context.Background(), sockPath, ControlRequest{
		Action:    "revoke",
		Filter:    &ControlFilter{SandboxID: "bob"},
		ExpiresAt: expAt,
		Reason:    "bob sandbox suspended",
	})
	if err != nil {
		t.Fatalf("revoke bob sandbox: %v", err)
	}
	if !revBobSandbox.OK || revBobSandbox.ClosedConnections == nil || *revBobSandbox.ClosedConnections != 1 {
		t.Fatalf("unexpected revoke bob sandbox response: %+v", revBobSandbox)
	}

	_ = bobOwnConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := bobOwnBR.ReadString('\n'); err == nil {
		t.Fatal("expected bob WS to close immediately")
	}
	assertWSEcho(t, charlieConn, charlieBR, "charlie", "still-alive")

	// Verify all three revocations were persisted into SQLite before acking ok: true.
	persisted, err := store.ListActiveRevocations(context.Background(), f.currentNow())
	if err != nil {
		t.Fatalf("ListActiveRevocations: %v", err)
	}
	if len(persisted) != 3 {
		t.Fatalf("persisted revocations = %d, want 3: %+v", len(persisted), persisted)
	}
}

func TestControlRevocationSurvivesProxyRestartUntilTTLExpiry(t *testing.T) {
	f := newTestFixture(t, 256)
	aliceUp, _ := startCaptureUpstream(t, "alice")
	bobWSUp, _ := startMockWSUpstream(t, "bob", f)
	charlieUp, _ := startCaptureUpstream(t, "charlie")

	dbPath := filepath.Join(t.TempDir(), "restart.db")
	store1 := openControlTestStore(t, dbPath, f)
	seedPrincipalAndBench(t, store1, aliceSub, "alice", "alice", 19201)
	seedPrincipalAndBench(t, store1, bobSub, "bob", "bob", 19202)
	seedPrincipalAndBench(t, store1, charlieSub, "charlie", "charlie", 19203)

	routes := []Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceUp.URL},
		{SandboxID: "bob", OwnerPrincipal: bobSub, OwnerUsername: "bob", Upstream: bobWSUp.URL, Collaborators: []string{charlieSub}},
		{SandboxID: "charlie", OwnerPrincipal: charlieSub, OwnerUsername: "charlie", Upstream: charlieUp.URL},
	}

	// Instance 1: issue sub revocation for Alice (300s) and sandbox_id revocation for Bob (180s).
	p1 := f.newProxy(t, routes, func(cfg *Config) { cfg.Store = store1 })
	sockPath := filepath.Join(shortControlDir(t), "control.sock")
	ctrl1, err := StartControlServer(ControlConfig{
		SocketPath: sockPath,
		Proxy:      p1,
		Store:      store1,
	})
	if err != nil {
		t.Fatalf("StartControlServer #1: %v", err)
	}

	r1, err := SendControlCommand(context.Background(), sockPath, ControlRequest{
		Action:     "revoke",
		Sub:        aliceSub,
		TTLSeconds: int64Ptr(300),
		Reason:     "alice revoked before restart",
	})
	if err != nil || !r1.OK {
		t.Fatalf("revoke alice: resp=%+v err=%v", r1, err)
	}

	r2, err := SendControlCommand(context.Background(), sockPath, ControlRequest{
		Action:     "revoke",
		Filter:     &ControlFilter{SandboxID: "bob"},
		TTLSeconds: int64Ptr(180),
		Reason:     "bob sandbox revoked before restart",
	})
	if err != nil || !r2.OK {
		t.Fatalf("revoke bob sandbox: resp=%+v err=%v", r2, err)
	}

	// Simulate full process restart: shut down control server and reopen SQLite fresh from disk.
	if err := ctrl1.Close(); err != nil {
		t.Fatalf("ctrl1.Close(): %v", err)
	}
	if err := store1.Close(); err != nil {
		t.Fatalf("store1.Close(): %v", err)
	}

	store2 := openControlTestStore(t, dbPath, f)
	p2 := f.newProxy(t, routes, func(cfg *Config) { cfg.Store = store2 })
	proxy2Srv := httptest.NewServer(p2)
	t.Cleanup(proxy2Srv.Close)
	proxy2Addr := strings.TrimPrefix(proxy2Srv.URL, "http://")

	// Before TTL expiry: Alice (sub) and Bob (sandbox_id) MUST stay blocked on both HTTP and WS reconnects;
	// Charlie (collaborator on bob) is blocked on bob's WS while still allowed on Charlie's own bench!
	assertHTTPStatus(t, p2, f, aliceSub, http.StatusForbidden)
	assertHTTPStatus(t, p2, f, bobSub, http.StatusForbidden)
	assertHTTPStatus(t, p2, f, charlieSub, http.StatusOK)

	bobWSConn, _, bobWSResp := dialProxyWebSocket(t, proxy2Addr, "/chord", f.signACAI(t, bobSub, "member", http.MethodGet, "/chord"), "")
	_ = bobWSConn.Close()
	if bobWSResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob WS reconnect after restart = %d, want 403", bobWSResp.StatusCode)
	}

	charlieOnBobHRT, err := f.hrtCodec.Sign(crypto.HRT1Claims{
		Sub:             charlieSub,
		Epoch:           testEpoch,
		PG:              1,
		TargetSandboxID: "bob",
		Exp:             f.currentNow().Unix() + 600,
	})
	if err != nil {
		t.Fatalf("sign charlie-on-bob hrt1: %v", err)
	}
	charlieOnBobConn, _, charlieOnBobResp := dialProxyWebSocket(
		t, proxy2Addr, "/chord",
		f.signACAI(t, charlieSub, "member", http.MethodGet, "/chord"),
		fmt.Sprintf("%s=%s", crypto.HRT1CookieName, charlieOnBobHRT),
	)
	_ = charlieOnBobConn.Close()
	if charlieOnBobResp.StatusCode != http.StatusForbidden {
		t.Fatalf("charlie-on-bob WS reconnect after restart = %d, want 403", charlieOnBobResp.StatusCode)
	}

	// Advance past Bob's 180s TTL (200s elapsed): Bob WS reconnect recovers while Alice (300s) remains blocked!
	f.advance(200 * time.Second)
	bobAfterConn, bobAfterBR, bobAfterResp := dialProxyWebSocket(t, proxy2Addr, "/chord", f.signACAI(t, bobSub, "member", http.MethodGet, "/chord"), "")
	defer func() { _ = bobAfterConn.Close() }()
	if bobAfterResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("bob WS reconnect after TTL expiry = %d, want 101", bobAfterResp.StatusCode)
	}
	assertWSEcho(t, bobAfterConn, bobAfterBR, "bob", "recovered")
	assertHTTPStatus(t, p2, f, aliceSub, http.StatusForbidden)

	// Advance past Alice's 300s TTL (350s total elapsed): Alice recovers cleanly.
	f.advance(150 * time.Second)
	assertHTTPStatus(t, p2, f, aliceSub, http.StatusOK)
}

func TestControlRevokeFailsClosedOnStoreError(t *testing.T) {
	f := newTestFixture(t, 128)
	aliceWSUp, _ := startMockWSUpstream(t, "alice", f)

	routes := []Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceWSUp.URL},
	}

	// 1. Nil store -> revoke fails closed (never acks ok: true).
	pNoStore := f.newProxy(t, routes, nil)
	sockNoStore := filepath.Join(shortControlDir(t), "nostore.sock")
	ctrlNoStore, err := StartControlServer(ControlConfig{
		SocketPath: sockNoStore,
		Proxy:      pNoStore,
	})
	if err != nil {
		t.Fatalf("StartControlServer(no store): %v", err)
	}
	t.Cleanup(func() { _ = ctrlNoStore.Close() })

	resp, err := SendControlCommand(context.Background(), sockNoStore, ControlRequest{
		Action:     "revoke",
		Sub:        aliceSub,
		TTLSeconds: int64Ptr(300),
	})
	if err != nil {
		t.Fatalf("SendControlCommand: %v", err)
	}
	if resp.OK || resp.Error != "store_unavailable" {
		t.Fatalf("expected store_unavailable fail-closed response, got %+v", resp)
	}

	// 2. Closed SQLite store -> revoke fails closed without claiming success.
	dbPath := filepath.Join(t.TempDir(), "broken.db")
	store := openControlTestStore(t, dbPath, f)
	seedPrincipalAndBench(t, store, aliceSub, "alice", "alice", 19301)

	pBroken := f.newProxy(t, routes, func(cfg *Config) { cfg.Store = store })
	sockBroken := filepath.Join(shortControlDir(t), "broken.sock")
	ctrlBroken, err := StartControlServer(ControlConfig{
		SocketPath: sockBroken,
		Proxy:      pBroken,
		Store:      store,
	})
	if err != nil {
		t.Fatalf("StartControlServer(broken): %v", err)
	}
	t.Cleanup(func() { _ = ctrlBroken.Close() })

	// Unknown principal triggers FK failure -> persistence_failed.
	fkResp, err := SendControlCommand(context.Background(), sockBroken, ControlRequest{
		Action:     "revoke",
		Sub:        charlieSub,
		TTLSeconds: int64Ptr(300),
	})
	if err != nil {
		t.Fatalf("SendControlCommand(fk): %v", err)
	}
	if fkResp.OK || fkResp.Error != "persistence_failed" {
		t.Fatalf("expected persistence_failed on unknown principal FK, got %+v", fkResp)
	}

	// Unknown sandbox_id on sandbox-only revoke -> persistence_failed.
	sbResp, err := SendControlCommand(context.Background(), sockBroken, ControlRequest{
		Action:    "revoke",
		SandboxID: "nonexistent",
	})
	if err != nil {
		t.Fatalf("SendControlCommand(unknown sandbox): %v", err)
	}
	if sbResp.OK || sbResp.Error != "persistence_failed" {
		t.Fatalf("expected persistence_failed on unknown sandbox_id, got %+v", sbResp)
	}

	// Close DB completely -> persistence_failed.
	_ = store.Close()
	closedResp, err := SendControlCommand(context.Background(), sockBroken, ControlRequest{
		Action:     "revoke",
		Sub:        aliceSub,
		TTLSeconds: int64Ptr(300),
	})
	if err != nil {
		t.Fatalf("SendControlCommand(closed db): %v", err)
	}
	if closedResp.OK || closedResp.Error != "persistence_failed" {
		t.Fatalf("expected persistence_failed on closed store, got %+v", closedResp)
	}
	if pBroken.IsRevoked(context.Background(), aliceSub, "alice") {
		t.Fatal("failed store write must not mutate in-memory revocations")
	}
}

func TestControlReloadRoutesAndRevocationsFailClosedWithoutDroppingRevocations(t *testing.T) {
	f := newTestFixture(t, 256)
	aliceWSUp, _ := startMockWSUpstream(t, "alice", f)
	bobUp, _ := startCaptureUpstream(t, "bob")

	routesPath := filepath.Join(t.TempDir(), "routes.json")
	writeRoutesJSON(t, routesPath, []Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceWSUp.URL},
	})

	dbPath := filepath.Join(t.TempDir(), "reload.db")
	store := openControlTestStore(t, dbPath, f)
	seedPrincipalAndBench(t, store, aliceSub, "alice", "alice", 19401)
	seedPrincipalAndBench(t, store, bobSub, "bob", "bob", 19402)

	p := f.newProxy(t, nil, func(cfg *Config) {
		cfg.RoutesPath = routesPath
		cfg.Store = store
	})
	proxySrv := httptest.NewServer(p)
	t.Cleanup(proxySrv.Close)
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	sockPath := filepath.Join(shortControlDir(t), "control.sock")
	ctrl, err := StartControlServer(ControlConfig{
		SocketPath: sockPath,
		Proxy:      p,
		Store:      store,
	})
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	// Initially Alice can open a WS, Bob gets 404 (not yet in routes.json).
	aliceConn, aliceBR, aliceResp := dialProxyWebSocket(t, proxyAddr, "/chord", f.signACAI(t, aliceSub, "member", http.MethodGet, "/chord"), "")
	defer func() { _ = aliceConn.Close() }()
	if aliceResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("alice initial WS = %d, want 101", aliceResp.StatusCode)
	}
	assertHTTPStatus(t, p, f, bobSub, http.StatusNotFound)

	// Out-of-band update: add Bob to routes.json AND persist a revocation for Alice in SQLite.
	writeRoutesJSON(t, routesPath, []Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceWSUp.URL},
		{SandboxID: "bob", OwnerPrincipal: bobSub, OwnerUsername: "bob", Upstream: bobUp.URL},
	})
	if err := store.AddRevocation(context.Background(), db.Revocation{
		ID:        "rev-out-of-band-alice",
		Sub:       aliceSub,
		ExpiresAt: f.currentNow().Add(5 * time.Minute),
		Reason:    "external api revoke",
	}); err != nil {
		t.Fatalf("AddRevocation out-of-band: %v", err)
	}

	// Send reload over control.sock -> Bob route activates AND Alice's WS closes + blocks!
	reloadResp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{Action: "reload"})
	if err != nil {
		t.Fatalf("SendControlCommand(reload): %v", err)
	}
	if !reloadResp.OK || *reloadResp.RoutesCount != 2 || *reloadResp.ActiveRevocations != 1 || *reloadResp.ClosedConnections != 1 {
		t.Fatalf("unexpected reload response: %+v", reloadResp)
	}

	_ = aliceConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := aliceBR.ReadString('\n'); err == nil {
		t.Fatal("expected Alice's live WS to close after reload picked up persisted revocation")
	}
	assertHTTPStatus(t, p, f, aliceSub, http.StatusForbidden)
	assertHTTPStatus(t, p, f, bobSub, http.StatusOK)

	// Corrupt routes.json -> reload fails closed on routes WITHOUT dropping Alice's revocation.
	if err := os.WriteFile(routesPath, []byte(`{corrupt`), 0o600); err != nil {
		t.Fatalf("corrupt routes.json: %v", err)
	}
	corruptResp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{Action: "reload"})
	if err != nil {
		t.Fatalf("SendControlCommand(corrupt reload): %v", err)
	}
	if corruptResp.OK || corruptResp.Error != "reload_failed" {
		t.Fatalf("expected reload_failed for corrupt routes.json, got %+v", corruptResp)
	}
	if !p.IsRevoked(context.Background(), aliceSub, "alice") {
		t.Fatal("corrupt routes.json reload must not drop active revocations")
	}
	assertHTTPStatus(t, p, f, bobSub, http.StatusForbidden)

	// Restore valid routes.json, then close SQLite to simulate DB failure during reload:
	// reload MUST fail closed AND preserve Alice's existing in-memory revocation!
	writeRoutesJSON(t, routesPath, []Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceWSUp.URL},
		{SandboxID: "bob", OwnerPrincipal: bobSub, OwnerUsername: "bob", Upstream: bobUp.URL},
	})
	_ = store.Close()

	dbFailResp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{Action: "reload"})
	if err != nil {
		t.Fatalf("SendControlCommand(db fail reload): %v", err)
	}
	if dbFailResp.OK || dbFailResp.Error != "reload_failed" {
		t.Fatalf("expected reload_failed on closed store, got %+v", dbFailResp)
	}
	if !p.IsRevoked(context.Background(), aliceSub, "alice") {
		t.Fatal("failed SQLite reload dropped existing in-memory revocation")
	}
	assertHTTPStatus(t, p, f, aliceSub, http.StatusForbidden)
}

func TestInstallSIGHUPHandlerTriggersReloadAndStopsCleanly(t *testing.T) {
	f := newTestFixture(t, 128)
	aliceUp, _ := startCaptureUpstream(t, "alice")
	bobUp, _ := startCaptureUpstream(t, "bob")

	routesPath := filepath.Join(t.TempDir(), "routes.json")
	writeRoutesJSON(t, routesPath, []Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceUp.URL},
	})

	dbPath := filepath.Join(t.TempDir(), "sighup.db")
	store := openControlTestStore(t, dbPath, f)
	seedPrincipalAndBench(t, store, aliceSub, "alice", "alice", 19501)
	seedPrincipalAndBench(t, store, bobSub, "bob", "bob", 19502)

	p := f.newProxy(t, nil, func(cfg *Config) {
		cfg.RoutesPath = routesPath
		cfg.Store = store
	})

	type reloadEvent struct {
		res ReloadResult
		err error
	}
	evCh := make(chan reloadEvent, 4)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stop := InstallSIGHUPHandler(ctx, p, store, func(res ReloadResult, err error) {
		evCh <- reloadEvent{res: res, err: err}
	})
	defer stop()

	// Before SIGHUP: Alice OK, Bob 404.
	assertHTTPStatus(t, p, f, aliceSub, http.StatusOK)
	assertHTTPStatus(t, p, f, bobSub, http.StatusNotFound)

	// Update routes.json (add Bob) and persist revocation for Alice in SQLite.
	writeRoutesJSON(t, routesPath, []Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceUp.URL},
		{SandboxID: "bob", OwnerPrincipal: bobSub, OwnerUsername: "bob", Upstream: bobUp.URL},
	})
	if err := store.AddRevocation(context.Background(), db.Revocation{
		ID:        "rev-sighup-alice",
		Sub:       aliceSub,
		ExpiresAt: f.currentNow().Add(5 * time.Minute),
		Reason:    "sighup test revocation",
	}); err != nil {
		t.Fatalf("AddRevocation: %v", err)
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP: %v", err)
	}

	select {
	case ev := <-evCh:
		if ev.err != nil {
			t.Fatalf("SIGHUP reload returned error: %v", ev.err)
		}
		if ev.res.RoutesCount != 2 || ev.res.ActiveRevocations != 1 {
			t.Fatalf("unexpected SIGHUP ReloadResult: %+v", ev.res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SIGHUP reload callback")
	}

	assertHTTPStatus(t, p, f, bobSub, http.StatusOK)
	assertHTTPStatus(t, p, f, aliceSub, http.StatusForbidden)

	// Verify stop() is idempotent and unregisters cleanly without hanging.
	stop()
	stop()

	// Also verify context cancellation terminates a freshly installed handler cleanly.
	ctx2, cancel2 := context.WithCancel(context.Background())
	stop2 := InstallSIGHUPHandler(ctx2, p, store, nil)
	cancel2()
	stop2()
}

func TestControlSocketMalformedOversizedUnknownAndNDJSON(t *testing.T) {
	f := newTestFixture(t, 128)
	aliceUp, _ := startCaptureUpstream(t, "alice")

	dbPath := filepath.Join(t.TempDir(), "proto.db")
	store := openControlTestStore(t, dbPath, f)
	seedPrincipalAndBench(t, store, aliceSub, "alice", "alice", 19601)

	routesPath := filepath.Join(t.TempDir(), "routes.json")
	writeRoutesJSON(t, routesPath, []Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceUp.URL},
	})

	p := f.newProxy(t, nil, func(cfg *Config) {
		cfg.RoutesPath = routesPath
		cfg.Store = store
	})

	sockPath := filepath.Join(shortControlDir(t), "control.sock")
	ctrl, err := StartControlServer(ControlConfig{
		SocketPath:      sockPath,
		Proxy:           p,
		Store:           store,
		MaxRequestBytes: 512,
		ReadTimeout:     300 * time.Millisecond,
		WriteTimeout:    500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	cases := []struct {
		name      string
		raw       string
		wantError string
	}{
		{name: "malformed json", raw: "{bad json\n", wantError: "invalid_request"},
		{name: "unknown field", raw: `{"action":"status","extra":true}` + "\n", wantError: "invalid_request"},
		{name: "trailing json", raw: `{"action":"status"}{"action":"status"}` + "\n", wantError: "invalid_request"},
		{name: "empty line", raw: "   \n", wantError: "invalid_request"},
		{name: "missing action", raw: "{}\n", wantError: "invalid_request"},
		{name: "unknown action", raw: `{"action":"reboot"}` + "\n", wantError: "unknown_action"},
		{name: "revoke missing target", raw: `{"action":"revoke","ttl_seconds":60}` + "\n", wantError: "invalid_request"},
		{name: "revoke invalid sub", raw: `{"action":"revoke","sub":"not-a-principal"}` + "\n", wantError: "invalid_request"},
		{name: "revoke invalid sandbox", raw: `{"action":"revoke","sandbox_id":"../escape"}` + "\n", wantError: "invalid_request"},
		{name: "revoke conflicting sub", raw: fmt.Sprintf(`{"action":"revoke","sub":%q,"filter":{"sub":%q}}`, aliceSub, bobSub) + "\n", wantError: "invalid_request"},
		{name: "revoke zero ttl", raw: fmt.Sprintf(`{"action":"revoke","sub":%q,"ttl_seconds":0}`, aliceSub) + "\n", wantError: "invalid_request"},
		{name: "revoke negative ttl", raw: fmt.Sprintf(`{"action":"revoke","sub":%q,"ttl_seconds":-5}`, aliceSub) + "\n", wantError: "invalid_request"},
		{name: "revoke both ttl and expires_at", raw: fmt.Sprintf(`{"action":"revoke","sub":%q,"ttl_seconds":60,"expires_at":"2026-12-26T07:00:00Z"}`, aliceSub) + "\n", wantError: "invalid_request"},
		{name: "revoke past expires_at", raw: fmt.Sprintf(`{"action":"revoke","sub":%q,"expires_at":"2026-12-26T05:00:00Z"}`, aliceSub) + "\n", wantError: "invalid_request"},
		{name: "revoke bad expires_at", raw: fmt.Sprintf(`{"action":"revoke","sub":%q,"expires_at":"not-a-time"}`, aliceSub) + "\n", wantError: "invalid_request"},
		{name: "revoke control char reason", raw: fmt.Sprintf(`{"action":"revoke","sub":%q,"reason":"bad\u0007reason"}`, aliceSub) + "\n", wantError: "invalid_request"},
		{name: "reload with unexpected param", raw: fmt.Sprintf(`{"action":"reload","sub":%q}`, aliceSub) + "\n", wantError: "invalid_request"},
		{name: "status with unexpected param", raw: `{"action":"status","reason":"nope"}` + "\n", wantError: "invalid_request"},
		{name: "oversized request with newline", raw: `{"action":"revoke","reason":"` + strings.Repeat("x", 600) + `"}` + "\n", wantError: "request_too_large"},
		{name: "oversized request without newline", raw: strings.Repeat("a", 700), wantError: "request_too_large"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := sendRawControl(t, sockPath, tc.raw)
			if resp.OK {
				t.Fatalf("expected failure for %s, got ok=true: %+v", tc.name, resp)
			}
			if resp.Error != tc.wantError {
				t.Fatalf("error = %q, want %q (resp=%+v)", resp.Error, tc.wantError, resp)
			}
		})
	}

	// Single JSON object without trailing newline (EOF-delimited) works cleanly.
	eofResp := sendRawControl(t, sockPath, `{"action":"status"}`)
	if !eofResp.OK || eofResp.Action != "status" {
		t.Fatalf("EOF-delimited status failed: %+v", eofResp)
	}

	// NDJSON pipeline: two valid commands over one persistent connection.
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial ndjson: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "{\"action\":\"status\"}\n{\"action\":\"reload\"}\n"); err != nil {
		t.Fatalf("write ndjson: %v", err)
	}
	br := bufio.NewReader(conn)
	for i, wantAction := range []string{"status", "reload"} {
		line, err := br.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read ndjson reply %d: %v", i, err)
		}
		var r ControlResponse
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("unmarshal ndjson reply %d: %v", i, err)
		}
		if !r.OK || r.Action != wantAction {
			t.Fatalf("ndjson reply %d = %+v, want ok action=%q", i, r, wantAction)
		}
	}

	// Stalled silent client is closed promptly by ReadTimeout.
	stalled, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial stalled: %v", err)
	}
	defer func() { _ = stalled.Close() }()
	_ = stalled.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, err := stalled.Read(buf); err == nil {
		t.Fatal("expected stalled control client to be closed by server ReadTimeout")
	}
}

func TestControlSocketRaceConcurrency(t *testing.T) {
	f := newTestFixture(t, 4096)
	aliceWSUp, _ := startMockWSUpstream(t, "alice", f)
	bobUp, _ := startCaptureUpstream(t, "bob")

	routesPath := filepath.Join(t.TempDir(), "routes.json")
	writeRoutesJSON(t, routesPath, []Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceWSUp.URL},
		{SandboxID: "bob", OwnerPrincipal: bobSub, OwnerUsername: "bob", Upstream: bobUp.URL},
	})

	dbPath := filepath.Join(t.TempDir(), "race.db")
	store := openControlTestStore(t, dbPath, f)
	seedPrincipalAndBench(t, store, aliceSub, "alice", "alice", 19701)
	seedPrincipalAndBench(t, store, bobSub, "bob", "bob", 19702)
	seedPrincipalAndBench(t, store, charlieSub, "charlie", "charlie", 19703)

	p := f.newProxy(t, nil, func(cfg *Config) {
		cfg.RoutesPath = routesPath
		cfg.Store = store
	})
	proxySrv := httptest.NewServer(p)
	t.Cleanup(proxySrv.Close)
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	sockPath := filepath.Join(shortControlDir(t), "control.sock")
	ctrl, err := StartControlServer(ControlConfig{
		SocketPath: sockPath,
		Proxy:      p,
		Store:      store,
	})
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	var wg sync.WaitGroup
	var errCount atomic.Int64

	// Concurrent HTTP requests for Bob (unrelated unrevoked user).
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				req := newOriginRequest(http.MethodGet, "/")
				req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, bobSub, "member", http.MethodGet, "/"))
				rr := httptest.NewRecorder()
				p.ServeHTTP(rr, req)
				if rr.Code != http.StatusOK {
					errCount.Add(1)
				}
			}
		}()
	}

	// Concurrent control.sock status + reload callers.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 15; j++ {
				action := "status"
				if (id+j)%3 == 0 {
					action = "reload"
				}
				resp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{Action: action})
				if err != nil || !resp.OK {
					errCount.Add(1)
				}
			}
		}(i)
	}

	// Concurrent revocations for Charlie (does not touch Bob) + WS connect/close churn for Alice.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 10; j++ {
			resp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{
				Action:     "revoke",
				Sub:        charlieSub,
				TTLSeconds: int64Ptr(60),
				Reason:     fmt.Sprintf("concurrent revoke %d", j),
			})
			if err != nil || !resp.OK {
				errCount.Add(1)
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 6; j++ {
			conn, _, resp := dialProxyWebSocket(t, proxyAddr, "/chord", f.signACAI(t, aliceSub, "member", http.MethodGet, "/chord"), "")
			if resp.StatusCode == http.StatusSwitchingProtocols {
				time.Sleep(5 * time.Millisecond)
			}
			_ = conn.Close()
		}
	}()

	wg.Wait()
	if got := errCount.Load(); got != 0 {
		t.Fatalf("concurrent race test observed %d unexpected errors", got)
	}
	if !p.IsRevoked(context.Background(), charlieSub, "") {
		t.Fatal("charlie revocation lost during concurrent reload/revoke stress")
	}
}

func assertWSEcho(t *testing.T, conn net.Conn, br *bufio.Reader, sandboxID, msg string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, msg+"\n"); err != nil {
		t.Fatalf("write WS %s: %v", sandboxID, err)
	}
	line, err := br.ReadString('\n')
	want := fmt.Sprintf("echo:%s:%s\n", sandboxID, msg)
	if err != nil || line != want {
		t.Fatalf("WS %s echo = %q (err=%v), want %q", sandboxID, line, err, want)
	}
	_ = conn.SetDeadline(time.Time{})
}

func assertHTTPStatus(t *testing.T, p *Proxy, f *testFixture, sub string, want int) {
	t.Helper()
	req := newOriginRequest(http.MethodGet, "/")
	req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, sub, "member", http.MethodGet, "/"))
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	if rr.Code != want {
		t.Fatalf("HTTP status for %s = %d, want %d; body=%s", sub, rr.Code, want, rr.Body.String())
	}
}
