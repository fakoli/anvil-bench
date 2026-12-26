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

	// 1. DefaultControlSocketPath matches 4-UID layout.
	if DefaultControlSocketPath != "/run/anvil-bench/proxy/control.sock" {
		t.Fatalf("DefaultControlSocketPath = %q, want /run/anvil-bench/proxy/control.sock", DefaultControlSocketPath)
	}

	// 2. Start control server and verify exact 0600 permissions and socket type.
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

	// 6. Long parent directory near sun_path limit forces len(stageSock) > maxUnixSocketPathLen-2
	//    while len(longSock) <= maxUnixSocketPathLen, exercising the serialized umask(0077) fallback
	//    branch and producing exact 0600 permissions.
	targetParentLen := 92
	padNeed := targetParentLen - len(dir) - 1
	if padNeed < 16 {
		padNeed = 16
	}
	subDir := filepath.Join(dir, strings.Repeat("d", padNeed))
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	longSock := filepath.Join(subDir, "c.sock")
	sampleStageSock := filepath.Join(subDir, ".cs-0123456789ab", "s")
	if len(sampleStageSock) <= maxUnixSocketPathLen-2 {
		t.Fatalf("test setup error: expected stageSock len %d > %d to exercise umask fallback", len(sampleStageSock), maxUnixSocketPathLen-2)
	}
	if len(longSock) > maxUnixSocketPathLen {
		t.Fatalf("test setup error: longSock len %d > %d", len(longSock), maxUnixSocketPathLen)
	}
	srvLong, err := StartControlServer(ControlConfig{
		SocketPath: longSock,
		Proxy:      p,
	})
	if err != nil {
		t.Fatalf("StartControlServer(fallback path %d bytes): %v", len(longSock), err)
	}
	defer func() { _ = srvLong.Close() }()
	longFI, err := os.Lstat(longSock)
	if err != nil {
		t.Fatalf("Lstat fallback socket: %v", err)
	}
	if longFI.Mode().Perm() != 0o600 {
		t.Fatalf("fallback socket perm = %04o, want 0600", longFI.Mode().Perm())
	}
	longResp, err := SendControlCommand(context.Background(), longSock, ControlRequest{Action: "status"})
	if err != nil || !longResp.OK {
		t.Fatalf("status over fallback-bound socket failed: resp=%+v err=%v", longResp, err)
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

func openControlTestRevocationStore(t *testing.T, dbPath string, f *testFixture) *db.RevocationStore {
	t.Helper()
	store, err := db.OpenRevocationStore(dbPath,
		db.WithMountDetector(func(string) (string, error) { return "ext4", nil }),
		db.WithClock(f.currentNow),
	)
	if err != nil {
		t.Fatalf("db.OpenRevocationStore(%s): %v", dbPath, err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func startStreamingHTTPUpstream(t *testing.T) (*httptest.Server, chan struct{}, chan struct{}) {
	t.Helper()
	started := make(chan struct{}, 8)
	canceled := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			_, _ = io.WriteString(w, "data: open\n\n")
			fl.Flush()
		}
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
		select {
		case canceled <- struct{}{}:
		default:
		}
	}))
	t.Cleanup(srv.Close)
	return srv, started, canceled
}

func TestControlRevokeFailsClosedOnStoreError(t *testing.T) {
	f := newTestFixture(t, 256)
	aliceWSUp, _ := startMockWSUpstream(t, "alice", f)
	bobStreamUp, bobStreamStarted, bobStreamCanceled := startStreamingHTTPUpstream(t)

	routes := []Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceWSUp.URL},
		{SandboxID: "bob", OwnerPrincipal: bobSub, OwnerUsername: "bob", Upstream: bobStreamUp.URL},
	}

	// 1. Nil store -> revoke returns store_unavailable, STILL cuts live WS and cancels active HTTP stream!
	pNoStore := f.newProxy(t, routes, nil)
	noStoreSrv := httptest.NewServer(pNoStore)
	t.Cleanup(noStoreSrv.Close)
	noStoreAddr := strings.TrimPrefix(noStoreSrv.URL, "http://")

	sockNoStore := filepath.Join(shortControlDir(t), "nostore.sock")
	ctrlNoStore, err := StartControlServer(ControlConfig{
		SocketPath: sockNoStore,
		Proxy:      pNoStore,
	})
	if err != nil {
		t.Fatalf("StartControlServer(no store): %v", err)
	}
	t.Cleanup(func() { _ = ctrlNoStore.Close() })

	wsConn1, wsBR1, wsResp1 := dialProxyWebSocket(t, noStoreAddr, "/chord", f.signACAI(t, aliceSub, "member", http.MethodGet, "/chord"), "")
	defer func() { _ = wsConn1.Close() }()
	if wsResp1.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("alice WS before nil-store revoke = %d, want 101", wsResp1.StatusCode)
	}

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
	if resp.ClosedConnections == nil || *resp.ClosedConnections != 1 {
		t.Fatalf("expected 1 closed WS even on store_unavailable, got %+v", resp)
	}
	_ = wsConn1.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := wsBR1.ReadString('\n'); err == nil {
		t.Fatal("expected Alice's live WS to close even on store_unavailable")
	}
	if !pNoStore.IsRevoked(context.Background(), aliceSub, "alice") {
		t.Fatal("expected fail-closed in-memory revocation even on store_unavailable")
	}

	// 2. Closed standalone db.RevocationStore -> returns persistence_failed, STILL cuts live WS AND active HTTP stream!
	revDBPath := filepath.Join(t.TempDir(), "broken-rev.db")
	revStore := openControlTestRevocationStore(t, revDBPath, f)

	pBroken := f.newProxy(t, routes, func(cfg *Config) { cfg.RevocationStore = revStore })
	brokenSrv := httptest.NewServer(pBroken)
	t.Cleanup(brokenSrv.Close)
	brokenAddr := strings.TrimPrefix(brokenSrv.URL, "http://")

	sockBroken := filepath.Join(shortControlDir(t), "broken.sock")
	ctrlBroken, err := StartControlServer(ControlConfig{
		SocketPath:      sockBroken,
		Proxy:           pBroken,
		RevocationStore: revStore,
	})
	if err != nil {
		t.Fatalf("StartControlServer(broken): %v", err)
	}
	t.Cleanup(func() { _ = ctrlBroken.Close() })

	// Open live WS for Alice and active streaming HTTP request for Bob.
	wsConn2, wsBR2, wsResp2 := dialProxyWebSocket(t, brokenAddr, "/chord", f.signACAI(t, aliceSub, "member", http.MethodGet, "/chord"), "")
	defer func() { _ = wsConn2.Close() }()
	if wsResp2.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("alice WS before persistence error = %d, want 101", wsResp2.StatusCode)
	}

	httpReqDone := make(chan error, 1)
	go func() {
		req, err := http.NewRequest(http.MethodGet, brokenSrv.URL+"/_runtime/stream", nil)
		if err != nil {
			httpReqDone <- err
			return
		}
		req.Host = testPublicHost
		req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, bobSub, "member", http.MethodGet, "/_runtime/stream"))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			httpReqDone <- err
			return
		}
		defer func() { _ = res.Body.Close() }()
		_, err = io.ReadAll(res.Body)
		httpReqDone <- err
	}()
	select {
	case <-bobStreamStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for active HTTP stream to start")
	}

	// Close RevocationStore completely -> persistence_failed, yet STILL cuts Alice's WS and Bob's HTTP stream!
	_ = revStore.Close()

	closedWSResp, err := SendControlCommand(context.Background(), sockBroken, ControlRequest{
		Action:     "revoke",
		Sub:        aliceSub,
		TTLSeconds: int64Ptr(300),
	})
	if err != nil {
		t.Fatalf("SendControlCommand(closed rev store ws): %v", err)
	}
	if closedWSResp.OK || closedWSResp.Error != "persistence_failed" {
		t.Fatalf("expected persistence_failed on closed RevocationStore, got %+v", closedWSResp)
	}
	if closedWSResp.ClosedConnections == nil || *closedWSResp.ClosedConnections != 1 {
		t.Fatalf("expected live WS closed despite persistence_failed, got %+v", closedWSResp)
	}
	_ = wsConn2.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := wsBR2.ReadString('\n'); err == nil {
		t.Fatal("expected Alice's live WS to close despite persistence_failed")
	}
	if !pBroken.IsRevoked(context.Background(), aliceSub, "alice") {
		t.Fatal("expected fail-closed in-memory revocation despite persistence_failed")
	}

	closedHTTPResp, err := SendControlCommand(context.Background(), sockBroken, ControlRequest{
		Action:     "revoke",
		SandboxID:  "bob",
		TTLSeconds: int64Ptr(300),
	})
	if err != nil {
		t.Fatalf("SendControlCommand(closed rev store http): %v", err)
	}
	if closedHTTPResp.OK || closedHTTPResp.Error != "persistence_failed" {
		t.Fatalf("expected persistence_failed on closed RevocationStore for sandbox revoke, got %+v", closedHTTPResp)
	}
	if closedHTTPResp.ClosedConnections == nil || *closedHTTPResp.ClosedConnections != 1 {
		t.Fatalf("expected active HTTP stream cancelled despite persistence_failed, got %+v", closedHTTPResp)
	}
	select {
	case <-bobStreamCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected active proxyHTTP request context to be cancelled on revoke despite persistence_failed")
	}
	select {
	case <-httpReqDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cancelled HTTP stream client to finish")
	}

	// 3. Regression F1: a successful reload after a failed persistence MUST preserve
	// unexpired local-only revocations (never re-admitting the revoked principal/sandbox),
	// and prune them cleanly once their TTL expires.
	reloadDBPath := filepath.Join(t.TempDir(), "reload-local-only.db")
	reloadRevStore := openControlTestRevocationStore(t, reloadDBPath, f)
	if _, err := reloadRevStore.DB().Exec(`
		CREATE TRIGGER trg_fail_insert_once
		BEFORE INSERT ON revocations
		BEGIN
			SELECT RAISE(ABORT, 'simulated transient write failure');
		END;
	`); err != nil {
		t.Fatalf("create abort trigger: %v", err)
	}

	pReload := f.newProxy(t, routes, func(cfg *Config) { cfg.RevocationStore = reloadRevStore })
	sockReload := filepath.Join(shortControlDir(t), "reload-f1.sock")
	ctrlReload, err := StartControlServer(ControlConfig{
		SocketPath:      sockReload,
		Proxy:           pReload,
		RevocationStore: reloadRevStore,
	})
	if err != nil {
		t.Fatalf("StartControlServer(reload f1): %v", err)
	}
	t.Cleanup(func() { _ = ctrlReload.Close() })

	failRev, err := SendControlCommand(context.Background(), sockReload, ControlRequest{
		Action:     "revoke",
		Sub:        aliceSub,
		TTLSeconds: int64Ptr(120),
		Reason:     "transient write error revoke",
	})
	if err != nil || failRev.OK || failRev.Error != "persistence_failed" {
		t.Fatalf("expected persistence_failed on trigger abort, got resp=%+v err=%v", failRev, err)
	}
	if !pReload.IsRevoked(context.Background(), aliceSub, "alice") {
		t.Fatal("expected local-only revocation active after failed persistence")
	}

	// Successful reload from the (empty) SQLite store MUST NOT drop the unexpired local-only revocation!
	reloadResp, err := SendControlCommand(context.Background(), sockReload, ControlRequest{Action: "reload"})
	if err != nil || !reloadResp.OK {
		t.Fatalf("reload after failed persistence failed: resp=%+v err=%v", reloadResp, err)
	}
	if !pReload.IsRevoked(context.Background(), aliceSub, "alice") {
		t.Fatal("successful reload dropped unexpired local-only revocation and re-admitted revoked principal")
	}
	assertHTTPStatus(t, pReload, f, aliceSub, http.StatusForbidden)

	// Once TTL expires, reload prunes the expired local-only entry cleanly.
	f.advance(125 * time.Second)
	reloadAfterExpiry, err := SendControlCommand(context.Background(), sockReload, ControlRequest{Action: "reload"})
	if err != nil || !reloadAfterExpiry.OK {
		t.Fatalf("reload after expiry failed: resp=%+v err=%v", reloadAfterExpiry, err)
	}
	if reloadAfterExpiry.ActiveRevocations == nil || *reloadAfterExpiry.ActiveRevocations != 0 {
		t.Fatalf("expected expired local-only revocation pruned on reload, got %+v", reloadAfterExpiry)
	}
	if pReload.IsRevoked(context.Background(), aliceSub, "alice") {
		t.Fatal("expected expired local-only revocation cleared after TTL expiry")
	}
}

func TestControlRevocationStoreWildcardSurvivesReloadSIGHUPAndRestart(t *testing.T) {
	f := newTestFixture(t, 512)
	aliceWSUp, _ := startMockWSUpstream(t, "alice", f)
	bobWSUp, _ := startMockWSUpstream(t, "bob", f)
	charlieUp, _ := startCaptureUpstream(t, "charlie")

	revDBPath := filepath.Join(t.TempDir(), "revocations.db")
	revStore1 := openControlTestRevocationStore(t, revDBPath, f)

	routesPath := filepath.Join(t.TempDir(), "routes.json")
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
			Collaborators:  []string{aliceSub, charlieSub},
		},
		{
			SandboxID:      "charlie",
			OwnerPrincipal: charlieSub,
			OwnerUsername:  "charlie",
			Upstream:       charlieUp.URL,
		},
	}
	writeRoutesJSON(t, routesPath, routes)

	p1 := f.newProxy(t, nil, func(cfg *Config) {
		cfg.RoutesPath = routesPath
		cfg.RevocationStore = revStore1
	})
	srv1 := httptest.NewServer(p1)
	t.Cleanup(srv1.Close)
	addr1 := strings.TrimPrefix(srv1.URL, "http://")

	sockPath := filepath.Join(shortControlDir(t), "control.sock")
	ctrl1, err := StartControlServer(ControlConfig{
		SocketPath:      sockPath,
		Proxy:           p1,
		RevocationStore: revStore1,
	})
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}

	// Open WebSockets:
	// 1. Alice on alice (own bench)
	// 2. Alice on bob (collaborator)
	// 3. Bob on bob (own bench)
	// 4. Charlie on bob (collaborator)
	aliceOnBobHRT, err := f.hrtCodec.Sign(crypto.HRT1Claims{
		Sub: aliceSub, Epoch: testEpoch, PG: 1, TargetSandboxID: "bob", Exp: f.currentNow().Unix() + 600,
	})
	if err != nil {
		t.Fatalf("sign alice-on-bob hrt1: %v", err)
	}
	charlieOnBobHRT, err := f.hrtCodec.Sign(crypto.HRT1Claims{
		Sub: charlieSub, Epoch: testEpoch, PG: 1, TargetSandboxID: "bob", Exp: f.currentNow().Unix() + 600,
	})
	if err != nil {
		t.Fatalf("sign charlie-on-bob hrt1: %v", err)
	}

	aOwnConn, aOwnBR, r1 := dialProxyWebSocket(t, addr1, "/chord", f.signACAI(t, aliceSub, "member", http.MethodGet, "/chord"), "")
	defer func() { _ = aOwnConn.Close() }()
	aOnBobConn, aOnBobBR, r2 := dialProxyWebSocket(t, addr1, "/chord", f.signACAI(t, aliceSub, "member", http.MethodGet, "/chord"), crypto.HRT1CookieName+"="+aliceOnBobHRT)
	defer func() { _ = aOnBobConn.Close() }()
	bOwnConn, bOwnBR, r3 := dialProxyWebSocket(t, addr1, "/chord", f.signACAI(t, bobSub, "member", http.MethodGet, "/chord"), "")
	defer func() { _ = bOwnConn.Close() }()
	cOnBobConn, cOnBobBR, r4 := dialProxyWebSocket(t, addr1, "/chord", f.signACAI(t, charlieSub, "member", http.MethodGet, "/chord"), crypto.HRT1CookieName+"="+charlieOnBobHRT)
	defer func() { _ = cOnBobConn.Close() }()
	for i, resp := range []*http.Response{r1, r2, r3, r4} {
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("ws[%d] status = %d, want 101", i, resp.StatusCode)
		}
	}

	// 1. sub-only revoke for Alice cuts Alice across BOTH alice AND bob (2 sockets), leaving Bob & Charlie open!
	revAlice, err := SendControlCommand(context.Background(), sockPath, ControlRequest{
		Action:     "revoke",
		Sub:        aliceSub,
		TTLSeconds: int64Ptr(300),
		Reason:     "global principal cutoff",
	})
	if err != nil || !revAlice.OK || revAlice.ClosedConnections == nil || *revAlice.ClosedConnections != 2 {
		t.Fatalf("sub-only revoke alice = %+v, err=%v (want 2 closed)", revAlice, err)
	}
	for _, pair := range []struct {
		c  net.Conn
		br *bufio.Reader
	}{{aOwnConn, aOwnBR}, {aOnBobConn, aOnBobBR}} {
		_ = pair.c.SetReadDeadline(time.Now().Add(1 * time.Second))
		if _, err := pair.br.ReadString('\n'); err == nil {
			t.Fatal("expected Alice's cross-bench WS to close on sub-only revoke")
		}
	}
	assertWSEcho(t, bOwnConn, bOwnBR, "bob", "alive")
	assertWSEcho(t, cOnBobConn, cOnBobBR, "bob", "alive")

	// 2. sandbox_id-only revoke for "bob" cuts owner (Bob) + ALL collaborators (Charlie) -> 2 sockets!
	revBobSB, err := SendControlCommand(context.Background(), sockPath, ControlRequest{
		Action:     "revoke",
		SandboxID:  "bob",
		TTLSeconds: int64Ptr(180),
		Reason:     "sandbox-wide cutoff",
	})
	if err != nil || !revBobSB.OK || revBobSB.ClosedConnections == nil || *revBobSB.ClosedConnections != 2 {
		t.Fatalf("sandbox-only revoke bob = %+v, err=%v (want 2 closed)", revBobSB, err)
	}
	for _, pair := range []struct {
		c  net.Conn
		br *bufio.Reader
	}{{bOwnConn, bOwnBR}, {cOnBobConn, cOnBobBR}} {
		_ = pair.c.SetReadDeadline(time.Now().Add(1 * time.Second))
		if _, err := pair.br.ReadString('\n'); err == nil {
			t.Fatal("expected owner & collaborator WS on bob to close on sandbox_id-only revoke")
		}
	}

	// 3. Reload over control.sock AND SIGHUP preserve both wildcard rows.
	reloadResp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{Action: "reload"})
	if err != nil || !reloadResp.OK || *reloadResp.ActiveRevocations != 2 {
		t.Fatalf("reload after wildcard revokes = %+v, err=%v", reloadResp, err)
	}
	sighupDone := make(chan error, 1)
	stopSIGHUP := ctrl1.InstallSIGHUPHandler(context.Background(), func(res ReloadResult, err error) {
		if err != nil || res.ActiveRevocations != 2 {
			sighupDone <- fmt.Errorf("unexpected sighup res=%+v err=%v", res, err)
			return
		}
		sighupDone <- nil
	})
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		stopSIGHUP()
		t.Fatalf("kill SIGHUP: %v", err)
	}
	select {
	case err := <-sighupDone:
		stopSIGHUP()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		stopSIGHUP()
		t.Fatal("timed out waiting for SIGHUP reload")
	}

	// 4. Full restart with fresh RevocationStore: both wildcard rows survive!
	_ = ctrl1.Close()
	_ = revStore1.Close()

	revStore2 := openControlTestRevocationStore(t, revDBPath, f)
	p2 := f.newProxy(t, nil, func(cfg *Config) {
		cfg.RoutesPath = routesPath
		cfg.RevocationStore = revStore2
	})
	if !p2.IsRevoked(context.Background(), aliceSub, "alice") || !p2.IsRevoked(context.Background(), aliceSub, "bob") {
		t.Fatal("sub-only wildcard revocation did not survive restart across all benches")
	}
	if !p2.IsRevoked(context.Background(), bobSub, "bob") || !p2.IsRevoked(context.Background(), charlieSub, "bob") || !p2.IsRevoked(context.Background(), operatorSub, "bob") {
		t.Fatal("sandbox_id-only wildcard revocation did not survive restart for owner and all collaborators")
	}
	// Charlie's own bench remains unaffected.
	assertHTTPStatus(t, p2, f, charlieSub, http.StatusOK)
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
		{name: "overlong action", raw: fmt.Sprintf(`{"action":%q}`, strings.Repeat("x", 80)) + "\n", wantError: "invalid_request"},
		{name: "control char action", raw: `{"action":"bad\u0007act"}` + "\n", wantError: "invalid_request"},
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
			if tc.wantError == "unknown_action" && resp.Action != "" {
				t.Fatalf("unknown_action response must not double-echo action field, got Action=%q", resp.Action)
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

func TestControlSandboxRevocationFailClosedOnRoutesErrorAndAtomicTxRollback(t *testing.T) {
	f := newTestFixture(t, 128)
	aliceUp, _ := startCaptureUpstream(t, "alice")

	dbPath := filepath.Join(t.TempDir(), "atomic.db")
	store := openControlTestStore(t, dbPath, f)
	seedPrincipalAndBench(t, store, aliceSub, "alice", "alice", 19801)
	seedPrincipalAndBench(t, store, bobSub, "bob", "bob", 19802)

	// 1. Corrupt routes.json -> sandbox_id-only revoke MUST fail closed (never swallow currentRoutes error).
	routesPath := filepath.Join(t.TempDir(), "routes.json")
	if err := os.WriteFile(routesPath, []byte(`{corrupt`), 0o600); err != nil {
		t.Fatalf("write corrupt routes: %v", err)
	}

	p := f.newProxy(t, nil, func(cfg *Config) {
		cfg.RoutesPath = routesPath
		cfg.Store = store
	})
	sockPath := filepath.Join(shortControlDir(t), "atomic.sock")
	ctrl, err := StartControlServer(ControlConfig{
		SocketPath: sockPath,
		Proxy:      p,
		Store:      store,
	})
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	corruptResp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{
		Action:    "revoke",
		SandboxID: "alice",
	})
	if err != nil {
		t.Fatalf("SendControlCommand(corrupt routes): %v", err)
	}
	if corruptResp.OK || corruptResp.Error != "persistence_failed" {
		t.Fatalf("expected persistence_failed on corrupt routes.json, got %+v", corruptResp)
	}
	revs, err := store.ListActiveRevocations(context.Background(), f.currentNow())
	if err != nil {
		t.Fatalf("ListActiveRevocations: %v", err)
	}
	if len(revs) != 0 {
		t.Fatalf("expected 0 persisted revocations on corrupt routes fail-closed, got %d", len(revs))
	}

	// 2. Restore valid routes with collaborator Bob, then install a SQLite trigger that aborts
	//    inserting Bob's revocation row to prove owner + collaborator inserts roll back atomically!
	writeRoutesJSON(t, routesPath, []Route{
		{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       aliceUp.URL,
			Collaborators:  []string{bobSub},
		},
	})
	if err := p.ReloadRoutes(); err != nil {
		t.Fatalf("ReloadRoutes: %v", err)
	}

	if _, err := store.DB().Exec(fmt.Sprintf(`
		CREATE TRIGGER trg_test_abort_bob_revocation
		BEFORE INSERT ON revocations
		FOR EACH ROW
		WHEN NEW.sub = '%s'
		BEGIN
			SELECT RAISE(ABORT, 'simulated collaborator insert failure');
		END;
	`, bobSub)); err != nil {
		t.Fatalf("create abort trigger: %v", err)
	}

	txFailResp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{
		Action:    "revoke",
		ID:        "rev-atomic-alice",
		SandboxID: "alice",
	})
	if err != nil {
		t.Fatalf("SendControlCommand(tx abort): %v", err)
	}
	if txFailResp.OK || txFailResp.Error != "persistence_failed" {
		t.Fatalf("expected persistence_failed on mid-tx abort, got %+v", txFailResp)
	}

	// Owner's row MUST have rolled back cleanly — zero partial rows committed in SQLite.
	revs, err = store.ListActiveRevocations(context.Background(), f.currentNow())
	if err != nil {
		t.Fatalf("ListActiveRevocations after rollback: %v", err)
	}
	if len(revs) != 0 {
		t.Fatalf("partial revocation rows leaked after transaction rollback: %+v", revs)
	}
	// In-memory fail-closed revocation remains active even when SQLite persistence fails.
	if !p.IsRevoked(context.Background(), aliceSub, "alice") {
		t.Fatal("expected fail-closed in-memory revocation even on persistence rollback")
	}

	// 3. Canceled context fails closed immediately during sandbox revocation persistence.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ctrl.persistRevocation(canceledCtx, "rev-canceled", "", "alice", f.currentNow().Add(time.Minute), "canceled"); err == nil {
		t.Fatal("expected persistRevocation with canceled context to fail closed")
	}
}

func TestControlServerBusyOffloadAndNoReset(t *testing.T) {
	f := newTestFixture(t, 128)
	p := f.newProxy(t, []Route{}, nil)

	sockPath := filepath.Join(shortControlDir(t), "busy.sock")
	ctrl, err := StartControlServer(ControlConfig{
		SocketPath:         sockPath,
		Proxy:              p,
		MaxConcurrentConns: 1,
		ReadTimeout:        2 * time.Second,
		WriteTimeout:       500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("StartControlServer: %v", err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	// Client 1 occupies the single active control slot and holds it open.
	c1, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial client 1: %v", err)
	}
	defer func() { _ = c1.Close() }()

	// Wait until client 1 is accepted into the active slot.
	admitted := false
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		ctrl.mu.Lock()
		n := len(ctrl.activeConns)
		ctrl.mu.Unlock()
		if n == 1 {
			admitted = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !admitted {
		t.Fatal("timed out waiting for client 1 to occupy the single active control slot")
	}

	// Client 2 sends a request while slot is occupied -> MUST receive clean JSON server_busy (no ECONNRESET).
	busyResp, err := SendControlCommand(context.Background(), sockPath, ControlRequest{Action: "status"})
	if err != nil {
		t.Fatalf("SendControlCommand while busy returned transport error (expected clean server_busy JSON): %v", err)
	}
	if busyResp.OK || busyResp.Error != "server_busy" {
		t.Fatalf("expected server_busy response, got %+v", busyResp)
	}

	// Client 1 finishes its status command and closes cleanly.
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c1, "{\"action\":\"status\"}\n"); err != nil {
		t.Fatalf("write c1: %v", err)
	}
	line, err := bufio.NewReader(c1).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read c1: %v", err)
	}
	var c1Resp ControlResponse
	if err := json.Unmarshal(line, &c1Resp); err != nil || !c1Resp.OK {
		t.Fatalf("c1 status failed: resp=%+v err=%v", c1Resp, err)
	}
	_ = c1.Close()

	// Once Client 1 releases the slot, Client 3 succeeds cleanly.
	var c3Resp ControlResponse
	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		c3Resp, err = SendControlCommand(context.Background(), sockPath, ControlRequest{Action: "status"})
		if err == nil && c3Resp.OK {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil || !c3Resp.OK {
		t.Fatalf("client 3 after slot release failed: resp=%+v err=%v", c3Resp, err)
	}
}

type flakyAcceptListener struct {
	mu        sync.Mutex
	errs      []error
	conns     chan net.Conn
	closed    bool
	closeCh   chan struct{}
	closeOnce sync.Once
}

func (l *flakyAcceptListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		l.mu.Unlock()
		return nil, err
	}
	l.mu.Unlock()

	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *flakyAcceptListener) Close() error {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		l.mu.Unlock()
		close(l.closeCh)
	})
	return nil
}

func (l *flakyAcceptListener) Addr() net.Addr {
	return &net.UnixAddr{Name: "flaky-test", Net: "unix"}
}

func TestControlAcceptLoopRetriesTransientNonTimeoutErrors(t *testing.T) {
	f := newTestFixture(t, 128)
	p := f.newProxy(t, []Route{}, nil)

	ln := &flakyAcceptListener{
		errs:    []error{syscall.EMFILE, syscall.ENFILE},
		conns:   make(chan net.Conn, 1),
		closeCh: make(chan struct{}),
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := &ControlServer{
		ln:                 ln,
		proxy:              p,
		readTimeout:        time.Second,
		writeTimeout:       time.Second,
		maxRequestBytes:    defaultMaxControlRequestBytes,
		maxCommandsPerConn: defaultMaxCommandsPerConn,
		logger:             p.logger,
		sem:                make(chan struct{}, 4),
		busySem:            make(chan struct{}, 4),
		ctx:                ctx,
		cancel:             cancel,
		activeConns:        make(map[net.Conn]struct{}),
	}
	srv.wg.Add(1)
	go srv.acceptLoop()
	t.Cleanup(func() { _ = srv.Close() })

	// Enqueue a live connection to be served AFTER the two transient EMFILE/ENFILE errors.
	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	ln.conns <- serverConn

	_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(clientConn, "{\"action\":\"status\"}\n"); err != nil {
		t.Fatalf("write status over pipe: %v", err)
	}
	reply, err := bufio.NewReader(clientConn).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read status after transient Accept errors: %v", err)
	}
	var resp ControlResponse
	if err := json.Unmarshal(reply, &resp); err != nil || !resp.OK || resp.Action != "status" {
		t.Fatalf("unexpected response after transient Accept errors: resp=%+v err=%v", resp, err)
	}

	// Verify backoff helper bounds properly.
	if got := nextAcceptBackoff(0); got != acceptBackoffInitial {
		t.Fatalf("nextAcceptBackoff(0) = %v, want %v", got, acceptBackoffInitial)
	}
	if got := nextAcceptBackoff(acceptBackoffMax); got != acceptBackoffMax {
		t.Fatalf("nextAcceptBackoff(max) = %v, want %v", got, acceptBackoffMax)
	}
}

func TestSendControlCommandAbortsImmediatelyOnContextCancel(t *testing.T) {
	sockPath := filepath.Join(shortControlDir(t), "hang.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen hang socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan struct{})
	releaseServer := make(chan struct{})
	doneServer := make(chan struct{})
	go func() {
		defer close(doneServer)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		close(accepted)
		defer func() { _ = conn.Close() }()
		// Drain the client's request (client calls CloseWrite), then deliberately hold the
		// server write side open until releaseServer so cancellation must abort blocked I/O.
		_, _ = io.Copy(io.Discard, conn)
		<-releaseServer
	}()

	// Context has a long 10s timeout, but we cancel it after 50ms once connected.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go func() {
		<-accepted
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, err = SendControlCommand(ctx, sockPath, ControlRequest{Action: "status"})
	elapsed := time.Since(start)
	close(releaseServer)
	<-doneServer

	if err == nil {
		t.Fatal("expected error when context is canceled during SendControlCommand")
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Fatalf("expected deadline/cancellation error after context cancel, got: %v", err)
	}
	if elapsed < 40*time.Millisecond || elapsed > 1*time.Second {
		t.Fatalf("SendControlCommand elapsed %v after 50ms cancel, expected ~50ms immediate abort", elapsed)
	}
}
