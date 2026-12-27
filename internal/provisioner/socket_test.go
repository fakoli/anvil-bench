package provisioner

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fakoli/anvil-bench/internal/proxy"
)

func shortTempSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ab-*")
	if err != nil {
		t.Fatalf("mkdirtemp /tmp/ab-*: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestProvisionSocketDefaultGroupBenchProxy(t *testing.T) {
	h := newTestHarness(t, nil)
	dir := shortTempSocketDir(t)
	sockPath := filepath.Join(dir, "p.sock")
	if len(sockPath) > 104 {
		t.Fatalf("test socket path exceeds 104 bytes: %q", sockPath)
	}

	var gotGroup string
	var gotGID int
	srv, err := StartSocketServer(SocketConfig{
		SocketPath:  sockPath,
		Provisioner: h.prov,
		// Omit SocketGroup to verify DefaultProvisionSocketGroup ("bench-proxy") is applied.
		GroupLookupFunc: func(name string) (int, error) {
			gotGroup = name
			return 961, nil
		},
		ChownFunc: func(path string, _ int, gid int) error {
			if path == sockPath {
				return errors.New("chown must occur on staging socket before rename")
			}
			gotGID = gid
			return nil
		},
	})
	if err != nil {
		t.Fatalf("StartSocketServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if DefaultProvisionSocketGroup != "bench-proxy" {
		t.Fatalf("DefaultProvisionSocketGroup = %q, want bench-proxy", DefaultProvisionSocketGroup)
	}
	if gotGroup != DefaultProvisionSocketGroup {
		t.Fatalf("default provision socket group = %q, want %q", gotGroup, DefaultProvisionSocketGroup)
	}
	if gotGID != 961 {
		t.Fatalf("chown gid = %d, want 961", gotGID)
	}
}

func TestAdminSocketHardeningAndBenchAPIGroupChown(t *testing.T) {
	h := newTestHarness(t, nil)
	dir := shortTempSocketDir(t)

	// Reject world-accessible mode fail-closed.
	if _, err := StartAdminSocketServer(AdminSocketConfig{
		SocketPath:  filepath.Join(dir, "bad.sock"),
		Provisioner: h.prov,
		SocketMode:  0o666,
	}); !errors.Is(err, ErrSocketPath) {
		t.Fatalf("expected ErrSocketPath for 0666 mode, got %v", err)
	}

	// Reject symlinked parent dir and symlinked leaf fail-closed.
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("mkdir real: %v", err)
	}
	linkDir := filepath.Join(dir, "lnk")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := StartAdminSocketServer(AdminSocketConfig{
		SocketPath:  filepath.Join(linkDir, "admin.sock"),
		Provisioner: h.prov,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("expected ErrSymlinkPath for symlinked parent, got %v", err)
	}

	leafLink := filepath.Join(realDir, "leaf.sock")
	if err := os.Symlink(filepath.Join(realDir, "target.sock"), leafLink); err != nil {
		t.Fatalf("symlink leaf: %v", err)
	}
	if _, err := StartAdminSocketServer(AdminSocketConfig{
		SocketPath:  leafLink,
		Provisioner: h.prov,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("expected ErrSymlinkPath for symlinked leaf, got %v", err)
	}

	// Reject regular file at socket path.
	regFile := filepath.Join(realDir, "reg.sock")
	if err := os.WriteFile(regFile, []byte("nope"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if _, err := StartAdminSocketServer(AdminSocketConfig{
		SocketPath:  regFile,
		Provisioner: h.prov,
	}); !errors.Is(err, ErrSocketPath) {
		t.Fatalf("expected ErrSocketPath for regular file, got %v", err)
	}

	// Stale socket (ECONNREFUSED) is cleaned up safely; group chown bench-api runs on staging socket BEFORE rename.
	sockPath := filepath.Join(realDir, "admin.sock")
	staleLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen stale: %v", err)
	}
	staleLn.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = staleLn.Close()

	var lookedUpGroup string
	var chownGID int
	var chownCalled bool
	srv, err := StartAdminSocketServer(AdminSocketConfig{
		SocketPath:      sockPath,
		Provisioner:     h.prov,
		MaxRequestBytes: 256,
		GroupLookupFunc: func(name string) (int, error) {
			lookedUpGroup = name
			return 972, nil
		},
		ChownFunc: func(path string, _ int, gid int) error {
			if path == sockPath {
				return errors.New("chown must run on staging socket before rename")
			}
			chownCalled = true
			chownGID = gid
			return nil
		},
	})
	if err != nil {
		t.Fatalf("StartAdminSocketServer over stale socket failed: %v", err)
	}
	if !chownCalled || lookedUpGroup != DefaultAdminSocketGroup || chownGID != 972 {
		t.Fatalf("expected bench-api chown gid=972, got called=%v group=%q gid=%d", chownCalled, lookedUpGroup, chownGID)
	}

	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("lstat admin.sock: %v", err)
	}
	if fi.Mode().Perm() != 0o660 {
		t.Fatalf("admin.sock mode = %04o, want 0660", fi.Mode().Perm())
	}

	// Active listener must fail closed.
	if _, err := StartAdminSocketServer(AdminSocketConfig{
		SocketPath:  sockPath,
		Provisioner: h.prov,
	}); !errors.Is(err, ErrSocketPath) {
		t.Fatalf("expected ErrSocketPath for active admin.sock, got %v", err)
	}

	// Reject unknown JSON fields, oversized frames, and unsupported actions.
	sendRaw := func(payload string) AdminResponse {
		conn, dErr := net.DialTimeout("unix", sockPath, time.Second)
		if dErr != nil {
			t.Fatalf("dial admin.sock: %v", dErr)
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte(payload))
		var resp AdminResponse
		if decErr := json.NewDecoder(conn).Decode(&resp); decErr != nil {
			t.Fatalf("decode response for %q: %v", payload, decErr)
		}
		return resp
	}

	r1 := sendRaw(`{"action":"status","extra":"bad"}` + "\n")
	if r1.OK || r1.Error != "invalid_request" {
		t.Fatalf("unknown field resp = %+v, want invalid_request", r1)
	}

	r2 := sendRaw(`{"action":"status","reason":"` + strings.Repeat("x", 300) + `"}` + "\n")
	if r2.OK || r2.Error != "request_too_large" {
		t.Fatalf("oversized resp = %+v, want request_too_large", r2)
	}

	r3 := sendRaw(`{"action":"drop_tables"}` + "\n")
	if r3.OK || r3.Error != "unknown_action" {
		t.Fatalf("unknown action resp = %+v, want unknown_action", r3)
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	if _, err := os.Lstat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("admin.sock should be unlinked on Close, stat err=%v", err)
	}
}

func TestAdminSocketScopedActionsEndToEnd(t *testing.T) {
	h := newTestHarness(t, func(cfg *Config) {
		cfg.AdminHostPrincipal = principalOperator
	})
	h.roster.SetGrants(
		Grant{PrincipalID: principalOperator, Username: "operator", Role: "admin"},
		Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"},
		Grant{PrincipalID: principalBob, Username: "bob", Role: "member"},
	)

	dir := shortTempSocketDir(t)
	sockPath := filepath.Join(dir, "admin.sock")

	backupCalled := false
	srv, err := StartAdminSocketServer(AdminSocketConfig{
		SocketPath:  sockPath,
		Provisioner: h.prov,
		BackupFunc: func(_ context.Context, sandboxID string) (AdminBackupRecord, error) {
			backupCalled = true
			now := time.Now().UTC()
			return AdminBackupRecord{
				SnapshotID: "snap-1",
				SandboxID:  sandboxID,
				Method:     "restic",
				CreatedAt:  now,
				VerifiedAt: &now,
				SizeBytes:  4096,
				Checksum:   sha256Hex("snap-1"),
				Status:     "verified",
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("StartAdminSocketServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	client := NewUnixAdminClient(sockPath, 5*time.Second)
	ctx := context.Background()

	// 1. status
	stResp, err := client.Call(ctx, AdminRequest{Action: "status"})
	if err != nil || !stResp.OK || stResp.Status == nil || !stResp.Status.Healthy || stResp.Status.MaxSandboxes != DefaultMaxSandboxes {
		t.Fatalf("status resp = %+v err=%v", stResp, err)
	}

	// 2. set_grant + upsert_user + list_users + protected operator guard
	if resp, err := client.Call(ctx, AdminRequest{
		Action:      "set_grant",
		Actor:       principalOperator,
		PrincipalID: principalAlice,
		Username:    "alice",
		Role:        "member",
		Service:     "bench",
	}); err != nil || !resp.OK {
		t.Fatalf("set_grant(alice) = %+v err=%v", resp, err)
	}
	if resp, err := client.Call(ctx, AdminRequest{
		Action:      "set_grant",
		Actor:       principalOperator,
		PrincipalID: principalBob,
		Username:    "bob",
		Role:        "member",
		Service:     "bench",
	}); err != nil || !resp.OK {
		t.Fatalf("set_grant(bob) = %+v err=%v", resp, err)
	}
	if resp, err := client.Call(ctx, AdminRequest{
		Action:      "upsert_user",
		Actor:       principalOperator,
		PrincipalID: principalOperator,
		Username:    "operator",
		Email:       "operator@example.test",
		Role:        "admin",
		Grants:      []string{"bench"},
	}); err != nil || !resp.OK || resp.User == nil || !resp.User.Protected {
		t.Fatalf("upsert_user(operator) = %+v err=%v", resp, err)
	}
	// Protected operator cannot be deleted or revoked.
	if resp, err := client.Call(ctx, AdminRequest{
		Action:      "revoke_grant",
		Actor:       principalOperator,
		PrincipalID: principalOperator,
	}); err != nil || resp.OK || resp.Error != "forbidden" {
		t.Fatalf("expected forbidden revoking protected operator, got %+v err=%v", resp, err)
	}

	// 3. ensure_bench (alice + operator) + list_benches + get_bench
	ensResp, err := client.Call(ctx, AdminRequest{
		Action:      "ensure_bench",
		PrincipalID: principalAlice,
	})
	if err != nil || !ensResp.OK || ensResp.Ensure == nil || ensResp.Ensure.SandboxID != "alice" || ensResp.Bench == nil {
		t.Fatalf("ensure_bench(alice) = %+v err=%v", ensResp, err)
	}
	if _, err := client.Call(ctx, AdminRequest{Action: "ensure_bench", PrincipalID: principalOperator}); err != nil {
		t.Fatalf("ensure_bench(operator): %v", err)
	}

	listResp, err := client.Call(ctx, AdminRequest{Action: "list_benches"})
	if err != nil || !listResp.OK || len(listResp.Benches) != 2 {
		t.Fatalf("list_benches = %+v err=%v", listResp, err)
	}
	getResp, err := client.Call(ctx, AdminRequest{Action: "get_bench", SandboxID: "alice"})
	if err != nil || !getResp.OK || getResp.Bench == nil || getResp.Bench.Phase != PhaseRunning {
		t.Fatalf("get_bench(alice) = %+v err=%v", getResp, err)
	}

	// 4. create_invite (succeeds on guest, forbidden on Track A) + list_invites + revoke_invite
	invResp, err := client.Call(ctx, AdminRequest{
		Action:     "create_invite",
		Actor:      principalAlice,
		SandboxID:  "alice",
		Label:      "pair session",
		TTLSeconds: 1800,
		MaxUses:    2,
	})
	if err != nil || !invResp.OK || invResp.Invite == nil || !strings.HasPrefix(invResp.Invite.JoinPath, "/_anvil/join/alice/") {
		t.Fatalf("create_invite(alice) = %+v err=%v", invResp, err)
	}
	if trackAInv, err := client.Call(ctx, AdminRequest{
		Action:    "create_invite",
		Actor:     principalOperator,
		SandboxID: "operator",
	}); err != nil || trackAInv.OK || trackAInv.Error != "forbidden" {
		t.Fatalf("Track A create_invite must be forbidden, got %+v err=%v", trackAInv, err)
	}
	listInv, err := client.Call(ctx, AdminRequest{Action: "list_invites", SandboxID: "alice"})
	if err != nil || !listInv.OK || len(listInv.Invites) != 1 || listInv.Invites[0].JoinPath != "" {
		t.Fatalf("list_invites must omit raw join token, got %+v err=%v", listInv, err)
	}
	if revInv, err := client.Call(ctx, AdminRequest{
		Action:   "revoke_invite",
		Actor:    principalAlice,
		InviteID: invResp.Invite.InviteID,
	}); err != nil || !revInv.OK {
		t.Fatalf("revoke_invite = %+v err=%v", revInv, err)
	}

	// 5. add_collaborator + list_benches(bob) + revoke_collaborator
	if addC, err := client.Call(ctx, AdminRequest{
		Action:         "add_collaborator",
		Actor:          principalAlice,
		SandboxID:      "alice",
		CollaboratorID: principalBob,
	}); err != nil || !addC.OK {
		t.Fatalf("add_collaborator = %+v err=%v", addC, err)
	}
	bobBenches, err := client.Call(ctx, AdminRequest{Action: "list_benches", PrincipalID: principalBob})
	if err != nil || !bobBenches.OK || len(bobBenches.Benches) != 1 || bobBenches.Benches[0].Relationship != "collaborator" {
		t.Fatalf("list_benches(bob) = %+v err=%v", bobBenches, err)
	}
	if revC, err := client.Call(ctx, AdminRequest{
		Action:         "revoke_collaborator",
		Actor:          principalAlice,
		SandboxID:      "alice",
		CollaboratorID: principalBob,
	}); err != nil || !revC.OK {
		t.Fatalf("revoke_collaborator = %+v err=%v", revC, err)
	}
	table, _ := proxy.LoadRouteTable(h.routesPath)
	if r, ok := table.BySandboxID("alice"); !ok || len(r.Collaborators) != 0 {
		t.Fatalf("expected bob removed from alice route collaborators, got %+v", r)
	}

	// 6. restart_bench + upgrade_bench + backup_now
	if rstResp, err := client.Call(ctx, AdminRequest{
		Action:    "restart_bench",
		Actor:     principalOperator,
		SandboxID: "alice",
	}); err != nil || !rstResp.OK || rstResp.Bench == nil || rstResp.Bench.Phase != PhaseRunning {
		t.Fatalf("restart_bench = %+v err=%v", rstResp, err)
	}

	newDigest := "sha256:" + sha256Hex("base-v2")
	h.identity.mu.Lock()
	h.identity.digest = newDigest
	h.identity.mu.Unlock()
	h.prov.SetDesiredImage("anvil-bench/pi-roam-guest:v2", newDigest, "")

	upResp, err := client.Call(ctx, AdminRequest{
		Action:    "upgrade_bench",
		Actor:     principalOperator,
		SandboxID: "alice",
	})
	if err != nil || !upResp.OK || upResp.Upgrade == nil || len(upResp.Upgrade.Upgraded) != 1 || upResp.Upgrade.Upgraded[0] != "alice" {
		t.Fatalf("upgrade_bench = %+v err=%v", upResp, err)
	}
	if len(h.backend.upgradeCalls) != 1 || h.backend.upgradeCalls[0].Env["ANVIL_ROUTER_BASE_URL"] != "http://127.0.0.1:8000/v1" || len(h.backend.upgradeCalls[0].ExtraMounts) != 2 {
		t.Fatalf("UpgradeSpec missing expected Env/ExtraMounts: %+v", h.backend.upgradeCalls)
	}

	bkResp, err := client.Call(ctx, AdminRequest{
		Action:    "backup_now",
		Actor:     principalOperator,
		SandboxID: "alice",
	})
	if err != nil || !bkResp.OK || !backupCalled || bkResp.Backup == nil || bkResp.Backup.SnapshotID != "snap-1" {
		t.Fatalf("backup_now = %+v err=%v", bkResp, err)
	}

	// 7. append_audit + revoke_grant (dual revokes + non-destructive volume preservation)
	if audResp, err := client.Call(ctx, AdminRequest{
		Action:       "append_audit",
		Actor:        principalOperator,
		SandboxID:    "alice",
		AuditAction:  "admin_note",
		AuditOutcome: "ok",
		AuditDetail:  map[string]any{"note": "checked"},
	}); err != nil || !audResp.OK || audResp.AuditSeq == nil || *audResp.AuditSeq <= 0 {
		t.Fatalf("append_audit = %+v err=%v", audResp, err)
	}

	h.control.mu.Lock()
	h.control.revokeReqs = nil
	h.control.mu.Unlock()

	if revGrant, err := client.Call(ctx, AdminRequest{
		Action:      "revoke_grant",
		Actor:       principalOperator,
		PrincipalID: principalAlice,
		Reason:      "offboarding",
	}); err != nil || !revGrant.OK {
		t.Fatalf("revoke_grant(alice) = %+v err=%v", revGrant, err)
	}
	if len(h.control.revokeReqs) != 2 || h.control.revokeReqs[0].Sub != principalAlice || h.control.revokeReqs[0].SandboxID != "" || h.control.revokeReqs[1].Sub != "" || h.control.revokeReqs[1].SandboxID != "alice" {
		t.Fatalf("revoke_grant must emit dual global+sandbox revokes, got %+v", h.control.revokeReqs)
	}
	if !h.volumes.HasVolume("alice") {
		t.Fatal("revoke_grant must preserve guest volume")
	}
	bAfter, err := h.store.GetBench(ctx, "alice")
	if err != nil || bAfter.Phase != PhaseRevoked {
		t.Fatalf("expected PhaseRevoked after revoke_grant, got %+v err=%v", bAfter, err)
	}
}

func TestAdminSocketSubscribeEventsStreaming(t *testing.T) {
	h := newTestHarness(t, nil)
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})

	dir := shortTempSocketDir(t)
	sockPath := filepath.Join(dir, "admin.sock")
	srv, err := StartAdminSocketServer(AdminSocketConfig{
		SocketPath:  sockPath,
		Provisioner: h.prov,
	})
	if err != nil {
		t.Fatalf("StartAdminSocketServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	client := NewUnixAdminClient(sockPath, 5*time.Second)
	subCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, err := client.SubscribeEvents(subCtx, principalAlice, "")
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}

	// Give subscription goroutine a moment to register on server, then provision Alice.
	time.Sleep(25 * time.Millisecond)
	if _, err := h.prov.EnsureNow(context.Background(), principalAlice); err != nil {
		t.Fatalf("EnsureNow(alice): %v", err)
	}

	var received []ProgressEvent
	deadline := time.After(3 * time.Second)
	for len(received) < 6 {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("event channel closed early after %d events", len(received))
			}
			received = append(received, ev)
		case <-deadline:
			t.Fatalf("timed out waiting for 6 streamed SSE events, got %d: %+v", len(received), received)
		}
	}
	for i := 0; i < 6; i++ {
		if received[i].Step != i+1 || received[i].TotalSteps != 6 || received[i].SandboxID != "alice" {
			t.Fatalf("streamed event[%d] = %+v, want step %d/6 for alice", i, received[i], i+1)
		}
	}
	cancel()
}
