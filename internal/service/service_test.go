package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakoli/anvil-bench/internal/api"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/provisioner"
	"github.com/fakoli/anvil-bench/internal/proxy"
	"github.com/fakoli/anvil-bench/internal/sandbox"
	"github.com/fakoli/anvil-bench/internal/storage"
	"github.com/fakoli/anvil-bench/internal/swarmbridge"
)

const (
	testPrincipalOperator = "human:1111111111111111111111111111111111111111111111111111111111111111"
	testPrincipalAlice    = "human:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testPrincipalBob      = "human:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testPrincipalCharlie  = "human:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	testPrincipalRogue    = "human:9999999999999999999999999999999999999999999999999999999999999999"
)

func testSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func shortTempUDSDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ab-svc-*")
	if err != nil {
		t.Fatalf("MkdirTemp /tmp/ab-svc-*: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// --- Lightweight Provisioner harness fakes for real AdminSocketServer integration tests ---

type fakeVolumeEnsurer struct {
	mu      sync.Mutex
	volumes map[string]provisioner.VolumeInfo
}

func newFakeVolumeEnsurer() *fakeVolumeEnsurer {
	return &fakeVolumeEnsurer{volumes: make(map[string]provisioner.VolumeInfo)}
}

func (f *fakeVolumeEnsurer) EnsureVolume(_ context.Context, spec provisioner.VolumeSpec) (provisioner.VolumeInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if existing, ok := f.volumes[spec.SandboxID]; ok {
		existing.Created = false
		return existing, nil
	}
	info := provisioner.VolumeInfo{
		SandboxID:   spec.SandboxID,
		VolumeName:  "bench-" + spec.SandboxID,
		FSUUID:      "fsuuid-" + testSHA256Hex(spec.SandboxID)[:16],
		ImagePath:   filepath.Join(spec.DataRoot, "volumes", spec.SandboxID+".ext4"),
		MountTarget: filepath.Join(spec.DataRoot, "mounts", spec.SandboxID),
		SizeBytes:   spec.SizeBytes,
		InodeLimit:  spec.InodeLimit,
		Created:     true,
	}
	f.volumes[spec.SandboxID] = info
	return info, nil
}

func (f *fakeVolumeEnsurer) HasVolume(sandboxID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.volumes[sandboxID]
	return ok
}

type fakeRouterKeyClient struct{}

func (fakeRouterKeyClient) EnsureRouterKey(_ context.Context, sandboxID, ownerPrincipal string, cred provisioner.RuntimeCredential) (provisioner.RouterKeyResult, error) {
	if err := provisioner.ValidateRuntimeCredential(cred); err != nil {
		return provisioner.RouterKeyResult{}, err
	}
	return provisioner.RouterKeyResult{
		ProviderName:     provisioner.DefaultRouterProviderName,
		Endpoint:         provisioner.DefaultRouterURL,
		CredentialEnv:    provisioner.DefaultRouterCredentialEnv,
		CredentialFile:   "/tmp/ab-fake-" + sandboxID + ".router.key",
		CredentialDigest: testSHA256Hex("router-" + ownerPrincipal),
	}, nil
}

type fakeMemoryEnroller struct{}

func (fakeMemoryEnroller) EnrollMemory(_ context.Context, principalID, _, sandboxID string) (provisioner.MemoryEnrollment, error) {
	return provisioner.MemoryEnrollment{
		ProviderName:     provisioner.DefaultMemoryProviderName,
		Endpoint:         provisioner.DefaultMemoryURL,
		CredentialEnv:    provisioner.DefaultMemoryCredentialEnv,
		CredentialFile:   "/tmp/ab-fake-" + sandboxID + ".memory.key",
		CredentialDigest: testSHA256Hex("mem-" + principalID),
		BankID:           "bank-" + sandboxID,
	}, nil
}

type fakeForwardUnits struct {
	mu      sync.Mutex
	running map[string]int
}

func newFakeForwardUnits() *fakeForwardUnits {
	return &fakeForwardUnits{running: make(map[string]int)}
}

func (f *fakeForwardUnits) EnsureForwardUnit(_ context.Context, sandboxID, _ string, port int, cred provisioner.RuntimeCredential) error {
	if err := provisioner.ValidateRuntimeCredential(cred); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running[sandboxID] = port
	return nil
}

func (f *fakeForwardUnits) StopForwardUnit(_ context.Context, sandboxID string, cred provisioner.RuntimeCredential) error {
	if err := provisioner.ValidateRuntimeCredential(cred); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.running, sandboxID)
	return nil
}

type fakeControlClient struct {
	mu         sync.Mutex
	reloads    int
	revokeReqs []proxy.ControlRequest
}

func (c *fakeControlClient) Revoke(_ context.Context, req proxy.ControlRequest) (proxy.ControlResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revokeReqs = append(c.revokeReqs, req)
	return proxy.ControlResponse{OK: true}, nil
}

func (c *fakeControlClient) Reload(_ context.Context) (proxy.ControlResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reloads++
	return proxy.ControlResponse{OK: true}, nil
}

type fakeSandboxBackend struct {
	mu        sync.Mutex
	sandboxes map[string]sandbox.SandboxStatus
}

func newFakeSandboxBackend() *fakeSandboxBackend {
	return &fakeSandboxBackend{sandboxes: make(map[string]sandbox.SandboxStatus)}
}

func (b *fakeSandboxBackend) Name() string { return "openshell" }

func (b *fakeSandboxBackend) Ensure(_ context.Context, spec sandbox.SandboxSpec) (sandbox.EnsureResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, exists := b.sandboxes[spec.SandboxID]
	st := sandbox.SandboxStatus{
		SandboxID:   spec.SandboxID,
		State:       sandbox.StateRunning,
		Image:       spec.Image,
		ImageDigest: "sha256:" + testSHA256Hex(spec.Image),
	}
	b.sandboxes[spec.SandboxID] = st
	return sandbox.EnsureResult{Status: st, Created: !exists}, nil
}

func (b *fakeSandboxBackend) Start(_ context.Context, sandboxID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.sandboxes[sandboxID]
	if !ok {
		return sandbox.ErrNotFound
	}
	st.State = sandbox.StateRunning
	b.sandboxes[sandboxID] = st
	return nil
}

func (b *fakeSandboxBackend) Stop(_ context.Context, sandboxID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.sandboxes[sandboxID]
	if !ok {
		return sandbox.ErrNotFound
	}
	st.State = sandbox.StateStopped
	b.sandboxes[sandboxID] = st
	return nil
}

func (b *fakeSandboxBackend) Remove(_ context.Context, sandboxID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.sandboxes, sandboxID)
	return nil
}

func (b *fakeSandboxBackend) Inspect(_ context.Context, sandboxID string) (sandbox.SandboxStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.sandboxes[sandboxID]
	if !ok {
		return sandbox.SandboxStatus{}, sandbox.ErrNotFound
	}
	return st, nil
}

func (b *fakeSandboxBackend) AttachProvider(_ context.Context, sandboxID string, _ sandbox.ProviderSpec) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.sandboxes[sandboxID]; !ok {
		return sandbox.ErrNotFound
	}
	return nil
}

func (b *fakeSandboxBackend) Upgrade(_ context.Context, spec sandbox.UpgradeSpec) (sandbox.UpgradeResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.sandboxes[spec.SandboxID]
	if !ok {
		return sandbox.UpgradeResult{}, sandbox.ErrNotFound
	}
	st.Image = spec.Image
	st.ImageDigest = "sha256:" + testSHA256Hex(spec.Image)
	st.State = sandbox.StateRunning
	b.sandboxes[spec.SandboxID] = st
	return sandbox.UpgradeResult{Status: st}, nil
}

func (b *fakeSandboxBackend) Exec(_ context.Context, sandboxID string, _ sandbox.ExecSpec) (sandbox.ExecResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.sandboxes[sandboxID]; !ok {
		return sandbox.ExecResult{}, sandbox.ErrNotFound
	}
	return sandbox.ExecResult{}, nil
}

type fakeIdentitySyncer struct {
	mu      sync.Mutex
	synced  []IdentityUserSync
	deleted []string
}

func (f *fakeIdentitySyncer) SyncUser(_ context.Context, user IdentityUserSync) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.synced = append(f.synced, user)
	return nil
}

func (f *fakeIdentitySyncer) DeleteUser(_ context.Context, principalID, username string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, principalID+":"+username)
	return nil
}

type serviceTestEnv struct {
	t          *testing.T
	dir        string
	sockDir    string
	adminSock  string
	routesPath string
	store      *db.Store
	roster     *DBGrantRoster
	volumes    *fakeVolumeEnsurer
	prov       *provisioner.Provisioner
	adminSrv   *provisioner.AdminSocketServer
	rpcClient  *provisioner.UnixAdminClient
}

func newServiceTestEnv(t *testing.T) *serviceTestEnv {
	t.Helper()
	dir := t.TempDir()
	sockDir := shortTempUDSDir(t)

	store, err := db.Open(
		filepath.Join(dir, "state", "control.db"),
		db.WithMountDetector(func(string) (string, error) { return "ext4", nil }),
	)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	roster, err := NewDBGrantRoster(DBGrantRosterConfig{Store: store})
	if err != nil {
		t.Fatalf("NewDBGrantRoster: %v", err)
	}

	routesPath := filepath.Join(dir, "proxy", "routes.json")
	volumes := newFakeVolumeEnsurer()
	prov, err := provisioner.New(provisioner.Config{
		Store:               store,
		OwnersPath:          filepath.Join(dir, "provisioner", "owners.json"),
		ProviderStateDir:    filepath.Join(dir, "provisioner", "provider-state"),
		SandboxRunDirParent: filepath.Join(sockDir, "sandboxes"),
		Sandbox:             newFakeSandboxBackend(),
		Roster:              roster,
		Volumes:             volumes,
		RouterKeys:          fakeRouterKeyClient{},
		Memory:              fakeMemoryEnroller{},
		ForwardUnits:        newFakeForwardUnits(),
		Control:             &fakeControlClient{},
		Routes:              &provisioner.AtomicRouteFileWriter{Path: routesPath, Mode: 0o640},
		HostFreeBytes:       func(string) (int64, error) { return 100 << 30, nil },
		DataRoot:            filepath.Join(dir, "data"),
		MaxSandboxes:        provisioner.DefaultMaxSandboxes,
		MinHostFreeBytes:    provisioner.DefaultMinHostFreeBytes,
		BaseImage:           "anvil-bench/pi-roam-guest:v1",
		BaseImageDigest:     "sha256:" + testSHA256Hex("anvil-bench/pi-roam-guest:v1"),
		AutoEnrollMemory:    true,
		AdminHostPrincipal:  testPrincipalOperator,
		OperatorSandboxID:   "operator",
	})
	if err != nil {
		t.Fatalf("provisioner.New: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })

	adminSock := filepath.Join(sockDir, "admin.sock")
	adminSrv, err := provisioner.StartAdminSocketServer(provisioner.AdminSocketConfig{
		SocketPath:  adminSock,
		Provisioner: prov,
	})
	if err != nil {
		t.Fatalf("StartAdminSocketServer: %v", err)
	}
	t.Cleanup(func() { _ = adminSrv.Close() })

	return &serviceTestEnv{
		t:          t,
		dir:        dir,
		sockDir:    sockDir,
		adminSock:  adminSock,
		routesPath: routesPath,
		store:      store,
		roster:     roster,
		volumes:    volumes,
		prov:       prov,
		adminSrv:   adminSrv,
		rpcClient:  provisioner.NewUnixAdminClient(adminSock, 5*time.Second),
	}
}

func seedPrincipalGrant(t *testing.T, store *db.Store, principalID, username, email, role string, grants []string, disabled bool, protected bool) {
	t.Helper()
	ctx := context.Background()
	nowStr := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	disInt := 0
	if disabled {
		disInt = 1
	}
	protInt := 0
	if protected {
		protInt = 1
	}
	var emailArg any
	if email != "" {
		emailArg = email
	}
	if _, err := store.DB().ExecContext(ctx, `
		INSERT INTO principals (principal_id, username, email, role, protected, password_setup_requested, disabled, created_at)
		VALUES (?, ?, ?, ?, ?, 0, ?, ?)
		ON CONFLICT(principal_id) DO UPDATE SET
			username = excluded.username,
			email = COALESCE(excluded.email, principals.email),
			role = excluded.role,
			protected = max(principals.protected, excluded.protected),
			disabled = excluded.disabled
	`, principalID, username, emailArg, role, protInt, disInt, nowStr); err != nil {
		t.Fatalf("seed principal %s: %v", username, err)
	}
	for _, svc := range grants {
		if _, err := store.DB().ExecContext(ctx, `
			INSERT INTO grants (principal_id, service, role, granted_at)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(principal_id, service) DO UPDATE SET role = excluded.role
		`, principalID, svc, role, nowStr); err != nil {
			t.Fatalf("seed grant %s/%s: %v", username, svc, err)
		}
	}
}

// ============================================================================
// 1. BenchService round-trips over real admin.sock
// ============================================================================

func TestBenchServiceRoundTripsOverAdminSocket(t *testing.T) {
	env := newServiceTestEnv(t)
	ctx := context.Background()

	seedPrincipalGrant(t, env.store, testPrincipalOperator, "operator", "operator@example.test", "admin", []string{"bench"}, false, true)
	seedPrincipalGrant(t, env.store, testPrincipalAlice, "alice", "alice@example.test", "member", []string{"bench"}, false, false)
	seedPrincipalGrant(t, env.store, testPrincipalBob, "bob", "bob@example.test", "member", []string{"bench"}, false, false)

	// Provision Alice (Track B) and Operator (Track A).
	if _, err := env.prov.EnsureNow(ctx, testPrincipalAlice); err != nil {
		t.Fatalf("EnsureNow(alice): %v", err)
	}
	if _, err := env.prov.EnsureNow(ctx, testPrincipalOperator); err != nil {
		t.Fatalf("EnsureNow(operator): %v", err)
	}

	// Add Bob as collaborator on Alice's bench via admin.sock.
	if resp, err := env.rpcClient.Call(ctx, provisioner.AdminRequest{
		Action:         "add_collaborator",
		Actor:          testPrincipalAlice,
		SandboxID:      "alice",
		CollaboratorID: testPrincipalBob,
	}); err != nil || !resp.OK {
		t.Fatalf("add_collaborator: resp=%+v err=%v", resp, err)
	}

	// Seed a non-secret router key row for Alice.
	nowStr := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	if _, err := env.store.DB().ExecContext(ctx, `
		INSERT INTO router_keys (key_id, owner_principal, prefix, key_sha256, allowed_models_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, "rk-alice-1", testPrincipalAlice, "rk_alice_01", testSHA256Hex("router-secret-1"), `["anvil/llm.primary"]`, nowStr); err != nil {
		t.Fatalf("insert router_key: %v", err)
	}

	benchSvc, err := NewBenchService(BenchServiceConfig{
		SocketPath:            env.adminSock,
		PublicOrigin:          "https://bench.example.test",
		InternetEgressEnabled: true,
		AutoProvisionOnGet:    false,
		DeviceLoginURL:        "https://auth.example.test/device",
		AccountURL:            "https://auth.example.test/settings",
		DiskStat: func(mountTarget string) (int64, int64, int64, int64, bool) {
			if strings.HasSuffix(mountTarget, "/alice") {
				return 1 << 30, 16 << 30, 4096, 524288, true
			}
			return 0, 0, 0, 0, false
		},
	})
	if err != nil {
		t.Fatalf("NewBenchService: %v", err)
	}

	aliceCaller := api.Caller{Principal: testPrincipalAlice, Username: "alice", Role: "member"}
	bobCaller := api.Caller{Principal: testPrincipalBob, Username: "bob", Role: "member"}
	operatorCaller := api.Caller{Principal: testPrincipalOperator, Username: "operator", Role: "admin"}
	rogueCaller := api.Caller{Principal: testPrincipalRogue, Username: "rogue", Role: "member"}

	// GetMyBench for Alice (Track B)
	gotAlice, err := benchSvc.GetMyBench(ctx, aliceCaller)
	if err != nil {
		t.Fatalf("GetMyBench(alice): %v", err)
	}
	if gotAlice.SandboxID != "alice" || gotAlice.Track != provisioner.TrackGuest || gotAlice.Status != provisioner.PhaseRunning {
		t.Fatalf("unexpected alice bench: %+v", gotAlice)
	}
	if !gotAlice.Capabilities.InferenceAttached || !gotAlice.Capabilities.MemoryEnrolled || !gotAlice.Capabilities.InternetEgress {
		t.Fatalf("unexpected alice capabilities: %+v", gotAlice.Capabilities)
	}
	if !gotAlice.Runtime.UI.Capabilities.GuestInvites || gotAlice.Storage.UsedBytes != (1<<30) {
		t.Fatalf("unexpected alice runtime/storage: %+v %+v", gotAlice.Runtime, gotAlice.Storage)
	}

	// GetMyBench for Operator (Track A) -> guest_invites disabled
	gotOp, err := benchSvc.GetMyBench(ctx, operatorCaller)
	if err != nil {
		t.Fatalf("GetMyBench(operator): %v", err)
	}
	if gotOp.Track != provisioner.TrackOperator || gotOp.SandboxID != "operator" || gotOp.Runtime.UI.Capabilities.GuestInvites {
		t.Fatalf("unexpected operator bench: %+v", gotOp)
	}

	if gotOp.Storage.LimitBytes != 0 || gotOp.Storage.LimitInodes != 0 {
		t.Fatalf("operator inherited a guest quota: %+v", gotOp.Storage)
	}

	// GetMyBench for unprovisioned Rogue -> ErrNotFound (or ErrForbidden when AutoProvisionOnGet=true)
	if _, err := benchSvc.GetMyBench(ctx, rogueCaller); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("GetMyBench(rogue) err = %v, want api.ErrNotFound", err)
	}
	autoSvc, err := NewBenchService(BenchServiceConfig{
		Client:             env.rpcClient,
		PublicOrigin:       "https://bench.example.test",
		AutoProvisionOnGet: true,
	})
	if err != nil {
		t.Fatalf("NewBenchService(auto): %v", err)
	}
	if _, err := autoSvc.GetMyBench(ctx, rogueCaller); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("GetMyBench(rogue, auto) err = %v, want api.ErrForbidden", err)
	}

	// CreateInvite / ListMyBenches / RevokeInvite
	inv, err := benchSvc.CreateInvite(ctx, aliceCaller, api.CreateInviteRequest{
		Label:      "pair debug",
		TTLSeconds: 1800,
		MaxUses:    2,
	})
	if err != nil {
		t.Fatalf("CreateInvite(alice): %v", err)
	}
	if inv.InviteID == "" || !strings.HasPrefix(inv.JoinPath, "/_anvil/join/alice/") {
		t.Fatalf("unexpected invite: %+v", inv)
	}

	// Operator Track A cannot create invites (ErrForbidden)
	if _, err := benchSvc.CreateInvite(ctx, operatorCaller, api.CreateInviteRequest{}); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("CreateInvite(operator) err = %v, want api.ErrForbidden", err)
	}

	// Non-owner Bob cannot revoke Alice's invite (ErrForbidden)
	if err := benchSvc.RevokeInvite(ctx, bobCaller, inv.InviteID); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("RevokeInvite(bob on alice invite) err = %v, want api.ErrForbidden", err)
	}

	// ListMyBenches for Alice (owns alice, sees invite without raw token)
	aliceList, err := benchSvc.ListMyBenches(ctx, aliceCaller)
	if err != nil {
		t.Fatalf("ListMyBenches(alice): %v", err)
	}
	if len(aliceList.Owned) != 1 || len(aliceList.Invited) != 0 || len(aliceList.Invites) != 1 || aliceList.Invites[0].JoinPath != "" {
		t.Fatalf("unexpected alice benches list: %+v", aliceList)
	}

	// ListMyBenches for Bob (collaborator on alice, zero access to operator)
	bobList, err := benchSvc.ListMyBenches(ctx, bobCaller)
	if err != nil {
		t.Fatalf("ListMyBenches(bob): %v", err)
	}
	if len(bobList.Owned) != 0 || len(bobList.Invited) != 1 || bobList.Invited[0].SandboxID != "alice" || bobList.Invited[0].SwitchPath != "/_anvil/switch/alice" {
		t.Fatalf("unexpected bob benches list: %+v", bobList)
	}

	// ListMyBenches for Rogue -> empty lists, zero leakage
	rogueList, err := benchSvc.ListMyBenches(ctx, rogueCaller)
	if err != nil {
		t.Fatalf("ListMyBenches(rogue): %v", err)
	}
	if len(rogueList.Owned) != 0 || len(rogueList.Invited) != 0 || len(rogueList.Invites) != 0 {
		t.Fatalf("rogue must see zero benches/invites, got %+v", rogueList)
	}

	// Alice revokes her invite cleanly
	if err := benchSvc.RevokeInvite(ctx, aliceCaller, inv.InviteID); err != nil {
		t.Fatalf("RevokeInvite(alice): %v", err)
	}

	// GetMyCapabilities for Alice
	caps, err := benchSvc.GetMyCapabilities(ctx, aliceCaller)
	if err != nil {
		t.Fatalf("GetMyCapabilities(alice): %v", err)
	}
	if !caps.MemoryEnrolled || caps.MemoryBankID != "bank-alice" || len(caps.RouterKeys) != 1 || caps.RouterKeys[0].KeyID != "rk-alice-1" || caps.RouterKeys[0].Status != "active" {
		t.Fatalf("unexpected alice capabilities: %+v", caps)
	}

	// AuditRecorder + CheckRevocation + LookupUsername over admin.sock
	seq, err := benchSvc.AppendAuditEvent(ctx, db.AuditEvent{
		Actor:     testPrincipalAlice,
		Action:    "ui.view",
		SandboxID: "alice",
		Outcome:   "ok",
		Detail:    map[string]any{"tab": "bench"},
	})
	if err != nil || seq <= 0 {
		t.Fatalf("AppendAuditEvent: seq=%d err=%v", seq, err)
	}
	if revoked, _ := benchSvc.CheckRevocation(ctx, testPrincipalAlice); revoked {
		t.Fatal("expected alice not revoked")
	}
	if revoked, _ := benchSvc.CheckRevocation(ctx, "invalid-principal"); !revoked {
		t.Fatal("expected invalid principal to fail closed as revoked")
	}
	if uname := benchSvc.LookupUsername(ctx, testPrincipalAlice); uname != "alice" {
		t.Fatalf("LookupUsername(alice) = %q, want alice", uname)
	}

	// SubscribeBenchEvents streams live 6-step events when Bob provisions
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	evCh, err := benchSvc.SubscribeBenchEvents(subCtx, bobCaller, "")
	if err != nil {
		t.Fatalf("SubscribeBenchEvents(bob): %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	if _, err := env.prov.EnsureNow(ctx, testPrincipalBob); err != nil {
		t.Fatalf("EnsureNow(bob): %v", err)
	}
	var gotEvents []api.BenchEvent
	deadline := time.After(3 * time.Second)
	for len(gotEvents) < 6 {
		select {
		case ev, ok := <-evCh:
			if !ok {
				t.Fatalf("event channel closed early after %d events", len(gotEvents))
			}
			gotEvents = append(gotEvents, ev)
		case <-deadline:
			t.Fatalf("timed out waiting for 6 SSE events, got %d: %+v", len(gotEvents), gotEvents)
		}
	}
	if gotEvents[0].Step != 1 || gotEvents[5].Step != 6 || gotEvents[5].Stage != provisioner.ProvisionStageReady {
		t.Fatalf("unexpected SSE event sequence: %+v", gotEvents)
	}
	cancel()
}

// ============================================================================
// 2. AdminService round-trips, Authelia/Connect sync, & CRLF email security
// ============================================================================

func TestAdminServiceRoundTripsAndSecurityGuards(t *testing.T) {
	env := newServiceTestEnv(t)
	ctx := context.Background()

	seedPrincipalGrant(t, env.store, testPrincipalOperator, "operator", "operator@example.test", "admin", []string{"bench"}, false, true)
	if _, err := env.prov.EnsureNow(ctx, testPrincipalOperator); err != nil {
		t.Fatalf("EnsureNow(operator): %v", err)
	}

	syncer := &fakeIdentitySyncer{}
	var sentMails []string
	var mailMu sync.Mutex
	mailer, err := NewSMTPPasswordSetupMailer(SMTPPasswordSetupMailerConfig{
		Addr:         "127.0.0.1:2525",
		From:         "noreply@example.test",
		AuthOrigin:   "https://auth.example.test",
		PublicOrigin: "https://bench.example.test",
		SendFunc: func(_ context.Context, _ string, _ smtp.Auth, from string, to []string, raw []byte) error {
			mailMu.Lock()
			defer mailMu.Unlock()
			sentMails = append(sentMails, fmt.Sprintf("from=%s to=%v body=%s", from, to, string(raw)))
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewSMTPPasswordSetupMailer: %v", err)
	}

	var nextGen atomic.Int32
	adminSvc, err := NewAdminService(AdminServiceConfig{
		SocketPath:                 env.adminSock,
		ProtectedOperatorPrincipal: testPrincipalOperator,
		IdentitySync:               syncer,
		Mailer:                     mailer,
		MailFrom:                   "noreply@example.test",
		AuthOrigin:                 "https://auth.example.test",
		PublicOrigin:               "https://bench.example.test",
		EdgeStatus: func(context.Context) api.FleetEdgeStatus {
			return api.FleetEdgeStatus{TunnelHealthy: true, AutheliaHealthy: true, ProxyHealthy: true}
		},
		PrincipalIDGenerator: func() (string, error) {
			if nextGen.Add(1) == 1 {
				return testPrincipalAlice, nil
			}
			return testPrincipalCharlie, nil
		},
	})
	if err != nil {
		t.Fatalf("NewAdminService: %v", err)
	}

	adminCaller := api.Caller{Principal: testPrincipalOperator, Username: "operator", Role: "admin"}
	memberCaller := api.Caller{Principal: testPrincipalAlice, Username: "alice", Role: "member"}

	// Non-admin caller MUST fail closed with api.ErrForbidden.
	if _, err := adminSvc.ListUsers(ctx, memberCaller); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("ListUsers(member) err = %v, want ErrForbidden", err)
	}
	if _, err := adminSvc.GetFleet(ctx, memberCaller); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("GetFleet(member) err = %v, want ErrForbidden", err)
	}

	// CreateUser -> syncs Authelia/Connect, persists via admin.sock, sends CRLF-safe email.
	created, err := adminSvc.CreateUser(ctx, adminCaller, api.CreateUserRequest{
		Username:               "alice",
		Email:                  "alice@example.test",
		Role:                   "member",
		Grants:                 []string{"bench"},
		SendPasswordSetupEmail: true,
	})
	if err != nil {
		t.Fatalf("CreateUser(alice): %v", err)
	}
	if created.Principal != testPrincipalAlice || !created.PasswordSetupRequested || len(created.Grants) != 1 {
		t.Fatalf("unexpected created user: %+v", created)
	}
	mailMu.Lock()
	if len(sentMails) != 1 || !strings.Contains(sentMails[0], "To: alice@example.test\r\n") {
		t.Fatalf("expected 1 CRLF-formatted setup email, got %v", sentMails)
	}
	mailMu.Unlock()

	// Provision Alice's bench (DBGrantRoster sees the newly created grant in control.db!).
	if _, err := env.prov.EnsureNow(ctx, testPrincipalAlice); err != nil {
		t.Fatalf("EnsureNow(alice): %v", err)
	}

	// ListUsers & GetUser
	usersResp, err := adminSvc.ListUsers(ctx, adminCaller)
	if err != nil || len(usersResp.Users) != 2 {
		t.Fatalf("ListUsers = %+v err=%v", usersResp, err)
	}
	gotAlice, err := adminSvc.GetUser(ctx, adminCaller, testPrincipalAlice)
	if err != nil || gotAlice.SandboxID != "alice" {
		t.Fatalf("GetUser(alice) = %+v err=%v", gotAlice, err)
	}

	// UpdateUser: protected operator cannot be disabled or demoted
	trueVal := true
	memberRole := "member"
	if _, err := adminSvc.UpdateUser(ctx, adminCaller, testPrincipalOperator, api.UpdateUserRequest{Disabled: &trueVal}); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("UpdateUser(disable self/operator) err = %v, want ErrForbidden", err)
	}
	if _, err := adminSvc.UpdateUser(ctx, adminCaller, testPrincipalOperator, api.UpdateUserRequest{Role: &memberRole}); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("UpdateUser(demote self/operator) err = %v, want ErrForbidden", err)
	}

	// UpdateUser on Alice updates grants & syncs
	updatedAlice, err := adminSvc.UpdateUser(ctx, adminCaller, testPrincipalAlice, api.UpdateUserRequest{
		Grants:   []string{"bench", "router"},
		HasGrant: true,
	})
	if err != nil || len(updatedAlice.Grants) != 2 {
		t.Fatalf("UpdateUser(alice) = %+v err=%v", updatedAlice, err)
	}

	// Approvals: insert pending approval and test decline -> deny translation and approve.
	nowStr := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	if _, err := env.store.DB().ExecContext(ctx, `
		INSERT INTO router_approvals (approval_id, principal_id, requested_models_json, status, requested_at)
		VALUES ('apr-1', ?, '["anvil/llm.primary"]', 'pending', ?),
		       ('apr-2', ?, '["anvil/llm.secondary"]', 'pending', ?)
	`, testPrincipalAlice, nowStr, testPrincipalAlice, nowStr); err != nil {
		t.Fatalf("insert approvals: %v", err)
	}
	aprList, err := adminSvc.ListApprovals(ctx, adminCaller)
	if err != nil || len(aprList.Approvals) != 2 {
		t.Fatalf("ListApprovals = %+v err=%v", aprList, err)
	}
	decApproved, err := adminSvc.DecideApproval(ctx, adminCaller, "apr-1", api.ApprovalDecisionRequest{
		Decision:       "approve",
		ApprovedModels: []string{"anvil/llm.primary"},
	})
	if err != nil || decApproved.Status != "approved" {
		t.Fatalf("DecideApproval(approve) = %+v err=%v", decApproved, err)
	}
	decDeclined, err := adminSvc.DecideApproval(ctx, adminCaller, "apr-2", api.ApprovalDecisionRequest{
		Decision: "decline",
		Reason:   "policy",
	})
	if err != nil || decDeclined.Status != "denied" || decDeclined.Reason != "" {
		t.Fatalf("DecideApproval(decline) = %+v err=%v", decDeclined, err)
	}

	// GetFleet
	fleet, err := adminSvc.GetFleet(ctx, adminCaller)
	if err != nil || !fleet.Edge.ProvisionerHealthy || !fleet.Edge.TunnelHealthy || fleet.Capacity.ActiveGuests != 1 || fleet.Edge.TelemetryUnavailable || len(fleet.Sandboxes) != 1 || fleet.Sandboxes[0].SandboxID != "alice" {
		t.Fatalf("GetFleet = %+v err=%v", fleet, err)
	}

	// SandboxAction: confirm=false fails closed; restart rejected (not in control-api contract); stop/start/upgrade/revoke succeed; operator revoke forbidden.
	if _, err := adminSvc.SandboxAction(ctx, adminCaller, "alice", api.SandboxActionRequest{Action: "stop", Confirm: false}); !errors.Is(err, api.ErrInvalidInput) {
		t.Fatalf("SandboxAction(confirm=false) err = %v, want ErrInvalidInput", err)
	}
	if _, err := adminSvc.SandboxAction(ctx, adminCaller, "alice", api.SandboxActionRequest{Action: "restart", Confirm: true}); !errors.Is(err, api.ErrInvalidInput) {
		t.Fatalf("SandboxAction(restart) err = %v, want ErrInvalidInput", err)
	}
	if _, err := adminSvc.SandboxAction(ctx, adminCaller, "operator", api.SandboxActionRequest{Action: "revoke", Confirm: true}); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("SandboxAction(revoke operator) err = %v, want ErrForbidden", err)
	}
	stopRes, err := adminSvc.SandboxAction(ctx, adminCaller, "alice", api.SandboxActionRequest{Action: "stop", Confirm: true})
	if err != nil || stopRes.Status != provisioner.PhaseRevoked {
		t.Fatalf("SandboxAction(stop) = %+v err=%v", stopRes, err)
	}
	startRes, err := adminSvc.SandboxAction(ctx, adminCaller, "alice", api.SandboxActionRequest{Action: "start", Confirm: true})
	if err != nil || startRes.Status != provisioner.PhaseRunning {
		t.Fatalf("SandboxAction(start) = %+v err=%v", startRes, err)
	}
	upRes, err := adminSvc.SandboxAction(ctx, adminCaller, "alice", api.SandboxActionRequest{Action: "upgrade", Confirm: true})
	if err != nil || upRes.Status != "up_to_date" {
		t.Fatalf("SandboxAction(upgrade current) = %+v err=%v", upRes, err)
	}
	revRes, err := adminSvc.SandboxAction(ctx, adminCaller, "alice", api.SandboxActionRequest{Action: "revoke", Confirm: true})
	if err != nil || revRes.Status != provisioner.PhaseRevoked || !env.volumes.HasVolume("alice") {
		t.Fatalf("SandboxAction(revoke) = %+v err=%v hasVol=%v", revRes, err, env.volumes.HasVolume("alice"))
	}

	// DeleteUser: mismatch confirmation -> ErrConfirmationMismatch; operator -> ErrForbidden; valid -> succeeds & preserves volume.
	if err := adminSvc.DeleteUser(ctx, adminCaller, testPrincipalAlice, "wrong-name"); !errors.Is(err, api.ErrConfirmationMismatch) {
		t.Fatalf("DeleteUser(mismatch) err = %v, want ErrConfirmationMismatch", err)
	}
	if err := adminSvc.DeleteUser(ctx, adminCaller, testPrincipalOperator, "operator"); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("DeleteUser(operator) err = %v, want ErrForbidden", err)
	}
	if err := adminSvc.DeleteUser(ctx, adminCaller, testPrincipalAlice, "alice"); err != nil {
		t.Fatalf("DeleteUser(alice): %v", err)
	}
	if !env.volumes.HasVolume("alice") {
		t.Fatal("DeleteUser must preserve persistent ext4 volume")
	}
	syncer.mu.Lock()
	if len(syncer.synced) < 2 || len(syncer.deleted) != 1 || syncer.deleted[0] != testPrincipalAlice+":alice" {
		t.Fatalf("unexpected identity sync calls: synced=%d deleted=%v", len(syncer.synced), syncer.deleted)
	}
	syncer.mu.Unlock()
}

func TestEmailCRLFInjectionRejectedFailClosedZeroSecretLeakage(t *testing.T) {
	pwDir := t.TempDir()
	pwPath := filepath.Join(pwDir, "smtp.pass")
	secretValue := "super-secret-smtp-credential-98765"
	if err := os.WriteFile(pwPath, []byte(secretValue+"\n"), 0o600); err != nil {
		t.Fatalf("write smtp pass: %v", err)
	}

	var sendCalls atomic.Int32
	mailer, err := NewSMTPPasswordSetupMailer(SMTPPasswordSetupMailerConfig{
		Addr:         "127.0.0.1:2525",
		From:         "noreply@example.test",
		AuthOrigin:   "https://auth.example.test",
		PublicOrigin: "https://bench.example.test",
		Username:     "smtp-user",
		PasswordFile: pwPath,
		SendFunc: func(_ context.Context, _ string, _ smtp.Auth, _ string, _ []string, _ []byte) error {
			sendCalls.Add(1)
			return fmt.Errorf("dial failed with %s", secretValue)
		},
	})
	if err != nil {
		t.Fatalf("NewSMTPPasswordSetupMailer: %v", err)
	}

	cases := []struct {
		name string
		msg  PasswordSetupEmail
	}{
		{
			name: "CR in To",
			msg:  PasswordSetupEmail{From: "noreply@example.test", To: "alice@example.test\rBcc: eve@example.test", Username: "alice"},
		},
		{
			name: "LF in To",
			msg:  PasswordSetupEmail{From: "noreply@example.test", To: "alice@example.test\nBcc: eve@example.test", Username: "alice"},
		},
		{
			name: "NUL in To",
			msg:  PasswordSetupEmail{From: "noreply@example.test", To: "alice@example.test\x00", Username: "alice"},
		},
		{
			name: "CRLF in From",
			msg:  PasswordSetupEmail{From: "noreply@example.test\r\nX-Injected: 1", To: "alice@example.test", Username: "alice"},
		},
		{
			name: "CRLF in Subject",
			msg:  PasswordSetupEmail{From: "noreply@example.test", To: "alice@example.test", Subject: "Hello\r\nBcc: eve@example.test", Username: "alice"},
		},
		{
			name: "NUL in Subject",
			msg:  PasswordSetupEmail{From: "noreply@example.test", To: "alice@example.test", Subject: "Setup\x00", Username: "alice"},
		},
		{
			name: "CRLF in ExtraHeader value",
			msg: PasswordSetupEmail{
				From:         "noreply@example.test",
				To:           "alice@example.test",
				Username:     "alice",
				ExtraHeaders: map[string]string{"X-Tenant": "acme\r\nBcc: eve@example.test"},
			},
		},
		{
			name: "LF in ExtraHeader name",
			msg: PasswordSetupEmail{
				From:         "noreply@example.test",
				To:           "alice@example.test",
				Username:     "alice",
				ExtraHeaders: map[string]string{"X-Bad\nHeader": "ok"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mailer.SendPasswordSetup(context.Background(), tc.msg)
			if !errors.Is(err, ErrEmailHeaderInjection) || !errors.Is(err, api.ErrInvalidInput) {
				t.Fatalf("expected ErrEmailHeaderInjection + ErrInvalidInput, got %v", err)
			}
			if strings.Contains(err.Error(), secretValue) {
				t.Fatalf("error leaked SMTP secret: %v", err)
			}
		})
	}
	if sendCalls.Load() != 0 {
		t.Fatalf("SMTP send must never be called on rejected headers, got %d calls", sendCalls.Load())
	}

	// Transport error must also never leak the SMTP password.
	err = mailer.SendPasswordSetup(context.Background(), PasswordSetupEmail{
		To:       "alice@example.test",
		Username: "alice",
	})
	if !errors.Is(err, api.ErrBackendUnavailable) {
		t.Fatalf("expected ErrBackendUnavailable on transport error, got %v", err)
	}
	if strings.Contains(err.Error(), secretValue) {
		t.Fatalf("transport error leaked SMTP secret: %v", err)
	}

	// Also verify AdminService.CreateUser rejects CRLF email before mutating state.
	env := newServiceTestEnv(t)
	adminSvc, err := NewAdminService(AdminServiceConfig{
		Client: env.rpcClient,
		Mailer: mailer,
	})
	if err != nil {
		t.Fatalf("NewAdminService: %v", err)
	}
	adminCaller := api.Caller{Principal: testPrincipalOperator, Username: "operator", Role: "admin"}
	_, err = adminSvc.CreateUser(context.Background(), adminCaller, api.CreateUserRequest{
		Username:               "evil",
		Email:                  "evil@example.test\r\nBcc: attacker@example.test",
		Role:                   "member",
		Grants:                 []string{"bench"},
		SendPasswordSetupEmail: true,
	})
	if !errors.Is(err, ErrEmailHeaderInjection) || !errors.Is(err, api.ErrInvalidInput) {
		t.Fatalf("CreateUser(CRLF email) = %v, want ErrEmailHeaderInjection", err)
	}
}

func TestCommandIdentitySyncerNoShell(t *testing.T) {
	var calls []string
	syncer := &CommandIdentitySyncer{
		AutheliaSyncBinary: "/usr/local/bin/authelia-sync",
		AutheliaSyncArgs:   []string{"--apply"},
		ConnectSyncBinary:  "/usr/local/bin/connect-sync",
		ConnectSyncArgs:    []string{"--grants"},
		Runner: func(_ context.Context, name string, args []string, stdin []byte) error {
			calls = append(calls, name+" "+strings.Join(args, " ")+" "+string(stdin))
			return nil
		},
	}

	err := syncer.SyncUser(context.Background(), IdentityUserSync{
		PrincipalID: testPrincipalAlice,
		Username:    "alice",
		Email:       "alice@example.test",
		Role:        "member",
		Grants:      []string{"bench"},
	})
	if err != nil {
		t.Fatalf("SyncUser: %v", err)
	}
	if err := syncer.DeleteUser(context.Background(), testPrincipalAlice, "alice"); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if len(calls) != 4 {
		t.Fatalf("expected 4 sync invocations (2 upsert + 2 delete), got %d", len(calls))
	}
}

// ============================================================================
// 3. RouteResolver (Track B vs Track A UDS paths + strict authorization)
// ============================================================================

func TestRouteResolverTrackBTrackAAndAuthorization(t *testing.T) {
	env := newServiceTestEnv(t)
	ctx := context.Background()

	seedPrincipalGrant(t, env.store, testPrincipalOperator, "operator", "operator@example.test", "admin", []string{"bench"}, false, true)
	seedPrincipalGrant(t, env.store, testPrincipalAlice, "alice", "alice@example.test", "member", []string{"bench"}, false, false)
	seedPrincipalGrant(t, env.store, testPrincipalBob, "bob", "bob@example.test", "member", []string{"bench"}, false, false)

	if _, err := env.prov.EnsureNow(ctx, testPrincipalAlice); err != nil {
		t.Fatalf("EnsureNow(alice): %v", err)
	}
	if _, err := env.prov.EnsureNow(ctx, testPrincipalOperator); err != nil {
		t.Fatalf("EnsureNow(operator): %v", err)
	}
	if resp, err := env.rpcClient.Call(ctx, provisioner.AdminRequest{
		Action:         "add_collaborator",
		Actor:          testPrincipalAlice,
		SandboxID:      "alice",
		CollaboratorID: testPrincipalBob,
	}); err != nil || !resp.OK {
		t.Fatalf("add_collaborator: %+v err=%v", resp, err)
	}

	resolver, err := NewRouteResolver(RouteResolverConfig{
		Client:     env.rpcClient,
		SocketRoot: "/run/anvil-bench",
	})
	if err != nil {
		t.Fatalf("NewRouteResolver: %v", err)
	}

	aliceCaller := swarmbridge.Caller{Principal: testPrincipalAlice, Username: "alice", Role: "member"}
	bobCaller := swarmbridge.Caller{Principal: testPrincipalBob, Username: "bob", Role: "member"}
	opCaller := swarmbridge.Caller{Principal: testPrincipalOperator, Username: "operator", Role: "admin"}
	opMemberRole := swarmbridge.Caller{Principal: testPrincipalOperator, Username: "operator", Role: "member"}
	rogueCaller := swarmbridge.Caller{Principal: testPrincipalRogue, Username: "rogue", Role: "member"}

	// 1. Track B owner (default own bench & explicit sandbox_id)
	routeAlice, err := resolver.Resolve(ctx, aliceCaller, "")
	if err != nil {
		t.Fatalf("Resolve(alice, ''): %v", err)
	}
	if routeAlice.SandboxID != "alice" ||
		routeAlice.OwnerPrincipal != testPrincipalAlice ||
		routeAlice.StateUpstream != "unix:///run/anvil-bench/sandboxes/alice/state.sock" ||
		routeAlice.SwarmUpstream != "unix:///run/anvil-bench/sandboxes/alice/swarm.sock" {
		t.Fatalf("unexpected Track B owner route: %+v", routeAlice)
	}

	// 2. Track B authorized collaborator
	routeBob, err := resolver.Resolve(ctx, bobCaller, "alice")
	if err != nil {
		t.Fatalf("Resolve(bob, alice): %v", err)
	}
	if routeBob.StateUpstream != "unix:///run/anvil-bench/sandboxes/alice/state.sock" ||
		routeBob.SwarmUpstream != "unix:///run/anvil-bench/sandboxes/alice/swarm.sock" {
		t.Fatalf("unexpected Track B collaborator route: %+v", routeBob)
	}

	// 3. Track A singleton operator bench (admin role required)
	routeOp, err := resolver.Resolve(ctx, opCaller, "")
	if err != nil {
		t.Fatalf("Resolve(operator, ''): %v", err)
	}
	if routeOp.SandboxID != "operator" ||
		routeOp.StateUpstream != "unix:///run/anvil-bench/operator/state.sock" ||
		routeOp.SwarmUpstream != "unix:///run/anvil-bench/operator/swarm.sock" {
		t.Fatalf("unexpected Track A operator route: %+v", routeOp)
	}

	// Track A with non-admin role MUST fail closed with ErrForbidden.
	if _, err := resolver.Resolve(ctx, opMemberRole, "operator"); !errors.Is(err, swarmbridge.ErrForbidden) {
		t.Fatalf("Resolve(operator as member) err = %v, want ErrForbidden", err)
	}

	// 4. Unauthorized / cross-tenant / unknown / invalid callers ALL fail closed with ErrForbidden.
	for _, tc := range []struct {
		name    string
		caller  swarmbridge.Caller
		benchID string
		wantErr error
	}{
		{"rogue targeting alice", rogueCaller, "alice", swarmbridge.ErrForbidden},
		{"rogue targeting operator", rogueCaller, "operator", swarmbridge.ErrForbidden},
		{"alice targeting operator", aliceCaller, "operator", swarmbridge.ErrForbidden},
		{"rogue targeting missing", rogueCaller, "nonexistent", swarmbridge.ErrForbidden},
		{"path traversal benchID", aliceCaller, "../operator", swarmbridge.ErrForbidden},
		{"empty caller principal", swarmbridge.Caller{}, "alice", swarmbridge.ErrUnauthenticated},
	} {
		if _, err := resolver.Resolve(ctx, tc.caller, tc.benchID); !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.wantErr)
		}
	}

	// 5. Stopped bench: authorized owner receives ErrBenchStopped, unauthorized rogue STILL receives ErrForbidden.
	if resp, err := env.rpcClient.Call(ctx, provisioner.AdminRequest{
		Action:    "stop_bench",
		Actor:     testPrincipalOperator,
		SandboxID: "alice",
	}); err != nil || !resp.OK {
		t.Fatalf("stop_bench(alice): %+v err=%v", resp, err)
	}
	if _, err := resolver.Resolve(ctx, aliceCaller, "alice"); !errors.Is(err, swarmbridge.ErrBenchStopped) {
		t.Fatalf("Resolve(alice stopped) err = %v, want ErrBenchStopped", err)
	}
	if _, err := resolver.Resolve(ctx, rogueCaller, "alice"); !errors.Is(err, swarmbridge.ErrForbidden) {
		t.Fatalf("Resolve(rogue on stopped alice) err = %v, want ErrForbidden (no phase oracle)", err)
	}

	// 6. Configurable SocketRoot + FileRouteReader fallback mode.
	fileResolver, err := NewRouteResolver(RouteResolverConfig{
		RouteReader: FileRouteReader(env.routesPath),
		SocketRoot:  env.sockDir,
	})
	if err != nil {
		t.Fatalf("NewRouteResolver(file): %v", err)
	}
	opCaller.ChannelID = "general"
	opFileRoute, err := fileResolver.Resolve(ctx, opCaller, "operator")
	if err != nil {
		t.Fatalf("fileResolver.Resolve(operator): %v", err)
	}
	wantState := "unix://" + filepath.Join(env.sockDir, "operator", "state.sock")
	wantSwarm := "unix://" + filepath.Join(env.sockDir, "operator", "swarm.sock")
	if opFileRoute.StateUpstream != wantState || opFileRoute.SwarmUpstream != wantSwarm || opFileRoute.ChannelParticipants != "bench" {
		t.Fatalf("fileResolver operator route = %+v, want %s / %s", opFileRoute, wantState, wantSwarm)
	}
	if _, err := fileResolver.Resolve(ctx, rogueCaller, "operator"); !errors.Is(err, swarmbridge.ErrForbidden) {
		t.Fatalf("fileResolver(rogue) err = %v, want ErrForbidden", err)
	}
}

// ============================================================================
// 4. Provisioner adapters: DBGrantRoster, StorageVolumeEnsurer,
//    OfflineIdentityLayerBuilder, HTTPMemoryEnroller
// ============================================================================

func TestDBGrantRosterFailClosedAndDeduplication(t *testing.T) {
	dir := t.TempDir()
	store, err := db.Open(
		filepath.Join(dir, "control.db"),
		db.WithMountDetector(func(string) (string, error) { return "ext4", nil }),
	)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	seedPrincipalGrant(t, store, testPrincipalOperator, "operator", "operator@example.test", "admin", []string{"bench", "bench:admin"}, false, true)
	seedPrincipalGrant(t, store, testPrincipalAlice, "alice", "alice@example.test", "member", []string{"bench"}, false, false)
	seedPrincipalGrant(t, store, testPrincipalBob, "bob", "bob@example.test", "member", []string{"bench"}, true, false)               // disabled
	seedPrincipalGrant(t, store, testPrincipalCharlie, "charlie", "charlie@example.test", "member", []string{"router"}, false, false) // no bench grant

	// Attempt to elevate a member principal via a direct bench:admin grant row -> must stay member!
	nowStr := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	if _, err := store.DB().ExecContext(context.Background(), `
		INSERT INTO grants (principal_id, service, role, granted_at)
		VALUES (?, 'bench:admin', 'admin', ?)
	`, testPrincipalAlice, nowStr); err != nil {
		t.Fatalf("insert extra grant: %v", err)
	}

	roster, err := NewDBGrantRoster(DBGrantRosterConfig{Store: store})
	if err != nil {
		t.Fatalf("NewDBGrantRoster: %v", err)
	}

	grants, err := roster.ListGrants(context.Background())
	if err != nil {
		t.Fatalf("ListGrants: %v", err)
	}
	if len(grants) != 2 {
		t.Fatalf("expected exactly 2 active deduplicated grants (operator, alice), got %+v", grants)
	}
	bySub := map[string]provisioner.Grant{}
	for _, g := range grants {
		bySub[g.PrincipalID] = g
	}
	if bySub[testPrincipalOperator].Role != "admin" {
		t.Fatalf("operator role = %q, want admin", bySub[testPrincipalOperator].Role)
	}
	if bySub[testPrincipalAlice].Role != "member" {
		t.Fatalf("member principal must never elevate to admin, got %+v", bySub[testPrincipalAlice])
	}

	// Disabled, ungranted, and unknown principals fail closed with ErrNotGranted.
	for _, sub := range []string{testPrincipalBob, testPrincipalCharlie, testPrincipalRogue, "bad-id"} {
		if _, err := roster.CheckGrant(context.Background(), sub); !errors.Is(err, provisioner.ErrNotGranted) {
			t.Errorf("CheckGrant(%q) err = %v, want ErrNotGranted", sub, err)
		}
	}
}

type fakeStorageSystemOps struct {
	mu        sync.Mutex
	freeBytes int64
	mounted   map[string]storage.MountInfo
	fsuuid    string
}

func (f *fakeStorageSystemOps) FreeBytes(_ context.Context, _ string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.freeBytes, nil
}

func (f *fakeStorageSystemOps) RunCommand(_ context.Context, name string, args ...string) ([]byte, error) {
	switch name {
	case "truncate":
		if len(args) == 3 && args[0] == "-s" {
			size, err := strconv.ParseInt(args[1], 10, 64)
			if err != nil {
				return nil, err
			}
			return nil, os.Truncate(args[2], size)
		}
		return nil, nil
	case "mkfs.ext4":
		return []byte("mke2fs ok\n"), nil
	case "blkid":
		return []byte("TYPE=ext4\nUUID=" + f.fsuuid + "\n"), nil
	case "dumpe2fs":
		return []byte("Inode count: 524288\nBlock count: 4194304\nBlock size: 4096\nBlocks per group: 32768\nInode size: 256\n"), nil
	case "mount":
		target := args[len(args)-1]
		source := args[len(args)-2]
		f.mu.Lock()
		f.mounted[target] = storage.MountInfo{
			Mounted: true,
			FSType:  "ext4",
			Source:  source,
			Options: "rw,nosuid,nodev",
		}
		f.mu.Unlock()
		return nil, nil
	case "docker":
		if len(args) >= 2 && args[0] == "volume" && args[1] == "inspect" {
			return nil, errors.New("not found")
		}
		return []byte("ok\n"), nil
	default:
		return nil, nil
	}
}

func (f *fakeStorageSystemOps) IsMounted(_ context.Context, mountTarget string) (storage.MountInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.mounted[mountTarget], nil
}

func (f *fakeStorageSystemOps) UnitActiveState(_ context.Context, _ string) (string, error) {
	return "active", nil
}

func (f *fakeStorageSystemOps) RemoveUnitFile(_ context.Context, _ string) error { return nil }
func (f *fakeStorageSystemOps) DaemonReload(_ context.Context) error             { return nil }

func TestStorageVolumeEnsurerWrapsManager(t *testing.T) {
	dir := t.TempDir()
	dataRoot := filepath.Join(dir, "data")
	ownersPath := filepath.Join(dir, "owners.json")

	sys := &fakeStorageSystemOps{
		freeBytes: 100 << 30,
		mounted:   make(map[string]storage.MountInfo),
		fsuuid:    "11111111-2222-3333-4444-555555555555",
	}
	ensurer, err := NewStorageVolumeEnsurer(StorageVolumeEnsurerConfig{
		Manager:          storage.NewManager(sys),
		DataRoot:         dataRoot,
		OwnersPath:       ownersPath,
		MinHostFreeBytes: storage.DefaultMinHostFreeBytes,
	})
	if err != nil {
		t.Fatalf("NewStorageVolumeEnsurer: %v", err)
	}

	info, err := ensurer.EnsureVolume(context.Background(), provisioner.VolumeSpec{
		SandboxID:      "alice",
		OwnerPrincipal: testPrincipalAlice,
		DataRoot:       dataRoot,
		SizeBytes:      storage.DefaultVolumeSizeBytes,
		InodeLimit:     storage.DefaultVolumeInodeLimit,
	})
	if err != nil {
		t.Fatalf("EnsureVolume(alice): %v", err)
	}
	if !info.Created || info.VolumeName != "bench-alice" || info.FSUUID != sys.fsuuid {
		t.Fatalf("unexpected volume info: %+v", info)
	}

	// Ownership conflict maps cleanly to provisioner.ErrOwnershipConflict.
	_, err = ensurer.EnsureVolume(context.Background(), provisioner.VolumeSpec{
		SandboxID:      "alice",
		OwnerPrincipal: testPrincipalBob,
		DataRoot:       dataRoot,
		SizeBytes:      storage.DefaultVolumeSizeBytes,
		InodeLimit:     storage.DefaultVolumeInodeLimit,
	})
	if !errors.Is(err, provisioner.ErrOwnershipConflict) {
		t.Fatalf("EnsureVolume(wrong owner) err = %v, want provisioner.ErrOwnershipConflict", err)
	}

	// Insufficient disk space maps cleanly to provisioner.ErrInsufficientDiskSpace.
	sys.mu.Lock()
	sys.freeBytes = 1 << 30
	sys.mu.Unlock()
	_, err = ensurer.EnsureVolume(context.Background(), provisioner.VolumeSpec{
		SandboxID:      "bob",
		OwnerPrincipal: testPrincipalBob,
		DataRoot:       dataRoot,
		SizeBytes:      storage.DefaultVolumeSizeBytes,
		InodeLimit:     storage.DefaultVolumeInodeLimit,
	})
	if !errors.Is(err, provisioner.ErrInsufficientDiskSpace) {
		t.Fatalf("EnsureVolume(low space) err = %v, want provisioner.ErrInsufficientDiskSpace", err)
	}
}

type recordingCmdRunner struct {
	mu                sync.Mutex
	reqs              []sandbox.CommandRequest
	stagedSandboxJSON []byte
	stagedPubKeyPEM   []byte
	stagedDockerfile  []byte
	inspectDigest     string
}

func (r *recordingCmdRunner) Run(_ context.Context, req sandbox.CommandRequest) (sandbox.CommandResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, req)
	if len(req.Args) > 0 && req.Args[0] == "build" {
		stageDir := req.Args[len(req.Args)-1]
		r.stagedSandboxJSON, _ = os.ReadFile(filepath.Join(stageDir, "sandbox.json"))
		r.stagedPubKeyPEM, _ = os.ReadFile(filepath.Join(stageDir, "roam-proxy.pub"))
		r.stagedDockerfile, _ = os.ReadFile(filepath.Join(stageDir, "Dockerfile"))
		return sandbox.CommandResult{Stdout: []byte("built\n")}, nil
	}
	if len(req.Args) > 1 && req.Args[0] == "image" && req.Args[1] == "inspect" {
		return sandbox.CommandResult{Stdout: []byte(r.inspectDigest + "\n")}, nil
	}
	return sandbox.CommandResult{}, nil
}

func TestOfflineIdentityLayerBuilderNoSecretsAndKeyValidation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE" + " KEY", Bytes: privDER})

	// Must refuse private key material fail-closed.
	if _, err := NewOfflineIdentityLayerBuilder(OfflineIdentityLayerBuilderConfig{PublicKeyPEM: privPEM}); err == nil {
		t.Fatal("expected NewOfflineIdentityLayerBuilder to reject private key PEM")
	}

	runner := &recordingCmdRunner{inspectDigest: "sha256:" + testSHA256Hex("layer-alice")}
	builder, err := NewOfflineIdentityLayerBuilder(OfflineIdentityLayerBuilderConfig{
		PublicKeyPEM: pubPEM,
		Runner:       runner,
		StageRoot:    t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewOfflineIdentityLayerBuilder: %v", err)
	}

	res, err := builder.EnsureIdentityLayer(context.Background(), provisioner.IdentityLayerSpec{
		SandboxID:      "alice",
		OwnerPrincipal: testPrincipalAlice,
		OwnerUsername:  "alice",
		PublicOrigin:   "https://bench.example.test",
		BaseImage:      "anvil-bench/pi-roam-guest:v1",
		AdminOnly:      false,
	})
	if err != nil {
		t.Fatalf("EnsureIdentityLayer: %v", err)
	}
	if !strings.HasPrefix(res.ImageRef, "anvil-bench-identity/alice:") || res.ImageDigest != runner.inspectDigest {
		t.Fatalf("unexpected layer result: %+v", res)
	}

	// Verify offline --network=none build flag and strictly non-secret staged files.
	if len(runner.reqs) != 2 || !containsString(runner.reqs[0].Args, "--network=none") {
		t.Fatalf("expected offline docker build + inspect, got %+v", runner.reqs)
	}
	if !bytes.Equal(bytes.TrimSpace(runner.stagedPubKeyPEM), bytes.TrimSpace(pubPEM)) {
		t.Fatal("staged roam-proxy.pub does not match canonical Ed25519 SPKI public key")
	}
	var parsed map[string]any
	if err := json.Unmarshal(runner.stagedSandboxJSON, &parsed); err != nil {
		t.Fatalf("parse staged sandbox.json: %v", err)
	}
	if len(parsed) != 5 || parsed["sandbox_id"] != "alice" || parsed["owner_principal"] != testPrincipalAlice || parsed["public_origin"] != "https://bench.example.test" {
		t.Fatalf("unexpected staged sandbox.json: %+v", parsed)
	}

	// Reject Dockerfile injection in BaseImage.
	if _, err := builder.EnsureIdentityLayer(context.Background(), provisioner.IdentityLayerSpec{
		SandboxID:      "alice",
		OwnerPrincipal: testPrincipalAlice,
		OwnerUsername:  "alice",
		PublicOrigin:   "https://bench.example.test",
		BaseImage:      "base:v1\nRUN id",
	}); err == nil {
		t.Fatal("expected BaseImage with newline injection to fail closed")
	}
}

func TestHTTPMemoryEnrollerLoopbackValidationAndKeyPersistence(t *testing.T) {
	// Reject non-loopback and hostname URLs fail-closed.
	for _, badURL := range []string{
		"http://198.51.100.10:8888",
		"http://router.example.test:8888",
		"https://127.0.0.1:8888",
		"http://127.0.0.1:8888/extra",
	} {
		if _, err := NewHTTPMemoryEnroller(HTTPMemoryEnrollerConfig{BaseURL: badURL}); err == nil {
			t.Errorf("expected BaseURL %q to be rejected", badURL)
		}
	}

	keyDir := t.TempDir()
	adminTokPath := filepath.Join(t.TempDir(), "memory-admin.token")
	adminTokSecret := "admin-mem-token-99887766"
	if err := os.WriteFile(adminTokPath, []byte(adminTokSecret+"\n"), 0o600); err != nil {
		t.Fatalf("write admin token: %v", err)
	}

	mintedKey := "minted-personal-memory-key-123456"
	var sawAuth string
	var statusCode atomic.Int32
	statusCode.Store(http.StatusOK)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		code := int(statusCode.Load())
		if code == http.StatusFound {
			w.Header().Set("Location", "http://198.51.100.10:9999/")
			w.WriteHeader(http.StatusFound)
			return
		}
		if code != http.StatusOK {
			w.WriteHeader(code)
			_, _ = w.Write([]byte("internal secret " + adminTokSecret))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"bank_id": "mem-alice-01",
			"api_key": mintedKey,
		})
	}))
	defer srv.Close()

	var chownCalls int
	enroller, err := NewHTTPMemoryEnroller(HTTPMemoryEnrollerConfig{
		BaseURL:        srv.URL,
		AdminTokenFile: adminTokPath,
		KeyDir:         keyDir,
		Timeout:        3 * time.Second,
		ChownFunc: func(_ string, uid, gid int) error {
			if uid != 0 || gid != 0 {
				t.Errorf("expected chown 0:0, got %d:%d", uid, gid)
			}
			chownCalls++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPMemoryEnroller: %v", err)
	}

	res, err := enroller.EnrollMemory(context.Background(), testPrincipalAlice, "alice", "alice")
	if err != nil {
		t.Fatalf("EnrollMemory: %v", err)
	}
	if sawAuth != "Bearer "+adminTokSecret {
		t.Fatalf("Authorization header = %q, want Bearer token", sawAuth)
	}
	if res.BankID != "mem-alice-01" || res.CredentialDigest != testSHA256Hex(mintedKey) {
		t.Fatalf("unexpected MemoryEnrollment: %+v", res)
	}
	if strings.Contains(res.CredentialDigest, mintedKey) || strings.Contains(res.BankID, mintedKey) {
		t.Fatal("raw memory key leaked into MemoryEnrollment metadata")
	}
	if chownCalls == 0 {
		t.Fatal("expected 0:0 chown on persisted key file")
	}
	fi, err := os.Stat(res.CredentialFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key file at %q, got info=%v err=%v", res.CredentialFile, fi, err)
	}
	keyBytes, err := os.ReadFile(res.CredentialFile)
	if err != nil || strings.TrimSpace(string(keyBytes)) != mintedKey {
		t.Fatalf("unexpected persisted key file content")
	}

	// Redirects MUST be rejected with ErrMemoryDeferred (never followed).
	statusCode.Store(http.StatusFound)
	if _, err := enroller.EnrollMemory(context.Background(), testPrincipalAlice, "alice", "alice"); !errors.Is(err, provisioner.ErrMemoryDeferred) {
		t.Fatalf("redirect err = %v, want ErrMemoryDeferred", err)
	}

	// Upstream 503 returns ErrMemoryDeferred and NEVER leaks response body secrets.
	statusCode.Store(http.StatusServiceUnavailable)
	_, err = enroller.EnrollMemory(context.Background(), testPrincipalAlice, "alice", "alice")
	if !errors.Is(err, provisioner.ErrMemoryDeferred) {
		t.Fatalf("503 err = %v, want ErrMemoryDeferred", err)
	}
	if strings.Contains(err.Error(), adminTokSecret) {
		t.Fatalf("error leaked secret from upstream body: %v", err)
	}
}

// ============================================================================
// 5. Round-1 anvil-review regression tests (F1-F12)
// ============================================================================

func TestHTTPMemoryEnrollerRejectsArbitraryCredentialFile(t *testing.T) {
	outsideDir := t.TempDir()
	evilTarget := filepath.Join(outsideDir, "should-not-exist.key")
	keyDir := t.TempDir()
	containedTarget := filepath.Join(keyDir, "alice.memory.key")

	var respBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(respBody.Load().(string)))
	}))
	defer srv.Close()

	// F1a: KeyDir empty + server returns raw api_key and arbitrary credential_file -> MUST fail closed and NOT write file.
	respBody.Store(fmt.Sprintf(`{"bank_id":"mem-alice-01","api_key":"minted-key-123","credential_file":%q}`, evilTarget))
	enrollerNoDir, err := NewHTTPMemoryEnroller(HTTPMemoryEnrollerConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewHTTPMemoryEnroller(no keyDir): %v", err)
	}
	if _, err := enrollerNoDir.EnrollMemory(context.Background(), testPrincipalAlice, "alice", "alice"); !errors.Is(err, provisioner.ErrMemoryDeferred) {
		t.Fatalf("expected ErrMemoryDeferred without KeyDir, got %v", err)
	}
	if _, statErr := os.Stat(evilTarget); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("arbitrary server-supplied file must NEVER be created, statErr=%v", statErr)
	}

	// F1b: KeyDir set + rawKey empty + server returns credential_file outside KeyDir -> MUST fail closed.
	respBody.Store(fmt.Sprintf(`{"bank_id":"mem-alice-01","credential_file":%q}`, evilTarget))
	enrollerWithDir, err := NewHTTPMemoryEnroller(HTTPMemoryEnrollerConfig{BaseURL: srv.URL, KeyDir: keyDir})
	if err != nil {
		t.Fatalf("NewHTTPMemoryEnroller(keyDir): %v", err)
	}
	if _, err := enrollerWithDir.EnrollMemory(context.Background(), testPrincipalAlice, "alice", "alice"); !errors.Is(err, provisioner.ErrMemoryDeferred) {
		t.Fatalf("expected ErrMemoryDeferred for uncontained credential_file, got %v", err)
	}

	// F1c: KeyDir set + rawKey empty + server returns credential_file strictly inside KeyDir -> succeeds.
	respBody.Store(fmt.Sprintf(`{"bank_id":"mem-alice-01","credential_file":%q}`, containedTarget))
	got, err := enrollerWithDir.EnrollMemory(context.Background(), testPrincipalAlice, "alice", "alice")
	if err != nil || got.CredentialFile != containedTarget {
		t.Fatalf("expected contained credential_file %q, got %+v err=%v", containedTarget, got, err)
	}

	// F1d: Symlink inside KeyDir pointing outside KeyDir -> MUST fail closed with ErrMemoryDeferred.
	outsideSecret := filepath.Join(outsideDir, "outside.key")
	if err := os.WriteFile(outsideSecret, []byte("secret\n"), 0o600); err != nil {
		t.Fatalf("write outside.key: %v", err)
	}
	symlinkLeaf := filepath.Join(keyDir, "escaped.memory.key")
	if err := os.Symlink(outsideSecret, symlinkLeaf); err != nil {
		t.Fatalf("os.Symlink leaf: %v", err)
	}
	respBody.Store(fmt.Sprintf(`{"bank_id":"mem-alice-01","credential_file":%q}`, symlinkLeaf))
	if _, err := enrollerWithDir.EnrollMemory(context.Background(), testPrincipalAlice, "alice", "alice"); !errors.Is(err, provisioner.ErrMemoryDeferred) {
		t.Fatalf("expected ErrMemoryDeferred for symlink leaf inside KeyDir, got %v", err)
	}

	// Symlink directory inside KeyDir escaping outside -> MUST also fail closed.
	symlinkSubdir := filepath.Join(keyDir, "sub")
	if err := os.Symlink(outsideDir, symlinkSubdir); err != nil {
		t.Fatalf("os.Symlink subdir: %v", err)
	}
	respBody.Store(fmt.Sprintf(`{"bank_id":"mem-alice-01","credential_file":%q}`, filepath.Join(symlinkSubdir, "outside.key")))
	if _, err := enrollerWithDir.EnrollMemory(context.Background(), testPrincipalAlice, "alice", "alice"); !errors.Is(err, provisioner.ErrMemoryDeferred) {
		t.Fatalf("expected ErrMemoryDeferred for symlink directory inside KeyDir, got %v", err)
	}
}

func makeTestLoopbackTLSCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func startFakeSMTPServer(t *testing.T, serverTLS *tls.Config, advertiseStartTLS, advertiseAuth bool) (string, *atomic.Bool, *atomic.Bool, *atomic.Bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	sawStartTLS := &atomic.Bool{}
	sawAuth := &atomic.Bool{}
	sawMailFrom := &atomic.Bool{}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				writeLine := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
				writeLine("220 smtp.example.test ESMTP")
				inTLS := false
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.TrimSpace(line)
					upper := strings.ToUpper(cmd)
					switch {
					case strings.HasPrefix(upper, "EHLO "):
						if advertiseStartTLS && !inTLS {
							writeLine("250-smtp.example.test")
							writeLine("250 STARTTLS")
						} else if advertiseAuth {
							writeLine("250-smtp.example.test")
							writeLine("250 AUTH PLAIN")
						} else {
							writeLine("250 smtp.example.test")
						}
					case upper == "STARTTLS":
						sawStartTLS.Store(true)
						writeLine("220 Ready to start TLS")
						tlsConn := tls.Server(c, serverTLS)
						if err := tlsConn.Handshake(); err != nil {
							return
						}
						c = tlsConn
						br = bufio.NewReader(c)
						inTLS = true
					case strings.HasPrefix(upper, "AUTH "):
						sawAuth.Store(true)
						writeLine("235 Authentication successful")
					case strings.HasPrefix(upper, "MAIL FROM:"):
						sawMailFrom.Store(true)
						writeLine("250 OK")
					case strings.HasPrefix(upper, "RCPT TO:"):
						writeLine("250 OK")
					case upper == "DATA":
						writeLine("354 End data with <CR><LF>.<CR><LF>")
						for {
							dl, dErr := br.ReadString('\n')
							if dErr != nil {
								return
							}
							if strings.TrimRight(dl, "\r\n") == "." {
								break
							}
						}
						writeLine("250 Queued")
					case upper == "QUIT":
						writeLine("221 Bye")
						return
					default:
						writeLine("250 OK")
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), sawStartTLS, sawAuth, sawMailFrom
}

func TestSMTPStartTLSAndAuthFailClosed(t *testing.T) {
	cert, pool := makeTestLoopbackTLSCert(t)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	clientTLS := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}

	pwPath := filepath.Join(t.TempDir(), "smtp.pass")
	if err := os.WriteFile(pwPath, []byte("smtp-test-pass-42\n"), 0o600); err != nil {
		t.Fatalf("write smtp.pass: %v", err)
	}

	// F2a: STARTTLS + post-STARTTLS AUTH PLAIN succeeds end-to-end.
	addrOK, sawTLS, sawAuth, sawMail := startFakeSMTPServer(t, serverTLS, true, true)
	mailerOK, err := NewSMTPPasswordSetupMailer(SMTPPasswordSetupMailerConfig{
		Addr:         addrOK,
		From:         "ops@example.test",
		Username:     "mailer",
		PasswordFile: pwPath,
		TLSConfig:    clientTLS,
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPPasswordSetupMailer(OK): %v", err)
	}
	if err := mailerOK.SendPasswordSetup(context.Background(), PasswordSetupEmail{
		To:       "alice@example.test",
		Username: "alice",
	}); err != nil {
		t.Fatalf("SendPasswordSetup over STARTTLS+AUTH failed: %v", err)
	}
	if !sawTLS.Load() || !sawAuth.Load() || !sawMail.Load() {
		t.Fatalf("expected STARTTLS (%v), AUTH (%v), MAIL (%v) all true", sawTLS.Load(), sawAuth.Load(), sawMail.Load())
	}

	// F2b: Server does NOT advertise AUTH when auth != nil -> MUST fail closed and never send MAIL FROM.
	addrNoAuth, _, _, sawMailNoAuth := startFakeSMTPServer(t, serverTLS, true, false)
	mailerNoAuth, err := NewSMTPPasswordSetupMailer(SMTPPasswordSetupMailerConfig{
		Addr:         addrNoAuth,
		From:         "ops@example.test",
		Username:     "mailer",
		PasswordFile: pwPath,
		TLSConfig:    clientTLS,
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewSMTPPasswordSetupMailer(noAuth): %v", err)
	}
	if err := mailerNoAuth.SendPasswordSetup(context.Background(), PasswordSetupEmail{
		To:       "alice@example.test",
		Username: "alice",
	}); !errors.Is(err, api.ErrBackendUnavailable) {
		t.Fatalf("expected ErrBackendUnavailable when AUTH unadvertised, got %v", err)
	}
	if sawMailNoAuth.Load() {
		t.Fatal("must NEVER send MAIL FROM when AUTH was required but unadvertised")
	}
}

type stubAdminRPC struct {
	callFn func(ctx context.Context, req provisioner.AdminRequest) (provisioner.AdminResponse, error)
}

func (s stubAdminRPC) Call(ctx context.Context, req provisioner.AdminRequest) (provisioner.AdminResponse, error) {
	return s.callFn(ctx, req)
}

func (s stubAdminRPC) SubscribeEvents(context.Context, string, string) (<-chan provisioner.ProgressEvent, error) {
	return nil, errors.New("unsupported")
}

func TestCreateUserMailerFromFallbackAndNilUserRollback(t *testing.T) {
	// F3: AdminService with MailFrom=="" delegates From to SMTPPasswordSetupMailer's configured From.
	env := newServiceTestEnv(t)
	var capturedFrom string
	mailer, err := NewSMTPPasswordSetupMailer(SMTPPasswordSetupMailerConfig{
		Addr: "127.0.0.1:2525",
		From: "ops-onboarding@example.test",
		SendFunc: func(_ context.Context, _ string, _ smtp.Auth, from string, _ []string, _ []byte) error {
			capturedFrom = from
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewSMTPPasswordSetupMailer: %v", err)
	}
	adminSvc, err := NewAdminService(AdminServiceConfig{
		Client: env.rpcClient,
		Mailer: mailer,
		// MailFrom intentionally omitted!
		PrincipalIDGenerator: func() (string, error) { return testPrincipalAlice, nil },
	})
	if err != nil {
		t.Fatalf("NewAdminService: %v", err)
	}
	adminCaller := api.Caller{Principal: testPrincipalOperator, Username: "operator", Role: "admin"}
	if _, err := adminSvc.CreateUser(context.Background(), adminCaller, api.CreateUserRequest{
		Username:               "alice",
		Email:                  "alice@example.test",
		Role:                   "member",
		Grants:                 []string{"bench"},
		SendPasswordSetupEmail: true,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if capturedFrom != "ops-onboarding@example.test" {
		t.Fatalf("expected mailer From %q, got %q", "ops-onboarding@example.test", capturedFrom)
	}

	// F4: resp.OK && resp.User == nil MUST trigger identitySync.DeleteUser rollback.
	syncer := &fakeIdentitySyncer{}
	nilUserSvc, err := NewAdminService(AdminServiceConfig{
		Client: stubAdminRPC{callFn: func(_ context.Context, _ provisioner.AdminRequest) (provisioner.AdminResponse, error) {
			return provisioner.AdminResponse{OK: true, Action: "upsert_user", User: nil}, nil
		}},
		IdentitySync:         syncer,
		PrincipalIDGenerator: func() (string, error) { return testPrincipalBob, nil },
	})
	if err != nil {
		t.Fatalf("NewAdminService(nilUser): %v", err)
	}
	_, err = nilUserSvc.CreateUser(context.Background(), adminCaller, api.CreateUserRequest{
		Username:               "bob",
		Email:                  "bob@example.test",
		Role:                   "member",
		Grants:                 []string{"bench"},
		SendPasswordSetupEmail: false,
	})
	if !errors.Is(err, api.ErrBackendUnavailable) {
		t.Fatalf("expected ErrBackendUnavailable on nil User, got %v", err)
	}
	syncer.mu.Lock()
	deleted := append([]string(nil), syncer.deleted...)
	syncer.mu.Unlock()
	if len(deleted) != 1 || deleted[0] != testPrincipalBob+":bob" {
		t.Fatalf("expected identitySync rollback for bob on nil User response, got %v", deleted)
	}
}

func TestNewBenchServiceRejectsUnsafeHelperURLs(t *testing.T) {
	badURLs := []string{
		"javascript:alert(1)",
		"http://auth.example.test/device",
		"https://user:pass@auth.example.test/device",
		"https://auth.example.test/device\r\nX-Bad: 1",
	}
	for _, u := range badURLs {
		for _, field := range []string{"DeviceLoginURL", "AccountURL", "CLIDownloadURL"} {
			cfg := BenchServiceConfig{
				SocketPath:   "/tmp/ab-nonexistent.sock",
				PublicOrigin: "https://bench.example.test",
			}
			switch field {
			case "DeviceLoginURL":
				cfg.DeviceLoginURL = u
			case "AccountURL":
				cfg.AccountURL = u
			case "CLIDownloadURL":
				cfg.CLIDownloadURL = u
			}
			if _, err := NewBenchService(cfg); !errors.Is(err, api.ErrInvalidConfig) {
				t.Errorf("NewBenchService(%s=%q) err = %v, want api.ErrInvalidConfig", field, u, err)
			}
		}
	}
}

func TestDBGrantRosterWildcardAndCaseIsolation(t *testing.T) {
	dir := t.TempDir()
	store, err := db.Open(
		filepath.Join(dir, "control.db"),
		db.WithMountDetector(func(string) (string, error) { return "ext4", nil }),
	)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Reject '%' in service name fail-closed.
	if _, err := NewDBGrantRoster(DBGrantRosterConfig{Store: store, Service: "bench%"}); err == nil {
		t.Fatal("expected NewDBGrantRoster to reject '%' in service name")
	}

	seedPrincipalGrant(t, store, testPrincipalAlice, "alice", "alice@example.test", "member", []string{"bench_a:member"}, false, false)
	seedPrincipalGrant(t, store, testPrincipalBob, "bob", "bob@example.test", "member", []string{"benchXa:member"}, false, false)
	seedPrincipalGrant(t, store, testPrincipalCharlie, "charlie", "charlie@example.test", "member", []string{"BENCH_A:member"}, false, false)

	roster, err := NewDBGrantRoster(DBGrantRosterConfig{Store: store, Service: "bench_a"})
	if err != nil {
		t.Fatalf("NewDBGrantRoster(bench_a): %v", err)
	}

	grants, err := roster.ListGrants(context.Background())
	if err != nil {
		t.Fatalf("ListGrants: %v", err)
	}
	if len(grants) != 1 || grants[0].PrincipalID != testPrincipalAlice {
		t.Fatalf("expected only alice (exact case-sensitive bench_a), got %+v", grants)
	}
	if _, err := roster.CheckGrant(context.Background(), testPrincipalAlice); err != nil {
		t.Fatalf("CheckGrant(alice): %v", err)
	}
	if _, err := roster.CheckGrant(context.Background(), testPrincipalBob); !errors.Is(err, provisioner.ErrNotGranted) {
		t.Fatalf("CheckGrant(bob with benchXa) err = %v, want ErrNotGranted", err)
	}
	if _, err := roster.CheckGrant(context.Background(), testPrincipalCharlie); !errors.Is(err, provisioner.ErrNotGranted) {
		t.Fatalf("CheckGrant(charlie with BENCH_A) err = %v, want ErrNotGranted", err)
	}
}

func TestOfflineIdentityLayerBuilderFailsOnInspectError(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(pub)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// Malformed inspect output must fail closed rather than silently substituting input hash.
	badRunner := &recordingCmdRunner{inspectDigest: "not-a-sha256"}
	builder, err := NewOfflineIdentityLayerBuilder(OfflineIdentityLayerBuilderConfig{
		PublicKeyPEM: pubPEM,
		Runner:       badRunner,
		StageRoot:    t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewOfflineIdentityLayerBuilder: %v", err)
	}
	if _, err := builder.EnsureIdentityLayer(context.Background(), provisioner.IdentityLayerSpec{
		SandboxID:      "alice",
		OwnerPrincipal: testPrincipalAlice,
		OwnerUsername:  "alice",
		PublicOrigin:   "https://bench.example.test",
		BaseImage:      "anvil-bench/pi-roam-guest:v1",
	}); err == nil {
		t.Fatal("expected EnsureIdentityLayer to fail closed on malformed docker image inspect digest")
	}
}

func TestBenchServiceCapabilitiesMutationsAndBenchIDScoping(t *testing.T) {
	env := newServiceTestEnv(t)
	ctx := context.Background()

	seedPrincipalGrant(t, env.store, testPrincipalOperator, "operator", "operator@example.test", "admin", []string{"bench"}, false, true)
	seedPrincipalGrant(t, env.store, testPrincipalAlice, "alice", "alice@example.test", "member", []string{"bench"}, false, false)
	seedPrincipalGrant(t, env.store, testPrincipalBob, "bob", "bob@example.test", "member", []string{"bench"}, false, false)

	if _, err := env.prov.EnsureNow(ctx, testPrincipalOperator); err != nil {
		t.Fatalf("EnsureNow(operator): %v", err)
	}
	if _, err := env.prov.EnsureNow(ctx, testPrincipalAlice); err != nil {
		t.Fatalf("EnsureNow(alice): %v", err)
	}
	if resp, err := env.rpcClient.Call(ctx, provisioner.AdminRequest{
		Action:         "add_collaborator",
		Actor:          testPrincipalAlice,
		SandboxID:      "alice",
		CollaboratorID: testPrincipalBob,
	}); err != nil || !resp.OK {
		t.Fatalf("add_collaborator: resp=%+v err=%v", resp, err)
	}

	nowStr := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	if _, err := env.store.DB().ExecContext(ctx, `
		INSERT INTO router_keys (key_id, owner_principal, prefix, key_sha256, allowed_models_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, "rk-db-alice", testPrincipalAlice, "rk_db_01", testSHA256Hex("router-db-secret"), `["anvil/llm.primary"]`, nowStr); err != nil {
		t.Fatalf("insert router_key: %v", err)
	}

	benchSvc, err := NewBenchService(BenchServiceConfig{
		Client:       env.rpcClient,
		PublicOrigin: "https://bench.example.test",
		DefaultModels: []string{
			"anvil/llm.primary",
			"anvil/llm.fast",
		},
	})
	if err != nil {
		t.Fatalf("NewBenchService: %v", err)
	}

	alice := api.Caller{Principal: testPrincipalAlice, Username: "alice", Role: "member"}
	bob := api.Caller{Principal: testPrincipalBob, Username: "bob", Role: "member"}
	operator := api.Caller{Principal: testPrincipalOperator, Username: "operator", Role: "admin"}
	rogue := api.Caller{Principal: testPrincipalRogue, Username: "rogue", Role: "member"}

	// 1. ScopedBenchService: GetBenchByID authorization matrix.
	bobOnAlice, err := benchSvc.GetBenchByID(ctx, bob, "alice")
	if err != nil {
		t.Fatalf("GetBenchByID(bob -> alice): %v", err)
	}
	if bobOnAlice.SandboxID != "alice" || bobOnAlice.Runtime.UI.EmbedURL != "https://bench.example.test/_runtime/" || bobOnAlice.Runtime.UI.Capabilities.GuestInvites {
		t.Fatalf("unexpected collaborator bench response: %+v", bobOnAlice)
	}

	if _, err := benchSvc.GetBenchByID(ctx, rogue, "alice"); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("GetBenchByID(rogue -> alice) err = %v, want ErrForbidden", err)
	}
	if _, err := benchSvc.GetBenchByID(ctx, alice, "operator"); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("GetBenchByID(alice -> operator) err = %v, want ErrForbidden", err)
	}
	opOwn, err := benchSvc.GetBenchByID(ctx, operator, "operator")
	if err != nil || opOwn.SandboxID != "operator" {
		t.Fatalf("GetBenchByID(operator -> operator) = %+v err=%v", opOwn, err)
	}
	if _, err := benchSvc.GetBenchByID(ctx, alice, "../etc"); !errors.Is(err, api.ErrInvalidInput) {
		t.Fatalf("GetBenchByID(invalid) err = %v, want ErrInvalidInput", err)
	}
	if _, err := benchSvc.SubscribeBenchEventsForBench(ctx, rogue, "alice", ""); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("SubscribeBenchEventsForBench(rogue -> alice) err = %v, want ErrForbidden", err)
	}

	// 2. Router key mutations: create, patch created key, patch DB-seeded key, revoke, conflict on revoked patch, cross-principal isolation.
	created, err := benchSvc.CreateRouterKey(ctx, alice, api.CreateRouterKeyRequest{
		Label:         "Workstation CLI",
		AllowedModels: []string{"anvil/llm.primary"},
	})
	if err != nil {
		t.Fatalf("CreateRouterKey: %v", err)
	}
	if created.Key.KeyID == "" || !strings.HasPrefix(created.PlaintextKey, "ak_live_") || created.Key.Status != "active" {
		t.Fatalf("unexpected created router key: %+v", created)
	}

	// Verify created router key is stored in control.db strictly as SHA-256 hash (never plaintext).
	var storedHash string
	if err := env.store.DB().QueryRowContext(ctx, `SELECT key_sha256 FROM router_keys WHERE key_id = ?`, created.Key.KeyID).Scan(&storedHash); err != nil {
		t.Fatalf("query persisted router_key: %v", err)
	}
	if storedHash != testSHA256Hex(created.PlaintextKey) {
		t.Fatalf("stored key_sha256=%q, want sha256(plaintext)", storedHash)
	}

	patchedDB, err := benchSvc.UpdateRouterKeyModels(ctx, alice, "rk-db-alice", api.UpdateRouterKeyModelsRequest{
		AllowedModels: []string{"anvil/llm.primary", "anvil/llm.fast"},
	})
	if err != nil || len(patchedDB.AllowedModels) != 2 {
		t.Fatalf("UpdateRouterKeyModels(rk-db-alice) = %+v err=%v", patchedDB, err)
	}

	// Bob cannot update or revoke Alice's keys.
	if _, err := benchSvc.UpdateRouterKeyModels(ctx, bob, created.Key.KeyID, api.UpdateRouterKeyModelsRequest{
		AllowedModels: []string{"anvil/llm.fast"},
	}); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("UpdateRouterKeyModels(bob on alice key) err = %v, want ErrNotFound", err)
	}
	if _, err := benchSvc.RevokeRouterKey(ctx, bob, created.Key.KeyID); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("RevokeRouterKey(bob on alice key) err = %v, want ErrNotFound", err)
	}

	revoked, err := benchSvc.RevokeRouterKey(ctx, alice, created.Key.KeyID)
	if err != nil || revoked.Status != "revoked" {
		t.Fatalf("RevokeRouterKey = %+v err=%v", revoked, err)
	}
	if _, err := benchSvc.UpdateRouterKeyModels(ctx, alice, created.Key.KeyID, api.UpdateRouterKeyModelsRequest{
		AllowedModels: []string{"anvil/llm.primary"},
	}); !errors.Is(err, api.ErrConflict) {
		t.Fatalf("UpdateRouterKeyModels(revoked) err = %v, want ErrConflict", err)
	}

	// 3. Personal memory read/write, strict enrollment enforcement (F3), and tenant isolation.
	memInit, err := benchSvc.GetMyMemory(ctx, alice)
	if err != nil || !memInit.Enrolled || memInit.BankID != "bank-alice" || memInit.Content != "" {
		t.Fatalf("GetMyMemory(alice initial) = %+v err=%v", memInit, err)
	}
	// Enrolled caller cannot pass a mismatched bank_id.
	if _, err := benchSvc.UpdateMyMemory(ctx, alice, api.UpdateMemoryProfileRequest{
		BankID:  "bank-other",
		Content: "should fail",
	}); !errors.Is(err, api.ErrInvalidInput) {
		t.Fatalf("UpdateMyMemory(mismatched bank_id) err = %v, want ErrInvalidInput", err)
	}
	// Unenrolled caller (bob has no bench yet) cannot self-enroll with client-supplied bank_id.
	if _, err := benchSvc.UpdateMyMemory(ctx, bob, api.UpdateMemoryProfileRequest{
		BankID:  "bank-forged",
		Content: "self-enroll attempt",
	}); !errors.Is(err, api.ErrInvalidInput) {
		t.Fatalf("UpdateMyMemory(bob self-enroll) err = %v, want ErrInvalidInput", err)
	}

	secretNote := "sensitive-personal-memory-draft-line-1\nline-2"
	memSaved, err := benchSvc.UpdateMyMemory(ctx, alice, api.UpdateMemoryProfileRequest{
		BankID:  "bank-alice",
		Content: secretNote,
	})
	if err != nil || !memSaved.Enrolled || memSaved.BankID != "bank-alice" || memSaved.Content != secretNote || memSaved.UpdatedAt == nil {
		t.Fatalf("UpdateMyMemory(alice) = %+v err=%v", memSaved, err)
	}
	memBob, err := benchSvc.GetMyMemory(ctx, bob)
	if err != nil || memBob.Enrolled || memBob.BankID != "" || memBob.Content != "" {
		t.Fatalf("GetMyMemory(bob) leaked alice memory or enrolled state: %+v err=%v", memBob, err)
	}

	// 4. Verify durability across bench-api restart by instantiating a brand-new BenchService.
	restartedSvc, err := NewBenchService(BenchServiceConfig{
		Client:       env.rpcClient,
		PublicOrigin: "https://bench.example.test",
		DefaultModels: []string{
			"anvil/llm.primary",
			"anvil/llm.fast",
		},
	})
	if err != nil {
		t.Fatalf("NewBenchService(restarted): %v", err)
	}
	caps, err := restartedSvc.GetMyCapabilities(ctx, alice)
	if err != nil {
		t.Fatalf("GetMyCapabilities(alice after restart): %v", err)
	}
	foundDB, foundCreated := false, false
	for _, k := range caps.RouterKeys {
		if k.KeyID == "rk-db-alice" && len(k.AllowedModels) == 2 && k.Status == "active" {
			foundDB = true
		}
		if k.KeyID == created.Key.KeyID && k.Status == "revoked" {
			foundCreated = true
		}
	}
	if !foundDB || !foundCreated {
		t.Fatalf("durable router_keys did not survive BenchService restart: %+v", caps.RouterKeys)
	}
	memAfterRestart, err := restartedSvc.GetMyMemory(ctx, alice)
	if err != nil || !memAfterRestart.Enrolled || memAfterRestart.BankID != "bank-alice" || memAfterRestart.Content != secretNote || memAfterRestart.UpdatedAt == nil {
		t.Fatalf("durable memory_drafts did not survive BenchService restart: %+v err=%v", memAfterRestart, err)
	}

	// 5. Verify a full 32 KiB memory draft containing <, >, &, quotes, and newlines round-trips over real AdminSocketServer (F11).
	chunk := "<tag attr=\"val\" & 'x'>\n"
	maxDraft := strings.Repeat(chunk, (32*1024)/len(chunk))
	maxDraft += strings.Repeat("a", 32*1024-len(maxDraft))
	if len(maxDraft) != 32*1024 {
		t.Fatalf("expected 32768-byte draft, got %d", len(maxDraft))
	}
	savedMax, err := restartedSvc.UpdateMyMemory(ctx, alice, api.UpdateMemoryProfileRequest{
		BankID:  "bank-alice",
		Content: maxDraft,
	})
	if err != nil {
		t.Fatalf("UpdateMyMemory(32KiB escaped draft): %v", err)
	}
	if savedMax.Content != maxDraft {
		t.Fatalf("32KiB saved memory draft mismatch (len=%d)", len(savedMax.Content))
	}
	readMax, err := restartedSvc.GetMyMemory(ctx, alice)
	if err != nil || readMax.Content != maxDraft {
		t.Fatalf("GetMyMemory(32KiB escaped draft) len=%d err=%v", len(readMax.Content), err)
	}
}

func TestNamedChannelInvitationIsNotBenchAccess(t *testing.T) {
	env := newServiceTestEnv(t)
	ctx := context.Background()
	seedPrincipalGrant(t, env.store, testPrincipalAlice, "alice", "alice@example.test", "member", []string{"bench"}, false, false)
	seedPrincipalGrant(t, env.store, testPrincipalBob, "bob", "bob@example.test", "member", []string{"bench"}, false, false)
	if _, err := env.prov.EnsureNow(ctx, testPrincipalAlice); err != nil {
		t.Fatal(err)
	}
	svc, err := NewBenchService(BenchServiceConfig{SocketPath: env.adminSock, PublicOrigin: "https://bench.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	owner := api.Caller{Principal: testPrincipalAlice, Username: "alice", Role: "member"}
	guest := api.Caller{Principal: testPrincipalBob, Username: "bob", Role: "member"}
	inv, err := svc.CreateInvite(ctx, owner, api.CreateInviteRequest{ChannelID: "design", Recipient: "bob", TTLSeconds: 3600})
	if err != nil || inv.ChannelID != "design" || inv.JoinPath != "" {
		t.Fatalf("issue: %+v %v", inv, err)
	}
	list, err := svc.ListMyBenches(ctx, guest)
	if err != nil || len(list.ChannelInvites) != 1 || len(list.Invited) > 0 || list.ChannelInvites[0].Outgoing {
		t.Fatalf("list: %+v %v", list, err)
	}
	resolver, err := NewRouteResolver(RouteResolverConfig{Client: env.rpcClient, SocketRoot: "/run/anvil-bench"})
	if err != nil {
		t.Fatal(err)
	}
	caller := swarmbridge.Caller{Principal: testPrincipalBob, Username: "bob", Role: "member"}
	for _, id := range []string{"", "general", "design"} {
		caller.ChannelID = id
		route, err := resolver.Resolve(ctx, caller, "alice")
		if id == "design" {
			if err != nil || route.ChannelOnly != id || !strings.HasPrefix(route.ChannelParticipants, "bench,") || route.StateUpstream != "" || route.SwarmUpstream == "" {
				t.Fatalf("channel: %+v %v", route, err)
			}
		} else if !errors.Is(err, swarmbridge.ErrForbidden) {
			t.Fatalf("unexpected access to %q: %v", id, err)
		}
	}
	if inv.ChannelAccess != "agents" {
		t.Fatalf("legacy access: %q", inv.ChannelAccess)
	}
	for _, access := range []string{"post", "read", "agents"} {
		edited, err := svc.CreateInvite(ctx, owner, api.CreateInviteRequest{ChannelID: "design", Recipient: "bob", ChannelAccess: access, ChannelExpiry: "never"})
		if err != nil || edited.InviteID != inv.InviteID || !edited.UntilRevoked {
			t.Fatalf("edit: %+v %v", edited, err)
		}
		route, err := resolver.Resolve(ctx, caller, "alice")
		if err != nil || route.ChannelAccess != access || (route.ChannelParticipants != "bench") != (access == "agents") {
			t.Fatalf("permission: %+v %v", route, err)
		}
	}
	for _, invalid := range []api.CreateInviteRequest{
		{ChannelID: "design", Recipient: "bob", ChannelAccess: "admin"},
		{ChannelID: "design", Recipient: "bob", ChannelExpiry: "2000-01-01T00:00:00Z"},
		{ChannelID: "design", Recipient: "bob", ChannelExpiry: "never", TTLSeconds: 60},
		{ChannelExpiry: "never"}, {TTLSeconds: 30 * 86400},
	} {
		if _, err := svc.CreateInvite(ctx, owner, invalid); err == nil {
			t.Fatalf("accepted invalid grant: %+v", invalid)
		}
	}
	if err := svc.RevokeInvite(ctx, guest, inv.InviteID); err == nil {
		t.Fatal("guest revoked owner's invitation")
	}
	if err := svc.RevokeInvite(ctx, owner, inv.InviteID); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(ctx, caller, "alice"); !errors.Is(err, swarmbridge.ErrForbidden) {
		t.Fatalf("grant after revocation: %v", err)
	}
	caller.Principal = testPrincipalAlice
	if route, err := resolver.Resolve(ctx, caller, "alice"); err != nil || route.ChannelParticipants != "bench" {
		t.Fatalf("revoked channel still in roster: %+v %v", route, err)
	}
}

func TestAcceptFullBenchInvitation(t *testing.T) {
	env := newServiceTestEnv(t)
	ctx := context.Background()
	seedPrincipalGrant(t, env.store, testPrincipalAlice, "alice", "alice@example.test", "member", []string{"bench"}, false, false)
	seedPrincipalGrant(t, env.store, testPrincipalBob, "bob", "bob@example.test", "member", []string{"bench"}, false, false)
	if _, err := env.prov.EnsureNow(ctx, testPrincipalAlice); err != nil {
		t.Fatal(err)
	}
	svc, err := NewBenchService(BenchServiceConfig{SocketPath: env.adminSock, PublicOrigin: "https://bench.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	owner := api.Caller{Principal: testPrincipalAlice, Username: "alice", Role: "member"}
	guest := api.Caller{Principal: testPrincipalBob, Username: "bob", Role: "member"}
	inv, err := svc.CreateInvite(ctx, owner, api.CreateInviteRequest{TTLSeconds: 3600, MaxUses: 1})
	if err != nil {
		t.Fatal(err)
	}
	code := strings.TrimPrefix(inv.JoinPath, "/_anvil/join/alice/")
	if len(code) != 32 {
		t.Fatal("unexpected invitation path")
	}
	if svc.JoinBench(ctx, owner, "alice", code) == nil || svc.JoinBench(ctx, guest, "bob", code) == nil {
		t.Fatal("unexpected acceptance")
	}
	if err := svc.JoinBench(ctx, guest, "alice", code); err != nil {
		t.Fatal(err)
	}
	if svc.JoinBench(ctx, guest, "alice", code) == nil {
		t.Fatal("accepted a used invitation")
	}
	list, err := svc.ListMyBenches(ctx, guest)
	if err != nil || len(list.Invited) != 1 || list.Invited[0].SandboxID != "alice" {
		t.Fatalf("missing shared bench: %v", err)
	}
	owned, err := svc.ListMyBenches(ctx, owner)
	if err != nil || owned.Collaborators[testPrincipalBob] != "bob" {
		t.Fatalf("owner inventory missing collaborator: %v", err)
	}
	if err := svc.RemoveCollaborator(ctx, owner, testPrincipalBob); err != nil {
		t.Fatal(err)
	}
	list, err = svc.ListMyBenches(ctx, guest)
	if err != nil || len(list.Invited) != 0 || svc.JoinBench(ctx, guest, "alice", code) == nil {
		t.Fatal("removed collaborator regained access with a spent link")
	}
}

func TestOperatorChannelInvitationDoesNotShareOperatorBench(t *testing.T) {
	env := newServiceTestEnv(t)
	ctx := context.Background()
	seedPrincipalGrant(t, env.store, testPrincipalOperator, "operator", "operator@example.test", "admin", []string{"bench"}, false, true)
	seedPrincipalGrant(t, env.store, testPrincipalBob, "bob", "bob@example.test", "member", []string{"bench"}, false, false)
	if _, err := env.prov.EnsureNow(ctx, testPrincipalOperator); err != nil {
		t.Fatal(err)
	}
	svc, err := NewBenchService(BenchServiceConfig{GuestUnits: true, Client: env.rpcClient, PublicOrigin: "https://bench.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	operator := api.Caller{Principal: testPrincipalOperator, Username: "operator", Role: "admin"}
	guest := api.Caller{Principal: testPrincipalBob, Username: "bob", Role: "member"}
	request := api.CreateInviteRequest{ChannelID: "general", Recipient: "bob", TTLSeconds: 3600}
	downgraded := operator
	downgraded.Role = "member"
	if _, err := svc.CreateInvite(ctx, downgraded, request); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("non-admin grant: %v", err)
	}
	inv, err := svc.CreateInvite(ctx, operator, request)
	if err != nil || inv.JoinPath != "" {
		t.Fatalf("channel grant: %+v %v", inv, err)
	}
	list, err := svc.ListMyBenches(ctx, guest)
	if err != nil || len(list.ChannelInvites) != 1 || len(list.Invited) != 0 {
		t.Fatalf("shared channel: %+v %v", list, err)
	}
	if _, err := svc.GetBenchByID(ctx, guest, "operator"); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("desktop: %v", err)
	}
	resolver, err := NewRouteResolver(RouteResolverConfig{Client: env.rpcClient})
	if err != nil {
		t.Fatal(err)
	}
	caller := swarmbridge.Caller{Principal: testPrincipalBob, Username: "bob", Role: "member"}
	for _, id := range []string{"", "private", "general"} {
		caller.ChannelID = id
		route, err := resolver.Resolve(ctx, caller, "operator")
		if id == "general" {
			if err != nil || route.ChannelOnly != id || route.StateUpstream != "" || !strings.HasSuffix(route.SwarmUpstream, "/operator/swarm.sock") {
				t.Fatalf("channel: %+v %v", route, err)
			}
		} else if !errors.Is(err, swarmbridge.ErrForbidden) {
			t.Fatalf("unexpected route %q: %v", id, err)
		}
	}
	if err := svc.RevokeInvite(ctx, operator, inv.InviteID); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(ctx, caller, "operator"); !errors.Is(err, swarmbridge.ErrForbidden) {
		t.Fatalf("revoked route: %v", err)
	}
}

func TestConnectMemberEnrollment(t *testing.T) {
	env := newServiceTestEnv(t)
	path := filepath.Join(t.TempDir(), "member.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	svc, err := NewAdminService(AdminServiceConfig{SocketPath: env.adminSock, ProtectedOperatorPrincipal: testPrincipalOperator, MemberEnrollmentSocket: path, PublicOrigin: "https://bench.example.test", AuthOrigin: "https://auth.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	req := api.CreateUserRequest{Username: "alice", Email: "alice@example.test", Role: "member", Grants: []string{"bench"}, SendPasswordSetupEmail: true}
	admin := api.Caller{Principal: testPrincipalOperator, Role: "admin"}
	ctx := context.Background()
	for _, wrong := range []api.Caller{{Principal: testPrincipalAlice, Role: "member"}, {Principal: testPrincipalAlice, Role: "admin"}} {
		if _, err := svc.CreateUser(ctx, wrong, req); !errors.Is(err, api.ErrForbidden) {
			t.Fatal(err)
		}
	}
	req.Role = "admin"
	if _, err := svc.CreateUser(ctx, admin, req); !errors.Is(err, api.ErrForbidden) {
		t.Fatal(err)
	}
	req.Role = "member"
	go func() {
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		var msg map[string]string
		if json.NewDecoder(conn).Decode(&msg) != nil || len(msg) != 2 || msg["username"] != req.Username || msg["email"] != req.Email {
			return
		}
		setup := true
		result, e := svc.client.Call(ctx, provisioner.AdminRequest{Action: "upsert_user", PrincipalID: testPrincipalAlice, Username: req.Username, Email: req.Email, Role: "member", Grants: req.Grants, HasGrants: true, PasswordSetupRequested: &setup})
		if e == nil && result.OK {
			_ = json.NewEncoder(conn).Encode(map[string]string{"principal": testPrincipalAlice})
		}
	}()
	user, err := svc.CreateUser(ctx, admin, req)
	if err != nil || user.Principal != testPrincipalAlice {
		t.Fatalf("enroll: %v", err)
	}
}
