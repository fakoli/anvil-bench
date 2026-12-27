package provisioner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakoli/anvil-bench/internal/config"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/proxy"
	"github.com/fakoli/anvil-bench/internal/sandbox"
)

// Synthetic public-safe principals (human:<64-hex>).
const (
	principalAlice    = "human:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	principalBob      = "human:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	principalCharlie  = "human:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	principalOperator = "human:1111111111111111111111111111111111111111111111111111111111111111"
	principalRogue    = "human:9999999999999999999999999999999999999999999999999999999999999999"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// --- Test Fakes (thread-safe for -race) ---

type fakeRoster struct {
	mu     sync.Mutex
	grants []Grant
	err    error
}

func (r *fakeRoster) SetGrants(grants ...Grant) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.grants = append([]Grant(nil), grants...)
}

func (r *fakeRoster) SetError(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

func (r *fakeRoster) ListGrants(_ context.Context) ([]Grant, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	return append([]Grant(nil), r.grants...), nil
}

type fakeVolumeEnsurer struct {
	mu          sync.Mutex
	volumes     map[string]VolumeInfo
	calls       []VolumeSpec
	err         error
	forceFSUUID string
	delay       time.Duration
}

func newFakeVolumeEnsurer() *fakeVolumeEnsurer {
	return &fakeVolumeEnsurer{
		volumes: make(map[string]VolumeInfo),
	}
}

func (v *fakeVolumeEnsurer) EnsureVolume(ctx context.Context, spec VolumeSpec) (VolumeInfo, error) {
	v.mu.Lock()
	delay := v.delay
	err := v.err
	v.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return VolumeInfo{}, ctx.Err()
		}
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls = append(v.calls, spec)
	if err != nil {
		return VolumeInfo{}, err
	}
	if existing, ok := v.volumes[spec.SandboxID]; ok {
		existing.Created = false
		return existing, nil
	}
	fsuuid := "fsuuid-" + sha256Hex(spec.SandboxID)[:16]
	if v.forceFSUUID != "" {
		fsuuid = v.forceFSUUID
	}
	info := VolumeInfo{
		SandboxID:   spec.SandboxID,
		VolumeName:  "vol-" + spec.SandboxID,
		FSUUID:      fsuuid,
		ImagePath:   filepath.Join(spec.DataRoot, "volumes", spec.SandboxID+".ext4"),
		MountTarget: filepath.Join(spec.DataRoot, "mounts", spec.SandboxID),
		SizeBytes:   spec.SizeBytes,
		InodeLimit:  spec.InodeLimit,
		Created:     true,
	}
	v.volumes[spec.SandboxID] = info
	return info, nil
}

func (v *fakeVolumeEnsurer) CallCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.calls)
}

func (v *fakeVolumeEnsurer) HasVolume(sandboxID string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.volumes[sandboxID]
	return ok
}

type fakeIdentityLayerBuilder struct {
	mu     sync.Mutex
	calls  []IdentityLayerSpec
	digest string
}

func (b *fakeIdentityLayerBuilder) EnsureIdentityLayer(_ context.Context, spec IdentityLayerSpec) (IdentityLayerResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, spec)
	d := b.digest
	if d == "" {
		d = "sha256:" + sha256Hex(spec.BaseImage)
	}
	return IdentityLayerResult{
		ImageRef:    spec.BaseImage + "-" + spec.SandboxID,
		ImageDigest: d,
	}, nil
}

type fakeRouterKeyClient struct {
	mu       sync.Mutex
	calls    []routerKeyCall
	digestFn func(sandboxID string) string
}

type routerKeyCall struct {
	SandboxID string
	Owner     string
	Cred      RuntimeCredential
}

func (c *fakeRouterKeyClient) EnsureRouterKey(_ context.Context, sandboxID, ownerPrincipal string, cred RuntimeCredential) (RouterKeyResult, error) {
	if err := ValidateRuntimeCredential(cred); err != nil {
		return RouterKeyResult{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, routerKeyCall{SandboxID: sandboxID, Owner: ownerPrincipal, Cred: cred})
	digest := sha256Hex("router-key-" + sandboxID)
	if c.digestFn != nil {
		digest = c.digestFn(sandboxID)
	}
	return RouterKeyResult{
		ProviderName:     DefaultRouterProviderName,
		Endpoint:         DefaultRouterURL,
		CredentialEnv:    DefaultRouterCredentialEnv,
		CredentialFile:   "/etc/anvil-bench/provisioner/keys/" + sandboxID + ".router.key",
		CredentialDigest: digest,
	}, nil
}

type fakeMemoryEnroller struct {
	mu            sync.Mutex
	failRemaining int
	calls         int
	failErr       error
}

func (m *fakeMemoryEnroller) EnrollMemory(_ context.Context, principalID, username, sandboxID string) (MemoryEnrollment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.failRemaining > 0 {
		m.failRemaining--
		if m.failErr != nil {
			return MemoryEnrollment{}, m.failErr
		}
		return MemoryEnrollment{}, ErrMemoryDeferred
	}
	return MemoryEnrollment{
		ProviderName:     DefaultMemoryProviderName,
		Endpoint:         DefaultMemoryURL,
		CredentialEnv:    DefaultMemoryCredentialEnv,
		CredentialFile:   "/etc/anvil-bench/provisioner/keys/" + sandboxID + ".memory.key",
		CredentialDigest: sha256Hex("mem-key-" + principalID),
		BankID:           "bank-" + sandboxID,
	}, nil
}

type eventRecorder struct {
	mu     sync.Mutex
	events []string
}

func (r *eventRecorder) Record(ev string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
}

func (r *eventRecorder) Events() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...)
}

type fakeForwardUnits struct {
	mu          sync.Mutex
	running     map[string]int
	ensureCreds []RuntimeCredential
	stopCreds   []RuntimeCredential
	stopErr     error
	recorder    *eventRecorder
}

func newFakeForwardUnits(rec *eventRecorder) *fakeForwardUnits {
	return &fakeForwardUnits{
		running:  make(map[string]int),
		recorder: rec,
	}
}

func (f *fakeForwardUnits) EnsureForwardUnit(_ context.Context, sandboxID, _ string, port int, cred RuntimeCredential) error {
	if err := ValidateRuntimeCredential(cred); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running[sandboxID] = port
	f.ensureCreds = append(f.ensureCreds, cred)
	f.recorder.Record("forward_start:" + sandboxID)
	return nil
}

func (f *fakeForwardUnits) StopForwardUnit(_ context.Context, sandboxID string, cred RuntimeCredential) error {
	if err := ValidateRuntimeCredential(cred); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCreds = append(f.stopCreds, cred)
	f.recorder.Record("forward_stop:" + sandboxID)
	if f.stopErr != nil {
		return f.stopErr
	}
	delete(f.running, sandboxID)
	return nil
}

type fakeControlClient struct {
	mu          sync.Mutex
	revokeReqs  []proxy.ControlRequest
	reloadCount int
	revokeErr   error
	reloadErr   error
	recorder    *eventRecorder
}

func (c *fakeControlClient) Revoke(_ context.Context, req proxy.ControlRequest) (proxy.ControlResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revokeReqs = append(c.revokeReqs, req)
	c.recorder.Record("control_revoke:" + req.SandboxID)
	if c.revokeErr != nil {
		return proxy.ControlResponse{}, c.revokeErr
	}
	return proxy.ControlResponse{OK: true, Action: "revoke", Sub: req.Sub, SandboxID: req.SandboxID}, nil
}

func (c *fakeControlClient) Reload(_ context.Context) (proxy.ControlResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reloadCount++
	c.recorder.Record("control_reload")
	if c.reloadErr != nil {
		return proxy.ControlResponse{}, c.reloadErr
	}
	return proxy.ControlResponse{OK: true, Action: "reload"}, nil
}

type fakeSandboxBackend struct {
	mu           sync.Mutex
	sandboxes    map[string]*sandbox.SandboxStatus
	ensureCalls  []sandbox.SandboxSpec
	startCalls   []string
	stopCalls    []string
	removeCalls  []string
	stopErr      error
	upgradeCalls []sandbox.UpgradeSpec
	attachCalls  []attachCall
	ensureDelay  time.Duration
	recorder     *eventRecorder
}

type attachCall struct {
	SandboxID string
	Provider  sandbox.ProviderSpec
}

func newFakeSandboxBackend(rec *eventRecorder) *fakeSandboxBackend {
	return &fakeSandboxBackend{
		sandboxes: make(map[string]*sandbox.SandboxStatus),
		recorder:  rec,
	}
}

func (b *fakeSandboxBackend) Ensure(ctx context.Context, spec sandbox.SandboxSpec) (sandbox.EnsureResult, error) {
	b.mu.Lock()
	delay := b.ensureDelay
	b.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return sandbox.EnsureResult{}, ctx.Err()
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureCalls = append(b.ensureCalls, spec)
	ws := sandbox.DeriveWorkspaceName(spec.SandboxID)
	if existing, ok := b.sandboxes[spec.SandboxID]; ok {
		return sandbox.EnsureResult{
			SandboxID:     spec.SandboxID,
			WorkspaceName: ws,
			Created:       false,
			Status:        *existing,
		}, nil
	}
	providers := make([]sandbox.ProviderStatus, 0, len(spec.Providers))
	for _, p := range spec.Providers {
		providers = append(providers, sandbox.ProviderStatus{
			Name:        p.Name,
			Protocol:    p.Protocol,
			Enforcement: p.Enforcement,
			Attached:    true,
		})
	}
	st := &sandbox.SandboxStatus{
		SandboxID:     spec.SandboxID,
		WorkspaceName: ws,
		State:         sandbox.StateRunning,
		Image:         spec.Image,
		Limits:        spec.Limits,
		Mounts: []sandbox.MountSpec{{
			Type:        sandbox.MountTypeVolume,
			Name:        spec.DataVolume.VolumeName,
			Destination: sandbox.DataMountDestination,
		}},
		Providers: providers,
		Verified:  true,
	}
	b.sandboxes[spec.SandboxID] = st
	b.recorder.Record("sandbox_ensure:" + spec.SandboxID)
	return sandbox.EnsureResult{
		SandboxID:     spec.SandboxID,
		WorkspaceName: ws,
		Created:       true,
		Status:        *st,
	}, nil
}

func (b *fakeSandboxBackend) Start(_ context.Context, sandboxID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.startCalls = append(b.startCalls, sandboxID)
	st, ok := b.sandboxes[sandboxID]
	if !ok {
		return sandbox.ErrNotFound
	}
	st.State = sandbox.StateRunning
	b.recorder.Record("sandbox_start:" + sandboxID)
	return nil
}

func (b *fakeSandboxBackend) Stop(_ context.Context, sandboxID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopCalls = append(b.stopCalls, sandboxID)
	b.recorder.Record("sandbox_stop:" + sandboxID)
	if b.stopErr != nil {
		return b.stopErr
	}
	st, ok := b.sandboxes[sandboxID]
	if !ok {
		return sandbox.ErrNotFound
	}
	st.State = sandbox.StateStopped
	return nil
}

func (b *fakeSandboxBackend) Remove(_ context.Context, sandboxID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.removeCalls = append(b.removeCalls, sandboxID)
	b.recorder.Record("sandbox_remove:" + sandboxID)
	delete(b.sandboxes, sandboxID)
	return nil
}

func (b *fakeSandboxBackend) Upgrade(_ context.Context, spec sandbox.UpgradeSpec) (sandbox.UpgradeResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.upgradeCalls = append(b.upgradeCalls, spec)
	st, ok := b.sandboxes[spec.SandboxID]
	if !ok {
		return sandbox.UpgradeResult{}, sandbox.ErrNotFound
	}
	prev := st.Image
	st.Image = spec.Image
	st.State = sandbox.StateRunning
	b.recorder.Record("sandbox_upgrade:" + spec.SandboxID)
	return sandbox.UpgradeResult{
		SandboxID:           spec.SandboxID,
		WorkspaceName:       st.WorkspaceName,
		PreviousImage:       prev,
		CurrentImage:        spec.Image,
		DataVolumePreserved: true,
		Status:              *st,
	}, nil
}

func (b *fakeSandboxBackend) Inspect(_ context.Context, sandboxID string) (sandbox.SandboxStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.sandboxes[sandboxID]
	if !ok {
		return sandbox.SandboxStatus{}, sandbox.ErrNotFound
	}
	return *st, nil
}

func (b *fakeSandboxBackend) AttachProvider(_ context.Context, sandboxID string, spec sandbox.ProviderSpec) error {
	if err := sandbox.ValidateProviderSpec(spec); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.attachCalls = append(b.attachCalls, attachCall{SandboxID: sandboxID, Provider: spec})
	st, ok := b.sandboxes[sandboxID]
	if !ok {
		return sandbox.ErrNotFound
	}
	st.Providers = append(st.Providers, sandbox.ProviderStatus{
		Name:        spec.Name,
		Protocol:    spec.Protocol,
		Enforcement: spec.Enforcement,
		Attached:    true,
	})
	b.recorder.Record("sandbox_attach:" + sandboxID + ":" + spec.Name)
	return nil
}

func (b *fakeSandboxBackend) Exec(_ context.Context, _ string, _ sandbox.ExecSpec) (sandbox.ExecResult, error) {
	return sandbox.ExecResult{ExitCode: 0}, nil
}

func (b *fakeSandboxBackend) EnsureCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.ensureCalls)
}

func (b *fakeSandboxBackend) UpgradeCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.upgradeCalls)
}

type recordingRouteWriter struct {
	inner    *AtomicRouteFileWriter
	recorder *eventRecorder
}

func (w *recordingRouteWriter) ReadRoutes(ctx context.Context) ([]proxy.Route, error) {
	return w.inner.ReadRoutes(ctx)
}

func (w *recordingRouteWriter) WriteRoutes(ctx context.Context, routes []proxy.Route) error {
	if err := w.inner.WriteRoutes(ctx, routes); err != nil {
		return err
	}
	w.recorder.Record("routes_write")
	return nil
}

type testHarness struct {
	t          *testing.T
	dir        string
	store      *db.Store
	ownersPath string
	routesPath string
	roster     *fakeRoster
	volumes    *fakeVolumeEnsurer
	identity   *fakeIdentityLayerBuilder
	routerKeys *fakeRouterKeyClient
	memory     *fakeMemoryEnroller
	forwards   *fakeForwardUnits
	control    *fakeControlClient
	backend    *fakeSandboxBackend
	recorder   *eventRecorder
	freeBytes  atomic.Int64
	prov       *Provisioner
}

func newTestHarness(t *testing.T, mutateCfg func(*Config)) *testHarness {
	t.Helper()
	dir := t.TempDir()

	store, err := db.Open(
		filepath.Join(dir, "state", "control.db"),
		db.WithMountDetector(func(string) (string, error) { return "ext4", nil }),
	)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	rec := &eventRecorder{}
	h := &testHarness{
		t:          t,
		dir:        dir,
		store:      store,
		ownersPath: filepath.Join(dir, "provisioner", "owners.json"),
		routesPath: filepath.Join(dir, "proxy", "routes.json"),
		roster:     &fakeRoster{},
		volumes:    newFakeVolumeEnsurer(),
		identity:   &fakeIdentityLayerBuilder{digest: "sha256:" + sha256Hex("base-v1")},
		routerKeys: &fakeRouterKeyClient{},
		memory:     &fakeMemoryEnroller{},
		forwards:   newFakeForwardUnits(rec),
		control:    &fakeControlClient{recorder: rec},
		backend:    newFakeSandboxBackend(rec),
		recorder:   rec,
	}
	h.freeBytes.Store(100 << 30) // 100 GiB free by default

	cfg := Config{
		Store:               store,
		OwnersPath:          h.ownersPath,
		ProviderStateDir:    filepath.Join(dir, "provisioner", "provider-state"),
		SandboxRunDirParent: filepath.Join(dir, "run", "sandboxes"),
		Sandbox:             h.backend,
		Roster:              h.roster,
		Volumes:             h.volumes,
		IdentityLayers:      h.identity,
		RouterKeys:          h.routerKeys,
		Memory:              h.memory,
		ForwardUnits:        h.forwards,
		Control:             h.control,
		Routes: &recordingRouteWriter{
			inner:    &AtomicRouteFileWriter{Path: h.routesPath, Mode: 0o640},
			recorder: rec,
		},
		HostFreeBytes:    func(string) (int64, error) { return h.freeBytes.Load(), nil },
		DataRoot:         filepath.Join(dir, "data"),
		MaxSandboxes:     DefaultMaxSandboxes,
		MinHostFreeBytes: DefaultMinHostFreeBytes,
		BaseImage:        "anvil-bench/pi-roam-guest:v1",
		BaseImageDigest:  "sha256:" + sha256Hex("base-v1"),
		AutoEnrollMemory: true,
	}
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}

	prov, err := New(cfg)
	if err != nil {
		t.Fatalf("new provisioner: %v", err)
	}
	t.Cleanup(func() { _ = prov.Close() })
	h.prov = prov
	return h
}

// --- 1. Granted creation flow & reconciler loop ---

func TestReconcileGrantedCreationFlowAndIdempotency(t *testing.T) {
	h := newTestHarness(t, nil)
	h.roster.SetGrants(Grant{
		PrincipalID: principalAlice,
		Username:    "alice",
		Role:        "member",
	})

	ctx := context.Background()
	rep, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("ReconcileOnce failed: %v", err)
	}
	if len(rep.Provisioned) != 1 || rep.Provisioned[0] != "alice" {
		t.Fatalf("Provisioned = %v, want [alice]", rep.Provisioned)
	}
	if len(rep.MemoryAttached) != 1 || rep.MemoryAttached[0] != "alice" {
		t.Fatalf("MemoryAttached = %v, want [alice]", rep.MemoryAttached)
	}

	// Verify SQLite bench + volume receipt + owners.json + routes.json.
	bench, err := h.store.GetBench(ctx, "alice")
	if err != nil {
		t.Fatalf("GetBench(alice): %v", err)
	}
	if bench.OwnerPrincipal != principalAlice || bench.Track != TrackGuest || bench.Phase != PhaseRunning {
		t.Fatalf("unexpected bench row: %+v", bench)
	}
	if bench.Port < DefaultPortMin || bench.Port > DefaultPortMax {
		t.Fatalf("bench port %d outside [%d, %d]", bench.Port, DefaultPortMin, DefaultPortMax)
	}
	if !bench.MemoryAttached {
		t.Fatalf("expected bench.MemoryAttached=true")
	}

	receipt, err := h.store.GetVolumeReceipt(ctx, "alice")
	if err != nil {
		t.Fatalf("GetVolumeReceipt(alice): %v", err)
	}
	if receipt.OwnerPrincipal != principalAlice || receipt.SizeBytes != db.DefaultVolumeSizeBytes || receipt.InodeLimit != db.DefaultVolumeInodeLimit {
		t.Fatalf("unexpected volume receipt: %+v", receipt)
	}

	mirror, err := db.ReadOwnersMirror(h.ownersPath)
	if err != nil {
		t.Fatalf("ReadOwnersMirror: %v", err)
	}
	if mirror.Owners["alice"] != principalAlice {
		t.Fatalf("owners.json[alice] = %q, want %q", mirror.Owners["alice"], principalAlice)
	}

	table, err := proxy.LoadRouteTable(h.routesPath)
	if err != nil {
		t.Fatalf("LoadRouteTable: %v", err)
	}
	route, ok := table.ByOwner(principalAlice)
	if !ok || route.SandboxID != "alice" || route.AdminOnly {
		t.Fatalf("unexpected route: ok=%v route=%+v", ok, route)
	}
	if route.Upstream != fmt.Sprintf("http://127.0.0.1:%d", bench.Port) {
		t.Fatalf("route.Upstream = %q, want port %d", route.Upstream, bench.Port)
	}

	// Verify UID 1000 passed to router-key and forward-unit managers.
	if len(h.routerKeys.calls) == 0 || h.routerKeys.calls[0].Cred != (RuntimeCredential{UID: 1000, GID: 1000}) {
		t.Fatalf("router key cred = %+v, want 1000:1000", h.routerKeys.calls)
	}
	if len(h.forwards.ensureCreds) == 0 || h.forwards.ensureCreds[0] != (RuntimeCredential{UID: 1000, GID: 1000}) {
		t.Fatalf("forward unit cred = %+v, want 1000:1000", h.forwards.ensureCreds)
	}

	// Verify sandbox limits, TmpfsBytes, UDS ExtraMounts, non-secret Env, and L7 providers.
	if h.backend.EnsureCount() != 1 {
		t.Fatalf("SandboxBackend.Ensure count = %d, want 1", h.backend.EnsureCount())
	}
	spec := h.backend.ensureCalls[0]
	if spec.Limits.CPUs != 2 || spec.Limits.MemoryBytes != 4<<30 || spec.Limits.SwapBytes != 0 || spec.Limits.PidsLimit != 256 {
		t.Fatalf("unexpected sandbox limits: %+v", spec.Limits)
	}
	if spec.TmpfsBytes != sandbox.DefaultTmpfsBytes {
		t.Fatalf("spec.TmpfsBytes = %d, want %d", spec.TmpfsBytes, sandbox.DefaultTmpfsBytes)
	}
	if len(spec.ExtraMounts) != 2 {
		t.Fatalf("expected 2 UDS ExtraMounts (egress.sock + run dir), got %+v", spec.ExtraMounts)
	}
	if spec.ExtraMounts[0].Destination != sandbox.EgressSocketContainerPath || spec.ExtraMounts[0].Source != sandbox.EgressSocketHostPath {
		t.Fatalf("unexpected egress mount: %+v", spec.ExtraMounts[0])
	}
	if spec.ExtraMounts[1].Destination != sandbox.SandboxRunContainerPath || !strings.HasSuffix(spec.ExtraMounts[1].Source, "/alice") {
		t.Fatalf("unexpected sandbox run mount: %+v", spec.ExtraMounts[1])
	}
	if spec.Env["ANVIL_ROUTER_BASE_URL"] != "http://127.0.0.1:8000/v1" ||
		spec.Env["ANVIL_MEMORY_BASE_URL"] != "http://127.0.0.1:8888/v1/memory/mcp" ||
		spec.Env["ANVIL_DEFAULT_MODEL"] != DefaultModel {
		t.Fatalf("unexpected guest non-secret Env: %+v", spec.Env)
	}
	if len(spec.Providers) != 2 {
		t.Fatalf("expected 2 L7 providers (router + memory), got %d", len(spec.Providers))
	}
	for _, prov := range spec.Providers {
		if prov.Protocol != sandbox.ProviderProtocolREST || prov.Enforcement != sandbox.ProviderEnforcementEnforce {
			t.Fatalf("weak L7 provider spec: %+v", prov)
		}
		if len(prov.Binaries) != 1 || prov.Binaries[0] != DefaultGuestNodeBinary {
			t.Fatalf("unexpected provider %s Binaries = %v, want [%s]", prov.Name, prov.Binaries, DefaultGuestNodeBinary)
		}
		if len(prov.AllowedPaths) == 0 {
			t.Fatalf("provider %s missing AllowedPaths", prov.Name)
		}
		if prov.Headers["Authorization"] != "Bearer ${"+prov.CredentialEnv+"}" {
			t.Fatalf("provider %s unexpected Authorization header %q", prov.Name, prov.Headers["Authorization"])
		}
	}
	if spec.Providers[0].CredentialEnv != "ANVIL_ROUTER_KEY" || spec.Providers[1].CredentialEnv != "ANVIL_MEMORY_KEY" {
		t.Fatalf("unexpected L7 credential env vars: router=%q memory=%q", spec.Providers[0].CredentialEnv, spec.Providers[1].CredentialEnv)
	}

	// Second reconcile must be idempotent (no re-creation, no reload).
	reloadsBefore := h.control.reloadCount
	rep2, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("second ReconcileOnce failed: %v", err)
	}
	if len(rep2.Provisioned) != 0 || h.backend.EnsureCount() != 1 || h.volumes.CallCount() != 1 {
		t.Fatalf("second reconcile should be a no-op: rep=%+v ensure=%d vol=%d", rep2, h.backend.EnsureCount(), h.volumes.CallCount())
	}
	if h.control.reloadCount != reloadsBefore {
		t.Fatalf("unexpected proxy reload on idempotent reconcile")
	}

	// Verify RunReconciler ticks cleanly and exits on context cancel.
	h.prov.cfg.ReconcileInterval = 15 * time.Millisecond
	loopCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if err := h.prov.RunReconciler(loopCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("RunReconciler err = %v, want context.DeadlineExceeded", err)
	}
}

// --- 2. Ungranted denied on provision.sock & interop with proxy.UnixProvisionerClient ---

func TestProvisionSocketUngrantedDeniedAndGrantedFlow(t *testing.T) {
	h := newTestHarness(t, nil)
	h.roster.SetGrants(
		Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"},
		Grant{PrincipalID: principalBob, Username: "bob", Role: "member", Disabled: true},
	)

	sockPath := filepath.Join(t.TempDir(), "provision.sock")
	srv, err := StartSocketServer(SocketConfig{
		SocketPath:  sockPath,
		Provisioner: h.prov,
		SocketMode:  0o660,
	})
	if err != nil {
		t.Fatalf("StartSocketServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Verify 0660 permissions on bound socket.
	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("lstat provision.sock: %v", err)
	}
	if fi.Mode().Perm() != 0o660 {
		t.Fatalf("provision.sock mode = %04o, want 0660", fi.Mode().Perm())
	}

	client := proxy.NewUnixProvisionerClient(sockPath, 3*time.Second)
	ctx := context.Background()

	// Ungranted principal -> denied without calling SandboxBackend.Ensure or VolumeEnsurer.
	resp, err := client.EnsureBench(ctx, principalCharlie)
	if err != nil {
		t.Fatalf("EnsureBench(ungranted): %v", err)
	}
	if resp.Status != "denied" {
		t.Fatalf("ungranted status = %q, want denied", resp.Status)
	}
	if h.backend.EnsureCount() != 0 || h.volumes.CallCount() != 0 {
		t.Fatalf("ungranted request must not invoke SandboxBackend.Ensure (%d) or VolumeEnsurer (%d)", h.backend.EnsureCount(), h.volumes.CallCount())
	}

	// Disabled principal -> denied without calling SandboxBackend.Ensure.
	resp, err = client.EnsureBench(ctx, principalBob)
	if err != nil {
		t.Fatalf("EnsureBench(disabled): %v", err)
	}
	if resp.Status != "denied" {
		t.Fatalf("disabled status = %q, want denied", resp.Status)
	}
	if h.backend.EnsureCount() != 0 {
		t.Fatalf("disabled request must not invoke SandboxBackend.Ensure")
	}

	// Granted principal -> queued single-flight ("provisioning", retry_after=3), then "ready".
	resp, err = client.EnsureBench(ctx, principalAlice)
	if err != nil {
		t.Fatalf("EnsureBench(alice): %v", err)
	}
	if resp.Status != "provisioning" || resp.RetryAfter != DefaultRetryAfterSeconds {
		t.Fatalf("granted response = %+v, want status=provisioning retry_after=3", resp)
	}

	if err := h.prov.WaitInFlight(ctx); err != nil {
		t.Fatalf("WaitInFlight: %v", err)
	}
	if h.backend.EnsureCount() != 1 {
		t.Fatalf("SandboxBackend.Ensure count = %d, want 1", h.backend.EnsureCount())
	}

	// Follow-up ensure after completion returns "ready".
	resp2, err := client.EnsureBench(ctx, principalAlice)
	if err != nil {
		t.Fatalf("second EnsureBench(alice): %v", err)
	}
	if resp2.Status != "ready" {
		t.Fatalf("second status = %q, want ready", resp2.Status)
	}
}

// --- 3. Capacity ceiling (max_sandboxes) & 24 GiB host disk floor ---

func TestCapacityCeilingAndDiskFloorRejectWithoutCallingEnsure(t *testing.T) {
	t.Run("max_sandboxes ceiling", func(t *testing.T) {
		h := newTestHarness(t, func(cfg *Config) {
			cfg.MaxSandboxes = 1
			cfg.AdminHostPrincipal = principalOperator
		})
		// Provision Track A operator + 1 guest (Alice). Track A must NOT count against max_sandboxes.
		h.roster.SetGrants(
			Grant{PrincipalID: principalOperator, Username: "operator", Role: "admin"},
			Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"},
		)
		ctx := context.Background()
		if _, err := h.prov.ReconcileOnce(ctx); err != nil {
			t.Fatalf("initial reconcile with operator + 1 guest failed: %v", err)
		}
		if h.backend.EnsureCount() != 1 {
			t.Fatalf("expected exactly 1 guest SandboxBackend.Ensure, got %d", h.backend.EnsureCount())
		}

		// Add second guest (Bob) -> exceeds max_sandboxes=1.
		h.roster.SetGrants(
			Grant{PrincipalID: principalOperator, Username: "operator", Role: "admin"},
			Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"},
			Grant{PrincipalID: principalBob, Username: "bob", Role: "member"},
		)

		// ReconcileOnce must reject Bob with structured CapacityError without calling Ensure or disturbing Alice.
		_, err := h.prov.ReconcileOnce(ctx)
		if !errors.Is(err, ErrCapacityFull) {
			t.Fatalf("ReconcileOnce err = %v, want ErrCapacityFull", err)
		}
		var capErr *CapacityError
		if !errors.As(err, &capErr) || capErr.ActiveGuests != 1 || capErr.MaxSandboxes != 1 {
			t.Fatalf("expected structured CapacityError(1/1), got %v", err)
		}
		if h.backend.EnsureCount() != 1 || h.volumes.CallCount() != 1 {
			t.Fatalf("capacity rejection must not call Ensure (%d) or VolumeEnsurer (%d)", h.backend.EnsureCount(), h.volumes.CallCount())
		}

		// Alice must still be running and routed untouched.
		aliceBench, err := h.store.GetBench(ctx, "alice")
		if err != nil || aliceBench.Phase != PhaseRunning {
			t.Fatalf("Alice should remain undisturbed: bench=%+v err=%v", aliceBench, err)
		}

		// provision.sock must return "denied" for Bob without invoking SandboxBackend.Ensure.
		sockPath := filepath.Join(t.TempDir(), "provision.sock")
		srv, err := StartSocketServer(SocketConfig{SocketPath: sockPath, Provisioner: h.prov})
		if err != nil {
			t.Fatalf("StartSocketServer: %v", err)
		}
		defer func() { _ = srv.Close() }()

		resp, err := proxy.NewUnixProvisionerClient(sockPath, 3*time.Second).EnsureBench(ctx, principalBob)
		if err != nil {
			t.Fatalf("provision.sock EnsureBench(bob): %v", err)
		}
		if resp.Status != "denied" {
			t.Fatalf("provision.sock capacity-full status = %q, want denied", resp.Status)
		}
		if h.backend.EnsureCount() != 1 {
			t.Fatalf("provision.sock capacity rejection called SandboxBackend.Ensure")
		}
	})

	t.Run("24 GiB disk free-space floor", func(t *testing.T) {
		h := newTestHarness(t, nil)
		// First provision Alice with plenty of space.
		h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
		ctx := context.Background()
		if _, err := h.prov.ReconcileOnce(ctx); err != nil {
			t.Fatalf("initial reconcile for Alice failed: %v", err)
		}

		// Drop host /data free space below 24 GiB floor (e.g. 20 GiB).
		h.freeBytes.Store(20 << 30)
		h.roster.SetGrants(
			Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"},
			Grant{PrincipalID: principalBob, Username: "bob", Role: "member"},
		)

		_, err := h.prov.ReconcileOnce(ctx)
		if !errors.Is(err, ErrInsufficientDiskSpace) {
			t.Fatalf("ReconcileOnce err = %v, want ErrInsufficientDiskSpace", err)
		}
		var diskErr *DiskSpaceError
		if !errors.As(err, &diskErr) || diskErr.FreeBytes != 20<<30 || diskErr.MinRequiredBytes != DefaultMinHostFreeBytes {
			t.Fatalf("expected structured DiskSpaceError, got %v", err)
		}
		if h.backend.EnsureCount() != 1 || h.volumes.CallCount() != 1 {
			t.Fatalf("disk floor rejection must not invoke Ensure (%d) or VolumeEnsurer (%d)", h.backend.EnsureCount(), h.volumes.CallCount())
		}

		// provision.sock must also deny Bob cleanly without calling Ensure.
		sockPath := filepath.Join(t.TempDir(), "provision.sock")
		srv, err := StartSocketServer(SocketConfig{SocketPath: sockPath, Provisioner: h.prov})
		if err != nil {
			t.Fatalf("StartSocketServer: %v", err)
		}
		defer func() { _ = srv.Close() }()

		resp, err := proxy.NewUnixProvisionerClient(sockPath, 3*time.Second).EnsureBench(ctx, principalBob)
		if err != nil {
			t.Fatalf("provision.sock EnsureBench(bob): %v", err)
		}
		if resp.Status != "denied" {
			t.Fatalf("provision.sock low-disk status = %q, want denied", resp.Status)
		}
		if h.backend.EnsureCount() != 1 {
			t.Fatalf("provision.sock low-disk rejection called SandboxBackend.Ensure")
		}
	})
}

// --- 4. Non-destructive revocation ordering & volume/owners.json preservation ---

func TestNonDestructiveRevocationPreservesVolumeAndOwners(t *testing.T) {
	h := newTestHarness(t, nil)
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})

	ctx := context.Background()
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}

	// Clear event recorder before revoking Alice.
	h.recorder.mu.Lock()
	h.recorder.events = nil
	h.recorder.mu.Unlock()

	// Revoke Alice by removing her from Connect's roster.
	h.roster.SetGrants()
	rep, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("revoke reconcile failed: %v", err)
	}
	if len(rep.Revoked) != 1 || rep.Revoked[0] != principalAlice {
		t.Fatalf("Revoked = %v, want [%s]", rep.Revoked, principalAlice)
	}

	// Verify exact revocation ordering: dual control.sock revokes FIRST (global principal +
	// sandbox-wide), then forward stop, sandbox stop, routes.json write (removal), and proxy reload.
	events := h.recorder.Events()
	wantOrder := []string{
		"control_revoke:",
		"control_revoke:alice",
		"forward_stop:alice",
		"sandbox_stop:alice",
		"routes_write",
		"control_reload",
	}
	if len(events) != len(wantOrder) {
		t.Fatalf("revocation events = %v, want %v", events, wantOrder)
	}
	for i := range wantOrder {
		if events[i] != wantOrder[i] {
			t.Fatalf("revocation step %d = %q, want %q (all=%v)", i, events[i], wantOrder[i], events)
		}
	}

	// Verify dual control.sock revoke payloads:
	//   [0]: global principal revoke (sub=principalAlice, sandbox_id="", TTL=300)
	//   [1]: sandbox-wide revoke (sub="", sandbox_id="alice", TTL=300)
	if len(h.control.revokeReqs) != 2 {
		t.Fatalf("expected 2 dual control revoke reqs, got %d (%+v)", len(h.control.revokeReqs), h.control.revokeReqs)
	}
	globalRev := h.control.revokeReqs[0]
	if globalRev.Sub != principalAlice || globalRev.SandboxID != "" || globalRev.TTLSeconds == nil || *globalRev.TTLSeconds != 300 {
		t.Fatalf("unexpected global principal revoke request: %+v", globalRev)
	}
	sandboxRev := h.control.revokeReqs[1]
	if sandboxRev.Sub != "" || sandboxRev.SandboxID != "alice" || sandboxRev.TTLSeconds == nil || *sandboxRev.TTLSeconds != 300 {
		t.Fatalf("unexpected sandbox-wide revoke request: %+v", sandboxRev)
	}

	// Verify forward stop ran with UID/GID 1000.
	if len(h.forwards.stopCreds) != 1 || h.forwards.stopCreds[0] != (RuntimeCredential{UID: 1000, GID: 1000}) {
		t.Fatalf("forward stop cred = %+v, want 1000:1000", h.forwards.stopCreds)
	}

	// Route must be removed from routes.json.
	table, err := proxy.LoadRouteTable(h.routesPath)
	if err != nil {
		t.Fatalf("LoadRouteTable after revoke: %v", err)
	}
	if _, ok := table.ByOwner(principalAlice); ok {
		t.Fatal("Alice route must be removed after revocation")
	}

	// CRITICAL: Volume, volume_receipts, SQLite bench record, and owners.json MUST be preserved!
	if !h.volumes.HasVolume("alice") {
		t.Fatal("persistent volume must be preserved on revocation")
	}
	bench, err := h.store.GetBench(ctx, "alice")
	if err != nil || bench.Phase != PhaseRevoked || bench.OwnerPrincipal != principalAlice {
		t.Fatalf("bench record must be preserved as revoked: bench=%+v err=%v", bench, err)
	}
	if _, err := h.store.GetVolumeReceipt(ctx, "alice"); err != nil {
		t.Fatalf("volume receipt must be preserved on revocation: %v", err)
	}
	mirror, err := db.ReadOwnersMirror(h.ownersPath)
	if err != nil || mirror.Owners["alice"] != principalAlice {
		t.Fatalf("owners.json must preserve alice -> %s: mirror=%+v err=%v", principalAlice, mirror, err)
	}

	// Re-enabling Alice's grant restores her existing sandbox & volume with same sandbox_id.
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	repReenable, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("re-enable reconcile failed: %v", err)
	}
	if len(repReenable.Started) != 1 || repReenable.Started[0] != "alice" {
		t.Fatalf("expected Started=[alice] on re-enable, got %+v", repReenable)
	}
	table, err = proxy.LoadRouteTable(h.routesPath)
	if err != nil {
		t.Fatalf("LoadRouteTable after re-enable: %v", err)
	}
	if r, ok := table.ByOwner(principalAlice); !ok || r.SandboxID != "alice" {
		t.Fatalf("expected restored route for alice, got ok=%v r=%+v", ok, r)
	}
}

// --- 5. Username collision disambiguation ---

func TestUsernameCollisionDisambiguatesSandboxID(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	// Principal A gets username "alice" -> sandbox_id "alice".
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("provision first alice: %v", err)
	}

	// Revoke Principal A -> "alice" and its volume remain bound to Principal A.
	h.roster.SetGrants()
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("revoke first alice: %v", err)
	}

	// Principal B is granted with the SAME username "alice".
	h.roster.SetGrants(Grant{PrincipalID: principalBob, Username: "alice", Role: "member"})
	rep, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("provision second alice: %v", err)
	}
	if len(rep.Provisioned) != 1 {
		t.Fatalf("expected 1 provisioned bench, got %v", rep.Provisioned)
	}
	bobSandboxID := rep.Provisioned[0]
	if bobSandboxID == "alice" {
		t.Fatal("Principal B reused Principal A's revoked sandbox_id \"alice\"!")
	}
	if !strings.HasPrefix(bobSandboxID, "alice-") {
		t.Fatalf("expected disambiguated sandbox_id starting with \"alice-\", got %q", bobSandboxID)
	}

	// Verify both ownership records exist cleanly in owners.json and volumes are separate.
	mirror, err := db.ReadOwnersMirror(h.ownersPath)
	if err != nil {
		t.Fatalf("ReadOwnersMirror: %v", err)
	}
	if mirror.Owners["alice"] != principalAlice {
		t.Fatalf("owners.json[alice] = %q, want %q", mirror.Owners["alice"], principalAlice)
	}
	if mirror.Owners[bobSandboxID] != principalBob {
		t.Fatalf("owners.json[%s] = %q, want %q", bobSandboxID, mirror.Owners[bobSandboxID], principalBob)
	}

	recA, err := h.store.GetVolumeReceipt(ctx, "alice")
	if err != nil {
		t.Fatalf("GetVolumeReceipt(alice): %v", err)
	}
	recB, err := h.store.GetVolumeReceipt(ctx, bobSandboxID)
	if err != nil {
		t.Fatalf("GetVolumeReceipt(%s): %v", bobSandboxID, err)
	}
	if recA.VolumeName == recB.VolumeName || recA.FSUUID == recB.FSUUID {
		t.Fatalf("Principal B must never reuse Principal A's volume: A=%+v B=%+v", recA, recB)
	}

	// Also verify owners.json alone (even on a fresh SQLite DB) prevents reassignment.
	h2 := newTestHarness(t, nil)
	if err := db.WriteOwnersMirror(h2.ownersPath, map[string]string{
		"alice": principalAlice,
	}); err != nil {
		t.Fatalf("seed owners.json: %v", err)
	}
	h2.roster.SetGrants(Grant{PrincipalID: principalBob, Username: "alice", Role: "member"})
	rep2, err := h2.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("reconcile with pre-seeded owners.json: %v", err)
	}
	if len(rep2.Provisioned) != 1 || rep2.Provisioned[0] == "alice" {
		t.Fatalf("expected disambiguated ID against pre-seeded owners.json, got %v", rep2.Provisioned)
	}
}

// --- 6. Deferred personal Hindsight memory enrollment retry ---

func TestDeferredMemoryEnrollmentRetriesAutomatically(t *testing.T) {
	h := newTestHarness(t, nil)
	h.memory.failRemaining = 1 // Fail initial attempt, succeed on next 60s reconcile.
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})

	ctx := context.Background()
	rep1, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("initial reconcile should succeed even when memory is deferred: %v", err)
	}
	if len(rep1.Provisioned) != 1 || rep1.Provisioned[0] != "alice" {
		t.Fatalf("expected alice provisioned, got %+v", rep1)
	}
	if len(rep1.MemoryDeferred) != 1 || rep1.MemoryDeferred[0] != "alice" {
		t.Fatalf("expected MemoryDeferred=[alice], got %+v", rep1)
	}

	bench1, err := h.store.GetBench(ctx, "alice")
	if err != nil || bench1.Phase != PhaseRunning || bench1.MemoryAttached {
		t.Fatalf("expected running bench with memory_attached=false, got %+v err=%v", bench1, err)
	}

	// Second reconcile retries memory enrollment and attaches provider without restarting sandbox.
	rep2, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("second reconcile failed: %v", err)
	}
	if len(rep2.MemoryAttached) != 1 || rep2.MemoryAttached[0] != "alice" {
		t.Fatalf("expected MemoryAttached=[alice], got %+v", rep2)
	}
	if len(h.backend.attachCalls) != 1 || h.backend.attachCalls[0].Provider.Name != DefaultMemoryProviderName {
		t.Fatalf("expected AttachProvider for %s, got %+v", DefaultMemoryProviderName, h.backend.attachCalls)
	}
	if len(h.backend.stopCalls) != 0 || h.backend.UpgradeCount() != 0 {
		t.Fatalf("memory retry must not stop or upgrade running sandbox")
	}

	bench2, err := h.store.GetBench(ctx, "alice")
	if err != nil || !bench2.MemoryAttached {
		t.Fatalf("expected memory_attached=true after retry, got %+v err=%v", bench2, err)
	}
}

// --- 7. Background reconcile NEVER auto-upgrades vs explicit UpgradeExisting ---

func TestBackgroundReconcileNeverAutoUpgradesVsExplicitUpgradeExisting(t *testing.T) {
	h := newTestHarness(t, nil)
	h.roster.SetGrants(
		Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"},
		Grant{PrincipalID: principalBob, Username: "bob", Role: "member"},
	)

	ctx := context.Background()
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}

	// Revoke Bob so we also verify UpgradeExisting skips revoked sandboxes.
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("revoke bob: %v", err)
	}

	// Publish a new base image & digest.
	newDigest := "sha256:" + sha256Hex("base-v2")
	h.identity.mu.Lock()
	h.identity.digest = newDigest
	h.identity.mu.Unlock()
	h.prov.SetDesiredImage("anvil-bench/pi-roam-guest:v2", newDigest, "")

	// Run background 60s reconciles -> MUST NOT auto-upgrade or restart Alice!
	stopCountBefore := len(h.backend.stopCalls)
	rep, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("reconcile after image update: %v", err)
	}
	if h.backend.UpgradeCount() != 0 {
		t.Fatalf("background reconcile must NEVER call SandboxBackend.Upgrade (called %d times)", h.backend.UpgradeCount())
	}
	if len(h.backend.stopCalls) != stopCountBefore {
		t.Fatalf("background reconcile must NEVER stop active sandboxes on image change")
	}
	if len(rep.SkippedUpgrades) != 1 || rep.SkippedUpgrades[0] != "alice" {
		t.Fatalf("expected SkippedUpgrades=[alice], got %+v", rep)
	}

	// Explicit --upgrade-existing (UpgradeExisting) upgrades Alice while preserving /sandbox/data,
	// and skips revoked Bob.
	upRep, err := h.prov.UpgradeExisting(ctx)
	if err != nil {
		t.Fatalf("UpgradeExisting failed: %v", err)
	}
	if len(upRep.Upgraded) != 1 || upRep.Upgraded[0] != "alice" {
		t.Fatalf("expected Upgraded=[alice], got %+v", upRep)
	}
	if len(upRep.Skipped) != 1 || upRep.Skipped[0] != "bob" {
		t.Fatalf("expected Skipped=[bob], got %+v", upRep)
	}
	if h.backend.UpgradeCount() != 1 {
		t.Fatalf("SandboxBackend.Upgrade count = %d, want 1", h.backend.UpgradeCount())
	}
	if h.backend.upgradeCalls[0].DataVolume.Destination != sandbox.DataMountDestination {
		t.Fatalf("upgrade must preserve %s mount", sandbox.DataMountDestination)
	}

	bench, err := h.store.GetBench(ctx, "alice")
	if err != nil || bench.ImageDigest != newDigest {
		t.Fatalf("expected updated image digest %q, got %+v err=%v", newDigest, bench, err)
	}

	// Second UpgradeExisting sees Alice already up to date.
	upRep2, err := h.prov.UpgradeExisting(ctx)
	if err != nil {
		t.Fatalf("second UpgradeExisting: %v", err)
	}
	if len(upRep2.UpToDate) != 1 || upRep2.UpToDate[0] != "alice" || h.backend.UpgradeCount() != 1 {
		t.Fatalf("expected UpToDate=[alice], got %+v (upgrade calls=%d)", upRep2, h.backend.UpgradeCount())
	}
}

// --- 8. Opt-in Track A admin_only pairing & fail-closed checks ---

func TestTrackAAdminOnlyPairingAndTransitions(t *testing.T) {
	// Default (unconfigured identity.admin_host_principal): Track A denied fail-closed for everyone.
	hDefault := newTestHarness(t, nil)
	if err := hDefault.prov.EvaluateTrackAPairing(principalOperator, "admin"); !errors.Is(err, ErrTrackADenied) {
		t.Fatalf("unconfigured Track A should deny fail-closed, got %v", err)
	}

	// Configured opt-in Track A for principalOperator.
	h := newTestHarness(t, func(cfg *Config) {
		cfg.AdminHostPrincipal = principalOperator
	})

	// Non-owner admin denied fail-closed.
	if err := h.prov.EvaluateTrackAPairing(principalAlice, "admin"); !errors.Is(err, ErrTrackADenied) {
		t.Fatalf("non-owner admin should be denied Track A, got %v", err)
	}
	// Owner with role=member denied fail-closed.
	if err := h.prov.EvaluateTrackAPairing(principalOperator, "member"); !errors.Is(err, ErrTrackADenied) {
		t.Fatalf("owner with role=member should be denied Track A, got %v", err)
	}
	// Owner with role=admin allowed.
	if err := h.prov.EvaluateTrackAPairing(principalOperator, "admin"); err != nil {
		t.Fatalf("configured operator admin should be allowed Track A, got %v", err)
	}

	ctx := context.Background()
	h.roster.SetGrants(
		Grant{PrincipalID: principalOperator, Username: "operator", Role: "admin"},
		Grant{PrincipalID: principalAlice, Username: "alice", Role: "admin"}, // guest admin stays Track B!
	)
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("reconcile operator + guest admin: %v", err)
	}

	table, err := proxy.LoadRouteTable(h.routesPath)
	if err != nil {
		t.Fatalf("LoadRouteTable: %v", err)
	}
	opRoute, ok := table.ByOwner(principalOperator)
	if !ok || !opRoute.AdminOnly || opRoute.Upstream != DefaultOperatorUpstream {
		t.Fatalf("expected admin_only Track A route for operator, got ok=%v route=%+v", ok, opRoute)
	}
	aliceRoute, ok := table.ByOwner(principalAlice)
	if !ok || aliceRoute.AdminOnly {
		t.Fatalf("non-owner admin must stay in isolated Track B guest bench, got ok=%v route=%+v", ok, aliceRoute)
	}
	if h.backend.EnsureCount() != 1 {
		t.Fatalf("Track A operator must not call SandboxBackend.Ensure; count = %d, want 1 (Alice only)", h.backend.EnsureCount())
	}

	// Demote operator admin -> member: cuts Track A route and provisions isolated Track B guest.
	h.roster.SetGrants(
		Grant{PrincipalID: principalOperator, Username: "operator", Role: "member"},
		Grant{PrincipalID: principalAlice, Username: "alice", Role: "admin"},
	)
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("demote operator admin->member: %v", err)
	}
	table, err = proxy.LoadRouteTable(h.routesPath)
	if err != nil {
		t.Fatalf("LoadRouteTable after demotion: %v", err)
	}
	opRoute, ok = table.ByOwner(principalOperator)
	if !ok || opRoute.AdminOnly || opRoute.Upstream == DefaultOperatorUpstream {
		t.Fatalf("demoted operator must be moved to Track B guest route, got ok=%v route=%+v", ok, opRoute)
	}
	if h.backend.EnsureCount() != 2 {
		t.Fatalf("expected guest sandbox provisioned for demoted operator, EnsureCount=%d", h.backend.EnsureCount())
	}

	// Promote operator member -> admin: cuts guest sessions, stops guest sandbox (keeps volume), restores Track A.
	h.roster.SetGrants(
		Grant{PrincipalID: principalOperator, Username: "operator", Role: "admin"},
		Grant{PrincipalID: principalAlice, Username: "alice", Role: "admin"},
	)
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("promote operator member->admin: %v", err)
	}
	table, err = proxy.LoadRouteTable(h.routesPath)
	if err != nil {
		t.Fatalf("LoadRouteTable after promotion: %v", err)
	}
	opRoute, ok = table.ByOwner(principalOperator)
	if !ok || !opRoute.AdminOnly || opRoute.Upstream != DefaultOperatorUpstream {
		t.Fatalf("promoted operator must return to Track A admin_only route, got ok=%v route=%+v", ok, opRoute)
	}
	if !h.volumes.HasVolume(opRoute.SandboxID) {
		t.Fatal("guest volume must be preserved when operator switches back to Track A")
	}

	// Inject an unauthorized admin_only route for Rogue into routes.json -> reconciler strips it fail-closed.
	rawRoutes, _ := h.prov.cfg.Routes.ReadRoutes(ctx)
	rawRoutes = append(rawRoutes, proxy.Route{
		SandboxID:      "rogue-op",
		OwnerPrincipal: principalRogue,
		OwnerUsername:  "rogue",
		Upstream:       DefaultOperatorUpstream,
		AdminOnly:      true,
	})
	if err := h.prov.cfg.Routes.WriteRoutes(ctx, rawRoutes); err != nil {
		t.Fatalf("inject unauthorized admin_only route: %v", err)
	}
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("reconcile unauthorized admin_only route: %v", err)
	}
	table, _ = proxy.LoadRouteTable(h.routesPath)
	if _, found := table.ByOwner(principalRogue); found {
		t.Fatal("unauthorized admin_only route for non-owner must be removed fail-closed")
	}
}

// --- 9. UID 1000 privilege drop enforcement across openshell / systemctl --user / router-key ---

type recordingDropper struct {
	mu   sync.Mutex
	cmds []DroppedCommand
}

func (d *recordingDropper) RunAs(_ context.Context, cmd DroppedCommand) (sandbox.CommandResult, error) {
	if err := ValidateRuntimeCredential(cmd.Cred); err != nil {
		return sandbox.CommandResult{}, err
	}
	d.mu.Lock()
	d.cmds = append(d.cmds, cmd)
	d.mu.Unlock()
	if cmd.Name == "anvil-serving" {
		return sandbox.CommandResult{Stdout: []byte(`{"sha256":"` + sha256Hex("k") + `"}`)}, nil
	}
	return sandbox.CommandResult{Stdout: []byte(`{}`)}, nil
}

func TestPrivilegeDropEnforcesUID1000AndFailsClosedOnRoot(t *testing.T) {
	// Fail closed on UID 0 or GID 0 everywhere.
	for _, bad := range []RuntimeCredential{{UID: 0, GID: 1000}, {UID: 1000, GID: 0}, {UID: 0, GID: 0}} {
		if err := ValidateRuntimeCredential(bad); !errors.Is(err, ErrPrivilegeDropRequired) {
			t.Fatalf("ValidateRuntimeCredential(%+v) = %v, want ErrPrivilegeDropRequired", bad, err)
		}
		if _, err := (OSPrivilegeDropper{}).RunAs(context.Background(), DroppedCommand{
			Name: "true",
			Cred: bad,
		}); !errors.Is(err, ErrPrivilegeDropRequired) {
			t.Fatalf("OSPrivilegeDropper.RunAs(%+v) = %v, want ErrPrivilegeDropRequired", bad, err)
		}
		if _, err := NewDroppedSandboxRunner(&recordingDropper{}, bad); !errors.Is(err, ErrPrivilegeDropRequired) {
			t.Fatalf("NewDroppedSandboxRunner(%+v) = %v, want ErrPrivilegeDropRequired", bad, err)
		}
		if _, err := NewDroppedForwardUnitManager(&recordingDropper{}, bad); !errors.Is(err, ErrPrivilegeDropRequired) {
			t.Fatalf("NewDroppedForwardUnitManager(%+v) = %v, want ErrPrivilegeDropRequired", bad, err)
		}
		if _, err := NewDroppedRouterKeyClient(&recordingDropper{}, DefaultRouterURL, "/tmp", bad); !errors.Is(err, ErrPrivilegeDropRequired) {
			t.Fatalf("NewDroppedRouterKeyClient(%+v) = %v, want ErrPrivilegeDropRequired", bad, err)
		}
	}

	// Provisioner constructor fails closed if RuntimeCredential explicitly specifies UID 0.
	dir := t.TempDir()
	store, err := db.Open(filepath.Join(dir, "control.db"), db.WithMountDetector(func(string) (string, error) { return "ext4", nil }))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = store.Close() }()

	rootCred := RuntimeCredential{UID: 0, GID: 0}
	if _, err := New(Config{
		Store:             store,
		Sandbox:           newFakeSandboxBackend(nil),
		Roster:            &fakeRoster{},
		Volumes:           newFakeVolumeEnsurer(),
		RouterKeys:        &fakeRouterKeyClient{},
		ForwardUnits:      newFakeForwardUnits(nil),
		Control:           &fakeControlClient{},
		Routes:            &AtomicRouteFileWriter{Path: filepath.Join(dir, "routes.json")},
		RuntimeCredential: &rootCred,
	}); !errors.Is(err, ErrPrivilegeDropRequired) {
		t.Fatalf("New(UID 0) = %v, want ErrPrivilegeDropRequired", err)
	}

	// Verify openshell, systemctl --user, and router-key commands ALL execute under UID/GID 1000.
	dropper := &recordingDropper{}
	cred := RuntimeCredential{UID: DefaultRuntimeUID, GID: DefaultRuntimeGID}

	sbRunner, err := NewDroppedSandboxRunner(dropper, cred)
	if err != nil {
		t.Fatalf("NewDroppedSandboxRunner: %v", err)
	}
	if _, err := sbRunner.Run(context.Background(), sandbox.CommandRequest{
		Name: "openshell",
		Args: []string{"sandbox", "start", "--workspace", "guest-alice"},
	}); err != nil {
		t.Fatalf("sbRunner.Run: %v", err)
	}

	fwdMgr, err := NewDroppedForwardUnitManager(dropper, cred)
	if err != nil {
		t.Fatalf("NewDroppedForwardUnitManager: %v", err)
	}
	fwdConfigDir := filepath.Join(t.TempDir(), "anvil-bench")
	fwdMgr.ConfigDir = fwdConfigDir
	var fwdChownUIDs, fwdChownGIDs []int
	fwdMgr.ChownFunc = func(_ string, uid, gid int) error {
		fwdChownUIDs = append(fwdChownUIDs, uid)
		fwdChownGIDs = append(fwdChownGIDs, gid)
		return nil
	}
	if err := fwdMgr.EnsureForwardUnit(context.Background(), "alice", "guest-alice", 18473, cred); err != nil {
		t.Fatalf("EnsureForwardUnit: %v", err)
	}
	envPath := filepath.Join(fwdConfigDir, "forward-alice.env")
	envInfo, err := os.Lstat(envPath)
	if err != nil {
		t.Fatalf("stat forward-alice.env: %v", err)
	}
	if envInfo.Mode().Perm() != 0o600 {
		t.Fatalf("forward-alice.env mode = %04o, want 0600", envInfo.Mode().Perm())
	}
	envRaw, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read forward-alice.env: %v", err)
	}
	wantEnvFile := "ANVIL_BENCH_WORKSPACE=guest-alice\nANVIL_BENCH_PORT=18473\nANVIL_BENCH_GUEST_PORT=18471\n"
	if string(envRaw) != wantEnvFile {
		t.Fatalf("forward-alice.env content = %q, want %q", string(envRaw), wantEnvFile)
	}
	if len(fwdChownUIDs) == 0 || fwdChownUIDs[len(fwdChownUIDs)-1] != 1000 || fwdChownGIDs[len(fwdChownGIDs)-1] != 1000 {
		t.Fatalf("forward env chown = %v:%v, want 1000:1000", fwdChownUIDs, fwdChownGIDs)
	}
	if err := fwdMgr.StopForwardUnit(context.Background(), "alice", cred); err != nil {
		t.Fatalf("StopForwardUnit: %v", err)
	}
	if _, err := os.Lstat(envPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("forward-alice.env should be removed on StopForwardUnit, stat err=%v", err)
	}

	rkClient, err := NewDroppedRouterKeyClient(dropper, DefaultRouterURL, filepath.Join(t.TempDir(), "keys"), cred)
	if err != nil {
		t.Fatalf("NewDroppedRouterKeyClient: %v", err)
	}
	rkRes, err := rkClient.EnsureRouterKey(context.Background(), "alice", principalAlice, cred)
	if err != nil {
		t.Fatalf("EnsureRouterKey: %v", err)
	}
	if rkRes.CredentialDigest != sha256Hex("k") {
		t.Fatalf("unexpected router key digest: %+v", rkRes)
	}

	if len(dropper.cmds) != 5 {
		t.Fatalf("expected 5 dropped commands (openshell + daemon-reload + enable + disable + anvil-serving), got %d: %+v", len(dropper.cmds), dropper.cmds)
	}
	for i, cmd := range dropper.cmds {
		if cmd.Cred != cred {
			t.Fatalf("cmd[%d] (%s) cred = %+v, want %+v", i, cmd.Name, cmd.Cred, cred)
		}
	}
	wantUnit := fwdMgr.unitName("alice")
	if dropper.cmds[0].Name != "openshell" ||
		dropper.cmds[1].Name != "systemctl" || strings.Join(dropper.cmds[1].Args, " ") != "--user daemon-reload" ||
		dropper.cmds[2].Name != "systemctl" || strings.Join(dropper.cmds[2].Args, " ") != "--user enable --now "+wantUnit ||
		dropper.cmds[3].Name != "systemctl" || strings.Join(dropper.cmds[3].Args, " ") != "--user disable --now "+wantUnit ||
		dropper.cmds[4].Name != "anvil-serving" {
		t.Fatalf("unexpected dropped command sequence: %+v", dropper.cmds)
	}
	for _, arg := range dropper.cmds[4].Args {
		if arg == "--output-file" {
			t.Fatalf("anvil-serving child must never receive --output-file pointing into KeyDir: %v", dropper.cmds[4].Args)
		}
	}
}

// --- 10. provision.sock security hardening (symlinks, stale cleanup, mode/group, framing) ---

func TestProvisionSocketHardeningAndGroupChown(t *testing.T) {
	h := newTestHarness(t, nil)

	// Reject world-accessible mode fail-closed.
	if _, err := StartSocketServer(SocketConfig{
		SocketPath:  filepath.Join(t.TempDir(), "bad-mode.sock"),
		Provisioner: h.prov,
		SocketMode:  0o666,
	}); !errors.Is(err, ErrSocketPath) {
		t.Fatalf("expected ErrSocketPath for 0666 mode, got %v", err)
	}

	// Reject symlinked parent directory via descriptor-relative openat(O_NOFOLLOW).
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("mkdir real: %v", err)
	}
	linkDir := filepath.Join(base, "linkdir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := StartSocketServer(SocketConfig{
		SocketPath:  filepath.Join(linkDir, "provision.sock"),
		Provisioner: h.prov,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("expected ErrSymlinkPath for symlinked parent dir, got %v", err)
	}

	// Reject symlinked leaf.
	leafLink := filepath.Join(realDir, "leaf.sock")
	if err := os.Symlink(filepath.Join(realDir, "target.sock"), leafLink); err != nil {
		t.Fatalf("symlink leaf: %v", err)
	}
	if _, err := StartSocketServer(SocketConfig{
		SocketPath:  leafLink,
		Provisioner: h.prov,
	}); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("expected ErrSymlinkPath for symlinked leaf, got %v", err)
	}

	// Reject regular file at socket path.
	regFile := filepath.Join(realDir, "regular.sock")
	if err := os.WriteFile(regFile, []byte("not-a-socket"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if _, err := StartSocketServer(SocketConfig{
		SocketPath:  regFile,
		Provisioner: h.prov,
	}); !errors.Is(err, ErrSocketPath) {
		t.Fatalf("expected ErrSocketPath for regular file, got %v", err)
	}

	// Stale socket (ECONNREFUSED) is cleaned up safely, and group chown runs BEFORE publish.
	stalePath := filepath.Join(realDir, "provision.sock")
	staleLn, err := net.Listen("unix", stalePath)
	if err != nil {
		t.Fatalf("create stale socket: %v", err)
	}
	staleLn.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = staleLn.Close()

	var chownGID int
	var chownCalled bool
	srv, err := StartSocketServer(SocketConfig{
		SocketPath:  stalePath,
		Provisioner: h.prov,
		SocketMode:  0o660,
		SocketGroup: DefaultProvisionSocketGroup,
		GroupLookupFunc: func(name string) (int, error) {
			if name != DefaultProvisionSocketGroup {
				return -1, errors.New("unexpected group")
			}
			return 987, nil
		},
		ChownFunc: func(path string, uid, gid int) error {
			chownCalled = true
			chownGID = gid
			// Must be called on staging socket BEFORE atomic rename into stalePath!
			if path == stalePath {
				return errors.New("chown called after publish instead of on staging socket")
			}
			return nil
		},
		MaxRequestBytes: 256,
	})
	if err != nil {
		t.Fatalf("StartSocketServer over stale socket failed: %v", err)
	}
	if !chownCalled || chownGID != 987 {
		t.Fatalf("expected ChownFunc called with gid=987, got called=%v gid=%d", chownCalled, chownGID)
	}

	// Active socket at same path MUST be rejected fail-closed!
	if _, err := StartSocketServer(SocketConfig{
		SocketPath:  stalePath,
		Provisioner: h.prov,
	}); !errors.Is(err, ErrSocketPath) {
		t.Fatalf("expected ErrSocketPath for already-active socket, got %v", err)
	}

	// Oversized request and unknown JSON fields return structured error responses.
	conn, err := net.DialTimeout("unix", stalePath, time.Second)
	if err != nil {
		t.Fatalf("dial socket: %v", err)
	}
	_, _ = conn.Write([]byte(`{"action":"ensure","sub":"` + principalAlice + `","extra":"nope"}` + "\n"))
	var errResp proxy.ProvisionResponse
	if err := json.NewDecoder(conn).Decode(&errResp); err != nil {
		t.Fatalf("decode unknown-field response: %v", err)
	}
	_ = conn.Close()
	if errResp.Status != "error" {
		t.Fatalf("unknown-field status = %q, want error", errResp.Status)
	}

	conn2, err := net.DialTimeout("unix", stalePath, time.Second)
	if err != nil {
		t.Fatalf("dial socket 2: %v", err)
	}
	_, _ = conn2.Write([]byte(`{"action":"ensure","sub":"` + strings.Repeat("a", 512) + `"}` + "\n"))
	var bigResp proxy.ProvisionResponse
	if err := json.NewDecoder(conn2).Decode(&bigResp); err != nil {
		t.Fatalf("decode oversized response: %v", err)
	}
	_ = conn2.Close()
	if bigResp.Status != "error" || !strings.Contains(bigResp.Message, "exceeds") {
		t.Fatalf("oversized response = %+v, want error exceeding size", bigResp)
	}

	// Graceful Close unlinks owned socket.
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close(): %v", err)
	}
	if _, err := os.Lstat(stalePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected owned socket unlinked on Close, stat err=%v", err)
	}
}

// --- 11. Single-flight serialization & -race concurrency ---

func TestSingleFlightSerializationAndConcurrentRaceSafety(t *testing.T) {
	h := newTestHarness(t, func(cfg *Config) {
		cfg.MaxSandboxes = 2
	})
	h.volumes.delay = 20 * time.Millisecond
	h.backend.ensureDelay = 20 * time.Millisecond

	h.roster.SetGrants(
		Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"},
		Grant{PrincipalID: principalBob, Username: "bob", Role: "member"},
		Grant{PrincipalID: principalCharlie, Username: "charlie", Role: "member"},
	)

	sockPath := filepath.Join(t.TempDir(), "provision.sock")
	srv, err := StartSocketServer(SocketConfig{
		SocketPath:  sockPath,
		Provisioner: h.prov,
	})
	if err != nil {
		t.Fatalf("StartSocketServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	client := proxy.NewUnixProvisionerClient(sockPath, 5*time.Second)
	ctx := context.Background()

	// Fire 8 concurrent provision.sock ensure calls for Alice + 2 concurrent ReconcileOnce calls.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.EnsureBench(ctx, principalAlice)
			if err != nil {
				t.Errorf("concurrent EnsureBench(alice) err: %v", err)
				return
			}
			if resp.Status != "provisioning" && resp.Status != "ready" {
				t.Errorf("unexpected status for alice: %+v", resp)
			}
		}()
	}

	// Also concurrently request Bob and Charlie while MaxSandboxes=2!
	for _, sub := range []string{principalBob, principalCharlie} {
		sub := sub
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = client.EnsureBench(ctx, sub)
		}()
	}

	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = h.prov.ReconcileOnce(ctx)
		}()
	}

	wg.Wait()
	if err := h.prov.WaitInFlight(ctx); err != nil {
		t.Fatalf("WaitInFlight: %v", err)
	}

	// Enforce invariants under concurrency:
	// 1. Total active guest benches must NEVER exceed MaxSandboxes (2).
	benches, err := h.prov.listBenches(ctx)
	if err != nil {
		t.Fatalf("listBenches: %v", err)
	}
	runningCount := 0
	usedPorts := make(map[int]string)
	for _, b := range benches {
		if b.Phase == PhaseRunning {
			runningCount++
			if prev, dup := usedPorts[b.Port]; dup {
				t.Fatalf("port collision %d between %s and %s", b.Port, prev, b.SandboxID)
			}
			usedPorts[b.Port] = b.SandboxID
		}
	}
	if runningCount != 2 {
		t.Fatalf("expected exactly 2 running guest sandboxes (MaxSandboxes=2), got %d (%+v)", runningCount, benches)
	}

	// 2. Alice's SandboxBackend.Ensure must have executed at most once (single-flight serialized!).
	aliceEnsures := 0
	h.backend.mu.Lock()
	for _, call := range h.backend.ensureCalls {
		if call.SandboxID == "alice" {
			aliceEnsures++
		}
	}
	h.backend.mu.Unlock()
	if aliceEnsures != 1 {
		t.Fatalf("expected Alice SandboxBackend.Ensure called exactly once under single-flight, got %d", aliceEnsures)
	}
}

// --- 12. ConfigFromManifest sanity check ---

func TestConfigFromManifestMapping(t *testing.T) {
	m := &config.Manifest{
		PublicOrigin: "https://bench.example.test",
		Identity: config.IdentityConfig{
			AdminHostPrincipal: principalOperator,
		},
		Storage: config.StorageConfig{
			DataRoot:         "/data/anvil-bench",
			VolumeSizeBytes:  16 << 30,
			VolumeInodeLimit: 524288,
			MinHostFreeBytes: 24 << 30,
			MaxSandboxes:     12,
		},
		Runtime: config.RuntimeConfig{
			PortMin:     18500,
			PortMax:     18600,
			CPUs:        2,
			MemoryBytes: 4 << 30,
		},
		AIEngines: config.AIEnginesConfig{
			RouterURL:        "http://127.0.0.1:8000",
			AutoEnrollMemory: true,
		},
	}

	cfg := ConfigFromManifest(m)
	if cfg.AdminHostPrincipal != principalOperator || cfg.MaxSandboxes != 12 || cfg.MinHostFreeBytes != 24<<30 || cfg.PortMin != 18500 || !cfg.AutoEnrollMemory {
		t.Fatalf("unexpected ConfigFromManifest result: %+v", cfg)
	}
}

// --- 13. Real OpenShellDriver + DroppedSandboxRunner + Provider Rotation E2E ---

type fakeOpenShellInspector struct {
	mu      sync.Mutex
	records map[string]sandbox.ContainerInspect
}

func (i *fakeOpenShellInspector) Inspect(_ context.Context, ws string) (sandbox.ContainerInspect, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	rec, ok := i.records[ws]
	if !ok {
		return sandbox.ContainerInspect{}, sandbox.ErrNotFound
	}
	return rec, nil
}

type openShellSimDropper struct {
	mu        sync.Mutex
	inspector *fakeOpenShellInspector
	cmds      []DroppedCommand
}

func (d *openShellSimDropper) RunAs(_ context.Context, cmd DroppedCommand) (sandbox.CommandResult, error) {
	if err := ValidateRuntimeCredential(cmd.Cred); err != nil {
		return sandbox.CommandResult{}, err
	}
	d.mu.Lock()
	d.cmds = append(d.cmds, cmd)
	d.mu.Unlock()

	if cmd.Name != "openshell" || len(cmd.Args) < 2 {
		return sandbox.CommandResult{}, nil
	}
	flagVal := func(name string) string {
		for idx := 0; idx+1 < len(cmd.Args); idx++ {
			if cmd.Args[idx] == name {
				return cmd.Args[idx+1]
			}
		}
		return ""
	}
	ws := flagVal("--workspace")

	d.inspector.mu.Lock()
	defer d.inspector.mu.Unlock()

	switch cmd.Args[0] + " " + cmd.Args[1] {
	case "sandbox create":
		volFlag := flagVal("--volume")
		volName := strings.SplitN(volFlag, ":", 2)[0]
		d.inspector.records[ws] = sandbox.ContainerInspect{
			ID:            "ctr-" + ws,
			Name:          ws,
			WorkspaceName: ws,
			State:         sandbox.StateRunning,
			Running:       true,
			Image:         flagVal("--image"),
			CPUs:          2,
			MemoryBytes:   4 << 30,
			SwapBytes:     0,
			PidsLimit:     256,
			Mounts: []sandbox.MountSpec{
				{
					Type:        sandbox.MountTypeVolume,
					Name:        volName,
					Source:      volName,
					Destination: sandbox.DataMountDestination,
				},
				{
					Type:        sandbox.MountTypeTmpfs,
					Destination: "/tmp",
					NoExec:      true,
					NoSUID:      true,
					NoDev:       true,
					SizeBytes:   sandbox.DefaultTmpfsBytes,
				},
			},
		}
	case "sandbox rm":
		delete(d.inspector.records, ws)
	case "sandbox stop":
		if rec, ok := d.inspector.records[ws]; ok {
			rec.Running = false
			rec.State = sandbox.StateStopped
			d.inspector.records[ws] = rec
		}
	case "sandbox start":
		if rec, ok := d.inspector.records[ws]; ok {
			rec.Running = true
			rec.State = sandbox.StateRunning
			d.inspector.records[ws] = rec
		}
	case "sandbox upgrade":
		if rec, ok := d.inspector.records[ws]; ok {
			rec.Image = flagVal("--image")
			rec.Running = true
			rec.State = sandbox.StateRunning
			d.inspector.records[ws] = rec
		}
	case "provider attach":
		if rec, ok := d.inspector.records[ws]; ok {
			rec.Providers = append(rec.Providers, sandbox.ProviderStatus{
				Name:        flagVal("--name"),
				Protocol:    flagVal("--protocol"),
				Enforcement: flagVal("--enforcement"),
				Attached:    true,
			})
			d.inspector.records[ws] = rec
		}
	}
	return sandbox.CommandResult{}, nil
}

func TestOpenShellDriverDroppedUID1000AndProviderDigestRotation(t *testing.T) {
	insp := &fakeOpenShellInspector{records: make(map[string]sandbox.ContainerInspect)}
	dropper := &openShellSimDropper{inspector: insp}
	cred := RuntimeCredential{UID: DefaultRuntimeUID, GID: DefaultRuntimeGID}

	runner, err := NewDroppedSandboxRunner(dropper, cred)
	if err != nil {
		t.Fatalf("NewDroppedSandboxRunner: %v", err)
	}
	driver, err := sandbox.NewOpenShellDriver(sandbox.OpenShellConfig{
		Binary:    "openshell",
		Runner:    runner,
		Inspector: insp,
	})
	if err != nil {
		t.Fatalf("NewOpenShellDriver: %v", err)
	}

	var rotated atomic.Bool
	h := newTestHarness(t, func(cfg *Config) {
		cfg.Sandbox = driver
		cfg.AutoEnrollMemory = false
		cfg.EnsureSandboxRunDir = func(sandboxID string, _ RuntimeCredential) (string, error) {
			return filepath.Join(sandbox.SandboxRunHostDirPrefix, sandboxID), nil
		}
	})
	h.routerKeys.digestFn = func(sandboxID string) string {
		if rotated.Load() {
			return sha256Hex("router-key-v2-" + sandboxID)
		}
		return sha256Hex("router-key-v1-" + sandboxID)
	}
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})

	ctx := context.Background()
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce with real OpenShellDriver: %v", err)
	}

	// Rotate router key digest -> next reconcile re-attaches provider without restarting sandbox.
	rotated.Store(true)
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce after key rotation: %v", err)
	}

	// Verify provider-state file stores SHA-256 digest only (0600) and matches rotated digest.
	statePath := filepath.Join(h.dir, "provisioner", "provider-state", "alice.json")
	fi, err := os.Lstat(statePath)
	if err != nil {
		t.Fatalf("stat provider-state: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("provider-state mode = %04o, want 0600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read provider-state: %v", err)
	}
	wantDigest := sha256Hex("router-key-v2-alice")
	if !strings.Contains(string(raw), wantDigest) {
		t.Fatalf("provider-state does not contain rotated digest %q: %s", wantDigest, string(raw))
	}

	// Verify every single openshell command executed with UID/GID 1000.
	dropper.mu.Lock()
	cmds := append([]DroppedCommand(nil), dropper.cmds...)
	dropper.mu.Unlock()
	if len(cmds) < 3 {
		t.Fatalf("expected at least 3 openshell commands (create + initial attach + rotated attach), got %d", len(cmds))
	}
	for i, c := range cmds {
		if c.Cred != cred {
			t.Fatalf("openshell cmd[%d] ran with cred=%+v, want %+v", i, c.Cred, cred)
		}
	}
}

// --- 14. Review Round 1 Regression Tests (F1–F7, F9) ---

func TestRevocationPartialFailureMarksErrorAndRetriesTeardown(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}

	// Simulate transient StopForwardUnit failure during revocation.
	h.forwards.mu.Lock()
	h.forwards.stopErr = errors.New("transient systemctl failure")
	h.forwards.mu.Unlock()

	h.roster.SetGrants()
	if _, err := h.prov.ReconcileOnce(ctx); err == nil {
		t.Fatal("expected error when StopForwardUnit fails during revocation")
	}

	// Bench MUST be marked PhaseError (not PhaseRevoked) so the next reconcile retries teardown.
	bench, err := h.store.GetBench(ctx, "alice")
	if err != nil {
		t.Fatalf("GetBench(alice): %v", err)
	}
	if bench.Phase != PhaseError {
		t.Fatalf("bench.Phase = %q after partial revocation failure, want %q", bench.Phase, PhaseError)
	}

	// Clear StopForwardUnit failure, inject Sandbox.Stop failure -> still stays PhaseError.
	h.forwards.mu.Lock()
	h.forwards.stopErr = nil
	h.forwards.mu.Unlock()
	h.backend.mu.Lock()
	h.backend.stopErr = errors.New("transient sandbox stop failure")
	h.backend.mu.Unlock()

	if _, err := h.prov.ReconcileOnce(ctx); err == nil {
		t.Fatal("expected error when Sandbox.Stop fails during revocation retry")
	}
	bench, err = h.store.GetBench(ctx, "alice")
	if err != nil || bench.Phase != PhaseError {
		t.Fatalf("bench.Phase = %q after Sandbox.Stop failure, want %q (err=%v)", bench.Phase, PhaseError, err)
	}

	// Clear Sandbox.Stop failure -> next reconcile finishes teardown and marks PhaseRevoked.
	h.backend.mu.Lock()
	h.backend.stopErr = nil
	h.backend.mu.Unlock()

	rep, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("retry reconcile after transient stop errors cleared: %v", err)
	}
	if len(rep.Revoked) != 1 || rep.Revoked[0] != principalAlice {
		t.Fatalf("Revoked = %v, want [%s]", rep.Revoked, principalAlice)
	}
	bench, err = h.store.GetBench(ctx, "alice")
	if err != nil || bench.Phase != PhaseRevoked {
		t.Fatalf("bench.Phase = %q after successful teardown retry, want %q (err=%v)", bench.Phase, PhaseRevoked, err)
	}
}

func TestCloseConcurrentWithQueueEnsureNoRace(t *testing.T) {
	h := newTestHarness(t, nil)
	h.volumes.delay = 10 * time.Millisecond
	h.roster.SetGrants(
		Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"},
		Grant{PrincipalID: principalBob, Username: "bob", Role: "member"},
		Grant{PrincipalID: principalCharlie, Username: "charlie", Role: "member"},
	)

	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, sub := range []string{principalAlice, principalBob, principalCharlie} {
		sub := sub
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, _ = h.prov.QueueEnsure(context.Background(), sub)
			}()
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		_ = h.prov.Close()
	}()
	close(start)
	wg.Wait()

	// Post-close QueueEnsure must return shutting-down error cleanly without spawning work.
	resp, err := h.prov.QueueEnsure(context.Background(), principalAlice)
	if err == nil || resp.Status != "error" {
		t.Fatalf("expected error after Close(), got resp=%+v err=%v", resp, err)
	}
}

func TestQueueEnsureAtomicCapacityNoMutualRejection(t *testing.T) {
	h := newTestHarness(t, func(cfg *Config) {
		cfg.MaxSandboxes = 1
	})
	h.volumes.delay = 25 * time.Millisecond
	h.backend.ensureDelay = 25 * time.Millisecond

	h.roster.SetGrants(
		Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"},
		Grant{PrincipalID: principalBob, Username: "bob", Role: "member"},
	)

	// Start both QueueEnsure calls simultaneously competing for the single slot.
	start := make(chan struct{})
	var wg sync.WaitGroup
	resps := make([]proxy.ProvisionResponse, 2)
	errs := make([]error, 2)
	subs := []string{principalAlice, principalBob}
	for i, sub := range subs {
		i, sub := i, sub
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resps[i], errs[i] = h.prov.QueueEnsure(context.Background(), sub)
		}()
	}
	close(start)
	wg.Wait()

	provisionedCount := 0
	deniedCount := 0
	for i := range subs {
		if errs[i] != nil {
			t.Fatalf("QueueEnsure(%s) unexpected error: %v", subs[i], errs[i])
		}
		switch resps[i].Status {
		case "provisioning":
			provisionedCount++
		case "denied":
			deniedCount++
		default:
			t.Fatalf("unexpected status for %s: %+v", subs[i], resps[i])
		}
	}
	if provisionedCount != 1 || deniedCount != 1 {
		t.Fatalf("expected exactly 1 provisioning and 1 denied at MaxSandboxes=1, got resps=%+v", resps)
	}

	if err := h.prov.WaitInFlight(context.Background()); err != nil {
		t.Fatalf("WaitInFlight: %v", err)
	}

	// Admitted caller MUST succeed (no mutual rejection in reserveGuestSlot).
	benches, err := h.prov.listBenches(context.Background())
	if err != nil {
		t.Fatalf("listBenches: %v", err)
	}
	running := 0
	for _, b := range benches {
		if b.Phase == PhaseRunning {
			running++
		}
	}
	if running != 1 {
		t.Fatalf("expected exactly 1 running guest bench after concurrent admission, got %d (%+v)", running, benches)
	}
}

func TestUpgradeExistingDeferredMemoryClearsMemoryAttachedAndRetries(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	bench, err := h.store.GetBench(ctx, "alice")
	if err != nil || !bench.MemoryAttached {
		t.Fatalf("expected initial MemoryAttached=true, got %+v err=%v", bench, err)
	}

	// Trigger upgrade while memory enrollment transiently fails once.
	newDigest := "sha256:" + sha256Hex("base-v2")
	h.identity.mu.Lock()
	h.identity.digest = newDigest
	h.identity.mu.Unlock()
	h.prov.SetDesiredImage("anvil-bench/pi-roam-guest:v2", newDigest, "")
	h.memory.mu.Lock()
	h.memory.failRemaining = 1
	h.memory.mu.Unlock()

	upRep, err := h.prov.UpgradeExisting(ctx)
	if err != nil {
		t.Fatalf("UpgradeExisting failed: %v", err)
	}
	if len(upRep.Upgraded) != 1 || upRep.Upgraded[0] != "alice" {
		t.Fatalf("expected Upgraded=[alice], got %+v", upRep)
	}

	// MemoryAttached must be persisted as false so 60s reconcile retries automatically!
	benchAfterUp, err := h.store.GetBench(ctx, "alice")
	if err != nil || benchAfterUp.MemoryAttached {
		t.Fatalf("expected MemoryAttached=false after deferred upgrade enrollment, got %+v err=%v", benchAfterUp, err)
	}

	// Next ReconcileOnce retries EnrollMemory, attaches provider, and sets MemoryAttached=true.
	repRetry, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("ReconcileOnce memory retry after upgrade: %v", err)
	}
	if len(repRetry.MemoryAttached) != 1 || repRetry.MemoryAttached[0] != "alice" {
		t.Fatalf("expected MemoryAttached=[alice] on post-upgrade reconcile, got %+v", repRetry)
	}
	benchFinal, err := h.store.GetBench(ctx, "alice")
	if err != nil || !benchFinal.MemoryAttached {
		t.Fatalf("expected MemoryAttached=true after post-upgrade retry, got %+v err=%v", benchFinal, err)
	}
}

func TestRecordVolumeReceiptConflictVerifiesOwnershipFailClosed(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	// Provision Alice with a fixed FSUUID.
	h.volumes.mu.Lock()
	h.volumes.forceFSUUID = "fsuuid-shared-collision"
	h.volumes.mu.Unlock()

	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("provision alice: %v", err)
	}

	// Provision Bob when VolumeEnsurer mistakenly reports Alice's FSUUID ->
	// RecordVolumeReceipt hits db.ErrConflict (UNIQUE fs_uuid) and MUST fail closed!
	h.roster.SetGrants(
		Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"},
		Grant{PrincipalID: principalBob, Username: "bob", Role: "member"},
	)
	_, err := h.prov.ReconcileOnce(ctx)
	if !errors.Is(err, ErrOwnershipConflict) {
		t.Fatalf("expected ErrOwnershipConflict on colliding volume receipt, got %v", err)
	}
	if h.backend.EnsureCount() != 1 {
		t.Fatalf("Bob must not reach SandboxBackend.Ensure on volume receipt conflict (count=%d)", h.backend.EnsureCount())
	}
}

func TestTrackAPromotionTearsDownGuestInProvisioningOrErrorPhase(t *testing.T) {
	for _, phase := range []string{PhaseProvisioning, PhaseError} {
		t.Run("phase_"+phase, func(t *testing.T) {
			h := newTestHarness(t, func(cfg *Config) {
				cfg.AdminHostPrincipal = principalOperator
			})
			ctx := context.Background()

			// Provision operator as member (guest) first so sandbox + forward unit exist.
			h.roster.SetGrants(Grant{PrincipalID: principalOperator, Username: "operator", Role: "member"})
			if _, err := h.prov.ReconcileOnce(ctx); err != nil {
				t.Fatalf("initial guest reconcile: %v", err)
			}

			// Move bench to non-running phase (PhaseProvisioning or PhaseError).
			bench, err := h.prov.getBenchByOwner(ctx, principalOperator)
			if err != nil {
				t.Fatalf("getBenchByOwner: %v", err)
			}
			bench.Phase = phase
			if err := h.prov.updateBench(ctx, bench); err != nil {
				t.Fatalf("updateBench(%s): %v", phase, err)
			}

			h.recorder.mu.Lock()
			h.recorder.events = nil
			h.recorder.mu.Unlock()

			// Promote operator to admin -> MUST still tear down guest sessions, forward unit, and sandbox!
			h.roster.SetGrants(Grant{PrincipalID: principalOperator, Username: "operator", Role: "admin"})
			if _, err := h.prov.ReconcileOnce(ctx); err != nil {
				t.Fatalf("promote operator from %s: %v", phase, err)
			}

			events := h.recorder.Events()
			hasRevoke, hasFwdStop, hasSbStop := false, false, false
			for _, ev := range events {
				switch ev {
				case "control_revoke:" + bench.SandboxID:
					hasRevoke = true
				case "forward_stop:" + bench.SandboxID:
					hasFwdStop = true
				case "sandbox_stop:" + bench.SandboxID:
					hasSbStop = true
				}
			}
			if !hasRevoke || !hasFwdStop || !hasSbStop {
				t.Fatalf("expected full guest teardown from phase %q, got events=%v", phase, events)
			}
		})
	}
}

func TestEnsureNowTrackAReportsCreatedTrueOnFirstCreation(t *testing.T) {
	h := newTestHarness(t, func(cfg *Config) {
		cfg.AdminHostPrincipal = principalOperator
	})
	ctx := context.Background()
	h.roster.SetGrants(Grant{PrincipalID: principalOperator, Username: "operator", Role: "admin"})

	out1, err := h.prov.EnsureNow(ctx, principalOperator)
	if err != nil {
		t.Fatalf("first EnsureNow(operator): %v", err)
	}
	if !out1.Created || !out1.AdminOnly || out1.Track != TrackOperator {
		t.Fatalf("first Track A EnsureNow = %+v, want Created=true AdminOnly=true Track=operator", out1)
	}

	out2, err := h.prov.EnsureNow(ctx, principalOperator)
	if err != nil {
		t.Fatalf("second EnsureNow(operator): %v", err)
	}
	if out2.Created || !out2.AdminOnly || out2.Track != TrackOperator {
		t.Fatalf("second Track A EnsureNow = %+v, want Created=false AdminOnly=true Track=operator", out2)
	}
}

func TestOperatorPortValidationAndExclusion(t *testing.T) {
	dir := t.TempDir()
	store, err := db.Open(filepath.Join(dir, "control.db"), db.WithMountDetector(func(string) (string, error) { return "ext4", nil }))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = store.Close() }()

	if _, err := New(Config{
		Store:        store,
		Sandbox:      newFakeSandboxBackend(nil),
		Roster:       &fakeRoster{},
		Volumes:      newFakeVolumeEnsurer(),
		RouterKeys:   &fakeRouterKeyClient{},
		ForwardUnits: newFakeForwardUnits(nil),
		Control:      &fakeControlClient{},
		Routes:       &AtomicRouteFileWriter{Path: filepath.Join(dir, "routes.json")},
		OperatorPort: 70000,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for OperatorPort=70000, got %v", err)
	}

	// OperatorPort inside [PortMin, PortMax] must be skipped by guest port allocator.
	h := newTestHarness(t, func(cfg *Config) {
		cfg.PortMin = 18500
		cfg.PortMax = 18505
		cfg.OperatorPort = 18500
	})
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	out, err := h.prov.EnsureNow(context.Background(), principalAlice)
	if err != nil {
		t.Fatalf("EnsureNow(alice): %v", err)
	}
	if out.Port == 18500 {
		t.Fatalf("guest allocated OperatorPort 18500; expected it to be excluded")
	}
	if out.Port != 18501 {
		t.Fatalf("guest port = %d, want 18501", out.Port)
	}
}

// --- 15. T706 Hardening & Lifecycle Regression Tests ---

func TestOSPrivilegeDropperSanitizesEnvAndSupplementaryGroups(t *testing.T) {
	t.Setenv("HOME", "/root")
	t.Setenv("USER", "root")
	t.Setenv("LOGNAME", "root")

	dropper := OSPrivilegeDropper{
		LookupUserByUID: func(uid uint32) (*user.User, error) {
			if uid != 1000 {
				return nil, errors.New("unexpected uid")
			}
			return &user.User{
				Uid:      "1000",
				Gid:      "1000",
				Username: "bench-runtime",
				HomeDir:  "/var/lib/anvil-bench/runtime",
			}, nil
		},
		LookupGroupIDs: func(_ *user.User) ([]string, error) {
			return []string{"0", "1000", "998", "0"}, nil
		},
	}

	cmd, err := dropper.prepareCommand(context.Background(), DroppedCommand{
		Name: "systemctl",
		Args: []string{"--user", "status"},
		Env: []string{
			"HOME=/root",
			"USER=root",
			"LOGNAME=root",
			"PATH=",
			"CUSTOM_VAR=ok",
		},
		Cred: RuntimeCredential{UID: 1000, GID: 1000},
	})
	if err != nil {
		t.Fatalf("prepareCommand failed: %v", err)
	}
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Credential == nil {
		t.Fatalf("missing SysProcAttr.Credential")
	}
	c := cmd.SysProcAttr.Credential
	if c.Uid != 1000 || c.Gid != 1000 {
		t.Fatalf("credential uid:gid = %d:%d, want 1000:1000", c.Uid, c.Gid)
	}
	if len(c.Groups) != 2 || c.Groups[0] != 998 || c.Groups[1] != 1000 {
		t.Fatalf("supplementary groups = %v, want [998 1000] (GID 0 must be stripped)", c.Groups)
	}

	envMap := make(map[string]string, len(cmd.Env))
	for _, kv := range cmd.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	if envMap["HOME"] != "/var/lib/anvil-bench/runtime" {
		t.Fatalf("HOME = %q, want /var/lib/anvil-bench/runtime (never /root)", envMap["HOME"])
	}
	if envMap["USER"] != "bench-runtime" || envMap["LOGNAME"] != "bench-runtime" {
		t.Fatalf("USER=%q LOGNAME=%q, want bench-runtime", envMap["USER"], envMap["LOGNAME"])
	}
	if envMap["XDG_RUNTIME_DIR"] != "/run/user/1000" {
		t.Fatalf("XDG_RUNTIME_DIR = %q, want /run/user/1000", envMap["XDG_RUNTIME_DIR"])
	}
	if envMap["DBUS_SESSION_BUS_ADDRESS"] != "unix:path=/run/user/1000/bus" {
		t.Fatalf("DBUS_SESSION_BUS_ADDRESS = %q", envMap["DBUS_SESSION_BUS_ADDRESS"])
	}
	if envMap["PATH"] != DefaultDroppedPath {
		t.Fatalf("PATH = %q, want deterministic default %q (empty PATH in req.Env must not clear PATH)", envMap["PATH"], DefaultDroppedPath)
	}
	if envMap["CUSTOM_VAR"] != "ok" {
		t.Fatalf("CUSTOM_VAR = %q, want ok", envMap["CUSTOM_VAR"])
	}
}

type stdoutKeyDropper struct {
	stdout []byte
	cmds   []DroppedCommand
}

func (d *stdoutKeyDropper) RunAs(_ context.Context, cmd DroppedCommand) (sandbox.CommandResult, error) {
	if err := ValidateRuntimeCredential(cmd.Cred); err != nil {
		return sandbox.CommandResult{}, err
	}
	d.cmds = append(d.cmds, cmd)
	return sandbox.CommandResult{Stdout: d.stdout}, nil
}

func TestDroppedRouterKeyClientCapturesStdoutAndWrites0600RootRoot(t *testing.T) {
	keyDir := filepath.Join(t.TempDir(), "keys")
	syntheticKey := "anvil_rk_synthetic_test_key_0123456789"
	dropper := &stdoutKeyDropper{
		stdout: []byte(`{"key":"` + syntheticKey + `"}`),
	}
	cred := RuntimeCredential{UID: 1000, GID: 1000}

	client, err := NewDroppedRouterKeyClient(dropper, DefaultRouterURL, keyDir, cred)
	if err != nil {
		t.Fatalf("NewDroppedRouterKeyClient: %v", err)
	}
	var chownedPaths []string
	var chownedUIDs, chownedGIDs []int
	client.ChownFunc = func(path string, uid, gid int) error {
		chownedPaths = append(chownedPaths, path)
		chownedUIDs = append(chownedUIDs, uid)
		chownedGIDs = append(chownedGIDs, gid)
		return nil
	}

	res, err := client.EnsureRouterKey(context.Background(), "alice", principalAlice, cred)
	if err != nil {
		t.Fatalf("EnsureRouterKey: %v", err)
	}
	if len(dropper.cmds) != 1 {
		t.Fatalf("expected 1 dropped command, got %d", len(dropper.cmds))
	}
	for _, arg := range dropper.cmds[0].Args {
		if arg == "--output-file" || strings.Contains(arg, keyDir) {
			t.Fatalf("child command must not write directly into KeyDir: %v", dropper.cmds[0].Args)
		}
	}

	wantFile := filepath.Join(keyDir, "alice.router.key")
	if res.CredentialFile != wantFile {
		t.Fatalf("CredentialFile = %q, want %q", res.CredentialFile, wantFile)
	}
	if res.CredentialEnv != "ANVIL_ROUTER_KEY" {
		t.Fatalf("CredentialEnv = %q, want ANVIL_ROUTER_KEY", res.CredentialEnv)
	}
	if res.CredentialDigest != sha256Hex(syntheticKey) {
		t.Fatalf("CredentialDigest = %q, want %q", res.CredentialDigest, sha256Hex(syntheticKey))
	}
	fi, err := os.Lstat(wantFile)
	if err != nil {
		t.Fatalf("stat written router key: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("router key mode = %04o, want 0600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(wantFile)
	if err != nil {
		t.Fatalf("read router key: %v", err)
	}
	if strings.TrimSpace(string(raw)) != syntheticKey {
		t.Fatalf("written router key mismatch")
	}
	// Verify privileged parent chowned staged temp file to 0:0 (root:root) BEFORE atomic rename.
	sawTempChown := false
	for i, p := range chownedPaths {
		if chownedUIDs[i] != 0 || chownedGIDs[i] != 0 {
			t.Fatalf("expected 0:0 chown for %q, got %d:%d", p, chownedUIDs[i], chownedGIDs[i])
		}
		if strings.Contains(filepath.Base(p), ".router.key.tmp-") {
			sawTempChown = true
		}
	}
	if !sawTempChown {
		t.Fatalf("expected temp key file chown 0:0 before rename, got %v", chownedPaths)
	}

	// Symlinked KeyDir must fail closed.
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	_ = os.Mkdir(realDir, 0o700)
	linkDir := filepath.Join(base, "link")
	_ = os.Symlink(realDir, linkDir)
	client.KeyDir = linkDir
	if _, err := client.EnsureRouterKey(context.Background(), "alice", principalAlice, cred); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("expected ErrSymlinkPath for symlinked KeyDir, got %v", err)
	}
}

func TestAtomicRouteFileWriterChowns0640RootBenchProxy(t *testing.T) {
	routesPath := filepath.Join(t.TempDir(), "proxy", "routes.json")
	var lookedUpGroup string
	var chownPath string
	var chownUID, chownGID int
	w := &AtomicRouteFileWriter{
		Path:              routesPath,
		Mode:              0o640,
		RequireGroupChown: true,
		GroupLookupFunc: func(name string) (int, error) {
			lookedUpGroup = name
			return 942, nil
		},
		ChownFunc: func(path string, uid, gid int) error {
			chownPath = path
			chownUID = uid
			chownGID = gid
			if path == routesPath {
				return errors.New("chown must run on temp file before atomic rename")
			}
			return nil
		},
	}

	err := w.WriteRoutes(context.Background(), []proxy.Route{{
		SandboxID:      "alice",
		OwnerPrincipal: principalAlice,
		OwnerUsername:  "alice",
		Upstream:       "http://127.0.0.1:18473",
	}})
	if err != nil {
		t.Fatalf("WriteRoutes failed: %v", err)
	}
	if lookedUpGroup != DefaultProvisionSocketGroup {
		t.Fatalf("looked up group = %q, want %q", lookedUpGroup, DefaultProvisionSocketGroup)
	}
	if chownUID != 0 || chownGID != 942 || chownPath == "" {
		t.Fatalf("expected temp chown 0:942, got %q %d:%d", chownPath, chownUID, chownGID)
	}
	fi, err := os.Lstat(routesPath)
	if err != nil {
		t.Fatalf("lstat routes.json: %v", err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("routes.json mode = %04o, want 0640", fi.Mode().Perm())
	}
}

func TestEnsureSandboxRunDirSetgid02770AndParent0711(t *testing.T) {
	base := t.TempDir()
	parentDir := filepath.Join(base, "run", "sandboxes")
	type chownCall struct {
		path string
		uid  int
		gid  int
	}
	var chowns []chownCall
	var lookedUpGroup string

	h := newTestHarness(t, func(cfg *Config) {
		cfg.SandboxRunDirParent = parentDir
		cfg.GroupLookupFunc = func(name string) (int, error) {
			lookedUpGroup = name
			return 955, nil
		}
		cfg.ChownFunc = func(path string, uid, gid int) error {
			chowns = append(chowns, chownCall{path: path, uid: uid, gid: gid})
			return nil
		}
	})

	childDir, err := h.prov.EnsureSandboxRunDir("alice")
	if err != nil {
		t.Fatalf("EnsureSandboxRunDir: %v", err)
	}
	wantChild := filepath.Join(parentDir, "alice")
	if childDir != wantChild {
		t.Fatalf("childDir = %q, want %q", childDir, wantChild)
	}
	if lookedUpGroup != DefaultSandboxRunDirGroup {
		t.Fatalf("group lookup = %q, want %q", lookedUpGroup, DefaultSandboxRunDirGroup)
	}

	pfi, err := os.Lstat(parentDir)
	if err != nil {
		t.Fatalf("lstat parent: %v", err)
	}
	if pfi.Mode().Perm() != 0o711 {
		t.Fatalf("parent mode = %04o, want 0711", pfi.Mode().Perm())
	}

	cfi, err := os.Lstat(childDir)
	if err != nil {
		t.Fatalf("lstat child: %v", err)
	}
	if cfi.Mode().Perm() != 0o770 || cfi.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("child mode = %v (perm=%04o setgid=%v), want 02770", cfi.Mode(), cfi.Mode().Perm(), cfi.Mode()&os.ModeSetgid != 0)
	}
	if len(chowns) != 2 ||
		chowns[0] != (chownCall{path: parentDir, uid: 0, gid: 0}) ||
		chowns[1] != (chownCall{path: childDir, uid: 1000, gid: 955}) {
		t.Fatalf("unexpected chown sequence: %+v", chowns)
	}

	// Symlink child must fail closed.
	symChild := filepath.Join(parentDir, "bob")
	_ = os.Symlink(childDir, symChild)
	if _, err := h.prov.EnsureSandboxRunDir("bob"); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("expected ErrSymlinkPath for symlinked sandbox run dir, got %v", err)
	}
}

func TestReloadFailurePrevents202WedgeAndStopsContainerZeroLeak(t *testing.T) {
	h := newTestHarness(t, nil)
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	h.control.reloadErr = errors.New("bench-proxy transiently unavailable")

	ctx := context.Background()
	if _, err := h.prov.ReconcileOnce(ctx); err == nil {
		t.Fatal("expected ReconcileOnce to fail when ControlClient.Reload fails")
	}

	// PhaseRunning MUST NOT be committed before ControlClient.Reload succeeds (prevents 1s HTTP 202 wedge).
	bench, err := h.store.GetBench(ctx, "alice")
	if err != nil {
		t.Fatalf("GetBench(alice): %v", err)
	}
	if bench.Phase != PhaseError {
		t.Fatalf("bench.Phase = %q after reload failure, want %q", bench.Phase, PhaseError)
	}

	// Started container AND forward unit MUST have been stopped on PhaseError (zero container leak).
	st, err := h.backend.Inspect(ctx, "alice")
	if err != nil {
		t.Fatalf("Inspect(alice): %v", err)
	}
	if st.State != sandbox.StateStopped {
		t.Fatalf("sandbox state after PhaseError = %q, want %q (zero container leak)", st.State, sandbox.StateStopped)
	}
	h.forwards.mu.Lock()
	_, fwdStillRunning := h.forwards.running["alice"]
	h.forwards.mu.Unlock()
	if fwdStillRunning {
		t.Fatal("forward unit should have been stopped on PhaseError")
	}

	// QueueEnsure must NOT falsely report "ready" while bench is in PhaseError.
	qResp, err := h.prov.QueueEnsure(ctx, principalAlice)
	if err != nil {
		t.Fatalf("QueueEnsure(alice): %v", err)
	}
	if qResp.Status == "ready" {
		t.Fatalf("QueueEnsure returned ready while proxy reload had failed (202 wedge regression!)")
	}
	_ = h.prov.WaitInFlight(ctx)

	// Once ControlClient.Reload recovers, next reconcile commits PhaseRunning cleanly.
	h.control.mu.Lock()
	h.control.reloadErr = nil
	h.control.mu.Unlock()

	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("recovery ReconcileOnce failed: %v", err)
	}
	benchAfter, err := h.store.GetBench(ctx, "alice")
	if err != nil || benchAfter.Phase != PhaseRunning {
		t.Fatalf("expected PhaseRunning after reload recovery, got %+v err=%v", benchAfter, err)
	}
}

func TestReconcileRestartsCrashedRunningGuestWithoutAutoUpgrade(t *testing.T) {
	h := newTestHarness(t, nil)
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})

	ctx := context.Background()
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}

	// Publish a newer image digest, then simulate container crash (StateStopped while DB says PhaseRunning).
	newDigest := "sha256:" + sha256Hex("base-v2")
	h.prov.SetDesiredImage("anvil-bench/pi-roam-guest:v2", newDigest, "")
	h.backend.mu.Lock()
	h.backend.sandboxes["alice"].State = sandbox.StateStopped
	h.backend.mu.Unlock()

	rep, err := h.prov.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("reconcile crashed guest failed: %v", err)
	}
	if len(rep.Started) != 1 || rep.Started[0] != "alice" {
		t.Fatalf("Started = %v, want [alice]", rep.Started)
	}
	if len(rep.SkippedUpgrades) != 1 || rep.SkippedUpgrades[0] != "alice" {
		t.Fatalf("SkippedUpgrades = %v, want [alice]", rep.SkippedUpgrades)
	}
	if h.backend.UpgradeCount() != 0 {
		t.Fatalf("reconcile must NEVER auto-upgrade crashed guest (UpgradeCount=%d)", h.backend.UpgradeCount())
	}
	st, err := h.backend.Inspect(ctx, "alice")
	if err != nil || st.State != sandbox.StateRunning {
		t.Fatalf("expected crashed guest restarted to StateRunning, got %+v err=%v", st, err)
	}
}

func TestSixStepSSEProgressBrokerEmissionAndReplay(t *testing.T) {
	h := newTestHarness(t, nil)
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, unsub := h.prov.SubscribeProgress(ctx, principalAlice, "")
	defer unsub()

	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}

	wantStages := []string{
		ProvisionStageAllocatingSandbox,
		ProvisionStageCreatingVolume,
		ProvisionStageMountingToolchains,
		ProvisionStageAttachingCapabilities,
		ProvisionStageStartingSandbox,
		ProvisionStageReady,
	}
	var got []ProgressEvent
	for i := 0; i < len(wantStages); i++ {
		select {
		case ev := <-ch:
			got = append(got, ev)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for SSE step %d/%d (got %d)", i+1, len(wantStages), len(got))
		}
	}
	for i, wantStage := range wantStages {
		ev := got[i]
		if ev.Event != ProvisionEventProgress || ev.SandboxID != "alice" || ev.Stage != wantStage || ev.Step != i+1 || ev.TotalSteps != 6 {
			t.Fatalf("step %d event = %+v, want stage=%q step=%d/6", i+1, ev, wantStage, i+1)
		}
		if ev.ID == "" {
			t.Fatalf("step %d missing monotonic event ID", i+1)
		}
	}

	// Verify Last-Event-ID replay returns only events strictly after step 4.
	replayed := h.prov.ProgressSince(principalAlice, got[3].ID)
	if len(replayed) != 2 || replayed[0].Step != 5 || replayed[1].Step != 6 {
		t.Fatalf("ProgressSince(%s) = %+v, want steps [5, 6]", got[3].ID, replayed)
	}
}

func TestTrackBToTrackAPromotionSyncsSandboxIDWithSandboxJSON(t *testing.T) {
	dir := t.TempDir()
	sandboxJSONPath := filepath.Join(dir, "operator", "sandbox.json")
	if err := os.MkdirAll(filepath.Dir(sandboxJSONPath), 0o750); err != nil {
		t.Fatalf("mkdir operator dir: %v", err)
	}
	sandboxDoc := map[string]any{
		"sandbox_id":      "op-main",
		"owner_principal": principalOperator,
		"owner_username":  "alice-op",
		"public_origin":   "https://bench.example.test",
		"admin_only":      true,
	}
	raw, _ := json.MarshalIndent(sandboxDoc, "", "  ")
	if err := os.WriteFile(sandboxJSONPath, raw, 0o644); err != nil {
		t.Fatalf("write sandbox.json: %v", err)
	}

	h := newTestHarness(t, func(cfg *Config) {
		cfg.AdminHostPrincipal = principalOperator
		cfg.OperatorSandboxConfigPath = sandboxJSONPath
	})

	ctx := context.Background()
	// Start operator as Track B guest ("alice-op").
	h.roster.SetGrants(Grant{PrincipalID: principalOperator, Username: "alice-op", Role: "member"})
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("initial Track B guest reconcile: %v", err)
	}

	// Promote operator to Track A admin -> route sandbox_id MUST sync with sandbox.json ("op-main")!
	h.roster.SetGrants(Grant{PrincipalID: principalOperator, Username: "alice-op", Role: "admin"})
	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("Track B -> Track A promotion failed: %v", err)
	}

	table, err := proxy.LoadRouteTable(h.routesPath)
	if err != nil {
		t.Fatalf("LoadRouteTable: %v", err)
	}
	opRoute, ok := table.ByOwner(principalOperator)
	if !ok || !opRoute.AdminOnly || opRoute.SandboxID != "op-main" {
		t.Fatalf("Track A route = %+v (ok=%v), want AdminOnly=true SandboxID=op-main", opRoute, ok)
	}

	// Both the preserved Track B guest volume ID ("alice-op") and Track A ID ("op-main") are recorded in owners.json.
	mirror, err := db.ReadOwnersMirror(h.ownersPath)
	if err != nil {
		t.Fatalf("ReadOwnersMirror: %v", err)
	}
	if mirror.Owners["alice-op"] != principalOperator || mirror.Owners["op-main"] != principalOperator {
		t.Fatalf("owners.json = %+v, want both alice-op and op-main owned by operator", mirror.Owners)
	}

	// EnsureNow reports the synced Track A sandbox_id matching sandbox.json.
	out, err := h.prov.EnsureNow(ctx, principalOperator)
	if err != nil {
		t.Fatalf("EnsureNow(operator): %v", err)
	}
	if out.SandboxID != "op-main" || !out.AdminOnly {
		t.Fatalf("EnsureNow = %+v, want SandboxID=op-main AdminOnly=true", out)
	}

	// Mismatched owner_principal in sandbox.json must fail closed.
	sandboxDoc["owner_principal"] = principalRogue
	badRaw, _ := json.Marshal(sandboxDoc)
	_ = os.WriteFile(sandboxJSONPath, badRaw, 0o644)
	if _, err := h.prov.resolveTrackASandboxID(); !errors.Is(err, ErrTrackADenied) {
		t.Fatalf("expected ErrTrackADenied on mismatched sandbox.json owner, got %v", err)
	}
}

func TestReservedLoopbackPortsAndManifestTmpSizeDefaultModel(t *testing.T) {
	for _, port := range []int{9091, 18468, 19443, 8461, 8799, 18469, 18470, 18471, 18472} {
		if !isReservedPort(port) {
			t.Fatalf("expected port %d to be in reservedLoopbackPorts", port)
		}
	}

	m := &config.Manifest{
		PublicOrigin: "https://bench.example.test",
		Storage: config.StorageConfig{
			DataRoot:         "/data/anvil-bench",
			VolumeSizeBytes:  16 << 30,
			VolumeInodeLimit: 524288,
			TmpSizeBytes:     128 << 20,
			MinHostFreeBytes: 24 << 30,
			MaxSandboxes:     8,
		},
		Runtime: config.RuntimeConfig{
			PortMin:     18468,
			PortMax:     18475,
			CPUs:        2,
			MemoryBytes: 4 << 30,
		},
		AIEngines: config.AIEnginesConfig{
			RouterURL:        "http://127.0.0.1:8000",
			DefaultModel:     "anvil/llm.custom",
			AutoEnrollMemory: true,
		},
	}
	cfg := ConfigFromManifest(m)
	if cfg.TmpSizeBytes != 128<<20 || cfg.DefaultModel != "anvil/llm.custom" {
		t.Fatalf("ConfigFromManifest = %+v, want TmpSizeBytes=128MiB DefaultModel=anvil/llm.custom", cfg)
	}

	h := newTestHarness(t, func(c *Config) {
		c.PortMin = 18468
		c.PortMax = 18475
		c.TmpSizeBytes = 128 << 20
		c.DefaultModel = "anvil/llm.custom"
	})
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	out, err := h.prov.EnsureNow(context.Background(), principalAlice)
	if err != nil {
		t.Fatalf("EnsureNow: %v", err)
	}
	if out.Port != 18473 {
		t.Fatalf("allocated port = %d, want 18473 (skipping reserved 18468..18472)", out.Port)
	}
	spec := h.backend.ensureCalls[0]
	if spec.TmpfsBytes != 128<<20 || spec.Env["ANVIL_DEFAULT_MODEL"] != "anvil/llm.custom" {
		t.Fatalf("unexpected spec TmpfsBytes=%d Env=%+v", spec.TmpfsBytes, spec.Env)
	}
}

func TestFailGuestProvisionRemovesRouteAndReloadsProxy(t *testing.T) {
	h := newTestHarness(t, nil)
	h.roster.SetGrants(Grant{PrincipalID: principalAlice, Username: "alice", Role: "member"})
	ctx := context.Background()

	if _, err := h.prov.ReconcileOnce(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	reloadsBefore := h.control.reloadCount

	// Simulate post-reload failure (e.g. updateBench error after upsertRoute + reloadProxy).
	h.prov.failGuestProvision(ctx, "alice", principalAlice, 5, ProvisionStageStartingSandbox, true, true, true, errors.New("simulated db commit failure"))

	table, err := proxy.LoadRouteTable(h.routesPath)
	if err != nil {
		t.Fatalf("LoadRouteTable after rollback: %v", err)
	}
	if _, ok := table.ByOwner(principalAlice); ok {
		t.Fatal("stale route for alice must be removed from routes.json on PhaseError")
	}
	if h.control.reloadCount <= reloadsBefore {
		t.Fatalf("expected proxy reload after route rollback on PhaseError (before=%d after=%d)", reloadsBefore, h.control.reloadCount)
	}
	st, err := h.backend.Inspect(ctx, "alice")
	if err != nil || st.State != sandbox.StateStopped {
		t.Fatalf("expected sandbox stopped on PhaseError, got %+v err=%v", st, err)
	}
	bench, err := h.store.GetBench(ctx, "alice")
	if err != nil || bench.Phase != PhaseError {
		t.Fatalf("expected PhaseError in DB, got %+v err=%v", bench, err)
	}
}

func TestEnsureSandboxRunDirCleansUpChildOnPostMkdirFailure(t *testing.T) {
	base := t.TempDir()
	parentDir := filepath.Join(base, "run", "sandboxes")
	h := newTestHarness(t, func(cfg *Config) {
		cfg.SandboxRunDirParent = parentDir
		cfg.GroupLookupFunc = func(string) (int, error) { return 955, nil }
		cfg.ChownFunc = func(path string, uid, gid int) error {
			if strings.HasSuffix(path, "/alice") {
				return errors.New("injected chown failure")
			}
			return nil
		}
	})

	if _, err := h.prov.EnsureSandboxRunDir("alice"); err == nil {
		t.Fatal("expected EnsureSandboxRunDir to fail when child chown fails")
	}
	if _, err := os.Lstat(filepath.Join(parentDir, "alice")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("newly created child dir should have been removed on post-Mkdir failure, stat err=%v", err)
	}
}

func TestProgressBrokerSubscribeUnsubNoGoroutineLeak(t *testing.T) {
	broker := newProgressBroker()
	defer broker.Close()

	// Warm up runtime then verify repeated Subscribe + unsub with non-cancelled ctx does not leak goroutines.
	baseGoroutines := runtime.NumGoroutine()
	longCtx := context.Background()
	for i := 0; i < 40; i++ {
		_, unsub := broker.Subscribe(longCtx, principalAlice, "")
		unsub()
	}
	// Give scheduler a brief moment to reap exited watcher goroutines.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		runtime.Gosched()
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("ProgressBroker.Subscribe leaked watcher goroutines: base=%d now=%d", baseGoroutines, runtime.NumGoroutine())
}
