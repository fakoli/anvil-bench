package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fakoli/anvil-bench/internal/crypto"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/health"
	"github.com/fakoli/anvil-bench/internal/swarmbridge"
)

const (
	testPublicOrigin  = "https://bench.example.test"
	testPublicHost    = "bench.example.test"
	testRuntimeOrigin = "https://runtime.bench.example.test"
	testResourceID    = "bench"
	testKID           = "bench-v1"

	testAlicePrincipal    = "human:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testBobPrincipal      = "human:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testAdminPrincipal    = "human:1111111111111111111111111111111111111111111111111111111111111111"
	testOperatorPrincipal = "human:0000000000000000000000000000000000000000000000000000000000000000"
	testEpoch             = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
)

var (
	testACAIKey = []byte("0123456789abcdef0123456789abcdef-bench-api-acai1-key")
	testCSRFKey = []byte("fedcba9876543210fedcba9876543210-bench-api-csrf1-key")
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type mockBenchService struct {
	mu             sync.Mutex
	invites        map[string]InviteRecord
	createCalls    int
	revokeCalls    int
	lastEventIDGot string
	eventChFactory func(ctx context.Context, lastEventID string) <-chan BenchEvent
}

func newMockBenchService() *mockBenchService {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	return &mockBenchService{
		invites: map[string]InviteRecord{
			"inv-existing": {
				InviteID:  "inv-existing",
				SandboxID: "alice",
				JoinPath:  "/_anvil/join/alice/tok-existing",
				Label:     "Pair session",
				CreatedAt: now,
				ExpiresAt: now.Add(24 * time.Hour),
				MaxUses:   1,
				Uses:      0,
			},
		},
	}
}

func (m *mockBenchService) GetMyBench(_ context.Context, caller Caller) (BenchResponse, error) {
	return BenchResponse{
		Principal: caller.Principal,
		Username:  caller.Username,
		Role:      caller.Role,
		Track:     "guest",
		SandboxID: caller.Username,
		Status:    "ready",
		OpenURL:   testPublicOrigin + "/",
		Storage: StorageMetrics{
			UsedBytes:   1488977920,
			LimitBytes:  17179869184,
			UsedInodes:  42180,
			LimitInodes: 524288,
		},
		Runtime: RuntimeInfo{
			Adapter:      "pi-roam",
			Version:      "1.11.0",
			ImageCurrent: true,
			Toolchains:   []string{"node", "python", "rust", "zig", "uv", "gh"},
			UI: RuntimeUICapabilities{
				Adapter:     "pi-roam",
				DisplayName: "Pi Roam",
				Version:     "1.11.0",
				EmbedURL:    testRuntimeOrigin + "/",
				Capabilities: RuntimeCapabilityFlags{
					EmbeddedViewport:     true,
					DeepLinkConversation: true,
					NativeSwarmBoard:     true,
					GuestInvites:         true,
					ThemeSync:            true,
				},
			},
		},
		Capabilities: BenchCapabilities{
			InferenceAttached: true,
			MemoryEnrolled:    true,
			InternetEgress:    true,
		},
	}, nil
}

func (m *mockBenchService) SubscribeBenchEvents(ctx context.Context, _ Caller, lastEventID string) (<-chan BenchEvent, error) {
	m.mu.Lock()
	m.lastEventIDGot = lastEventID
	factory := m.eventChFactory
	m.mu.Unlock()
	if factory != nil {
		return factory(ctx, lastEventID), nil
	}
	ch := make(chan BenchEvent, 2)
	ch <- BenchEvent{
		ID:         "1",
		Event:      "provisioning_progress",
		SandboxID:  "alice",
		Stage:      "creating_volume",
		Step:       2,
		TotalSteps: 6,
		Message:    "Formatting 16 GiB ext4 volume",
	}
	ch <- BenchEvent{
		ID:         "2",
		Event:      "provisioning_progress",
		SandboxID:  "alice",
		Stage:      "ready",
		Step:       6,
		TotalSteps: 6,
		Message:    "Bench ready",
	}
	close(ch)
	return ch, nil
}

func (m *mockBenchService) ListMyBenches(_ context.Context, caller Caller) (BenchesResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	invites := make([]InviteRecord, 0, len(m.invites))
	for _, inv := range m.invites {
		invites = append(invites, inv)
	}
	return BenchesResponse{
		ActiveSandboxID: caller.Username,
		Owned: []BenchSummary{{
			SandboxID:      caller.Username,
			OwnerPrincipal: caller.Principal,
			OwnerUsername:  caller.Username,
			Track:          "guest",
			Status:         "ready",
			Relationship:   "owner",
			SwitchPath:     "/_anvil/mine",
		}},
		Invited: []BenchSummary{{
			SandboxID:      "bob",
			OwnerPrincipal: testBobPrincipal,
			OwnerUsername:  "bob",
			Track:          "guest",
			Status:         "ready",
			Relationship:   "collaborator",
			SwitchPath:     "/_anvil/switch/bob",
		}},
		Invites: invites,
	}, nil
}

func (m *mockBenchService) CreateInvite(_ context.Context, caller Caller, req CreateInviteRequest) (InviteRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.createCalls++
	id := fmt.Sprintf("inv-%d", m.createCalls)
	ttl := req.TTLSeconds
	if ttl == 0 {
		ttl = 3600
	}
	maxUses := req.MaxUses
	if maxUses == 0 {
		maxUses = 1
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	rec := InviteRecord{
		InviteID:  id,
		SandboxID: caller.Username,
		JoinPath:  fmt.Sprintf("/_anvil/join/%s/tok-%d", caller.Username, m.createCalls),
		Label:     req.Label,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Duration(ttl) * time.Second),
		MaxUses:   maxUses,
		Uses:      0,
	}
	m.invites[id] = rec
	return rec, nil
}

func (m *mockBenchService) RevokeInvite(_ context.Context, _ Caller, inviteID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokeCalls++
	if _, ok := m.invites[inviteID]; !ok {
		return ErrNotFound
	}
	delete(m.invites, inviteID)
	return nil
}

func (m *mockBenchService) GetMyCapabilities(_ context.Context, _ Caller) (CapabilitiesResponse, error) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	return CapabilitiesResponse{
		MemoryEnrolled:  true,
		MemoryBankID:    "bank-alice",
		AvailableModels: []string{"anvil/llm.primary", "anvil/llm.fast"},
		RouterKeys: []RouterKeySummary{{
			KeyID:         "rk-1",
			Label:         "CLI key",
			AllowedModels: []string{"anvil/llm.primary"},
			Status:        "active",
			CreatedAt:     now,
		}},
		DeviceLoginURL: "https://auth.example.test/device",
		AccountURL:     "https://auth.example.test/settings",
	}, nil
}

type mockAdminService struct {
	mu          sync.Mutex
	users       map[string]AdminUser
	approvals   map[string]RouterApprovalRequest
	callCount   int
	lastAction  SandboxActionRequest
	lastSandbox string
}

func newMockAdminService() *mockAdminService {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	return &mockAdminService{
		users: map[string]AdminUser{
			testOperatorPrincipal: {
				Principal: testOperatorPrincipal,
				Username:  "operator",
				Email:     "operator@example.test",
				Role:      "admin",
				Track:     "operator",
				Grants:    []string{"bench:admin", "bench:member"},
				Protected: true,
				SandboxID: "operator",
				CreatedAt: now,
			},
			testAdminPrincipal: {
				Principal: testAdminPrincipal,
				Username:  "admin-user",
				Email:     "admin-user@example.test",
				Role:      "admin",
				Track:     "guest",
				Grants:    []string{"bench:admin", "bench:member"},
				SandboxID: "admin-user",
				CreatedAt: now,
			},
			testAlicePrincipal: {
				Principal: testAlicePrincipal,
				Username:  "alice",
				Email:     "alice@example.test",
				Role:      "member",
				Track:     "guest",
				Grants:    []string{"bench:member"},
				SandboxID: "alice",
				CreatedAt: now,
			},
		},
		approvals: map[string]RouterApprovalRequest{
			"apr-1": {
				ApprovalID:      "apr-1",
				Principal:       testAlicePrincipal,
				Username:        "alice",
				RequestedModels: []string{"anvil/llm.primary"},
				Status:          "pending",
				CreatedAt:       now,
			},
		},
	}
}

func (m *mockAdminService) ListUsers(_ context.Context, _ Caller) (AdminUsersResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callCount++
	out := make([]AdminUser, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u)
	}
	return AdminUsersResponse{Users: out}, nil
}

func (m *mockAdminService) GetUser(_ context.Context, _ Caller, principal string) (AdminUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[principal]
	if !ok {
		return AdminUser{}, ErrNotFound
	}
	return u, nil
}

func (m *mockAdminService) CreateUser(_ context.Context, _ Caller, req CreateUserRequest) (AdminUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callCount++
	for _, existing := range m.users {
		if existing.Username == req.Username {
			return AdminUser{}, ErrConflict
		}
	}
	principal := testBobPrincipal
	if req.Username != "bob" {
		principal = "human:" + strings.Repeat("c", 64)
	}
	u := AdminUser{
		Principal:              principal,
		Username:               req.Username,
		Email:                  req.Email,
		Role:                   req.Role,
		Track:                  "guest",
		Grants:                 append([]string(nil), req.Grants...),
		Disabled:               false,
		SandboxID:              req.Username,
		PasswordSetupRequested: req.SendPasswordSetupEmail,
		CreatedAt:              time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
	}
	m.users[u.Principal] = u
	return u, nil
}

func (m *mockAdminService) UpdateUser(_ context.Context, _ Caller, principal string, req UpdateUserRequest) (AdminUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callCount++
	u, ok := m.users[principal]
	if !ok {
		return AdminUser{}, ErrNotFound
	}
	if req.Role != nil {
		u.Role = *req.Role
	}
	if req.HasGrant {
		u.Grants = append([]string(nil), req.Grants...)
	}
	if req.Disabled != nil {
		u.Disabled = *req.Disabled
	}
	m.users[principal] = u
	return u, nil
}

func (m *mockAdminService) DeleteUser(_ context.Context, _ Caller, principal string, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callCount++
	if _, ok := m.users[principal]; !ok {
		return ErrNotFound
	}
	delete(m.users, principal)
	return nil
}

func (m *mockAdminService) ListApprovals(_ context.Context, _ Caller) (AdminApprovalsResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callCount++
	out := make([]RouterApprovalRequest, 0, len(m.approvals))
	for _, a := range m.approvals {
		out = append(out, a)
	}
	return AdminApprovalsResponse{Approvals: out}, nil
}

func (m *mockAdminService) DecideApproval(_ context.Context, caller Caller, approvalID string, req ApprovalDecisionRequest) (RouterApprovalRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callCount++
	apr, ok := m.approvals[approvalID]
	if !ok {
		return RouterApprovalRequest{}, ErrNotFound
	}
	now := time.Date(2026, 12, 26, 12, 5, 0, 0, time.UTC)
	if req.Decision == "approve" {
		apr.Status = "approved"
	} else {
		apr.Status = "declined"
	}
	apr.Reason = req.Reason
	apr.ApprovedModels = append([]string(nil), req.ApprovedModels...)
	apr.DecidedAt = &now
	apr.DecidedBy = caller.Principal
	m.approvals[approvalID] = apr
	return apr, nil
}

func (m *mockAdminService) GetFleet(_ context.Context, _ Caller) (FleetResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callCount++
	return FleetResponse{
		Capacity: FleetCapacity{
			ActiveGuests:     2,
			MaxSandboxes:     16,
			DataFreeBytes:    96636764160,
			DataMinFreeBytes: 25769803776,
		},
		Edge: FleetEdgeStatus{
			TunnelHealthy:                    true,
			ActiveConnectors:                 2,
			CaddyLeafExpiresInSeconds:        518400,
			ConnectGatewayCertExpiresSeconds: 64200,
			AutheliaHealthy:                  true,
			ProxyHealthy:                     true,
			ProvisionerHealthy:               true,
			EgressProxyHealthy:               true,
		},
		Sandboxes: []FleetSandbox{{
			SandboxID:           "alice",
			Username:            "alice",
			Role:                "member",
			Phase:               "Ready",
			Port:                18473,
			DiskUsedBytes:       1488977920,
			DiskLimitBytes:      17179869184,
			InodesUsed:          42180,
			InodesLimit:         524288,
			MemoryAttached:      true,
			ImageCurrent:        true,
			ActiveWSConnections: 1,
		}},
	}, nil
}

func (m *mockAdminService) SandboxAction(_ context.Context, _ Caller, sandboxID string, req SandboxActionRequest) (SandboxActionResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callCount++
	m.lastSandbox = sandboxID
	m.lastAction = req
	return SandboxActionResponse{
		SandboxID: sandboxID,
		Action:    req.Action,
		Status:    "accepted",
		Message:   "sandbox action queued",
	}, nil
}

type mockHealthProbe struct {
	name   string
	status health.Status
}

func (p mockHealthProbe) Name() string           { return p.name }
func (p mockHealthProbe) Timeout() time.Duration { return time.Second }
func (p mockHealthProbe) Check(_ context.Context) health.ProbeResult {
	return health.ProbeResult{
		Name:      p.name,
		Status:    p.status,
		CheckedAt: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		LatencyMS: 2,
	}
}

type memoryAuditRecorder struct {
	mu     sync.Mutex
	events []db.AuditEvent
}

func (a *memoryAuditRecorder) AppendAuditEvent(_ context.Context, evt db.AuditEvent) (int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	evt.Seq = int64(len(a.events) + 1)
	a.events = append(a.events, evt)
	return evt.Seq, nil
}

func (a *memoryAuditRecorder) Snapshot() []db.AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]db.AuditEvent, len(a.events))
	copy(out, a.events)
	return out
}

type testHarness struct {
	t         *testing.T
	clock     *testClock
	server    *Server
	benchSvc  *mockBenchService
	adminSvc  *mockAdminService
	audit     *memoryAuditRecorder
	stateSrv  *httptest.Server
	swarmSrv  *httptest.Server
	bridge    *swarmbridge.Bridge
	jtiSeq    atomic.Uint64
	lastState http.Header
	lastSwarm http.Header
	hdrMu     sync.Mutex
}

func newTestHarness(t *testing.T, replayCap int, extraCfg ...func(*Config)) *testHarness {
	t.Helper()
	clk := newTestClock()
	h := &testHarness{
		t:        t,
		clock:    clk,
		benchSvc: newMockBenchService(),
		adminSvc: newMockAdminService(),
		audit:    &memoryAuditRecorder{},
	}

	h.stateSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hdrMu.Lock()
		h.lastState = r.Header.Clone()
		h.hdrMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/prds":
			_, _ = io.WriteString(w, `{"prds":[{"id":"PRD-bench-web-mvp","revision":1}]}`)
		case "/api/v2/tasks":
			_, _ = io.WriteString(w, `{"tasks":[{"id":"bench-web-mvp:T501","status":"in_progress"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
		}
	}))
	t.Cleanup(h.stateSrv.Close)

	h.swarmSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hdrMu.Lock()
		h.lastSwarm = r.Header.Clone()
		h.hdrMu.Unlock()
		switch {
		case r.URL.Path == "/api/v1/swarms" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"swarms":[{"id":"sw-1","status":"active"}]}`)
		case r.URL.Path == "/api/v1/swarms/sw-1/board/events" && r.Method == http.MethodGet:
			fl, ok := w.(http.Flusher)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "id: 1\nevent: board_post\ndata: {\"seq\":1,\"from\":\"@prd-lead\"}\n\n")
			fl.Flush()
		case r.URL.Path == "/api/v1/swarms/sw-1/board/posts" && r.Method == http.MethodPost:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"seq":2,"from":"alice","kind":"message"}`)
		case r.URL.Path == "/api/v1/swarms/sw-1/members" && r.Method == http.MethodPost:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"name":"impl-1","paused":true}`)
		case r.URL.Path == "/api/v1/swarms/sw-1/replay" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"swarm_id":"sw-1","posts":[],"members":[]}`)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
		}
	}))
	t.Cleanup(h.swarmSrv.Close)

	br, err := swarmbridge.New(swarmbridge.Config{
		Resolver: swarmbridge.RouteResolverFunc(func(_ context.Context, caller swarmbridge.Caller, _ string) (swarmbridge.BenchRoute, error) {
			return swarmbridge.BenchRoute{
				SandboxID:      caller.Username,
				OwnerPrincipal: caller.Principal,
				StateUpstream:  h.stateSrv.URL,
				SwarmUpstream:  h.swarmSrv.URL,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("swarmbridge.New: %v", err)
	}
	t.Cleanup(func() { _ = br.Close() })
	h.bridge = br

	if replayCap <= 0 {
		replayCap = 1000
	}
	verifier, err := crypto.NewACAI1Verifier(crypto.ACAI1VerifierConfig{
		Secret:      testACAIKey,
		KID:         testKID,
		Resource:    testResourceID,
		Host:        testPublicHost,
		ReplayCache: crypto.NewReplayCache(replayCap, clk.Now),
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}

	healthSvc := &ProbeHealthService{
		Runner: &health.Runner{DefaultTimeout: time.Second, Now: clk.Now},
		Probes: []health.Probe{
			mockHealthProbe{name: "cloudflare_tunnel", status: health.StatusHealthy},
			mockHealthProbe{name: "caddy_leaf_cert", status: health.StatusHealthy},
		},
		BackupLookup: func(_ context.Context) (*BackupHealthSummary, error) {
			ts := clk.Now()
			return &BackupHealthSummary{
				Healthy:        true,
				Method:         "restic",
				LastSnapshotID: "snap-001",
				LastSnapshotAt: &ts,
				LastVerifiedAt: &ts,
				Status:         "verified",
			}, nil
		},
	}

	cfg := Config{
		PublicOrigin:               testPublicOrigin,
		RuntimeOrigin:              testRuntimeOrigin,
		ResourceID:                 testResourceID,
		ACAIVerifier:               verifier,
		CSRFSecret:                 testCSRFKey,
		ProtectedOperatorPrincipal: testOperatorPrincipal,
		BenchService:               h.benchSvc,
		AdminService:               h.adminSvc,
		HealthService:              healthSvc,
		SwarmBridge:                br,
		AuditRecorder:              h.audit,
		UsernameLookup: func(_ context.Context, principal string) string {
			switch principal {
			case testAlicePrincipal:
				return "alice"
			case testBobPrincipal:
				return "bob"
			case testAdminPrincipal:
				return "admin-user"
			case testOperatorPrincipal:
				return "operator"
			default:
				return ""
			}
		},
		SSEHeartbeatInterval: 25 * time.Millisecond,
		Now:                  clk.Now,
	}
	for _, fn := range extraCfg {
		fn(&cfg)
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	h.server = srv
	return h
}

func (h *testHarness) nextJTI() string {
	n := h.jtiSeq.Add(1)
	return fmt.Sprintf("%032x", n)
}

func (h *testHarness) signACAI(sub, role, method, rawTarget string, sid string, pg int64) string {
	h.t.Helper()
	if sid == "" {
		sid = "11111111111111111111111111111111"
	}
	if pg == 0 {
		pg = 1
	}
	now := h.clock.Now().UTC().Unix()
	tok, err := crypto.SignACAI1(testACAIKey, crypto.ACAI1Claims{
		V:            1,
		Iss:          crypto.ACAI1Issuer,
		KID:          testKID,
		Sub:          sub,
		Role:         role,
		Resource:     testResourceID,
		Host:         testPublicHost,
		Method:       method,
		TargetSHA256: crypto.TargetSHA256(rawTarget),
		SID:          sid,
		Epoch:        testEpoch,
		PG:           pg,
		SG:           1,
		IAT:          now,
		Exp:          now + 30,
		SessionExp:   now + 3600,
		JTI:          h.nextJTI(),
	})
	if err != nil {
		h.t.Fatalf("SignACAI1: %v", err)
	}
	return tok
}

func (h *testHarness) newAuthReq(sub, role, method, rawTarget string, body string) *http.Request {
	h.t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, testPublicOrigin+rawTarget, bodyReader)
	req.Host = testPublicHost
	req.RequestURI = rawTarget
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(crypto.ACAI1HeaderName, h.signACAI(sub, role, method, rawTarget, "", 1))
	return req
}

func (h *testHarness) do(req *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.server.ServeHTTP(rr, req)
	return rr
}

func (h *testHarness) fetchCSRF(sub, role string) string {
	h.t.Helper()
	req := h.newAuthReq(sub, role, http.MethodGet, "/api/v1/me/session", "")
	rr := h.do(req)
	if rr.Code != http.StatusOK {
		h.t.Fatalf("fetchCSRF status=%d body=%s", rr.Code, rr.Body.String())
	}
	hdrTok := rr.Header().Get(CSRFHeaderName)
	if hdrTok == "" {
		h.t.Fatalf("missing %s header on /api/v1/me/session", CSRFHeaderName)
	}
	var sess SessionResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &sess); err != nil {
		h.t.Fatalf("decode session: %v", err)
	}
	if sess.CSRFToken != hdrTok {
		h.t.Fatalf("session body csrf_token mismatch header")
	}
	// F3 regression check: /api/v1/me/session must emit exactly ONE Set-Cookie header matching body & header.
	setCookies := rr.Header().Values("Set-Cookie")
	if len(setCookies) != 1 {
		h.t.Fatalf("expected exactly 1 Set-Cookie header on /api/v1/me/session, got %d: %v", len(setCookies), setCookies)
	}
	if !strings.HasPrefix(setCookies[0], CSRFCookieName+"="+hdrTok+";") {
		h.t.Fatalf("Set-Cookie value mismatch: got %q, want prefix %q", setCookies[0], CSRFCookieName+"="+hdrTok+";")
	}
	return hdrTok
}

func assertAPISecurityHeaders(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	cc := rr.Header().Get("Cache-Control")
	if !strings.Contains(cc, "no-store") {
		t.Errorf("expected Cache-Control containing no-store, got %q", cc)
	}
	if got := rr.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("expected X-Content-Type-Options=nosniff, got %q", got)
	}
	if got := rr.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("expected Referrer-Policy=no-referrer, got %q", got)
	}
	if got := rr.Header().Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") {
		t.Errorf("expected strict API CSP, got %q", got)
	}
}

func TestValidateLoopbackListenAddrAndHTTPServer(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"127.0.0.1:18468", "127.0.0.1:18468"},
		{"[::1]:18468", "[::1]:18468"},
	}
	for _, tc := range valid {
		got, err := ValidateLoopbackListenAddr(tc.in)
		if err != nil {
			t.Errorf("ValidateLoopbackListenAddr(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ValidateLoopbackListenAddr(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"0.0.0.0:18468",
		"[::]:18468",
		":18468",
		"localhost:18468",
		"100.64.0.10:18468",
		"192.168.1.10:18468",
		"127.0.0.1:0",
		"127.0.0.1:70000",
		"127.0.0.1",
	}
	for _, in := range invalid {
		if _, err := ValidateLoopbackListenAddr(in); err == nil {
			t.Errorf("ValidateLoopbackListenAddr(%q) expected error, got nil", in)
		}
	}

	srv, err := NewHTTPServer("", http.NotFoundHandler())
	if err != nil {
		t.Fatalf("NewHTTPServer default: %v", err)
	}
	if srv.Addr != DefaultListenAddr {
		t.Fatalf("default addr = %q, want %q", srv.Addr, DefaultListenAddr)
	}
	if _, err := NewHTTPServer("0.0.0.0:18468", http.NotFoundHandler()); err == nil {
		t.Fatalf("NewHTTPServer accepted wildcard 0.0.0.0")
	}
}

func TestLoadPerResourceHMACKey(t *testing.T) {
	dir := t.TempDir()

	// 1. Valid 0600 hex key file.
	hexKey := hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))
	goodPath := filepath.Join(dir, "bench-api-identity.key")
	if err := os.WriteFile(goodPath, []byte(hexKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadPerResourceHMACKey(goodPath)
	if err != nil {
		t.Fatalf("LoadPerResourceHMACKey valid hex: %v", err)
	}
	if len(got) != 32 {
		t.Fatalf("decoded key len=%d, want 32", len(got))
	}

	// 2. Valid 0600 single-line env key file.
	envPath := filepath.Join(dir, "bench-api.env")
	if err := os.WriteFile(envPath, []byte("BENCH_API_HMAC_KEY="+hexKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gotEnv, err := LoadPerResourceHMACKey(envPath)
	if err != nil || !bytes.Equal(gotEnv, got) {
		t.Fatalf("LoadPerResourceHMACKey single env: err=%v len=%d", err, len(gotEnv))
	}

	// 3. Reject gateway.env by name.
	gwPath := filepath.Join(dir, "gateway.env")
	if err := os.WriteFile(gwPath, []byte("BENCH_API_HMAC_KEY="+hexKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPerResourceHMACKey(gwPath); err == nil {
		t.Fatalf("expected gateway.env to be rejected")
	}

	// 4. Reject multi-entry env file even with a different filename.
	multiPath := filepath.Join(dir, "shared-multi.env")
	if err := os.WriteFile(multiPath, []byte("BENCH_API_HMAC_KEY="+hexKey+"\nOTHER_APP_KEY="+hexKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPerResourceHMACKey(multiPath); err == nil {
		t.Fatalf("expected multi-entry env file to be rejected")
	}

	// 5. Reject group/world readable 0640 / 0644 permissions.
	permPath := filepath.Join(dir, "too-open.key")
	if err := os.WriteFile(permPath, []byte(hexKey+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(permPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPerResourceHMACKey(permPath); err == nil {
		t.Fatalf("expected 0640 key file to be rejected")
	}

	// 6. Reject symlinked key file.
	linkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(goodPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPerResourceHMACKey(linkPath); err == nil {
		t.Fatalf("expected symlinked key file to be rejected")
	}
}

func TestACAI1VerificationAndReplaySaturation(t *testing.T) {
	h := newTestHarness(t, 2) // Capacity 2 to trigger ErrReplayCacheFull -> 503.

	// Missing header -> 401.
	reqMissing := httptest.NewRequest(http.MethodGet, testPublicOrigin+"/api/v1/me/bench", nil)
	reqMissing.Host = testPublicHost
	reqMissing.RequestURI = "/api/v1/me/bench"
	rr := h.do(reqMissing)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing acai1 status=%d, want 401", rr.Code)
	}
	assertAPISecurityHeaders(t, rr)

	// Invalid host -> 401.
	reqBadHost := h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/bench", "")
	reqBadHost.Host = "evil.example.test"
	if rr := h.do(reqBadHost); rr.Code != http.StatusUnauthorized {
		t.Fatalf("bad host status=%d, want 401", rr.Code)
	}

	// Path traversal -> 400.
	reqTraversal := httptest.NewRequest(http.MethodGet, testPublicOrigin+"/api/v1/me/../admin/users", nil)
	reqTraversal.Host = testPublicHost
	reqTraversal.RequestURI = "/api/v1/me/../admin/users"
	if rr := h.do(reqTraversal); rr.Code != http.StatusBadRequest {
		t.Fatalf("traversal status=%d, want 400", rr.Code)
	}

	// Valid request 1 (consumes slot 1).
	req1 := h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/bench", "")
	tok1 := req1.Header.Get(crypto.ACAI1HeaderName)
	rr1 := h.do(req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("req1 status=%d body=%s", rr1.Code, rr1.Body.String())
	}

	// Replaying exact same acai1 JTI -> 401.
	reqReplay := httptest.NewRequest(http.MethodGet, testPublicOrigin+"/api/v1/me/bench", nil)
	reqReplay.Host = testPublicHost
	reqReplay.RequestURI = "/api/v1/me/bench"
	reqReplay.Header.Set(crypto.ACAI1HeaderName, tok1)
	if rr := h.do(reqReplay); rr.Code != http.StatusUnauthorized {
		t.Fatalf("replayed jti status=%d, want 401", rr.Code)
	}

	// Valid request 2 (consumes slot 2 -> cache now saturated).
	req2 := h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/benches", "")
	if rr := h.do(req2); rr.Code != http.StatusOK {
		t.Fatalf("req2 status=%d", rr.Code)
	}

	// Valid request 3 with fresh JTI hits ErrReplayCacheFull -> 503.
	req3 := h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/capabilities", "")
	rr3 := h.do(req3)
	if rr3.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated replay cache status=%d, want 503 (body=%s)", rr3.Code, rr3.Body.String())
	}
	if rr3.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 503")
	}
	assertAPISecurityHeaders(t, rr3)

	// Expired token -> 401 (after advancing clock past 35s).
	reqExp := h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/bench", "")
	h.clock.Advance(40 * time.Second)
	if rr := h.do(reqExp); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expired acai1 status=%d, want 401", rr.Code)
	}
}

func TestMemberEndpointsAndSwarmBridgeWiring(t *testing.T) {
	h := newTestHarness(t, 1000)

	// 1. GET /api/v1/me/bench
	rr := h.do(h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/bench", ""))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /me/bench status=%d body=%s", rr.Code, rr.Body.String())
	}
	assertAPISecurityHeaders(t, rr)
	if rr.Header().Get(CSRFHeaderName) == "" {
		t.Fatalf("expected CSRF header on GET /me/bench")
	}
	var bench BenchResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &bench); err != nil {
		t.Fatalf("decode bench: %v", err)
	}
	if bench.Principal != testAlicePrincipal || bench.Runtime.UI.Adapter != "pi-roam" || bench.Runtime.UI.EmbedURL != testRuntimeOrigin+"/" {
		t.Fatalf("unexpected bench payload: %+v", bench)
	}
	if !bench.Runtime.UI.Capabilities.EmbeddedViewport || !bench.Runtime.UI.Capabilities.ThemeSync {
		t.Fatalf("expected runtime.ui capabilities set: %+v", bench.Runtime.UI.Capabilities)
	}

	// 2. GET /api/v1/me/benches
	rr = h.do(h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/benches", ""))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /me/benches status=%d", rr.Code)
	}
	assertAPISecurityHeaders(t, rr)

	// 3. POST /api/v1/me/invites + DELETE /api/v1/me/invites/{invite_id}
	csrfTok := h.fetchCSRF(testAlicePrincipal, "member")
	reqCreate := h.newAuthReq(testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/invites", `{"label":"Debug pair","ttl_seconds":3600,"max_uses":2}`)
	reqCreate.Header.Set(CSRFHeaderName, csrfTok)
	reqCreate.Header.Set("Origin", testPublicOrigin)
	reqCreate.Header.Set("Sec-Fetch-Site", "same-origin")
	rr = h.do(reqCreate)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /me/invites status=%d body=%s", rr.Code, rr.Body.String())
	}
	var inv InviteRecord
	if err := json.Unmarshal(rr.Body.Bytes(), &inv); err != nil {
		t.Fatalf("decode invite: %v", err)
	}
	if inv.InviteID == "" || !strings.HasPrefix(inv.JoinPath, "/_anvil/join/") {
		t.Fatalf("unexpected invite: %+v", inv)
	}

	reqDel := h.newAuthReq(testAlicePrincipal, "member", http.MethodDelete, "/api/v1/me/invites/"+inv.InviteID, "")
	reqDel.Header.Set(CSRFHeaderName, csrfTok)
	reqDel.Header.Set("Origin", testPublicOrigin)
	reqDel.Header.Set("Sec-Fetch-Site", "same-origin")
	rr = h.do(reqDel)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE /me/invites/%s status=%d body=%s", inv.InviteID, rr.Code, rr.Body.String())
	}
	assertAPISecurityHeaders(t, rr)

	// Deleting again returns 404.
	reqDelAgain := h.newAuthReq(testAlicePrincipal, "member", http.MethodDelete, "/api/v1/me/invites/"+inv.InviteID, "")
	reqDelAgain.Header.Set(CSRFHeaderName, csrfTok)
	if rr := h.do(reqDelAgain); rr.Code != http.StatusNotFound {
		t.Fatalf("second DELETE /me/invites status=%d, want 404", rr.Code)
	}

	// 4. GET /api/v1/me/capabilities
	rr = h.do(h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/capabilities", ""))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /me/capabilities status=%d", rr.Code)
	}
	assertAPISecurityHeaders(t, rr)

	// 5. State & Swarm routes wired through swarmbridge.Bridge
	stateEndpoints := []string{
		"/api/v1/me/state/prds",
		"/api/v1/me/state/tasks?prd=PRD-bench-web-mvp",
		"/api/v1/me/swarms",
		"/api/v1/me/swarms/sw-1/replay",
	}
	for _, ep := range stateEndpoints {
		rr = h.do(h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, ep, ""))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", ep, rr.Code, rr.Body.String())
		}
		assertAPISecurityHeaders(t, rr)
	}

	// Verify acai1 was stripped before reaching upstream and caller principal was injected by swarmbridge.
	h.hdrMu.Lock()
	if h.lastState.Get(crypto.ACAI1HeaderName) != "" {
		t.Fatalf("acai1 header leaked to state upstream")
	}
	if h.lastState.Get(swarmbridge.HeaderCallerPrincipal) != testAlicePrincipal {
		t.Fatalf("expected caller principal header on state upstream, got %q", h.lastState.Get(swarmbridge.HeaderCallerPrincipal))
	}
	if h.lastSwarm.Get(crypto.ACAI1HeaderName) != "" {
		t.Fatalf("acai1 header leaked to swarm upstream")
	}
	h.hdrMu.Unlock()

	// POST /api/v1/me/swarms/sw-1/board/posts
	reqPost := h.newAuthReq(testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/swarms/sw-1/board/posts", `{"body":"@impl-1 please check","kind":"message","request_id":"req-001"}`)
	reqPost.Header.Set(CSRFHeaderName, csrfTok)
	rr = h.do(reqPost)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST board/posts status=%d body=%s", rr.Code, rr.Body.String())
	}

	// POST /api/v1/me/swarms/sw-1/members
	reqMember := h.newAuthReq(testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/swarms/sw-1/members", `{"action":"pause","name":"impl-1"}`)
	reqMember.Header.Set(CSRFHeaderName, csrfTok)
	rr = h.do(reqMember)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST members status=%d body=%s", rr.Code, rr.Body.String())
	}

	// GET /api/v1/me/swarms/sw-1/board/events (SSE through swarmbridge)
	rr = h.do(h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/swarms/sw-1/board/events", ""))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET board/events status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected text/event-stream on board/events, got %q", rr.Header().Get("Content-Type"))
	}
	if rr.Header().Get("X-Accel-Buffering") != "no" {
		t.Fatalf("expected X-Accel-Buffering: no")
	}
	if !strings.Contains(rr.Body.String(), "event: board_post") {
		t.Fatalf("missing streamed board_post event: %q", rr.Body.String())
	}
}

func TestCSRFEnforcementAcrossAllMutations(t *testing.T) {
	h := newTestHarness(t, 1000)
	aliceCSRF := h.fetchCSRF(testAlicePrincipal, "member")
	adminCSRF := h.fetchCSRF(testAdminPrincipal, "admin")

	type mutCase struct {
		name   string
		sub    string
		role   string
		method string
		path   string
		body   string
	}
	cases := []mutCase{
		{"create invite", testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/invites", `{"label":"x"}`},
		{"revoke invite", testAlicePrincipal, "member", http.MethodDelete, "/api/v1/me/invites/inv-existing", ""},
		{"board post", testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/swarms/sw-1/board/posts", `{"body":"hi","request_id":"r1"}`},
		{"swarm member", testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/swarms/sw-1/members", `{"action":"pause","name":"impl-1"}`},
		{"admin create user", testAdminPrincipal, "admin", http.MethodPost, "/api/v1/admin/users", `{"username":"bob","email":"bob@example.test","role":"member","grants":["bench:member"],"send_password_setup_email":true}`},
		{"admin patch user", testAdminPrincipal, "admin", http.MethodPatch, "/api/v1/admin/users/" + testAlicePrincipal, `{"disabled":true}`},
		{"admin delete user", testAdminPrincipal, "admin", http.MethodDelete, "/api/v1/admin/users/" + testAlicePrincipal, `{"confirm_username":"alice"}`},
		{"admin decide approval", testAdminPrincipal, "admin", http.MethodPost, "/api/v1/admin/approvals/apr-1", `{"decision":"approve"}`},
		{"admin sandbox action", testAdminPrincipal, "admin", http.MethodPost, "/api/v1/admin/sandboxes/alice/action", `{"action":"upgrade","confirm":true}`},
	}

	for _, tc := range cases {
		// 1. Missing CSRF header -> 403.
		t.Run(tc.name+"/missing_csrf", func(t *testing.T) {
			req := h.newAuthReq(tc.sub, tc.role, tc.method, tc.path, tc.body)
			rr := h.do(req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("expected 403 on missing CSRF, got %d (%s)", rr.Code, rr.Body.String())
			}
			assertAPISecurityHeaders(t, rr)
		})

		// 2. Forged CSRF header -> 403.
		t.Run(tc.name+"/invalid_csrf", func(t *testing.T) {
			req := h.newAuthReq(tc.sub, tc.role, tc.method, tc.path, tc.body)
			req.Header.Set(CSRFHeaderName, "csrf1.invalid.0000000000000000000000000000000000000000000")
			rr := h.do(req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("expected 403 on invalid CSRF, got %d", rr.Code)
			}
		})

		// 3. Cross-principal CSRF header -> 403.
		t.Run(tc.name+"/cross_principal_csrf", func(t *testing.T) {
			req := h.newAuthReq(tc.sub, tc.role, tc.method, tc.path, tc.body)
			otherTok := adminCSRF
			if tc.sub == testAdminPrincipal {
				otherTok = aliceCSRF
			}
			req.Header.Set(CSRFHeaderName, otherTok)
			rr := h.do(req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("expected 403 on cross-principal CSRF, got %d", rr.Code)
			}
		})

		// 4. Mismatched Origin -> 403.
		t.Run(tc.name+"/mismatched_origin", func(t *testing.T) {
			req := h.newAuthReq(tc.sub, tc.role, tc.method, tc.path, tc.body)
			tok := aliceCSRF
			if tc.sub == testAdminPrincipal {
				tok = adminCSRF
			}
			req.Header.Set(CSRFHeaderName, tok)
			req.Header.Set("Origin", "https://evil.example.test")
			rr := h.do(req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("expected 403 on mismatched Origin, got %d", rr.Code)
			}
		})

		// 5. Cross-site Sec-Fetch-Site -> 403.
		t.Run(tc.name+"/cross_site_fetch_site", func(t *testing.T) {
			req := h.newAuthReq(tc.sub, tc.role, tc.method, tc.path, tc.body)
			tok := aliceCSRF
			if tc.sub == testAdminPrincipal {
				tok = adminCSRF
			}
			req.Header.Set(CSRFHeaderName, tok)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			rr := h.do(req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("expected 403 on Sec-Fetch-Site: cross-site, got %d", rr.Code)
			}
		})
	}

	// Verify ZERO backend mutations were invoked across all rejected CSRF tests!
	h.benchSvc.mu.Lock()
	if h.benchSvc.createCalls != 0 || h.benchSvc.revokeCalls != 0 {
		t.Fatalf("bench mutations executed despite CSRF failure: create=%d revoke=%d", h.benchSvc.createCalls, h.benchSvc.revokeCalls)
	}
	h.benchSvc.mu.Unlock()

	h.adminSvc.mu.Lock()
	if h.adminSvc.callCount != 0 {
		t.Fatalf("admin mutations executed despite CSRF failure: calls=%d", h.adminSvc.callCount)
	}
	h.adminSvc.mu.Unlock()

	// Verify CSRF token bound to old PG fails when PG bumps.
	reqBumpedPG := httptest.NewRequest(http.MethodPost, testPublicOrigin+"/api/v1/me/invites", strings.NewReader(`{}`))
	reqBumpedPG.Host = testPublicHost
	reqBumpedPG.RequestURI = "/api/v1/me/invites"
	reqBumpedPG.Header.Set("Content-Type", "application/json")
	reqBumpedPG.Header.Set(crypto.ACAI1HeaderName, h.signACAI(testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/invites", "", 2))
	reqBumpedPG.Header.Set(CSRFHeaderName, aliceCSRF)
	if rr := h.do(reqBumpedPG); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when acai1 PG bumped past CSRF PG, got %d", rr.Code)
	}

	// Verify Referer mismatch when Origin absent -> 403.
	reqBadRef := h.newAuthReq(testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/invites", `{}`)
	reqBadRef.Header.Set(CSRFHeaderName, aliceCSRF)
	reqBadRef.Header.Set("Referer", "https://attacker.example.test/phish")
	if rr := h.do(reqBadRef); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched Referer, got %d", rr.Code)
	}

	// Verify expired CSRF token -> 403.
	h.clock.Advance(2 * time.Hour)
	reqExpCSRF := h.newAuthReq(testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/invites", `{}`)
	reqExpCSRF.Header.Set(CSRFHeaderName, aliceCSRF)
	if rr := h.do(reqExpCSRF); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on expired CSRF token, got %d", rr.Code)
	}
}

func TestNonAdminBlockedOnEveryAdminRoute(t *testing.T) {
	h := newTestHarness(t, 1000)
	memberCSRF := h.fetchCSRF(testAlicePrincipal, "member")

	adminRoutes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/admin/users", ""},
		{http.MethodPost, "/api/v1/admin/users", `{"username":"bob","email":"bob@example.test","role":"member","grants":["bench:member"],"send_password_setup_email":true}`},
		{http.MethodPatch, "/api/v1/admin/users/" + testAlicePrincipal, `{"role":"admin"}`},
		{http.MethodDelete, "/api/v1/admin/users/" + testAlicePrincipal, `{"confirm_username":"alice"}`},
		{http.MethodGet, "/api/v1/admin/approvals", ""},
		{http.MethodPost, "/api/v1/admin/approvals/apr-1", `{"decision":"approve"}`},
		{http.MethodGet, "/api/v1/admin/fleet", ""},
		{http.MethodPost, "/api/v1/admin/sandboxes/alice/action", `{"action":"upgrade","confirm":true}`},
		{http.MethodGet, "/api/v1/admin/health", ""},
	}

	for _, tc := range adminRoutes {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := h.newAuthReq(testAlicePrincipal, "member", tc.method, tc.path, tc.body)
			if isMutatingMethod(tc.method) {
				req.Header.Set(CSRFHeaderName, memberCSRF)
			}
			rr := h.do(req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for member on %s %s, got %d (%s)", tc.method, tc.path, rr.Code, rr.Body.String())
			}
			assertAPISecurityHeaders(t, rr)
			// Ensure zero data leakage in response body.
			body := rr.Body.String()
			for _, forbidden := range []string{"operator@example.test", "alice@example.test", "apr-1", "18473", "cloudflare_tunnel"} {
				if strings.Contains(body, forbidden) {
					t.Fatalf("403 response leaked admin data %q: %s", forbidden, body)
				}
			}
		})
	}

	h.adminSvc.mu.Lock()
	if h.adminSvc.callCount != 0 {
		t.Fatalf("admin backend was invoked %d times by non-admin caller", h.adminSvc.callCount)
	}
	h.adminSvc.mu.Unlock()
}

func TestAdminEndpointsStrictJSONAndSafetyGuards(t *testing.T) {
	h := newTestHarness(t, 1000)
	adminCSRF := h.fetchCSRF(testAdminPrincipal, "admin")

	adminReq := func(method, target, body string) *httptest.ResponseRecorder {
		req := h.newAuthReq(testAdminPrincipal, "admin", method, target, body)
		if isMutatingMethod(method) {
			req.Header.Set(CSRFHeaderName, adminCSRF)
			req.Header.Set("Origin", testPublicOrigin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		return h.do(req)
	}

	// 1. GET /api/v1/admin/users
	rr := adminReq(http.MethodGet, "/api/v1/admin/users", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /admin/users status=%d", rr.Code)
	}
	assertAPISecurityHeaders(t, rr)

	// 2. POST /api/v1/admin/users — strict JSON rejection cases.
	badCreateBodies := []struct {
		name string
		body string
	}{
		{"unknown field", `{"username":"bob","email":"bob@example.test","role":"member","grants":["bench:member"],"send_password_setup_email":true,"extra":1}`},
		{"duplicate key", `{"username":"bob","username":"bob","email":"bob@example.test","role":"member","grants":["bench:member"],"send_password_setup_email":true}`},
		{"wrong case key", `{"Username":"bob","email":"bob@example.test","role":"member","grants":["bench:member"],"send_password_setup_email":true}`},
		{"empty grants", `{"username":"bob","email":"bob@example.test","role":"member","grants":[],"send_password_setup_email":true}`},
		{"invalid username", `{"username":"Bad_User!","email":"bob@example.test","role":"member","grants":["bench:member"],"send_password_setup_email":true}`},
		{"invalid email", `{"username":"bob","email":"not-an-email","role":"member","grants":["bench:member"],"send_password_setup_email":true}`},
		{"invalid role", `{"username":"bob","email":"bob@example.test","role":"superadmin","grants":["bench:member"],"send_password_setup_email":true}`},
		{"missing field", `{"username":"bob","email":"bob@example.test","role":"member","grants":["bench:member"]}`},
		{"trailing json", `{"username":"bob","email":"bob@example.test","role":"member","grants":["bench:member"],"send_password_setup_email":true}{}`},
	}
	for _, tc := range badCreateBodies {
		t.Run("create_user/"+tc.name, func(t *testing.T) {
			if rr := adminReq(http.MethodPost, "/api/v1/admin/users", tc.body); rr.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s, got %d (%s)", tc.name, rr.Code, rr.Body.String())
			}
		})
	}

	// Wrong Content-Type -> 415.
	reqBadCT := h.newAuthReq(testAdminPrincipal, "admin", http.MethodPost, "/api/v1/admin/users", `username=bob`)
	reqBadCT.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBadCT.Header.Set(CSRFHeaderName, adminCSRF)
	if rr := h.do(reqBadCT); rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for form-urlencoded, got %d", rr.Code)
	}

	// Oversized JSON body -> 413.
	oversized := `{"username":"bob","email":"bob@example.test","role":"member","grants":["` + strings.Repeat("a", int(DefaultMaxBodyBytes)+128) + `"],"send_password_setup_email":true}`
	if rr := adminReq(http.MethodPost, "/api/v1/admin/users", oversized); rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", rr.Code)
	}

	// Valid POST /api/v1/admin/users -> 201.
	rr = adminReq(http.MethodPost, "/api/v1/admin/users", `{"username":"bob","email":"bob@example.test","role":"member","grants":["bench:member"],"send_password_setup_email":true}`)
	if rr.Code != http.StatusCreated {
		t.Fatalf("valid POST /admin/users status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 3. PATCH /api/v1/admin/users/{principal}
	// Reject 0 grants while active.
	if rr := adminReq(http.MethodPatch, "/api/v1/admin/users/"+testBobPrincipal, `{"grants":[],"disabled":false}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty grants on active user, got %d", rr.Code)
	}
	// Allow 0 grants when disabling an existing user!
	if rr := adminReq(http.MethodPatch, "/api/v1/admin/users/"+testBobPrincipal, `{"grants":[],"disabled":true}`); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for empty grants when disabling user, got %d (%s)", rr.Code, rr.Body.String())
	}
	// F2 regression check: re-enabling a disabled user whose grants are empty without supplying grants must fail (400).
	if rr := adminReq(http.MethodPatch, "/api/v1/admin/users/"+testBobPrincipal, `{"disabled":false}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when re-enabling disabled user with 0 grants, got %d (%s)", rr.Code, rr.Body.String())
	}
	// Re-enabling WITH grants succeeds, and disabling again with 0 grants keeps cleanup path intact.
	if rr := adminReq(http.MethodPatch, "/api/v1/admin/users/"+testBobPrincipal, `{"disabled":false,"grants":["bench:member"]}`); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 when re-enabling user with non-empty grants, got %d (%s)", rr.Code, rr.Body.String())
	}
	if rr := adminReq(http.MethodPatch, "/api/v1/admin/users/"+testBobPrincipal, `{"grants":[],"disabled":true}`); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 re-disabling bob with 0 grants, got %d (%s)", rr.Code, rr.Body.String())
	}
	// Prevent admin from disabling/demoting self -> 403.
	if rr := adminReq(http.MethodPatch, "/api/v1/admin/users/"+testAdminPrincipal, `{"disabled":true}`); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for self-disable, got %d", rr.Code)
	}
	// Prevent disabling/demoting protected operator -> 403.
	if rr := adminReq(http.MethodPatch, "/api/v1/admin/users/"+testOperatorPrincipal, `{"role":"member"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator demotion, got %d", rr.Code)
	}

	// 4. DELETE /api/v1/admin/users/{principal}
	// Prevent deleting self -> 403.
	if rr := adminReq(http.MethodDelete, "/api/v1/admin/users/"+testAdminPrincipal, `{"confirm_username":"admin-user"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for self-delete, got %d", rr.Code)
	}
	// Prevent deleting protected operator -> 403.
	if rr := adminReq(http.MethodDelete, "/api/v1/admin/users/"+testOperatorPrincipal, `{"confirm_username":"operator"}`); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for protected operator delete, got %d", rr.Code)
	}
	// Reject wrong typed username -> 400 and bob remains present.
	if rr := adminReq(http.MethodDelete, "/api/v1/admin/users/"+testBobPrincipal, `{"confirm_username":"wrong-name"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong confirm_username, got %d", rr.Code)
	}
	// Valid typed username deletes bob -> 200.
	if rr := adminReq(http.MethodDelete, "/api/v1/admin/users/"+testBobPrincipal, `{"confirm_username":"bob"}`); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid typed-confirm delete, got %d (%s)", rr.Code, rr.Body.String())
	}

	// 5. GET & POST /api/v1/admin/approvals
	if rr := adminReq(http.MethodGet, "/api/v1/admin/approvals", ""); rr.Code != http.StatusOK {
		t.Fatalf("GET /admin/approvals status=%d", rr.Code)
	}
	if rr := adminReq(http.MethodPost, "/api/v1/admin/approvals/apr-1", `{"decision":"maybe"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid approval decision, got %d", rr.Code)
	}
	rr = adminReq(http.MethodPost, "/api/v1/admin/approvals/apr-1", `{"decision":"approve","approved_models":["anvil/llm.primary"]}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /admin/approvals/apr-1 status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 6. GET /api/v1/admin/fleet
	if rr := adminReq(http.MethodGet, "/api/v1/admin/fleet", ""); rr.Code != http.StatusOK {
		t.Fatalf("GET /admin/fleet status=%d", rr.Code)
	}

	// 7. POST /api/v1/admin/sandboxes/{sandbox_id}/action
	badActions := []string{
		`{"action":"upgrade","confirm":false}`,
		`{"action":"upgrade"}`,
		`{"action":"destroy","confirm":true}`,
		`{"Action":"upgrade","confirm":true}`,
		`{"action":"upgrade","confirm":true,"confirm":true}`,
		`{"action":"upgrade","confirm":true,"extra":"nope"}`,
	}
	for _, body := range badActions {
		if rr := adminReq(http.MethodPost, "/api/v1/admin/sandboxes/alice/action", body); rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for sandbox action %s, got %d", body, rr.Code)
		}
	}
	if rr := adminReq(http.MethodPost, "/api/v1/admin/sandboxes/alice/action", `{"action":"upgrade","confirm":true}`); rr.Code != http.StatusOK {
		t.Fatalf("valid sandbox upgrade status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 8. GET /api/v1/admin/health
	rr = adminReq(http.MethodGet, "/api/v1/admin/health", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /admin/health status=%d body=%s", rr.Code, rr.Body.String())
	}
	var healthResp AdminHealthResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &healthResp); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if healthResp.Status != health.StatusHealthy || len(healthResp.Probes) != 2 || healthResp.Backup == nil || !healthResp.Backup.Healthy {
		t.Fatalf("unexpected health response: %+v", healthResp)
	}
}

func TestSSEBenchEventsStreamingAndCleanCancel(t *testing.T) {
	h := newTestHarness(t, 1000)

	unblock := make(chan struct{})
	h.benchSvc.mu.Lock()
	h.benchSvc.eventChFactory = func(ctx context.Context, _ string) <-chan BenchEvent {
		ch := make(chan BenchEvent, 4)
		go func() {
			defer close(ch)
			ch <- BenchEvent{
				ID:         "evt-5",
				Event:      "provisioning_progress",
				SandboxID:  "alice",
				Stage:      "starting_sandbox",
				Step:       5,
				TotalSteps: 6,
				Message:    "Starting isolated container",
			}
			select {
			case <-ctx.Done():
			case <-unblock:
			}
		}()
		return ch
	}
	h.benchSvc.mu.Unlock()

	ts := httptest.NewServer(h.server)
	defer ts.Close()
	defer close(unblock)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/me/bench/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = testPublicHost
	req.Header.Set("Last-Event-ID", "evt-4")
	req.Header.Set(crypto.ACAI1HeaderName, h.signACAI(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/bench/events", "", 1))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SSE connect failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status=%d, want 200", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("Content-Type=%q, want text/event-stream", resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("X-Accel-Buffering=%q, want no", resp.Header.Get("X-Accel-Buffering"))
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("Cache-Control=%q must include no-store", resp.Header.Get("Cache-Control"))
	}

	reader := bufio.NewReader(resp.Body)
	var lines []string
	for len(lines) < 4 {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE line: %v", err)
		}
		lines = append(lines, line)
		if line == "\n" {
			break
		}
	}
	joined := strings.Join(lines, "")
	if !strings.Contains(joined, "id: evt-5\n") || !strings.Contains(joined, "event: provisioning_progress\n") || !strings.Contains(joined, `"step":5`) {
		t.Fatalf("unexpected SSE payload: %q", joined)
	}

	h.benchSvc.mu.Lock()
	gotLastID := h.benchSvc.lastEventIDGot
	h.benchSvc.mu.Unlock()
	if gotLastID != "evt-4" {
		t.Fatalf("Last-Event-ID=%q, want evt-4", gotLastID)
	}

	// Cancel client context and verify active SSE stream count returns cleanly to 0.
	cancel()
	_ = resp.Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h.server.ActiveSSEStreams() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected ActiveSSEStreams() == 0 after cancel, got %d", h.server.ActiveSSEStreams())
}

func TestAuditRecorderWithRealSQLiteStore(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "control.db")
	store, err := db.Open(dbPath, db.WithMountDetector(func(string) (string, error) { return "ext4", nil }))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	if _, err := store.EnsurePrincipal(ctx, testAlicePrincipal, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateBench(ctx, db.Bench{
		SandboxID:      "alice",
		OwnerPrincipal: testAlicePrincipal,
		Track:          "guest",
		WorkspaceName:  "alice-ws",
		Port:           18473,
		Phase:          "Ready",
	}); err != nil {
		t.Fatal(err)
	}

	h := newTestHarness(t, 1000, func(cfg *Config) {
		cfg.AuditRecorder = store
	})
	adminCSRF := h.fetchCSRF(testAdminPrincipal, "admin")

	req := h.newAuthReq(testAdminPrincipal, "admin", http.MethodPost, "/api/v1/admin/sandboxes/alice/action", `{"action":"upgrade","confirm":true}`)
	req.Header.Set(CSRFHeaderName, adminCSRF)
	if rr := h.do(req); rr.Code != http.StatusOK {
		t.Fatalf("sandbox action status=%d body=%s", rr.Code, rr.Body.String())
	}

	events, err := store.ListAuditEvents(ctx, 10)
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 audit event in SQLite, got %d", len(events))
	}
	if events[0].Actor != testAdminPrincipal || events[0].Action != "admin.sandbox.upgrade" || events[0].SandboxID != "alice" || events[0].Outcome != "success" {
		t.Fatalf("unexpected persisted audit event: %+v", events[0])
	}
}

func TestEmbeddedWebDistSPAFallbackAndNonceCSP(t *testing.T) {
	customRuntime := "https://custom-runtime.bench.example.test"
	h := newTestHarness(t, 1000, func(cfg *Config) {
		cfg.RuntimeOrigin = customRuntime
	})

	// 1. Serve embedded web/dist/index.html at "/" with unique per-response CSP nonces.
	rr1 := h.do(h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/", ""))
	if rr1.Code != http.StatusOK {
		t.Fatalf("GET / status=%d body=%s", rr1.Code, rr1.Body.String())
	}
	rr2 := h.do(h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/", ""))
	if rr2.Code != http.StatusOK {
		t.Fatalf("second GET / status=%d", rr2.Code)
	}

	csp1 := rr1.Header().Get("Content-Security-Policy")
	csp2 := rr2.Header().Get("Content-Security-Policy")
	if csp1 == "" || csp1 == csp2 {
		t.Fatalf("expected distinct per-response CSP nonces:\ncsp1=%q\ncsp2=%q", csp1, csp2)
	}
	if strings.Contains(csp1, "unsafe-inline") {
		t.Fatalf("CSP must never allow unsafe-inline: %q", csp1)
	}
	if !strings.Contains(csp1, "frame-src "+customRuntime) {
		t.Fatalf("CSP missing configured frame-src %q: %q", customRuntime, csp1)
	}
	if !strings.Contains(csp1, "frame-ancestors 'none'") {
		t.Fatalf("CSP missing frame-ancestors 'none': %q", csp1)
	}
	if rr1.Header().Get("X-Content-Type-Options") != "nosniff" || rr1.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing nosniff or referrer-policy on HTML response")
	}
	if strings.Contains(rr1.Body.String(), cspNoncePlaceholder) {
		t.Fatalf("index.html leaked unreplaced CSP nonce placeholder")
	}
	if strings.Contains(rr1.Body.String(), runtimeOriginPlaceholder) {
		t.Fatalf("index.html leaked unreplaced runtime origin placeholder")
	}
	expectedRuntimeMeta := `<meta name="anvil-runtime-origin" content="` + customRuntime + `"`
	if !strings.Contains(rr1.Body.String(), expectedRuntimeMeta) {
		t.Fatalf("index.html missing injected runtime origin meta %q; body=%s", expectedRuntimeMeta, rr1.Body.String())
	}
	if !strings.Contains(rr1.Body.String(), "Anvil Bench") {
		t.Fatalf("unexpected embedded index.html body: %s", rr1.Body.String())
	}

	// 2. SPA fallback on client-side routes like /swarm and /operator returns index.html.
	for _, spaRoute := range []string{"/bench", "/swarm", "/benches", "/capabilities", "/operator"} {
		rr := h.do(h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, spaRoute, ""))
		if rr.Code != http.StatusOK {
			t.Fatalf("SPA route %s status=%d, want 200", spaRoute, rr.Code)
		}
		if !strings.Contains(rr.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("SPA route %s expected text/html, got %q", spaRoute, rr.Header().Get("Content-Type"))
		}
	}

	// 3. NEVER serve /api/* via SPA fallback -> 404 JSON with no-store.
	for _, apiPath := range []string{"/api", "/api/v1/does-not-exist", "/api/v1/me/unknown", "/api/v1/admin/unknown"} {
		role := "member"
		sub := testAlicePrincipal
		if strings.Contains(apiPath, "/admin/") {
			role = "admin"
			sub = testAdminPrincipal
		}
		rr := h.do(h.newAuthReq(sub, role, http.MethodGet, apiPath, ""))
		if rr.Code != http.StatusNotFound {
			t.Fatalf("%s status=%d, want 404 (body=%s)", apiPath, rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("%s must return JSON 404, not HTML", apiPath)
		}
		assertAPISecurityHeaders(t, rr)
	}

	// 4. Missing static asset extension returns 404 JSON, while existing asset serves cleanly.
	hCustomFS := newTestHarness(t, 1000, func(cfg *Config) {
		cfg.WebFS = fstest.MapFS{
			"index.html":        &fstest.MapFile{Data: []byte(`<!doctype html><meta name="csp-nonce" content="__ANVIL_CSP_NONCE__"><div id="root"></div>`)},
			"assets/app-abc.js": &fstest.MapFile{Data: []byte(`console.log("ok");`)},
		}
	})
	rrAsset := hCustomFS.do(hCustomFS.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/assets/app-abc.js", ""))
	if rrAsset.Code != http.StatusOK || !strings.Contains(rrAsset.Body.String(), `console.log("ok")`) {
		t.Fatalf("expected 200 for existing asset, got %d", rrAsset.Code)
	}
	// F1 regression check: publicly cacheable /assets/* must NEVER carry session-specific CSRF headers or Set-Cookie.
	if got := rrAsset.Header().Get(CSRFHeaderName); got != "" {
		t.Fatalf("static asset response must not carry %s, got %q", CSRFHeaderName, got)
	}
	if cookies := rrAsset.Header().Values("Set-Cookie"); len(cookies) != 0 {
		t.Fatalf("static asset response must not carry Set-Cookie, got %v", cookies)
	}
	// Non-cacheable HTML (index.html / SPA routes) DOES carry CSRF header & cookie + Cache-Control: no-store.
	if rr1.Header().Get(CSRFHeaderName) == "" || len(rr1.Header().Values("Set-Cookie")) != 1 {
		t.Fatalf("expected HTML response to carry CSRF header and 1 Set-Cookie, hdr=%q cookies=%v", rr1.Header().Get(CSRFHeaderName), rr1.Header().Values("Set-Cookie"))
	}
	if rrMissing := hCustomFS.do(hCustomFS.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/assets/missing.js", "")); rrMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing asset, got %d", rrMissing.Code)
	}

	// 5. Verify HTML attribute escaping on runtime origin injection and fail-closed validation on bad RuntimeOrigin.
	if _, err := NewServer(Config{
		PublicOrigin:  "https://bench.example.test",
		RuntimeOrigin: `https://evil.example.test/"><script>alert(1)</script>`,
		ACAIVerifier:  h.server.acaiVerifier,
	}); err == nil {
		t.Fatalf("expected NewServer to reject RuntimeOrigin containing path/HTML injection characters")
	}
	escapeSrv := &Server{
		runtimeOrigin: `https://rt.example.test" onclick="alert(1)`,
		csrf:          h.server.csrf,
	}
	rrEsc := httptest.NewRecorder()
	escapeSrv.writeHTMLWithNonceCSP(
		rrEsc,
		httptest.NewRequest(http.MethodGet, "/", nil),
		nil,
		[]byte(`<meta name="anvil-runtime-origin" content="__ANVIL_RUNTIME_ORIGIN__">`),
	)
	if strings.Contains(rrEsc.Body.String(), `" onclick="`) {
		t.Fatalf("runtime origin meta injection must HTML-escape attribute characters: %s", rrEsc.Body.String())
	}
	if !strings.Contains(rrEsc.Body.String(), `&#34;`) {
		t.Fatalf("expected HTML-escaped quotes in runtime origin meta: %s", rrEsc.Body.String())
	}
}

func TestStrictInt64AndSSEEventIDSanitization(t *testing.T) {
	// F4 regression check: decodeStrictInt64 rejects quoted numeric strings, floats, exponents, booleans, null.
	for _, raw := range []string{`"3600"`, `"0"`, `3600.0`, `3600.5`, `1e3`, `true`, `false`, `null`, `01`, `+5`, `""`, `{}`, `[]`} {
		if _, err := decodeStrictInt64(json.RawMessage(raw)); err == nil {
			t.Errorf("decodeStrictInt64(%s) expected error, got nil", raw)
		}
	}
	for _, tc := range []struct {
		raw  string
		want int64
	}{
		{`0`, 0},
		{`3600`, 3600},
		{`-42`, -42},
	} {
		got, err := decodeStrictInt64(json.RawMessage(tc.raw))
		if err != nil || got != tc.want {
			t.Errorf("decodeStrictInt64(%s) = (%d, %v), want (%d, nil)", tc.raw, got, err, tc.want)
		}
	}

	// End-to-end check on POST /api/v1/me/invites rejecting quoted numeric string ttl_seconds.
	h := newTestHarness(t, 1000)
	csrfTok := h.fetchCSRF(testAlicePrincipal, "member")
	reqQuoted := h.newAuthReq(testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/invites", `{"ttl_seconds":"3600"}`)
	reqQuoted.Header.Set(CSRFHeaderName, csrfTok)
	if rr := h.do(reqQuoted); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for quoted ttl_seconds, got %d (%s)", rr.Code, rr.Body.String())
	}

	// F6 regression check: writeSSEEvent omits invalid/overlong/control-char IDs via sanitizeLastEventID.
	var buf bytes.Buffer
	if err := writeSSEEvent(&buf, BenchEvent{
		ID:         strings.Repeat("x", maxLastEventIDLen+5),
		Event:      "provisioning_progress",
		SandboxID:  "alice",
		Stage:      "starting_sandbox",
		Step:       3,
		TotalSteps: 6,
		Message:    "overlong id omitted",
	}); err != nil {
		t.Fatalf("writeSSEEvent overlong id: %v", err)
	}
	if strings.Contains(buf.String(), "\nid:") || strings.HasPrefix(buf.String(), "id:") {
		t.Fatalf("expected overlong SSE id to be omitted, got %q", buf.String())
	}

	buf.Reset()
	if err := writeSSEEvent(&buf, BenchEvent{
		ID:         "bad\x00id",
		Event:      "provisioning_progress",
		SandboxID:  "alice",
		Stage:      "starting_sandbox",
		Step:       4,
		TotalSteps: 6,
		Message:    "control char id omitted",
	}); err != nil {
		t.Fatalf("writeSSEEvent control char id: %v", err)
	}
	if strings.Contains(buf.String(), "id:") {
		t.Fatalf("expected control-char SSE id to be omitted, got %q", buf.String())
	}

	buf.Reset()
	if err := writeSSEEvent(&buf, BenchEvent{
		ID:         "evt-ok-7",
		Event:      "provisioning_progress",
		SandboxID:  "alice",
		Stage:      "ready",
		Step:       6,
		TotalSteps: 6,
		Message:    "valid id emitted",
	}); err != nil {
		t.Fatalf("writeSSEEvent valid id: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "id: evt-ok-7\n") {
		t.Fatalf("expected valid SSE id emitted, got %q", buf.String())
	}
}

func TestControlAPIContractParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "control-api.v1.json"))
	if err != nil {
		t.Fatalf("read control-api.v1.json: %v", err)
	}
	var contract struct {
		BasePath  string `json:"base_path"`
		Endpoints []struct {
			Method    string `json:"method"`
			Path      string `json:"path"`
			Scope     string `json:"scope"`
			Transport string `json:"transport"`
			CSRF      bool   `json:"csrf"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal(raw, &contract); err != nil {
		t.Fatalf("parse control-api.v1.json: %v", err)
	}
	if len(contract.Endpoints) == 0 {
		t.Fatalf("no endpoints in contract")
	}

	h := newTestHarness(t, 1000)
	memberCSRF := h.fetchCSRF(testAlicePrincipal, "member")
	adminCSRF := h.fetchCSRF(testAdminPrincipal, "admin")

	// Pre-create bob so DELETE /admin/users/{principal} has a deletable non-operator target.
	reqSeed := h.newAuthReq(testAdminPrincipal, "admin", http.MethodPost, "/api/v1/admin/users", `{"username":"bob","email":"bob@example.test","role":"member","grants":["bench:member"],"send_password_setup_email":false}`)
	reqSeed.Header.Set(CSRFHeaderName, adminCSRF)
	if rr := h.do(reqSeed); rr.Code != http.StatusCreated {
		t.Fatalf("seed bob status=%d body=%s", rr.Code, rr.Body.String())
	}

	for _, ep := range contract.Endpoints {
		fullPath := contract.BasePath + ep.Path
		fullPath = strings.ReplaceAll(fullPath, "{invite_id}", "inv-existing")
		fullPath = strings.ReplaceAll(fullPath, "{swarm_id}", "sw-1")
		fullPath = strings.ReplaceAll(fullPath, "{principal}", testBobPrincipal)
		fullPath = strings.ReplaceAll(fullPath, "{approval_id}", "apr-1")
		fullPath = strings.ReplaceAll(fullPath, "{sandbox_id}", "alice")

		sub, role, csrfTok := testAlicePrincipal, "member", memberCSRF
		if ep.Scope == "admin" {
			sub, role, csrfTok = testAdminPrincipal, "admin", adminCSRF
		}

		body := ""
		switch ep.Method + " " + ep.Path {
		case "POST /me/invites":
			body = `{"label":"contract-test"}`
		case "POST /me/swarms/{swarm_id}/board/posts":
			body = `{"body":"hello swarm","request_id":"req-contract-1"}`
		case "POST /me/swarms/{swarm_id}/members":
			body = `{"action":"pause","name":"impl-1"}`
		case "POST /admin/users":
			body = `{"username":"charlie","email":"charlie@example.test","role":"member","grants":["bench:member"],"send_password_setup_email":true}`
		case "PATCH /admin/users/{principal}":
			body = `{"disabled":true,"grants":[]}`
		case "DELETE /admin/users/{principal}":
			body = `{"confirm_username":"bob"}`
		case "POST /admin/approvals/{approval_id}":
			body = `{"decision":"approve"}`
		case "POST /admin/sandboxes/{sandbox_id}/action":
			body = `{"action":"start","confirm":true}`
		}

		req := h.newAuthReq(sub, role, ep.Method, fullPath, body)
		if ep.CSRF {
			req.Header.Set(CSRFHeaderName, csrfTok)
		}
		rr := h.do(req)
		if rr.Code != http.StatusOK && rr.Code != http.StatusCreated {
			t.Errorf("contract endpoint %s %s returned %d (body=%s)", ep.Method, fullPath, rr.Code, rr.Body.String())
		}
	}
}

func TestConcurrentRaceSafety(t *testing.T) {
	h := newTestHarness(t, 1000)
	aliceCSRF := h.fetchCSRF(testAlicePrincipal, "member")
	adminCSRF := h.fetchCSRF(testAdminPrincipal, "admin")

	var wg sync.WaitGroup
	errCh := make(chan error, 64)

	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%4 == 0 {
				rr := h.do(h.newAuthReq(testAlicePrincipal, "member", http.MethodGet, "/api/v1/me/bench", ""))
				if rr.Code != http.StatusOK {
					errCh <- errors.New("me/bench failed")
				}
			} else if idx%4 == 1 {
				req := h.newAuthReq(testAlicePrincipal, "member", http.MethodPost, "/api/v1/me/invites", `{"label":"race"}`)
				req.Header.Set(CSRFHeaderName, aliceCSRF)
				if rr := h.do(req); rr.Code != http.StatusCreated {
					errCh <- errors.New("me/invites failed")
				}
			} else if idx%4 == 2 {
				rr := h.do(h.newAuthReq(testAdminPrincipal, "admin", http.MethodGet, "/api/v1/admin/health", ""))
				if rr.Code != http.StatusOK {
					errCh <- errors.New("admin/health failed")
				}
			} else {
				req := h.newAuthReq(testAdminPrincipal, "admin", http.MethodPost, "/api/v1/admin/sandboxes/alice/action", `{"action":"start","confirm":true}`)
				req.Header.Set(CSRFHeaderName, adminCSRF)
				if rr := h.do(req); rr.Code != http.StatusOK {
					errCh <- errors.New("admin/sandboxes/action failed")
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}
