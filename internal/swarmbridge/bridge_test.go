package swarmbridge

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
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	alicePrincipal = "human:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	bobPrincipal   = "human:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func aliceCaller() Caller {
	return Caller{
		Principal: alicePrincipal,
		Username:  "alice",
		Role:      "member",
	}
}

func bobCaller() Caller {
	return Caller{
		Principal: bobPrincipal,
		Username:  "bob",
		Role:      "member",
	}
}

func newAuthedRequest(t *testing.T, method, target string, body io.Reader, caller Caller) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	req = req.WithContext(WithCaller(req.Context(), caller))
	return req
}

func decodeErrorResponse(t *testing.T, body []byte) ErrorResponse {
	t.Helper()
	var er ErrorResponse
	if err := json.Unmarshal(body, &er); err != nil {
		t.Fatalf("expected valid JSON error body, got %q: %v", string(body), err)
	}
	return er
}

func TestNewConfigValidation(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil Resolver, got %v", err)
	}

	dummyResolver := RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
		return BenchRoute{}, ErrForbidden
	})

	badConfigs := []Config{
		{Resolver: dummyResolver, BasePath: "api/v1/me"},
		{Resolver: dummyResolver, BasePath: "/api/../me"},
		{Resolver: dummyResolver, StateUpstreamPrefix: "/"},
		{Resolver: dummyResolver, SwarmUpstreamPrefix: "/api//swarms"},
	}
	for i, cfg := range badConfigs {
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("case %d: expected ErrInvalidConfig, got %v", i, err)
		}
	}
}

func TestUnauthenticatedCallerRejected(t *testing.T) {
	t.Parallel()

	resolverCalled := false
	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			resolverCalled = true
			return BenchRoute{}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/me/state/prds", nil)
	req.Header.Set("X-Anvil-Caller-Principal", alicePrincipal)
	req.Header.Set("Authorization", "Bearer fake-token")

	rec := httptest.NewRecorder()
	bridge.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d (%s)", rec.Code, rec.Body.String())
	}
	if resolverCalled {
		t.Fatal("resolver must not be called for unauthenticated request")
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", got)
	}
	er := decodeErrorResponse(t, rec.Body.Bytes())
	if er.Error != "unauthenticated" {
		t.Fatalf("expected error=unauthenticated, got %+v", er)
	}
}

func TestAuthorizedStateAndSwarmProxy(t *testing.T) {
	t.Parallel()

	var stateHits atomic.Int32
	stateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stateHits.Add(1)
		if r.Header.Get(HeaderCallerPrincipal) != alicePrincipal {
			t.Errorf("unexpected caller principal header: %q", r.Header.Get(HeaderCallerPrincipal))
		}
		if r.Header.Get(HeaderCallerSandboxID) != "alice-bench" {
			t.Errorf("unexpected sandbox header: %q", r.Header.Get(HeaderCallerSandboxID))
		}
		switch r.URL.Path {
		case "/api/v2/prds":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"prds":[{"id":"PRD-bench-state-and-swarm","revision":1}]}`)
		case "/api/v2/tasks":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"prd":%q,"tasks":[{"id":"T406","status":"in_progress"}]}`, r.URL.Query().Get("prd"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer stateSrv.Close()

	var memberActions []string
	var memberMu sync.Mutex
	swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/swarms":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"swarms":[{"id":"sw-1","status":"active"}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/swarms/sw-1/members":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			memberMu.Lock()
			memberActions = append(memberActions, fmt.Sprint(body["action"]))
			memberMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"ok":true,"action":%q}`, body["action"])
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/swarms/sw-1/members/impl-1/pause":
			memberMu.Lock()
			memberActions = append(memberActions, "subpath-pause")
			memberMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"paused":true}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/swarms/sw-1/replay":
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set("Content-Disposition", `attachment; filename="board.jsonl"`)
			_, _ = io.WriteString(w, "{\"seq\":1,\"from\":\"alice\",\"body\":\"start\"}\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer swarmSrv.Close()

	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(_ context.Context, caller Caller, benchID string) (BenchRoute, error) {
			if caller.Principal != alicePrincipal {
				return BenchRoute{}, ErrForbidden
			}
			if benchID != "" && benchID != "alice-bench" {
				return BenchRoute{}, ErrForbidden
			}
			return BenchRoute{
				SandboxID:      "alice-bench",
				OwnerPrincipal: alicePrincipal,
				StateUpstream:  stateSrv.URL,
				SwarmUpstream:  swarmSrv.URL,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	// 1. State PRDs
	req := newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds", nil, aliceCaller())
	// Inject untrusted host/port/url headers and query params to prove routing ignores them.
	req.Host = "evil.example.test"
	req.Header.Set("X-Forwarded-Host", "evil.example.test")
	req.Header.Set("X-Upstream-URL", "http://169.254.169.254:80")
	rec := httptest.NewRecorder()
	bridge.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /state/prds: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "PRD-bench-state-and-swarm") {
		t.Fatalf("unexpected PRDs body: %s", rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}

	// 2. State Tasks with query parameter + authorized bench_id stripped before upstream
	req = newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/tasks?prd=PRD-1&bench_id=alice-bench", nil, aliceCaller())
	rec = httptest.NewRecorder()
	bridge.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"prd":"PRD-1"`) {
		t.Fatalf("GET /state/tasks failed: %d %s", rec.Code, rec.Body.String())
	}
	if stateHits.Load() != 2 {
		t.Fatalf("expected 2 state upstream hits, got %d", stateHits.Load())
	}

	// 3. List swarms
	req = newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms", nil, aliceCaller())
	rec = httptest.NewRecorder()
	bridge.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sw-1"`) {
		t.Fatalf("GET /swarms failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Member controls: hire, pause, resume, archive, restore, model, budget
	controls := []string{
		`{"action":"hire","name":"impl-1","roleId":"implementer","workspaceMode":"branch","request_id":"req-hire-1"}`,
		`{"action":"pause","name":"impl-1"}`,
		`{"action":"resume","name":"impl-1","force":true}`,
		`{"action":"archive","name":"impl-1"}`,
		`{"action":"restore","name":"impl-1"}`,
		`{"action":"set_model","name":"impl-1","model":"anvil/llm.primary"}`,
		`{"action":"set_model","name":"impl-1","model":null}`,
		`{"action":"update_budget","name":"impl-1","budget":{"allowedProviders":["anvil"],"maxTokens":200000,"onLimit":"pause"}}`,
	}
	for _, payload := range controls {
		req = newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/members", strings.NewReader(payload), aliceCaller())
		req.Header.Set("Content-Type", "application/json")
		rec = httptest.NewRecorder()
		bridge.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /members payload=%s failed: %d %s", payload, rec.Code, rec.Body.String())
		}
	}

	// Subpath member action without body
	req = newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/members/impl-1/pause", nil, aliceCaller())
	rec = httptest.NewRecorder()
	bridge.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /members/impl-1/pause failed: %d %s", rec.Code, rec.Body.String())
	}

	memberMu.Lock()
	gotActions := len(memberActions)
	memberMu.Unlock()
	if gotActions != len(controls)+1 {
		t.Fatalf("expected %d member actions forwarded, got %d", len(controls)+1, gotActions)
	}

	// 5. Replay export
	req = newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/sw-1/replay", nil, aliceCaller())
	rec = httptest.NewRecorder()
	bridge.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /replay failed: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "board.jsonl") {
		t.Fatalf("expected Content-Disposition preserved on replay, got %q", rec.Header().Get("Content-Disposition"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on replay, got %q", rec.Header().Get("Cache-Control"))
	}
}

func TestIdempotentBoardPostForwardingAndValidation(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	seq := 0
	postsByReqID := make(map[string]map[string]any)

	swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/swarms/sw-1/board/posts" {
			http.NotFound(w, r)
			return
		}
		var req CreateBoardPostRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Header.Get("Idempotency-Key") != req.RequestID {
			t.Errorf("expected Idempotency-Key=%q, got %q", req.RequestID, r.Header.Get("Idempotency-Key"))
		}

		mu.Lock()
		defer mu.Unlock()
		if existing, ok := postsByReqID[req.RequestID]; ok {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(existing)
			return
		}
		seq++
		kind := req.Kind
		if kind == "" {
			kind = "message"
		}
		post := map[string]any{
			"seq":       seq,
			"at":        1735200000000,
			"from":      r.Header.Get(HeaderCallerUsername),
			"kind":      kind,
			"body":      req.Body,
			"mentions":  []string{"verifier"},
			"requestId": req.RequestID,
		}
		postsByReqID[req.RequestID] = post
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(post)
	}))
	defer swarmSrv.Close()

	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{
				SandboxID:      "alice-bench",
				OwnerPrincipal: alicePrincipal,
				SwarmUpstream:  swarmSrv.URL,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	payload := `{"body":"@verifier check T406","kind":"review","request_id":"req-idemp-42"}`

	// First post creates seq=1
	req1 := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/board/posts", strings.NewReader(payload), aliceCaller())
	req1.Header.Set("Content-Type", "application/json")
	rec1 := httptest.NewRecorder()
	bridge.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("first POST expected 201, got %d (%s)", rec1.Code, rec1.Body.String())
	}

	// Duplicate request_id replays seq=1 without incrementing
	req2 := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/board/posts", strings.NewReader(payload), aliceCaller())
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	bridge.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("duplicate POST expected 200, got %d (%s)", rec2.Code, rec2.Body.String())
	}

	var p1, p2 map[string]any
	if err := json.Unmarshal(rec1.Body.Bytes(), &p1); err != nil {
		t.Fatalf("unmarshal p1: %v", err)
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &p2); err != nil {
		t.Fatalf("unmarshal p2: %v", err)
	}
	if p1["seq"] != float64(1) || p2["seq"] != float64(1) {
		t.Fatalf("expected idempotent seq=1, got p1=%v p2=%v", p1["seq"], p2["seq"])
	}

	// Validation error cases
	invalidCases := []struct {
		name        string
		contentType string
		body        string
		wantStatus  int
	}{
		{"missing_request_id", "application/json", `{"body":"hello"}`, http.StatusBadRequest},
		{"null_request_id", "application/json", `{"body":"hello","request_id":null}`, http.StatusBadRequest},
		{"empty_body", "application/json", `{"body":"","request_id":"req-1"}`, http.StatusBadRequest},
		{"null_body", "application/json", `{"body":null,"request_id":"req-1"}`, http.StatusBadRequest},
		{"empty_explicit_kind", "application/json", `{"body":"hi","kind":"","request_id":"req-1"}`, http.StatusBadRequest},
		{"null_explicit_kind", "application/json", `{"body":"hi","kind":null,"request_id":"req-1"}`, http.StatusBadRequest},
		{"invalid_kind", "application/json", `{"body":"hi","kind":"dm","request_id":"req-1"}`, http.StatusBadRequest},
		{"wrong_case_body", "application/json", `{"Body":"hi","request_id":"req-1"}`, http.StatusBadRequest},
		{"wrong_case_kind", "application/json", `{"body":"hi","Kind":"review","request_id":"req-1"}`, http.StatusBadRequest},
		{"duplicate_body_key", "application/json", `{"body":"hi","body":"evil","request_id":"req-1"}`, http.StatusBadRequest},
		{"duplicate_request_id_key", "application/json", `{"body":"hi","request_id":"req-1","request_id":"req-2"}`, http.StatusBadRequest},
		{"unknown_field", "application/json", `{"body":"hi","request_id":"req-1","extra":true}`, http.StatusBadRequest},
		{"trailing_json", "application/json", `{"body":"hi","request_id":"req-1"}{"extra":1}`, http.StatusBadRequest},
		{"control_char_request_id", "application/json", "{\"body\":\"hi\",\"request_id\":\"req\\n1\"}", http.StatusBadRequest},
		{"wrong_media_type", "text/plain", `{"body":"hi","request_id":"req-1"}`, http.StatusUnsupportedMediaType},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			req := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/board/posts", strings.NewReader(tc.body), aliceCaller())
			req.Header.Set("Content-Type", tc.contentType)
			rec := httptest.NewRecorder()
			bridge.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("case %s: expected %d, got %d (%s)", tc.name, tc.wantStatus, rec.Code, rec.Body.String())
			}
		})
	}

	// Absent kind remains valid and omits kind on canonical forwarding.
	reqAbsentKind := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/board/posts", strings.NewReader(`{"body":"absent kind ok","request_id":"req-absent-kind"}`), aliceCaller())
	reqAbsentKind.Header.Set("Content-Type", "application/json")
	recAbsentKind := httptest.NewRecorder()
	bridge.ServeHTTP(recAbsentKind, reqAbsentKind)
	if recAbsentKind.Code != http.StatusCreated {
		t.Fatalf("absent kind POST expected 201, got %d (%s)", recAbsentKind.Code, recAbsentKind.Body.String())
	}
}

func TestSSEStreamingResumptionAndCleanCancelZeroLeak(t *testing.T) {
	// Not parallel so runtime.NumGoroutine() leak assertions are deterministic.

	upstreamCancelled := make(chan struct{}, 2)
	var gotLastEventID atomic.Value
	var gotSince atomic.Value

	swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/swarms/sw-1/board/events" {
			http.NotFound(w, r)
			return
		}
		gotLastEventID.Store(r.Header.Get("Last-Event-ID"))
		gotSince.Store(r.URL.Query().Get("since"))

		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		_, _ = io.WriteString(w, ": heartbeat\n")
		flusher.Flush()

		_, _ = io.WriteString(w, "id: 42\nevent: board.post\ndata: {\"seq\":42,\"body\":\"resumed\"}\n\n")
		flusher.Flush()

		// Stay open until client disconnects.
		<-r.Context().Done()
		select {
		case upstreamCancelled <- struct{}{}:
		default:
		}
	}))
	defer swarmSrv.Close()

	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{
				SandboxID:      "alice-bench",
				OwnerPrincipal: alicePrincipal,
				SwarmUpstream:  swarmSrv.URL,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	// Serve bridge over real httptest.Server to verify real HTTP chunked SSE flushing & cancel.
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bridge.ServeHTTP(w, r.WithContext(WithCaller(r.Context(), aliceCaller())))
	}))
	defer apiSrv.Close()

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	streamCtx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, apiSrv.URL+"/api/v1/me/swarms/sw-1/board/events?since=41", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Last-Event-ID", "41")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SSE connect: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 SSE, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("expected Content-Type: text/event-stream, got %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache, no-store" {
		t.Fatalf("expected Cache-Control: no-cache, no-store, got %q", cc)
	}
	if xab := resp.Header.Get("X-Accel-Buffering"); xab != "no" {
		t.Fatalf("expected X-Accel-Buffering: no, got %q", xab)
	}

	reader := bufio.NewReader(resp.Body)
	var lines []string
	for len(lines) < 5 {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatalf("reading SSE line %d: %v", len(lines), readErr)
		}
		lines = append(lines, line)
	}

	joined := strings.Join(lines, "")
	if !strings.Contains(joined, ": heartbeat\n") || !strings.Contains(joined, "id: 42\n") || !strings.Contains(joined, `"seq":42`) {
		t.Fatalf("unexpected SSE stream payload: %q", joined)
	}
	if gotLastEventID.Load() != "41" || gotSince.Load() != "41" {
		t.Fatalf("expected Last-Event-ID=41 and since=41 forwarded, got id=%v since=%v", gotLastEventID.Load(), gotSince.Load())
	}

	// Cancel client context and close body; verify upstream stops and activeStreams drops to 0.
	cancel()
	_ = resp.Body.Close()

	select {
	case <-upstreamCancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for upstream SSE handler cancellation")
	}

	deadline := time.Now().Add(3 * time.Second)
	for bridge.ActiveStreams() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := bridge.ActiveStreams(); got != 0 {
		t.Fatalf("expected 0 active SSE streams after cancel, got %d", got)
	}

	// Allow HTTP server goroutines to settle and verify no sustained goroutine leak.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+8 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, after)
	}
}

func TestCrossTenantBenchForbiddenZeroLeak(t *testing.T) {
	t.Parallel()

	bobStateHit := atomic.Bool{}
	bobSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		bobStateHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer bobSrv.Close()

	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(_ context.Context, caller Caller, benchID string) (BenchRoute, error) {
			switch benchID {
			case "", "alice-bench":
				if caller.Principal == alicePrincipal {
					return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, StateUpstream: bobSrv.URL}, nil
				}
				return BenchRoute{}, ErrForbidden
			case "bob-bench":
				if caller.Principal == bobPrincipal {
					return BenchRoute{SandboxID: "bob-bench", OwnerPrincipal: bobPrincipal, StateUpstream: bobSrv.URL}, nil
				}
				return BenchRoute{}, ErrForbidden
			default:
				return BenchRoute{}, ErrNotFound
			}
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	// Alice probes Bob's real bench AND a nonexistent bench; both MUST return identical 403 bodies.
	recBob := httptest.NewRecorder()
	bridge.ServeHTTP(recBob, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds?bench_id=bob-bench", nil, aliceCaller()))

	recMissing := httptest.NewRecorder()
	bridge.ServeHTTP(recMissing, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds?bench_id=ghost-bench", nil, aliceCaller()))

	if recBob.Code != http.StatusForbidden || recMissing.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for both cross-tenant and missing bench, got %d and %d", recBob.Code, recMissing.Code)
	}
	if recBob.Body.String() != recMissing.Body.String() {
		t.Fatalf("cross-tenant response leaked existence difference: bob=%q ghost=%q", recBob.Body.String(), recMissing.Body.String())
	}
	lower := strings.ToLower(recBob.Body.String())
	for _, forbiddenLeak := range []string{"bob", "127.0.0.1", "ghost", bobSrv.URL} {
		if strings.Contains(lower, strings.ToLower(forbiddenLeak)) {
			t.Fatalf("403 body leaked sensitive detail %q: %s", forbiddenLeak, recBob.Body.String())
		}
	}
	if bobStateHit.Load() {
		t.Fatal("unauthorized cross-tenant request reached upstream")
	}

	// Defense in depth: resolver returns a mismatched SandboxID for requested benchID -> 403 fail closed.
	buggyBridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{SandboxID: "bob-bench", OwnerPrincipal: bobPrincipal, StateUpstream: bobSrv.URL}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New buggyBridge: %v", err)
	}
	defer func() { _ = buggyBridge.Close() }()

	recMismatch := httptest.NewRecorder()
	buggyBridge.ServeHTTP(recMismatch, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds?bench_id=alice-bench", nil, aliceCaller()))
	if recMismatch.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched sandbox_id, got %d (%s)", recMismatch.Code, recMismatch.Body.String())
	}
	if bobStateHit.Load() {
		t.Fatal("mismatched sandbox_id request reached upstream")
	}
}

func TestStoppedBackend503DoesNotCrashSiblingSSE(t *testing.T) {
	t.Parallel()

	// Find an unused loopback port by opening and immediately closing a listener.
	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	deadURL := "http://" + closedLn.Addr().String()
	_ = closedLn.Close()

	// Sibling (Alice) live SSE stream controlled via channel so we verify it keeps streaming
	// both before and after Bob hits stopped/unreachable backends.
	sendSecondEvent := make(chan struct{})
	aliceSwarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "id: 1\nevent: board.post\ndata: {\"seq\":1,\"body\":\"alive-before\"}\n\n")
		flusher.Flush()

		select {
		case <-sendSecondEvent:
			_, _ = io.WriteString(w, "id: 2\nevent: board.post\ndata: {\"seq\":2,\"body\":\"alive-after\"}\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
		<-r.Context().Done()
	}))
	defer aliceSwarmSrv.Close()

	bridge, err := New(Config{
		DialTimeout:              500 * time.Millisecond,
		SSEResponseHeaderTimeout: 500 * time.Millisecond,
		Resolver: RouteResolverFunc(func(_ context.Context, caller Caller, benchID string) (BenchRoute, error) {
			if caller.Principal == alicePrincipal {
				return BenchRoute{
					SandboxID:      "alice-bench",
					OwnerPrincipal: alicePrincipal,
					SwarmUpstream:  aliceSwarmSrv.URL,
				}, nil
			}
			if benchID == "bob-stopped" {
				return BenchRoute{}, ErrBenchStopped
			}
			return BenchRoute{
				SandboxID:      "bob-bench",
				OwnerPrincipal: bobPrincipal,
				StateUpstream:  deadURL,
				SwarmUpstream:  deadURL,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller := aliceCaller()
		if r.Header.Get("X-Test-User") == "bob" {
			caller = bobCaller()
		}
		bridge.ServeHTTP(w, r.WithContext(WithCaller(r.Context(), caller)))
	}))
	defer apiSrv.Close()

	// 1. Open Alice's live SSE stream and read event #1.
	aliceCtx, aliceCancel := context.WithCancel(context.Background())
	defer aliceCancel()

	aliceReq, _ := http.NewRequestWithContext(aliceCtx, http.MethodGet, apiSrv.URL+"/api/v1/me/swarms/sw-1/board/events", nil)
	aliceResp, err := http.DefaultClient.Do(aliceReq)
	if err != nil {
		t.Fatalf("Alice SSE connect: %v", err)
	}
	defer func() { _ = aliceResp.Body.Close() }()

	aliceReader := bufio.NewReader(aliceResp.Body)
	readEvent := func() string {
		var buf strings.Builder
		for {
			line, readErr := aliceReader.ReadString('\n')
			if readErr != nil {
				t.Fatalf("Alice SSE read failed: %v (partial=%q)", readErr, buf.String())
			}
			buf.WriteString(line)
			if line == "\n" {
				return buf.String()
			}
		}
	}

	ev1 := readEvent()
	if !strings.Contains(ev1, "alive-before") {
		t.Fatalf("expected first event alive-before, got %q", ev1)
	}

	// 2. Bob hits unreachable anvil-rs web (HTTP), unreachable swarm SSE, and ErrBenchStopped -> all structured 503.
	bobChecks := []struct {
		path        string
		wantService string
	}{
		{"/api/v1/me/state/prds", "state"},
		{"/api/v1/me/swarms/sw-bob/board/events", "swarm"},
		{"/api/v1/me/state/tasks?bench_id=bob-stopped", "state"},
	}
	for _, chk := range bobChecks {
		req, _ := http.NewRequest(http.MethodGet, apiSrv.URL+chk.path, nil)
		req.Header.Set("X-Test-User", "bob")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Bob request %s failed: %v", chk.path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("Bob %s: expected 503, got %d (%s)", chk.path, resp.StatusCode, string(body))
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("Bob %s: expected JSON 503 before SSE headers, got Content-Type=%q", chk.path, ct)
		}
		if resp.Header.Get("Retry-After") == "" {
			t.Fatalf("Bob %s: expected Retry-After header", chk.path)
		}
		er := decodeErrorResponse(t, body)
		if er.Error != "backend_unavailable" || er.Status != "unavailable" || er.Service != chk.wantService || !er.Retryable {
			t.Fatalf("Bob %s: unexpected 503 payload: %+v", chk.path, er)
		}
		if strings.Contains(string(body), "127.0.0.1") {
			t.Fatalf("Bob %s: 503 leaked upstream address: %s", chk.path, string(body))
		}
	}

	// 3. Verify Alice's sibling SSE stream is STILL alive and receives event #2.
	close(sendSecondEvent)
	ev2 := readEvent()
	if !strings.Contains(ev2, "alive-after") {
		t.Fatalf("expected Alice sibling SSE event alive-after, got %q", ev2)
	}
	aliceCancel()
}

func TestSSRFNonLoopbackUpstreamFailClosed(t *testing.T) {
	t.Parallel()

	localHostName := "local" + "host"
	unsafeUpstreams := []struct {
		name string
		url  string
	}{
		{"cloud_metadata", "http://169.254.169.254:80"},
		{"tailnet_ip", "http://100.64.0.10:18472"},
		{"rfc1918", "http://10.0.0.1:18472"},
		{"dns_hostname", "http://evil.example.test:18472"},
		{"localhost_name", "http://" + localHostName + ":18472"},
		{"other_loopback_v4", "http://127.0.0.2:18472"},
		{"ipv6_loopback", "http://[::1]:18472"},
		{"https_scheme", "https://127.0.0.1:18472"},
		{"file_scheme", "file:///etc/passwd"},
		{"userinfo", "http://user:pass@127.0.0.1:18472"},
		{"empty_userinfo", "http://@127.0.0.1:18472"},
		{"path_traversal", "http://127.0.0.1:18472/api/../admin"},
		{"non_empty_path", "http://127.0.0.1:18472/extra"},
		{"query_string", "http://127.0.0.1:18472?foo=bar"},
		{"fragment", "http://127.0.0.1:18472#frag"},
		{"missing_port", "http://127.0.0.1"},
		{"zero_port", "http://127.0.0.1:0"},
		{"leading_zero_port", "http://127.0.0.1:018472"},
		{"out_of_range_port", "http://127.0.0.1:70000"},
		{"whitespace", " http://127.0.0.1:18472 "},
	}

	for _, tc := range unsafeUpstreams {
		t.Run(tc.name, func(t *testing.T) {
			var transportCalled atomic.Bool
			rt := roundTripperFunc(func(*http.Request) (*http.Response, error) {
				transportCalled.Store(true)
				return nil, errors.New("must never dial unsafe upstream")
			})

			bridge, err := New(Config{
				HTTPTransport: rt,
				SSETransport:  rt,
				Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
					return BenchRoute{
						SandboxID:      "alice-bench",
						OwnerPrincipal: alicePrincipal,
						StateUpstream:  tc.url,
						SwarmUpstream:  tc.url,
					}, nil
				}),
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer func() { _ = bridge.Close() }()

			// Test both normal state endpoint and SSE swarm endpoint.
			for _, path := range []string{"/api/v1/me/state/prds", "/api/v1/me/swarms/sw-1/board/events"} {
				rec := httptest.NewRecorder()
				bridge.ServeHTTP(rec, newAuthedRequest(t, http.MethodGet, path, nil, aliceCaller()))
				if rec.Code != http.StatusBadGateway {
					t.Fatalf("%s (%s): expected 502 fail-closed, got %d (%s)", tc.name, path, rec.Code, rec.Body.String())
				}
				if transportCalled.Load() {
					t.Fatalf("%s (%s): transport was invoked for unsafe URL %q", tc.name, path, tc.url)
				}
				if strings.Contains(rec.Body.String(), tc.url) {
					t.Fatalf("%s (%s): error leaked rejected upstream URL: %s", tc.name, path, rec.Body.String())
				}
			}
		})
	}

	// Verify upstream 302 redirect to metadata IP is never followed and fails closed with 502.
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirectSrv.Close()

	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{
				SandboxID:      "alice-bench",
				OwnerPrincipal: alicePrincipal,
				StateUpstream:  redirectSrv.URL,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	rec := httptest.NewRecorder()
	bridge.ServeHTTP(rec, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds", nil, aliceCaller()))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream redirect, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "" {
		t.Fatalf("Location header must not leak on blocked redirect: %q", rec.Header().Get("Location"))
	}
}

func TestHeaderSpoofingAndHopByHopStripping(t *testing.T) {
	t.Parallel()

	var capturedHeaders http.Header
	stateSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "__Host-roam-target=poisoned; Path=/")
		w.Header().Set("X-Anvil-Spoofed", "bad")
		w.Header().Set("Server", "internal-secret-server")
		w.Header().Set("Connection", "X-Upstream-Hop")
		w.Header().Set("X-Upstream-Hop", "must-strip")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer stateSrv.Close()

	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{
				SandboxID:      "alice-bench",
				OwnerPrincipal: alicePrincipal,
				StateUpstream:  stateSrv.URL,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	req := newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds", nil, aliceCaller())
	req.Header.Set("Authorization", "Bearer top-secret")
	req.Header.Set("Cookie", "__Host-roam-target=secret-cookie")
	req.Header.Set("X-Anvil-Connect-Identity", "acai1.forged")
	req.Header.Set("X-Anvil-Roam-Identity", "ari1.forged")
	req.Header.Set("X-Anvil-Caller-Principal", bobPrincipal)
	req.Header.Set("X-Anvil-Sandbox-ID", "bob-bench")
	req.Header.Set("X-Forwarded-Host", "evil.example.test")
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	req.Header.Set("Proxy-Authorization", "Basic secret")
	req.Header.Set("Keep-Alive", "timeout=5")
	req.Header.Set("Connection", "keep-alive, X-Custom-Hop, Accept-Language")
	req.Header.Set("X-Custom-Hop", "must-not-forward")
	req.Header.Set("Accept-Language", "en-US") // Nominated in Connection -> must also be stripped
	req.Header.Set("Accept", "application/json")

	rec := httptest.NewRecorder()
	bridge.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Verify none of the forbidden / spoofed / hop-by-hop headers reached upstream.
	forbiddenRequestHeaders := []string{
		"Authorization",
		"Cookie",
		"X-Anvil-Connect-Identity",
		"X-Anvil-Roam-Identity",
		"X-Forwarded-Host",
		"X-Forwarded-For",
		"Proxy-Authorization",
		"Keep-Alive",
		"X-Custom-Hop",
		"Accept-Language",
	}
	for _, h := range forbiddenRequestHeaders {
		if got := capturedHeaders.Get(h); got != "" {
			t.Errorf("upstream received forbidden request header %s=%q", h, got)
		}
	}
	// Verified caller headers MUST reflect verified Caller (Alice), NOT spoofed Bob headers.
	if got := capturedHeaders.Get(HeaderCallerPrincipal); got != alicePrincipal {
		t.Errorf("expected %s=%q, got %q", HeaderCallerPrincipal, alicePrincipal, got)
	}
	if got := capturedHeaders.Get(HeaderCallerSandboxID); got != "alice-bench" {
		t.Errorf("expected %s=alice-bench, got %q", HeaderCallerSandboxID, got)
	}
	if got := capturedHeaders.Get("Accept"); got != "application/json" {
		t.Errorf("expected allowed Accept header forwarded, got %q", got)
	}

	// Verify dangerous upstream response headers were stripped.
	for _, h := range []string{"Set-Cookie", "X-Anvil-Spoofed", "Server", "X-Upstream-Hop"} {
		if got := rec.Header().Get(h); got != "" {
			t.Errorf("client received forbidden response header %s=%q", h, got)
		}
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("expected Cache-Control: no-store, got %q", got)
	}
}

func TestOversizedBodyRejection(t *testing.T) {
	t.Parallel()

	upstreamHit := atomic.Bool{}
	swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer swarmSrv.Close()

	bridge, err := New(Config{
		MaxBodyBytes: 256,
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{
				SandboxID:      "alice-bench",
				OwnerPrincipal: alicePrincipal,
				SwarmUpstream:  swarmSrv.URL,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	bigBody := fmt.Sprintf(`{"body":"%s","request_id":"req-big"}`, strings.Repeat("a", 400))

	// Case 1: Known Content-Length > MaxBodyBytes
	req1 := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/board/posts", strings.NewReader(bigBody), aliceCaller())
	req1.Header.Set("Content-Type", "application/json")
	rec1 := httptest.NewRecorder()
	bridge.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("known Content-Length oversized body: expected 413, got %d (%s)", rec1.Code, rec1.Body.String())
	}

	// Case 2: Streaming/unknown Content-Length (-1) enforced by http.MaxBytesReader
	req2 := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/board/posts", io.NopCloser(strings.NewReader(bigBody)), aliceCaller())
	req2.ContentLength = -1
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	bridge.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversized body: expected 413, got %d (%s)", rec2.Code, rec2.Body.String())
	}
	er := decodeErrorResponse(t, rec2.Body.Bytes())
	if er.Error != "request_too_large" {
		t.Fatalf("expected error=request_too_large, got %+v", er)
	}
	if upstreamHit.Load() {
		t.Fatal("oversized request must never reach upstream")
	}
}

func TestPathTraversalRejection(t *testing.T) {
	t.Parallel()

	resolverCalled := atomic.Bool{}
	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			resolverCalled.Store(true)
			return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	traversalTargets := []string{
		"/api/v1/me/state/../../admin/users",
		"/api/v1/me/state/%2e%2e/admin",
		"/api/v1/me/state/prds%2f..%2fsecrets",
		"/api/v1/me/state/prds%5c..%5csecrets",
		"/api/v1/me/state//prds",
		"/api/v1/me/swarms/../state/prds",
		"/api/v1/me/swarms/%2e%2e/board/events",
		"/api/v1/me/swarms/sw-1/board/..%2fevents",
		"/api/v1/me/state/prds?bench_id=../bob",
		"/api/v1/me/state/prds?bench_id=alice-bench&sandbox_id=bob-bench",
		"/api/v1/me/swarms/sw-1/board/events?since=-1",
		"/api/v1/me/swarms/sw-1/board/events?since=abc",
	}

	for _, target := range traversalTargets {
		t.Run(target, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/me/state/prds", nil)
			req.RequestURI = target
			if u, parseErr := parseRawTargetForTest(target); parseErr == nil {
				req.URL = u
			}
			req = req.WithContext(WithCaller(req.Context(), aliceCaller()))

			rec := httptest.NewRecorder()
			bridge.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("target %q: expected 400, got %d (%s)", target, rec.Code, rec.Body.String())
			}
		})
	}
	if resolverCalled.Load() {
		t.Fatal("path traversal or malformed query must be rejected before calling RouteResolver")
	}
}

func TestSSEEdgeCasesBoundedBufferAndMidStreamDrop(t *testing.T) {
	t.Parallel()

	t.Run("oversized_line_closes_cleanly", func(t *testing.T) {
		swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "id: 1\ndata: ok\n\n")
			flusher.Flush()
			// Emit a line exceeding MaxSSELineBytes (128 bytes).
			_, _ = io.WriteString(w, "data: "+strings.Repeat("x", 512)+"\n\n")
			flusher.Flush()
		}))
		defer swarmSrv.Close()

		bridge, err := New(Config{
			MaxSSELineBytes:  128,
			MaxSSEEventBytes: 256,
			Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
				return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, SwarmUpstream: swarmSrv.URL}, nil
			}),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = bridge.Close() }()

		rec := httptest.NewRecorder()
		bridge.ServeHTTP(rec, newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/sw-1/board/events", nil, aliceCaller()))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 before oversized frame, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "data: ok\n\n") {
			t.Fatalf("expected valid first event delivered, got %q", rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), strings.Repeat("x", 512)) {
			t.Fatalf("oversized SSE line must not be relayed: %q", rec.Body.String())
		}
		if bridge.ActiveStreams() != 0 {
			t.Fatalf("expected 0 active streams after bounded close, got %d", bridge.ActiveStreams())
		}
	})

	t.Run("upstream_drops_mid_stream_cleanly", func(t *testing.T) {
		swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "id: 1\ndata: complete\n\n")
			flusher.Flush()
			// Emit partial unterminated event then return (EOF).
			_, _ = io.WriteString(w, "id: 2\ndata: truncated")
			flusher.Flush()
		}))
		defer swarmSrv.Close()

		bridge, err := New(Config{
			Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
				return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, SwarmUpstream: swarmSrv.URL}, nil
			}),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = bridge.Close() }()

		rec := httptest.NewRecorder()
		bridge.ServeHTTP(rec, newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/sw-1/board/events", nil, aliceCaller()))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "data: complete\n\n") {
			t.Fatalf("expected complete event delivered, got %q", rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "truncated") {
			t.Fatalf("unterminated partial event at EOF should be discarded, got %q", rec.Body.String())
		}
	})

	t.Run("upstream_non_sse_content_type_fails_before_headers", func(t *testing.T) {
		swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "<html>oops</html>")
		}))
		defer swarmSrv.Close()

		bridge, err := New(Config{
			Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
				return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, SwarmUpstream: swarmSrv.URL}, nil
			}),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = bridge.Close() }()

		rec := httptest.NewRecorder()
		bridge.ServeHTTP(rec, newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/sw-1/board/events", nil, aliceCaller()))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 for non-SSE content type, got %d (%s)", rec.Code, rec.Body.String())
		}
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("expected JSON error before SSE headers, got %q", rec.Header().Get("Content-Type"))
		}
	})

	t.Run("oversized_multiline_event_closes_cleanly", func(t *testing.T) {
		swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "id: 1\ndata: first\n\n")
			flusher.Flush()
			// Many short lines without blank-line terminator exceeding MaxSSEEventBytes (160).
			for i := 0; i < 10; i++ {
				_, _ = io.WriteString(w, "data: 012345678901234567890123456789\n")
			}
			_, _ = io.WriteString(w, "\n")
			flusher.Flush()
		}))
		defer swarmSrv.Close()

		bridge, err := New(Config{
			MaxSSELineBytes:  128,
			MaxSSEEventBytes: 160,
			Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
				return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, SwarmUpstream: swarmSrv.URL}, nil
			}),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = bridge.Close() }()

		rec := httptest.NewRecorder()
		bridge.ServeHTTP(rec, newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/sw-1/board/events", nil, aliceCaller()))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "data: first\n\n") {
			t.Fatalf("expected valid first event, got %q", rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "0123456789") {
			t.Fatalf("oversized multi-line event must not be relayed: %q", rec.Body.String())
		}
	})

	t.Run("invalid_last_event_id_rejected", func(t *testing.T) {
		bridge, err := New(Config{
			Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
				return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, SwarmUpstream: "http://127.0.0.1:18473"}, nil
			}),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = bridge.Close() }()

		req1 := newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/sw-1/board/events", nil, aliceCaller())
		req1.Header.Set("Last-Event-ID", "bad\r\nid")
		rec1 := httptest.NewRecorder()
		bridge.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on control char Last-Event-ID, got %d", rec1.Code)
		}

		req2 := newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/sw-1/board/events", nil, aliceCaller())
		req2.Header.Add("Last-Event-ID", "1")
		req2.Header.Add("Last-Event-ID", "2")
		rec2 := httptest.NewRecorder()
		bridge.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on duplicate Last-Event-ID, got %d", rec2.Code)
		}
	})

	t.Run("interleaved_heartbeats_mid_event_flush_immediately", func(t *testing.T) {
		releaseEvent := make(chan struct{})
		swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)

			// Start an event, then send > MaxSSEEventBytes worth of heartbeats mid-event.
			_, _ = io.WriteString(w, "id: 7\n")
			flusher.Flush()
			for i := 0; i < 12; i++ {
				_, _ = io.WriteString(w, ": heartbeat-1234567890\n")
				flusher.Flush()
			}
			select {
			case <-releaseEvent:
				_, _ = io.WriteString(w, "data: {\"seq\":7}\n\n")
				flusher.Flush()
			case <-r.Context().Done():
			}
		}))
		defer swarmSrv.Close()

		bridge, err := New(Config{
			MaxSSELineBytes:  128,
			MaxSSEEventBytes: 128,
			Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
				return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, SwarmUpstream: swarmSrv.URL}, nil
			}),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = bridge.Close() }()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bridge.ServeHTTP(w, r.WithContext(WithCaller(r.Context(), aliceCaller())))
		}))
		defer apiSrv.Close()

		resp, err := http.Get(apiSrv.URL + "/api/v1/me/swarms/sw-1/board/events")
		if err != nil {
			t.Fatalf("SSE connect: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		reader := bufio.NewReader(resp.Body)
		// All 12 mid-event heartbeats MUST flush BEFORE we release the rest of the event.
		for i := 0; i < 12; i++ {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				t.Fatalf("reading mid-event heartbeat %d: %v", i, readErr)
			}
			if line != ": heartbeat-1234567890\n" {
				t.Fatalf("expected heartbeat line %d, got %q", i, line)
			}
		}

		// Now release the completion of the buffered event and verify it arrives intact.
		close(releaseEvent)
		var ev strings.Builder
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				t.Fatalf("reading completed event: %v (partial=%q)", readErr, ev.String())
			}
			ev.WriteString(line)
			if line == "\n" {
				break
			}
		}
		if ev.String() != "id: 7\ndata: {\"seq\":7}\n\n" {
			t.Fatalf("expected intact event after mid-event heartbeats, got %q", ev.String())
		}
	})

	t.Run("upstream_503_on_sse_connect_returns_structured_503", func(t *testing.T) {
		swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer swarmSrv.Close()

		bridge, err := New(Config{
			Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
				return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, SwarmUpstream: swarmSrv.URL}, nil
			}),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = bridge.Close() }()

		rec := httptest.NewRecorder()
		bridge.ServeHTTP(rec, newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/sw-1/board/events", nil, aliceCaller()))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d (%s)", rec.Code, rec.Body.String())
		}
		er := decodeErrorResponse(t, rec.Body.Bytes())
		if er.Error != "backend_unavailable" || er.Service != "swarm" || !er.Retryable {
			t.Fatalf("unexpected structured 503: %+v", er)
		}
	})
}

func TestMethodEnforcementAndNotFound(t *testing.T) {
	t.Parallel()

	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	cases := []struct {
		method     string
		path       string
		wantStatus int
	}{
		{http.MethodPost, "/api/v1/me/swarms/sw-1/board/events", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/api/v1/me/swarms/sw-1/board/posts", http.StatusMethodNotAllowed},
		{http.MethodPost, "/api/v1/me/swarms/sw-1/replay", http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/v1/me/unknown/path", http.StatusNotFound},
		{http.MethodGet, "/api/v1/admin/users", http.StatusNotFound},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		bridge.ServeHTTP(rec, newAuthedRequest(t, tc.method, tc.path, bytes.NewReader(nil), aliceCaller()))
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s %s: expected %d, got %d (%s)", tc.method, tc.path, tc.wantStatus, rec.Code, rec.Body.String())
		}
	}

	// Member control JSON validation failures (strict unknown-field rejection + allowedProviders)
	badMemberBodies := []string{
		``,
		`null`,
		`{"action":"pause","name":"impl-1","extra":true}`,
		`{"action":null,"name":"impl-1"}`,
		`{"action":"pause","name":null}`,
		`{"action":"exec_shell","name":"impl-1"}`,
		`{"action":"hire","name":"../evil"}`,
		`{"action":"update_budget","name":"impl-1","budget":null}`,
		`{"action":"update_budget","name":"impl-1","budget":{"maxTokens":200000,"extra":1}}`,
		`{"action":"update_budget","name":"impl-1","budget":{"maxTokens":-1,"onLimit":"pause"}}`,
		`{"action":"update_budget","name":"impl-1","budget":{"maxTokens":-1,"MaxTokens":100}}`,
		`{"action":"update_budget","name":"impl-1","budget":{"maxTokens":100,"maxTokens":-1}}`,
		`{"action":"update_budget","name":"impl-1","budget":{"MaxTokens":100}}`,
		`{"Action":"pause","name":"impl-1"}`,
		`{"action":"pause","action":"hire","name":"impl-1"}`,
		`{"action":"update_budget","name":"impl-1","budget":{"maxTokens":1.5}}`,
		`{"action":"update_budget","name":"impl-1","budget":{"maxTokens":100,"onLimit":"ignore"}}`,
		`{"action":"update_budget","name":"impl-1","budget":{"allowedProviders":null}}`,
		`{"action":"update_budget","name":"impl-1","budget":{"allowedProviders":[""]}}`,
		`{"action":"update_budget","name":"impl-1","budget":{"allowedProviders":[null]}}`,
		`{"action":"update_budget","name":"impl-1","budget":{"allowedProviders":["bad\nprovider"]}}`,
		`{"action":"update_budget","name":"impl-1","budget":{"allowedProviders":["anvil"],"allowed_providers":["anvil"]}}`,
		`{"action":"hire","name":"impl-1","workspaceMode":"invalid"}`,
	}
	for _, body := range badMemberBodies {
		req := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/members", strings.NewReader(body), aliceCaller())
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		bridge.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /members body=%q: expected 400, got %d (%s)", body, rec.Code, rec.Body.String())
		}
	}
}

func TestMultilingualMaxLengthBoardPostAndSSE(t *testing.T) {
	t.Parallel()

	// 64,000 4-byte UTF-8 runes = 256,000 raw UTF-8 bytes (exceeds old 128 KiB limit).
	maxUTF8Body := strings.Repeat("😀", MaxBoardPostBodyRunes)

	var storedBody atomic.Value
	swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/swarms/sw-1/board/posts":
			var req CreateBoardPostRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			storedBody.Store(req.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"seq":       1,
				"body":      req.Body,
				"requestId": req.RequestID,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/swarms/sw-1/board/events":
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			payload, _ := json.Marshal(map[string]any{"seq": 1, "body": maxUTF8Body})
			_, _ = fmt.Fprintf(w, "id: 1\nevent: board.post\ndata: %s\n\n", payload)
			flusher.Flush()
		default:
			http.NotFound(w, r)
		}
	}))
	defer swarmSrv.Close()

	// Use all default limits (512 KiB body/SSE line, 1 MiB SSE event).
	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, SwarmUpstream: swarmSrv.URL}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	postPayload, err := json.Marshal(CreateBoardPostRequest{
		Body:      maxUTF8Body,
		Kind:      "message",
		RequestID: "req-utf8-64k",
	})
	if err != nil {
		t.Fatalf("marshal postPayload: %v", err)
	}

	req := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/board/posts", bytes.NewReader(postPayload), aliceCaller())
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	bridge.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("64,000-rune UTF-8 POST expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	if storedBody.Load() != maxUTF8Body {
		t.Fatal("upstream did not receive exact 64,000-rune UTF-8 body")
	}

	// Stream that same 64,000-rune UTF-8 post back over SSE with default limits.
	sseRec := httptest.NewRecorder()
	bridge.ServeHTTP(sseRec, newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/sw-1/board/events", nil, aliceCaller()))
	if sseRec.Code != http.StatusOK {
		t.Fatalf("64,000-rune UTF-8 SSE expected 200, got %d", sseRec.Code)
	}
	if !strings.Contains(sseRec.Body.String(), maxUTF8Body) {
		t.Fatalf("64,000-rune UTF-8 SSE event was truncated or dropped (got %d bytes)", sseRec.Body.Len())
	}

	// 64,001 runes must still fail contract validation with 400.
	overPayload, _ := json.Marshal(CreateBoardPostRequest{
		Body:      maxUTF8Body + "😀",
		RequestID: "req-utf8-over",
	})
	overReq := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/board/posts", bytes.NewReader(overPayload), aliceCaller())
	overReq.Header.Set("Content-Type", "application/json")
	overRec := httptest.NewRecorder()
	bridge.ServeHTTP(overRec, overReq)
	if overRec.Code != http.StatusBadRequest {
		t.Fatalf("64,001-rune UTF-8 POST expected 400, got %d", overRec.Code)
	}
}

func TestTruncatedReplayExportAbortsDownstream(t *testing.T) {
	t.Parallel()

	// Upstream writes valid HTTP/1.1 chunked headers + one chunk, then hard-closes TCP
	// without emitting the terminating 0-length chunk.
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/swarms/sw-1/replay" {
			http.NotFound(w, r)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			return
		}
		// Write a chunk larger than net/http's 2 KiB response buffer so headers and
		// initial chunked bytes commit to the downstream wire before upstream aborts.
		chunk := fmt.Sprintf("{\"seq\":1,\"body\":\"%s\"}\n", strings.Repeat("a", 4096))
		_, _ = fmt.Fprintf(bufrw, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(chunk), chunk)
		_ = bufrw.Flush()
		_ = conn.Close()
	}))
	defer upstreamSrv.Close()

	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, SwarmUpstream: upstreamSrv.URL}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bridge.ServeHTTP(w, r.WithContext(WithCaller(r.Context(), aliceCaller())))
	}))
	defer apiSrv.Close()

	resp, err := http.Get(apiSrv.URL + "/api/v1/me/swarms/sw-1/replay")
	if err != nil {
		// Aborting before headers flush is also a valid fail-closed abort.
		return
	}
	defer func() { _ = resp.Body.Close() }()

	_, readErr := io.ReadAll(resp.Body)
	if readErr == nil {
		t.Fatal("expected read error on truncated chunked replay export, got clean EOF")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func parseRawTargetForTest(raw string) (*url.URL, error) {
	return url.ParseRequestURI(raw)
}
