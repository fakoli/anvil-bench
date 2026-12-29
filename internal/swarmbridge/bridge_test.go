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
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
		{Resolver: dummyResolver, AllowedSocketRoots: []string{"relative/path"}},
		{Resolver: dummyResolver, AllowedSocketRoots: []string{"/"}},
		{Resolver: dummyResolver, AllowedSocketRoots: []string{"/run/../etc"}},
		{Resolver: dummyResolver, UDSStateHost: "evil.example.test:18472"},
		{Resolver: dummyResolver, UDSSwarmHost: "127.0.0.2:18473"},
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
		if r.Header.Get(HeaderCallerPrincipal) != alicePrincipal {
			t.Errorf("unexpected caller principal header: %q", r.Header.Get(HeaderCallerPrincipal))
		}
		if r.Header.Get(HeaderCallerSandboxID) != "alice-bench" {
			t.Errorf("unexpected sandbox header: %q", r.Header.Get(HeaderCallerSandboxID))
		}
		switch r.URL.Path {
		case "/api/v2/prds":
			stateHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"prds":[{"id":"PRD-bench-state-and-swarm","revision":1}]}`)
		case "/api/v2/tasks":
			stateHits.Add(1)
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

func startUDSHTTPServer(t *testing.T, sockPath string, handler http.Handler) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
}

func TestUDSDialingAndOpenatValidation(t *testing.T) {
	t.Parallel()

	tmpRoot, err := os.MkdirTemp("/tmp", "ab-uds-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpRoot) })

	sandboxesRoot := filepath.Join(tmpRoot, "sandboxes")
	operatorRoot := filepath.Join(tmpRoot, "operator")
	aliceDir := filepath.Join(sandboxesRoot, "alice")
	bobDir := filepath.Join(sandboxesRoot, "bob")
	outsideDir := filepath.Join(tmpRoot, "outside")
	for _, dir := range []string{aliceDir, bobDir, operatorRoot, outsideDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("MkdirAll %s: %v", dir, err)
		}
	}

	aliceStateSock := filepath.Join(aliceDir, "state.sock")
	aliceSwarmSock := filepath.Join(aliceDir, "swarm.sock")
	bobStateSock := filepath.Join(bobDir, "state.sock")
	opStateSock := filepath.Join(operatorRoot, "state.sock")
	outsideSock := filepath.Join(outsideDir, "state.sock")

	var aliceStateHost atomic.Value
	startUDSHTTPServer(t, aliceStateSock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aliceStateHost.Store(r.Host)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v2/catalog" {
			_, _ = io.WriteString(w, `{"api_version":"2.0","repositories":[]}`)
			return
		}
		http.NotFound(w, r)
	}))

	var aliceSwarmHost atomic.Value
	startUDSHTTPServer(t, aliceSwarmSock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aliceSwarmHost.Store(r.Host)
		switch r.URL.Path {
		case "/api/v1/swarms":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"swarms":[{"id":"uds-sw-1","status":"active"}]}`)
		case "/api/v1/swarms/uds-sw-1/board/events":
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "id: 1\nevent: board.post\ndata: {\"seq\":1,\"body\":\"over-uds\"}\n\n")
			flusher.Flush()
		default:
			http.NotFound(w, r)
		}
	}))

	startUDSHTTPServer(t, bobStateSock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v2/prds" {
			_, _ = io.WriteString(w, `{"prds":[{"id":"PRD-bob-only","revision":1}]}`)
			return
		}
		http.NotFound(w, r)
	}))

	startUDSHTTPServer(t, opStateSock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v2/prds" {
			_, _ = io.WriteString(w, `{"prds":[{"id":"PRD-track-a-operator","revision":2}]}`)
			return
		}
		http.NotFound(w, r)
	}))

	var outsideHit atomic.Bool
	startUDSHTTPServer(t, outsideSock, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outsideHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))

	allowedRoots := []string{sandboxesRoot, operatorRoot}

	// 1. Valid Track B (alice + bob isolated pools) and Track A (operator) UDS calls.
	bridge, err := New(Config{
		AllowedSocketRoots: allowedRoots,
		Resolver: RouteResolverFunc(func(_ context.Context, caller Caller, benchID string) (BenchRoute, error) {
			switch {
			case benchID == "operator":
				return BenchRoute{
					SandboxID:      "operator",
					OwnerPrincipal: caller.Principal,
					StateUpstream:  "unix://" + opStateSock,
				}, nil
			case caller.Principal == bobPrincipal:
				return BenchRoute{
					SandboxID:      "bob",
					OwnerPrincipal: bobPrincipal,
					StateUpstream:  "unix://" + bobStateSock,
				}, nil
			default:
				return BenchRoute{
					SandboxID:      "alice",
					OwnerPrincipal: alicePrincipal,
					StateUpstream:  "unix://" + aliceStateSock,
					SwarmUpstream:  "unix://" + aliceSwarmSock,
				}, nil
			}
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	recAlice := httptest.NewRecorder()
	bridge.ServeHTTP(recAlice, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds", nil, aliceCaller()))
	if recAlice.Code != http.StatusOK || !strings.Contains(recAlice.Body.String(), `"prds":[]`) {
		t.Fatalf("alice UDS /state/prds failed: %d %s", recAlice.Code, recAlice.Body.String())
	}
	if aliceStateHost.Load() != DefaultUDSStateHost {
		t.Fatalf("expected Host=%q over state.sock, got %v", DefaultUDSStateHost, aliceStateHost.Load())
	}

	// Verify bob's UDS request uses its own pool key and hits bob's socket, never alice's idle conn.
	recBob := httptest.NewRecorder()
	bridge.ServeHTTP(recBob, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds", nil, bobCaller()))
	if recBob.Code != http.StatusOK || !strings.Contains(recBob.Body.String(), "PRD-bob-only") {
		t.Fatalf("bob UDS /state/prds failed: %d %s", recBob.Code, recBob.Body.String())
	}

	// Track A singleton operator UDS
	recOp := httptest.NewRecorder()
	bridge.ServeHTTP(recOp, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds?bench_id=operator", nil, aliceCaller()))
	if recOp.Code != http.StatusOK || !strings.Contains(recOp.Body.String(), "PRD-track-a-operator") {
		t.Fatalf("operator Track A UDS /state/prds failed: %d %s", recOp.Code, recOp.Body.String())
	}

	// Swarm HTTP + SSE over UDS
	recSwarm := httptest.NewRecorder()
	bridge.ServeHTTP(recSwarm, newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms", nil, aliceCaller()))
	if recSwarm.Code != http.StatusOK || !strings.Contains(recSwarm.Body.String(), "uds-sw-1") {
		t.Fatalf("alice UDS /swarms failed: %d %s", recSwarm.Code, recSwarm.Body.String())
	}
	if aliceSwarmHost.Load() != DefaultUDSSwarmHost {
		t.Fatalf("expected Host=%q over swarm.sock, got %v", DefaultUDSSwarmHost, aliceSwarmHost.Load())
	}

	recSSE := httptest.NewRecorder()
	bridge.ServeHTTP(recSSE, newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/uds-sw-1/board/events", nil, aliceCaller()))
	if recSSE.Code != http.StatusOK || !strings.Contains(recSSE.Body.String(), "over-uds") {
		t.Fatalf("alice UDS SSE failed: %d %s", recSSE.Code, recSSE.Body.String())
	}

	// 2. Missing socket strictly inside AllowedSocketRoots -> 503 backend_unavailable (bench stopped).
	missingBridge, err := New(Config{
		AllowedSocketRoots: allowedRoots,
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{
				SandboxID:      "stopped",
				OwnerPrincipal: alicePrincipal,
				StateUpstream:  "unix://" + filepath.Join(sandboxesRoot, "stopped", "state.sock"),
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New missingBridge: %v", err)
	}
	defer func() { _ = missingBridge.Close() }()
	recMissing := httptest.NewRecorder()
	missingBridge.ServeHTTP(recMissing, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds", nil, aliceCaller()))
	if recMissing.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing socket under allowed root expected 503, got %d (%s)", recMissing.Code, recMissing.Body.String())
	}

	// 3. Security violations -> ALL fail closed with 403 and NEVER dial outsideSock.
	leafSymlink := filepath.Join(aliceDir, "symlink.sock")
	if err := os.Symlink(outsideSock, leafSymlink); err != nil {
		t.Fatalf("Symlink leaf: %v", err)
	}
	ancestorSymlinkDir := filepath.Join(sandboxesRoot, "linkdir")
	if err := os.Symlink(outsideDir, ancestorSymlinkDir); err != nil {
		t.Fatalf("Symlink ancestor: %v", err)
	}
	regularFile := filepath.Join(aliceDir, "regular.sock")
	if err := os.WriteFile(regularFile, []byte("not-a-socket"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	dirLeaf := filepath.Join(aliceDir, "dir.sock")
	if err := os.Mkdir(dirLeaf, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	fifoLeaf := filepath.Join(aliceDir, "fifo.sock")
	if err := syscall.Mkfifo(fifoLeaf, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	over104 := sandboxesRoot + "/" + strings.Repeat("a", MaxUnixSocketPathBytes-len(sandboxesRoot)) + ".sock"
	if len(over104) <= MaxUnixSocketPathBytes {
		t.Fatalf("test setup error: expected len(over104) > %d, got %d", MaxUnixSocketPathBytes, len(over104))
	}

	forbiddenCases := []struct {
		name string
		url  string
	}{
		{"outside_allowed_roots", "unix://" + outsideSock},
		{"leaf_symlink", "unix://" + leafSymlink},
		{"ancestor_symlink", "unix://" + filepath.Join(ancestorSymlinkDir, "state.sock")},
		{"regular_file_leaf", "unix://" + regularFile},
		{"directory_leaf", "unix://" + dirLeaf},
		{"fifo_leaf", "unix://" + fifoLeaf},
		{"dotdot_traversal", "unix://" + sandboxesRoot + "/../outside/state.sock"},
		{"percent_encoded_traversal", "unix://" + sandboxesRoot + "/%2e%2e/outside/state.sock"},
		{"over_104_bytes", "unix://" + over104},
		{"non_empty_host", "unix://evil" + aliceStateSock},
		{"query_string", "unix://" + aliceStateSock + "?foo=bar"},
		{"fragment", "unix://" + aliceStateSock + "#frag"},
	}

	for _, tc := range forbiddenCases {
		t.Run(tc.name, func(t *testing.T) {
			badBridge, err := New(Config{
				AllowedSocketRoots: allowedRoots,
				Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
					return BenchRoute{
						SandboxID:      "alice",
						OwnerPrincipal: alicePrincipal,
						StateUpstream:  tc.url,
						SwarmUpstream:  tc.url,
					}, nil
				}),
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer func() { _ = badBridge.Close() }()

			for _, path := range []string{"/api/v1/me/state/prds", "/api/v1/me/swarms/sw-1/board/events"} {
				rec := httptest.NewRecorder()
				badBridge.ServeHTTP(rec, newAuthedRequest(t, http.MethodGet, path, nil, aliceCaller()))
				if rec.Code != http.StatusForbidden {
					t.Fatalf("%s (%s): expected 403 fail-closed, got %d (%s)", tc.name, path, rec.Code, rec.Body.String())
				}
				if strings.Contains(rec.Body.String(), tmpRoot) {
					t.Fatalf("%s (%s): 403 leaked host socket path: %s", tc.name, path, rec.Body.String())
				}
			}
		})
	}
	if outsideHit.Load() {
		t.Fatal("forbidden UDS target was dialed")
	}

	// 4. Verify pinned-fd dial connects directly to the pinned socket inode via
	// /proc/self/fd/<leafFD> even if the directory entry is subsequently swapped
	// to a symlink pointing elsewhere (eliminating verification-to-dial TOCTOU).
	t.Run("pinned_fd_dial_immune_to_post_open_symlink_swap", func(t *testing.T) {
		swapSock := filepath.Join(aliceDir, "pinned.sock")
		var pinnedHit atomic.Bool
		startUDSHTTPServer(t, swapSock, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			pinnedHit.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "pinned-ok")
		}))

		leafFD, err := openPinnedUnixSocket(swapSock, allowedRoots)
		if err != nil {
			t.Fatalf("openPinnedUnixSocket: %v", err)
		}
		defer func() { _ = syscall.Close(leafFD) }()

		// Replace swapSock on disk with a symlink to outsideSock AFTER pinning leafFD.
		if err := os.Remove(swapSock); err != nil {
			t.Fatalf("Remove swapSock: %v", err)
		}
		if err := os.Symlink(outsideSock, swapSock); err != nil {
			t.Fatalf("Symlink swapSock -> outsideSock: %v", err)
		}

		// Dialing through /proc/self/fd/<leafFD> MUST reach the original pinned listener,
		// NEVER outsideSock!
		conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(context.Background(), "unix", fmt.Sprintf("/proc/self/fd/%d", leafFD))
		if err != nil {
			t.Fatalf("dial /proc/self/fd/%d failed: %v", leafFD, err)
		}
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: 127.0.0.1:18472\r\nConnection: close\r\n\r\n")
		rawResp, _ := io.ReadAll(conn)
		_ = conn.Close()

		if !pinnedHit.Load() || !strings.Contains(string(rawResp), "pinned-ok") {
			t.Fatalf("expected pinned socket response, got %q (pinnedHit=%v)", string(rawResp), pinnedHit.Load())
		}
		if outsideHit.Load() {
			t.Fatal("symlink swap redirected pinned-fd dial to outsideSock")
		}

		// A fresh openPinnedUnixSocket on the swapped symlink MUST fail closed with ErrForbiddenSocketPath.
		if fd2, err2 := openPinnedUnixSocket(swapSock, allowedRoots); !errors.Is(err2, ErrForbiddenSocketPath) {
			if fd2 >= 0 {
				_ = syscall.Close(fd2)
			}
			t.Fatalf("expected ErrForbiddenSocketPath on swapped symlink, got fd=%d err=%v", fd2, err2)
		}
	})
}

func TestStateAdapterAnvilRSV2Projection(t *testing.T) {
	t.Parallel()

	var catalogHits, snapHits, conflictHits atomic.Int32
	v2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/catalog":
			catalogHits.Add(1)
			_, _ = io.WriteString(w, `{
				"api_version": "2.0",
				"repositories": [
					{"id": "repo-abc123", "label": "Demo Bench", "project_id": "demo-bench"}
				]
			}`)
		case "/api/v2/repositories/repo-abc123/snapshot":
			snapHits.Add(1)
			_, _ = io.WriteString(w, `{
				"api_version": "2.0",
				"repository": {"id": "repo-abc123", "project_id": "demo-bench"},
				"snapshot": {
					"payload": {
						"prds": [
							{
								"id": "PRD-bench-state-swarm-live",
								"prd_id": "bench-state-swarm-live",
								"title": "Live State & Swarm",
								"status": "approved",
								"revision": 3,
								"open_decisions": 1
							},
							{
								"id": "PRD-done-history",
								"prd_id": "done-history",
								"title": "Done History",
								"status": "approved",
								"revision": 1
							}
						],
						"tasks": [
							{
								"id": "bench-state-swarm-live:T801",
								"local_id": "T801",
								"prd_id": "bench-state-swarm-live",
								"title": "Harden contracts",
								"status": "claimed",
								"priority": "critical",
								"depends_on": [],
								"active_claim_id": "CLM-1"
							},
							{
								"id": "bench-state-swarm-live:T802",
								"local_id": "T802",
								"prd_id": "bench-state-swarm-live",
								"title": "Worker sync",
								"status": "ready",
								"priority": "high",
								"depends_on": ["bench-state-swarm-live:T801"]
							},
							{
								"id": "bench-state-swarm-live:T804",
								"local_id": "T804",
								"prd_id": "bench-state-swarm-live",
								"title": "Swarmbridge UDS",
								"status": "claimed",
								"priority": "critical",
								"depends_on": [],
								"active_claim_id": "CLM-2"
							},
							{
								"id": "done-history:T101",
								"local_id": "T101",
								"prd_id": "done-history",
								"title": "Completed task A",
								"status": "done",
								"depends_on": []
							},
							{
								"id": "done-history:T102",
								"local_id": "T102",
								"prd_id": "done-history",
								"title": "Completed task B",
								"status": "done",
								"depends_on": []
							}
						],
						"active_claims": [
							{
								"claim_id": "CLM-1",
								"task_id": "bench-state-swarm-live:T801",
								"prd_id": "PRD-bench-state-swarm-live",
								"holder": "impl-1"
							},
							{
								"claim_id": "CLM-2",
								"task_id": "bench-state-swarm-live:T804",
								"prd_id": "PRD-bench-state-swarm-live",
								"holder": "t804-worker"
							}
						]
					}
				},
				"claim_telemetry": {
					"bench-state-swarm-live:T804": {"claim_id": "CLM-2", "claimed_by": "t804-worker"}
				}
			}`)
		case "/api/v2/repositories/repo-abc123/conflicts":
			conflictHits.Add(1)
			_, _ = io.WriteString(w, `{
				"api_version": "2.0",
				"repository_id": "repo-abc123",
				"conflict_groups": [
					{
						"id": "file:shared.go",
						"name": "shared.go",
						"task_ids": ["bench-state-swarm-live:T801", "bench-state-swarm-live:T804"],
						"reason": "Shared conflict file path",
						"active_task_ids": ["bench-state-swarm-live:T801", "bench-state-swarm-live:T804"]
					},
					{
						"id": "file:old.go",
						"name": "old.go",
						"task_ids": ["done-history:T101", "done-history:T102"],
						"reason": "Historical done overlap",
						"active_task_ids": []
					}
				],
				"active_claims": [
					{
						"claim_id": "CLM-2",
						"task_id": "bench-state-swarm-live:T804",
						"claimed_by": "t804-worker",
						"branch": "agent/t804"
					}
				]
			}`)
		default:
			// Real anvil-rs web 0.1.0 returns 404 for /api/v2/prds and /api/v2/tasks.
			http.NotFound(w, r)
		}
	}))
	defer v2Srv.Close()

	bridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{
				SandboxID:      "alice-bench",
				OwnerPrincipal: alicePrincipal,
				StateUpstream:  v2Srv.URL,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	// 1. GET /api/v1/me/state/prds
	recPrds := httptest.NewRecorder()
	bridge.ServeHTTP(recPrds, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds", nil, aliceCaller()))
	if recPrds.Code != http.StatusOK {
		t.Fatalf("GET /state/prds expected 200, got %d (%s)", recPrds.Code, recPrds.Body.String())
	}
	var prdsResp statePRDsResponse
	if err := json.Unmarshal(recPrds.Body.Bytes(), &prdsResp); err != nil {
		t.Fatalf("unmarshal prdsResp: %v (%s)", err, recPrds.Body.String())
	}
	if len(prdsResp.PRDs) != 2 {
		t.Fatalf("expected 2 PRDs, got %+v", prdsResp.PRDs)
	}
	p0 := prdsResp.PRDs[0]
	if p0.ID != "PRD-bench-state-swarm-live" || p0.Revision != 3 || p0.OpenDecisions != 1 || p0.TotalTasks != 3 || p0.ReadyTasks != 1 || p0.ActiveClaims != 2 || p0.ConflictCount != 2 {
		t.Fatalf("unexpected projected PRD[0]: %+v", p0)
	}
	// Historical done PRD must NOT falsely report active conflicts.
	if prdsResp.PRDs[1].ConflictCount != 0 {
		t.Fatalf("expected 0 conflicts on done-history PRD, got %+v", prdsResp.PRDs[1])
	}

	// 2. GET /api/v1/me/state/tasks?prd=PRD-bench-state-swarm-live (and short ID form)
	for _, query := range []string{"?prd=PRD-bench-state-swarm-live", "?prd=bench-state-swarm-live"} {
		recTasks := httptest.NewRecorder()
		bridge.ServeHTTP(recTasks, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/tasks"+query, nil, aliceCaller()))
		if recTasks.Code != http.StatusOK {
			t.Fatalf("GET /state/tasks%s expected 200, got %d (%s)", query, recTasks.Code, recTasks.Body.String())
		}
		var tasksResp stateTasksResponse
		if err := json.Unmarshal(recTasks.Body.Bytes(), &tasksResp); err != nil {
			t.Fatalf("unmarshal tasksResp: %v", err)
		}
		if len(tasksResp.Tasks) != 3 {
			t.Fatalf("%s: expected 3 tasks, got %d", query, len(tasksResp.Tasks))
		}
		if tasksResp.StatusCounts.Ready != 1 || tasksResp.StatusCounts.Active != 2 || tasksResp.StatusCounts.Conflicts != 2 {
			t.Fatalf("%s: unexpected status_counts: %+v", query, tasksResp.StatusCounts)
		}
		byID := make(map[string]StateTaskItem)
		for _, item := range tasksResp.Tasks {
			byID[item.ID] = item
		}
		t801 := byID["bench-state-swarm-live:T801"]
		t802 := byID["bench-state-swarm-live:T802"]
		t804 := byID["bench-state-swarm-live:T804"]
		if t801.Wave != 1 || t804.Wave != 1 || t802.Wave != 2 {
			t.Fatalf("unexpected waves: T801=%d T802=%d T804=%d", t801.Wave, t802.Wave, t804.Wave)
		}
		if t804.Holder == nil || *t804.Holder != "t804-worker" || t804.Branch == nil || *t804.Branch != "agent/t804" {
			t.Fatalf("unexpected T804 claim metadata: %+v", t804)
		}
		if !t801.Conflict || !t804.Conflict || t802.Conflict || len(t802.ConflictFiles) != 0 {
			t.Fatalf("unexpected conflict flags: T801=%v T802=%v(%v) T804=%v", t801.Conflict, t802.Conflict, t802.ConflictFiles, t804.Conflict)
		}
	}

	if catalogHits.Load() != 3 || snapHits.Load() != 3 || conflictHits.Load() != 3 {
		t.Fatalf("expected 3 hits each on catalog/snapshot/conflicts, got %d/%d/%d", catalogHits.Load(), snapHits.Load(), conflictHits.Load())
	}

	// 3. Oversized snapshot response bounded by MaxBodyBytes fails closed with 502.
	oversizedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/catalog":
			_, _ = io.WriteString(w, `{"api_version":"2.0","repositories":[{"id":"r1"}]}`)
		case "/api/v2/repositories/r1/snapshot":
			_, _ = fmt.Fprintf(w, `{"pad":"%s"}`, strings.Repeat("x", 1024))
		default:
			http.NotFound(w, r)
		}
	}))
	defer oversizedSrv.Close()

	boundedBridge, err := New(Config{
		MaxBodyBytes: 256,
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, StateUpstream: oversizedSrv.URL}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New boundedBridge: %v", err)
	}
	defer func() { _ = boundedBridge.Close() }()

	recBig := httptest.NewRecorder()
	boundedBridge.ServeHTTP(recBig, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds", nil, aliceCaller()))
	if recBig.Code != http.StatusBadGateway {
		t.Fatalf("oversized snapshot expected 502, got %d (%s)", recBig.Code, recBig.Body.String())
	}
	er := decodeErrorResponse(t, recBig.Body.Bytes())
	if er.Error != "upstream_response_too_large" {
		t.Fatalf("expected upstream_response_too_large, got %+v", er)
	}

	// 4. Unsafe repository ID from catalog fails closed with 502.
	badRepoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"api_version":"2.0","repositories":[{"id":"../etc"}]}`)
	}))
	defer badRepoSrv.Close()

	badRepoBridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, StateUpstream: badRepoSrv.URL}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New badRepoBridge: %v", err)
	}
	defer func() { _ = badRepoBridge.Close() }()

	recBadRepo := httptest.NewRecorder()
	badRepoBridge.ServeHTTP(recBadRepo, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds", nil, aliceCaller()))
	if recBadRepo.Code != http.StatusBadGateway {
		t.Fatalf("unsafe repo ID expected 502, got %d (%s)", recBadRepo.Code, recBadRepo.Body.String())
	}

	// 5. Catalog exceeding maxAdaptedRepositories fails closed with 422 unfiltered,
	// and succeeds with 200 when filtered by ?repo= or ?repository_id=.
	totalRepos := maxAdaptedRepositories + 3
	targetRepoID := fmt.Sprintf("repo-%02d", totalRepos)
	multiRepoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/catalog":
			repos := make([]map[string]string, 0, totalRepos)
			for i := 1; i <= totalRepos; i++ {
				id := fmt.Sprintf("repo-%02d", i)
				repos = append(repos, map[string]string{"id": id, "label": id, "project_id": id})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"api_version":  "2.0",
				"repositories": repos,
			})
		case "/api/v2/repositories/" + targetRepoID + "/snapshot":
			_, _ = io.WriteString(w, `{
				"api_version": "2.0",
				"snapshot": {
					"payload": {
						"prds": [{"id":"PRD-late","prd_id":"late","title":"Late Repo PRD","status":"approved","revision":1}],
						"tasks": [{"id":"late:T901","local_id":"T901","prd_id":"late","title":"Late Task","status":"ready"}]
					}
				}
			}`)
		case "/api/v2/repositories/" + targetRepoID + "/conflicts":
			_, _ = io.WriteString(w, `{"api_version":"2.0","conflict_groups":[],"active_claims":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer multiRepoSrv.Close()

	multiBridge, err := New(Config{
		Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
			return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, StateUpstream: multiRepoSrv.URL}, nil
		}),
	})
	if err != nil {
		t.Fatalf("New multiBridge: %v", err)
	}
	defer func() { _ = multiBridge.Close() }()

	// Unfiltered /state/prds and /state/tasks MUST fail closed with 422 repository_filter_required.
	for _, path := range []string{"/api/v1/me/state/prds", "/api/v1/me/state/tasks?prd=PRD-late"} {
		rec := httptest.NewRecorder()
		multiBridge.ServeHTTP(rec, newAuthedRequest(t, http.MethodGet, path, nil, aliceCaller()))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("unfiltered %s with %d repos expected 422, got %d (%s)", path, totalRepos, rec.Code, rec.Body.String())
		}
		var errResp repositoryFilterRequiredResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
			t.Fatalf("unmarshal 422 response: %v (%s)", err, rec.Body.String())
		}
		if errResp.Error != "repository_filter_required" || errResp.RepositoryCount != totalRepos || errResp.MaxRepositories != maxAdaptedRepositories || len(errResp.Repositories) != totalRepos {
			t.Fatalf("unexpected 422 payload: %+v", errResp)
		}
	}

	// Filtered by ?repo= and ?repository_id= MUST resolve the 35th repository with 200 OK.
	recFilteredPRDs := httptest.NewRecorder()
	multiBridge.ServeHTTP(recFilteredPRDs, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/prds?repo="+targetRepoID, nil, aliceCaller()))
	if recFilteredPRDs.Code != http.StatusOK || !strings.Contains(recFilteredPRDs.Body.String(), "PRD-late") {
		t.Fatalf("filtered /state/prds?repo=%s failed: %d %s", targetRepoID, recFilteredPRDs.Code, recFilteredPRDs.Body.String())
	}

	recFilteredTasks := httptest.NewRecorder()
	multiBridge.ServeHTTP(recFilteredTasks, newAuthedRequest(t, http.MethodGet, "/api/v1/me/state/tasks?prd=PRD-late&repository_id="+targetRepoID, nil, aliceCaller()))
	if recFilteredTasks.Code != http.StatusOK || !strings.Contains(recFilteredTasks.Body.String(), "late:T901") {
		t.Fatalf("filtered /state/tasks?repository_id=%s failed: %d %s", targetRepoID, recFilteredTasks.Code, recFilteredTasks.Body.String())
	}
}

func TestStrictMemberControlValidationAndCanonicalization(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var lastPayload map[string]any
	swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) > 0 {
			var parsed map[string]any
			if err := json.Unmarshal(body, &parsed); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			lastPayload = parsed
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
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

	// 1. Required action+name, URL-vs-body matching, and unknown/duplicate alias rejection.
	rejectCases := []struct {
		name       string
		path       string
		body       string
		ctHeaders  []string
		wantStatus int
	}{
		{"empty_object_on_members", "/api/v1/me/swarms/sw-1/members", `{}`, []string{"application/json"}, http.StatusBadRequest},
		{"missing_name_on_members", "/api/v1/me/swarms/sw-1/members", `{"action":"pause"}`, []string{"application/json"}, http.StatusBadRequest},
		{"missing_action_on_members", "/api/v1/me/swarms/sw-1/members", `{"name":"impl-1"}`, []string{"application/json"}, http.StatusBadRequest},
		{"empty_object_on_member_without_action", "/api/v1/me/swarms/sw-1/members/impl-1", `{}`, []string{"application/json"}, http.StatusBadRequest},
		{"url_vs_body_name_mismatch", "/api/v1/me/swarms/sw-1/members/impl-1/pause", `{"name":"impl-2","action":"pause"}`, []string{"application/json"}, http.StatusBadRequest},
		{"url_vs_body_memberName_mismatch", "/api/v1/me/swarms/sw-1/members/impl-1/pause", `{"memberName":"impl-2"}`, []string{"application/json"}, http.StatusBadRequest},
		{"url_vs_body_action_mismatch", "/api/v1/me/swarms/sw-1/members/impl-1/pause", `{"name":"impl-1","action":"archive"}`, []string{"application/json"}, http.StatusBadRequest},
		{"url_vs_body_action_only_mismatch", "/api/v1/me/swarms/sw-1/members/impl-1/pause", `{"action":"resume"}`, []string{"application/json"}, http.StatusBadRequest},
		{"duplicate_name_aliases", "/api/v1/me/swarms/sw-1/members", `{"action":"pause","name":"impl-1","member":"impl-1"}`, []string{"application/json"}, http.StatusBadRequest},
		{"duplicate_request_id_aliases", "/api/v1/me/swarms/sw-1/members", `{"action":"hire","name":"impl-1","request_id":"r1","requestId":"r1"}`, []string{"application/json"}, http.StatusBadRequest},
		{"duplicate_metered_aliases", "/api/v1/me/swarms/sw-1/members", `{"action":"hire","name":"impl-1","meteredOptIn":true,"metered_opt_in":true}`, []string{"application/json"}, http.StatusBadRequest},
		{"duplicate_content_type_same", "/api/v1/me/swarms/sw-1/members", `{"action":"pause","name":"impl-1"}`, []string{"application/json", "application/json"}, http.StatusUnsupportedMediaType},
		{"duplicate_content_type_mixed", "/api/v1/me/swarms/sw-1/members", `{"action":"pause","name":"impl-1"}`, []string{"application/json", "text/plain"}, http.StatusUnsupportedMediaType},
		{"duplicate_content_type_board_post", "/api/v1/me/swarms/sw-1/board/posts", `{"body":"hi","request_id":"r1"}`, []string{"application/json", "application/json"}, http.StatusUnsupportedMediaType},
		{"missing_content_type_with_body", "/api/v1/me/swarms/sw-1/members", `{"action":"pause","name":"impl-1"}`, nil, http.StatusUnsupportedMediaType},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			req := newAuthedRequest(t, http.MethodPost, tc.path, strings.NewReader(tc.body), aliceCaller())
			for _, ct := range tc.ctHeaders {
				req.Header.Add("Content-Type", ct)
			}
			rec := httptest.NewRecorder()
			bridge.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.wantStatus, rec.Code, rec.Body.String())
			}
		})
	}

	// 2. Key canonicalization: snake_case / aliases canonicalized to contract keys.
	canonReq := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/members", strings.NewReader(`{
		"action": "budget",
		"memberName": "impl-1",
		"role_id": "implementer",
		"workspace_mode": "branch",
		"metered_opt_in": false,
		"requestId": "req-canon-1",
		"budget": {
			"allowed_providers": ["anvil"],
			"max_tokens": 120000,
			"on_limit": "pause"
		}
	}`), aliceCaller())
	canonReq.Header.Set("Content-Type", "application/json")
	canonRec := httptest.NewRecorder()
	bridge.ServeHTTP(canonRec, canonReq)
	if canonRec.Code != http.StatusOK {
		t.Fatalf("canonicalized POST /members expected 200, got %d (%s)", canonRec.Code, canonRec.Body.String())
	}

	mu.Lock()
	got := lastPayload
	mu.Unlock()
	if got["action"] != "update_budget" || got["name"] != "impl-1" || got["roleId"] != "implementer" || got["workspaceMode"] != "branch" || got["request_id"] != "req-canon-1" {
		t.Fatalf("unexpected canonicalized payload: %+v", got)
	}
	if _, leaked := got["memberName"]; leaked {
		t.Fatalf("non-canonical key memberName leaked: %+v", got)
	}
	if _, leaked := got["role_id"]; leaked {
		t.Fatalf("non-canonical key role_id leaked: %+v", got)
	}
	budgetObj, ok := got["budget"].(map[string]any)
	if !ok || budgetObj["maxTokens"] != float64(120000) || budgetObj["onLimit"] != "pause" {
		t.Fatalf("unexpected canonicalized budget: %+v", got["budget"])
	}

	// 3. Matching subpath action with partial body injects canonical name + action.
	subReq := newAuthedRequest(t, http.MethodPost, "/api/v1/me/swarms/sw-1/members/impl-1/resume", strings.NewReader(`{"force":true}`), aliceCaller())
	subReq.Header.Set("Content-Type", "application/json")
	subRec := httptest.NewRecorder()
	bridge.ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK {
		t.Fatalf("matching subpath action expected 200, got %d (%s)", subRec.Code, subRec.Body.String())
	}
	mu.Lock()
	gotSub := lastPayload
	mu.Unlock()
	if gotSub["name"] != "impl-1" || gotSub["action"] != "resume" || gotSub["force"] != true {
		t.Fatalf("unexpected subpath canonicalized payload: %+v", gotSub)
	}
}

type stalledDeadlineWriter struct {
	hdr          http.Header
	status       int
	mu           sync.Mutex
	deadline     time.Time
	deadlineSets int
	stallAfter   int
	writes       int
}

func (s *stalledDeadlineWriter) Header() http.Header {
	if s.hdr == nil {
		s.hdr = make(http.Header)
	}
	return s.hdr
}

func (s *stalledDeadlineWriter) WriteHeader(code int) {
	s.status = code
}

func (s *stalledDeadlineWriter) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.deadline = t
	if !t.IsZero() {
		s.deadlineSets++
	}
	s.mu.Unlock()
	return nil
}

func (s *stalledDeadlineWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.writes++
	n := s.writes
	dl := s.deadline
	stallAfter := s.stallAfter
	s.mu.Unlock()

	if n > stallAfter {
		if dl.IsZero() {
			time.Sleep(5 * time.Second)
			return 0, errors.New("stalled without write deadline")
		}
		wait := time.Until(dl)
		if wait > 0 {
			time.Sleep(wait)
		}
		return 0, os.ErrDeadlineExceeded
	}
	return len(p), nil
}

func (s *stalledDeadlineWriter) Flush() {}

func TestSSEKeepaliveAndStalledWriterDeadlineZeroLeak(t *testing.T) {
	// Not parallel for clean goroutine and timing checks.

	t.Run("quiet_stream_emits_keepalive", func(t *testing.T) {
		release := make(chan struct{})
		swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher.Flush()
			select {
			case <-release:
				_, _ = io.WriteString(w, "id: 9\nevent: board.post\ndata: {\"seq\":9,\"body\":\"after-keepalive\"}\n\n")
				flusher.Flush()
			case <-r.Context().Done():
			}
		}))
		defer swarmSrv.Close()

		bridge, err := New(Config{
			SSEKeepaliveInterval: 40 * time.Millisecond,
			SSEWriteTimeout:      2 * time.Second,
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

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, apiSrv.URL+"/api/v1/me/swarms/sw-1/board/events", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("SSE connect: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		reader := bufio.NewReader(resp.Body)
		l1, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read keepalive line 1: %v", err)
		}
		l2, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read keepalive line 2: %v", err)
		}
		if l1+l2 != ": keepalive\n\n" {
			t.Fatalf("expected ': keepalive\\n\\n', got %q", l1+l2)
		}

		// Now emit a real event and confirm it arrives intact after keepalives.
		close(release)
		var buf strings.Builder
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				t.Fatalf("read event after keepalive: %v (partial=%q)", readErr, buf.String())
			}
			buf.WriteString(line)
			if strings.Contains(buf.String(), "after-keepalive") && line == "\n" {
				break
			}
		}
		cancel()
		_ = resp.Body.Close()

		deadline := time.Now().Add(2 * time.Second)
		for bridge.ActiveStreams() != 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if bridge.ActiveStreams() != 0 {
			t.Fatalf("expected 0 active streams after cancel, got %d", bridge.ActiveStreams())
		}
	})

	t.Run("stalled_writer_hits_deadline_and_frees_active_streams", func(t *testing.T) {
		upstreamCancelled := make(chan struct{}, 1)
		swarmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher.Flush()
			<-r.Context().Done()
			select {
			case upstreamCancelled <- struct{}{}:
			default:
			}
		}))
		defer swarmSrv.Close()

		bridge, err := New(Config{
			SSEKeepaliveInterval: 20 * time.Millisecond,
			SSEWriteTimeout:      50 * time.Millisecond,
			Resolver: RouteResolverFunc(func(context.Context, Caller, string) (BenchRoute, error) {
				return BenchRoute{SandboxID: "alice-bench", OwnerPrincipal: alicePrincipal, SwarmUpstream: swarmSrv.URL}, nil
			}),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = bridge.Close() }()

		runtime.GC()
		baseGoroutines := runtime.NumGoroutine()

		stalled := &stalledDeadlineWriter{stallAfter: 0}
		done := make(chan struct{})
		go func() {
			defer close(done)
			req := newAuthedRequest(t, http.MethodGet, "/api/v1/me/swarms/sw-1/board/events", nil, aliceCaller())
			bridge.ServeHTTP(stalled, req)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("stalled SSE writer did not abort on write deadline")
		}

		stalled.mu.Lock()
		sets := stalled.deadlineSets
		stalled.mu.Unlock()
		if sets == 0 {
			t.Fatal("expected ResponseController.SetWriteDeadline to be called")
		}
		if got := bridge.ActiveStreams(); got != 0 {
			t.Fatalf("expected ActiveStreams=0 after stalled write timeout, got %d", got)
		}

		select {
		case <-upstreamCancelled:
		case <-time.After(2 * time.Second):
			t.Fatal("expected upstream SSE request cancellation after downstream write timeout")
		}

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			runtime.GC()
			if runtime.NumGoroutine() <= baseGoroutines+4 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if after := runtime.NumGoroutine(); after > baseGoroutines+8 {
			t.Fatalf("possible goroutine leak after stalled SSE write: before=%d after=%d", baseGoroutines, after)
		}
	})
}

func TestMemberChatLimits(t *testing.T) {
	for _, raw := range []string{
		`{"participation":"off"}`, `{"guestParticipationLimit":null}`, `{"responseLength":"huge"}`,
		`{"askFollowUps":1}`, `{"cooldownSeconds":3601}`, `{"cooldownSeconds":0.1}`,
		`{"instructions":false}`, `{"trigger":"@all"}`, `{"thinking":null}`, `{"thinking":"unknown"}`, `{"contextTokens":1023}`, `{"contextTokens":1048577}`, `{"memoryMessages":201}`, `{"lifetimeMinutes":-1}`, `{"memoryMessages":1.5}`, `{"workTools":[42]}`, `{"workTools":null}`, `{"workTools":["bad"]}`, `{"workTools":["skill:a","skill:a"]}`} {
		if _, err := validateMemberBudgetPatch([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid limits %s", raw)
		}
	}
	preferences, err := validateMemberBudgetPatch([]byte(`{"participation":"balanced","guestParticipationLimit":"direct","responseLength":"brief","askFollowUps":false,"cooldownSeconds":0}`))
	if err != nil || len(preferences) != 5 || preferences["askFollowUps"] != false || preferences["cooldownSeconds"] != int64(0) {
		t.Fatalf("lost participation preferences: %v %v", preferences, err)
	}
	patch, err := validateMemberBudgetPatch([]byte(`{"instructions":"Use bullets","trigger":"Roadmaps","thinking":"high","contextTokens":1048576,"memoryMessages":0,"lifetimeMinutes":60,"workTools":["skill:writing"]}`))
	if err != nil || len(patch) != 7 || patch["instructions"] != "Use bullets" || patch["trigger"] != "Roadmaps" || patch["thinking"] != "high" || patch["workTools"].([]string)[0] != "skill:writing" || patch["memoryMessages"] != int64(0) {
		t.Fatalf("chat limits not preserved: %v, %v", patch, err)
	}
}

func TestChannelMembershipIsBoundToVerifiedCaller(t *testing.T) {
	for _, owns := range []bool{false, true} {
		dst := http.Header{}
		src := http.Header{"X-Anvil-Bench-Owner": []string{strconv.FormatBool(!owns)}}
		populateSafeRequestHeaders(dst, src, Caller{ownsBench: owns}, "alice-bench", true, "")
		if dst.Get("X-Anvil-Bench-Owner") != strconv.FormatBool(owns) {
			t.Fatal("expected bench ownership from verified route")
		}
	}
	if _, _, err := validateMemberControlBody([]byte(`{"action":"join"}`), "", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := validateMemberControlBody([]byte(`{"action":"join","owner":"alice"}`), "", ""); err == nil {
		t.Fatal("join must not accept a supplied owner")
	}
}

func TestSharedChannelRoutes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Anvil-Channel-Only") != "design" || r.Header.Get("X-Anvil-Bench-Owner") != "false" {
			t.Error("expected scoped membership")
		}
		if r.URL.Query().Get("file") != "0123456789abcdef" || r.URL.Query().Has("bench_id") {
			t.Error("incorrect file selector")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	}))
	defer server.Close()
	bridge, err := New(Config{Resolver: RouteResolverFunc(func(_ context.Context, caller Caller, benchID string) (BenchRoute, error) {
		if caller.ChannelID != "design" || benchID != "shared" {
			return BenchRoute{}, ErrForbidden
		}
		return BenchRoute{SandboxID: benchID, OwnerPrincipal: "human:" + strings.Repeat("b", 64), ChannelOnly: "design", SwarmUpstream: server.URL}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	for path, status := range map[string]int{
		"swarms/design/project": 200, "swarms/design/replay": 403, "swarms/other": 403, "swarms": 403, "state/tasks": 403,
	} {
		req := newAuthedRequest(t, http.MethodGet, "/api/v1/me/"+path+"?bench_id=shared&file=0123456789abcdef", nil, aliceCaller())
		rec := httptest.NewRecorder()
		bridge.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Errorf("%s: got %d, want %d", path, rec.Code, status)
		}
	}
}

func TestOwnerBudgetControl(t *testing.T) {
	const valid = `{"action":"set_owner_budgets","enabled":false}`
	payload, _, err := validateMemberControlBody([]byte(valid), "", "")
	if err != nil || string(payload) != valid {
		t.Fatalf("owner budget control: %s, %v", payload, err)
	}
	for _, body := range []string{
		`{"action":"set_owner_budgets"}`,
		`{"action":"set_owner_budgets","enabled":null}`,
		`{"action":"set_owner_budgets","enabled":"false"}`,
		`{"action":"set_owner_budgets","enabled":false,"name":"lead"}`,
		`{"action":"join","enabled":true}`,
	} {
		if _, _, err := validateMemberControlBody([]byte(body), "", ""); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
	if _, _, err := validateMemberControlBody([]byte(valid), "lead", ""); err == nil {
		t.Error("accepted owner setting on individual member")
	}
}
