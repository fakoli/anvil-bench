package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"testing"
	"time"

	"github.com/fakoli/anvil-bench/internal/crypto"
	"github.com/fakoli/anvil-bench/internal/db"
)

const (
	testPublicOrigin = "https://bench.example.test"
	testPublicHost   = "bench.example.test"
	testKID          = "bench-v1"
	testResource     = "bench"
	testEpoch        = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testSID          = "fedcba9876543210fedcba9876543210"

	aliceSub    = "human:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	bobSub      = "human:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	charlieSub  = "human:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	operatorSub = "human:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

type testFixture struct {
	acaiSecret   []byte
	hrtSecret    []byte
	edPub        ed25519.PublicKey
	edPriv       ed25519.PrivateKey
	acaiVerifier *crypto.ACAI1Verifier
	ariSigner    *crypto.ARI1Signer
	hrtCodec     *crypto.HRT1Codec
	now          time.Time
	nowMu        sync.Mutex
	jtiSeq       atomic.Uint64
}

func newTestFixture(t *testing.T, replayCap int) *testFixture {
	t.Helper()
	acaiSecret := bytes.Repeat([]byte{0x41}, 32)
	hrtSecret := bytes.Repeat([]byte{0x42}, 32)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}

	f := &testFixture{
		acaiSecret: acaiSecret,
		hrtSecret:  hrtSecret,
		edPub:      pub,
		edPriv:     priv,
		now:        time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC),
	}
	nowFn := func() time.Time {
		f.nowMu.Lock()
		defer f.nowMu.Unlock()
		return f.now
	}

	if replayCap <= 0 {
		replayCap = 1024
	}
	acaiVerifier, err := crypto.NewACAI1Verifier(crypto.ACAI1VerifierConfig{
		Secret:      acaiSecret,
		KID:         testKID,
		Resource:    testResource,
		Host:        testPublicHost,
		ReplayCache: crypto.NewReplayCache(replayCap, nowFn),
		Now:         nowFn,
	})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}
	ariSigner, err := crypto.NewARI1Signer(crypto.ARI1SignerConfig{
		PrivateKey: priv,
		TTL:        30 * time.Second,
		Now:        nowFn,
	})
	if err != nil {
		t.Fatalf("NewARI1Signer: %v", err)
	}
	hrtCodec, err := crypto.NewHRT1Codec(crypto.HRT1Config{
		Secret: hrtSecret,
		Now:    nowFn,
	})
	if err != nil {
		t.Fatalf("NewHRT1Codec: %v", err)
	}

	f.acaiVerifier = acaiVerifier
	f.ariSigner = ariSigner
	f.hrtCodec = hrtCodec
	return f
}

func (f *testFixture) currentNow() time.Time {
	f.nowMu.Lock()
	defer f.nowMu.Unlock()
	return f.now
}

func (f *testFixture) advance(d time.Duration) {
	f.nowMu.Lock()
	defer f.nowMu.Unlock()
	f.now = f.now.Add(d)
}

func (f *testFixture) nextJTI() string {
	n := f.jtiSeq.Add(1)
	return fmt.Sprintf("%032x", n)
}

func (f *testFixture) signACAI(t *testing.T, sub, role, method, rawTarget string) string {
	t.Helper()
	now := f.currentNow().Unix()
	tok, err := crypto.SignACAI1(f.acaiSecret, crypto.ACAI1Claims{
		V:            crypto.ACAI1Version,
		Iss:          crypto.ACAI1Issuer,
		KID:          testKID,
		Sub:          sub,
		Role:         role,
		Resource:     testResource,
		Host:         testPublicHost,
		Method:       method,
		TargetSHA256: crypto.TargetSHA256(rawTarget),
		SID:          testSID,
		Epoch:        testEpoch,
		PG:           1,
		SG:           1,
		IAT:          now,
		Exp:          now + 30,
		SessionExp:   now + 3600,
		JTI:          f.nextJTI(),
	})
	if err != nil {
		t.Fatalf("SignACAI1: %v", err)
	}
	return tok
}

func (f *testFixture) verifyARI(t *testing.T, token, expectedSandboxID string) *crypto.ARI1Claims {
	t.Helper()
	v, err := crypto.NewARI1Verifier(crypto.ARI1VerifierConfig{
		PublicKey: f.edPub,
		SandboxID: expectedSandboxID,
		Now:       f.currentNow,
	})
	if err != nil {
		t.Fatalf("NewARI1Verifier: %v", err)
	}
	claims, err := v.Verify(token, expectedSandboxID)
	if err != nil {
		t.Fatalf("verify ari1 token for sandbox %q: %v", expectedSandboxID, err)
	}
	return claims
}

func (f *testFixture) newProxy(t *testing.T, routes []Route, mutate func(*Config)) *Proxy {
	t.Helper()
	var table *RouteTable
	if routes != nil {
		var err error
		table, err = NewRouteTable(routes)
		if err != nil {
			t.Fatalf("NewRouteTable: %v", err)
		}
	}
	cfg := Config{
		PublicOrigin: testPublicOrigin,
		PublicHost:   testPublicHost,
		ResourceID:   testResource,
		ACAIVerifier: f.acaiVerifier,
		ARISigner:    f.ariSigner,
		HRTCodec:     f.hrtCodec,
		Routes:       table,
		Now:          f.currentNow,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}
	return p
}

func newOriginRequest(method, target string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.Host = testPublicHost
	req.RequestURI = target
	return req
}

type capturedUpstreamReq struct {
	Host       string
	Path       string
	RawQuery   string
	ACAIHeader string
	ARIHeader  string
	Cookie     string
}

func startCaptureUpstream(t *testing.T, name string) (*httptest.Server, *atomic.Pointer[capturedUpstreamReq]) {
	t.Helper()
	var last atomic.Pointer[capturedUpstreamReq]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last.Store(&capturedUpstreamReq{
			Host:       r.Host,
			Path:       r.URL.Path,
			RawQuery:   r.URL.RawQuery,
			ACAIHeader: r.Header.Get(crypto.ACAI1HeaderName),
			ARIHeader:  r.Header.Get(crypto.ARI1HeaderName),
			Cookie:     strings.Join(r.Header.Values("Cookie"), "; "),
		})
		// Attempt to poison cookies from guest upstream; proxy must strip all Set-Cookie headers.
		http.SetCookie(w, &http.Cookie{
			Name:  crypto.HRT1CookieName,
			Value: "poisoned",
			Path:  "/",
		})
		http.SetCookie(w, &http.Cookie{
			Name:  "guest_session",
			Value: "evil",
			Path:  "/",
		})
		w.Header().Set("X-Upstream-Bench", name)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok:"+name)
	}))
	t.Cleanup(srv.Close)
	return srv, &last
}

func TestProxyOwnerRequestSignsARI1PreservesHostAndStripsHeaders(t *testing.T) {
	f := newTestFixture(t, 128)
	aliceUp, aliceCap := startCaptureUpstream(t, "alice")

	p := f.newProxy(t, []Route{
		{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       aliceUp.URL,
		},
	}, nil)

	req := newOriginRequest(http.MethodGet, "/workspace?tab=files")
	req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/workspace?tab=files"))
	req.Header.Set(crypto.ARI1HeaderName, "ari1.spoofed.signature")
	req.Header.Set("Cookie", "theme=dark; lang=en")

	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	if rr.Body.String() != "ok:alice" {
		t.Fatalf("body = %q, want ok:alice", rr.Body.String())
	}
	if got := rr.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Fatalf("expected all upstream Set-Cookie headers stripped, got %v", got)
	}

	capReq := aliceCap.Load()
	if capReq == nil {
		t.Fatal("upstream did not receive request")
	}
	if capReq.Host != testPublicHost {
		t.Fatalf("upstream Host = %q, want %q", capReq.Host, testPublicHost)
	}
	if capReq.ACAIHeader != "" {
		t.Fatalf("upstream received unstripped %s header", crypto.ACAI1HeaderName)
	}
	if capReq.Cookie != "theme=dark; lang=en" {
		t.Fatalf("upstream Cookie = %q, want preserved sibling cookies", capReq.Cookie)
	}
	ari := f.verifyARI(t, capReq.ARIHeader, "alice")
	if ari.Sub != aliceSub || ari.Username != "alice" || ari.Role != "member" || ari.SandboxID != "alice" {
		t.Fatalf("unexpected ari1 claims: %+v", ari)
	}
	if ari.Exp-ari.IAT != 30 {
		t.Fatalf("ari1 TTL = %ds, want 30s", ari.Exp-ari.IAT)
	}
}

func TestProxyACAI1ValidationAndReplayCacheFull503(t *testing.T) {
	f := newTestFixture(t, 2)
	aliceUp, _ := startCaptureUpstream(t, "alice")
	p := f.newProxy(t, []Route{
		{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       aliceUp.URL,
		},
	}, nil)

	t.Run("missing header returns 401", func(t *testing.T) {
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, newOriginRequest(http.MethodGet, "/"))
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rr.Code)
		}
	})

	t.Run("duplicate acai1 headers return 401", func(t *testing.T) {
		req := newOriginRequest(http.MethodGet, "/")
		tok := f.signACAI(t, aliceSub, "member", http.MethodGet, "/")
		req.Header.Add(crypto.ACAI1HeaderName, tok)
		req.Header.Add(crypto.ACAI1HeaderName, tok)
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rr.Code)
		}
	})

	t.Run("forged signature returns 401", func(t *testing.T) {
		req := newOriginRequest(http.MethodGet, "/")
		tok := f.signACAI(t, aliceSub, "member", http.MethodGet, "/")
		req.Header.Set(crypto.ACAI1HeaderName, tok[:len(tok)-1]+"A")
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rr.Code)
		}
	})

	t.Run("wrong host returns 401 without burning replay capacity", func(t *testing.T) {
		req := newOriginRequest(http.MethodGet, "/")
		req.Host = "evil.example.test"
		req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rr.Code)
		}
	})

	t.Run("unsafe targets return 400", func(t *testing.T) {
		badTargets := []string{
			"//evil.example.test/",
			"/a/../b",
			"/a/%2e%2e/b",
			"/a%2fb",
			`/a\b`,
			"http://bench.example.test/",
		}
		for _, bad := range badTargets {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = testPublicHost
			req.RequestURI = bad
			rr := httptest.NewRecorder()
			p.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("target %q: status = %d, want 400", bad, rr.Code)
			}
		}
	})

	t.Run("replay returns 401 and saturated replay cache returns 503", func(t *testing.T) {
		tok1 := f.signACAI(t, aliceSub, "member", http.MethodGet, "/one")
		req1 := newOriginRequest(http.MethodGet, "/one")
		req1.Header.Set(crypto.ACAI1HeaderName, tok1)
		rr1 := httptest.NewRecorder()
		p.ServeHTTP(rr1, req1)
		if rr1.Code != http.StatusOK {
			t.Fatalf("first request status = %d, want 200", rr1.Code)
		}

		// Replay tok1 -> 401.
		reqReplay := newOriginRequest(http.MethodGet, "/one")
		reqReplay.Header.Set(crypto.ACAI1HeaderName, tok1)
		rrReplay := httptest.NewRecorder()
		p.ServeHTTP(rrReplay, reqReplay)
		if rrReplay.Code != http.StatusUnauthorized {
			t.Fatalf("replay status = %d, want 401", rrReplay.Code)
		}

		// Fill second (and final) slot in capacity-2 replay cache.
		req2 := newOriginRequest(http.MethodGet, "/two")
		req2.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/two"))
		rr2 := httptest.NewRecorder()
		p.ServeHTTP(rr2, req2)
		if rr2.Code != http.StatusOK {
			t.Fatalf("second request status = %d, want 200", rr2.Code)
		}

		// Third distinct live JTI hits ErrReplayCacheFull -> 503.
		req3 := newOriginRequest(http.MethodGet, "/three")
		req3.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/three"))
		rr3 := httptest.NewRecorder()
		p.ServeHTTP(rr3, req3)
		if rr3.Code != http.StatusServiceUnavailable {
			t.Fatalf("saturated cache status = %d, want 503; body=%s", rr3.Code, rr3.Body.String())
		}
	})
}

func TestProxySwitchMineJoinAndBlockedPrefixes(t *testing.T) {
	f := newTestFixture(t, 128)
	aliceUp, aliceCap := startCaptureUpstream(t, "alice")
	bobUp, bobCap := startCaptureUpstream(t, "bob")

	p := f.newProxy(t, []Route{
		{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       aliceUp.URL,
		},
		{
			SandboxID:      "bob",
			OwnerPrincipal: bobSub,
			OwnerUsername:  "bob",
			Upstream:       bobUp.URL,
		},
	}, nil)

	// 1. Blocked prefixes -> 403 unconditionally.
	for _, blockedPath := range []string{
		"/_pi-roam/invite/secret-token",
		"/_pi-roam/invite",
		"/_p4/legacy",
		"/_p4",
	} {
		req := newOriginRequest(http.MethodGet, blockedPath)
		req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, blockedPath))
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("blocked path %q status = %d, want 403", blockedPath, rr.Code)
		}
	}

	// 2. GET /_anvil/switch/bob sets __Host-roam-target with required cookie attributes.
	switchReq := newOriginRequest(http.MethodGet, "/_anvil/switch/bob")
	switchReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/switch/bob"))
	switchRR := httptest.NewRecorder()
	p.ServeHTTP(switchRR, switchReq)
	if switchRR.Code != http.StatusOK {
		t.Fatalf("switch status = %d, want 200; body=%s", switchRR.Code, switchRR.Body.String())
	}
	setCookies := switchRR.Result().Cookies()
	if len(setCookies) != 1 {
		t.Fatalf("expected 1 Set-Cookie on switch, got %d", len(setCookies))
	}
	targetCookie := setCookies[0]
	if targetCookie.Name != crypto.HRT1CookieName || !targetCookie.HttpOnly || !targetCookie.Secure || targetCookie.SameSite != http.SameSiteLaxMode || targetCookie.Path != "/" || targetCookie.Domain != "" {
		t.Fatalf("unexpected target cookie attributes: %+v", targetCookie)
	}
	if !strings.Contains(switchRR.Body.String(), `localStorage.removeItem("pi.sign-in")`) {
		t.Fatalf("switch handoff did not clear pi.sign-in: %s", switchRR.Body.String())
	}
	if !strings.Contains(switchRR.Header().Get("Content-Security-Policy"), "script-src 'nonce-") {
		t.Fatalf("missing nonced CSP on handoff response: %q", switchRR.Header().Get("Content-Security-Policy"))
	}

	// 3. Follow-up request carrying __Host-roam-target routes to bob, strips target cookie, mints ari1 for bob.
	followReq := newOriginRequest(http.MethodGet, "/_pi-roam/sign-in/anvil-connect/")
	followReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_pi-roam/sign-in/anvil-connect/"))
	followReq.Header.Set("Cookie", fmt.Sprintf("pref=compact; %s=%s; tz=UTC", targetCookie.Name, targetCookie.Value))
	followRR := httptest.NewRecorder()
	p.ServeHTTP(followRR, followReq)
	if followRR.Code != http.StatusOK {
		t.Fatalf("follow-up switched request status = %d, want 200; body=%s", followRR.Code, followRR.Body.String())
	}
	if followRR.Body.String() != "ok:bob" {
		t.Fatalf("routed to %q, want ok:bob", followRR.Body.String())
	}
	if got := followRR.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Fatalf("expected upstream Set-Cookie stripped, got %v", got)
	}
	bobSeen := bobCap.Load()
	if bobSeen == nil {
		t.Fatal("bob upstream did not receive switched request")
	}
	if bobSeen.Host != testPublicHost {
		t.Fatalf("bob upstream Host = %q, want %q", bobSeen.Host, testPublicHost)
	}
	if strings.Contains(bobSeen.Cookie, crypto.HRT1CookieName) {
		t.Fatalf("target cookie leaked upstream: %q", bobSeen.Cookie)
	}
	if bobSeen.Cookie != "pref=compact; tz=UTC" {
		t.Fatalf("sibling cookies corrupted: got %q", bobSeen.Cookie)
	}
	ariForBob := f.verifyARI(t, bobSeen.ARIHeader, "bob")
	if ariForBob.Sub != aliceSub || ariForBob.Username != "alice" || ariForBob.SandboxID != "bob" {
		t.Fatalf("unexpected ari1 claims on switched request: %+v", ariForBob)
	}

	// 4. Another user (bob) presenting alice's __Host-roam-target cookie fails closed with 403.
	stolenReq := newOriginRequest(http.MethodGet, "/")
	stolenReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, bobSub, "member", http.MethodGet, "/"))
	stolenReq.Header.Set("Cookie", fmt.Sprintf("%s=%s", targetCookie.Name, targetCookie.Value))
	stolenRR := httptest.NewRecorder()
	p.ServeHTTP(stolenRR, stolenReq)
	if stolenRR.Code != http.StatusForbidden {
		t.Fatalf("cross-user hrt1 cookie status = %d, want 403", stolenRR.Code)
	}

	// 5. GET /_anvil/mine clears __Host-roam-target and returns handoff to caller's own bench.
	mineReq := newOriginRequest(http.MethodGet, "/_anvil/mine")
	mineReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/mine"))
	mineRR := httptest.NewRecorder()
	p.ServeHTTP(mineRR, mineReq)
	if mineRR.Code != http.StatusOK {
		t.Fatalf("mine status = %d, want 200", mineRR.Code)
	}
	mineCookies := mineRR.Result().Cookies()
	if len(mineCookies) != 1 || mineCookies[0].Name != crypto.HRT1CookieName || mineCookies[0].MaxAge != -1 {
		t.Fatalf("expected __Host-roam-target clear cookie, got %+v", mineCookies)
	}

	// Next request without target cookie routes back to alice with valid ari1 bound to alice.
	backReq := newOriginRequest(http.MethodGet, "/_pi-roam/sign-in/anvil-connect/")
	backReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_pi-roam/sign-in/anvil-connect/"))
	backRR := httptest.NewRecorder()
	p.ServeHTTP(backRR, backReq)
	if backRR.Code != http.StatusOK || backRR.Body.String() != "ok:alice" {
		t.Fatalf("back-to-mine status=%d body=%q", backRR.Code, backRR.Body.String())
	}
	aliceSeen := aliceCap.Load()
	ariForAlice := f.verifyARI(t, aliceSeen.ARIHeader, "alice")
	if ariForAlice.SandboxID != "alice" || ariForAlice.Sub != aliceSub {
		t.Fatalf("unexpected ari1 on own bench: %+v", ariForAlice)
	}

	// 6. GET /_anvil/join/bob/<token> sets __Host-roam-target and redirects to redeem?token=<token>.
	joinReq := newOriginRequest(http.MethodGet, "/_anvil/join/bob/inv_token_99")
	joinReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/join/bob/inv_token_99"))
	joinRR := httptest.NewRecorder()
	p.ServeHTTP(joinRR, joinReq)
	if joinRR.Code != http.StatusOK {
		t.Fatalf("join status = %d, want 200; body=%s", joinRR.Code, joinRR.Body.String())
	}
	if !strings.Contains(joinRR.Body.String(), "/_pi-roam/sign-in/anvil-connect/redeem?token=inv_token_99") {
		t.Fatalf("join response missing redeem URL: %s", joinRR.Body.String())
	}
	joinCookies := joinRR.Result().Cookies()
	if len(joinCookies) != 1 || joinCookies[0].Name != crypto.HRT1CookieName {
		t.Fatalf("expected target cookie on join, got %+v", joinCookies)
	}
}

func TestProxyAdminOnlyStrictEnforcement(t *testing.T) {
	f := newTestFixture(t, 128)
	adminUp, adminCap := startCaptureUpstream(t, "operator")

	p := f.newProxy(t, []Route{
		{
			SandboxID:      "operator",
			OwnerPrincipal: operatorSub,
			OwnerUsername:  "operator",
			Upstream:       adminUp.URL,
			AdminOnly:      true,
		},
	}, nil)

	// 1. Owner with role=admin succeeds on / and /_anvil/switch/operator.
	okReq := newOriginRequest(http.MethodGet, "/")
	okReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, operatorSub, "admin", http.MethodGet, "/"))
	okRR := httptest.NewRecorder()
	p.ServeHTTP(okRR, okReq)
	if okRR.Code != http.StatusOK {
		t.Fatalf("owner admin status = %d, want 200", okRR.Code)
	}
	ari := f.verifyARI(t, adminCap.Load().ARIHeader, "operator")
	if ari.Role != "admin" || ari.Sub != operatorSub {
		t.Fatalf("unexpected admin ari1: %+v", ari)
	}

	// 2. Owner with role=member -> 403.
	memberOwnerReq := newOriginRequest(http.MethodGet, "/")
	memberOwnerReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, operatorSub, "member", http.MethodGet, "/"))
	memberOwnerRR := httptest.NewRecorder()
	p.ServeHTTP(memberOwnerRR, memberOwnerReq)
	if memberOwnerRR.Code != http.StatusForbidden {
		t.Fatalf("owner with role=member status = %d, want 403", memberOwnerRR.Code)
	}

	// 3. Another user (even with role=admin) trying /_anvil/switch/operator -> 403.
	otherAdminSwitch := newOriginRequest(http.MethodGet, "/_anvil/switch/operator")
	otherAdminSwitch.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "admin", http.MethodGet, "/_anvil/switch/operator"))
	otherAdminRR := httptest.NewRecorder()
	p.ServeHTTP(otherAdminRR, otherAdminSwitch)
	if otherAdminRR.Code != http.StatusForbidden {
		t.Fatalf("other admin switch to admin_only status = %d, want 403", otherAdminRR.Code)
	}

	// 4. Another user with pre-signed target cookie targeting operator -> 403.
	signedForAlice, err := f.hrtCodec.Sign(crypto.HRT1Claims{
		Sub:             aliceSub,
		Epoch:           testEpoch,
		PG:              1,
		TargetSandboxID: "operator",
		Exp:             f.currentNow().Unix() + 600,
	})
	if err != nil {
		t.Fatalf("sign hrt1: %v", err)
	}
	directTargeted := newOriginRequest(http.MethodGet, "/")
	directTargeted.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "admin", http.MethodGet, "/"))
	directTargeted.Header.Set("Cookie", fmt.Sprintf("%s=%s", crypto.HRT1CookieName, signedForAlice))
	directRR := httptest.NewRecorder()
	p.ServeHTTP(directRR, directTargeted)
	if directRR.Code != http.StatusForbidden {
		t.Fatalf("cross-user cookie to admin_only status = %d, want 403", directRR.Code)
	}

	// 5. Invites (/join and /redeem) are strictly disabled on admin_only even for owner-admin -> 403.
	joinReq := newOriginRequest(http.MethodGet, "/_anvil/join/operator/tok123")
	joinReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, operatorSub, "admin", http.MethodGet, "/_anvil/join/operator/tok123"))
	joinRR := httptest.NewRecorder()
	p.ServeHTTP(joinRR, joinReq)
	if joinRR.Code != http.StatusForbidden {
		t.Fatalf("join on admin_only status = %d, want 403", joinRR.Code)
	}

	redeemReq := newOriginRequest(http.MethodGet, "/_pi-roam/sign-in/anvil-connect/redeem?token=tok123")
	redeemReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, operatorSub, "admin", http.MethodGet, "/_pi-roam/sign-in/anvil-connect/redeem?token=tok123"))
	redeemRR := httptest.NewRecorder()
	p.ServeHTTP(redeemRR, redeemReq)
	if redeemRR.Code != http.StatusForbidden {
		t.Fatalf("redeem on admin_only status = %d, want 403", redeemRR.Code)
	}
}

func TestProxyMissingAndMalformedRoutesFailClosed(t *testing.T) {
	f := newTestFixture(t, 128)
	tmpDir := t.TempDir()

	// 1. Missing routes.json -> 404.
	missingPath := filepath.Join(tmpDir, "missing-routes.json")
	pMissing := f.newProxy(t, nil, func(cfg *Config) {
		cfg.RoutesPath = missingPath
	})
	if !errors.Is(pMissing.RoutesError(), ErrRoutesMissing) {
		t.Fatalf("RoutesError = %v, want ErrRoutesMissing", pMissing.RoutesError())
	}
	req := newOriginRequest(http.MethodGet, "/")
	req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
	rr := httptest.NewRecorder()
	pMissing.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("missing routes.json status = %d, want 404", rr.Code)
	}

	// 2. Malformed JSON, unknown field, non-loopback upstream, symlink -> 403.
	malformedCases := map[string]string{
		"bad-json":     `{"schema":"anvil-bench-routes/v1","routes":[`,
		"unknown-key":  `{"schema":"anvil-bench-routes/v1","extra":true,"routes":[]}`,
		"non-loopback": fmt.Sprintf(`{"schema":"anvil-bench-routes/v1","routes":[{"sandbox_id":"alice","owner_principal":%q,"owner_username":"alice","upstream":"http://10.0.0.5:8799"}]}`, aliceSub),
		"dup-owner": fmt.Sprintf(`{"schema":"anvil-bench-routes/v1","routes":[
			{"sandbox_id":"alice","owner_principal":%q,"owner_username":"alice","upstream":"http://127.0.0.1:18473"},
			{"sandbox_id":"alice2","owner_principal":%q,"owner_username":"alice","upstream":"http://127.0.0.1:18474"}
		]}`, aliceSub, aliceSub),
	}
	for name, body := range malformedCases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(tmpDir, name+".json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
			p := f.newProxy(t, nil, func(cfg *Config) {
				cfg.RoutesPath = path
			})
			if !errors.Is(p.RoutesError(), ErrRoutesMalformed) {
				t.Fatalf("%s: RoutesError = %v, want ErrRoutesMalformed", name, p.RoutesError())
			}
			r := newOriginRequest(http.MethodGet, "/")
			r.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
			w := httptest.NewRecorder()
			p.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s: status = %d, want 403", name, w.Code)
			}
		})
	}

	// 3. Symlinked routes.json rejected fail-closed.
	realPath := filepath.Join(tmpDir, "real-routes.json")
	if err := os.WriteFile(realPath, []byte(`{"schema":"anvil-bench-routes/v1","routes":[]}`), 0o600); err != nil {
		t.Fatalf("write real routes: %v", err)
	}
	linkPath := filepath.Join(tmpDir, "symlink-routes.json")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := LoadRouteTable(linkPath); !errors.Is(err, ErrSymlinkPath) {
		t.Fatalf("LoadRouteTable symlink err = %v, want ErrSymlinkPath", err)
	}
}

func TestProxyOnDemandProvisionSocketReturns202AndBlocksCrossSite(t *testing.T) {
	f := newTestFixture(t, 128)

	// Start a real Unix domain socket stub imitating bench-provisioner's provision.sock.
	sockDir, err := os.MkdirTemp("", "ab-prov-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "provision.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var provisionCalls atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				var req ProvisionRequest
				if err := json.NewDecoder(c).Decode(&req); err != nil {
					return
				}
				provisionCalls.Add(1)
				if req.Action != "ensure" {
					_ = json.NewEncoder(c).Encode(ProvisionResponse{Status: "error"})
					return
				}
				if req.Sub == charlieSub {
					_ = json.NewEncoder(c).Encode(ProvisionResponse{Status: "ungranted"})
					return
				}
				_ = json.NewEncoder(c).Encode(ProvisionResponse{
					Status:     "provisioning",
					RetryAfter: 3,
				})
			}(conn)
		}
	}()

	// Valid empty route table (no owned bench yet for alice/charlie).
	p := f.newProxy(t, []Route{}, func(cfg *Config) {
		cfg.ProvisionSocketPath = sockPath
		cfg.ProvisionTimeout = 2 * time.Second
	})

	// 1. Verified same-site GET / -> 202 HTML auto-refreshing setup page.
	reqHTML := newOriginRequest(http.MethodGet, "/")
	reqHTML.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
	reqHTML.Header.Set("Sec-Fetch-Site", "same-origin")
	rrHTML := httptest.NewRecorder()
	p.ServeHTTP(rrHTML, reqHTML)
	if rrHTML.Code != http.StatusAccepted {
		t.Fatalf("HTML provision status = %d, want 202; body=%s", rrHTML.Code, rrHTML.Body.String())
	}
	if rrHTML.Header().Get("Retry-After") != "3" {
		t.Fatalf("Retry-After = %q, want 3", rrHTML.Header().Get("Retry-After"))
	}
	if !strings.Contains(rrHTML.Body.String(), `<meta http-equiv="refresh" content="3">`) {
		t.Fatalf("expected auto-refresh meta in 202 HTML: %s", rrHTML.Body.String())
	}

	// 2. Verified same-site GET /_anvil/mine with Accept: application/json -> 202 JSON.
	reqJSON := newOriginRequest(http.MethodGet, "/_anvil/mine")
	reqJSON.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/mine"))
	reqJSON.Header.Set("Accept", "application/json")
	rrJSON := httptest.NewRecorder()
	p.ServeHTTP(rrJSON, reqJSON)
	if rrJSON.Code != http.StatusAccepted {
		t.Fatalf("JSON provision status = %d, want 202; body=%s", rrJSON.Code, rrJSON.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rrJSON.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode 202 JSON: %v", err)
	}
	if payload["status"] != "provisioning" || payload["retry_after"] != float64(3) {
		t.Fatalf("unexpected 202 JSON payload: %+v", payload)
	}

	// 3. Ungranted caller -> 404.
	reqUngranted := newOriginRequest(http.MethodGet, "/")
	reqUngranted.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, charlieSub, "member", http.MethodGet, "/"))
	rrUngranted := httptest.NewRecorder()
	p.ServeHTTP(rrUngranted, reqUngranted)
	if rrUngranted.Code != http.StatusNotFound {
		t.Fatalf("ungranted status = %d, want 404", rrUngranted.Code)
	}

	// 4. Cross-site request must NEVER trigger provision.sock (returns 404).
	callsBefore := provisionCalls.Load()
	reqCross := newOriginRequest(http.MethodGet, "/")
	reqCross.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
	reqCross.Header.Set("Sec-Fetch-Site", "cross-site")
	rrCross := httptest.NewRecorder()
	p.ServeHTTP(rrCross, reqCross)
	if rrCross.Code != http.StatusNotFound {
		t.Fatalf("cross-site unrouted status = %d, want 404", rrCross.Code)
	}
	if provisionCalls.Load() != callsBefore {
		t.Fatalf("cross-site request unexpectedly triggered provision.sock")
	}
}

func startMockWSUpstream(t *testing.T, expectedSandboxID string, f *testFixture) (*httptest.Server, *atomic.Pointer[capturedUpstreamReq]) {
	t.Helper()
	var last atomic.Pointer[capturedUpstreamReq]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last.Store(&capturedUpstreamReq{
			Host:       r.Host,
			Path:       r.URL.Path,
			RawQuery:   r.URL.RawQuery,
			ACAIHeader: r.Header.Get(crypto.ACAI1HeaderName),
			ARIHeader:  r.Header.Get(crypto.ARI1HeaderName),
			Cookie:     strings.Join(r.Header.Values("Cookie"), "; "),
		})
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Verify Ed25519 ari1 assertion on the upstream WebSocket handshake itself.
		v, err := crypto.NewARI1Verifier(crypto.ARI1VerifierConfig{
			PublicKey: f.edPub,
			SandboxID: expectedSandboxID,
			Now:       f.currentNow,
		})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if _, err := v.Verify(r.Header.Get(crypto.ARI1HeaderName), expectedSandboxID); err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		// Include a Set-Cookie header in the 101 response to prove bench-proxy strips it.
		_, _ = io.WriteString(conn,
			"HTTP/1.1 101 Switching Protocols\r\n"+
				"Upgrade: websocket\r\n"+
				"Connection: Upgrade\r\n"+
				"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"+
				"Set-Cookie: __Host-roam-target=evil; Path=/\r\n"+
				"\r\n")

		// Echo lines until closed.
		scanner := bufio.NewScanner(rw)
		for scanner.Scan() {
			line := scanner.Text()
			if _, err := fmt.Fprintf(conn, "echo:%s:%s\n", expectedSandboxID, line); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &last
}

func dialProxyWebSocket(t *testing.T, proxyAddr, path, acaiToken, cookieHeader string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", proxyAddr, err)
	}
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", testPublicHost)
	fmt.Fprintf(&reqBuf, "Upgrade: websocket\r\n")
	fmt.Fprintf(&reqBuf, "Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&reqBuf, "%s: %s\r\n", crypto.ACAI1HeaderName, acaiToken)
	if cookieHeader != "" {
		fmt.Fprintf(&reqBuf, "Cookie: %s\r\n", cookieHeader)
	}
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		t.Fatalf("write ws handshake: %v", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read ws response: %v", err)
	}
	return conn, br, resp
}

func TestProxyWebSocketRestrictionAndTargetedLiveRevocation(t *testing.T) {
	f := newTestFixture(t, 128)
	aliceWSUp, aliceCap := startMockWSUpstream(t, "alice", f)
	bobWSUp, _ := startMockWSUpstream(t, "bob", f)

	p := f.newProxy(t, []Route{
		{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       aliceWSUp.URL,
		},
		{
			SandboxID:      "bob",
			OwnerPrincipal: bobSub,
			OwnerUsername:  "bob",
			Upstream:       bobWSUp.URL,
		},
	}, nil)

	proxySrv := httptest.NewServer(p)
	t.Cleanup(proxySrv.Close)
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	// 1. Disallowed WebSocket paths -> 403 (including prefix-boundary attack /chord-evil).
	for _, disallowed := range []string{"/", "/ws", "/chord-evil", "/api/chord"} {
		conn, _, resp := dialProxyWebSocket(t, proxyAddr, disallowed, f.signACAI(t, aliceSub, "member", http.MethodGet, disallowed), "")
		_ = conn.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("disallowed WS path %q status = %d, want 403", disallowed, resp.StatusCode)
		}
	}

	// 2. Open live WebSocket for Alice (/chord/session-1) and Bob (/chord).
	aliceHRT, err := f.hrtCodec.Sign(crypto.HRT1Claims{
		Sub:             aliceSub,
		Epoch:           testEpoch,
		PG:              1,
		TargetSandboxID: "alice",
		Exp:             f.currentNow().Unix() + 600,
	})
	if err != nil {
		t.Fatalf("sign alice hrt1: %v", err)
	}

	aliceConn, aliceBR, aliceResp := dialProxyWebSocket(
		t,
		proxyAddr,
		"/chord/session-1",
		f.signACAI(t, aliceSub, "member", http.MethodGet, "/chord/session-1"),
		fmt.Sprintf("ui=compact; %s=%s", crypto.HRT1CookieName, aliceHRT),
	)
	defer func() { _ = aliceConn.Close() }()
	if aliceResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("alice WS status = %d, want 101", aliceResp.StatusCode)
	}
	if got := aliceResp.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Fatalf("expected WS 101 Set-Cookie stripped, got %v", got)
	}

	// Verify upstream handshake invariants for Alice's WS.
	seen := aliceCap.Load()
	if seen == nil {
		t.Fatal("alice WS upstream did not capture handshake")
	}
	if seen.Host != testPublicHost {
		t.Fatalf("WS upstream Host = %q, want %q", seen.Host, testPublicHost)
	}
	if seen.ACAIHeader != "" {
		t.Fatalf("WS upstream leaked acai1 header")
	}
	if strings.Contains(seen.Cookie, crypto.HRT1CookieName) || seen.Cookie != "ui=compact" {
		t.Fatalf("WS upstream Cookie = %q, want ui=compact without target cookie", seen.Cookie)
	}

	bobConn, bobBR, bobResp := dialProxyWebSocket(
		t,
		proxyAddr,
		"/chord",
		f.signACAI(t, bobSub, "member", http.MethodGet, "/chord"),
		"",
	)
	defer func() { _ = bobConn.Close() }()
	if bobResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("bob WS status = %d, want 101", bobResp.StatusCode)
	}

	// Confirm both sockets exchange data bidirectionally.
	if _, err := io.WriteString(aliceConn, "hello-alice\n"); err != nil {
		t.Fatalf("write alice ws: %v", err)
	}
	line, err := aliceBR.ReadString('\n')
	if err != nil || line != "echo:alice:hello-alice\n" {
		t.Fatalf("alice echo = %q, err=%v", line, err)
	}

	if _, err := io.WriteString(bobConn, "hello-bob\n"); err != nil {
		t.Fatalf("write bob ws: %v", err)
	}
	line, err = bobBR.ReadString('\n')
	if err != nil || line != "echo:bob:hello-bob\n" {
		t.Fatalf("bob echo = %q, err=%v", line, err)
	}

	if got := p.ActiveWebSockets(); got != 2 {
		t.Fatalf("ActiveWebSockets = %d, want 2", got)
	}

	// 3. Targeted RevokeBySub(aliceSub) closes ONLY Alice's socket; Bob's stays alive!
	closed := p.RevokeBySub(aliceSub)
	if closed != 1 {
		t.Fatalf("RevokeBySub(alice) closed %d, want 1", closed)
	}

	_ = aliceConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := aliceBR.ReadString('\n'); err == nil {
		t.Fatal("expected Alice's revoked WebSocket to close immediately")
	}

	// Bob's unrelated WebSocket must remain open and functional.
	if _, err := io.WriteString(bobConn, "still-alive\n"); err != nil {
		t.Fatalf("bob write after alice revoke failed: %v", err)
	}
	line, err = bobBR.ReadString('\n')
	if err != nil || line != "echo:bob:still-alive\n" {
		t.Fatalf("bob echo after alice revoke = %q, err=%v", line, err)
	}

	// 4. Targeted RevokeBySandbox("bob") closes Bob's socket immediately.
	if closed := p.RevokeBySandbox("bob"); closed != 1 {
		t.Fatalf("RevokeBySandbox(bob) closed %d, want 1", closed)
	}
	_ = bobConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := bobBR.ReadString('\n'); err == nil {
		t.Fatal("expected Bob's revoked WebSocket to close immediately")
	}

	// Wait briefly for server handler goroutines to clean up.
	deadline := time.Now().Add(2 * time.Second)
	for p.ActiveWebSockets() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := p.ActiveWebSockets(); got != 0 {
		t.Fatalf("ActiveWebSockets after closing both = %d, want 0", got)
	}
}

func TestProxyPersistedSQLiteRevocationSurvivesRestart(t *testing.T) {
	f := newTestFixture(t, 128)
	aliceUp, _ := startCaptureUpstream(t, "alice")

	dbPath := filepath.Join(t.TempDir(), "control.db")
	store, err := db.Open(dbPath,
		db.WithMountDetector(func(string) (string, error) { return "ext4", nil }),
		db.WithClock(f.currentNow),
	)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	if _, err := store.EnsurePrincipal(ctx, aliceSub, "alice"); err != nil {
		t.Fatalf("EnsurePrincipal: %v", err)
	}
	if err := store.AddRevocation(ctx, db.Revocation{
		ID:        "rev-alice-1",
		Sub:       aliceSub,
		ExpiresAt: f.currentNow().Add(5 * time.Minute),
		Reason:    "operator revocation",
	}); err != nil {
		t.Fatalf("AddRevocation: %v", err)
	}

	// Simulate proxy startup loading persisted revocations from SQLite.
	p := f.newProxy(t, []Route{
		{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       aliceUp.URL,
		},
	}, func(cfg *Config) {
		cfg.Store = store
	})

	req := newOriginRequest(http.MethodGet, "/")
	req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
	rr := httptest.NewRecorder()
	p.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("revoked principal status = %d, want 403", rr.Code)
	}

	// Once TTL expires, access is restored cleanly.
	f.advance(6 * time.Minute)
	reqAfter := newOriginRequest(http.MethodGet, "/")
	reqAfter.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
	rrAfter := httptest.NewRecorder()
	p.ServeHTTP(rrAfter, reqAfter)
	if rrAfter.Code != http.StatusOK {
		t.Fatalf("status after revocation TTL expiry = %d, want 200; body=%s", rrAfter.Code, rrAfter.Body.String())
	}
}

func TestProxyReloadRoutesCustomWSPrefixAndEdgeCases(t *testing.T) {
	f := newTestFixture(t, 128)
	aliceUp, _ := startCaptureUpstream(t, "alice")
	bobUp, _ := startCaptureUpstream(t, "bob")

	// 1. New() fails closed on missing crypto primitives or bad origin/prefix.
	if _, err := New(Config{PublicOrigin: testPublicOrigin}); err == nil {
		t.Fatal("expected New() to reject missing crypto dependencies")
	}
	if _, err := New(Config{
		PublicOrigin: "http://bench.example.test",
		ACAIVerifier: f.acaiVerifier,
		ARISigner:    f.ariSigner,
		HRTCodec:     f.hrtCodec,
	}); err == nil {
		t.Fatal("expected New() to reject non-HTTPS PublicOrigin")
	}
	if _, err := New(Config{
		PublicOrigin:        testPublicOrigin,
		ACAIVerifier:        f.acaiVerifier,
		ARISigner:           f.ariSigner,
		HRTCodec:            f.hrtCodec,
		WebSocketPathPrefix: "/",
	}); err == nil {
		t.Fatal("expected New() to reject root WebSocketPathPrefix")
	}
	for _, badPrefix := range []string{"//", "///", "/chord//", "/chord//sub", "/../chord"} {
		if _, err := New(Config{
			PublicOrigin:        testPublicOrigin,
			ACAIVerifier:        f.acaiVerifier,
			ARISigner:           f.ariSigner,
			HRTCodec:            f.hrtCodec,
			WebSocketPathPrefix: badPrefix,
		}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("WebSocketPathPrefix %q err = %v, want ErrInvalidConfig", badPrefix, err)
		}
	}
	if isAllowedWebSocketPath("/anything", "") || isAllowedWebSocketPath("/anything", "/") {
		t.Fatal("isAllowedWebSocketPath must fail closed on empty or root prefix")
	}

	// Regression F2: collaborator-restricted bench rejects uninvited /_anvil/join with 403 and no Set-Cookie,
	// while permitting allowlisted collaborators consistently through both /_anvil/join and /redeem.
	restrictedProxy := f.newProxy(t, []Route{
		{
			SandboxID:      "bob",
			OwnerPrincipal: bobSub,
			OwnerUsername:  "bob",
			Upstream:       bobUp.URL,
			Collaborators:  []string{aliceSub},
		},
	}, nil)

	uninvitedJoin := newOriginRequest(http.MethodGet, "/_anvil/join/bob/inv_tok_1")
	uninvitedJoin.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, charlieSub, "member", http.MethodGet, "/_anvil/join/bob/inv_tok_1"))
	uninvitedRR := httptest.NewRecorder()
	restrictedProxy.ServeHTTP(uninvitedRR, uninvitedJoin)
	if uninvitedRR.Code != http.StatusForbidden {
		t.Fatalf("uninvited join on collaborator-restricted bench status = %d, want 403", uninvitedRR.Code)
	}
	if got := uninvitedRR.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Fatalf("uninvited join must not mint Set-Cookie, got %v", got)
	}

	invitedJoin := newOriginRequest(http.MethodGet, "/_anvil/join/bob/inv_tok_1")
	invitedJoin.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/join/bob/inv_tok_1"))
	invitedRR := httptest.NewRecorder()
	restrictedProxy.ServeHTTP(invitedRR, invitedJoin)
	if invitedRR.Code != http.StatusOK {
		t.Fatalf("allowlisted collaborator join status = %d, want 200", invitedRR.Code)
	}
	if len(invitedRR.Result().Cookies()) != 1 {
		t.Fatalf("allowlisted collaborator join expected 1 target cookie, got %d", len(invitedRR.Result().Cookies()))
	}

	// Regression F3: BySandboxID and ByOwner return isolated shallow copies (cloning Collaborators).
	rt, err := NewRouteTable([]Route{{
		SandboxID:      "bob",
		OwnerPrincipal: bobSub,
		OwnerUsername:  "bob",
		Upstream:       bobUp.URL,
		Collaborators:  []string{aliceSub},
	}})
	if err != nil {
		t.Fatalf("NewRouteTable: %v", err)
	}
	gotByID, ok := rt.BySandboxID("bob")
	if !ok {
		t.Fatal("BySandboxID(bob) not found")
	}
	gotByID.OwnerUsername = "mutated"
	gotByID.Collaborators[0] = charlieSub
	gotByOwner, ok := rt.ByOwner(bobSub)
	if !ok {
		t.Fatal("ByOwner(bob) not found")
	}
	if gotByOwner.OwnerUsername != "bob" || gotByOwner.Collaborators[0] != aliceSub {
		t.Fatalf("RouteTable state mutated through caller copy: %+v", gotByOwner)
	}

	// Regression F4: ParseRouteTable rejects missing or null routes field without redundant unmarshal.
	for _, raw := range []string{`{}`, `{"schema":"anvil-bench-routes/v1"}`, `{"routes":null}`} {
		if _, err := ParseRouteTable([]byte(raw)); !errors.Is(err, ErrRoutesMalformed) {
			t.Fatalf("ParseRouteTable(%s) err = %v, want ErrRoutesMalformed", raw, err)
		}
	}

	// 2. Atomic ReloadRoutes(): valid -> updated -> malformed (fail closed) -> valid again.
	routesPath := filepath.Join(t.TempDir(), "routes.json")
	writeRoutes := func(routes []Route) {
		t.Helper()
		b, err := json.Marshal(RouteFile{Schema: RoutesSchemaVersion, Routes: routes})
		if err != nil {
			t.Fatalf("marshal routes: %v", err)
		}
		if err := os.WriteFile(routesPath, b, 0o600); err != nil {
			t.Fatalf("write routes: %v", err)
		}
	}
	writeRoutes([]Route{{
		SandboxID:      "alice",
		OwnerPrincipal: aliceSub,
		OwnerUsername:  "alice",
		Upstream:       aliceUp.URL,
	}})

	p := f.newProxy(t, nil, func(cfg *Config) {
		cfg.RoutesPath = routesPath
		cfg.WebSocketPathPrefix = "/gateway/ws"
	})

	// Alice works initially; Bob returns 404.
	r1 := newOriginRequest(http.MethodGet, "/")
	r1.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
	w1 := httptest.NewRecorder()
	p.ServeHTTP(w1, r1)
	if w1.Code != http.StatusOK || w1.Body.String() != "ok:alice" {
		t.Fatalf("initial alice status=%d body=%q", w1.Code, w1.Body.String())
	}

	// Reload adding Bob.
	writeRoutes([]Route{
		{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceUp.URL},
		{SandboxID: "bob", OwnerPrincipal: bobSub, OwnerUsername: "bob", Upstream: bobUp.URL},
	})
	if err := p.ReloadRoutes(); err != nil {
		t.Fatalf("ReloadRoutes valid: %v", err)
	}
	r2 := newOriginRequest(http.MethodGet, "/")
	r2.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, bobSub, "member", http.MethodGet, "/"))
	w2 := httptest.NewRecorder()
	p.ServeHTTP(w2, r2)
	if w2.Code != http.StatusOK || w2.Body.String() != "ok:bob" {
		t.Fatalf("reloaded bob status=%d body=%q", w2.Code, w2.Body.String())
	}

	// Corrupt routes.json -> ReloadRoutes fails closed and clears routes.
	if err := os.WriteFile(routesPath, []byte(`{corrupt`), 0o600); err != nil {
		t.Fatalf("corrupt routes: %v", err)
	}
	if err := p.ReloadRoutes(); !errors.Is(err, ErrRoutesMalformed) {
		t.Fatalf("ReloadRoutes corrupt err = %v, want ErrRoutesMalformed", err)
	}
	r3 := newOriginRequest(http.MethodGet, "/")
	r3.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
	w3 := httptest.NewRecorder()
	p.ServeHTTP(w3, r3)
	if w3.Code != http.StatusForbidden {
		t.Fatalf("corrupt routes status = %d, want 403", w3.Code)
	}

	// Restore valid routes for remaining edge checks.
	writeRoutes([]Route{{SandboxID: "alice", OwnerPrincipal: aliceSub, OwnerUsername: "alice", Upstream: aliceUp.URL}})
	if err := p.ReloadRoutes(); err != nil {
		t.Fatalf("ReloadRoutes restore: %v", err)
	}

	// 3. Unknown /_anvil/* route returns 404 (never proxied upstream).
	rUnknown := newOriginRequest(http.MethodGet, "/_anvil/unknown")
	rUnknown.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/unknown"))
	wUnknown := httptest.NewRecorder()
	p.ServeHTTP(wUnknown, rUnknown)
	if wUnknown.Code != http.StatusNotFound {
		t.Fatalf("unknown /_anvil route status = %d, want 404", wUnknown.Code)
	}

	// 4. Non-GET on /_anvil/mine returns 405.
	rPost := newOriginRequest(http.MethodPost, "/_anvil/mine")
	rPost.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodPost, "/_anvil/mine"))
	wPost := httptest.NewRecorder()
	p.ServeHTTP(wPost, rPost)
	if wPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /_anvil/mine status = %d, want 405", wPost.Code)
	}

	// 5. Duplicate __Host-roam-target cookie fails closed with 403.
	tok, err := f.hrtCodec.Sign(crypto.HRT1Claims{
		Sub:             aliceSub,
		Epoch:           testEpoch,
		PG:              1,
		TargetSandboxID: "alice",
		Exp:             f.currentNow().Unix() + 600,
	})
	if err != nil {
		t.Fatalf("sign hrt1: %v", err)
	}
	rDup := newOriginRequest(http.MethodGet, "/")
	rDup.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
	rDup.Header.Set("Cookie", fmt.Sprintf("%s=%s; %s=%s", crypto.HRT1CookieName, tok, crypto.HRT1CookieName, tok))
	wDup := httptest.NewRecorder()
	p.ServeHTTP(wDup, rDup)
	if wDup.Code != http.StatusForbidden {
		t.Fatalf("duplicate target cookie status = %d, want 403", wDup.Code)
	}

	// 6. Custom WS prefix rejects /chord and rejects non-websocket Upgrade: h2c.
	rWrongWS := newOriginRequest(http.MethodGet, "/chord")
	rWrongWS.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/chord"))
	rWrongWS.Header.Set("Connection", "Upgrade")
	rWrongWS.Header.Set("Upgrade", "websocket")
	wWrongWS := httptest.NewRecorder()
	p.ServeHTTP(wWrongWS, rWrongWS)
	if wWrongWS.Code != http.StatusForbidden {
		t.Fatalf("custom WS prefix /chord status = %d, want 403", wWrongWS.Code)
	}

	rH2C := newOriginRequest(http.MethodGet, "/gateway/ws")
	rH2C.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/gateway/ws"))
	rH2C.Header.Set("Connection", "Upgrade")
	rH2C.Header.Set("Upgrade", "h2c")
	wH2C := httptest.NewRecorder()
	p.ServeHTTP(wH2C, rH2C)
	if wH2C.Code != http.StatusForbidden {
		t.Fatalf("Upgrade: h2c status = %d, want 403", wH2C.Code)
	}
}
