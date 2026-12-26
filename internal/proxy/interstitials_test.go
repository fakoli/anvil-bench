package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fakoli/anvil-bench/internal/crypto"
)

var cspStyleNonceRe = regexp.MustCompile(`^default-src 'none'; style-src 'nonce-([A-Za-z0-9_-]{16,})'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'$`)

type stubProvisioner struct {
	resp ProvisionResponse
	err  error
}

func (s stubProvisioner) EnsureBench(_ context.Context, _ string) (ProvisionResponse, error) {
	return s.resp, s.err
}

func assertInterstitialHTMLContract(t *testing.T, rr *httptest.ResponseRecorder, wantStatus int) string {
	t.Helper()

	if rr.Code != wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", rr.Code, wantStatus, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/html; charset=utf-8", ct)
	}
	if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	if nosniff := rr.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", nosniff)
	}
	wantRP := "no-referrer"
	if wantStatus == http.StatusOK {
		wantRP = "same-origin"
	}
	if rp := rr.Header().Get("Referrer-Policy"); rp != wantRP {
		t.Fatalf("Referrer-Policy = %q, want %q", rp, wantRP)
	}
	if vary := rr.Header().Get("Vary"); !strings.Contains(strings.ToLower(vary), "accept") {
		t.Fatalf("Vary = %q, want Accept", vary)
	}

	csp := rr.Header().Get("Content-Security-Policy")
	m := cspStyleNonceRe.FindStringSubmatch(csp)
	if len(m) != 2 {
		t.Fatalf("CSP = %q, did not match strict nonce-CSP contract", csp)
	}
	nonce := m[1]

	body := rr.Body.String()
	lowerBody := strings.ToLower(body)

	if !strings.Contains(body, `<style nonce="`+nonce+`">`) {
		t.Fatalf("HTML missing matching <style nonce=%q>", nonce)
	}
	for _, forbidden := range []string{
		"http-equiv=\"refresh\"",
		"http-equiv='refresh'",
		"<script",
		"http://",
		"https://",
		"zgotmplz",
		`{"error":`,
		"goroutine ",
		"127.0.0.1",
		"human:",
	} {
		if strings.Contains(lowerBody, forbidden) {
			t.Fatalf("HTML unexpectedly contains forbidden substring %q", forbidden)
		}
	}

	// Verify Vellum Drafting daylight and Blueprint Night dark palettes + accessibility CSS tokens.
	for _, requiredToken := range []string{
		"#0e1b2a",
		"#f0f4f8",
		"#fafcfe",
		"#b83226",
		"#0f766e",
		"prefers-color-scheme: dark",
		"#09121d",
		"#0d1826",
		"#122133",
		"min-height: 44px",
		"3px solid var(--focus-amber)",
		".btn-primary:hover",
		".btn-secondary:hover",
		"prefers-reduced-motion: reduce",
	} {
		if !strings.Contains(body, requiredToken) {
			t.Fatalf("HTML missing required Vellum/accessibility token %q", requiredToken)
		}
	}

	return nonce
}

func assertStructuredJSONError(t *testing.T, rr *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rr.Code != wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", rr.Code, wantStatus, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want application/json; charset=utf-8", ct)
	}
	var payload map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid JSON error body %q: %v", rr.Body.String(), err)
	}
	if payload["error"] != wantCode {
		t.Fatalf("JSON error code = %q, want %q (body=%s)", payload["error"], wantCode, rr.Body.String())
	}
	if payload["message"] == "" {
		t.Fatalf("JSON error message is empty (body=%s)", rr.Body.String())
	}
}

func TestAcceptsHTMLNegotiation(t *testing.T) {
	tests := []struct {
		name    string
		accepts []string
		upgrade bool
		want    bool
	}{
		{name: "empty header preserves JSON", accepts: nil, want: false},
		{name: "wildcard only preserves JSON", accepts: []string{"*/*"}, want: false},
		{name: "application json only", accepts: []string{"application/json"}, want: false},
		{name: "json with wildcard fallback", accepts: []string{"application/json, */*;q=0.8"}, want: false},
		{name: "plain text only", accepts: []string{"text/plain"}, want: false},
		{name: "text wildcard does not select HTML", accepts: []string{"text/*"}, want: false},
		{name: "explicit text html only", accepts: []string{"text/html"}, want: true},
		{name: "standard browser header", accepts: []string{"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"}, want: true},
		{name: "text html beats equal wildcard by specificity", accepts: []string{"text/html, */*"}, want: true},
		{name: "equal explicit html and json preserves JSON", accepts: []string{"text/html, application/json"}, want: false},
		{name: "html weighted above json", accepts: []string{"text/html;q=0.9, application/json;q=0.8"}, want: true},
		{name: "json weighted above html", accepts: []string{"text/html;q=0.8, application/json;q=0.9"}, want: false},
		{name: "json default 1.0 beats html 0.5", accepts: []string{"application/json, text/html;q=0.5"}, want: false},
		{name: "wildcard weighted above html", accepts: []string{"text/html;q=0.5, */*;q=0.9"}, want: false},
		{name: "explicit html q=0 rejected", accepts: []string{"text/html;q=0, */*;q=0.8"}, want: false},
		{name: "explicit json q=0 allows html over wildcard", accepts: []string{"text/html;q=0.5, application/json;q=0, */*;q=0.9"}, want: true},
		{name: "extra media parameters skipped", accepts: []string{"text/html;charset=utf-8;q=0.7, application/json;q=0.4"}, want: true},
		{name: "case insensitive media type and Q", accepts: []string{"TEXT/HTML ; Q=0.8 , Application/JSON ; q=0.2"}, want: true},
		{name: "smallest valid non-zero q", accepts: []string{"text/html;q=0.001"}, want: true},
		{name: "invalid q above 1 ignored", accepts: []string{"text/html;q=1.5"}, want: false},
		{name: "invalid q negative ignored", accepts: []string{"text/html;q=-0.2"}, want: false},
		{name: "invalid q non-numeric ignored", accepts: []string{"text/html;q=abc"}, want: false},
		{name: "invalid q too many decimals ignored", accepts: []string{"text/html;q=0.1234"}, want: false},
		{name: "duplicate q parameter ignored", accepts: []string{"text/html;q=0.8;q=0.9"}, want: false},
		{name: "multiple Accept header lines combined", accepts: []string{"text/html;q=0.9", "application/json;q=0.5"}, want: true},
		{name: "websocket upgrade never gets HTML", accepts: []string{"text/html"}, upgrade: true, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := newOriginRequest(http.MethodGet, "/")
			for _, a := range tc.accepts {
				req.Header.Add("Accept", a)
			}
			if tc.upgrade {
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "websocket")
			}
			if got := acceptsHTML(req); got != tc.want {
				t.Fatalf("acceptsHTML(%v, upgrade=%v) = %v, want %v", tc.accepts, tc.upgrade, got, tc.want)
			}
		})
	}
}

func TestCrossSiteSwitchAndJoinConfirmationInterstitials(t *testing.T) {
	f := newTestFixture(t, 128)
	aliceUp, _ := startCaptureUpstream(t, "alice")
	bobUp, _ := startCaptureUpstream(t, "bob")
	opUp, _ := startCaptureUpstream(t, "operator")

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
			Collaborators:  []string{aliceSub},
		},
		{
			SandboxID:      "operator",
			OwnerPrincipal: operatorSub,
			OwnerUsername:  "operator",
			Upstream:       opUp.URL,
			AdminOnly:      true,
		},
	}, nil)

	const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

	t.Run("cross-site GET /_anvil/switch renders Vellum HTML confirmation without cookie", func(t *testing.T) {
		req := newOriginRequest(http.MethodGet, "/_anvil/switch/bob")
		req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/switch/bob"))
		req.Header.Set("Accept", browserAccept)
		req.Header.Set("Sec-Fetch-Site", "cross-site")

		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)

		nonce1 := assertInterstitialHTMLContract(t, rr, http.StatusOK)
		if cookies := rr.Result().Cookies(); len(cookies) != 0 {
			t.Fatalf("cross-site GET switch must NEVER mint cookies, got %+v", cookies)
		}
		body := rr.Body.String()
		if !strings.Contains(body, `method="POST" action="/_anvil/switch/bob"`) {
			t.Fatalf("switch confirmation missing safe same-origin POST form: %s", body)
		}
		if strings.Contains(body, `name="confirm"`) {
			t.Fatalf("switch confirmation should not include unused hidden confirm input")
		}
		if !strings.Contains(body, `href="/#benches"`) || !strings.Contains(body, "Back to Benches") {
			t.Fatalf("switch confirmation missing Back to Benches link")
		}
		if !strings.Contains(body, "Continue to @bob&#39;s bench?") && !strings.Contains(body, "Continue to @bob's bench?") {
			t.Fatalf("switch confirmation missing target owner heading")
		}

		// Second request must mint a fresh per-response cryptographic nonce.
		req2 := newOriginRequest(http.MethodGet, "/_anvil/switch/bob")
		req2.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/switch/bob"))
		req2.Header.Set("Accept", browserAccept)
		req2.Header.Set("Sec-Fetch-Site", "cross-site")
		rr2 := httptest.NewRecorder()
		p.ServeHTTP(rr2, req2)
		nonce2 := assertInterstitialHTMLContract(t, rr2, http.StatusOK)
		if nonce1 == nonce2 {
			t.Fatalf("expected distinct per-response CSP nonces, both were %q", nonce1)
		}
	})

	t.Run("cross-site GET /_anvil/join renders Vellum HTML confirmation without cookie or visible token leak", func(t *testing.T) {
		const invTok = "inv_secret_tok_88"
		target := "/_anvil/join/bob/" + invTok
		req := newOriginRequest(http.MethodGet, target)
		req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, target))
		req.Header.Set("Accept", browserAccept)
		req.Header.Set("Sec-Fetch-Site", "cross-site")

		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)

		assertInterstitialHTMLContract(t, rr, http.StatusOK)
		if cookies := rr.Result().Cookies(); len(cookies) != 0 {
			t.Fatalf("cross-site GET join must NEVER mint cookies, got %+v", cookies)
		}
		body := rr.Body.String()
		wantFormAction := `method="POST" action="/_anvil/join/bob/` + invTok + `"`
		if !strings.Contains(body, wantFormAction) {
			t.Fatalf("join confirmation missing safe same-origin POST form: %s", body)
		}
		if !strings.Contains(body, `href="/#benches"`) || !strings.Contains(body, "Back to Benches") {
			t.Fatalf("join confirmation missing Back to Benches link")
		}
		// Token should appear ONLY inside the form action, never echoed in visible copy.
		if strings.Count(body, invTok) != 1 {
			t.Fatalf("expected invite token to appear only in form action (count=1), got %d", strings.Count(body, invTok))
		}
	})

	t.Run("same-site, empty Fetch-Metadata, Referer, or Origin also block auto-cookie and show confirmation", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			hdrs map[string]string
		}{
			{name: "Origin mismatch", hdrs: map[string]string{"Origin": "https://external.example.org"}},
			{name: "Referer mismatch", hdrs: map[string]string{"Referer": "https://external.example.org/thread/42"}},
			{name: "Sec-Fetch-Site same-site", hdrs: map[string]string{"Sec-Fetch-Site": "same-site"}},
			{name: "empty Sec-Fetch-Site Origin and Referer", hdrs: map[string]string{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for _, target := range []string{"/_anvil/switch/bob", "/_anvil/join/bob/inv_meta_check"} {
					req := newOriginRequest(http.MethodGet, target)
					req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, target))
					req.Header.Set("Accept", browserAccept)
					for k, v := range tc.hdrs {
						req.Header.Set(k, v)
					}

					rr := httptest.NewRecorder()
					p.ServeHTTP(rr, req)
					assertInterstitialHTMLContract(t, rr, http.StatusOK)
					if len(rr.Result().Cookies()) != 0 {
						t.Fatalf("%s on %s unexpectedly minted cookie on GET", tc.name, target)
					}

					// Non-HTML caller on same-site or headerless request receives 403 JSON without cookie.
					apiReq := newOriginRequest(http.MethodGet, target)
					apiReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, target))
					apiReq.Header.Set("Accept", "application/json")
					for k, v := range tc.hdrs {
						apiReq.Header.Set(k, v)
					}
					apiRR := httptest.NewRecorder()
					p.ServeHTTP(apiRR, apiReq)
					assertStructuredJSONError(t, apiRR, http.StatusForbidden, errCodeCrossSiteConfirmationRequired)
					if len(apiRR.Result().Cookies()) != 0 {
						t.Fatalf("%s non-HTML on %s unexpectedly minted cookie", tc.name, target)
					}
				}
			})
		}
	})

	t.Run("same-origin confirmation POST mints cookie and completes handoff", func(t *testing.T) {
		// Switch POST.
		postSwitch := newOriginRequest(http.MethodPost, "/_anvil/switch/bob")
		postSwitch.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodPost, "/_anvil/switch/bob"))
		postSwitch.Header.Set("Origin", testPublicOrigin)
		postSwitch.Header.Set("Sec-Fetch-Site", "same-origin")
		rrSwitch := httptest.NewRecorder()
		p.ServeHTTP(rrSwitch, postSwitch)
		if rrSwitch.Code != http.StatusOK {
			t.Fatalf("POST switch status = %d, want 200; body=%s", rrSwitch.Code, rrSwitch.Body.String())
		}
		cookies := rrSwitch.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != crypto.HRT1CookieName || !cookies[0].HttpOnly || !cookies[0].Secure {
			t.Fatalf("POST switch expected valid __Host-roam-target cookie, got %+v", cookies)
		}

		// Join POST.
		const joinTarget = "/_anvil/join/bob/inv_confirm_42"
		postJoin := newOriginRequest(http.MethodPost, joinTarget)
		postJoin.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodPost, joinTarget))
		postJoin.Header.Set("Origin", testPublicOrigin)
		postJoin.Header.Set("Sec-Fetch-Site", "same-origin")
		rrJoin := httptest.NewRecorder()
		p.ServeHTTP(rrJoin, postJoin)
		if rrJoin.Code != http.StatusOK {
			t.Fatalf("POST join status = %d, want 200; body=%s", rrJoin.Code, rrJoin.Body.String())
		}
		joinCookies := rrJoin.Result().Cookies()
		if len(joinCookies) != 1 || joinCookies[0].Name != crypto.HRT1CookieName {
			t.Fatalf("POST join expected __Host-roam-target cookie, got %+v", joinCookies)
		}
		if !strings.Contains(rrJoin.Body.String(), "/_pi-roam/sign-in/anvil-connect/redeem?token=inv_confirm_42") {
			t.Fatalf("POST join handoff missing redeem URL: %s", rrJoin.Body.String())
		}
	})

	t.Run("cross-site or forged POST is rejected 403 without cookie", func(t *testing.T) {
		badPosts := []struct {
			name   string
			origin string
			sfs    string
		}{
			{name: "cross-site fetch metadata", origin: "https://evil.example.org", sfs: "cross-site"},
			{name: "null origin from no-referrer rejected even with same-origin sfs", origin: "null", sfs: "same-origin"},
			{name: "same-site sibling origin rejected on POST", origin: "https://runtime.bench.example.test", sfs: "same-site"},
			{name: "mismatched origin with same-origin header", origin: "https://evil.example.org", sfs: "same-origin"},
			{name: "missing both Origin and Sec-Fetch-Site", origin: "", sfs: ""},
		}
		for _, tc := range badPosts {
			t.Run(tc.name, func(t *testing.T) {
				req := newOriginRequest(http.MethodPost, "/_anvil/join/bob/inv_forged_1")
				req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodPost, "/_anvil/join/bob/inv_forged_1"))
				if tc.origin != "" {
					req.Header.Set("Origin", tc.origin)
				}
				if tc.sfs != "" {
					req.Header.Set("Sec-Fetch-Site", tc.sfs)
				}
				rr := httptest.NewRecorder()
				p.ServeHTTP(rr, req)
				assertStructuredJSONError(t, rr, http.StatusForbidden, errCodeCrossSiteForbidden)
				if len(rr.Result().Cookies()) != 0 {
					t.Fatalf("forged POST must never mint cookies")
				}
			})
		}
	})

	t.Run("non-HTML API callers on cross-site switch or join receive 403 JSON without cookie", func(t *testing.T) {
		for _, path := range []string{"/_anvil/switch/bob", "/_anvil/join/bob/inv_api_1"} {
			for _, accept := range []string{"", "*/*", "application/json", "text/html;q=0.4, application/json;q=0.9"} {
				req := newOriginRequest(http.MethodGet, path)
				req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, path))
				req.Header.Set("Sec-Fetch-Site", "cross-site")
				if accept != "" {
					req.Header.Set("Accept", accept)
				}
				rr := httptest.NewRecorder()
				p.ServeHTTP(rr, req)
				assertStructuredJSONError(t, rr, http.StatusForbidden, errCodeCrossSiteConfirmationRequired)
				if len(rr.Result().Cookies()) != 0 {
					t.Fatalf("non-HTML cross-site %s minted cookie", path)
				}
			}
		}
	})

	t.Run("unauthorized or unknown cross-site targets return 403/404 recovery page, never confirmation form", func(t *testing.T) {
		// admin_only join -> 403 recovery HTML.
		reqAdmin := newOriginRequest(http.MethodGet, "/_anvil/join/operator/tok123")
		reqAdmin.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, operatorSub, "admin", http.MethodGet, "/_anvil/join/operator/tok123"))
		reqAdmin.Header.Set("Accept", browserAccept)
		reqAdmin.Header.Set("Sec-Fetch-Site", "cross-site")
		rrAdmin := httptest.NewRecorder()
		p.ServeHTTP(rrAdmin, reqAdmin)
		assertInterstitialHTMLContract(t, rrAdmin, http.StatusForbidden)
		if strings.Contains(rrAdmin.Body.String(), "<form") {
			t.Fatal("403 admin_only response must not include confirmation form")
		}

		// unknown sandbox -> 404 recovery HTML.
		reqMissing := newOriginRequest(http.MethodGet, "/_anvil/switch/no-such-bench")
		reqMissing.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/switch/no-such-bench"))
		reqMissing.Header.Set("Accept", browserAccept)
		reqMissing.Header.Set("Sec-Fetch-Site", "cross-site")
		rrMissing := httptest.NewRecorder()
		p.ServeHTTP(rrMissing, reqMissing)
		assertInterstitialHTMLContract(t, rrMissing, http.StatusNotFound)
		if strings.Contains(rrMissing.Body.String(), "<form") {
			t.Fatal("404 response must not include confirmation form")
		}
	})

	t.Run("query parameters on cross-site switch cannot inject open redirects into form action", func(t *testing.T) {
		target := "/_anvil/switch/bob?next=https://evil.example.org/phish"
		req := newOriginRequest(http.MethodGet, target)
		req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, target))
		req.Header.Set("Accept", browserAccept)
		req.Header.Set("Sec-Fetch-Site", "cross-site")

		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		assertInterstitialHTMLContract(t, rr, http.StatusOK)
		body := rr.Body.String()
		if strings.Contains(body, "evil.example.org") {
			t.Fatalf("untrusted query redirect leaked into interstitial HTML")
		}
		if !strings.Contains(body, `action="/_anvil/switch/bob"`) {
			t.Fatalf("expected canonical form action /_anvil/switch/bob")
		}
	})
}

func TestInterstitialXSSEscapingAndOpenRedirectGuards(t *testing.T) {
	t.Run("isSafeRelativePath rejects open redirects and traversal", func(t *testing.T) {
		bad := []string{
			"",
			"relative/path",
			"//evil.example.org/steal",
			`/\evil.example.org/steal`,
			"https://evil.example.org/steal",
			"http://bench.example.test/steal",
			"javascript:alert(1)",
			"/a/../b",
			"/a/%2e%2e/b",
			"/a%2fb",
			"/ok\r\nX-Injected: 1",
			"/ok\x00null",
			`/a\b`,
		}
		for _, candidate := range bad {
			if isSafeRelativePath(candidate) {
				t.Fatalf("isSafeRelativePath(%q) = true, want false", candidate)
			}
		}

		good := []string{
			"/",
			"/#benches",
			"/_anvil/mine",
			"/_anvil/switch/bob",
			"/_anvil/join/bob/inv_token_99",
			"/_pi-roam/sign-in/anvil-connect/redeem?token=inv_token_99",
		}
		for _, candidate := range good {
			if !isSafeRelativePath(candidate) {
				t.Fatalf("isSafeRelativePath(%q) = false, want true", candidate)
			}
		}
	})

	t.Run("renderConfirmInterstitial rejects unsafe form actions fail closed", func(t *testing.T) {
		for _, badAction := range []string{
			"//evil.example.org/steal",
			"https://evil.example.org/steal",
			"javascript:alert(1)",
			"/_anvil/switch/../admin",
		} {
			_, _, err := renderConfirmInterstitial(confirmPageData{
				PageTitle:   "Confirm",
				StampLabel:  "CONFIRM",
				StampClass:  "stamp-amber",
				Heading:     "Confirm",
				Summary:     "Summary",
				TargetOwner: "@bob",
				SandboxID:   "bob",
				ActionKind:  "Switch",
				FormAction:  badAction,
				SubmitLabel: "Continue",
				BackHref:    backToBenchesHref,
				BackLabel:   "Back to Benches",
			})
			if err == nil {
				t.Fatalf("renderConfirmInterstitial accepted unsafe FormAction %q", badAction)
			}
		}
	})

	t.Run("html/template escapes XSS payloads in dynamic confirmation fields", func(t *testing.T) {
		xssOwner := `@bob"><script>alert(1)</script><img src=x onerror=alert(2)>`
		xssSandbox := `bob' onclick='alert(3)`
		body, nonce, err := renderConfirmInterstitial(confirmPageData{
			PageTitle:   `<script>evil()</script>`,
			StampLabel:  "CONFIRM SWITCH",
			StampClass:  "stamp-amber",
			Heading:     "Continue to " + xssOwner,
			Summary:     `Payload <b>bold</b> & "quotes"`,
			TargetOwner: xssOwner,
			SandboxID:   xssSandbox,
			ActionKind:  "Switch",
			FormAction:  "/_anvil/switch/bob",
			SubmitLabel: `Continue <script>x</script>`,
			BackHref:    "//evil.example.org/open-redirect", // must fall back safely to /#benches
			BackLabel:   "Back to Benches",
		})
		if err != nil {
			t.Fatalf("renderConfirmInterstitial: %v", err)
		}
		if nonce == "" {
			t.Fatal("expected generated nonce")
		}
		htmlStr := string(body)
		for _, rawTag := range []string{"<script>", "<img ", "evil.example.org"} {
			if strings.Contains(htmlStr, rawTag) {
				t.Fatalf("rendered HTML contained unescaped payload %q", rawTag)
			}
		}
		for _, escaped := range []string{
			`&lt;script&gt;alert(1)&lt;/script&gt;`,
			`&lt;img src=x onerror=alert(2)&gt;`,
			`bob&#39; onclick=&#39;alert(3)`,
		} {
			if !strings.Contains(htmlStr, escaped) {
				t.Fatalf("expected HTML-escaped payload %q in body", escaped)
			}
		}
		if !strings.Contains(htmlStr, `href="/#benches"`) {
			t.Fatalf("expected unsafe BackHref to fall back to /#benches")
		}
	})

	t.Run("safeRetryHref preserves percent-encoded delimiters and falls back safely", func(t *testing.T) {
		tests := []struct {
			name string
			req  *http.Request
			want string
		}{
			{
				name: "encoded hash question percent preserved",
				req:  httptest.NewRequest(http.MethodGet, "/files/c%23-notes%3F100%25", nil),
				want: "/files/c%23-notes%3F100%25",
			},
			{
				name: "decoded special characters re-escaped",
				req:  &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/files/c#notes?100%"}},
				want: "/files/c%23notes%3F100%25",
			},
			{
				name: "POST falls back to benches",
				req:  httptest.NewRequest(http.MethodPost, "/workspace", nil),
				want: backToBenchesHref,
			},
			{
				name: "anvil switch falls back to benches",
				req:  httptest.NewRequest(http.MethodGet, "/_anvil/switch/bob", nil),
				want: backToBenchesHref,
			},
			{
				name: "percent-encoded anvil switch falls back to benches",
				req:  httptest.NewRequest(http.MethodGet, "/%5Fanvil/switch/bob", nil),
				want: backToBenchesHref,
			},
			{
				name: "percent-encoded anvil join falls back to benches",
				req:  httptest.NewRequest(http.MethodGet, "/%5fanvil/join/bob/inv_tok_1", nil),
				want: backToBenchesHref,
			},
			{
				name: "percent-encoded anvil root falls back to benches",
				req:  httptest.NewRequest(http.MethodGet, "/%5Fanvil", nil),
				want: backToBenchesHref,
			},
			{
				name: "anvil mine allowed",
				req:  httptest.NewRequest(http.MethodGet, RouteMine, nil),
				want: RouteMine,
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if got := safeRetryHref(tc.req); got != tc.want {
					t.Fatalf("safeRetryHref() = %q, want %q", got, tc.want)
				}
			})
		}
	})

	t.Run("malicious switch and join URLs fail closed with 400", func(t *testing.T) {
		f := newTestFixture(t, 128)
		bobUp, _ := startCaptureUpstream(t, "bob")
		p := f.newProxy(t, []Route{{
			SandboxID:      "bob",
			OwnerPrincipal: bobSub,
			OwnerUsername:  "bob",
			Upstream:       bobUp.URL,
		}}, nil)

		badPaths := []string{
			"/_anvil/switch/<script>alert(1)</script>",
			"/_anvil/join/bob/tok%22%3e%3cscript%3e",
			"/_anvil/join/bob/extra/segment",
		}
		for _, badPath := range badPaths {
			req := newOriginRequest(http.MethodGet, badPath)
			req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, badPath))
			req.Header.Set("Accept", "text/html")
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			rr := httptest.NewRecorder()
			p.ServeHTTP(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("path %q status = %d, want 400", badPath, rr.Code)
			}
			if len(rr.Result().Cookies()) != 0 {
				t.Fatalf("path %q minted cookie", badPath)
			}
		}
	})
}

func TestErrorRecoveryPagesAndJSONPreservation(t *testing.T) {
	const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

	t.Run("403 HTML recovery pages vs JSON preservation", func(t *testing.T) {
		f := newTestFixture(t, 128)
		aliceUp, _ := startCaptureUpstream(t, "alice")
		p := f.newProxy(t, []Route{{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       aliceUp.URL,
		}}, nil)
		p.AddRevocation(bobSub, "", f.currentNow().Add(10*time.Minute), "internal-secret-reason-do-not-leak")

		cases := []struct {
			name     string
			sub      string
			path     string
			wantCode string
			wantCopy string
		}{
			{
				name:     "blocked direct invite path",
				sub:      aliceSub,
				path:     "/_pi-roam/invite/secret-tok",
				wantCode: "blocked_path",
				wantCopy: "This link cannot be opened directly",
			},
			{
				name:     "revoked principal",
				sub:      bobSub,
				path:     "/",
				wantCode: "revoked",
				wantCopy: "Access to this bench has been revoked",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				// Browser -> Vellum 403 HTML.
				htmlReq := newOriginRequest(http.MethodGet, tc.path)
				htmlReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, tc.sub, "member", http.MethodGet, tc.path))
				htmlReq.Header.Set("Accept", browserAccept)
				htmlRR := httptest.NewRecorder()
				p.ServeHTTP(htmlRR, htmlReq)

				assertInterstitialHTMLContract(t, htmlRR, http.StatusForbidden)
				if !strings.Contains(htmlRR.Body.String(), tc.wantCopy) {
					t.Fatalf("403 HTML missing expected copy %q", tc.wantCopy)
				}
				if strings.Contains(htmlRR.Body.String(), "internal-secret-reason-do-not-leak") {
					t.Fatal("403 HTML leaked internal revocation reason")
				}
				if !strings.Contains(htmlRR.Body.String(), `href="/#benches"`) {
					t.Fatal("403 HTML missing Back to Benches recovery link")
				}

				// Non-HTML callers -> structured JSON.
				for _, accept := range []string{"", "*/*", "application/json", "text/html;q=0.5, application/json;q=0.9"} {
					apiReq := newOriginRequest(http.MethodGet, tc.path)
					apiReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, tc.sub, "member", http.MethodGet, tc.path))
					if accept != "" {
						apiReq.Header.Set("Accept", accept)
					}
					apiRR := httptest.NewRecorder()
					p.ServeHTTP(apiRR, apiReq)
					assertStructuredJSONError(t, apiRR, http.StatusForbidden, tc.wantCode)
				}
			})
		}
	})

	t.Run("404 HTML recovery pages vs JSON preservation", func(t *testing.T) {
		f := newTestFixture(t, 128)
		missingRoutes := filepath.Join(t.TempDir(), "does-not-exist.json")
		pMissing := f.newProxy(t, nil, func(cfg *Config) {
			cfg.RoutesPath = missingRoutes
		})

		// Missing routes.json -> 404 HTML for browser without leaking filesystem path.
		reqMissing := newOriginRequest(http.MethodGet, "/")
		reqMissing.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
		reqMissing.Header.Set("Accept", browserAccept)
		rrMissing := httptest.NewRecorder()
		pMissing.ServeHTTP(rrMissing, reqMissing)
		assertInterstitialHTMLContract(t, rrMissing, http.StatusNotFound)
		if strings.Contains(rrMissing.Body.String(), missingRoutes) {
			t.Fatal("404 HTML leaked internal routes.json filesystem path")
		}
		if !strings.Contains(rrMissing.Body.String(), "Bench directory is not ready yet") {
			t.Fatal("404 HTML missing plain-language directory message")
		}

		// Unknown /_anvil route and ungranted caller.
		pEmpty := f.newProxy(t, []Route{}, func(cfg *Config) {
			cfg.Provisioner = stubProvisioner{resp: ProvisionResponse{Status: "ungranted"}}
		})

		reqUnknown := newOriginRequest(http.MethodGet, "/_anvil/nope")
		reqUnknown.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/nope"))
		reqUnknown.Header.Set("Accept", browserAccept)
		rrUnknown := httptest.NewRecorder()
		pEmpty.ServeHTTP(rrUnknown, reqUnknown)
		assertInterstitialHTMLContract(t, rrUnknown, http.StatusNotFound)
		if !strings.Contains(rrUnknown.Body.String(), "That Anvil Bench link does not exist") {
			t.Fatal("404 HTML missing unknown control route copy")
		}

		reqUngranted := newOriginRequest(http.MethodGet, "/")
		reqUngranted.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, charlieSub, "member", http.MethodGet, "/"))
		reqUngranted.Header.Set("Sec-Fetch-Site", "same-origin")
		reqUngranted.Header.Set("Accept", browserAccept)
		rrUngranted := httptest.NewRecorder()
		pEmpty.ServeHTTP(rrUngranted, reqUngranted)
		assertInterstitialHTMLContract(t, rrUngranted, http.StatusNotFound)
		if !strings.Contains(rrUngranted.Body.String(), "No bench is assigned to your account") {
			t.Fatal("404 HTML missing ungranted bench copy")
		}

		// API caller gets JSON 404.
		reqAPI := newOriginRequest(http.MethodGet, "/_anvil/nope")
		reqAPI.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_anvil/nope"))
		reqAPI.Header.Set("Accept", "application/json")
		rrAPI := httptest.NewRecorder()
		pEmpty.ServeHTTP(rrAPI, reqAPI)
		assertStructuredJSONError(t, rrAPI, http.StatusNotFound, "unknown_control_route")
	})

	t.Run("503 HTML recovery pages for replay saturation and provisioner failure vs JSON preservation", func(t *testing.T) {
		// 1. Replay cache saturation -> 503 with Retry-After: 5.
		fSat := newTestFixture(t, 1)
		aliceUp, _ := startCaptureUpstream(t, "alice")
		pSat := fSat.newProxy(t, []Route{{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       aliceUp.URL,
		}}, nil)

		// Fill the single replay slot.
		fillReq := newOriginRequest(http.MethodGet, "/fill")
		fillReq.Header.Set(crypto.ACAI1HeaderName, fSat.signACAI(t, aliceSub, "member", http.MethodGet, "/fill"))
		fillRR := httptest.NewRecorder()
		pSat.ServeHTTP(fillRR, fillReq)
		if fillRR.Code != http.StatusOK {
			t.Fatalf("fill status = %d, want 200", fillRR.Code)
		}

		// Browser hits 503 replay_cache_full -> Vellum HTML, Retry-After preserved, ZERO meta-refresh.
		html503Req := newOriginRequest(http.MethodGet, "/workspace")
		html503Req.Header.Set(crypto.ACAI1HeaderName, fSat.signACAI(t, aliceSub, "member", http.MethodGet, "/workspace"))
		html503Req.Header.Set("Accept", browserAccept)
		html503RR := httptest.NewRecorder()
		pSat.ServeHTTP(html503RR, html503Req)

		assertInterstitialHTMLContract(t, html503RR, http.StatusServiceUnavailable)
		if ra := html503RR.Header().Get("Retry-After"); ra != "5" {
			t.Fatalf("503 Retry-After = %q, want 5", ra)
		}
		if !strings.Contains(html503RR.Body.String(), "Bench proxy is temporarily busy") {
			t.Fatal("503 HTML missing replay saturation copy")
		}
		if !strings.Contains(html503RR.Body.String(), `href="/workspace"`) {
			t.Fatal("503 HTML missing safe manual retry link to /workspace")
		}

		// Browser hits 503 replay_cache_full on encoded delimiter path -> preserves %23/%3F/%25 encoding.
		const encodedTarget = "/files/c%23-notes%3Fv%251"
		htmlEncReq := newOriginRequest(http.MethodGet, encodedTarget)
		htmlEncReq.Header.Set(crypto.ACAI1HeaderName, fSat.signACAI(t, aliceSub, "member", http.MethodGet, encodedTarget))
		htmlEncReq.Header.Set("Accept", browserAccept)
		htmlEncRR := httptest.NewRecorder()
		pSat.ServeHTTP(htmlEncRR, htmlEncReq)
		assertInterstitialHTMLContract(t, htmlEncRR, http.StatusServiceUnavailable)
		if !strings.Contains(htmlEncRR.Body.String(), `href="/files/c%23-notes%3Fv%251"`) {
			t.Fatalf("503 HTML corrupted encoded retry href; body=%s", htmlEncRR.Body.String())
		}

		// Browser hits 503 on percent-encoded /%5Fanvil/switch/bob -> must NOT render switch as retry href.
		encSwitchReq := newOriginRequest(http.MethodGet, "/%5Fanvil/switch/bob")
		encSwitchReq.Header.Set(crypto.ACAI1HeaderName, fSat.signACAI(t, aliceSub, "member", http.MethodGet, "/%5Fanvil/switch/bob"))
		encSwitchReq.Header.Set("Accept", browserAccept)
		encSwitchRR := httptest.NewRecorder()
		pSat.ServeHTTP(encSwitchRR, encSwitchReq)
		assertInterstitialHTMLContract(t, encSwitchRR, http.StatusServiceUnavailable)
		encSwitchBody := encSwitchRR.Body.String()
		if strings.Contains(encSwitchBody, "/%5Fanvil/switch/bob") || strings.Contains(encSwitchBody, "/_anvil/switch/bob") {
			t.Fatalf("503 HTML leaked percent-encoded /_anvil/switch/ path into retry link; body=%s", encSwitchBody)
		}
		if !strings.Contains(encSwitchBody, `<a class="btn btn-primary" href="/#benches">Back to Benches</a>`) {
			t.Fatalf("503 percent-encoded /_anvil/switch/ should fall back to Back to Benches; body=%s", encSwitchBody)
		}

		// Browser hits 503 on non-GET POST -> primary action relabeled Back to Benches (not Try again).
		post503Req := newOriginRequest(http.MethodPost, "/workspace")
		post503Req.Header.Set(crypto.ACAI1HeaderName, fSat.signACAI(t, aliceSub, "member", http.MethodPost, "/workspace"))
		post503Req.Header.Set("Accept", browserAccept)
		post503RR := httptest.NewRecorder()
		pSat.ServeHTTP(post503RR, post503Req)
		assertInterstitialHTMLContract(t, post503RR, http.StatusServiceUnavailable)
		post503Body := post503RR.Body.String()
		if !strings.Contains(post503Body, `<a class="btn btn-primary" href="/#benches">Back to Benches</a>`) {
			t.Fatalf("503 POST fallback primary button should be Back to Benches; body=%s", post503Body)
		}
		if !strings.Contains(post503Body, `<a class="btn btn-secondary" href="/_anvil/mine">Open my bench</a>`) {
			t.Fatalf("503 POST fallback missing secondary Open my bench link")
		}
		if strings.Contains(post503Body, `>Try again<`) {
			t.Fatalf("503 POST fallback should not label /#benches as Try again")
		}

		// API caller hits 503 replay_cache_full -> structured JSON.
		json503Req := newOriginRequest(http.MethodGet, "/workspace")
		json503Req.Header.Set(crypto.ACAI1HeaderName, fSat.signACAI(t, aliceSub, "member", http.MethodGet, "/workspace"))
		json503Req.Header.Set("Accept", "application/json")
		json503RR := httptest.NewRecorder()
		pSat.ServeHTTP(json503RR, json503Req)
		assertStructuredJSONError(t, json503RR, http.StatusServiceUnavailable, "replay_cache_full")

		// 2. Provisioner socket error -> 503 HTML without leaking internal dial error string.
		fProv := newTestFixture(t, 128)
		pProv := fProv.newProxy(t, []Route{}, func(cfg *Config) {
			cfg.Provisioner = stubProvisioner{
				err: errors.New("dial unix /run/anvil-bench/provision.sock: secret-internal-err"),
			}
		})
		provReq := newOriginRequest(http.MethodGet, "/")
		provReq.Header.Set(crypto.ACAI1HeaderName, fProv.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
		provReq.Header.Set("Sec-Fetch-Site", "same-origin")
		provReq.Header.Set("Accept", browserAccept)
		provRR := httptest.NewRecorder()
		pProv.ServeHTTP(provRR, provReq)

		assertInterstitialHTMLContract(t, provRR, http.StatusServiceUnavailable)
		if strings.Contains(provRR.Body.String(), "provision.sock") || strings.Contains(provRR.Body.String(), "secret-internal-err") {
			t.Fatal("503 HTML leaked internal provisioner error details")
		}
		if !strings.Contains(provRR.Body.String(), "Bench startup service is temporarily unavailable") {
			t.Fatal("503 HTML missing provisioner unavailable copy")
		}
	})

	t.Run("malformed routes.json renders 403 HTML for browser without leaking file path", func(t *testing.T) {
		f := newTestFixture(t, 128)
		badPath := filepath.Join(t.TempDir(), "bad-routes.json")
		if err := os.WriteFile(badPath, []byte("{corrupt"), 0o600); err != nil {
			t.Fatalf("write bad routes: %v", err)
		}
		p := f.newProxy(t, nil, func(cfg *Config) {
			cfg.RoutesPath = badPath
		})

		req := newOriginRequest(http.MethodGet, "/")
		req.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/"))
		req.Header.Set("Accept", browserAccept)
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)

		assertInterstitialHTMLContract(t, rr, http.StatusForbidden)
		if strings.Contains(rr.Body.String(), badPath) || strings.Contains(rr.Body.String(), "corrupt") {
			t.Fatal("403 HTML leaked internal routes error")
		}
		if !strings.Contains(rr.Body.String(), "Bench routing is temporarily locked") {
			t.Fatal("403 HTML missing routes_malformed copy")
		}
	})

	t.Run("502 Bad Gateway renders Vellum HTML with frame-ancestors self vs JSON preservation", func(t *testing.T) {
		f := newTestFixture(t, 128)
		deadUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		deadURL := deadUp.URL
		deadUp.Close()

		p := f.newProxy(t, []Route{{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       deadURL,
		}}, nil)

		htmlReq := newOriginRequest(http.MethodGet, "/_runtime/workspace")
		htmlReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_runtime/workspace"))
		htmlReq.Header.Set("Accept", browserAccept)
		htmlRR := httptest.NewRecorder()
		p.ServeHTTP(htmlRR, htmlReq)
		assertInterstitialHTMLContract(t, htmlRR, http.StatusBadGateway)
		if !strings.Contains(htmlRR.Body.String(), "Bench upstream is temporarily unavailable") {
			t.Fatal("502 HTML missing upstream unavailable copy")
		}
		if !strings.Contains(htmlRR.Body.String(), `<a class="btn btn-primary" href="/_runtime/workspace">Try again</a>`) {
			t.Fatalf("502 HTML must preserve original /_runtime/workspace retry href, got body=%s", htmlRR.Body.String())
		}

		apiReq := newOriginRequest(http.MethodGet, "/_runtime/")
		apiReq.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodGet, "/_runtime/"))
		apiReq.Header.Set("Accept", "application/json")
		apiRR := httptest.NewRecorder()
		p.ServeHTTP(apiRR, apiReq)
		assertStructuredJSONError(t, apiRR, http.StatusBadGateway, "upstream_error")
	})

	t.Run("non-recovery status codes remain JSON even with Accept text/html", func(t *testing.T) {
		f := newTestFixture(t, 128)
		aliceUp, _ := startCaptureUpstream(t, "alice")
		p := f.newProxy(t, []Route{{
			SandboxID:      "alice",
			OwnerPrincipal: aliceSub,
			OwnerUsername:  "alice",
			Upstream:       aliceUp.URL,
		}}, nil)

		// 401 missing identity remains JSON.
		req401 := newOriginRequest(http.MethodGet, "/")
		req401.Header.Set("Accept", browserAccept)
		rr401 := httptest.NewRecorder()
		p.ServeHTTP(rr401, req401)
		assertStructuredJSONError(t, rr401, http.StatusUnauthorized, "missing_identity")

		// 405 method not allowed on /_anvil/mine remains JSON.
		req405 := newOriginRequest(http.MethodPost, "/_anvil/mine")
		req405.Header.Set(crypto.ACAI1HeaderName, f.signACAI(t, aliceSub, "member", http.MethodPost, "/_anvil/mine"))
		req405.Header.Set("Accept", browserAccept)
		rr405 := httptest.NewRecorder()
		p.ServeHTTP(rr405, req405)
		assertStructuredJSONError(t, rr405, http.StatusMethodNotAllowed, "method_not_allowed")
	})
}
