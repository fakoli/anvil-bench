package proxy

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fakoli/anvil-bench/internal/crypto"
)

const maxInviteTokenLen = 256

func (p *Proxy) isBlockedPath(reqPath string) bool {
	lowerPath := strings.ToLower(reqPath)
	for _, prefix := range p.blockedPrefixes {
		lp := strings.ToLower(prefix)
		trimmed := strings.TrimRight(lp, "/")
		if lowerPath == trimmed || strings.HasPrefix(lowerPath, trimmed+"/") {
			return true
		}
	}
	return false
}

func (p *Proxy) isRedeemPath(reqPath string) bool {
	redeemBase := strings.TrimRight(p.signInPrefix, "/") + "/redeem"
	return reqPath == redeemBase || strings.HasPrefix(reqPath, redeemBase+"/")
}

// authorizeRoute enforces strict admin_only isolation and fail-closed owner/collaborator
// authorization (even when Collaborators is empty), while permitting valid invite redemption
// paths on non-admin benches so sequential 1st, 2nd, Nth invited collaborators can redeem.
func (p *Proxy) authorizeRoute(claims *crypto.ACAI1Claims, route *Route, reqPath string) bool {
	if route == nil || claims == nil {
		return false
	}
	if route.AdminOnly {
		// Strict Track A admin_only enforcement: owner principal AND admin role only.
		if claims.Sub != route.OwnerPrincipal || claims.Role != "admin" {
			return false
		}
		// Invites and /redeem are disabled unconditionally on admin_only routes.
		if p.isRedeemPath(reqPath) {
			return false
		}
		return true
	}

	if claims.Sub == route.OwnerPrincipal {
		return true
	}
	if _, allowed := route.collabSet[claims.Sub]; allowed {
		return true
	}
	// Permit uninvited callers ONLY onto the guest's invite redemption handler so
	// sequential invited collaborators can present their cryptographic invite token.
	return p.isRedeemPath(reqPath)
}

func resolveValidatedReturnTo(r *http.Request) (string, bool) {
	if r == nil || r.URL == nil {
		return "", false
	}
	candidate := strings.TrimSpace(r.URL.Query().Get("return_to"))
	if candidate == "" || !isSafeRelativePath(candidate) {
		return "", false
	}
	pathOnly := candidate
	if idx := strings.IndexAny(pathOnly, "?#"); idx >= 0 {
		pathOnly = pathOnly[:idx]
	}
	if pathOnly == "/_anvil" || strings.HasPrefix(pathOnly, "/_anvil/") {
		return "", false
	}
	return candidate, true
}

func resolveReturnTo(r *http.Request, defaultPath string) string {
	if candidate, ok := resolveValidatedReturnTo(r); ok {
		return candidate
	}
	return defaultPath
}

func (p *Proxy) handleMine(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeProxyError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is allowed")
		return
	}
	if isWS, invalid := classifyUpgrade(r); isWS || invalid {
		writeProxyError(w, http.StatusForbidden, "websocket_path_forbidden", "websocket upgrade not allowed on this path")
		return
	}

	table, routesErr := p.currentRoutes()
	if routesErr != nil {
		writeRoutesError(w, routesErr)
		return
	}

	ownRoute, ok := table.ByOwner(claims.Sub)
	if !ok {
		// Clear any stale cross-bench target cookie before attempting on-demand provisioning.
		http.SetCookie(w, crypto.NewTargetCookie("", -1))
		readyRoute, handled := p.tryOnDemandProvision(w, r, claims)
		if handled {
			return
		}
		if readyRoute == nil {
			writeProxyError(w, http.StatusNotFound, "route_not_found", "no bench route found for caller")
			return
		}
		ownRoute = readyRoute
	}

	if p.IsRevoked(r.Context(), claims.Sub, ownRoute.SandboxID) {
		writeProxyError(w, http.StatusForbidden, "revoked", "access to bench is revoked")
		return
	}
	if !p.authorizeRoute(claims, ownRoute, p.signInPrefix) {
		writeProxyError(w, http.StatusForbidden, "forbidden", "caller is not authorized for bench")
		return
	}

	returnTo := resolveReturnTo(r, DefaultRuntimeReturnPath)
	signInURL := p.signInPrefix + "?return_to=" + url.QueryEscape(returnTo)
	if !isSafeRelativePath(signInURL) {
		writeProxyError(w, http.StatusInternalServerError, "invalid_redirect", "unsafe sign-in redirect path")
		return
	}

	http.SetCookie(w, crypto.NewTargetCookie("", -1))
	p.writeHandoffHTML(w, signInURL, "Returning to your bench")
}

func (p *Proxy) handleSwitch(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		writeProxyError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET and POST are allowed")
		return
	}
	if isWS, invalid := classifyUpgrade(r); isWS || invalid {
		writeProxyError(w, http.StatusForbidden, "websocket_path_forbidden", "websocket upgrade not allowed on this path")
		return
	}

	sandboxID := strings.TrimPrefix(r.URL.Path, RouteSwitchPrefix)
	actionPath := RouteSwitchPrefix + sandboxID
	if strings.Contains(sandboxID, "/") || !isSafeSandboxID(sandboxID) || !isSafeRelativePath(actionPath) {
		writeProxyError(w, http.StatusBadRequest, "invalid_sandbox_id", "invalid target sandbox_id")
		return
	}
	if rt, ok := resolveValidatedReturnTo(r); ok {
		actionPath += "?return_to=" + url.QueryEscape(rt)
	}

	table, routesErr := p.currentRoutes()
	if routesErr != nil {
		writeRoutesError(w, routesErr)
		return
	}

	targetRoute, ok := table.BySandboxID(sandboxID)
	if !ok {
		writeProxyError(w, http.StatusNotFound, "route_not_found", "target bench route not found")
		return
	}

	if p.IsRevoked(r.Context(), claims.Sub, targetRoute.SandboxID) {
		writeProxyError(w, http.StatusForbidden, "revoked", "access to target bench is revoked")
		return
	}
	if !p.authorizeRoute(claims, targetRoute, p.signInPrefix) {
		writeProxyError(w, http.StatusForbidden, "forbidden", "caller is not authorized to switch to target bench")
		return
	}

	if r.Method == http.MethodPost {
		if !isSameOriginPost(r, p.publicOrigin) {
			writeProxyError(w, http.StatusForbidden, errCodeCrossSiteForbidden, "cross-site bench switch submission is forbidden")
			return
		}
	} else if isCrossSiteRequest(r, p.publicOrigin) {
		p.writeCrossSiteSwitchInterstitial(w, r, targetRoute, actionPath)
		return
	}

	returnTo := resolveReturnTo(r, DefaultRuntimeReturnPath)
	signInURL := p.signInPrefix + "?return_to=" + url.QueryEscape(returnTo)
	if !isSafeRelativePath(signInURL) {
		writeProxyError(w, http.StatusInternalServerError, "invalid_redirect", "unsafe sign-in redirect path")
		return
	}

	cookie, err := p.mintTargetCookie(claims, targetRoute.SandboxID)
	if err != nil {
		writeProxyError(w, http.StatusUnauthorized, "session_expired", "cannot mint target cookie for expired session")
		return
	}

	http.SetCookie(w, cookie)
	p.writeHandoffHTML(w, signInURL, "Switching bench")
}

func (p *Proxy) handleJoin(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		writeProxyError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET and POST are allowed")
		return
	}
	if isWS, invalid := classifyUpgrade(r); isWS || invalid {
		writeProxyError(w, http.StatusForbidden, "websocket_path_forbidden", "websocket upgrade not allowed on this path")
		return
	}

	rest := strings.TrimPrefix(r.URL.Path, RouteJoinPrefix)
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		writeProxyError(w, http.StatusBadRequest, "invalid_join_path", "expected /_anvil/join/<sandbox_id>/<token>")
		return
	}
	sandboxID, token := parts[0], parts[1]
	actionPath := RouteJoinPrefix + sandboxID + "/" + token
	if !isSafeSandboxID(sandboxID) || !isSafeInviteToken(token) || !isSafeRelativePath(actionPath) {
		writeProxyError(w, http.StatusBadRequest, "invalid_join_params", "invalid sandbox_id or invite token")
		return
	}
	if rt, ok := resolveValidatedReturnTo(r); ok {
		actionPath += "?return_to=" + url.QueryEscape(rt)
	}

	table, routesErr := p.currentRoutes()
	if routesErr != nil {
		writeRoutesError(w, routesErr)
		return
	}

	targetRoute, ok := table.BySandboxID(sandboxID)
	if !ok {
		writeProxyError(w, http.StatusNotFound, "route_not_found", "target bench route not found")
		return
	}

	// Invites are unconditionally disabled on admin_only routes.
	if targetRoute.AdminOnly {
		writeProxyError(w, http.StatusForbidden, "invites_disabled", "invites are disabled on admin-only benches")
		return
	}

	if p.IsRevoked(r.Context(), claims.Sub, targetRoute.SandboxID) {
		writeProxyError(w, http.StatusForbidden, "revoked", "access to target bench is revoked")
		return
	}

	redeemPath := strings.TrimRight(p.signInPrefix, "/") + "/redeem"
	if !p.authorizeRoute(claims, targetRoute, redeemPath) {
		writeProxyError(w, http.StatusForbidden, "forbidden", "caller is not authorized to join target bench")
		return
	}

	if r.Method == http.MethodPost {
		if !isSameOriginPost(r, p.publicOrigin) {
			writeProxyError(w, http.StatusForbidden, errCodeCrossSiteForbidden, "cross-site invite submission is forbidden")
			return
		}
	} else if isCrossSiteRequest(r, p.publicOrigin) {
		p.writeCrossSiteJoinInterstitial(w, r, targetRoute, actionPath)
		return
	}

	returnTo := resolveReturnTo(r, DefaultJoinReturnPath)
	redeemURL := redeemPath + "?token=" + url.QueryEscape(token) + "&return_to=" + url.QueryEscape(returnTo)
	if !isSafeRelativePath(redeemURL) {
		writeProxyError(w, http.StatusInternalServerError, "invalid_redirect", "unsafe invite redirect path")
		return
	}

	cookie, err := p.mintTargetCookie(claims, targetRoute.SandboxID)
	if err != nil {
		writeProxyError(w, http.StatusUnauthorized, "session_expired", "cannot mint target cookie for expired session")
		return
	}

	http.SetCookie(w, cookie)
	p.writeHandoffHTML(w, redeemURL, "Joining bench")
}

// resolveTargetRoute resolves either the signed __Host-roam-target route or the
// caller's own route. When handled == true, the response has already been written.
func (p *Proxy) resolveTargetRoute(
	w http.ResponseWriter,
	r *http.Request,
	claims *crypto.ACAI1Claims,
	table *RouteTable,
	isWS bool,
) (route *Route, handled bool) {
	cookieVal, present, dup := extractTargetCookie(r)
	if dup {
		http.SetCookie(w, crypto.NewTargetCookie("", -1))
		writeProxyError(w, http.StatusForbidden, "invalid_target_cookie", "duplicate target routing cookie")
		return nil, true
	}

	if present {
		hrtClaims, err := p.hrtCodec.Verify(cookieVal, crypto.HRT1Binding{
			Sub:   claims.Sub,
			Epoch: claims.Epoch,
			PG:    claims.PG,
		})
		if err != nil {
			http.SetCookie(w, crypto.NewTargetCookie("", -1))
			writeProxyError(w, http.StatusForbidden, "invalid_target_cookie", "target routing cookie verification failed")
			return nil, true
		}

		targetRoute, ok := table.BySandboxID(hrtClaims.TargetSandboxID)
		if !ok {
			writeProxyError(w, http.StatusNotFound, "route_not_found", "target bench route not found")
			return nil, true
		}
		return targetRoute, false
	}

	ownRoute, ok := table.ByOwner(claims.Sub)
	if ok {
		return ownRoute, false
	}

	if !isWS {
		readyRoute, handled := p.tryOnDemandProvision(w, r, claims)
		if handled {
			return nil, true
		}
		if readyRoute != nil {
			return readyRoute, false
		}
	}

	writeProxyError(w, http.StatusNotFound, "route_not_found", "no bench route found for caller")
	return nil, true
}

func (p *Proxy) mintTargetCookie(claims *crypto.ACAI1Claims, sandboxID string) (*http.Cookie, error) {
	nowSec := p.now().UTC().Unix()
	ttlSec := int64(p.targetCookieTTL / time.Second)
	if ttlSec < 1 {
		ttlSec = 1
	}
	exp := nowSec + ttlSec
	if claims.SessionExp > 0 && claims.SessionExp < exp {
		exp = claims.SessionExp
	}
	if exp <= nowSec {
		return nil, crypto.ErrTokenExpired
	}

	token, err := p.hrtCodec.Sign(crypto.HRT1Claims{
		Sub:             claims.Sub,
		Epoch:           claims.Epoch,
		PG:              claims.PG,
		TargetSandboxID: sandboxID,
		Exp:             exp,
	})
	if err != nil {
		return nil, err
	}

	maxAge := int(exp - nowSec)
	if maxAge < 1 {
		maxAge = 1
	}
	return crypto.NewTargetCookie(token, maxAge), nil
}

func (p *Proxy) tryOnDemandProvision(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims) (readyRoute *Route, handled bool) {
	if p.provisioner == nil {
		return nil, false
	}
	if !p.isProvisionEligible(r) {
		return nil, false
	}

	resp, err := p.provisioner.EnsureBench(r.Context(), claims.Sub)
	if err != nil {
		writeProxyError(w, http.StatusServiceUnavailable, "provisioner_unavailable", "bench provisioning service unavailable")
		return nil, true
	}

	switch strings.ToLower(strings.TrimSpace(resp.Status)) {
	case "ready":
		if strings.TrimSpace(p.RoutesPath()) != "" {
			if reloadErr := p.ReloadRoutes(); reloadErr != nil {
				if errors.Is(reloadErr, ErrRoutesMalformed) {
					writeRoutesError(w, reloadErr)
					return nil, true
				}
			} else if table, tableErr := p.currentRoutes(); tableErr == nil {
				if ownRoute, ok := table.ByOwner(claims.Sub); ok {
					return ownRoute, false
				}
			}
		}
		retryAfter := resp.RetryAfter
		if retryAfter <= 0 {
			retryAfter = DefaultProvisionRetryAfter
		}
		if retryAfter > 60 {
			retryAfter = 60
		}
		writeProvisioning202(w, r, retryAfter)
		return nil, true
	case "provisioning", "queued", "pending", "starting", "cold":
		retryAfter := resp.RetryAfter
		if retryAfter <= 0 {
			retryAfter = DefaultProvisionRetryAfter
		}
		if retryAfter > 60 {
			retryAfter = 60
		}
		writeProvisioning202(w, r, retryAfter)
		return nil, true
	case "denied", "ungranted", "not_found":
		writeProxyError(w, http.StatusNotFound, "not_granted", "no bench grant found for caller")
		return nil, true
	default:
		writeProxyError(w, http.StatusServiceUnavailable, "provisioner_error", "unexpected response from bench provisioner")
		return nil, true
	}
}

func (p *Proxy) isProvisionEligible(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}

	signInTrimmed := strings.TrimRight(p.signInPrefix, "/")
	switch r.URL.Path {
	case "/", RuntimePrefix, RuntimePrefix + "/", RouteMine, p.signInPrefix, signInTrimmed:
	default:
		return false
	}

	// Cross-site, same-site, and headerless requests must never trigger on-demand provisioning.
	return !isCrossSiteRequest(r, p.publicOrigin)
}

func writeProvisioning202(w http.ResponseWriter, r *http.Request, retryAfter int) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if prefersJSON(r.Header.Get("Accept")) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "provisioning",
			"retry_after": retryAfter,
		})
		return
	}

	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusAccepted)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="%d">
<title>Provisioning Bench</title>
<style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:4rem auto;padding:0 1.5rem;line-height:1.6}</style>
</head>
<body>
<h1>Preparing your bench</h1>
<p>Your bench is starting up. This page refreshes automatically every %d seconds.</p>
</body>
</html>
`, retryAfter, retryAfter)
}

func (p *Proxy) writeHandoffHTML(w http.ResponseWriter, targetURL, title string) {
	nonce := generateCSPNonce()

	keyJSON, _ := json.Marshal(p.localStorageKey)
	urlJSON, _ := json.Marshal(targetURL)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set(
		"Content-Security-Policy",
		fmt.Sprintf("default-src 'none'; script-src 'nonce-%s'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'", nonce),
	)
	w.WriteHeader(http.StatusOK)

	escapedURL := html.EscapeString(targetURL)
	escapedTitle := html.EscapeString(title)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="0;url=%s">
<title>%s</title>
</head>
<body>
<p>%s&hellip; <a href="%s">Continue</a></p>
<script nonce="%s">try{localStorage.removeItem(%s);}catch(_){}window.location.replace(%s);</script>
</body>
</html>
`, escapedURL, escapedTitle, escapedTitle, escapedURL, nonce, string(keyJSON), string(urlJSON))
}

func extractTargetCookie(r *http.Request) (value string, present bool, duplicate bool) {
	count := 0
	for _, headerVal := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(headerVal, ";") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			eqIdx := strings.IndexByte(trimmed, '=')
			if eqIdx <= 0 {
				continue
			}
			name := strings.TrimSpace(trimmed[:eqIdx])
			if name == crypto.HRT1CookieName {
				count++
				if count > 1 {
					return "", true, true
				}
				value = strings.TrimSpace(trimmed[eqIdx+1:])
				present = true
			}
		}
	}
	return value, present, false
}

// stripTargetCookieFromHeader removes __Host-roam-target from all Cookie header
// lines while preserving every other cookie unchanged.
func stripTargetCookieFromHeader(h http.Header) {
	cookieLines := h.Values("Cookie")
	if len(cookieLines) == 0 {
		return
	}
	var kept []string
	for _, line := range cookieLines {
		for _, part := range strings.Split(line, ";") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			name := trimmed
			if eqIdx := strings.IndexByte(trimmed, '='); eqIdx >= 0 {
				name = strings.TrimSpace(trimmed[:eqIdx])
			}
			if name == crypto.HRT1CookieName {
				continue
			}
			kept = append(kept, trimmed)
		}
	}
	h.Del("Cookie")
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}

func isSafeInviteToken(tok string) bool {
	if len(tok) == 0 || len(tok) > maxInviteTokenLen {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
			return false
		}
	}
	return true
}

func prefersJSON(accept string) bool {
	if accept == "" {
		return false
	}
	lower := strings.ToLower(accept)
	if !strings.Contains(lower, "application/json") {
		return false
	}
	return !strings.Contains(lower, "text/html")
}

func generateCSPNonce() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
	}
	return base64.RawURLEncoding.EncodeToString(raw[:])
}
