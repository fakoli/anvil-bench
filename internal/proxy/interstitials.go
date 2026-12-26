package proxy

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/fakoli/anvil-bench/internal/crypto"
)

const (
	// backToBenchesHref is the same-origin relative link back to Benches & Invites.
	backToBenchesHref = "/#benches"

	// errCodeCrossSiteConfirmationRequired is returned to non-HTML callers attempting
	// a cross-site /_anvil/switch/ or /_anvil/join/ request.
	errCodeCrossSiteConfirmationRequired = "cross_site_confirmation_required"

	// errCodeCrossSiteForbidden is returned when a cross-site POST targets
	// /_anvil/switch/ or /_anvil/join/.
	errCodeCrossSiteForbidden = "cross_site_forbidden"
)

// negotiatingResponseWriter wraps an http.ResponseWriter with the inbound
// *http.Request so writeProxyError can content-negotiate Vellum HTML recovery
// pages for 403/404/503 responses without changing non-HTML callers.
type negotiatingResponseWriter struct {
	http.ResponseWriter
	req *http.Request
}

func (w *negotiatingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func wrapNegotiatingWriter(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	if w == nil || r == nil {
		return w
	}
	return &negotiatingResponseWriter{
		ResponseWriter: w,
		req:            r,
	}
}

func isHTMLRecoveryStatus(status int) bool {
	switch status {
	case http.StatusForbidden, http.StatusNotFound, http.StatusServiceUnavailable:
		return true
	default:
		return false
	}
}

// acceptsHTML reports whether the request explicitly accepts and prefers
// text/html over application/json per RFC 9110 §12.5.1 quality weights.
// API callers sending Accept: application/json, */*, or an empty Accept header
// receive structured JSON (false). Upgrade requests always return false.
func acceptsHTML(r *http.Request) bool {
	if r == nil {
		return false
	}
	if isWS, invalid := classifyUpgrade(r); isWS || invalid {
		return false
	}
	return negotiateHTML(r.Header.Values("Accept"))
}

func negotiateHTML(acceptHeaders []string) bool {
	if len(acceptHeaders) == 0 {
		return false
	}

	var (
		htmlSeen bool
		htmlQ    int // fixed-point 0..1000

		jsonSpec int // 0=none, 1=*/*, 2=application/*, 3=application/json
		jsonQ    int // fixed-point 0..1000
	)

	for _, hdr := range acceptHeaders {
		for _, item := range strings.Split(hdr, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			parts := strings.Split(item, ";")
			mediaType := strings.ToLower(strings.TrimSpace(parts[0]))
			if mediaType == "" {
				continue
			}

			q, ok := parseAcceptParamsQ(parts[1:])
			if !ok {
				continue
			}

			switch mediaType {
			case "text/html":
				if !htmlSeen || q > htmlQ {
					htmlSeen = true
					htmlQ = q
				}
			case "application/json":
				if jsonSpec < 3 || (jsonSpec == 3 && q > jsonQ) {
					jsonSpec = 3
					jsonQ = q
				}
			case "application/*":
				if jsonSpec < 2 || (jsonSpec == 2 && q > jsonQ) {
					jsonSpec = 2
					jsonQ = q
				}
			case "*/*":
				if jsonSpec < 1 || (jsonSpec == 1 && q > jsonQ) {
					jsonSpec = 1
					jsonQ = q
				}
			}
		}
	}

	if !htmlSeen || htmlQ == 0 {
		return false
	}
	if jsonSpec == 0 || jsonQ == 0 {
		return true
	}
	if htmlQ > jsonQ {
		return true
	}
	if htmlQ < jsonQ {
		return false
	}
	// At equal q, explicit text/html (specificity 3) beats wildcards (*/* or application/*),
	// while explicit application/json (specificity 3) preserves JSON for API callers.
	return jsonSpec < 3
}

func parseAcceptParamsQ(params []string) (int, bool) {
	q := 1000
	seenQ := false
	for _, rawParam := range params {
		param := strings.TrimSpace(rawParam)
		if param == "" {
			continue
		}
		eq := strings.IndexByte(param, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(param[:eq])
		val := strings.TrimSpace(param[eq+1:])
		if !strings.EqualFold(key, "q") {
			continue
		}
		if seenQ {
			return 0, false
		}
		parsed, ok := parseQValue(val)
		if !ok {
			return 0, false
		}
		q = parsed
		seenQ = true
	}
	return q, true
}

// parseQValue parses an RFC 9110 §12.4.2 qvalue ("0"["."0*3DIGIT] / "1"["."0*3"0"])
// into a fixed-point integer in [0, 1000].
func parseQValue(raw string) (int, bool) {
	if raw == "" || len(raw) > 5 {
		return 0, false
	}
	switch raw[0] {
	case '0':
		if len(raw) == 1 {
			return 0, true
		}
		if raw[1] != '.' {
			return 0, false
		}
		frac := raw[2:]
		if len(frac) > 3 {
			return 0, false
		}
		val := 0
		scale := 100
		for i := 0; i < len(frac); i++ {
			c := frac[i]
			if c < '0' || c > '9' {
				return 0, false
			}
			val += int(c-'0') * scale
			scale /= 10
		}
		return val, true
	case '1':
		if len(raw) == 1 {
			return 1000, true
		}
		if raw[1] != '.' {
			return 0, false
		}
		frac := raw[2:]
		if len(frac) > 3 {
			return 0, false
		}
		for i := 0; i < len(frac); i++ {
			if frac[i] != '0' {
				return 0, false
			}
		}
		return 1000, true
	default:
		return 0, false
	}
}

// isCrossSiteRequest reports whether r originated from a cross-site context
// based on Fetch Metadata (Sec-Fetch-Site), Origin, and fallback Referer.
func isCrossSiteRequest(r *http.Request, publicOrigin string) bool {
	if r == nil {
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && origin != publicOrigin {
		return true
	}
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		switch strings.ToLower(sfs) {
		case "same-origin", "same-site", "none":
			return false
		default:
			return true
		}
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return true
		}
		refOrigin := strings.ToLower(u.Scheme) + "://" + u.Host
		if refOrigin != publicOrigin {
			return true
		}
	}
	return false
}

// isSameOriginPost strictly validates that a confirmation POST came from
// the exact configured publicOrigin (rejecting cross-site, same-site, null,
// or headerless forged form posts).
func isSameOriginPost(r *http.Request, publicOrigin string) bool {
	if r == nil || r.Method != http.MethodPost {
		return false
	}
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	origin := strings.TrimSpace(r.Header.Get("Origin"))

	if sfs != "" && sfs != "same-origin" {
		return false
	}
	if origin != "" && origin != publicOrigin {
		return false
	}
	return sfs == "same-origin" || origin == publicOrigin
}

// isSafeRelativePath verifies that target is a clean same-origin relative path
// without scheme, host, protocol-relative //, backslashes, control bytes, or
// path traversal segments.
func isSafeRelativePath(target string) bool {
	if len(target) == 0 || target[0] != '/' {
		return false
	}
	if !utf8.ValidString(target) {
		return false
	}
	if len(target) >= 2 && (target[1] == '/' || target[1] == '\\') {
		return false
	}
	for i := 0; i < len(target); i++ {
		c := target[i]
		if c == 0 || c == '\r' || c == '\n' || c == '\\' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" {
		return false
	}
	pathPart := target
	if idx := strings.IndexAny(pathPart, "?#"); idx >= 0 {
		pathPart = pathPart[:idx]
	}
	if err := validateRequestTarget(pathPart); err != nil {
		return false
	}
	return true
}

// handleSwitchInterstitial intercepts cross-site GET confirmation pages and
// same-origin confirmation POSTs for /_anvil/switch/<sandbox_id>.
// It returns true when the response has been handled.
func (p *Proxy) handleSwitchInterstitial(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims) bool {
	if r.Method == http.MethodGet && !isCrossSiteRequest(r, p.publicOrigin) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		writeProxyError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET and POST are allowed")
		return true
	}
	if isWS, invalid := classifyUpgrade(r); isWS || invalid {
		writeProxyError(w, http.StatusForbidden, "websocket_path_forbidden", "websocket upgrade not allowed on this path")
		return true
	}

	sandboxID := strings.TrimPrefix(r.URL.Path, RouteSwitchPrefix)
	if strings.Contains(sandboxID, "/") || !isSafeSandboxID(sandboxID) {
		writeProxyError(w, http.StatusBadRequest, "invalid_sandbox_id", "invalid target sandbox_id")
		return true
	}
	actionPath := RouteSwitchPrefix + sandboxID
	if !isSafeRelativePath(actionPath) {
		writeProxyError(w, http.StatusBadRequest, "invalid_sandbox_id", "invalid target sandbox_id")
		return true
	}

	table, routesErr := p.currentRoutes()
	if routesErr != nil {
		writeRoutesError(w, routesErr)
		return true
	}

	targetRoute, ok := table.BySandboxID(sandboxID)
	if !ok {
		writeProxyError(w, http.StatusNotFound, "route_not_found", "target bench route not found")
		return true
	}
	if p.IsRevoked(r.Context(), claims.Sub, targetRoute.SandboxID) {
		writeProxyError(w, http.StatusForbidden, "revoked", "access to target bench is revoked")
		return true
	}
	if !p.authorizeRoute(claims, targetRoute, p.signInPrefix) {
		writeProxyError(w, http.StatusForbidden, "forbidden", "caller is not authorized to switch to target bench")
		return true
	}

	if r.Method == http.MethodPost {
		if !isSameOriginPost(r, p.publicOrigin) {
			writeProxyError(w, http.StatusForbidden, errCodeCrossSiteForbidden, "cross-site bench switch submission is forbidden")
			return true
		}
		if !isSafeRelativePath(p.signInPrefix) {
			writeProxyError(w, http.StatusInternalServerError, "invalid_redirect", "unsafe sign-in redirect path")
			return true
		}
		cookie, err := p.mintTargetCookie(claims, targetRoute.SandboxID)
		if err != nil {
			writeProxyError(w, http.StatusUnauthorized, "session_expired", "cannot mint target cookie for expired session")
			return true
		}
		http.SetCookie(w, cookie)
		p.writeHandoffHTML(w, p.signInPrefix, "Switching bench")
		return true
	}

	// Cross-site GET: never mint cookies on GET.
	addVaryAccept(w.Header())
	if !acceptsHTML(r) {
		writeProxyError(w, http.StatusForbidden, errCodeCrossSiteConfirmationRequired, "cross-site bench switch requires interactive confirmation")
		return true
	}

	owner := targetRoute.OwnerUsername
	if owner == "" {
		owner = targetRoute.SandboxID
	}
	data := confirmPageData{
		PageTitle:   fmt.Sprintf("Continue to @%s's bench — Anvil Bench", owner),
		StampLabel:  "CONFIRM SWITCH",
		StampClass:  "stamp-amber",
		Heading:     fmt.Sprintf("Continue to @%s's bench?", owner),
		Summary:     "You followed a link from another site to switch your active Anvil Bench session. Confirm below to switch benches.",
		TargetOwner: "@" + owner,
		SandboxID:   targetRoute.SandboxID,
		ActionKind:  "Switch active bench session",
		FormAction:  actionPath,
		SubmitLabel: fmt.Sprintf("Continue to @%s's bench", owner),
		BackHref:    backToBenchesHref,
		BackLabel:   "Back to Benches",
	}
	writeConfirmInterstitialHTML(w, data)
	return true
}

// handleJoinInterstitial intercepts cross-site GET confirmation pages and
// same-origin confirmation POSTs for /_anvil/join/<sandbox_id>/<token>.
// It returns true when the response has been handled.
func (p *Proxy) handleJoinInterstitial(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims) bool {
	if r.Method == http.MethodGet && !isCrossSiteRequest(r, p.publicOrigin) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		writeProxyError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET and POST are allowed")
		return true
	}
	if isWS, invalid := classifyUpgrade(r); isWS || invalid {
		writeProxyError(w, http.StatusForbidden, "websocket_path_forbidden", "websocket upgrade not allowed on this path")
		return true
	}

	rest := strings.TrimPrefix(r.URL.Path, RouteJoinPrefix)
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		writeProxyError(w, http.StatusBadRequest, "invalid_join_path", "expected /_anvil/join/<sandbox_id>/<token>")
		return true
	}
	sandboxID, token := parts[0], parts[1]
	if !isSafeSandboxID(sandboxID) || !isSafeInviteToken(token) {
		writeProxyError(w, http.StatusBadRequest, "invalid_join_params", "invalid sandbox_id or invite token")
		return true
	}
	actionPath := RouteJoinPrefix + sandboxID + "/" + token
	if !isSafeRelativePath(actionPath) {
		writeProxyError(w, http.StatusBadRequest, "invalid_join_params", "invalid sandbox_id or invite token")
		return true
	}

	table, routesErr := p.currentRoutes()
	if routesErr != nil {
		writeRoutesError(w, routesErr)
		return true
	}

	targetRoute, ok := table.BySandboxID(sandboxID)
	if !ok {
		writeProxyError(w, http.StatusNotFound, "route_not_found", "target bench route not found")
		return true
	}
	if targetRoute.AdminOnly {
		writeProxyError(w, http.StatusForbidden, "invites_disabled", "invites are disabled on admin-only benches")
		return true
	}
	if p.IsRevoked(r.Context(), claims.Sub, targetRoute.SandboxID) {
		writeProxyError(w, http.StatusForbidden, "revoked", "access to target bench is revoked")
		return true
	}
	redeemPath := strings.TrimRight(p.signInPrefix, "/") + "/redeem"
	if !p.authorizeRoute(claims, targetRoute, redeemPath) {
		writeProxyError(w, http.StatusForbidden, "forbidden", "caller is not authorized to join target bench")
		return true
	}

	if r.Method == http.MethodPost {
		if !isSameOriginPost(r, p.publicOrigin) {
			writeProxyError(w, http.StatusForbidden, errCodeCrossSiteForbidden, "cross-site invite submission is forbidden")
			return true
		}
		redeemURL := redeemPath + "?token=" + url.QueryEscape(token)
		if !isSafeRelativePath(redeemURL) {
			writeProxyError(w, http.StatusInternalServerError, "invalid_redirect", "unsafe invite redirect path")
			return true
		}
		cookie, err := p.mintTargetCookie(claims, targetRoute.SandboxID)
		if err != nil {
			writeProxyError(w, http.StatusUnauthorized, "session_expired", "cannot mint target cookie for expired session")
			return true
		}
		http.SetCookie(w, cookie)
		p.writeHandoffHTML(w, redeemURL, "Joining bench")
		return true
	}

	// Cross-site GET: never mint cookies on GET.
	addVaryAccept(w.Header())
	if !acceptsHTML(r) {
		writeProxyError(w, http.StatusForbidden, errCodeCrossSiteConfirmationRequired, "cross-site bench invite requires interactive confirmation")
		return true
	}

	owner := targetRoute.OwnerUsername
	if owner == "" {
		owner = targetRoute.SandboxID
	}
	data := confirmPageData{
		PageTitle:   fmt.Sprintf("Join @%s's bench — Anvil Bench", owner),
		StampLabel:  "INVITE CONFIRMATION",
		StampClass:  "stamp-teal",
		Heading:     fmt.Sprintf("Continue to @%s's bench?", owner),
		Summary:     "You followed an external collaborator invite link. Confirm below to redeem the invite and open this bench.",
		TargetOwner: "@" + owner,
		SandboxID:   targetRoute.SandboxID,
		ActionKind:  "Redeem collaborator invite",
		FormAction:  actionPath,
		SubmitLabel: fmt.Sprintf("Join @%s's bench", owner),
		BackHref:    backToBenchesHref,
		BackLabel:   "Back to Benches",
	}
	writeConfirmInterstitialHTML(w, data)
	return true
}

func addVaryAccept(h http.Header) {
	for _, v := range h.Values("Vary") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "Accept") {
				return
			}
		}
	}
	h.Add("Vary", "Accept")
}

// writeNegotiatedErrorHTML writes a Vellum-styled HTML recovery page when w is a
// negotiatingResponseWriter, status is 403/404/503, and the caller prefers text/html.
// It returns true if the response was written as HTML.
func writeNegotiatedErrorHTML(w http.ResponseWriter, status int, code string) bool {
	if !isHTMLRecoveryStatus(status) {
		return false
	}
	nw, ok := w.(*negotiatingResponseWriter)
	if !ok || nw.req == nil {
		return false
	}
	addVaryAccept(nw.Header())
	if !acceptsHTML(nw.req) {
		return false
	}
	writeErrorInterstitialHTML(nw.ResponseWriter, nw.req, status, code)
	return true
}

type confirmPageData struct {
	Nonce       string
	PageTitle   string
	StampLabel  string
	StampClass  string
	Heading     string
	Summary     string
	TargetOwner string
	SandboxID   string
	ActionKind  string
	FormAction  string
	SubmitLabel string
	BackHref    string
	BackLabel   string
}

type errorPageData struct {
	Nonce          string
	PageTitle      string
	StatusCode     string
	StampLabel     string
	StampClass     string
	Heading        string
	Summary        string
	Guidance       string
	BrandHref      string
	PrimaryHref    string
	PrimaryLabel   string
	SecondaryHref  string
	SecondaryLabel string
}

func renderConfirmInterstitial(data confirmPageData) ([]byte, string, error) {
	if !isSafeRelativePath(data.FormAction) {
		return nil, "", fmt.Errorf("unsafe confirmation form action")
	}
	if !isSafeRelativePath(data.BackHref) {
		data.BackHref = backToBenchesHref
	}
	if data.Nonce == "" {
		data.Nonce = generateCSPNonce()
	}
	var buf bytes.Buffer
	if err := confirmInterstitialTmpl.Execute(&buf, data); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), data.Nonce, nil
}

func renderErrorInterstitial(data errorPageData) ([]byte, string, error) {
	if !isSafeRelativePath(data.BrandHref) {
		data.BrandHref = backToBenchesHref
	}
	if !isSafeRelativePath(data.PrimaryHref) {
		data.PrimaryHref = backToBenchesHref
	}
	if data.SecondaryHref != "" && !isSafeRelativePath(data.SecondaryHref) {
		data.SecondaryHref = ""
	}
	if data.Nonce == "" {
		data.Nonce = generateCSPNonce()
	}
	var buf bytes.Buffer
	if err := errorInterstitialTmpl.Execute(&buf, data); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), data.Nonce, nil
}

func setInterstitialSecurityHeaders(w http.ResponseWriter, nonce string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set(
		"Content-Security-Policy",
		fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'", nonce),
	)
}

func writeConfirmInterstitialHTML(w http.ResponseWriter, data confirmPageData) {
	body, nonce, err := renderConfirmInterstitial(data)
	if err != nil {
		writeProxyError(w, http.StatusBadRequest, "invalid_interstitial", "unable to render confirmation page")
		return
	}
	setInterstitialSecurityHeaders(w, nonce)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func writeErrorInterstitialHTML(w http.ResponseWriter, r *http.Request, status int, code string) {
	data := buildErrorPageData(w, r, status, code)
	body, nonce, err := renderErrorInterstitial(data)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"internal_error","message":"unable to render error page"}` + "\n"))
		return
	}
	setInterstitialSecurityHeaders(w, nonce)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func buildErrorPageData(w http.ResponseWriter, r *http.Request, status int, code string) errorPageData {
	statusStr := strconv.Itoa(status)
	switch status {
	case http.StatusForbidden:
		data := errorPageData{
			PageTitle:      "Access Denied — Anvil Bench",
			StatusCode:     statusStr,
			StampLabel:     "403 · ACCESS DENIED",
			StampClass:     "stamp-red",
			Heading:        "You do not have access to this bench",
			Summary:        "Your account is signed in, but it does not have permission to open this bench.",
			Guidance:       "Request an invite link from the bench owner, ask an operator to check your grants, or return to your own bench.",
			PrimaryHref:    backToBenchesHref,
			PrimaryLabel:   "Back to Benches",
			SecondaryHref:  RouteMine,
			SecondaryLabel: "Open my bench",
		}
		switch code {
		case "revoked":
			data.StampLabel = "403 · ACCESS REVOKED"
			data.Heading = "Access to this bench has been revoked"
			data.Summary = "Your active bench permission or session was revoked by an operator."
			data.Guidance = "Return to Benches & Invites or contact your operator if access should be restored."
		case "invites_disabled":
			data.StampLabel = "403 · INVITES DISABLED"
			data.Heading = "Invites are disabled for this bench"
			data.Summary = "This bench is restricted to its operator and does not accept collaborator invite links."
			data.Guidance = "Return to Benches & Invites to open a bench assigned to your account."
		case "invalid_target_cookie":
			data.StampLabel = "403 · SESSION RESET"
			data.Heading = "Bench selection expired"
			data.Summary = "Your previous bench selection could not be verified and has been cleared."
			data.Guidance = "Choose a bench from Benches & Invites or open your own bench to continue."
		case "blocked_path":
			data.StampLabel = "403 · PATH BLOCKED"
			data.Heading = "This link cannot be opened directly"
			data.Summary = "Direct runtime invite and legacy endpoints are blocked at the proxy for your protection."
			data.Guidance = "Use an Anvil Bench invite link or open your bench from Benches & Invites."
		case "routes_malformed":
			data.StampLabel = "403 · ROUTING LOCKED"
			data.Heading = "Bench routing is temporarily locked"
			data.Summary = "The proxy paused routing while verifying bench configuration."
			data.Guidance = "Contact your operator if this message persists."
		case errCodeCrossSiteForbidden, errCodeCrossSiteConfirmationRequired:
			data.StampLabel = "403 · CONFIRMATION REQUIRED"
			data.Heading = "Cross-site bench change blocked"
			data.Summary = "Bench switches and invite links must be confirmed directly inside Anvil Bench."
			data.Guidance = "Return to Benches & Invites to switch benches safely."
		}
		return data

	case http.StatusNotFound:
		data := errorPageData{
			PageTitle:      "Bench Not Found — Anvil Bench",
			StatusCode:     statusStr,
			StampLabel:     "404 · NOT FOUND",
			StampClass:     "stamp-cobalt",
			Heading:        "Bench not found",
			Summary:        "The bench or route you requested does not exist or is no longer available.",
			Guidance:       "Check the link you followed, or return to Benches & Invites to open an available bench.",
			PrimaryHref:    backToBenchesHref,
			PrimaryLabel:   "Back to Benches",
			SecondaryHref:  RouteMine,
			SecondaryLabel: "Open my bench",
		}
		switch code {
		case "not_granted":
			data.StampLabel = "404 · NO BENCH GRANT"
			data.Heading = "No bench is assigned to your account"
			data.Summary = "Your account does not currently have an active bench grant."
			data.Guidance = "Ask your operator to grant bench access in the Operator Console, then return here."
			data.SecondaryHref = ""
			data.SecondaryLabel = ""
		case "routes_missing":
			data.StampLabel = "404 · DIRECTORY PENDING"
			data.Heading = "Bench directory is not ready yet"
			data.Summary = "No benches are currently published on this proxy."
			data.Guidance = "Wait a moment and return to Benches & Invites, or contact your operator."
		case "unknown_control_route":
			data.StampLabel = "404 · UNKNOWN ROUTE"
			data.Heading = "That Anvil Bench link does not exist"
			data.Summary = "The control link you opened is not recognized."
			data.Guidance = "Return to Benches & Invites to navigate to an active bench."
		}
		return data

	default: // http.StatusServiceUnavailable (503)
		retryHref := safeRetryHref(r)
		retryHint := "Wait a few seconds, then select Try again."
		if ra := strings.TrimSpace(w.Header().Get("Retry-After")); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs > 0 && secs <= 300 {
				retryHint = fmt.Sprintf("Wait about %d seconds, then select Try again.", secs)
			}
		}
		data := errorPageData{
			PageTitle:      "Service Unavailable — Anvil Bench",
			StatusCode:     statusStr,
			StampLabel:     "503 · UNAVAILABLE",
			StampClass:     "stamp-amber",
			Heading:        "Anvil Bench is temporarily unavailable",
			Summary:        "The proxy could not complete your request right now.",
			Guidance:       retryHint,
			PrimaryHref:    retryHref,
			PrimaryLabel:   "Try again",
			SecondaryHref:  backToBenchesHref,
			SecondaryLabel: "Back to Benches",
		}
		switch code {
		case "replay_cache_full":
			data.StampLabel = "503 · TEMPORARILY BUSY"
			data.Heading = "Bench proxy is temporarily busy"
			data.Summary = "High request volume briefly saturated identity verification capacity."
		case "provisioner_unavailable", "provisioner_error":
			data.StampLabel = "503 · PROVISIONING UNAVAILABLE"
			data.Heading = "Bench startup service is temporarily unavailable"
			data.Summary = "Anvil Bench could not reach the provisioning service to start your bench."
		}
		if retryHref == backToBenchesHref {
			data.SecondaryHref = RouteMine
			data.SecondaryLabel = "Open my bench"
		}
		return data
	}
}

func safeRetryHref(r *http.Request) string {
	if r == nil || r.Method != http.MethodGet || r.URL == nil {
		return backToBenchesHref
	}
	p := r.URL.Path
	if !isSafeRelativePath(p) {
		return backToBenchesHref
	}
	if strings.HasPrefix(p, "/_anvil/") && p != RouteMine {
		return backToBenchesHref
	}
	return p
}

// vellumInterstitialCSS is self-contained CSS implementing Vellum Drafting
// daylight and Blueprint Night dark palettes from DESIGN.md with zero external
// fonts, CDNs, or assets.
const vellumInterstitialCSS = `
:root {
  --prussian-frame: #0e1b2a;
  --prussian-elevated: #152538;
  --prussian-line: #273e59;
  --prussian-ink: #e8eef5;
  --prussian-muted: #93a7be;
  --vellum-ground: #f0f4f8;
  --vellum-plate: #fafcfe;
  --vellum-alt: #e8eff6;
  --chalk-hairline: #c2d2e2;
  --chalk-strong: #94aec7;
  --ink-primary: #112031;
  --ink-muted: #4b6178;
  --drafting-red: #b83226;
  --signal-teal: #0f766e;
  --signal-amber: #a86408;
  --signal-cobalt: #1d4ed8;
  --focus-amber: #f5ad35;
  --btn-primary-bg: #0e1b2a;
  --btn-primary-hover: #152538;
  --btn-primary-ink: #e8eef5;
  --btn-secondary-bg: #fafcfe;
  --btn-secondary-hover: #e8eff6;
  --btn-secondary-ink: #112031;
  --stamp-red-bg: rgba(184, 50, 38, 0.10);
  --stamp-teal-bg: rgba(15, 118, 110, 0.10);
  --stamp-amber-bg: rgba(168, 100, 8, 0.10);
  --stamp-cobalt-bg: rgba(29, 78, 216, 0.10);
}
@media (prefers-color-scheme: dark) {
  :root {
    --prussian-frame: #09121d;
    --prussian-elevated: #122133;
    --prussian-line: #233b56;
    --prussian-ink: #e8eef5;
    --prussian-muted: #93a7be;
    --vellum-ground: #0d1826;
    --vellum-plate: #122133;
    --vellum-alt: #172a40;
    --chalk-hairline: #233b56;
    --chalk-strong: #36577c;
    --ink-primary: #e8eef5;
    --ink-muted: #93a7be;
    --drafting-red: #f06558;
    --signal-teal: #2dd4bf;
    --signal-amber: #f5ad35;
    --signal-cobalt: #60a5fa;
    --focus-amber: #f5ad35;
    --btn-primary-bg: #09121d;
    --btn-primary-hover: #1b314b;
    --btn-primary-ink: #e8eef5;
    --btn-secondary-bg: #122133;
    --btn-secondary-hover: #172a40;
    --btn-secondary-ink: #e8eef5;
    --stamp-red-bg: rgba(240, 101, 88, 0.12);
    --stamp-teal-bg: rgba(45, 212, 191, 0.12);
    --stamp-amber-bg: rgba(245, 173, 53, 0.12);
    --stamp-cobalt-bg: rgba(96, 165, 250, 0.12);
  }
}
*, *::before, *::after {
  box-sizing: border-box;
}
html, body {
  margin: 0;
  padding: 0;
  min-height: 100%;
  overflow-x: clip;
  background-color: var(--vellum-ground);
  color: var(--ink-primary);
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", "Liberation Sans", sans-serif;
  font-size: 13px;
  line-height: 1.5;
}
.topbar {
  height: 48px;
  background-color: var(--prussian-frame);
  border-bottom: 1px solid var(--prussian-line);
  color: var(--prussian-ink);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 20px;
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  font-size: 14px;
  font-weight: 700;
  letter-spacing: 0;
  color: var(--prussian-ink);
  text-decoration: none;
  min-height: 44px;
}
.brand:hover {
  color: var(--prussian-ink);
}
.brand-mark {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  border: 1px solid var(--prussian-line);
  background-color: var(--prussian-elevated);
  font-family: ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, monospace;
  font-size: 12px;
  font-weight: 600;
  color: var(--prussian-ink);
  border-radius: 0;
}
.frame-note {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-family: ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, monospace;
  font-size: 12px;
  font-variant-numeric: tabular-nums;
  color: var(--prussian-muted);
}
.status-dot {
  width: 7px;
  height: 7px;
  border-radius: 9999px;
  background-color: var(--signal-teal);
  flex: none;
}
.status-dot-red { background-color: var(--drafting-red); }
.status-dot-amber { background-color: var(--signal-amber); }
.status-dot-cobalt { background-color: var(--signal-cobalt); }
.shell {
  min-height: calc(100vh - 48px);
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding: 40px 16px;
}
.plate {
  width: 100%;
  max-width: 560px;
  min-width: 0;
  background-color: var(--vellum-plate);
  border: 1px solid var(--chalk-strong);
  border-radius: 0;
}
.plate-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  padding: 12px 20px;
  background-color: var(--vellum-alt);
  border-bottom: 1px solid var(--chalk-hairline);
}
.stamp {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 0;
  font-family: ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, monospace;
  font-size: 12px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  letter-spacing: 0.02em;
  text-transform: uppercase;
}
.stamp-red {
  color: var(--drafting-red);
  border: 1.5px solid var(--drafting-red);
  background-color: var(--stamp-red-bg);
}
.stamp-teal {
  color: var(--signal-teal);
  border: 1.5px solid var(--signal-teal);
  background-color: var(--stamp-teal-bg);
}
.stamp-amber {
  color: var(--signal-amber);
  border: 1.5px solid var(--signal-amber);
  background-color: var(--stamp-amber-bg);
}
.stamp-cobalt {
  color: var(--signal-cobalt);
  border: 1.5px solid var(--signal-cobalt);
  background-color: var(--stamp-cobalt-bg);
}
.plate-meta {
  font-family: ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, monospace;
  font-size: 12px;
  font-variant-numeric: tabular-nums;
  color: var(--ink-muted);
}
.plate-body {
  padding: 20px;
}
h1 {
  margin: 0 0 10px 0;
  font-size: 20px;
  font-weight: 700;
  line-height: 1.25;
  letter-spacing: -0.01em;
  color: var(--ink-primary);
  overflow-wrap: anywhere;
}
p {
  margin: 0 0 12px 0;
  font-size: 13px;
  line-height: 1.5;
  color: var(--ink-primary);
}
.guidance {
  color: var(--ink-muted);
  margin-bottom: 16px;
}
.meta-grid {
  margin: 16px 0 20px 0;
  border: 1px solid var(--chalk-hairline);
  background-color: var(--vellum-ground);
}
.meta-row {
  display: grid;
  grid-template-columns: minmax(110px, 140px) minmax(0, 1fr);
  gap: 8px 12px;
  padding: 10px 12px;
  border-bottom: 1px solid var(--chalk-hairline);
}
.meta-row:last-child {
  border-bottom: 0;
}
.meta-key {
  font-size: 12px;
  font-weight: 650;
  color: var(--ink-muted);
}
.meta-val {
  font-family: ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, monospace;
  font-size: 12px;
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  color: var(--ink-primary);
  overflow-wrap: anywhere;
}
.actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--chalk-hairline);
}
.confirm-form {
  margin: 0;
  display: inline-flex;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 44px;
  padding: 0 16px;
  border-radius: 0;
  font-family: inherit;
  font-size: 12px;
  font-weight: 650;
  line-height: 1.3;
  text-decoration: none;
  cursor: pointer;
  transition: background-color 120ms ease, border-color 120ms ease;
}
.btn-primary {
  background-color: var(--btn-primary-bg);
  color: var(--btn-primary-ink);
  border: 1px solid var(--chalk-strong);
}
.btn-primary:hover {
  background-color: var(--btn-primary-hover);
  color: var(--btn-primary-ink);
}
.btn-secondary {
  background-color: var(--btn-secondary-bg);
  color: var(--btn-secondary-ink);
  border: 1px solid var(--chalk-strong);
}
.btn-secondary:hover {
  background-color: var(--btn-secondary-hover);
  color: var(--btn-secondary-ink);
}
a:focus-visible, button:focus-visible {
  outline: 3px solid var(--focus-amber);
  outline-offset: 2px;
}
@media (max-width: 520px) {
  .shell { padding: 20px 12px; }
  .plate-body { padding: 16px; }
  .meta-row { grid-template-columns: 1fr; }
  .actions { flex-direction: column; align-items: stretch; }
  .confirm-form, .btn { width: 100%; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    transition: none !important;
    animation: none !important;
  }
}
`

var confirmInterstitialTmpl = template.Must(template.New("confirm-interstitial").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.PageTitle}}</title>
<style nonce="{{.Nonce}}">` + vellumInterstitialCSS + `</style>
</head>
<body>
<header class="topbar">
  <a class="brand" href="{{.BackHref}}"><span class="brand-mark" aria-hidden="true">AB</span><span>Anvil Bench</span></a>
  <span class="frame-note"><span class="status-dot status-dot-amber" aria-hidden="true"></span><span>Cross-site confirmation</span></span>
</header>
<main class="shell">
  <section class="plate" aria-labelledby="interstitial-heading">
    <div class="plate-header">
      <span class="stamp {{.StampClass}}">{{.StampLabel}}</span>
      <span class="plate-meta">Origin verification</span>
    </div>
    <div class="plate-body">
      <h1 id="interstitial-heading">{{.Heading}}</h1>
      <p>{{.Summary}}</p>
      <dl class="meta-grid">
        <div class="meta-row">
          <dt class="meta-key">Bench owner</dt>
          <dd class="meta-val">{{.TargetOwner}}</dd>
        </div>
        <div class="meta-row">
          <dt class="meta-key">Sandbox ID</dt>
          <dd class="meta-val">{{.SandboxID}}</dd>
        </div>
        <div class="meta-row">
          <dt class="meta-key">Action</dt>
          <dd class="meta-val">{{.ActionKind}}</dd>
        </div>
      </dl>
      <div class="actions">
        <form class="confirm-form" method="POST" action="{{.FormAction}}">
          <input type="hidden" name="confirm" value="1">
          <button class="btn btn-primary" type="submit">{{.SubmitLabel}}</button>
        </form>
        <a class="btn btn-secondary" href="{{.BackHref}}">{{.BackLabel}}</a>
      </div>
    </div>
  </section>
</main>
</body>
</html>
`))

var errorInterstitialTmpl = template.Must(template.New("error-interstitial").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.PageTitle}}</title>
<style nonce="{{.Nonce}}">` + vellumInterstitialCSS + `</style>
</head>
<body>
<header class="topbar">
  <a class="brand" href="{{.BrandHref}}"><span class="brand-mark" aria-hidden="true">AB</span><span>Anvil Bench</span></a>
  <span class="frame-note"><span class="status-dot {{if eq .StatusCode "403"}}status-dot-red{{else if eq .StatusCode "503"}}status-dot-amber{{else}}status-dot-cobalt{{end}}" aria-hidden="true"></span><span>HTTP {{.StatusCode}}</span></span>
</header>
<main class="shell">
  <section class="plate" aria-labelledby="interstitial-heading">
    <div class="plate-header">
      <span class="stamp {{.StampClass}}">{{.StampLabel}}</span>
      <span class="plate-meta">HTTP {{.StatusCode}}</span>
    </div>
    <div class="plate-body">
      <h1 id="interstitial-heading">{{.Heading}}</h1>
      <p>{{.Summary}}</p>
      <p class="guidance">{{.Guidance}}</p>
      <div class="actions">
        <a class="btn btn-primary" href="{{.PrimaryHref}}">{{.PrimaryLabel}}</a>
        {{- if .SecondaryHref}}
        <a class="btn btn-secondary" href="{{.SecondaryHref}}">{{.SecondaryLabel}}</a>
        {{- end}}
      </div>
    </div>
  </section>
</main>
</body>
</html>
`))
