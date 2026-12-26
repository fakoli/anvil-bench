package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/fakoli/anvil-bench/internal/crypto"
)

const (
	// CSRFHeaderName is the canonical HTTP header carrying the signed CSRF token.
	CSRFHeaderName = "X-Anvil-CSRF-Token"

	// CSRFCookieName is the __Host-scoped cookie carrying the signed CSRF token.
	CSRFCookieName = "__Host-anvil-csrf"

	csrfTokenPrefix    = "csrf1"
	csrfTokenVersion   = 1
	maxCSRFTokenBytes  = 1024
	defaultCSRFTTL     = 12 * time.Hour
	csrfReuseMinWindow = 1 * time.Hour
	csrfClockSkew      = 5 * time.Second
)

var (
	// ErrCSRFInvalid indicates a missing, malformed, expired, mismatched, or forged CSRF token.
	ErrCSRFInvalid = errors.New("api: invalid CSRF token")
)

type csrfClaims struct {
	V      int    `json:"v"`
	Sub    string `json:"sub"`
	SID    string `json:"sid"`
	Epoch  string `json:"epoch"`
	PG     int64  `json:"pg"`
	Origin string `json:"origin"`
	IAT    int64  `json:"iat"`
	Exp    int64  `json:"exp"`
	Nonce  string `json:"nonce"`
}

var allowedCSRFClaimKeys = map[string]struct{}{
	"v":      {},
	"sub":    {},
	"sid":    {},
	"epoch":  {},
	"pg":     {},
	"origin": {},
	"iat":    {},
	"exp":    {},
	"nonce":  {},
}

// CSRFManager issues and verifies HMAC-SHA256 CSRF tokens bound to the verified
// acai1 principal, session ID, epoch, principal generation, and public origin.
type CSRFManager struct {
	secret       []byte
	publicOrigin string
	ttl          time.Duration
	now          func() time.Time
}

// NewCSRFManager constructs a validated CSRFManager.
// If secret is empty, a fresh 32-byte CSPRNG secret is generated.
// If secret is provided, it must be at least crypto.MinHMACKeyBytes (32) bytes.
func NewCSRFManager(secret []byte, publicOrigin string, ttl time.Duration, now func() time.Time) (*CSRFManager, error) {
	canonicalOrigin, _, err := normalizeOriginAndHost(publicOrigin, "")
	if err != nil {
		return nil, err
	}

	var key []byte
	if len(secret) == 0 {
		key = make([]byte, crypto.MinHMACKeyBytes)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return nil, fmt.Errorf("%w: generate CSRF secret: %v", ErrInvalidConfig, err)
		}
	} else {
		if len(secret) < crypto.MinHMACKeyBytes {
			return nil, fmt.Errorf("%w: CSRF secret must be at least %d bytes", ErrInvalidConfig, crypto.MinHMACKeyBytes)
		}
		key = make([]byte, len(secret))
		copy(key, secret)
	}

	if ttl <= 0 {
		ttl = defaultCSRFTTL
	}
	if now == nil {
		now = time.Now
	}

	return &CSRFManager{
		secret:       key,
		publicOrigin: canonicalOrigin,
		ttl:          ttl,
		now:          now,
	}, nil
}

// Issue mints a signed CSRF token bound to the caller's verified acai1 claims
// and configured public origin, capped by claims.SessionExp.
func (m *CSRFManager) Issue(claims *crypto.ACAI1Claims) (string, time.Time, error) {
	if m == nil || claims == nil {
		return "", time.Time{}, ErrCSRFInvalid
	}

	now := m.now().UTC()
	nowUnix := now.Unix()
	expUnix := now.Add(m.ttl).Unix()
	if claims.SessionExp > 0 && claims.SessionExp < expUnix {
		expUnix = claims.SessionExp
	}
	if expUnix <= nowUnix {
		return "", time.Time{}, fmt.Errorf("%w: session expired", ErrCSRFInvalid)
	}

	var rawNonce [16]byte
	if _, err := io.ReadFull(rand.Reader, rawNonce[:]); err != nil {
		return "", time.Time{}, fmt.Errorf("generate CSRF nonce: %w", err)
	}

	payload := csrfClaims{
		V:      csrfTokenVersion,
		Sub:    claims.Sub,
		SID:    claims.SID,
		Epoch:  claims.Epoch,
		PG:     claims.PG,
		Origin: m.publicOrigin,
		IAT:    nowUnix,
		Exp:    expUnix,
		Nonce:  hex.EncodeToString(rawNonce[:]),
	}

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("marshal CSRF claims: %w", err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(rawJSON)
	signingInput := csrfTokenPrefix + "." + payloadB64
	mac := computeHMAC(m.secret, signingInput)
	sigB64 := base64.RawURLEncoding.EncodeToString(mac)
	token := signingInput + "." + sigB64
	return token, time.Unix(expUnix, 0).UTC(), nil
}

// Attach issues (or reuses an existing still-valid cookie token) and attaches
// both the X-Anvil-CSRF-Token response header and the __Host-anvil-csrf cookie.
func (m *CSRFManager) Attach(w http.ResponseWriter, r *http.Request, claims *crypto.ACAI1Claims) (string, time.Time, error) {
	if m == nil || claims == nil {
		return "", time.Time{}, ErrCSRFInvalid
	}

	// Reuse an existing valid cookie token for the same session if it has plenty of life left
	// so concurrent browser tabs do not churn cookies unnecessarily.
	if r != nil {
		if c, err := r.Cookie(CSRFCookieName); err == nil && c.Value != "" {
			if existing, err := m.VerifyToken(c.Value, claims); err == nil {
				expTime := time.Unix(existing.Exp, 0).UTC()
				if expTime.Sub(m.now().UTC()) >= csrfReuseMinWindow {
					w.Header().Set(CSRFHeaderName, c.Value)
					return c.Value, expTime, nil
				}
			}
		}
	}

	token, expTime, err := m.Issue(claims)
	if err != nil {
		return "", time.Time{}, err
	}

	maxAge := int(expTime.Sub(m.now().UTC()).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}

	w.Header().Set(CSRFHeaderName, token)
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: false, // Exposed to same-origin SPA; request header is always required on mutations.
		SameSite: http.SameSiteStrictMode,
	})
	return token, expTime, nil
}

// ValidateRequest enforces strict CSRF checks on mutating HTTP requests:
//   - Sec-Fetch-Site (when present) must be "same-origin".
//   - Origin (when present) must exactly match the configured public origin.
//   - Referer (when Origin is absent and Referer is present) must match the configured public origin.
//   - X-Anvil-CSRF-Token header must be present once and verify against the caller's acai1 claims.
//   - If __Host-anvil-csrf cookie is also present, it must also verify for the same caller.
func (m *CSRFManager) ValidateRequest(r *http.Request, claims *crypto.ACAI1Claims) (string, string, error) {
	if m == nil || r == nil || claims == nil {
		return "csrf_invalid", "CSRF validation failed", ErrCSRFInvalid
	}

	// 1. Strict Sec-Fetch-Site verification when present.
	fetchSiteValues := r.Header.Values("Sec-Fetch-Site")
	if len(fetchSiteValues) > 1 {
		return "csrf_fetch_site_rejected", "duplicate Sec-Fetch-Site header is forbidden", ErrCSRFInvalid
	}
	if len(fetchSiteValues) == 1 {
		site := strings.ToLower(strings.TrimSpace(fetchSiteValues[0]))
		if site != "same-origin" {
			return "csrf_fetch_site_rejected", "cross-site or non-same-origin mutation rejected", ErrCSRFInvalid
		}
	}

	// 2. Strict Origin verification when present.
	originValues := r.Header.Values("Origin")
	if len(originValues) > 1 {
		return "csrf_origin_mismatch", "duplicate Origin header is forbidden", ErrCSRFInvalid
	}
	if len(originValues) == 1 {
		origin := strings.TrimSpace(originValues[0])
		if subtle.ConstantTimeCompare([]byte(origin), []byte(m.publicOrigin)) != 1 {
			return "csrf_origin_mismatch", "request Origin does not match configured public origin", ErrCSRFInvalid
		}
	} else {
		// 3. When Origin is absent, validate Referer if present.
		refererValues := r.Header.Values("Referer")
		if len(refererValues) > 1 {
			return "csrf_origin_mismatch", "duplicate Referer header is forbidden", ErrCSRFInvalid
		}
		if len(refererValues) == 1 {
			ref := strings.TrimSpace(refererValues[0])
			refURL, err := url.Parse(ref)
			if err != nil || refURL.Scheme != "https" || refURL.Host == "" {
				return "csrf_origin_mismatch", "malformed Referer header", ErrCSRFInvalid
			}
			refOrigin := refURL.Scheme + "://" + refURL.Host
			if subtle.ConstantTimeCompare([]byte(refOrigin), []byte(m.publicOrigin)) != 1 {
				return "csrf_origin_mismatch", "request Referer does not match configured public origin", ErrCSRFInvalid
			}
		}
	}

	// 4. Require exactly one X-Anvil-CSRF-Token header.
	headerTokens := r.Header.Values(CSRFHeaderName)
	if len(headerTokens) == 0 {
		return "csrf_missing", "missing required X-Anvil-CSRF-Token header", ErrCSRFInvalid
	}
	if len(headerTokens) > 1 {
		return "csrf_invalid", "duplicate X-Anvil-CSRF-Token header is forbidden", ErrCSRFInvalid
	}

	if _, err := m.VerifyToken(headerTokens[0], claims); err != nil {
		return "csrf_invalid", "invalid, expired, or mismatched CSRF token", ErrCSRFInvalid
	}

	// 5. Defense in depth: if __Host-anvil-csrf cookie is present, it must also be valid for this caller.
	if c, err := r.Cookie(CSRFCookieName); err == nil && c.Value != "" {
		if _, err := m.VerifyToken(c.Value, claims); err != nil {
			return "csrf_invalid", "CSRF cookie failed validation for active principal", ErrCSRFInvalid
		}
	}

	return "", "", nil
}

// VerifyToken cryptographically validates token and enforces exact binding to claims and publicOrigin.
func (m *CSRFManager) VerifyToken(token string, claims *crypto.ACAI1Claims) (*csrfClaims, error) {
	if m == nil || claims == nil {
		return nil, ErrCSRFInvalid
	}
	if len(token) == 0 || len(token) > maxCSRFTokenBytes {
		return nil, ErrCSRFInvalid
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != csrfTokenPrefix || parts[1] == "" || parts[2] == "" {
		return nil, ErrCSRFInvalid
	}
	payloadB64 := parts[1]
	sigB64 := parts[2]
	if len(sigB64) != 43 {
		return nil, ErrCSRFInvalid
	}

	sigBytes, err := decodeStrictBase64URL(sigB64)
	if err != nil || len(sigBytes) != sha256.Size {
		return nil, ErrCSRFInvalid
	}

	signingInput := parts[0] + "." + payloadB64
	expectedMAC := computeHMAC(m.secret, signingInput)
	if !hmac.Equal(sigBytes, expectedMAC) {
		return nil, ErrCSRFInvalid
	}

	payloadJSON, err := decodeStrictBase64URL(payloadB64)
	if err != nil {
		return nil, ErrCSRFInvalid
	}

	fields, err := decodeStrictJSONObject(payloadJSON, allowedCSRFClaimKeys)
	if err != nil {
		return nil, ErrCSRFInvalid
	}
	if len(fields) != len(allowedCSRFClaimKeys) {
		return nil, ErrCSRFInvalid
	}

	v, err := decodeStrictInt64(fields["v"])
	if err != nil || v != csrfTokenVersion {
		return nil, ErrCSRFInvalid
	}
	sub, err := decodeStrictString(fields["sub"])
	if err != nil {
		return nil, ErrCSRFInvalid
	}
	sid, err := decodeStrictString(fields["sid"])
	if err != nil {
		return nil, ErrCSRFInvalid
	}
	epoch, err := decodeStrictString(fields["epoch"])
	if err != nil {
		return nil, ErrCSRFInvalid
	}
	pg, err := decodeStrictInt64(fields["pg"])
	if err != nil || pg < 1 {
		return nil, ErrCSRFInvalid
	}
	origin, err := decodeStrictString(fields["origin"])
	if err != nil {
		return nil, ErrCSRFInvalid
	}
	iat, err := decodeStrictInt64(fields["iat"])
	if err != nil || iat <= 0 {
		return nil, ErrCSRFInvalid
	}
	exp, err := decodeStrictInt64(fields["exp"])
	if err != nil || exp <= iat {
		return nil, ErrCSRFInvalid
	}
	nonce, err := decodeStrictString(fields["nonce"])
	if err != nil || len(nonce) != 32 {
		return nil, ErrCSRFInvalid
	}

	// Verify exact session & principal bindings in constant time.
	if subtle.ConstantTimeCompare([]byte(sub), []byte(claims.Sub)) != 1 {
		return nil, ErrCSRFInvalid
	}
	if subtle.ConstantTimeCompare([]byte(sid), []byte(claims.SID)) != 1 {
		return nil, ErrCSRFInvalid
	}
	if subtle.ConstantTimeCompare([]byte(epoch), []byte(claims.Epoch)) != 1 {
		return nil, ErrCSRFInvalid
	}
	if pg != claims.PG {
		return nil, ErrCSRFInvalid
	}
	if subtle.ConstantTimeCompare([]byte(origin), []byte(m.publicOrigin)) != 1 {
		return nil, ErrCSRFInvalid
	}

	now := m.now().UTC()
	if time.Unix(iat, 0).UTC().After(now.Add(csrfClockSkew)) {
		return nil, ErrCSRFInvalid
	}
	if !now.Before(time.Unix(exp, 0).UTC()) {
		return nil, ErrCSRFInvalid
	}
	if claims.SessionExp > 0 && exp > claims.SessionExp {
		return nil, ErrCSRFInvalid
	}

	return &csrfClaims{
		V:      int(v),
		Sub:    sub,
		SID:    sid,
		Epoch:  epoch,
		PG:     pg,
		Origin: origin,
		IAT:    iat,
		Exp:    exp,
		Nonce:  nonce,
	}, nil
}

func computeHMAC(secret []byte, message string) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(message))
	return mac.Sum(nil)
}

func decodeStrictBase64URL(s string) ([]byte, error) {
	if len(s) == 0 {
		return nil, errors.New("empty base64url segment")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return nil, errors.New("invalid base64url character")
		}
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

// decodeStrictJSONObject parses raw as a single JSON object using exact
// case-sensitive key matching, rejecting unknown keys, duplicate keys,
// non-object roots, and trailing JSON tokens.
func decodeStrictJSONObject(raw []byte, allowed map[string]struct{}) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("malformed JSON object: %v", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("payload must be a JSON object")
	}

	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("malformed JSON object key: %v", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("JSON object key must be a string")
		}
		if _, permitted := allowed[key]; !permitted {
			return nil, fmt.Errorf("unknown field %q", key)
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("duplicate field %q", key)
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, fmt.Errorf("malformed value for field %q: %v", key, err)
		}
		fields[key] = val
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("malformed JSON object terminator: %v", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errors.New("expected closing brace for JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected trailing JSON data")
	}
	return fields, nil
}

func decodeStrictString(raw json.RawMessage) (string, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", errors.New("must be a string, not null")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", errors.New("must be a string")
	}
	return s, nil
}

func decodeStrictBool(raw json.RawMessage) (bool, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false, errors.New("must be a boolean, not null")
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, errors.New("must be a boolean")
	}
	return b, nil
}

func decodeStrictInt64(raw json.RawMessage) (int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, errors.New("must be an integer, not null")
	}
	// Accept strictly unquoted JSON integer literals (-?(0|[1-9][0-9]*)).
	// Rejects quoted numeric strings ("3600"), floats (1.5), exponents (1e3), booleans, etc.
	idx := 0
	if trimmed[0] == '-' {
		idx = 1
	}
	if idx >= len(trimmed) {
		return 0, errors.New("must be an integer")
	}
	if trimmed[idx] == '0' {
		if idx+1 != len(trimmed) {
			return 0, errors.New("must be an integer")
		}
	} else if trimmed[idx] >= '1' && trimmed[idx] <= '9' {
		for i := idx + 1; i < len(trimmed); i++ {
			if trimmed[i] < '0' || trimmed[i] > '9' {
				return 0, errors.New("must be an integer")
			}
		}
	} else {
		return 0, errors.New("must be an integer")
	}
	n, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil {
		return 0, errors.New("must be an integer")
	}
	return n, nil
}

func decodeStrictStringSlice(raw json.RawMessage) ([]string, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, errors.New("must be an array of strings, not null")
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil {
		return nil, errors.New("must be an array of strings")
	}
	out := make([]string, len(elems))
	for i, elem := range elems {
		s, err := decodeStrictString(elem)
		if err != nil {
			return nil, fmt.Errorf("element %d %v", i, err)
		}
		out[i] = s
	}
	return out, nil
}
