package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

const (
	// ACAI1Prefix is the canonical version prefix for X-Anvil-Connect-Identity tokens.
	ACAI1Prefix = "acai1"

	// ACAI1Version is the required integer claim version for acai1 tokens.
	ACAI1Version = 1

	// ACAI1Issuer is the required issuer claim for acai1 tokens.
	ACAI1Issuer = "anvil-connect"

	// ACAI1HeaderName is the canonical HTTP header carrying an acai1 assertion.
	ACAI1HeaderName = "X-Anvil-Connect-Identity"

	// MaxACAI1TTL is the maximum permitted acai1 lifetime (exp - iat).
	MaxACAI1TTL = 30 * time.Second

	// MaxACAI1HeaderBytes is the maximum permitted acai1 header length in bytes.
	MaxACAI1HeaderBytes = 2048

	hmacSHA256B64Len = 43
)

var acai1RequiredClaims = []string{
	"v",
	"iss",
	"kid",
	"sub",
	"role",
	"resource",
	"host",
	"method",
	"target_sha256",
	"sid",
	"epoch",
	"pg",
	"sg",
	"iat",
	"exp",
	"session_exp",
	"jti",
}

// ACAI1Claims represents the 17 canonical claims of an acai1 signed identity header.
type ACAI1Claims struct {
	V            int    `json:"v"`
	Iss          string `json:"iss"`
	KID          string `json:"kid"`
	Sub          string `json:"sub"`
	Role         string `json:"role"`
	Resource     string `json:"resource"`
	Host         string `json:"host"`
	Method       string `json:"method"`
	TargetSHA256 string `json:"target_sha256"`
	SID          string `json:"sid"`
	Epoch        string `json:"epoch"`
	PG           int64  `json:"pg"`
	SG           int64  `json:"sg"`
	IAT          int64  `json:"iat"`
	Exp          int64  `json:"exp"`
	SessionExp   int64  `json:"session_exp"`
	JTI          string `json:"jti"`
}

// ACAI1VerifierConfig configures a canonical acai1 verifier.
//
// Secret and KID form the primary key. AdditionalKeys maps extra KIDs to their
// secrets so a verifier accepts both old and new keys during a hitless
// rotation; a token verifies only when its signature matches one ring secret
// and its kid claim names that same secret's KID.
type ACAI1VerifierConfig struct {
	Secret         []byte
	KID            string
	AdditionalKeys map[string][]byte
	Resource       string
	Host           string
	MaxTTL         time.Duration
	MaxClockSkew   time.Duration
	MaxHeaderBytes int
	ReplayCache    *ReplayCache
	Now            func() time.Time
}

// ACAI1VerifyRequest carries per-request bindings that must exactly match the acai1 claims.
type ACAI1VerifyRequest struct {
	Resource     string
	Host         string
	Method       string
	TargetSHA256 string
}

// ACAI1Verifier verifies acai1 HMAC-SHA256 assertions with constant-time comparison,
// strict claim validation, bounded clock skew, and fail-closed JTI replay protection.
type ACAI1Verifier struct {
	secrets        [][]byte
	kids           []string
	resource       string
	host           string
	maxTTL         time.Duration
	maxClockSkew   time.Duration
	maxHeaderBytes int
	replayCache    *ReplayCache
	now            func() time.Time
}

// NewACAI1Verifier constructs a validated ACAI1Verifier.
func NewACAI1Verifier(cfg ACAI1VerifierConfig) (*ACAI1Verifier, error) {
	if len(cfg.Secret) < MinHMACKeyBytes {
		return nil, fmt.Errorf("%w: acai1 secret must be at least %d bytes", ErrInvalidKey, MinHMACKeyBytes)
	}
	if !isSafeIdentifier(cfg.KID, 128) {
		return nil, fmt.Errorf("%w: acai1 kid must be non-empty", ErrInvalidConfig)
	}
	kids, secrets, err := buildACAI1KeyRing(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Resource != "" && !isSafeIdentifier(cfg.Resource, 128) {
		return nil, fmt.Errorf("%w: invalid acai1 default resource", ErrInvalidConfig)
	}
	if cfg.Host != "" && !isSafeIdentifier(cfg.Host, 255) {
		return nil, fmt.Errorf("%w: invalid acai1 default host", ErrInvalidConfig)
	}

	maxTTL := cfg.MaxTTL
	if maxTTL == 0 {
		maxTTL = MaxACAI1TTL
	}
	if maxTTL < time.Second || maxTTL > MaxACAI1TTL || maxTTL%time.Second != 0 {
		return nil, fmt.Errorf("%w: acai1 max TTL must be whole seconds in [1s, %s]", ErrInvalidConfig, MaxACAI1TTL)
	}

	maxSkew := cfg.MaxClockSkew
	if maxSkew == 0 {
		maxSkew = DefaultMaxClockSkew
	}
	if maxSkew < 0 || maxSkew > MaxAllowedClockSkew {
		return nil, fmt.Errorf("%w: acai1 max clock skew must be in [0, %s]", ErrInvalidConfig, MaxAllowedClockSkew)
	}

	maxBytes := cfg.MaxHeaderBytes
	if maxBytes == 0 {
		maxBytes = MaxACAI1HeaderBytes
	}
	if maxBytes < 1 || maxBytes > MaxACAI1HeaderBytes {
		return nil, fmt.Errorf("%w: acai1 max header bytes must be in [1, %d]", ErrInvalidConfig, MaxACAI1HeaderBytes)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	cache := cfg.ReplayCache
	if cache == nil {
		cache = NewReplayCache(DefaultReplayCapacity, nowFn)
	}

	return &ACAI1Verifier{
		secrets:        secrets,
		kids:           kids,
		resource:       cfg.Resource,
		host:           cfg.Host,
		maxTTL:         maxTTL,
		maxClockSkew:   maxSkew,
		maxHeaderBytes: maxBytes,
		replayCache:    cache,
		now:            nowFn,
	}, nil
}

// buildACAI1KeyRing validates the primary and additional keys and returns the
// ring as parallel KID and secret slices, primary first, additional keys in
// sorted KID order. Duplicate KIDs or duplicate secrets are rejected so a
// matching signature always identifies exactly one KID.
func buildACAI1KeyRing(cfg ACAI1VerifierConfig) ([]string, [][]byte, error) {
	if len(cfg.AdditionalKeys) > MaxVerificationRingKeys {
		return nil, nil, fmt.Errorf("%w: acai1 accepts at most %d additional keys", ErrInvalidConfig, MaxVerificationRingKeys)
	}
	extraKIDs := make([]string, 0, len(cfg.AdditionalKeys))
	for kid := range cfg.AdditionalKeys {
		extraKIDs = append(extraKIDs, kid)
	}
	sort.Strings(extraKIDs)

	kids := make([]string, 0, 1+len(extraKIDs))
	secrets := make([][]byte, 0, 1+len(extraKIDs))
	kids = append(kids, cfg.KID)
	secrets = append(secrets, cloneBytes(cfg.Secret))
	for _, kid := range extraKIDs {
		secret := cfg.AdditionalKeys[kid]
		if !isSafeIdentifier(kid, 128) || kid == cfg.KID {
			return nil, nil, fmt.Errorf("%w: invalid or duplicate acai1 additional kid", ErrInvalidConfig)
		}
		if len(secret) < MinHMACKeyBytes {
			return nil, nil, fmt.Errorf("%w: acai1 additional secret must be at least %d bytes", ErrInvalidKey, MinHMACKeyBytes)
		}
		for _, existing := range secrets {
			if hmac.Equal(existing, secret) {
				return nil, nil, fmt.Errorf("%w: duplicate acai1 secret in key ring", ErrInvalidConfig)
			}
		}
		kids = append(kids, kid)
		secrets = append(secrets, cloneBytes(secret))
	}
	return kids, secrets, nil
}

// TargetSHA256 computes the canonical lowercase 64-hex SHA-256 digest of a request target.
func TargetSHA256(requestTarget string) string {
	sum := sha256.Sum256([]byte(requestTarget))
	return hex.EncodeToString(sum[:])
}

// SignACAI1 validates claims and produces a canonical acai1 token signed with secret.
func SignACAI1(secret []byte, claims ACAI1Claims) (string, error) {
	if len(secret) < MinHMACKeyBytes {
		return "", fmt.Errorf("%w: acai1 secret must be at least %d bytes", ErrInvalidKey, MinHMACKeyBytes)
	}
	if err := validateACAI1ClaimsStructure(&claims, MaxACAI1TTL); err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("%w: marshal claims: %v", ErrMalformedToken, err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := ACAI1Prefix + "." + payloadB64
	mac := computeHMACSHA256(secret, signingInput)
	sigB64 := base64.RawURLEncoding.EncodeToString(mac)
	token := signingInput + "." + sigB64
	if len(token) > MaxACAI1HeaderBytes {
		return "", fmt.Errorf("%w: %d > %d", ErrTokenTooLarge, len(token), MaxACAI1HeaderBytes)
	}
	return token, nil
}

// Verify validates an acai1 header token against cryptographic, structural,
// binding, temporal, and single-use replay invariants. The JTI is recorded in
// the replay cache only after every other check succeeds.
func (v *ACAI1Verifier) Verify(token string, req ACAI1VerifyRequest) (*ACAI1Claims, error) {
	if v == nil || len(v.secrets) == 0 || len(v.secrets) != len(v.kids) || v.replayCache == nil || v.now == nil {
		return nil, ErrInvalidConfig
	}

	expectedResource, err := resolveExpectedBinding(v.resource, req.Resource, "resource")
	if err != nil {
		return nil, err
	}
	expectedHost, err := resolveExpectedBinding(v.host, req.Host, "host")
	if err != nil {
		return nil, err
	}
	if !isSafeIdentifier(req.Method, 32) {
		return nil, fmt.Errorf("%w: expected method must be non-empty", ErrInvalidConfig)
	}
	if !isLowerHex(req.TargetSHA256, 64) {
		return nil, fmt.Errorf("%w: expected target_sha256 must be 64 lowercase hex chars", ErrInvalidConfig)
	}

	if len(token) == 0 {
		return nil, fmt.Errorf("%w: empty token", ErrMalformedToken)
	}
	if len(token) > v.maxHeaderBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrTokenTooLarge, len(token), v.maxHeaderBytes)
	}

	signingInput, payloadB64, sigB64, err := splitToken(token, ACAI1Prefix)
	if err != nil {
		return nil, err
	}
	if len(sigB64) != hmacSHA256B64Len {
		return nil, fmt.Errorf("%w: invalid signature length", ErrInvalidSignature)
	}

	sigBytes, err := decodeStrictBase64URL(sigB64)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	if len(sigBytes) != sha256.Size {
		return nil, fmt.Errorf("%w: invalid signature byte length", ErrInvalidSignature)
	}

	// Verify the signature against every ring secret before any payload decoding.
	matched := matchHMACRing(v.secrets, signingInput, sigBytes)
	if matched < 0 {
		return nil, ErrInvalidSignature
	}

	payloadJSON, err := decodeStrictBase64URL(payloadB64)
	if err != nil {
		return nil, err
	}

	claims, err := parseACAI1Claims(payloadJSON)
	if err != nil {
		return nil, err
	}

	if err := validateACAI1ClaimsStructure(claims, v.maxTTL); err != nil {
		return nil, err
	}

	if !constantTimeStringEqual(claims.KID, v.kids[matched]) {
		return nil, fmt.Errorf("%w: kid mismatch", ErrClaimMismatch)
	}
	if !constantTimeStringEqual(claims.Resource, expectedResource) {
		return nil, fmt.Errorf("%w: resource mismatch", ErrClaimMismatch)
	}
	if !constantTimeStringEqual(claims.Host, expectedHost) {
		return nil, fmt.Errorf("%w: host mismatch", ErrClaimMismatch)
	}
	if !constantTimeStringEqual(claims.Method, req.Method) {
		return nil, fmt.Errorf("%w: method mismatch", ErrClaimMismatch)
	}
	if !constantTimeStringEqual(claims.TargetSHA256, req.TargetSHA256) {
		return nil, fmt.Errorf("%w: target_sha256 mismatch", ErrClaimMismatch)
	}

	now := v.now().UTC()
	iatTime := time.Unix(claims.IAT, 0).UTC()
	expTime := time.Unix(claims.Exp, 0).UTC()

	if iatTime.After(now.Add(v.maxClockSkew)) {
		return nil, fmt.Errorf("%w: iat exceeds clock skew", ErrTokenNotYetValid)
	}
	// claims.Exp <= claims.SessionExp is already enforced structurally, so
	// now < expTime + maxClockSkew guarantees session_exp is also within skew.
	retainUntil := expTime.Add(v.maxClockSkew)
	if !now.Before(retainUntil) {
		return nil, fmt.Errorf("%w: token exp elapsed", ErrTokenExpired)
	}

	// Record JTI only after every cryptographic, binding, and temporal check passes.
	// The JTI is scoped to the verified subject so one subject cannot exhaust
	// the global replay capacity.
	if err := v.replayCache.CheckAndRecordScoped(claims.Sub, claims.JTI, retainUntil); err != nil {
		return nil, err
	}

	return claims, nil
}

func parseACAI1Claims(payloadJSON []byte) (*ACAI1Claims, error) {
	fields, err := decodeStrictJSONObject(payloadJSON, acai1RequiredClaims)
	if err != nil {
		return nil, err
	}

	vNum, err := requireInt64Claim(fields, "v")
	if err != nil {
		return nil, err
	}
	if vNum != ACAI1Version {
		return nil, fmt.Errorf("%w: v must be %d", ErrInvalidClaim, ACAI1Version)
	}
	iss, err := requireStringClaim(fields, "iss")
	if err != nil {
		return nil, err
	}
	kid, err := requireStringClaim(fields, "kid")
	if err != nil {
		return nil, err
	}
	sub, err := requireStringClaim(fields, "sub")
	if err != nil {
		return nil, err
	}
	role, err := requireStringClaim(fields, "role")
	if err != nil {
		return nil, err
	}
	resource, err := requireStringClaim(fields, "resource")
	if err != nil {
		return nil, err
	}
	host, err := requireStringClaim(fields, "host")
	if err != nil {
		return nil, err
	}
	method, err := requireStringClaim(fields, "method")
	if err != nil {
		return nil, err
	}
	targetSHA256, err := requireStringClaim(fields, "target_sha256")
	if err != nil {
		return nil, err
	}
	sid, err := requireStringClaim(fields, "sid")
	if err != nil {
		return nil, err
	}
	epoch, err := requireStringClaim(fields, "epoch")
	if err != nil {
		return nil, err
	}
	pg, err := requireInt64Claim(fields, "pg")
	if err != nil {
		return nil, err
	}
	sg, err := requireInt64Claim(fields, "sg")
	if err != nil {
		return nil, err
	}
	iat, err := requireInt64Claim(fields, "iat")
	if err != nil {
		return nil, err
	}
	exp, err := requireInt64Claim(fields, "exp")
	if err != nil {
		return nil, err
	}
	sessionExp, err := requireInt64Claim(fields, "session_exp")
	if err != nil {
		return nil, err
	}
	jti, err := requireStringClaim(fields, "jti")
	if err != nil {
		return nil, err
	}

	return &ACAI1Claims{
		V:            int(vNum),
		Iss:          iss,
		KID:          kid,
		Sub:          sub,
		Role:         role,
		Resource:     resource,
		Host:         host,
		Method:       method,
		TargetSHA256: targetSHA256,
		SID:          sid,
		Epoch:        epoch,
		PG:           pg,
		SG:           sg,
		IAT:          iat,
		Exp:          exp,
		SessionExp:   sessionExp,
		JTI:          jti,
	}, nil
}

func validateACAI1ClaimsStructure(c *ACAI1Claims, maxTTL time.Duration) error {
	if c.V != ACAI1Version {
		return fmt.Errorf("%w: v must be %d", ErrInvalidClaim, ACAI1Version)
	}
	if c.Iss != ACAI1Issuer {
		return fmt.Errorf("%w: iss must be %q", ErrInvalidClaim, ACAI1Issuer)
	}
	if !isSafeIdentifier(c.KID, 128) {
		return fmt.Errorf("%w: invalid kid", ErrInvalidClaim)
	}
	if !IsHumanPrincipal(c.Sub) {
		return fmt.Errorf("%w: sub must match ^human:[0-9a-f]{64}$", ErrInvalidClaim)
	}
	if !isValidRole(c.Role) {
		return fmt.Errorf("%w: role must be member or admin", ErrInvalidClaim)
	}
	if !isSafeIdentifier(c.Resource, 128) {
		return fmt.Errorf("%w: invalid resource", ErrInvalidClaim)
	}
	if !isSafeIdentifier(c.Host, 255) {
		return fmt.Errorf("%w: invalid host", ErrInvalidClaim)
	}
	if !isSafeIdentifier(c.Method, 32) {
		return fmt.Errorf("%w: invalid method", ErrInvalidClaim)
	}
	if !isLowerHex(c.TargetSHA256, 64) {
		return fmt.Errorf("%w: target_sha256 must be 64 lowercase hex chars", ErrInvalidClaim)
	}
	if !isLowerHex(c.SID, 32) {
		return fmt.Errorf("%w: sid must be 32 lowercase hex chars", ErrInvalidClaim)
	}
	if !isLowerHex(c.Epoch, 64) {
		return fmt.Errorf("%w: epoch must be 64 lowercase hex chars", ErrInvalidClaim)
	}
	if c.PG < 1 {
		return fmt.Errorf("%w: pg must be >= 1", ErrInvalidClaim)
	}
	if c.SG < 1 {
		return fmt.Errorf("%w: sg must be >= 1", ErrInvalidClaim)
	}
	if c.IAT <= 0 || c.Exp <= c.IAT || c.Exp > maxUnixTimestamp {
		return fmt.Errorf("%w: exp must be strictly greater than positive iat and within valid timestamp range", ErrInvalidClaim)
	}
	maxTTLSec := int64(maxTTL / time.Second)
	if c.Exp-c.IAT > maxTTLSec {
		return fmt.Errorf("%w: ttl %ds exceeds max %ds", ErrInvalidClaim, c.Exp-c.IAT, maxTTLSec)
	}
	if c.SessionExp <= 0 || c.Exp > c.SessionExp || c.SessionExp > maxUnixTimestamp {
		return fmt.Errorf("%w: exp must not exceed valid session_exp", ErrInvalidClaim)
	}
	if !isLowerHex(c.JTI, 32) {
		return fmt.Errorf("%w: jti must be 32 lowercase hex chars", ErrInvalidClaim)
	}
	return nil
}

func resolveExpectedBinding(configured, requested, field string) (string, error) {
	if configured == "" && requested == "" {
		return "", fmt.Errorf("%w: expected %s must be configured or supplied", ErrInvalidConfig, field)
	}
	if configured != "" && requested != "" && configured != requested {
		return "", fmt.Errorf("%w: requested %s conflicts with verifier configuration", ErrClaimMismatch, field)
	}
	if requested != "" {
		return requested, nil
	}
	return configured, nil
}

func computeHMACSHA256(secret []byte, message string) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(message))
	return mac.Sum(nil)
}
