package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const (
	// HRT1Prefix is the canonical version prefix for __Host-roam-target cookie values.
	HRT1Prefix = "hrt1"

	// HRT1CookieName is the canonical host-locked cookie name for cross-bench routing.
	HRT1CookieName = "__Host-roam-target"

	// MaxHRT1TokenBytes is the maximum permitted hrt1 cookie value length in bytes.
	MaxHRT1TokenBytes = 2048
)

var hrt1RequiredClaims = []string{
	"sub",
	"epoch",
	"pg",
	"target_sandbox_id",
	"exp",
}

// HRT1Claims represents the 5 bound fields of a __Host-roam-target cookie token.
type HRT1Claims struct {
	Sub             string `json:"sub"`
	Epoch           string `json:"epoch"`
	PG              int64  `json:"pg"`
	TargetSandboxID string `json:"target_sandbox_id"`
	Exp             int64  `json:"exp"`
}

// HRT1Binding carries the caller identity context that a verified hrt1 cookie must match.
// Sub, Epoch, and PG are required; TargetSandboxID is enforced when non-empty.
type HRT1Binding struct {
	Sub             string
	Epoch           string
	PG              int64
	TargetSandboxID string
}

// HRT1Config configures an HMAC-SHA256 hrt1 signer and verifier.
//
// Secret signs new cookies and verifies existing ones. PreviousSecrets are
// verification-only secrets retained during a hitless rotation so cookies
// signed before the rotation stay valid until they expire.
type HRT1Config struct {
	Secret          []byte
	PreviousSecrets [][]byte
	MaxClockSkew    time.Duration
	Now             func() time.Time
}

// HRT1Codec signs and verifies __Host-roam-target (hrt1) cookie values using
// constant-time HMAC-SHA256 and bounded clock skew.
type HRT1Codec struct {
	secret       []byte
	verifyRing   [][]byte
	maxClockSkew time.Duration
	now          func() time.Time
}

// NewHRT1Codec constructs a validated HRT1Codec.
func NewHRT1Codec(cfg HRT1Config) (*HRT1Codec, error) {
	if len(cfg.Secret) < MinHMACKeyBytes {
		return nil, fmt.Errorf("%w: hrt1 secret must be at least %d bytes", ErrInvalidKey, MinHMACKeyBytes)
	}
	if len(cfg.PreviousSecrets) > MaxVerificationRingKeys {
		return nil, fmt.Errorf("%w: hrt1 accepts at most %d previous secrets", ErrInvalidConfig, MaxVerificationRingKeys)
	}
	ring := make([][]byte, 0, 1+len(cfg.PreviousSecrets))
	ring = append(ring, cloneBytes(cfg.Secret))
	for _, prev := range cfg.PreviousSecrets {
		if len(prev) < MinHMACKeyBytes {
			return nil, fmt.Errorf("%w: hrt1 previous secret must be at least %d bytes", ErrInvalidKey, MinHMACKeyBytes)
		}
		for _, existing := range ring {
			if hmac.Equal(existing, prev) {
				return nil, fmt.Errorf("%w: duplicate hrt1 secret in key ring", ErrInvalidConfig)
			}
		}
		ring = append(ring, cloneBytes(prev))
	}
	maxSkew := cfg.MaxClockSkew
	if maxSkew == 0 {
		maxSkew = DefaultMaxClockSkew
	}
	if maxSkew < 0 || maxSkew > MaxAllowedClockSkew {
		return nil, fmt.Errorf("%w: hrt1 max clock skew must be in [0, %s]", ErrInvalidConfig, MaxAllowedClockSkew)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &HRT1Codec{
		secret:       cloneBytes(cfg.Secret),
		verifyRing:   ring,
		maxClockSkew: maxSkew,
		now:          nowFn,
	}, nil
}

// Sign validates and signs claims into an hrt1.<base64url-json>.<base64url-hmac-sha256-43> value.
func (c *HRT1Codec) Sign(claims HRT1Claims) (string, error) {
	if c == nil || len(c.secret) < MinHMACKeyBytes || c.now == nil {
		return "", ErrInvalidConfig
	}
	if err := validateHRT1ClaimsStructure(&claims); err != nil {
		return "", err
	}

	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("%w: marshal claims: %v", ErrMalformedToken, err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := HRT1Prefix + "." + payloadB64
	mac := computeHMACSHA256(c.secret, signingInput)
	sigB64 := base64.RawURLEncoding.EncodeToString(mac)
	token := signingInput + "." + sigB64
	if len(token) > MaxHRT1TokenBytes {
		return "", fmt.Errorf("%w: %d > %d", ErrTokenTooLarge, len(token), MaxHRT1TokenBytes)
	}
	return token, nil
}

// Verify validates an hrt1 cookie value against HMAC-SHA256, strict 5-field JSON
// structure, caller binding (sub, epoch, pg, and optional target_sandbox_id), and
// expiration within bounded clock skew.
func (c *HRT1Codec) Verify(token string, binding HRT1Binding) (*HRT1Claims, error) {
	if c == nil || len(c.verifyRing) == 0 || c.now == nil {
		return nil, ErrInvalidConfig
	}
	if !IsHumanPrincipal(binding.Sub) {
		return nil, fmt.Errorf("%w: binding sub must match ^human:[0-9a-f]{64}$", ErrInvalidConfig)
	}
	if !isLowerHex(binding.Epoch, 64) {
		return nil, fmt.Errorf("%w: binding epoch must be 64 lowercase hex chars", ErrInvalidConfig)
	}
	if binding.PG < 1 {
		return nil, fmt.Errorf("%w: binding pg must be >= 1", ErrInvalidConfig)
	}
	if binding.TargetSandboxID != "" && !isSafeIdentifier(binding.TargetSandboxID, 48) {
		return nil, fmt.Errorf("%w: invalid binding target_sandbox_id", ErrInvalidConfig)
	}

	if len(token) == 0 {
		return nil, fmt.Errorf("%w: empty token", ErrMalformedToken)
	}
	if len(token) > MaxHRT1TokenBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrTokenTooLarge, len(token), MaxHRT1TokenBytes)
	}

	signingInput, payloadB64, sigB64, err := splitToken(token, HRT1Prefix)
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

	// Verify the signature against the current and previous secrets before any
	// payload decoding.
	if matchHMACRing(c.verifyRing, signingInput, sigBytes) < 0 {
		return nil, ErrInvalidSignature
	}

	payloadJSON, err := decodeStrictBase64URL(payloadB64)
	if err != nil {
		return nil, err
	}

	claims, err := parseHRT1Claims(payloadJSON)
	if err != nil {
		return nil, err
	}
	if err := validateHRT1ClaimsStructure(claims); err != nil {
		return nil, err
	}

	if !constantTimeStringEqual(claims.Sub, binding.Sub) {
		return nil, fmt.Errorf("%w: sub mismatch", ErrClaimMismatch)
	}
	if !constantTimeStringEqual(claims.Epoch, binding.Epoch) {
		return nil, fmt.Errorf("%w: epoch mismatch", ErrClaimMismatch)
	}
	if claims.PG != binding.PG {
		return nil, fmt.Errorf("%w: pg mismatch", ErrClaimMismatch)
	}
	if binding.TargetSandboxID != "" && !constantTimeStringEqual(claims.TargetSandboxID, binding.TargetSandboxID) {
		return nil, fmt.Errorf("%w: target_sandbox_id mismatch", ErrClaimMismatch)
	}

	now := c.now().UTC()
	expTime := time.Unix(claims.Exp, 0).UTC()
	if !now.Before(expTime.Add(c.maxClockSkew)) {
		return nil, fmt.Errorf("%w: target cookie expired", ErrTokenExpired)
	}

	return claims, nil
}

// NewTargetCookie constructs the canonical __Host-roam-target cookie enforcing
// HttpOnly, Secure, SameSite=Lax, Path=/, and no Domain attribute.
func NewTargetCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     HRT1CookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}

func parseHRT1Claims(payloadJSON []byte) (*HRT1Claims, error) {
	fields, err := decodeStrictJSONObject(payloadJSON, hrt1RequiredClaims)
	if err != nil {
		return nil, err
	}

	sub, err := requireStringClaim(fields, "sub")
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
	targetSandboxID, err := requireStringClaim(fields, "target_sandbox_id")
	if err != nil {
		return nil, err
	}
	exp, err := requireInt64Claim(fields, "exp")
	if err != nil {
		return nil, err
	}

	return &HRT1Claims{
		Sub:             sub,
		Epoch:           epoch,
		PG:              pg,
		TargetSandboxID: targetSandboxID,
		Exp:             exp,
	}, nil
}

func validateHRT1ClaimsStructure(c *HRT1Claims) error {
	if !IsHumanPrincipal(c.Sub) {
		return fmt.Errorf("%w: sub must match ^human:[0-9a-f]{64}$", ErrInvalidClaim)
	}
	if !isLowerHex(c.Epoch, 64) {
		return fmt.Errorf("%w: epoch must be 64 lowercase hex chars", ErrInvalidClaim)
	}
	if c.PG < 1 {
		return fmt.Errorf("%w: pg must be >= 1", ErrInvalidClaim)
	}
	if !isSafeIdentifier(c.TargetSandboxID, 48) {
		return fmt.Errorf("%w: invalid target_sandbox_id", ErrInvalidClaim)
	}
	if c.Exp <= 0 || c.Exp > maxUnixTimestamp {
		return fmt.Errorf("%w: exp must be a positive timestamp within valid range", ErrInvalidClaim)
	}
	return nil
}
