package crypto

import (
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

const (
	// ARI1Prefix is the canonical version prefix for X-Anvil-Roam-Identity tokens.
	ARI1Prefix = "ari1"

	// ARI1Version is the required integer claim version for ari1 tokens.
	ARI1Version = 1

	// ARI1HeaderName is the canonical HTTP header carrying an ari1 assertion.
	ARI1HeaderName = "X-Anvil-Roam-Identity"

	// MaxARI1TTL is the maximum permitted ari1 lifetime (exp - iat).
	MaxARI1TTL = 30 * time.Second

	// MaxARI1TokenBytes is the maximum permitted ari1 header length in bytes.
	MaxARI1TokenBytes = 2048

	ed25519SigB64Len = 86
)

var ari1RequiredClaims = []string{
	"v",
	"sandbox_id",
	"sub",
	"username",
	"role",
	"iat",
	"exp",
	"jti",
}

// ARI1Claims represents the 8 canonical claims of an Ed25519-signed ari1 assertion.
type ARI1Claims struct {
	V         int    `json:"v"`
	SandboxID string `json:"sandbox_id"`
	Sub       string `json:"sub"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	IAT       int64  `json:"iat"`
	Exp       int64  `json:"exp"`
	JTI       string `json:"jti"`
}

// ARI1SignerConfig configures an Ed25519 ari1 signer.
type ARI1SignerConfig struct {
	PrivateKey stdcrypto.PrivateKey
	TTL        time.Duration
	Now        func() time.Time
}

// ARI1Signer signs ari1 assertions using an Ed25519 private key.
type ARI1Signer struct {
	priv ed25519.PrivateKey
	ttl  time.Duration
	now  func() time.Time
}

// NewARI1Signer constructs a validated Ed25519 ARI1Signer, rejecting non-Ed25519,
// wrong-length, or corrupted private keys.
func NewARI1Signer(cfg ARI1SignerConfig) (*ARI1Signer, error) {
	priv, ok := cfg.PrivateKey.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: ari1 signer requires a %d-byte Ed25519 private key", ErrInvalidKey, ed25519.PrivateKeySize)
	}
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	if subtle.ConstantTimeCompare(priv[ed25519.SeedSize:], derived[ed25519.SeedSize:]) != 1 {
		return nil, fmt.Errorf("%w: ed25519 private key public component mismatch", ErrInvalidKey)
	}

	ttl := cfg.TTL
	if ttl == 0 {
		ttl = MaxARI1TTL
	}
	if ttl < time.Second || ttl > MaxARI1TTL || ttl%time.Second != 0 {
		return nil, fmt.Errorf("%w: ari1 TTL must be whole seconds in [1s, %s]", ErrInvalidConfig, MaxARI1TTL)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &ARI1Signer{
		priv: ed25519.PrivateKey(cloneBytes(priv)),
		ttl:  ttl,
		now:  nowFn,
	}, nil
}

// Sign validates and signs claims into an ari1.<base64url-json>.<base64url-ed25519-sig> token.
// Zero values for V, IAT, Exp, and JTI are populated with canonical defaults before signing.
func (s *ARI1Signer) Sign(claims ARI1Claims) (string, error) {
	if s == nil || len(s.priv) != ed25519.PrivateKeySize || s.now == nil {
		return "", ErrInvalidConfig
	}

	if claims.V == 0 {
		claims.V = ARI1Version
	}
	if claims.IAT == 0 {
		claims.IAT = s.now().UTC().Unix()
	}
	if claims.Exp == 0 {
		claims.Exp = claims.IAT + int64(s.ttl/time.Second)
	}
	if claims.JTI == "" {
		jti, err := randomHex16()
		if err != nil {
			return "", fmt.Errorf("crypto: generate jti: %w", err)
		}
		claims.JTI = jti
	}

	if err := validateARI1ClaimsStructure(&claims, MaxARI1TTL); err != nil {
		return "", err
	}

	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("%w: marshal claims: %v", ErrMalformedToken, err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := ARI1Prefix + "." + payloadB64
	sig := ed25519.Sign(s.priv, []byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	token := signingInput + "." + sigB64
	if len(token) > MaxARI1TokenBytes {
		return "", fmt.Errorf("%w: %d > %d", ErrTokenTooLarge, len(token), MaxARI1TokenBytes)
	}
	return token, nil
}

// ARI1VerifierConfig configures an Ed25519 ari1 verifier.
//
// PublicKey is the primary key. AdditionalPublicKeys lists extra keys accepted
// during a hitless signing-key rotation; a token verifies when its signature
// is valid under any ring key.
type ARI1VerifierConfig struct {
	PublicKey            stdcrypto.PublicKey
	AdditionalPublicKeys []ed25519.PublicKey
	SandboxID            string
	MaxTTL               time.Duration
	MaxClockSkew         time.Duration
	ReplayCache          *ReplayCache
	Now                  func() time.Time
}

// ARI1Verifier verifies Ed25519 ari1 assertions with strict sandbox_id binding,
// bounded clock skew, and fail-closed single-use JTI replay protection.
type ARI1Verifier struct {
	pubs         []ed25519.PublicKey
	sandboxID    string
	maxTTL       time.Duration
	maxClockSkew time.Duration
	replayCache  *ReplayCache
	now          func() time.Time
}

// NewARI1Verifier constructs a validated Ed25519 ARI1Verifier, rejecting
// non-Ed25519, all-zero, or wrong-length public keys.
func NewARI1Verifier(cfg ARI1VerifierConfig) (*ARI1Verifier, error) {
	pub, ok := cfg.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize || isAllZero(pub) {
		return nil, fmt.Errorf("%w: ari1 verifier requires a valid %d-byte Ed25519 public key", ErrInvalidKey, ed25519.PublicKeySize)
	}
	if len(cfg.AdditionalPublicKeys) > MaxVerificationRingKeys {
		return nil, fmt.Errorf("%w: ari1 accepts at most %d additional public keys", ErrInvalidConfig, MaxVerificationRingKeys)
	}
	pubs := make([]ed25519.PublicKey, 0, 1+len(cfg.AdditionalPublicKeys))
	pubs = append(pubs, ed25519.PublicKey(cloneBytes(pub)))
	for _, extra := range cfg.AdditionalPublicKeys {
		if len(extra) != ed25519.PublicKeySize || isAllZero(extra) {
			return nil, fmt.Errorf("%w: ari1 additional public key must be a valid %d-byte Ed25519 key", ErrInvalidKey, ed25519.PublicKeySize)
		}
		for _, existing := range pubs {
			if subtle.ConstantTimeCompare(existing, extra) == 1 {
				return nil, fmt.Errorf("%w: duplicate ari1 public key in key ring", ErrInvalidConfig)
			}
		}
		pubs = append(pubs, ed25519.PublicKey(cloneBytes(extra)))
	}
	if cfg.SandboxID != "" && !isSafeIdentifier(cfg.SandboxID, 48) {
		return nil, fmt.Errorf("%w: invalid default sandbox_id", ErrInvalidConfig)
	}

	maxTTL := cfg.MaxTTL
	if maxTTL == 0 {
		maxTTL = MaxARI1TTL
	}
	if maxTTL < time.Second || maxTTL > MaxARI1TTL || maxTTL%time.Second != 0 {
		return nil, fmt.Errorf("%w: ari1 max TTL must be whole seconds in [1s, %s]", ErrInvalidConfig, MaxARI1TTL)
	}

	maxSkew := cfg.MaxClockSkew
	if maxSkew == 0 {
		maxSkew = DefaultMaxClockSkew
	}
	if maxSkew < 0 || maxSkew > MaxAllowedClockSkew {
		return nil, fmt.Errorf("%w: ari1 max clock skew must be in [0, %s]", ErrInvalidConfig, MaxAllowedClockSkew)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	cache := cfg.ReplayCache
	if cache == nil {
		cache = NewReplayCache(DefaultReplayCapacity, nowFn)
	}

	return &ARI1Verifier{
		pubs:         pubs,
		sandboxID:    cfg.SandboxID,
		maxTTL:       maxTTL,
		maxClockSkew: maxSkew,
		replayCache:  cache,
		now:          nowFn,
	}, nil
}

// Verify validates an ari1 token against Ed25519 signature, strict claim structure,
// exact sandbox_id binding, TTL, clock skew, and single-use JTI replay protection.
// The JTI is recorded in the replay cache only after all other checks succeed.
func (v *ARI1Verifier) Verify(token string, expectedSandboxID string) (*ARI1Claims, error) {
	if v == nil || len(v.pubs) == 0 || v.replayCache == nil || v.now == nil {
		return nil, ErrInvalidConfig
	}

	sandboxID, err := resolveExpectedBinding(v.sandboxID, expectedSandboxID, "sandbox_id")
	if err != nil {
		return nil, err
	}
	if !isSafeIdentifier(sandboxID, 48) {
		return nil, fmt.Errorf("%w: invalid expected sandbox_id", ErrInvalidConfig)
	}

	if len(token) == 0 {
		return nil, fmt.Errorf("%w: empty token", ErrMalformedToken)
	}
	if len(token) > MaxARI1TokenBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrTokenTooLarge, len(token), MaxARI1TokenBytes)
	}

	signingInput, payloadB64, sigB64, err := splitToken(token, ARI1Prefix)
	if err != nil {
		return nil, err
	}
	if len(sigB64) != ed25519SigB64Len {
		return nil, fmt.Errorf("%w: invalid ed25519 signature length", ErrInvalidSignature)
	}

	sigBytes, err := decodeStrictBase64URL(sigB64)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid ed25519 signature byte length", ErrInvalidSignature)
	}

	// Verify the signature against every ring key before any payload decoding.
	verified := 0
	for _, pub := range v.pubs {
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, []byte(signingInput), sigBytes) {
			verified |= 1
		}
	}
	if verified != 1 {
		return nil, ErrInvalidSignature
	}

	payloadJSON, err := decodeStrictBase64URL(payloadB64)
	if err != nil {
		return nil, err
	}

	claims, err := parseARI1Claims(payloadJSON)
	if err != nil {
		return nil, err
	}

	if err := validateARI1ClaimsStructure(claims, v.maxTTL); err != nil {
		return nil, err
	}

	if !constantTimeStringEqual(claims.SandboxID, sandboxID) {
		return nil, fmt.Errorf("%w: sandbox_id mismatch", ErrClaimMismatch)
	}

	now := v.now().UTC()
	iatTime := time.Unix(claims.IAT, 0).UTC()
	expTime := time.Unix(claims.Exp, 0).UTC()

	if iatTime.After(now.Add(v.maxClockSkew)) {
		return nil, fmt.Errorf("%w: iat exceeds clock skew", ErrTokenNotYetValid)
	}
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

// ParseEd25519PublicKeyPEM parses a single SPKI PEM-encoded Ed25519 public key,
// rejecting non-Ed25519 keys, trailing PEM blocks, and invalid lengths.
func ParseEd25519PublicKeyPEM(pemBytes []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, fmt.Errorf("%w: expected single PUBLIC KEY PEM block", ErrInvalidKey)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse SPKI public key: %v", ErrInvalidKey, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize || isAllZero(pub) {
		return nil, fmt.Errorf("%w: SPKI key is not a valid Ed25519 public key", ErrInvalidKey)
	}
	return ed25519.PublicKey(cloneBytes(pub)), nil
}

// ParseEd25519PrivateKeyPEM parses a single PKCS#8 PEM-encoded Ed25519 private key,
// rejecting non-Ed25519 keys, trailing PEM blocks, and invalid lengths.
func ParseEd25519PrivateKeyPEM(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PRIVATE KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, fmt.Errorf("%w: expected single PRIVATE KEY PEM block", ErrInvalidKey)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse PKCS8 private key: %v", ErrInvalidKey, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: PKCS8 key is not a valid Ed25519 private key", ErrInvalidKey)
	}
	return ed25519.PrivateKey(cloneBytes(priv)), nil
}

func parseARI1Claims(payloadJSON []byte) (*ARI1Claims, error) {
	fields, err := decodeStrictJSONObject(payloadJSON, ari1RequiredClaims)
	if err != nil {
		return nil, err
	}

	vNum, err := requireInt64Claim(fields, "v")
	if err != nil {
		return nil, err
	}
	if vNum != ARI1Version {
		return nil, fmt.Errorf("%w: v must be %d", ErrInvalidClaim, ARI1Version)
	}
	sandboxID, err := requireStringClaim(fields, "sandbox_id")
	if err != nil {
		return nil, err
	}
	sub, err := requireStringClaim(fields, "sub")
	if err != nil {
		return nil, err
	}
	username, err := requireStringClaim(fields, "username")
	if err != nil {
		return nil, err
	}
	role, err := requireStringClaim(fields, "role")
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
	jti, err := requireStringClaim(fields, "jti")
	if err != nil {
		return nil, err
	}

	return &ARI1Claims{
		V:         int(vNum),
		SandboxID: sandboxID,
		Sub:       sub,
		Username:  username,
		Role:      role,
		IAT:       iat,
		Exp:       exp,
		JTI:       jti,
	}, nil
}

func validateARI1ClaimsStructure(c *ARI1Claims, maxTTL time.Duration) error {
	if c.V != ARI1Version {
		return fmt.Errorf("%w: v must be %d", ErrInvalidClaim, ARI1Version)
	}
	if !isSafeIdentifier(c.SandboxID, 48) {
		return fmt.Errorf("%w: invalid sandbox_id", ErrInvalidClaim)
	}
	if !IsHumanPrincipal(c.Sub) {
		return fmt.Errorf("%w: sub must match ^human:[0-9a-f]{64}$", ErrInvalidClaim)
	}
	if !isSafeClaimString(c.Username, 64) {
		return fmt.Errorf("%w: invalid username", ErrInvalidClaim)
	}
	if !isValidRole(c.Role) {
		return fmt.Errorf("%w: role must be member or admin", ErrInvalidClaim)
	}
	if c.IAT <= 0 || c.Exp <= c.IAT || c.Exp > maxUnixTimestamp {
		return fmt.Errorf("%w: exp must be strictly greater than positive iat and within valid timestamp range", ErrInvalidClaim)
	}
	maxTTLSec := int64(maxTTL / time.Second)
	if c.Exp-c.IAT > maxTTLSec {
		return fmt.Errorf("%w: ttl %ds exceeds max %ds", ErrInvalidClaim, c.Exp-c.IAT, maxTTLSec)
	}
	if !isLowerHex(c.JTI, 32) {
		return fmt.Errorf("%w: jti must be 32 lowercase hex chars", ErrInvalidClaim)
	}
	return nil
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}
