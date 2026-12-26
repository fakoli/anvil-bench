// Package crypto implements Anvil Bench's canonical token cryptography and
// fail-closed replay protection for acai1 (HMAC-SHA256), ari1 (Ed25519),
// and hrt1 (__Host-roam-target HMAC-SHA256).
package crypto

import (
	"bytes"
	"container/heap"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// DefaultReplayCapacity is the default bounded JTI replay cache capacity per service.
	DefaultReplayCapacity = 50000

	// DefaultMaxClockSkew is the default allowed clock skew for token timestamps.
	DefaultMaxClockSkew = 5 * time.Second

	// MaxAllowedClockSkew is the hard upper bound on permitted clock skew.
	MaxAllowedClockSkew = 5 * time.Second

	// MinHMACKeyBytes is the minimum allowed HMAC-SHA256 secret length (256 bits).
	MinHMACKeyBytes = 32

	// maxUnixTimestamp bounds Unix second claims to 9999-12-31T23:59:59Z so
	// time.Unix(..., 0).Add(skew) can never overflow Go's internal int64 representation.
	maxUnixTimestamp int64 = 253402300799
)

var (
	// ErrReplayCacheFull indicates the bounded replay cache is saturated with
	// live unexpired entries. Callers must fail closed (HTTP 503).
	ErrReplayCacheFull = errors.New("crypto: replay cache full")

	// ErrReplayDetected indicates a single-use JTI has already been consumed.
	ErrReplayDetected = errors.New("crypto: jti replay detected")

	// ErrInvalidConfig indicates an invalid verifier, signer, or cache configuration.
	ErrInvalidConfig = errors.New("crypto: invalid configuration")

	// ErrInvalidKey indicates a missing, non-Ed25519, corrupted, or wrong-length key.
	ErrInvalidKey = errors.New("crypto: invalid cryptographic key")

	// ErrTokenTooLarge indicates the token exceeds its maximum allowed byte length.
	ErrTokenTooLarge = errors.New("crypto: token exceeds maximum allowed size")

	// ErrMalformedToken indicates structural, base64url, or JSON decoding errors.
	ErrMalformedToken = errors.New("crypto: malformed token")

	// ErrInvalidSignature indicates signature verification failed or signature length is invalid.
	ErrInvalidSignature = errors.New("crypto: invalid signature")

	// ErrMissingClaim indicates one or more required claims are absent.
	ErrMissingClaim = errors.New("crypto: missing required claim")

	// ErrUnknownClaim indicates an unrecognized claim field was present in the payload.
	ErrUnknownClaim = errors.New("crypto: unknown claim")

	// ErrDuplicateClaim indicates a JSON key appeared more than once in the payload.
	ErrDuplicateClaim = errors.New("crypto: duplicate claim key")

	// ErrInvalidClaim indicates a claim failed type, format, range, or TTL validation.
	ErrInvalidClaim = errors.New("crypto: invalid claim value")

	// ErrClaimMismatch indicates a verified claim did not match the expected binding.
	ErrClaimMismatch = errors.New("crypto: claim binding mismatch")

	// ErrTokenExpired indicates the token or backing session has expired beyond clock skew.
	ErrTokenExpired = errors.New("crypto: token expired")

	// ErrTokenNotYetValid indicates the token iat is further in the future than allowed skew.
	ErrTokenNotYetValid = errors.New("crypto: token issued in the future")
)

type replayEntry struct {
	jti       string
	expiresAt time.Time
	index     int
}

type replayHeap []*replayEntry

func (h replayHeap) Len() int           { return len(h) }
func (h replayHeap) Less(i, j int) bool { return h[i].expiresAt.Before(h[j].expiresAt) }
func (h replayHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}

func (h *replayHeap) Push(x any) {
	entry := x.(*replayEntry)
	entry.index = len(*h)
	*h = append(*h, entry)
}

func (h *replayHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*h = old[:n-1]
	return item
}

// ReplayCache is a bounded, thread-safe, fail-closed single-use JTI replay cache.
// Expired entries are pruned before saturation is declared; live unexpired entries
// are never evicted.
type ReplayCache struct {
	mu       sync.Mutex
	capacity int
	now      func() time.Time
	entries  map[string]*replayEntry
	heap     replayHeap
}

// NewReplayCache creates a bounded ReplayCache. A non-positive capacity defaults
// to DefaultReplayCapacity; a nil clock defaults to time.Now.
func NewReplayCache(capacity int, now func() time.Time) *ReplayCache {
	if capacity <= 0 {
		capacity = DefaultReplayCapacity
	}
	if now == nil {
		now = time.Now
	}
	prealloc := capacity
	if prealloc > 1024 {
		prealloc = 1024
	}
	return &ReplayCache{
		capacity: capacity,
		now:      now,
		entries:  make(map[string]*replayEntry, prealloc),
		heap:     make(replayHeap, 0, prealloc),
	}
}

// CheckAndRecord checks whether jti is already live in the cache and, if not,
// records it until expiresAt (exclusive: expired once now >= expiresAt).
//
// If the cache is at capacity, expired entries are pruned first. If capacity
// remains full with live unexpired entries, ErrReplayCacheFull is returned
// without evicting any live entry.
func (c *ReplayCache) CheckAndRecord(jti string, expiresAt time.Time) error {
	if c == nil || c.capacity <= 0 || c.entries == nil || c.now == nil {
		return ErrInvalidConfig
	}
	if jti == "" {
		return fmt.Errorf("%w: empty jti", ErrInvalidClaim)
	}
	expUTC := expiresAt.UTC()
	if expUTC.IsZero() {
		return fmt.Errorf("%w: zero expiry", ErrInvalidClaim)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now().UTC()
	if !expUTC.After(now) {
		return ErrTokenExpired
	}

	if existing, ok := c.entries[jti]; ok {
		if now.Before(existing.expiresAt) {
			return ErrReplayDetected
		}
		heap.Remove(&c.heap, existing.index)
		delete(c.entries, jti)
	}

	if len(c.entries) >= c.capacity {
		c.pruneLocked(now)
		if len(c.entries) >= c.capacity {
			return ErrReplayCacheFull
		}
	}

	entry := &replayEntry{
		jti:       jti,
		expiresAt: expUTC,
	}
	c.entries[jti] = entry
	heap.Push(&c.heap, entry)
	return nil
}

// Contains reports whether jti is currently present and unexpired in the cache.
func (c *ReplayCache) Contains(jti string) bool {
	if c == nil || c.entries == nil || c.now == nil || jti == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[jti]
	if !ok {
		return false
	}
	return c.now().UTC().Before(entry.expiresAt)
}

// Prune removes all expired entries as of the current clock and returns the
// number of entries removed.
func (c *ReplayCache) Prune() int {
	if c == nil || c.entries == nil || c.now == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pruneLocked(c.now().UTC())
}

// Len prunes expired entries and returns the number of live entries currently stored.
func (c *ReplayCache) Len() int {
	if c == nil || c.entries == nil || c.now == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(c.now().UTC())
	return len(c.entries)
}

// Capacity returns the maximum number of live entries permitted in the cache.
func (c *ReplayCache) Capacity() int {
	if c == nil {
		return 0
	}
	return c.capacity
}

func (c *ReplayCache) pruneLocked(now time.Time) int {
	pruned := 0
	for len(c.heap) > 0 && !now.Before(c.heap[0].expiresAt) {
		entry := heap.Pop(&c.heap).(*replayEntry)
		delete(c.entries, entry.jti)
		pruned++
	}
	return pruned
}

// splitToken splits a canonical "<prefix>.<payload>.<sig>" token and returns
// signingInput ("<prefix>.<payload>"), payloadB64, and sigB64.
func splitToken(token, expectedPrefix string) (signingInput, payloadB64, sigB64 string, err error) {
	firstDot := strings.IndexByte(token, '.')
	if firstDot <= 0 {
		return "", "", "", fmt.Errorf("%w: missing prefix delimiter", ErrMalformedToken)
	}
	if token[:firstDot] != expectedPrefix {
		return "", "", "", fmt.Errorf("%w: unexpected token prefix", ErrMalformedToken)
	}
	rest := token[firstDot+1:]
	secondDot := strings.IndexByte(rest, '.')
	if secondDot <= 0 || secondDot == len(rest)-1 {
		return "", "", "", fmt.Errorf("%w: invalid segment structure", ErrMalformedToken)
	}
	payloadB64 = rest[:secondDot]
	sigB64 = rest[secondDot+1:]
	if strings.IndexByte(sigB64, '.') >= 0 {
		return "", "", "", fmt.Errorf("%w: unexpected extra segment", ErrMalformedToken)
	}
	signingInput = token[:firstDot+1+secondDot]
	return signingInput, payloadB64, sigB64, nil
}

// decodeStrictBase64URL strictly validates raw unpadded base64url characters
// (rejecting whitespace, CR/LF, padding '=', and non-canonical trailing bits).
func decodeStrictBase64URL(s string) ([]byte, error) {
	if len(s) == 0 {
		return nil, fmt.Errorf("%w: empty base64url segment", ErrMalformedToken)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return nil, fmt.Errorf("%w: invalid base64url character", ErrMalformedToken)
		}
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64url encoding: %v", ErrMalformedToken, err)
	}
	return decoded, nil
}

// decodeStrictJSONObject parses a flat JSON object whose keys must match
// requiredKeys exactly (case-sensitive), rejecting unknown keys, duplicate keys,
// missing keys, null values, nested objects/arrays, and trailing data.
func decodeStrictJSONObject(payload []byte, requiredKeys []string) (map[string]any, error) {
	allowed := make(map[string]struct{}, len(requiredKeys))
	for _, k := range requiredKeys {
		allowed[k] = struct{}{}
	}

	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid json: %v", ErrMalformedToken, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("%w: payload must be a JSON object", ErrMalformedToken)
	}

	fields := make(map[string]any, len(requiredKeys))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: invalid json key: %v", ErrMalformedToken, err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("%w: expected string object key", ErrMalformedToken)
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateClaim, key)
		}
		if _, permitted := allowed[key]; !permitted {
			return nil, fmt.Errorf("%w: %q", ErrUnknownClaim, key)
		}

		valTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: invalid value for claim %q: %v", ErrMalformedToken, key, err)
		}
		if valTok == nil {
			return nil, fmt.Errorf("%w: claim %q must not be null", ErrInvalidClaim, key)
		}
		if _, isDelim := valTok.(json.Delim); isDelim {
			return nil, fmt.Errorf("%w: claim %q must be a scalar value", ErrInvalidClaim, key)
		}
		fields[key] = valTok
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: unterminated json object: %v", ErrMalformedToken, err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, fmt.Errorf("%w: expected closing brace", ErrMalformedToken)
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing data after json object", ErrMalformedToken)
	}

	for _, k := range requiredKeys {
		if _, present := fields[k]; !present {
			return nil, fmt.Errorf("%w: %q", ErrMissingClaim, k)
		}
	}

	return fields, nil
}

func requireStringClaim(fields map[string]any, key string) (string, error) {
	v, ok := fields[key]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrMissingClaim, key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%w: claim %q must be a string", ErrInvalidClaim, key)
	}
	return s, nil
}

func requireInt64Claim(fields map[string]any, key string) (int64, error) {
	v, ok := fields[key]
	if !ok {
		return 0, fmt.Errorf("%w: %q", ErrMissingClaim, key)
	}
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("%w: claim %q must be an integer", ErrInvalidClaim, key)
	}
	raw := string(num)
	if raw == "" || raw[0] == '-' {
		return 0, fmt.Errorf("%w: claim %q must be a positive integer", ErrInvalidClaim, key)
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: claim %q must be a base-10 int64", ErrInvalidClaim, key)
	}
	return parsed, nil
}

func isLowerHex(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isSafeClaimString(s string, maxLen int) bool {
	if len(s) == 0 || (maxLen > 0 && len(s) > maxLen) {
		return false
	}
	if !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func isSafeIdentifier(s string, maxLen int) bool {
	if len(s) == 0 || (maxLen > 0 && len(s) > maxLen) {
		return false
	}
	if !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f || s[i] == '/' || s[i] == '\\' {
			return false
		}
	}
	return true
}

func isValidRole(role string) bool {
	return role == "member" || role == "admin"
}

func constantTimeStringEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func cloneBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func randomHex16() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
