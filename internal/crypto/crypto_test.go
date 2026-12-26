package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testPrincipalAlice = "human:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testPrincipalBob   = "human:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	testEpoch          = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testEpoch2         = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testSID            = "11111111111111111111111111111111"
	testJTI1           = "22222222222222222222222222222222"
	testJTI2           = "33333333333333333333333333333333"
	testHost           = "bench.example.test"
	testResource       = "bench"
	testKID            = "bench-v1"
)

type atomicClock struct {
	unixNano atomic.Int64
}

func newAtomicClock(t time.Time) *atomicClock {
	c := &atomicClock{}
	c.unixNano.Store(t.UTC().UnixNano())
	return c
}

func (c *atomicClock) Now() time.Time {
	return time.Unix(0, c.unixNano.Load()).UTC()
}

func (c *atomicClock) Advance(d time.Duration) {
	c.unixNano.Add(int64(d))
}

func (c *atomicClock) Set(t time.Time) {
	c.unixNano.Store(t.UTC().UnixNano())
}

func testHMACKey(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func testEd25519Keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func validACAI1Claims(now time.Time) ACAI1Claims {
	iat := now.UTC().Unix()
	return ACAI1Claims{
		V:            1,
		Iss:          ACAI1Issuer,
		KID:          testKID,
		Sub:          testPrincipalAlice,
		Role:         "member",
		Resource:     testResource,
		Host:         testHost,
		Method:       "GET",
		TargetSHA256: TargetSHA256("/_anvil/mine"),
		SID:          testSID,
		Epoch:        testEpoch,
		PG:           1,
		SG:           2,
		IAT:          iat,
		Exp:          iat + 30,
		SessionExp:   iat + 3600,
		JTI:          testJTI1,
	}
}

func validACAI1Req() ACAI1VerifyRequest {
	return ACAI1VerifyRequest{
		Resource:     testResource,
		Host:         testHost,
		Method:       "GET",
		TargetSHA256: TargetSHA256("/_anvil/mine"),
	}
}

func signRawHMACToken(prefix string, rawJSON string, secret []byte) string {
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(rawJSON))
	signingInput := prefix + "." + payloadB64
	sigB64 := base64.RawURLEncoding.EncodeToString(computeHMACSHA256(secret, signingInput))
	return signingInput + "." + sigB64
}

func signRawEd25519Token(prefix string, rawJSON string, priv ed25519.PrivateKey) string {
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(rawJSON))
	signingInput := prefix + "." + payloadB64
	sigB64 := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(signingInput)))
	return signingInput + "." + sigB64
}

func formatHexJTI(n int) string {
	return fmt.Sprintf("%032x", n)
}

// --- ReplayCache Tests ---

func TestReplayCacheDefaultCapacityAndBasicBehavior(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)

	def := NewReplayCache(0, clk.Now)
	if def.Capacity() != DefaultReplayCapacity {
		t.Fatalf("expected default capacity %d, got %d", DefaultReplayCapacity, def.Capacity())
	}

	c := NewReplayCache(3, clk.Now)
	if err := c.CheckAndRecord(testJTI1, t0.Add(10*time.Second)); err != nil {
		t.Fatalf("first record failed: %v", err)
	}
	if !c.Contains(testJTI1) || c.Len() != 1 {
		t.Fatalf("expected jti1 present and len=1, got contains=%v len=%d", c.Contains(testJTI1), c.Len())
	}
	if err := c.CheckAndRecord(testJTI1, t0.Add(10*time.Second)); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Zero-value and bad input guards.
	var zero ReplayCache
	if err := zero.CheckAndRecord(testJTI1, t0.Add(time.Second)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero-value cache should fail closed with ErrInvalidConfig, got %v", err)
	}
	if err := c.CheckAndRecord("", t0.Add(time.Second)); !errors.Is(err, ErrInvalidClaim) {
		t.Fatalf("empty jti should fail with ErrInvalidClaim, got %v", err)
	}
	if err := c.CheckAndRecord(testJTI2, time.Time{}); !errors.Is(err, ErrInvalidClaim) {
		t.Fatalf("zero expiry should fail with ErrInvalidClaim, got %v", err)
	}
	if err := c.CheckAndRecord(testJTI2, t0); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("already-expired entry should fail with ErrTokenExpired, got %v", err)
	}
}

func TestReplayCacheSaturationNeverEvictsLiveAndPrunesExpired(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	c := NewReplayCache(3, clk.Now)

	jtiShort := formatHexJTI(1)
	jtiMid := formatHexJTI(2)
	jtiLong := formatHexJTI(3)
	jtiExtra := formatHexJTI(4)

	if err := c.CheckAndRecord(jtiShort, t0.Add(10*time.Second)); err != nil {
		t.Fatalf("record short: %v", err)
	}
	if err := c.CheckAndRecord(jtiMid, t0.Add(20*time.Second)); err != nil {
		t.Fatalf("record mid: %v", err)
	}
	if err := c.CheckAndRecord(jtiLong, t0.Add(30*time.Second)); err != nil {
		t.Fatalf("record long: %v", err)
	}

	// Saturated with 3 live entries: must fail closed with ErrReplayCacheFull.
	if err := c.CheckAndRecord(jtiExtra, t0.Add(30*time.Second)); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("expected ErrReplayCacheFull, got %v", err)
	}

	// Verify NO live entry was silently evicted.
	for _, jti := range []string{jtiShort, jtiMid, jtiLong} {
		if !c.Contains(jti) {
			t.Fatalf("live jti %s was evicted on saturation", jti)
		}
		if err := c.CheckAndRecord(jti, t0.Add(30*time.Second)); !errors.Is(err, ErrReplayDetected) {
			t.Fatalf("live jti %s replay should still return ErrReplayDetected, got %v", jti, err)
		}
	}
	if c.Contains(jtiExtra) {
		t.Fatalf("rejected jtiExtra must not be stored")
	}

	// Advance clock to exactly t0 + 10s: jtiShort expires, jtiMid and jtiLong remain live.
	clk.Set(t0.Add(10 * time.Second))
	if err := c.CheckAndRecord(jtiExtra, t0.Add(40*time.Second)); err != nil {
		t.Fatalf("expected expired jtiShort to be pruned freeing capacity, got %v", err)
	}
	if c.Contains(jtiShort) {
		t.Fatalf("expired jtiShort should be pruned")
	}
	if !c.Contains(jtiMid) || !c.Contains(jtiLong) || !c.Contains(jtiExtra) {
		t.Fatalf("expected mid, long, extra to remain live")
	}
	if c.Len() != 3 {
		t.Fatalf("expected len=3, got %d", c.Len())
	}

	// Re-inserting an expired JTI once another slot expires succeeds cleanly.
	clk.Set(t0.Add(20 * time.Second))
	if err := c.CheckAndRecord(jtiMid, t0.Add(50*time.Second)); err != nil {
		t.Fatalf("re-recording expired jtiMid should succeed, got %v", err)
	}
	if err := c.CheckAndRecord(jtiMid, t0.Add(50*time.Second)); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("live re-recorded jtiMid must reject replay, got %v", err)
	}
}

func TestReplayCacheConcurrentRace(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)

	// Case 1: 32 goroutines racing on the exact same JTI -> exactly 1 wins.
	c1 := NewReplayCache(100, clk.Now)
	var winners, replays atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := c1.CheckAndRecord(testJTI1, t0.Add(30*time.Second))
			if err == nil {
				winners.Add(1)
			} else if errors.Is(err, ErrReplayDetected) {
				replays.Add(1)
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 || replays.Load() != 31 {
		t.Fatalf("expected 1 winner and 31 replays, got winners=%d replays=%d", winners.Load(), replays.Load())
	}

	// Case 2: 64 goroutines racing with unique JTIs against capacity 20 -> exactly 20 succeed, 44 get ErrReplayCacheFull.
	c2 := NewReplayCache(20, clk.Now)
	var okCount, fullCount atomic.Int64
	for i := 0; i < 64; i++ {
		wg.Add(1)
		id := i + 1
		go func() {
			defer wg.Done()
			err := c2.CheckAndRecord(formatHexJTI(id), t0.Add(30*time.Second))
			if err == nil {
				okCount.Add(1)
			} else if errors.Is(err, ErrReplayCacheFull) {
				fullCount.Add(1)
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 20 || fullCount.Load() != 44 {
		t.Fatalf("expected 20 ok and 44 full, got ok=%d full=%d", okCount.Load(), fullCount.Load())
	}
	if c2.Len() != 20 {
		t.Fatalf("expected len=20, got %d", c2.Len())
	}

	// Case 3: concurrent Prune, Contains, Len, CheckAndRecord while advancing clock.
	for i := 0; i < 16; i++ {
		wg.Add(1)
		worker := i
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if j%5 == 0 {
					clk.Advance(time.Second)
				}
				now := clk.Now()
				_ = c2.CheckAndRecord(formatHexJTI(1000+worker*100+j), now.Add(5*time.Second))
				_ = c2.Contains(formatHexJTI(1))
				_ = c2.Prune()
				_ = c2.Len()
			}
		}()
	}
	wg.Wait()
}

// --- ACAI1 Tests ---

func TestACAI1ValidAndReplay(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	secret := testHMACKey(0x11)
	cache := NewReplayCache(10, clk.Now)

	v, err := NewACAI1Verifier(ACAI1VerifierConfig{
		Secret:      secret,
		KID:         testKID,
		Resource:    testResource,
		Host:        testHost,
		ReplayCache: cache,
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}

	// Mutating caller's secret slice must not affect the verifier.
	secretCopy := cloneBytes(secret)
	secret[0] ^= 0xff

	for _, role := range []string{"member", "admin"} {
		claims := validACAI1Claims(t0)
		claims.Role = role
		claims.JTI = formatHexJTI(100 + len(role))
		tok, err := SignACAI1(secretCopy, claims)
		if err != nil {
			t.Fatalf("SignACAI1 (%s): %v", role, err)
		}

		got, err := v.Verify(tok, validACAI1Req())
		if err != nil {
			t.Fatalf("Verify (%s): %v", role, err)
		}
		if *got != claims {
			t.Fatalf("claims mismatch: got %+v want %+v", *got, claims)
		}
		if !cache.Contains(claims.JTI) {
			t.Fatalf("expected jti %s recorded in replay cache", claims.JTI)
		}

		// Replaying the same token must fail closed.
		if _, err := v.Verify(tok, validACAI1Req()); !errors.Is(err, ErrReplayDetected) {
			t.Fatalf("expected ErrReplayDetected on replay, got %v", err)
		}
	}
}

func TestACAI1FailuresDoNotPoisonReplayCache(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	secret := testHMACKey(0x22)
	cache := NewReplayCache(10, clk.Now)

	v, err := NewACAI1Verifier(ACAI1VerifierConfig{
		Secret:      secret,
		KID:         testKID,
		ReplayCache: cache,
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}

	claims := validACAI1Claims(t0)
	tok, err := SignACAI1(secret, claims)
	if err != nil {
		t.Fatalf("SignACAI1: %v", err)
	}

	// Wrong host, method, resource, target_sha256 must all fail AND leave replay cache empty.
	badReqs := []struct {
		name string
		req  ACAI1VerifyRequest
	}{
		{"wrong host", ACAI1VerifyRequest{Resource: testResource, Host: "evil.example.test", Method: "GET", TargetSHA256: claims.TargetSHA256}},
		{"wrong method", ACAI1VerifyRequest{Resource: testResource, Host: testHost, Method: "POST", TargetSHA256: claims.TargetSHA256}},
		{"wrong resource", ACAI1VerifyRequest{Resource: "other", Host: testHost, Method: "GET", TargetSHA256: claims.TargetSHA256}},
		{"wrong target_sha256", ACAI1VerifyRequest{Resource: testResource, Host: testHost, Method: "GET", TargetSHA256: TargetSHA256("/other")}},
	}
	for _, tc := range badReqs {
		if _, err := v.Verify(tok, tc.req); !errors.Is(err, ErrClaimMismatch) {
			t.Fatalf("%s: expected ErrClaimMismatch, got %v", tc.name, err)
		}
		if cache.Len() != 0 {
			t.Fatalf("%s: failed verify poisoned replay cache (len=%d)", tc.name, cache.Len())
		}
	}

	// Forged signature must not poison cache.
	forged := tok[:len(tok)-1] + map[bool]string{true: "A", false: "B"}[tok[len(tok)-1] != 'A']
	if _, err := v.Verify(forged, validACAI1Req()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("forged token: expected ErrInvalidSignature, got %v", err)
	}
	if cache.Len() != 0 {
		t.Fatalf("forged verify poisoned replay cache")
	}

	// Now valid request with the same token MUST succeed because earlier failures did not consume jti.
	if _, err := v.Verify(tok, validACAI1Req()); err != nil {
		t.Fatalf("valid verify after failed mismatches should succeed, got %v", err)
	}
	if cache.Len() != 1 {
		t.Fatalf("expected cache len=1 after valid verify, got %d", cache.Len())
	}
}

func TestACAI1TemporalSkewAndSessionExp(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	secret := testHMACKey(0x33)
	cache := NewReplayCache(50, clk.Now)

	v, err := NewACAI1Verifier(ACAI1VerifierConfig{
		Secret:      secret,
		KID:         testKID,
		ReplayCache: cache,
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}

	// +5s future iat is allowed; +6s future iat is rejected.
	cPlus5 := validACAI1Claims(t0.Add(5 * time.Second))
	cPlus5.JTI = formatHexJTI(10)
	tokPlus5, err := SignACAI1(secret, cPlus5)
	if err != nil {
		t.Fatalf("SignACAI1 +5s: %v", err)
	}
	if _, err := v.Verify(tokPlus5, validACAI1Req()); err != nil {
		t.Fatalf("+5s future iat within skew should pass, got %v", err)
	}

	cPlus6 := validACAI1Claims(t0.Add(6 * time.Second))
	cPlus6.JTI = formatHexJTI(11)
	tokPlus6, err := SignACAI1(secret, cPlus6)
	if err != nil {
		t.Fatalf("SignACAI1 +6s: %v", err)
	}
	if _, err := v.Verify(tokPlus6, validACAI1Req()); !errors.Is(err, ErrTokenNotYetValid) {
		t.Fatalf("+6s future iat should fail with ErrTokenNotYetValid, got %v", err)
	}

	// Exp within -4s skew is allowed and STILL protected against replay inside skew window.
	cSkewExp := validACAI1Claims(t0.Add(-34 * time.Second)) // exp = t0 - 4s
	cSkewExp.JTI = formatHexJTI(12)
	tokSkewExp, err := SignACAI1(secret, cSkewExp)
	if err != nil {
		t.Fatalf("SignACAI1 -4s exp: %v", err)
	}
	if _, err := v.Verify(tokSkewExp, validACAI1Req()); err != nil {
		t.Fatalf("-4s exp within skew should pass, got %v", err)
	}
	if _, err := v.Verify(tokSkewExp, validACAI1Req()); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("replay inside skew window must return ErrReplayDetected, got %v", err)
	}

	// Exp at t0 - 5s (boundary) and t0 - 6s must fail as expired.
	for idx, age := range []time.Duration{35 * time.Second, 36 * time.Second} {
		cExp := validACAI1Claims(t0.Add(-age))
		cExp.JTI = formatHexJTI(20 + idx)
		tokExp, err := SignACAI1(secret, cExp)
		if err != nil {
			t.Fatalf("SignACAI1 expired: %v", err)
		}
		if _, err := v.Verify(tokExp, validACAI1Req()); !errors.Is(err, ErrTokenExpired) {
			t.Fatalf("age %s: expected ErrTokenExpired, got %v", age, err)
		}
	}

	// TTL > 30s (raw signed) rejected.
	iat := t0.Unix()
	rawLongTTL := fmt.Sprintf(
		`{"v":1,"iss":"anvil-connect","kid":%q,"sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q}`,
		testKID, testPrincipalAlice, testResource, testHost, TargetSHA256("/_anvil/mine"), testSID, testEpoch, iat, iat+31, iat+3600, formatHexJTI(30),
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawLongTTL, secret), validACAI1Req()); !errors.Is(err, ErrInvalidClaim) {
		t.Fatalf("31s TTL should fail with ErrInvalidClaim, got %v", err)
	}

	// exp > session_exp rejected.
	rawPastSess := fmt.Sprintf(
		`{"v":1,"iss":"anvil-connect","kid":%q,"sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q}`,
		testKID, testPrincipalAlice, testResource, testHost, TargetSHA256("/_anvil/mine"), testSID, testEpoch, iat, iat+30, iat+10, formatHexJTI(31),
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawPastSess, secret), validACAI1Req()); !errors.Is(err, ErrInvalidClaim) {
		t.Fatalf("exp > session_exp should fail with ErrInvalidClaim, got %v", err)
	}
}

func TestACAI1StrictParsingOversizedAndMalformed(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	secret := testHMACKey(0x44)
	v, err := NewACAI1Verifier(ACAI1VerifierConfig{
		Secret: secret,
		KID:    testKID,
		Now:    clk.Now,
	})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}

	iat := t0.Unix()
	target := TargetSHA256("/_anvil/mine")

	// Oversized header (> 2048 bytes).
	oversized := ACAI1Prefix + "." + strings.Repeat("a", MaxACAI1HeaderBytes) + "." + strings.Repeat("b", 43)
	if _, err := v.Verify(oversized, validACAI1Req()); !errors.Is(err, ErrTokenTooLarge) {
		t.Fatalf("oversized token: expected ErrTokenTooLarge, got %v", err)
	}

	// Unknown claim.
	rawUnknown := fmt.Sprintf(
		`{"v":1,"iss":"anvil-connect","kid":%q,"sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q,"extra":"nope"}`,
		testKID, testPrincipalAlice, testResource, testHost, target, testSID, testEpoch, iat, iat+30, iat+3600, formatHexJTI(40),
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawUnknown, secret), validACAI1Req()); !errors.Is(err, ErrUnknownClaim) {
		t.Fatalf("unknown claim: expected ErrUnknownClaim, got %v", err)
	}

	// Duplicate JSON key.
	rawDup := fmt.Sprintf(
		`{"v":1,"iss":"anvil-connect","kid":%q,"sub":%q,"role":"member","role":"admin","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q}`,
		testKID, testPrincipalAlice, testResource, testHost, target, testSID, testEpoch, iat, iat+30, iat+3600, formatHexJTI(41),
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawDup, secret), validACAI1Req()); !errors.Is(err, ErrDuplicateClaim) {
		t.Fatalf("duplicate key: expected ErrDuplicateClaim, got %v", err)
	}

	// Missing required claim (jti omitted).
	rawMissing := fmt.Sprintf(
		`{"v":1,"iss":"anvil-connect","kid":%q,"sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d}`,
		testKID, testPrincipalAlice, testResource, testHost, target, testSID, testEpoch, iat, iat+30, iat+3600,
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawMissing, secret), validACAI1Req()); !errors.Is(err, ErrMissingClaim) {
		t.Fatalf("missing claim: expected ErrMissingClaim, got %v", err)
	}

	// Case-spoofed key ("ISS" instead of "iss").
	rawCase := fmt.Sprintf(
		`{"v":1,"ISS":"anvil-connect","kid":%q,"sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q}`,
		testKID, testPrincipalAlice, testResource, testHost, target, testSID, testEpoch, iat, iat+30, iat+3600, formatHexJTI(42),
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawCase, secret), validACAI1Req()); !errors.Is(err, ErrUnknownClaim) {
		t.Fatalf("case-spoofed key: expected ErrUnknownClaim, got %v", err)
	}

	// Wrong iss, wrong kid, float pg, trailing JSON bytes, padded base64url, embedded newline.
	rawWrongIss := fmt.Sprintf(
		`{"v":1,"iss":"other-connect","kid":%q,"sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q}`,
		testKID, testPrincipalAlice, testResource, testHost, target, testSID, testEpoch, iat, iat+30, iat+3600, formatHexJTI(43),
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawWrongIss, secret), validACAI1Req()); !errors.Is(err, ErrInvalidClaim) {
		t.Fatalf("wrong iss: expected ErrInvalidClaim, got %v", err)
	}

	rawWrongKID := fmt.Sprintf(
		`{"v":1,"iss":"anvil-connect","kid":"wrong-kid","sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q}`,
		testPrincipalAlice, testResource, testHost, target, testSID, testEpoch, iat, iat+30, iat+3600, formatHexJTI(44),
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawWrongKID, secret), validACAI1Req()); !errors.Is(err, ErrClaimMismatch) {
		t.Fatalf("wrong kid: expected ErrClaimMismatch, got %v", err)
	}

	rawFloatPG := fmt.Sprintf(
		`{"v":1,"iss":"anvil-connect","kid":%q,"sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1.5,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q}`,
		testKID, testPrincipalAlice, testResource, testHost, target, testSID, testEpoch, iat, iat+30, iat+3600, formatHexJTI(45),
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawFloatPG, secret), validACAI1Req()); !errors.Is(err, ErrInvalidClaim) {
		t.Fatalf("float pg: expected ErrInvalidClaim, got %v", err)
	}

	rawTrailing := fmt.Sprintf(
		`{"v":1,"iss":"anvil-connect","kid":%q,"sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q}{}`,
		testKID, testPrincipalAlice, testResource, testHost, target, testSID, testEpoch, iat, iat+30, iat+3600, formatHexJTI(46),
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawTrailing, secret), validACAI1Req()); !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("trailing json: expected ErrMalformedToken, got %v", err)
	}

	// Embedded newline in base64url payload signed with valid HMAC must be rejected.
	validJSON := fmt.Sprintf(
		`{"v":1,"iss":"anvil-connect","kid":%q,"sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q}`,
		testKID, testPrincipalAlice, testResource, testHost, target, testSID, testEpoch, iat, iat+30, iat+3600, formatHexJTI(47),
	)
	b64WithNewline := base64.RawURLEncoding.EncodeToString([]byte(validJSON))
	b64WithNewline = b64WithNewline[:10] + "\n" + b64WithNewline[10:]
	signingInput := ACAI1Prefix + "." + b64WithNewline
	sigB64 := base64.RawURLEncoding.EncodeToString(computeHMACSHA256(secret, signingInput))
	if _, err := v.Verify(signingInput+"."+sigB64, validACAI1Req()); !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("embedded newline in base64url: expected ErrMalformedToken, got %v", err)
	}

	// Invalid UTF-8 bytes in JSON payload must fail closed (never silently replaced with U+FFFD).
	rawInvalidUTF8 := fmt.Sprintf(
		"{\"v\":1,\"iss\":\"anvil-connect\",\"kid\":%q,\"sub\":\"human:\xff\xfe\",\"role\":\"member\",\"resource\":%q,\"host\":%q,\"method\":\"GET\",\"target_sha256\":%q,\"sid\":%q,\"epoch\":%q,\"pg\":1,\"sg\":1,\"iat\":%d,\"exp\":%d,\"session_exp\":%d,\"jti\":%q}",
		testKID, testResource, testHost, target, testSID, testEpoch, iat, iat+30, iat+3600, formatHexJTI(48),
	)
	if _, err := v.Verify(signRawHMACToken(ACAI1Prefix, rawInvalidUTF8, secret), validACAI1Req()); !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("invalid UTF-8 payload: expected ErrMalformedToken, got %v", err)
	}

	// Padded base64url signature must be rejected.
	goodTok, err := SignACAI1(secret, validACAI1Claims(t0))
	if err != nil {
		t.Fatalf("SignACAI1: %v", err)
	}
	if _, err := v.Verify(goodTok+"=", validACAI1Req()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("padded signature: expected ErrInvalidSignature, got %v", err)
	}
}

func TestACAI1ReplaySaturationAndPruneRecovery(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	secret := testHMACKey(0x55)
	cache := NewReplayCache(2, clk.Now)

	v, err := NewACAI1Verifier(ACAI1VerifierConfig{
		Secret:      secret,
		KID:         testKID,
		ReplayCache: cache,
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}

	makeTok := func(id int, expOffset time.Duration) string {
		c := validACAI1Claims(t0)
		c.Exp = c.IAT + int64(expOffset/time.Second)
		c.JTI = formatHexJTI(id)
		tok, err := SignACAI1(secret, c)
		if err != nil {
			t.Fatalf("SignACAI1: %v", err)
		}
		return tok
	}

	tok1 := makeTok(1, 10*time.Second)
	tok2 := makeTok(2, 30*time.Second)
	tok3 := makeTok(3, 30*time.Second)

	if _, err := v.Verify(tok1, validACAI1Req()); err != nil {
		t.Fatalf("tok1 verify: %v", err)
	}
	if _, err := v.Verify(tok2, validACAI1Req()); err != nil {
		t.Fatalf("tok2 verify: %v", err)
	}

	// Saturated: tok3 fails closed with ErrReplayCacheFull.
	if _, err := v.Verify(tok3, validACAI1Req()); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("expected ErrReplayCacheFull, got %v", err)
	}
	// Live tok1 and tok2 must NOT have been evicted.
	if _, err := v.Verify(tok1, validACAI1Req()); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("tok1 should still be live in cache, got %v", err)
	}
	if _, err := v.Verify(tok2, validACAI1Req()); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("tok2 should still be live in cache, got %v", err)
	}

	// Advance past tok1's exp + 5s skew (15s): tok1 prunes, tok3 succeeds, tok2 still protected.
	clk.Set(t0.Add(15 * time.Second))
	if _, err := v.Verify(tok3, validACAI1Req()); err != nil {
		t.Fatalf("tok3 should succeed after tok1 pruned, got %v", err)
	}
	if _, err := v.Verify(tok2, validACAI1Req()); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("tok2 must still be protected against replay, got %v", err)
	}
}

func TestACAI1ConfigValidation(t *testing.T) {
	if _, err := NewACAI1Verifier(ACAI1VerifierConfig{Secret: make([]byte, 16), KID: testKID}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short secret should return ErrInvalidKey, got %v", err)
	}
	if _, err := NewACAI1Verifier(ACAI1VerifierConfig{Secret: testHMACKey(1), KID: ""}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty kid should return ErrInvalidConfig, got %v", err)
	}
	if _, err := NewACAI1Verifier(ACAI1VerifierConfig{Secret: testHMACKey(1), KID: testKID, MaxClockSkew: 6 * time.Second}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("skew > 5s should return ErrInvalidConfig, got %v", err)
	}
	if _, err := NewACAI1Verifier(ACAI1VerifierConfig{Secret: testHMACKey(1), KID: testKID, MaxTTL: 31 * time.Second}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("ttl > 30s should return ErrInvalidConfig, got %v", err)
	}
	if _, err := NewACAI1Verifier(ACAI1VerifierConfig{Secret: testHMACKey(1), KID: testKID, MaxHeaderBytes: 4096}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("header > 2048 should return ErrInvalidConfig, got %v", err)
	}
	var zero ACAI1Verifier
	if _, err := zero.Verify("acai1.a.b", validACAI1Req()); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero verifier should fail closed, got %v", err)
	}
}

// --- ARI1 Tests ---

func TestARI1SignVerifyAndReplay(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	pub, priv := testEd25519Keypair(t)
	cache := NewReplayCache(10, clk.Now)

	signer, err := NewARI1Signer(ARI1SignerConfig{
		PrivateKey: priv,
		TTL:        30 * time.Second,
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("NewARI1Signer: %v", err)
	}
	verifier, err := NewARI1Verifier(ARI1VerifierConfig{
		PublicKey:   pub,
		SandboxID:   "alice",
		ReplayCache: cache,
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewARI1Verifier: %v", err)
	}

	tok, err := signer.Sign(ARI1Claims{
		SandboxID: "alice",
		Sub:       testPrincipalAlice,
		Username:  "alice",
		Role:      "member",
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Wrong sandbox_id fails without burning jti.
	unpinnedVerifier, err := NewARI1Verifier(ARI1VerifierConfig{
		PublicKey:   pub,
		ReplayCache: cache,
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewARI1Verifier unpinned: %v", err)
	}
	if _, err := unpinnedVerifier.Verify(tok, "bob"); !errors.Is(err, ErrClaimMismatch) {
		t.Fatalf("wrong sandbox_id: expected ErrClaimMismatch, got %v", err)
	}
	if cache.Len() != 0 {
		t.Fatalf("wrong sandbox_id must not record jti")
	}

	claims, err := verifier.Verify(tok, "alice")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.V != 1 || claims.SandboxID != "alice" || claims.Sub != testPrincipalAlice || claims.Username != "alice" || claims.Role != "member" {
		t.Fatalf("unexpected verified claims: %+v", claims)
	}
	if claims.Exp-claims.IAT != 30 || !isLowerHex(claims.JTI, 32) {
		t.Fatalf("unexpected timestamps/jti: %+v", claims)
	}

	// Single-use replay rejected.
	if _, err := verifier.Verify(tok, "alice"); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("replay expected ErrReplayDetected, got %v", err)
	}
}

func TestARI1RejectsNonEd25519AndBadKeysOrSigs(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	pub, priv := testEd25519Keypair(t)
	otherPub, _ := testEd25519Keypair(t)

	// Non-Ed25519 keys (ECDSA, RSA, nil) rejected.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	for _, badPriv := range []any{nil, ecKey, rsaKey, ed25519.PrivateKey(make([]byte, 32)), ed25519.PrivateKey(make([]byte, 63))} {
		if _, err := NewARI1Signer(ARI1SignerConfig{PrivateKey: badPriv}); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey for bad private key %T, got %v", badPriv, err)
		}
	}
	// Corrupted private key (public suffix doesn't match seed).
	corruptPriv := cloneBytes(priv)
	corruptPriv[len(corruptPriv)-1] ^= 0x01
	if _, err := NewARI1Signer(ARI1SignerConfig{PrivateKey: ed25519.PrivateKey(corruptPriv)}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for corrupted private key, got %v", err)
	}

	for _, badPub := range []any{nil, &ecKey.PublicKey, &rsaKey.PublicKey, ed25519.PublicKey(make([]byte, 16)), ed25519.PublicKey(make([]byte, 32))} {
		if _, err := NewARI1Verifier(ARI1VerifierConfig{PublicKey: badPub}); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey for bad public key %T, got %v", badPub, err)
		}
	}

	// PEM round-trip for Ed25519 succeeds; PEM for ECDSA fails.
	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	spkiPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spkiDER})
	parsedPub, err := ParseEd25519PublicKeyPEM(spkiPEM)
	if err != nil || string(parsedPub) != string(pub) {
		t.Fatalf("ParseEd25519PublicKeyPEM failed: %v", err)
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pkcs8PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER})
	parsedPriv, err := ParseEd25519PrivateKeyPEM(pkcs8PEM)
	if err != nil || string(parsedPriv) != string(priv) {
		t.Fatalf("ParseEd25519PrivateKeyPEM failed: %v", err)
	}

	ecPubDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey ECDSA: %v", err)
	}
	ecPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubDER})
	if _, err := ParseEd25519PublicKeyPEM(ecPubPEM); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ECDSA SPKI PEM must be rejected with ErrInvalidKey, got %v", err)
	}
	ecPrivDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey ECDSA: %v", err)
	}
	ecPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPrivDER})
	if _, err := ParseEd25519PrivateKeyPEM(ecPrivPEM); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ECDSA PKCS8 PEM must be rejected with ErrInvalidKey, got %v", err)
	}
	if _, err := ParseEd25519PublicKeyPEM(append(spkiPEM, spkiPEM...)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("trailing PEM block must be rejected, got %v", err)
	}

	// Wrong public key & wrong signature lengths rejected.
	signer, err := NewARI1Signer(ARI1SignerConfig{PrivateKey: priv, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewARI1Signer: %v", err)
	}
	tok, err := signer.Sign(ARI1Claims{SandboxID: "alice", Sub: testPrincipalAlice, Username: "alice", Role: "admin"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	wrongKeyVerifier, err := NewARI1Verifier(ARI1VerifierConfig{PublicKey: otherPub, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewARI1Verifier wrong key: %v", err)
	}
	if _, err := wrongKeyVerifier.Verify(tok, "alice"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong key expected ErrInvalidSignature, got %v", err)
	}

	rightVerifier, err := NewARI1Verifier(ARI1VerifierConfig{PublicKey: pub, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewARI1Verifier right key: %v", err)
	}
	if _, err := rightVerifier.Verify(tok[:len(tok)-2], "alice"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("truncated sig expected ErrInvalidSignature, got %v", err)
	}
	if _, err := rightVerifier.Verify(tok+"==", "alice"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("padded sig expected ErrInvalidSignature, got %v", err)
	}
}

func TestARI1TemporalStrictJSONAndSaturation(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	pub, priv := testEd25519Keypair(t)
	cache := NewReplayCache(2, clk.Now)

	signer, _ := NewARI1Signer(ARI1SignerConfig{PrivateKey: priv, Now: clk.Now})
	verifier, _ := NewARI1Verifier(ARI1VerifierConfig{PublicKey: pub, ReplayCache: cache, Now: clk.Now})

	iat := t0.Unix()

	// Future skew > 5s rejected.
	tokFuture, err := signer.Sign(ARI1Claims{
		SandboxID: "alice", Sub: testPrincipalAlice, Username: "alice", Role: "member",
		IAT: iat + 6, Exp: iat + 36, JTI: formatHexJTI(50),
	})
	if err != nil {
		t.Fatalf("Sign future: %v", err)
	}
	if _, err := verifier.Verify(tokFuture, "alice"); !errors.Is(err, ErrTokenNotYetValid) {
		t.Fatalf("future >5s expected ErrTokenNotYetValid, got %v", err)
	}

	// Expired (>5s past exp) rejected.
	tokExpired, err := signer.Sign(ARI1Claims{
		SandboxID: "alice", Sub: testPrincipalAlice, Username: "alice", Role: "member",
		IAT: iat - 36, Exp: iat - 6, JTI: formatHexJTI(51),
	})
	if err != nil {
		t.Fatalf("Sign expired: %v", err)
	}
	if _, err := verifier.Verify(tokExpired, "alice"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired expected ErrTokenExpired, got %v", err)
	}

	// Strict JSON: duplicate key, unknown key, missing key, TTL > 30s.
	rawDup := fmt.Sprintf(`{"v":1,"sandbox_id":"alice","sandbox_id":"bob","sub":%q,"username":"alice","role":"member","iat":%d,"exp":%d,"jti":%q}`, testPrincipalAlice, iat, iat+30, formatHexJTI(52))
	if _, err := verifier.Verify(signRawEd25519Token(ARI1Prefix, rawDup, priv), "alice"); !errors.Is(err, ErrDuplicateClaim) {
		t.Fatalf("ari1 duplicate key: expected ErrDuplicateClaim, got %v", err)
	}
	rawUnknown := fmt.Sprintf(`{"v":1,"sandbox_id":"alice","sub":%q,"username":"alice","role":"member","iat":%d,"exp":%d,"jti":%q,"extra":1}`, testPrincipalAlice, iat, iat+30, formatHexJTI(53))
	if _, err := verifier.Verify(signRawEd25519Token(ARI1Prefix, rawUnknown, priv), "alice"); !errors.Is(err, ErrUnknownClaim) {
		t.Fatalf("ari1 unknown key: expected ErrUnknownClaim, got %v", err)
	}
	rawMissing := fmt.Sprintf(`{"v":1,"sandbox_id":"alice","sub":%q,"username":"alice","role":"member","iat":%d,"exp":%d}`, testPrincipalAlice, iat, iat+30)
	if _, err := verifier.Verify(signRawEd25519Token(ARI1Prefix, rawMissing, priv), "alice"); !errors.Is(err, ErrMissingClaim) {
		t.Fatalf("ari1 missing key: expected ErrMissingClaim, got %v", err)
	}
	rawLongTTL := fmt.Sprintf(`{"v":1,"sandbox_id":"alice","sub":%q,"username":"alice","role":"member","iat":%d,"exp":%d,"jti":%q}`, testPrincipalAlice, iat, iat+31, formatHexJTI(54))
	if _, err := verifier.Verify(signRawEd25519Token(ARI1Prefix, rawLongTTL, priv), "alice"); !errors.Is(err, ErrInvalidClaim) {
		t.Fatalf("ari1 ttl >30s: expected ErrInvalidClaim, got %v", err)
	}
	rawInvalidUTF8 := fmt.Sprintf("{\"v\":1,\"sandbox_id\":\"alice\",\"sub\":%q,\"username\":\"alice\xff\",\"role\":\"member\",\"iat\":%d,\"exp\":%d,\"jti\":%q}", testPrincipalAlice, iat, iat+30, formatHexJTI(55))
	if _, err := verifier.Verify(signRawEd25519Token(ARI1Prefix, rawInvalidUTF8, priv), "alice"); !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("ari1 invalid UTF-8: expected ErrMalformedToken, got %v", err)
	}

	// Saturation returns ErrReplayCacheFull without evicting live entries.
	t1, _ := signer.Sign(ARI1Claims{SandboxID: "alice", Sub: testPrincipalAlice, Username: "alice", Role: "member", IAT: iat, Exp: iat + 10, JTI: formatHexJTI(60)})
	t2, _ := signer.Sign(ARI1Claims{SandboxID: "alice", Sub: testPrincipalAlice, Username: "alice", Role: "member", IAT: iat, Exp: iat + 30, JTI: formatHexJTI(61)})
	t3, _ := signer.Sign(ARI1Claims{SandboxID: "alice", Sub: testPrincipalAlice, Username: "alice", Role: "member", IAT: iat, Exp: iat + 30, JTI: formatHexJTI(62)})

	if _, err := verifier.Verify(t1, "alice"); err != nil {
		t.Fatalf("t1 verify: %v", err)
	}
	if _, err := verifier.Verify(t2, "alice"); err != nil {
		t.Fatalf("t2 verify: %v", err)
	}
	if _, err := verifier.Verify(t3, "alice"); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("t3 saturated: expected ErrReplayCacheFull, got %v", err)
	}
	if _, err := verifier.Verify(t1, "alice"); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("t1 must still be live after saturation, got %v", err)
	}

	// Advance past t1's exp + 5s skew (15s): t1 pruned, t3 succeeds.
	clk.Set(t0.Add(15 * time.Second))
	if _, err := verifier.Verify(t3, "alice"); err != nil {
		t.Fatalf("t3 after prune should succeed, got %v", err)
	}
}

// --- HRT1 Tests ---

func TestHRT1SignVerifyBindingsAndExpiry(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	secret := testHMACKey(0x77)

	codec, err := NewHRT1Codec(HRT1Config{
		Secret: secret,
		Now:    clk.Now,
	})
	if err != nil {
		t.Fatalf("NewHRT1Codec: %v", err)
	}

	claims := HRT1Claims{
		Sub:             testPrincipalAlice,
		Epoch:           testEpoch,
		PG:              3,
		TargetSandboxID: "bob",
		Exp:             t0.Add(60 * time.Second).Unix(),
	}
	tok, err := codec.Sign(claims)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Verify without TargetSandboxID constraint (routing mode) and with explicit constraint.
	got, err := codec.Verify(tok, HRT1Binding{
		Sub:   testPrincipalAlice,
		Epoch: testEpoch,
		PG:    3,
	})
	if err != nil {
		t.Fatalf("Verify routing mode: %v", err)
	}
	if *got != claims {
		t.Fatalf("claims mismatch: got %+v want %+v", *got, claims)
	}

	if _, err := codec.Verify(tok, HRT1Binding{
		Sub:             testPrincipalAlice,
		Epoch:           testEpoch,
		PG:              3,
		TargetSandboxID: "bob",
	}); err != nil {
		t.Fatalf("Verify pinned target: %v", err)
	}

	// Verify cookie helper enforces __Host- invariants.
	cookie := NewTargetCookie(tok, 60)
	if cookie.Name != HRT1CookieName || cookie.Path != "/" || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Domain != "" {
		t.Fatalf("unexpected target cookie attributes: %+v", cookie)
	}

	// Binding mismatches fail closed.
	mismatches := []struct {
		name    string
		binding HRT1Binding
	}{
		{"wrong sub", HRT1Binding{Sub: testPrincipalBob, Epoch: testEpoch, PG: 3}},
		{"wrong epoch", HRT1Binding{Sub: testPrincipalAlice, Epoch: testEpoch2, PG: 3}},
		{"wrong pg", HRT1Binding{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 4}},
		{"wrong target_sandbox_id", HRT1Binding{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 3, TargetSandboxID: "alice"}},
	}
	for _, tc := range mismatches {
		if _, err := codec.Verify(tok, tc.binding); !errors.Is(err, ErrClaimMismatch) {
			t.Fatalf("%s: expected ErrClaimMismatch, got %v", tc.name, err)
		}
	}

	// Within +4s skew past exp -> still valid; at +5s and +6s past exp -> expired.
	clk.Set(t0.Add(64 * time.Second))
	if _, err := codec.Verify(tok, HRT1Binding{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 3}); err != nil {
		t.Fatalf("+4s past exp within skew should pass, got %v", err)
	}
	clk.Set(t0.Add(65 * time.Second))
	if _, err := codec.Verify(tok, HRT1Binding{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 3}); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("+5s past exp should fail with ErrTokenExpired, got %v", err)
	}
	clk.Set(t0.Add(66 * time.Second))
	if _, err := codec.Verify(tok, HRT1Binding{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 3}); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("+6s past exp should fail with ErrTokenExpired, got %v", err)
	}
}

func TestHRT1StrictJSONForgedAndDomainSeparation(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	secret := testHMACKey(0x88)
	otherSecret := testHMACKey(0x99)

	codec, _ := NewHRT1Codec(HRT1Config{Secret: secret, Now: clk.Now})
	binding := HRT1Binding{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 1}
	exp := t0.Add(60 * time.Second).Unix()

	// Wrong secret / forged sig.
	otherCodec, _ := NewHRT1Codec(HRT1Config{Secret: otherSecret, Now: clk.Now})
	wrongKeyTok, _ := otherCodec.Sign(HRT1Claims{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 1, TargetSandboxID: "bob", Exp: exp})
	if _, err := codec.Verify(wrongKeyTok, binding); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong secret expected ErrInvalidSignature, got %v", err)
	}

	// Duplicate key, unknown key, missing key, trailing data.
	rawDup := fmt.Sprintf(`{"sub":%q,"epoch":%q,"pg":1,"pg":2,"target_sandbox_id":"bob","exp":%d}`, testPrincipalAlice, testEpoch, exp)
	if _, err := codec.Verify(signRawHMACToken(HRT1Prefix, rawDup, secret), binding); !errors.Is(err, ErrDuplicateClaim) {
		t.Fatalf("hrt1 dup key: expected ErrDuplicateClaim, got %v", err)
	}
	rawUnknown := fmt.Sprintf(`{"sub":%q,"epoch":%q,"pg":1,"target_sandbox_id":"bob","exp":%d,"extra":"x"}`, testPrincipalAlice, testEpoch, exp)
	if _, err := codec.Verify(signRawHMACToken(HRT1Prefix, rawUnknown, secret), binding); !errors.Is(err, ErrUnknownClaim) {
		t.Fatalf("hrt1 unknown key: expected ErrUnknownClaim, got %v", err)
	}
	rawMissing := fmt.Sprintf(`{"sub":%q,"epoch":%q,"pg":1,"exp":%d}`, testPrincipalAlice, testEpoch, exp)
	if _, err := codec.Verify(signRawHMACToken(HRT1Prefix, rawMissing, secret), binding); !errors.Is(err, ErrMissingClaim) {
		t.Fatalf("hrt1 missing key: expected ErrMissingClaim, got %v", err)
	}

	// Domain separation: acai1 prefix swapped to hrt1 must fail signature check.
	acaiTok, err := SignACAI1(secret, validACAI1Claims(t0))
	if err != nil {
		t.Fatalf("SignACAI1: %v", err)
	}
	swapped := HRT1Prefix + acaiTok[len(ACAI1Prefix):]
	if _, err := codec.Verify(swapped, binding); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("prefix swap across token domains must fail signature check, got %v", err)
	}

	// Invalid UTF-8 payload bytes in hrt1 must fail closed.
	rawInvalidUTF8 := fmt.Sprintf("{\"sub\":\"human:\xff\",\"epoch\":%q,\"pg\":1,\"target_sandbox_id\":\"bob\",\"exp\":%d}", testEpoch, exp)
	if _, err := codec.Verify(signRawHMACToken(HRT1Prefix, rawInvalidUTF8, secret), binding); !errors.Is(err, ErrMalformedToken) {
		t.Fatalf("hrt1 invalid UTF-8: expected ErrMalformedToken, got %v", err)
	}

	// Invalid binding fails closed.
	goodTok, err := codec.Sign(HRT1Claims{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 1, TargetSandboxID: "bob", Exp: exp})
	if err != nil {
		t.Fatalf("Sign hrt1: %v", err)
	}
	if _, err := codec.Verify(goodTok, HRT1Binding{Sub: "", Epoch: testEpoch, PG: 1}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty binding sub should fail with ErrInvalidConfig, got %v", err)
	}
	if _, err := codec.Verify(goodTok, HRT1Binding{Sub: testPrincipalAlice, Epoch: "short", PG: 1}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("bad binding epoch should fail with ErrInvalidConfig, got %v", err)
	}
	if _, err := codec.Verify(goodTok, HRT1Binding{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 0}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero binding pg should fail with ErrInvalidConfig, got %v", err)
	}

	// Oversized hrt1 token, trailing JSON, overflow exp, and zero-value codec fail closed.
	oversizedHRT := HRT1Prefix + "." + strings.Repeat("a", MaxHRT1TokenBytes) + "." + strings.Repeat("b", 43)
	if _, err := codec.Verify(oversizedHRT, binding); !errors.Is(err, ErrTokenTooLarge) {
		t.Fatalf("oversized hrt1 expected ErrTokenTooLarge, got %v", err)
	}
	rawOverflowExp := fmt.Sprintf(`{"sub":%q,"epoch":%q,"pg":1,"target_sandbox_id":"bob","exp":9223372036854775807}`, testPrincipalAlice, testEpoch)
	if _, err := codec.Verify(signRawHMACToken(HRT1Prefix, rawOverflowExp, secret), binding); !errors.Is(err, ErrInvalidClaim) {
		t.Fatalf("overflow exp expected ErrInvalidClaim, got %v", err)
	}
	var zeroCodec HRT1Codec
	if _, err := zeroCodec.Verify(goodTok, binding); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero-value HRT1Codec expected ErrInvalidConfig, got %v", err)
	}
}

// --- Concurrent End-to-End Race Test Across ACAI1 and ARI1 ---

func TestConcurrentACAI1AndARI1VerificationRace(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	secret := testHMACKey(0xaa)
	pub, priv := testEd25519Keypair(t)

	acaiV, err := NewACAI1Verifier(ACAI1VerifierConfig{
		Secret:      secret,
		KID:         testKID,
		Resource:    testResource,
		Host:        testHost,
		ReplayCache: NewReplayCache(100, clk.Now),
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}
	ariS, err := NewARI1Signer(ARI1SignerConfig{PrivateKey: priv, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewARI1Signer: %v", err)
	}
	ariV, err := NewARI1Verifier(ARI1VerifierConfig{
		PublicKey:   pub,
		SandboxID:   "alice",
		ReplayCache: NewReplayCache(100, clk.Now),
		Now:         clk.Now,
	})
	if err != nil {
		t.Fatalf("NewARI1Verifier: %v", err)
	}

	acaiClaims := validACAI1Claims(t0)
	acaiTok, err := SignACAI1(secret, acaiClaims)
	if err != nil {
		t.Fatalf("SignACAI1: %v", err)
	}
	ariTok, err := ariS.Sign(ARI1Claims{
		SandboxID: "alice",
		Sub:       testPrincipalAlice,
		Username:  "alice",
		Role:      "member",
	})
	if err != nil {
		t.Fatalf("Sign ARI1: %v", err)
	}

	var acaiOK, acaiReplay, ariOK, ariReplay atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := acaiV.Verify(acaiTok, validACAI1Req()); err == nil {
				acaiOK.Add(1)
			} else if errors.Is(err, ErrReplayDetected) {
				acaiReplay.Add(1)
			} else {
				t.Errorf("unexpected acai1 error: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := ariV.Verify(ariTok, "alice"); err == nil {
				ariOK.Add(1)
			} else if errors.Is(err, ErrReplayDetected) {
				ariReplay.Add(1)
			} else {
				t.Errorf("unexpected ari1 error: %v", err)
			}
		}()
	}
	wg.Wait()

	if acaiOK.Load() != 1 || acaiReplay.Load() != 23 {
		t.Fatalf("acai1 race expected 1 ok / 23 replays, got %d / %d", acaiOK.Load(), acaiReplay.Load())
	}
	if ariOK.Load() != 1 || ariReplay.Load() != 23 {
		t.Fatalf("ari1 race expected 1 ok / 23 replays, got %d / %d", ariOK.Load(), ariReplay.Load())
	}
}

// --- Key Rotation Ring Tests ---

func TestACAI1KeyRotationRing(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	oldSecret := testHMACKey(0x10)
	newSecret := testHMACKey(0x50)
	unknownSecret := testHMACKey(0x90)

	v, err := NewACAI1Verifier(ACAI1VerifierConfig{
		Secret:         newSecret,
		KID:            "bench-v2",
		AdditionalKeys: map[string][]byte{"bench-v1": oldSecret},
		Resource:       testResource,
		Host:           testHost,
		ReplayCache:    NewReplayCache(1000, clk.Now),
		Now:            clk.Now,
	})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}

	sign := func(secret []byte, kid string, jti int) string {
		t.Helper()
		c := validACAI1Claims(t0)
		c.KID = kid
		c.JTI = formatHexJTI(jti)
		tok, err := SignACAI1(secret, c)
		if err != nil {
			t.Fatalf("SignACAI1: %v", err)
		}
		return tok
	}

	// Old and new keys verify concurrently during rotation.
	var wg sync.WaitGroup
	var okCount atomic.Int64
	for i := 0; i < 16; i++ {
		oldTok := sign(oldSecret, "bench-v1", 1000+i)
		newTok := sign(newSecret, "bench-v2", 2000+i)
		wg.Add(2)
		for _, tok := range []string{oldTok, newTok} {
			go func(tok string) {
				defer wg.Done()
				if _, err := v.Verify(tok, validACAI1Req()); err != nil {
					t.Errorf("rotation verify failed: %v", err)
					return
				}
				okCount.Add(1)
			}(tok)
		}
	}
	wg.Wait()
	if okCount.Load() != 32 {
		t.Fatalf("expected 32 successful rotation verifications, got %d", okCount.Load())
	}

	// A valid signature under one ring key must name that key's kid.
	if _, err := v.Verify(sign(oldSecret, "bench-v2", 3000), validACAI1Req()); !errors.Is(err, ErrClaimMismatch) {
		t.Fatalf("expected ErrClaimMismatch for old secret with new kid, got %v", err)
	}
	if _, err := v.Verify(sign(newSecret, "bench-v1", 3001), validACAI1Req()); !errors.Is(err, ErrClaimMismatch) {
		t.Fatalf("expected ErrClaimMismatch for new secret with old kid, got %v", err)
	}
	// Unknown keys fail closed, even when naming a ring kid.
	for _, kid := range []string{"bench-v1", "bench-v2", "bench-v9"} {
		if _, err := v.Verify(sign(unknownSecret, kid, 3002), validACAI1Req()); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature for unknown key (kid %s), got %v", kid, err)
		}
	}
	if v.replayCache.Contains(formatHexJTI(3000)) || v.replayCache.Contains(formatHexJTI(3002)) {
		t.Fatalf("rejected rotation tokens must not be recorded in the replay cache")
	}

	// After retiring the old key, old tokens fail closed.
	retired, err := NewACAI1Verifier(ACAI1VerifierConfig{Secret: newSecret, KID: "bench-v2", Resource: testResource, Host: testHost, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewACAI1Verifier retired: %v", err)
	}
	if _, err := retired.Verify(sign(oldSecret, "bench-v1", 3003), validACAI1Req()); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature after retirement, got %v", err)
	}

	// Ring configuration validation.
	tooMany := map[string][]byte{}
	for i := 0; i <= MaxVerificationRingKeys; i++ {
		tooMany[fmt.Sprintf("k%d", i)] = testHMACKey(byte(0x20 + i))
	}
	for name, extra := range map[string]map[string][]byte{
		"short secret":     {"bench-v1": make([]byte, 16)},
		"duplicate kid":    {"bench-v2": oldSecret},
		"duplicate secret": {"bench-v1": newSecret},
		"invalid kid":      {"bad kid": oldSecret},
		"too many keys":    tooMany,
	} {
		if _, err := NewACAI1Verifier(ACAI1VerifierConfig{Secret: newSecret, KID: "bench-v2", AdditionalKeys: extra, Resource: testResource, Host: testHost}); err == nil {
			t.Fatalf("%s: expected config error", name)
		}
	}
}

func TestARI1KeyRotationRing(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	oldPub, oldPriv := testEd25519Keypair(t)
	newPub, newPriv := testEd25519Keypair(t)
	_, unknownPriv := testEd25519Keypair(t)

	v, err := NewARI1Verifier(ARI1VerifierConfig{
		PublicKey:            newPub,
		AdditionalPublicKeys: []ed25519.PublicKey{oldPub},
		SandboxID:            "alice",
		ReplayCache:          NewReplayCache(1000, clk.Now),
		Now:                  clk.Now,
	})
	if err != nil {
		t.Fatalf("NewARI1Verifier: %v", err)
	}

	sign := func(priv ed25519.PrivateKey) string {
		t.Helper()
		s, err := NewARI1Signer(ARI1SignerConfig{PrivateKey: priv, Now: clk.Now})
		if err != nil {
			t.Fatalf("NewARI1Signer: %v", err)
		}
		tok, err := s.Sign(ARI1Claims{SandboxID: "alice", Sub: testPrincipalAlice, Username: "alice", Role: "member"})
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return tok
	}

	var wg sync.WaitGroup
	var okCount atomic.Int64
	for i := 0; i < 16; i++ {
		wg.Add(2)
		for _, tok := range []string{sign(oldPriv), sign(newPriv)} {
			go func(tok string) {
				defer wg.Done()
				if _, err := v.Verify(tok, "alice"); err != nil {
					t.Errorf("rotation verify failed: %v", err)
					return
				}
				okCount.Add(1)
			}(tok)
		}
	}
	wg.Wait()
	if okCount.Load() != 32 {
		t.Fatalf("expected 32 successful rotation verifications, got %d", okCount.Load())
	}
	if _, err := v.Verify(sign(unknownPriv), "alice"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for unknown key, got %v", err)
	}

	tooMany := make([]ed25519.PublicKey, 0, MaxVerificationRingKeys+1)
	for i := 0; i <= MaxVerificationRingKeys; i++ {
		p, _ := testEd25519Keypair(t)
		tooMany = append(tooMany, p)
	}
	for name, extra := range map[string][]ed25519.PublicKey{
		"short key":     {ed25519.PublicKey(make([]byte, 16))},
		"all-zero key":  {ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))},
		"duplicate key": {newPub},
		"too many keys": tooMany,
	} {
		if _, err := NewARI1Verifier(ARI1VerifierConfig{PublicKey: newPub, AdditionalPublicKeys: extra}); err == nil {
			t.Fatalf("%s: expected config error", name)
		}
	}
}

func TestHRT1PreviousSecretsRotation(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	oldSecret := testHMACKey(0x31)
	newSecret := testHMACKey(0x61)

	oldCodec, err := NewHRT1Codec(HRT1Config{Secret: oldSecret, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewHRT1Codec old: %v", err)
	}
	rotated, err := NewHRT1Codec(HRT1Config{Secret: newSecret, PreviousSecrets: [][]byte{oldSecret}, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewHRT1Codec rotated: %v", err)
	}
	retired, err := NewHRT1Codec(HRT1Config{Secret: newSecret, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewHRT1Codec retired: %v", err)
	}

	claims := HRT1Claims{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 1, TargetSandboxID: "bob", Exp: t0.Add(time.Minute).Unix()}
	binding := HRT1Binding{Sub: testPrincipalAlice, Epoch: testEpoch, PG: 1}
	oldTok, err := oldCodec.Sign(claims)
	if err != nil {
		t.Fatalf("Sign old: %v", err)
	}
	newTok, err := rotated.Sign(claims)
	if err != nil {
		t.Fatalf("Sign rotated: %v", err)
	}

	for name, tok := range map[string]string{"old": oldTok, "new": newTok} {
		if _, err := rotated.Verify(tok, binding); err != nil {
			t.Fatalf("rotated codec rejected %s cookie: %v", name, err)
		}
	}
	// The rotated codec signs with the new primary secret only.
	if _, err := retired.Verify(newTok, binding); err != nil {
		t.Fatalf("retired codec rejected cookie signed by rotated primary: %v", err)
	}
	if _, err := oldCodec.Verify(newTok, binding); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected rotated cookie to fail under old-only codec, got %v", err)
	}
	if _, err := retired.Verify(oldTok, binding); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature after retiring old secret, got %v", err)
	}

	for name, prev := range map[string][][]byte{
		"short previous":     {make([]byte, 8)},
		"duplicate previous": {newSecret},
	} {
		if _, err := NewHRT1Codec(HRT1Config{Secret: newSecret, PreviousSecrets: prev}); err == nil {
			t.Fatalf("%s: expected config error", name)
		}
	}
}

// --- Strict Subject Tests ---

var invalidTestSubjects = []string{
	"human:alice",
	"human:0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
	"human:0123456789abcdef",
	"human:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
	"user:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	" human:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	"human:",
	"",
}

func TestStrictHumanPrincipalSubject(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	secret := testHMACKey(0x41)
	_, priv := testEd25519Keypair(t)
	ariS, err := NewARI1Signer(ARI1SignerConfig{PrivateKey: priv, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewARI1Signer: %v", err)
	}
	hrt, err := NewHRT1Codec(HRT1Config{Secret: secret, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewHRT1Codec: %v", err)
	}
	acaiV, err := NewACAI1Verifier(ACAI1VerifierConfig{Secret: secret, KID: testKID, Resource: testResource, Host: testHost, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}

	if !IsHumanPrincipal(testPrincipalAlice) || !IsHumanPrincipal(testPrincipalBob) {
		t.Fatalf("expected canonical test principals to be valid")
	}

	for i, sub := range invalidTestSubjects {
		if IsHumanPrincipal(sub) {
			t.Fatalf("IsHumanPrincipal(%q) = true", sub)
		}

		ac := validACAI1Claims(t0)
		ac.Sub = sub
		if _, err := SignACAI1(secret, ac); !errors.Is(err, ErrInvalidClaim) {
			t.Fatalf("SignACAI1 sub %q: expected ErrInvalidClaim, got %v", sub, err)
		}

		// A correctly signed raw token with an invalid sub still fails closed
		// and is not recorded in the replay cache.
		jti := formatHexJTI(4000 + i)
		raw := fmt.Sprintf(
			`{"v":1,"iss":"anvil-connect","kid":%q,"sub":%q,"role":"member","resource":%q,"host":%q,"method":"GET","target_sha256":%q,"sid":%q,"epoch":%q,"pg":1,"sg":1,"iat":%d,"exp":%d,"session_exp":%d,"jti":%q}`,
			testKID, sub, testResource, testHost, TargetSHA256("/_anvil/mine"), testSID, testEpoch, t0.Unix(), t0.Unix()+30, t0.Unix()+3600, jti)
		if _, err := acaiV.Verify(signRawHMACToken(ACAI1Prefix, raw, secret), validACAI1Req()); !errors.Is(err, ErrInvalidClaim) {
			t.Fatalf("Verify raw acai1 sub %q: expected ErrInvalidClaim, got %v", sub, err)
		}
		if acaiV.replayCache.Contains(jti) {
			t.Fatalf("invalid-sub acai1 jti %s must not be recorded", jti)
		}

		if _, err := ariS.Sign(ARI1Claims{SandboxID: "alice", Sub: sub, Username: "alice", Role: "member"}); !errors.Is(err, ErrInvalidClaim) {
			t.Fatalf("ARI1 Sign sub %q: expected ErrInvalidClaim, got %v", sub, err)
		}

		hc := HRT1Claims{Sub: sub, Epoch: testEpoch, PG: 1, TargetSandboxID: "bob", Exp: t0.Add(time.Minute).Unix()}
		if _, err := hrt.Sign(hc); !errors.Is(err, ErrInvalidClaim) {
			t.Fatalf("HRT1 Sign sub %q: expected ErrInvalidClaim, got %v", sub, err)
		}
		if _, err := hrt.Verify("hrt1.e30.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", HRT1Binding{Sub: sub, Epoch: testEpoch, PG: 1}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("HRT1 Verify binding sub %q: expected ErrInvalidConfig, got %v", sub, err)
		}
	}
}

// --- Per-Scope Replay Quota Tests ---

func TestReplayCacheScopedQuota(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)

	if got := NewReplayCache(0, clk.Now).PerScopeLimit(); DefaultPerScopeLimit != 2048 || got != DefaultPerScopeLimit {
		t.Fatalf("expected default per-scope limit 2048, got %d", got)
	}

	c := NewScopedReplayCache(10, 3, clk.Now)
	if err := c.CheckAndRecordScoped("", testJTI1, t0.Add(time.Minute)); !errors.Is(err, ErrInvalidClaim) {
		t.Fatalf("expected ErrInvalidClaim for empty scope, got %v", err)
	}
	for i := 0; i < 3; i++ {
		exp := t0.Add(10 * time.Second)
		if i == 2 {
			exp = t0.Add(time.Minute)
		}
		if err := c.CheckAndRecordScoped(testPrincipalAlice, formatHexJTI(i), exp); err != nil {
			t.Fatalf("alice record %d: %v", i, err)
		}
	}
	if err := c.CheckAndRecordScoped(testPrincipalAlice, formatHexJTI(3), t0.Add(time.Minute)); !errors.Is(err, ErrReplayScopeQuotaExceeded) {
		t.Fatalf("expected ErrReplayScopeQuotaExceeded, got %v", err)
	}
	if errors.Is(ErrReplayScopeQuotaExceeded, ErrReplayCacheFull) || errors.Is(ErrReplayCacheFull, ErrReplayScopeQuotaExceeded) {
		t.Fatalf("scope quota and global saturation errors must be distinct")
	}
	if c.Contains(formatHexJTI(3)) {
		t.Fatalf("quota-rejected jti must not be recorded")
	}
	// Replay detection stays global across scopes.
	if err := c.CheckAndRecordScoped(testPrincipalBob, formatHexJTI(0), t0.Add(time.Minute)); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected cross-scope ErrReplayDetected, got %v", err)
	}
	if err := c.CheckAndRecordScoped(testPrincipalBob, formatHexJTI(10), t0.Add(time.Minute)); err != nil {
		t.Fatalf("bob must be unaffected by alice quota: %v", err)
	}
	if c.ScopeLen(testPrincipalAlice) != 3 || c.ScopeLen(testPrincipalBob) != 1 || c.Len() != 4 {
		t.Fatalf("unexpected counts alice=%d bob=%d len=%d", c.ScopeLen(testPrincipalAlice), c.ScopeLen(testPrincipalBob), c.Len())
	}

	// Expiry decrements the scope count so alice regains quota.
	clk.Advance(11 * time.Second)
	if c.ScopeLen(testPrincipalAlice) != 1 {
		t.Fatalf("expected alice scope count 1 after expiry, got %d", c.ScopeLen(testPrincipalAlice))
	}
	if err := c.CheckAndRecordScoped(testPrincipalAlice, formatHexJTI(3), t0.Add(time.Minute)); err != nil {
		t.Fatalf("alice record after expiry: %v", err)
	}

	// Reusing an expired jti under another scope moves the count cleanly.
	if err := c.CheckAndRecordScoped(testPrincipalAlice, formatHexJTI(20), t0.Add(15*time.Second)); err != nil {
		t.Fatalf("alice record 20: %v", err)
	}
	clk.Advance(5 * time.Second)
	if err := c.CheckAndRecordScoped(testPrincipalBob, formatHexJTI(20), t0.Add(time.Minute)); err != nil {
		t.Fatalf("bob reuse expired jti: %v", err)
	}
	if c.ScopeLen(testPrincipalAlice) != 2 || c.ScopeLen(testPrincipalBob) != 2 {
		t.Fatalf("unexpected counts after reuse alice=%d bob=%d", c.ScopeLen(testPrincipalAlice), c.ScopeLen(testPrincipalBob))
	}

	// Everything expires: scope bookkeeping is fully released.
	clk.Advance(time.Hour)
	if n := c.Prune(); n != 4 {
		t.Fatalf("expected 4 pruned, got %d", n)
	}
	if len(c.scopeCounts) != 0 || c.ScopeLen(testPrincipalAlice) != 0 {
		t.Fatalf("expected empty scope counts after full prune, got %v", c.scopeCounts)
	}

	// perScopeLimit >= capacity is not clamped: the global cap fails closed first.
	small := NewReplayCache(2, clk.Now)
	if small.PerScopeLimit() != DefaultPerScopeLimit {
		t.Fatalf("per-scope limit must not be clamped to capacity, got %d", small.PerScopeLimit())
	}
	nowSmall := clk.Now()
	for i := 0; i < 2; i++ {
		if err := small.CheckAndRecordScoped(testPrincipalAlice, formatHexJTI(40+i), nowSmall.Add(time.Minute)); err != nil {
			t.Fatalf("small cache record %d: %v", i, err)
		}
	}
	if err := small.CheckAndRecordScoped(testPrincipalAlice, formatHexJTI(42), nowSmall.Add(time.Minute)); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("expected ErrReplayCacheFull when perScopeLimit >= capacity, got %v", err)
	}

	// Unscoped records still count against the global cap only.
	g := NewScopedReplayCache(2, 1, clk.Now)
	now := clk.Now()
	if err := g.CheckAndRecord(formatHexJTI(30), now.Add(time.Minute)); err != nil {
		t.Fatalf("unscoped record: %v", err)
	}
	if err := g.CheckAndRecordScoped(testPrincipalAlice, formatHexJTI(31), now.Add(time.Minute)); err != nil {
		t.Fatalf("scoped record: %v", err)
	}
	if err := g.CheckAndRecordScoped(testPrincipalBob, formatHexJTI(32), now.Add(time.Minute)); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("expected global ErrReplayCacheFull, got %v", err)
	}
}

func TestReplayCacheDefaultScopeFloodDoesNotSaturateGlobal(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	c := NewReplayCache(DefaultReplayCapacity, clk.Now)
	exp := t0.Add(30 * time.Second)

	for i := 0; i < DefaultPerScopeLimit; i++ {
		if err := c.CheckAndRecordScoped(testPrincipalAlice, formatHexJTI(i), exp); err != nil {
			t.Fatalf("flood record %d: %v", i, err)
		}
	}
	for i := 0; i < 10; i++ {
		err := c.CheckAndRecordScoped(testPrincipalAlice, formatHexJTI(DefaultPerScopeLimit+i), exp)
		if !errors.Is(err, ErrReplayScopeQuotaExceeded) || errors.Is(err, ErrReplayCacheFull) {
			t.Fatalf("flood beyond quota: expected ErrReplayScopeQuotaExceeded, got %v", err)
		}
	}
	if err := c.CheckAndRecordScoped(testPrincipalBob, formatHexJTI(1<<20), exp); err != nil {
		t.Fatalf("other subject must not see global saturation: %v", err)
	}
	if c.Len() != DefaultPerScopeLimit+1 {
		t.Fatalf("expected %d live entries, got %d", DefaultPerScopeLimit+1, c.Len())
	}
}

func TestACAI1VerifierScopesReplayQuotaBySubject(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	clk := newAtomicClock(t0)
	secret := testHMACKey(0x5a)
	pub, priv := testEd25519Keypair(t)

	acaiV, err := NewACAI1Verifier(ACAI1VerifierConfig{
		Secret: secret, KID: testKID, Resource: testResource, Host: testHost,
		ReplayCache: NewScopedReplayCache(100, 2, clk.Now), Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewACAI1Verifier: %v", err)
	}
	signFor := func(sub string, jti int) string {
		t.Helper()
		c := validACAI1Claims(t0)
		c.Sub = sub
		c.JTI = formatHexJTI(jti)
		tok, err := SignACAI1(secret, c)
		if err != nil {
			t.Fatalf("SignACAI1: %v", err)
		}
		return tok
	}
	for i := 0; i < 2; i++ {
		if _, err := acaiV.Verify(signFor(testPrincipalAlice, i), validACAI1Req()); err != nil {
			t.Fatalf("alice verify %d: %v", i, err)
		}
	}
	if _, err := acaiV.Verify(signFor(testPrincipalAlice, 2), validACAI1Req()); !errors.Is(err, ErrReplayScopeQuotaExceeded) {
		t.Fatalf("expected acai1 ErrReplayScopeQuotaExceeded, got %v", err)
	}
	if _, err := acaiV.Verify(signFor(testPrincipalBob, 3), validACAI1Req()); err != nil {
		t.Fatalf("bob acai1 verify must succeed: %v", err)
	}

	ariS, err := NewARI1Signer(ARI1SignerConfig{PrivateKey: priv, Now: clk.Now})
	if err != nil {
		t.Fatalf("NewARI1Signer: %v", err)
	}
	ariV, err := NewARI1Verifier(ARI1VerifierConfig{
		PublicKey: pub, SandboxID: "alice", ReplayCache: NewScopedReplayCache(100, 1, clk.Now), Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("NewARI1Verifier: %v", err)
	}
	ariFor := func(sub string) string {
		t.Helper()
		tok, err := ariS.Sign(ARI1Claims{SandboxID: "alice", Sub: sub, Username: "alice", Role: "member"})
		if err != nil {
			t.Fatalf("ARI1 Sign: %v", err)
		}
		return tok
	}
	if _, err := ariV.Verify(ariFor(testPrincipalAlice), "alice"); err != nil {
		t.Fatalf("alice ari1 verify: %v", err)
	}
	if _, err := ariV.Verify(ariFor(testPrincipalAlice), "alice"); !errors.Is(err, ErrReplayScopeQuotaExceeded) {
		t.Fatalf("expected ari1 ErrReplayScopeQuotaExceeded, got %v", err)
	}
	if _, err := ariV.Verify(ariFor(testPrincipalBob), "alice"); err != nil {
		t.Fatalf("bob ari1 verify must succeed: %v", err)
	}
}
