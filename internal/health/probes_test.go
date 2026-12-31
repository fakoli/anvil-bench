package health

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// syntheticCertBundle holds a generated self-signed certificate for bench.example.test.
type syntheticCertBundle struct {
	certPEM []byte
	tlsCert tls.Certificate
	pool    *x509.CertPool
}

func generateSyntheticCert(t *testing.T, cn string, notBefore, notAfter time.Time) syntheticCertBundle {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: cn,
		},
		DNSNames:              []string{cn},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load x509 keypair: %v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatalf("append cert to pool")
	}

	return syntheticCertBundle{
		certPEM: certPEM,
		tlsCert: tlsCert,
		pool:    pool,
	}
}

func startSyntheticTLSServer(t *testing.T, cert tls.Certificate) (string, func()) {
	t.Helper()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func newLoopbackHTTPServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	return srv
}

func TestCloudflareTunnelProbe(t *testing.T) {
	t.Run("healthy HTTP endpoint", func(t *testing.T) {
		srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"healthy","active_connectors":2}`))
		}))
		defer srv.Close()

		p := &CloudflareTunnelProbe{
			Endpoint:             srv.URL,
			MinHealthyConnectors: 2,
			ProbeTimeout:         time.Second,
		}
		res := p.Check(context.Background())
		if res.Status != StatusHealthy {
			t.Fatalf("got status %q (err=%q), want %q", res.Status, res.Error, StatusHealthy)
		}
		if res.ActiveConnectors == nil || *res.ActiveConnectors != 2 {
			t.Fatalf("got active_connectors %v, want 2", res.ActiveConnectors)
		}
		if res.ErrorCode != ErrCodeNone {
			t.Fatalf("unexpected error_code %q", res.ErrorCode)
		}
	})

	t.Run("degraded below threshold", func(t *testing.T) {
		srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"result":{"connections":[{"id":"c1"}]}}`))
		}))
		defer srv.Close()

		p := &CloudflareTunnelProbe{
			Endpoint:             srv.URL,
			MinHealthyConnectors: 2,
			ProbeTimeout:         time.Second,
		}
		res := p.Check(context.Background())
		if res.Status != StatusDegraded {
			t.Fatalf("got status %q, want %q", res.Status, StatusDegraded)
		}
		if res.ActiveConnectors == nil || *res.ActiveConnectors != 1 {
			t.Fatalf("got active_connectors %v, want 1", res.ActiveConnectors)
		}
		if res.ErrorCode != ErrCodeDegradedTunnel {
			t.Fatalf("got error_code %q, want %q", res.ErrorCode, ErrCodeDegradedTunnel)
		}
	})

	t.Run("degraded declared status", func(t *testing.T) {
		fixture := filepath.Join(t.TempDir(), "tunnel.json")
		if err := os.WriteFile(fixture, []byte(`{"status":"degraded","active_connectors":2}`), 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		p := &CloudflareTunnelProbe{
			FixturePath:          fixture,
			MinHealthyConnectors: 2,
		}
		res := p.Check(context.Background())
		if res.Status != StatusDegraded {
			t.Fatalf("got status %q, want %q", res.Status, StatusDegraded)
		}
		if res.ActiveConnectors == nil || *res.ActiveConnectors != 2 {
			t.Fatalf("got active_connectors %v, want 2", res.ActiveConnectors)
		}
	})

	t.Run("unhealthy zero connectors", func(t *testing.T) {
		fixture := filepath.Join(t.TempDir(), "tunnel-zero.json")
		if err := os.WriteFile(fixture, []byte(`{"active_connectors":0}`), 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		p := &CloudflareTunnelProbe{FixturePath: fixture}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy {
			t.Fatalf("got status %q, want %q", res.Status, StatusUnhealthy)
		}
		if res.ActiveConnectors == nil || *res.ActiveConnectors != 0 {
			t.Fatalf("got active_connectors %v, want 0", res.ActiveConnectors)
		}
		if res.ErrorCode != ErrCodeNoConnectors {
			t.Fatalf("got error_code %q, want %q", res.ErrorCode, ErrCodeNoConnectors)
		}
	})

	t.Run("malformed JSON and secret redaction", func(t *testing.T) {
		const secretSentinel = "SECRET_TUNNEL_TOKEN_DO_NOT_LEAK"
		srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Debug-Token", secretSentinel)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"broken": ` + secretSentinel))
		}))
		defer srv.Close()

		p := &CloudflareTunnelProbe{Endpoint: srv.URL + "?token=" + secretSentinel}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeMalformedResponse {
			t.Fatalf("got status=%q code=%q, want unhealthy/malformed_response", res.Status, res.ErrorCode)
		}
		raw, _ := json.Marshal(res)
		if strings.Contains(string(raw), secretSentinel) {
			t.Fatalf("probe result leaked secret: %s", string(raw))
		}
	})

	t.Run("oversized response rejected", func(t *testing.T) {
		srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("a", 512)))
		}))
		defer srv.Close()

		p := &CloudflareTunnelProbe{
			Endpoint:         srv.URL,
			MaxResponseBytes: 128,
		}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeResponseTooLarge {
			t.Fatalf("got status=%q code=%q, want unhealthy/response_too_large", res.Status, res.ErrorCode)
		}
	})

	t.Run("invalid config fails closed", func(t *testing.T) {
		p := &CloudflareTunnelProbe{}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeInvalidConfig {
			t.Fatalf("got status=%q code=%q, want unhealthy/invalid_config", res.Status, res.ErrorCode)
		}
	})

	t.Run("unknown non-empty tunnel status rejected (F002)", func(t *testing.T) {
		for _, raw := range []string{
			`{"status":"failed","active_connectors":2}`,
			`{"status":"maintenance","active_connectors":2}`,
		} {
			fixture := filepath.Join(t.TempDir(), "tunnel-unknown.json")
			if err := os.WriteFile(fixture, []byte(raw), 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			p := &CloudflareTunnelProbe{FixturePath: fixture}
			res := p.Check(context.Background())
			if res.Status != StatusUnhealthy {
				t.Fatalf("payload %s: got status=%q (code=%q), want unhealthy", raw, res.Status, res.ErrorCode)
			}
		}
	})

	t.Run("malformed connector array entries rejected (F003)", func(t *testing.T) {
		for _, raw := range []string{
			`{"connections":[null]}`,
			`{"result":{"connections":[null]}}`,
			`{"connectors":[123]}`,
			`{"result":{"connectors":[{}]}}`,
		} {
			fixture := filepath.Join(t.TempDir(), "tunnel-bad-conns.json")
			if err := os.WriteFile(fixture, []byte(raw), 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			p := &CloudflareTunnelProbe{FixturePath: fixture}
			res := p.Check(context.Background())
			if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeMalformedResponse {
				t.Fatalf("payload %s: got status=%q code=%q, want unhealthy/malformed_response", raw, res.Status, res.ErrorCode)
			}
		}
	})
}

func TestCaddyLeafCertProbe(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	t.Run("healthy PEM file exact seconds_to_expiry", func(t *testing.T) {
		bundle := generateSyntheticCert(t, "bench.example.test", fixedNow.Add(-24*time.Hour), fixedNow.Add(10*24*time.Hour))
		certFile := filepath.Join(t.TempDir(), "leaf.pem")
		if err := os.WriteFile(certFile, bundle.certPEM, 0o600); err != nil {
			t.Fatalf("write cert: %v", err)
		}

		p := &CaddyLeafCertProbe{
			CertPath:      certFile,
			WarnThreshold: 7 * 24 * time.Hour,
			Now:           nowFn,
		}
		res := p.Check(context.Background())
		if res.Status != StatusHealthy {
			t.Fatalf("got status %q (err=%q), want healthy", res.Status, res.Error)
		}
		wantSecs := int64((10 * 24 * time.Hour) / time.Second)
		if res.SecondsToExpiry == nil || *res.SecondsToExpiry != wantSecs {
			t.Fatalf("got seconds_to_expiry %v, want %d", res.SecondsToExpiry, wantSecs)
		}
		if res.RestartWindow != nil {
			t.Fatalf("expected nil restart_window on CaddyLeafCertProbe, got %v", *res.RestartWindow)
		}
	})

	t.Run("expiring PEM file within threshold", func(t *testing.T) {
		bundle := generateSyntheticCert(t, "bench.example.test", fixedNow.Add(-24*time.Hour), fixedNow.Add(36*time.Hour))
		certFile := filepath.Join(t.TempDir(), "expiring.pem")
		if err := os.WriteFile(certFile, bundle.certPEM, 0o600); err != nil {
			t.Fatalf("write cert: %v", err)
		}

		p := &CaddyLeafCertProbe{
			CertPath:      certFile,
			WarnThreshold: 72 * time.Hour,
			Now:           nowFn,
		}
		res := p.Check(context.Background())
		if res.Status != StatusExpiring || res.ErrorCode != ErrCodeCertExpiring {
			t.Fatalf("got status=%q code=%q, want expiring/cert_expiring", res.Status, res.ErrorCode)
		}
		wantSecs := int64((36 * time.Hour) / time.Second)
		if res.SecondsToExpiry == nil || *res.SecondsToExpiry != wantSecs {
			t.Fatalf("got seconds_to_expiry %v, want %d", res.SecondsToExpiry, wantSecs)
		}
	})

	t.Run("expired PEM file exact negative seconds", func(t *testing.T) {
		bundle := generateSyntheticCert(t, "bench.example.test", fixedNow.Add(-48*time.Hour), fixedNow.Add(-90*time.Second))
		certFile := filepath.Join(t.TempDir(), "expired.pem")
		if err := os.WriteFile(certFile, bundle.certPEM, 0o600); err != nil {
			t.Fatalf("write cert: %v", err)
		}

		p := &CaddyLeafCertProbe{
			CertPath: certFile,
			Now:      nowFn,
		}
		res := p.Check(context.Background())
		if res.Status != StatusExpired || res.ErrorCode != ErrCodeCertExpired {
			t.Fatalf("got status=%q code=%q, want expired/cert_expired", res.Status, res.ErrorCode)
		}
		if res.SecondsToExpiry == nil || *res.SecondsToExpiry != -90 {
			t.Fatalf("got seconds_to_expiry %v, want -90", res.SecondsToExpiry)
		}
	})

	t.Run("not yet valid cert is unhealthy", func(t *testing.T) {
		bundle := generateSyntheticCert(t, "bench.example.test", fixedNow.Add(1*time.Hour), fixedNow.Add(48*time.Hour))
		certFile := filepath.Join(t.TempDir(), "future.pem")
		if err := os.WriteFile(certFile, bundle.certPEM, 0o600); err != nil {
			t.Fatalf("write cert: %v", err)
		}

		p := &CaddyLeafCertProbe{
			CertPath: certFile,
			Now:      nowFn,
		}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeCertNotYetValid {
			t.Fatalf("got status=%q code=%q, want unhealthy/cert_not_yet_valid", res.Status, res.ErrorCode)
		}
	})

	t.Run("live TLS endpoint verified against RootCAs", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		bundle := generateSyntheticCert(t, "bench.example.test", now.Add(-1*time.Hour), now.Add(14*24*time.Hour))
		addr, cleanup := startSyntheticTLSServer(t, bundle.tlsCert)
		defer cleanup()

		p := &CaddyLeafCertProbe{
			Address:       addr,
			ServerName:    "bench.example.test",
			RootCAs:       bundle.pool,
			WarnThreshold: 7 * 24 * time.Hour,
			Now:           func() time.Time { return now },
		}
		res := p.Check(context.Background())
		if res.Status != StatusHealthy {
			t.Fatalf("got status %q (code=%q err=%q), want healthy", res.Status, res.ErrorCode, res.Error)
		}
		wantSecs := int64((14 * 24 * time.Hour) / time.Second)
		if res.SecondsToExpiry == nil || *res.SecondsToExpiry != wantSecs {
			t.Fatalf("got seconds_to_expiry %v, want %d", res.SecondsToExpiry, wantSecs)
		}
	})

	t.Run("untrusted TLS endpoint fails closed by default", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		bundle := generateSyntheticCert(t, "bench.example.test", now.Add(-1*time.Hour), now.Add(14*24*time.Hour))
		addr, cleanup := startSyntheticTLSServer(t, bundle.tlsCert)
		defer cleanup()

		p := &CaddyLeafCertProbe{
			Address:    addr,
			ServerName: "bench.example.test",
		}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeTLSFailed {
			t.Fatalf("got status=%q code=%q, want unhealthy/tls_failed", res.Status, res.ErrorCode)
		}
	})

	t.Run("malformed PEM fails closed", func(t *testing.T) {
		badFile := filepath.Join(t.TempDir(), "bad.pem")
		if err := os.WriteFile(badFile, []byte("not a certificate"), 0o600); err != nil {
			t.Fatalf("write bad pem: %v", err)
		}
		p := &CaddyLeafCertProbe{CertPath: badFile}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeCertInvalid {
			t.Fatalf("got status=%q code=%q, want unhealthy/cert_invalid", res.Status, res.ErrorCode)
		}
	})

	t.Run("live TLS expired cert reports StatusExpired and exact seconds (F006)", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		bundle := generateSyntheticCert(t, "bench.example.test", now.Add(-48*time.Hour), now.Add(-120*time.Second))
		addr, cleanup := startSyntheticTLSServer(t, bundle.tlsCert)
		defer cleanup()

		p := &CaddyLeafCertProbe{
			Address:    addr,
			ServerName: "bench.example.test",
			RootCAs:    bundle.pool,
			Now:        func() time.Time { return now },
		}
		res := p.Check(context.Background())
		if res.Status != StatusExpired || res.ErrorCode != ErrCodeCertExpired {
			t.Fatalf("got status=%q code=%q err=%q, want expired/cert_expired", res.Status, res.ErrorCode, res.Error)
		}
		if res.SecondsToExpiry == nil || *res.SecondsToExpiry != -120 {
			t.Fatalf("got seconds_to_expiry %v, want -120", res.SecondsToExpiry)
		}

		// Without RootCAs, an untrusted expired cert must still fail closed with tls_failed.
		untrusted := &CaddyLeafCertProbe{
			Address:    addr,
			ServerName: "bench.example.test",
			Now:        func() time.Time { return now },
		}
		uRes := untrusted.Check(context.Background())
		if uRes.Status != StatusUnhealthy || uRes.ErrorCode != ErrCodeTLSFailed {
			t.Fatalf("untrusted expired cert: got status=%q code=%q, want unhealthy/tls_failed", uRes.Status, uRes.ErrorCode)
		}
	})

	t.Run("live TLS future cert reports cert_not_yet_valid (F006)", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		bundle := generateSyntheticCert(t, "bench.example.test", now.Add(2*time.Hour), now.Add(48*time.Hour))
		addr, cleanup := startSyntheticTLSServer(t, bundle.tlsCert)
		defer cleanup()

		p := &CaddyLeafCertProbe{
			Address:    addr,
			ServerName: "bench.example.test",
			RootCAs:    bundle.pool,
			Now:        func() time.Time { return now },
		}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeCertNotYetValid {
			t.Fatalf("got status=%q code=%q err=%q, want unhealthy/cert_not_yet_valid", res.Status, res.ErrorCode, res.Error)
		}
	})
}

func TestConnectGatewayCertProbe(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	t.Run("healthy 24h cert outside restart window", func(t *testing.T) {
		bundle := generateSyntheticCert(t, "connect.example.test", fixedNow.Add(-4*time.Hour), fixedNow.Add(20*time.Hour))
		certFile := filepath.Join(t.TempDir(), "gateway-healthy.pem")
		if err := os.WriteFile(certFile, bundle.certPEM, 0o600); err != nil {
			t.Fatalf("write cert: %v", err)
		}

		p := &ConnectGatewayCertProbe{
			CertPath:               certFile,
			RestartWindowThreshold: 4 * time.Hour,
			Now:                    nowFn,
		}
		res := p.Check(context.Background())
		if res.Status != StatusHealthy {
			t.Fatalf("got status %q, want healthy", res.Status)
		}
		if res.SecondsToExpiry == nil || *res.SecondsToExpiry != 72000 {
			t.Fatalf("got seconds_to_expiry %v, want 72000", res.SecondsToExpiry)
		}
		if res.RestartWindow == nil || *res.RestartWindow != false {
			t.Fatalf("got restart_window %v, want false", res.RestartWindow)
		}
	})

	t.Run("expiring 24h cert inside restart window", func(t *testing.T) {
		bundle := generateSyntheticCert(t, "connect.example.test", fixedNow.Add(-22*time.Hour), fixedNow.Add(2*time.Hour))
		certFile := filepath.Join(t.TempDir(), "gateway-restart.pem")
		if err := os.WriteFile(certFile, bundle.certPEM, 0o600); err != nil {
			t.Fatalf("write cert: %v", err)
		}

		p := &ConnectGatewayCertProbe{
			CertPath:               certFile,
			RestartWindowThreshold: 4 * time.Hour,
			Now:                    nowFn,
		}
		res := p.Check(context.Background())
		if res.Status != StatusExpiring || res.ErrorCode != ErrCodeCertExpiring {
			t.Fatalf("got status=%q code=%q, want expiring/cert_expiring", res.Status, res.ErrorCode)
		}
		if res.SecondsToExpiry == nil || *res.SecondsToExpiry != 7200 {
			t.Fatalf("got seconds_to_expiry %v, want 7200", res.SecondsToExpiry)
		}
		if res.RestartWindow == nil || *res.RestartWindow != true {
			t.Fatalf("got restart_window %v, want true", res.RestartWindow)
		}
	})

	t.Run("expired 24h cert sets restart window true", func(t *testing.T) {
		bundle := generateSyntheticCert(t, "connect.example.test", fixedNow.Add(-25*time.Hour), fixedNow.Add(-1*time.Hour))
		certFile := filepath.Join(t.TempDir(), "gateway-expired.pem")
		if err := os.WriteFile(certFile, bundle.certPEM, 0o600); err != nil {
			t.Fatalf("write cert: %v", err)
		}

		p := &ConnectGatewayCertProbe{
			CertPath:               certFile,
			RestartWindowThreshold: 4 * time.Hour,
			Now:                    nowFn,
		}
		res := p.Check(context.Background())
		if res.Status != StatusExpired || res.ErrorCode != ErrCodeCertExpired {
			t.Fatalf("got status=%q code=%q, want expired/cert_expired", res.Status, res.ErrorCode)
		}
		if res.SecondsToExpiry == nil || *res.SecondsToExpiry != -3600 {
			t.Fatalf("got seconds_to_expiry %v, want -3600", res.SecondsToExpiry)
		}
		if res.RestartWindow == nil || *res.RestartWindow != true {
			t.Fatalf("got restart_window %v, want true", res.RestartWindow)
		}
	})

	t.Run("live TLS expired 24h cert preserves restart_window and expiry (F006)", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		bundle := generateSyntheticCert(t, "connect.example.test", now.Add(-25*time.Hour), now.Add(-300*time.Second))
		addr, cleanup := startSyntheticTLSServer(t, bundle.tlsCert)
		defer cleanup()

		p := &ConnectGatewayCertProbe{
			Address:                addr,
			ServerName:             "connect.example.test",
			RootCAs:                bundle.pool,
			RestartWindowThreshold: 4 * time.Hour,
			Now:                    func() time.Time { return now },
		}
		res := p.Check(context.Background())
		if res.Status != StatusExpired || res.ErrorCode != ErrCodeCertExpired {
			t.Fatalf("got status=%q code=%q err=%q, want expired/cert_expired", res.Status, res.ErrorCode, res.Error)
		}
		if res.SecondsToExpiry == nil || *res.SecondsToExpiry != -300 {
			t.Fatalf("got seconds_to_expiry %v, want -300", res.SecondsToExpiry)
		}
		if res.RestartWindow == nil || !*res.RestartWindow {
			t.Fatalf("got restart_window %v, want true", res.RestartWindow)
		}
	})
}

func TestAutheliaProbe(t *testing.T) {
	t.Run("healthy JSON response", func(t *testing.T) {
		srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"OK"}`))
		}))
		defer srv.Close()

		p := &AutheliaProbe{Endpoint: srv.URL + "/api/health"}
		res := p.Check(context.Background())
		if res.Status != StatusHealthy {
			t.Fatalf("got status %q (err=%q), want healthy", res.Status, res.Error)
		}
		if res.LatencyMS < 0 {
			t.Fatalf("negative latency %d", res.LatencyMS)
		}
	})

	t.Run("unhealthy non-OK JSON status", func(t *testing.T) {
		srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"down"}`))
		}))
		defer srv.Close()

		p := &AutheliaProbe{Endpoint: srv.URL + "/api/health"}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeBadStatus {
			t.Fatalf("got status=%q code=%q, want unhealthy/bad_status", res.Status, res.ErrorCode)
		}
	})

	t.Run("redirect treated as unhealthy without following", func(t *testing.T) {
		const secretHeader = "SECRET_SESSION_COOKIE_VALUE"
		srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Set-Cookie", "authelia_session="+secretHeader)
			w.Header().Set("Location", "https://auth.example.test/login?secret="+secretHeader)
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()

		p := &AutheliaProbe{Endpoint: srv.URL + "/api/health"}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeBadStatus {
			t.Fatalf("got status=%q code=%q, want unhealthy/bad_status", res.Status, res.ErrorCode)
		}
		raw, _ := json.Marshal(res)
		if strings.Contains(string(raw), secretHeader) {
			t.Fatalf("AutheliaProbe leaked secret in result: %s", string(raw))
		}
	})

	t.Run("malformed JSON fails closed", func(t *testing.T) {
		srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{not-json`))
		}))
		defer srv.Close()

		p := &AutheliaProbe{Endpoint: srv.URL + "/api/health"}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeMalformedResponse {
			t.Fatalf("got status=%q code=%q, want unhealthy/malformed_response", res.Status, res.ErrorCode)
		}
	})

	t.Run("empty or null JSON status fails closed (F004)", func(t *testing.T) {
		for _, body := range []string{`{}`, `null`, `{"status":""}`} {
			srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			p := &AutheliaProbe{Endpoint: srv.URL + "/api/health"}
			res := p.Check(context.Background())
			srv.Close()
			if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeMalformedResponse {
				t.Fatalf("body %s: got status=%q code=%q, want unhealthy/malformed_response", body, res.Status, res.ErrorCode)
			}
		}
	})

	t.Run("caller-supplied HTTPClient enforces no-redirect without mutation (F005)", func(t *testing.T) {
		okSrv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"OK"}`))
		}))
		defer okSrv.Close()

		redirectSrv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, okSrv.URL+"/api/health", http.StatusFound)
		}))
		defer redirectSrv.Close()

		callerClient := &http.Client{}
		p := &AutheliaProbe{
			Endpoint:   redirectSrv.URL + "/api/health",
			HTTPClient: callerClient,
		}
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeBadStatus {
			t.Fatalf("got status=%q code=%q, want unhealthy/bad_status", res.Status, res.ErrorCode)
		}
		if callerClient.CheckRedirect != nil {
			t.Fatalf("caller HTTPClient.CheckRedirect was mutated")
		}
	})
}

func TestDaemonProbe(t *testing.T) {
	t.Run("bench-proxy HTTP liveness", func(t *testing.T) {
		srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		defer srv.Close()

		p := NewProxyDaemonProbe(srv.URL+"/healthz", time.Second)
		res := p.Check(context.Background())
		if res.Name != "bench-proxy" || res.Status != StatusHealthy {
			t.Fatalf("got name=%q status=%q err=%q, want bench-proxy/healthy", res.Name, res.Status, res.Error)
		}
	})

	t.Run("bench-egress Unix socket dial liveness", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "egress.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix: %v", err)
		}
		defer ln.Close()

		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()

		p := NewEgressDaemonProbe(sockPath, time.Second)
		res := p.Check(context.Background())
		if res.Name != "bench-egress" || res.Status != StatusHealthy {
			t.Fatalf("got name=%q status=%q err=%q, want bench-egress/healthy", res.Name, res.Status, res.Error)
		}
	})

	t.Run("bench-provisioner Unix socket HTTP liveness", func(t *testing.T) {
		sockPath := filepath.Join(t.TempDir(), "provision.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix: %v", err)
		}
		defer ln.Close()

		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/healthz" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.WriteHeader(http.StatusOK)
			}),
		}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()

		p := NewProvisionerDaemonProbe(sockPath, time.Second)
		p.SocketHTTPPath = "/healthz"
		res := p.Check(context.Background())
		if res.Name != "bench-provisioner" || res.Status != StatusHealthy {
			t.Fatalf("got name=%q status=%q err=%q, want bench-provisioner/healthy", res.Name, res.Status, res.Error)
		}
	})

	t.Run("missing Unix socket fails closed", func(t *testing.T) {
		p := NewEgressDaemonProbe(filepath.Join(t.TempDir(), "missing.sock"), time.Second)
		res := p.Check(context.Background())
		if res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeDialFailed {
			t.Fatalf("got status=%q code=%q, want unhealthy/dial_failed", res.Status, res.ErrorCode)
		}
	})
}

type panickingProbe struct {
	name string
}

func (p panickingProbe) Name() string           { return p.name }
func (p panickingProbe) Timeout() time.Duration { return time.Second }
func (p panickingProbe) Check(context.Context) ProbeResult {
	panic("synthetic probe panic with SECRET_INTERNAL_STATE")
}

type panickingNameProbe struct{}

func (panickingNameProbe) Name() string           { panic("name panic") }
func (panickingNameProbe) Timeout() time.Duration { return time.Second }
func (panickingNameProbe) Check(context.Context) ProbeResult {
	return ProbeResult{Status: StatusHealthy}
}

type panickingTimeoutProbe struct{}

func (panickingTimeoutProbe) Name() string           { return "timeout-panic-probe" }
func (panickingTimeoutProbe) Timeout() time.Duration { panic("timeout panic") }
func (panickingTimeoutProbe) Check(context.Context) ProbeResult {
	return ProbeResult{Status: StatusHealthy}
}

func TestRunAllMetadataPanicsAndTypedNilIsolation(t *testing.T) {
	var typedNil *CloudflareTunnelProbe
	okSrv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"OK"}`))
	}))
	defer okSrv.Close()

	report := RunAll(
		context.Background(),
		typedNil,
		panickingNameProbe{},
		panickingTimeoutProbe{},
		&AutheliaProbe{Endpoint: okSrv.URL},
	)

	if report.Status != StatusUnhealthy {
		t.Fatalf("got aggregate status %q, want unhealthy", report.Status)
	}
	if len(report.Probes) != 4 {
		t.Fatalf("got %d probes, want 4", len(report.Probes))
	}

	byName := make(map[string]ProbeResult, len(report.Probes))
	for _, r := range report.Probes {
		byName[r.Name] = r
	}
	if byName["authelia"].Status != StatusHealthy {
		t.Fatalf("authelia sibling = %+v, want healthy", byName["authelia"])
	}
	if byName["probe_0"].Status != StatusUnhealthy || byName["probe_0"].ErrorCode != ErrCodeInvalidConfig {
		t.Fatalf("typed-nil probe_0 = %+v, want unhealthy/invalid_config", byName["probe_0"])
	}
	if byName["probe_1"].Status != StatusUnhealthy || byName["probe_1"].ErrorCode != ErrCodePanic {
		t.Fatalf("panicking Name() probe_1 = %+v, want unhealthy/panic", byName["probe_1"])
	}
	if byName["timeout-panic-probe"].Status != StatusUnhealthy || byName["timeout-panic-probe"].ErrorCode != ErrCodePanic {
		t.Fatalf("panicking Timeout() = %+v, want unhealthy/panic", byName["timeout-panic-probe"])
	}
}

func TestRunAllConcurrencyIsolationAndDeterminism(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	// Fast healthy Authelia endpoint.
	autheliaSrv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"OK"}`))
	}))
	defer autheliaSrv.Close()

	// Hanging HTTP endpoint that sleeps far longer than the per-probe timeout.
	hangingRelease := make(chan struct{})
	defer close(hangingRelease)
	hangingSrv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-hangingRelease:
		}
	}))
	defer hangingSrv.Close()

	// Malformed tunnel endpoint.
	malformedSrv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{corrupt`))
	}))
	defer malformedSrv.Close()

	// Expiring Connect gateway cert inside restart window.
	gwBundle := generateSyntheticCert(t, "connect.example.test", fixedNow.Add(-22*time.Hour), fixedNow.Add(2*time.Hour))
	gwCertPath := filepath.Join(t.TempDir(), "connect.pem")
	if err := os.WriteFile(gwCertPath, gwBundle.certPEM, 0o600); err != nil {
		t.Fatalf("write gw cert: %v", err)
	}

	// Healthy Caddy leaf cert.
	leafBundle := generateSyntheticCert(t, "bench.example.test", fixedNow.Add(-24*time.Hour), fixedNow.Add(15*24*time.Hour))
	leafCertPath := filepath.Join(t.TempDir(), "caddy.pem")
	if err := os.WriteFile(leafCertPath, leafBundle.certPEM, 0o600); err != nil {
		t.Fatalf("write leaf cert: %v", err)
	}

	start := time.Now()
	report := RunAll(
		context.Background(),
		&DaemonProbe{ProbeName: "bench-proxy", Endpoint: hangingSrv.URL, ProbeTimeout: 80 * time.Millisecond},
		&AutheliaProbe{Endpoint: autheliaSrv.URL, ProbeTimeout: time.Second},
		&CloudflareTunnelProbe{Endpoint: malformedSrv.URL, ProbeTimeout: time.Second},
		&ConnectGatewayCertProbe{CertPath: gwCertPath, RestartWindowThreshold: 4 * time.Hour, Now: nowFn},
		&CaddyLeafCertProbe{CertPath: leafCertPath, WarnThreshold: 7 * 24 * time.Hour, Now: nowFn},
		panickingProbe{name: "z-panic-probe"},
	)
	elapsed := time.Since(start)

	if elapsed > 2*time.Second {
		t.Fatalf("RunAll took %v, expected bounded concurrent execution well under 2s", elapsed)
	}
	if report.Status != StatusUnhealthy {
		t.Fatalf("got aggregate status %q, want unhealthy", report.Status)
	}
	if len(report.Probes) != 6 {
		t.Fatalf("got %d probes, want 6", len(report.Probes))
	}

	// Verify deterministic lexicographical sorting by Name.
	wantOrder := []string{
		"authelia",
		"bench-proxy",
		"caddy_leaf_cert",
		"cloudflare_tunnel",
		"connect_gateway_cert",
		"z-panic-probe",
	}
	for i, wantName := range wantOrder {
		if report.Probes[i].Name != wantName {
			t.Fatalf("probe[%d].Name = %q, want %q", i, report.Probes[i].Name, wantName)
		}
	}

	byName := make(map[string]ProbeResult, len(report.Probes))
	for _, r := range report.Probes {
		byName[r.Name] = r
	}

	// Sibling probes succeeded despite hanging, malformed, and panicking siblings.
	if byName["authelia"].Status != StatusHealthy {
		t.Fatalf("authelia = %+v, want healthy", byName["authelia"])
	}
	if byName["caddy_leaf_cert"].Status != StatusHealthy || *byName["caddy_leaf_cert"].SecondsToExpiry != 15*86400 {
		t.Fatalf("caddy_leaf_cert = %+v, want healthy with 1296000s", byName["caddy_leaf_cert"])
	}
	if byName["connect_gateway_cert"].Status != StatusExpiring || *byName["connect_gateway_cert"].SecondsToExpiry != 7200 || !*byName["connect_gateway_cert"].RestartWindow {
		t.Fatalf("connect_gateway_cert = %+v, want expiring with 7200s and restart_window=true", byName["connect_gateway_cert"])
	}
	if byName["bench-proxy"].Status != StatusUnhealthy || byName["bench-proxy"].ErrorCode != ErrCodeTimeout {
		t.Fatalf("bench-proxy = %+v, want unhealthy/timeout", byName["bench-proxy"])
	}
	if byName["cloudflare_tunnel"].Status != StatusUnhealthy || byName["cloudflare_tunnel"].ErrorCode != ErrCodeMalformedResponse {
		t.Fatalf("cloudflare_tunnel = %+v, want unhealthy/malformed_response", byName["cloudflare_tunnel"])
	}
	if byName["z-panic-probe"].Status != StatusUnhealthy || byName["z-panic-probe"].ErrorCode != ErrCodePanic {
		t.Fatalf("z-panic-probe = %+v, want unhealthy/panic", byName["z-panic-probe"])
	}

	// Ensure panic payload was NOT leaked into Error.
	rawReport, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if strings.Contains(string(rawReport), "SECRET_INTERNAL_STATE") {
		t.Fatalf("report leaked panic payload: %s", string(rawReport))
	}
}

func TestRunAllAggregateDegradedAndHealthy(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	healthyBundle := generateSyntheticCert(t, "bench.example.test", fixedNow.Add(-24*time.Hour), fixedNow.Add(30*24*time.Hour))
	healthyPath := filepath.Join(t.TempDir(), "healthy.pem")
	if err := os.WriteFile(healthyPath, healthyBundle.certPEM, 0o600); err != nil {
		t.Fatalf("write healthy cert: %v", err)
	}

	expiringBundle := generateSyntheticCert(t, "connect.example.test", fixedNow.Add(-23*time.Hour), fixedNow.Add(1*time.Hour))
	expiringPath := filepath.Join(t.TempDir(), "expiring.pem")
	if err := os.WriteFile(expiringPath, expiringBundle.certPEM, 0o600); err != nil {
		t.Fatalf("write expiring cert: %v", err)
	}

	rHealthy := RunAll(
		context.Background(),
		&CaddyLeafCertProbe{CertPath: healthyPath, Now: nowFn},
	)
	if rHealthy.Status != StatusHealthy {
		t.Fatalf("got status %q, want healthy", rHealthy.Status)
	}

	rDegraded := RunAll(
		context.Background(),
		&CaddyLeafCertProbe{CertPath: healthyPath, Now: nowFn},
		&ConnectGatewayCertProbe{CertPath: expiringPath, RestartWindowThreshold: 4 * time.Hour, Now: nowFn},
	)
	if rDegraded.Status != StatusDegraded {
		t.Fatalf("got status %q, want degraded", rDegraded.Status)
	}
}

func TestAutheliaProbeStrictPayload(t *testing.T) {
	cases := []struct {
		name, ctype, body, wantCode string
	}{
		{"html 200", "text/html", "<html>login</html>", ErrCodeMalformedResponse},
		{"empty 200", "application/json", "", ErrCodeMalformedResponse},
		{"plain text", "text/plain", "OK", ErrCodeMalformedResponse},
		{"valid", "application/json", `{"status":"OK"}`, ErrCodeNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.ctype)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			res := (&AutheliaProbe{Endpoint: srv.URL + "/api/health"}).Check(context.Background())
			if res.ErrorCode != tc.wantCode {
				t.Fatalf("got code=%q status=%q, want %q", res.ErrorCode, res.Status, tc.wantCode)
			}
		})
	}
}

func TestDaemonProbeNDJSONSocket(t *testing.T) {
	serve := func(t *testing.T, reply string, hang bool) string {
		sockPath := filepath.Join(t.TempDir(), "admin.sock")
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					buf := make([]byte, 64)
					n, _ := c.Read(buf)
					if string(buf[:n]) != "{\"action\":\"status\"}\n" {
						return
					}
					if hang {
						time.Sleep(2 * time.Second)
						return
					}
					_, _ = c.Write([]byte(reply))
				}()
			}
		}()
		return sockPath
	}
	run := func(sock string, d time.Duration) ProbeResult {
		p := &DaemonProbe{ProbeName: "api-bridge", SocketPath: sock, SocketNDJSON: true, ProbeTimeout: d, MaxResponseBytes: 256}
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		return p.Check(ctx)
	}
	if res := run(serve(t, "{\"ok\":true}\n", false), time.Second); res.Status != StatusHealthy {
		t.Fatalf("ok:true: %+v", res)
	}
	if res := run(serve(t, "{\"status\":\"healthy\"}\n", false), time.Second); res.Status != StatusHealthy {
		t.Fatalf("healthy: %+v", res)
	}
	if res := run(serve(t, "{\"ok\":false}\n", false), time.Second); res.ErrorCode != ErrCodeBadStatus {
		t.Fatalf("ok:false: %+v", res)
	}
	if res := run(serve(t, "garbage\n", false), time.Second); res.ErrorCode != ErrCodeMalformedResponse {
		t.Fatalf("garbage: %+v", res)
	}
	if res := run(serve(t, strings.Repeat("x", 1024), false), time.Second); res.ErrorCode != ErrCodeResponseTooLarge {
		t.Fatalf("too large: %+v", res)
	}
	if res := run(serve(t, "", true), 200*time.Millisecond); res.Status != StatusUnhealthy || res.ErrorCode != ErrCodeTimeout {
		t.Fatalf("hang: %+v", res)
	}
}

func TestReadBoundedFileRejectsNonRegular(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "reg")
	if err := os.WriteFile(reg, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, code, _ := readBoundedFile(reg, 16); code != ErrCodeNone || string(data) != "hi" {
		t.Fatalf("regular file: %q %q", data, code)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(reg, link); err != nil {
		t.Fatal(err)
	}
	if _, code, _ := readBoundedFile(link, 16); code != ErrCodeReadFailed {
		t.Fatalf("symlink code=%q", code)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { _, code, _ := readBoundedFile(fifo, 16); done <- code }()
	select {
	case code := <-done:
		if code != ErrCodeReadFailed {
			t.Fatalf("fifo code=%q", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fifo read blocked")
	}
}

func TestReadObservationRejectsUnsafeInput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "input")
	for _, body := range []string{`{} {}`, `{"unexpected":1}`, strings.Repeat(" ", 8192) + "{}"} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if ReadObservation(path, &struct{}{}) == nil {
			t.Fatal("accepted invalid input")
		}
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if ReadObservation(path+".link", &struct{}{}) == nil {
		t.Fatal("followed symlink")
	}
}

func TestLongCertificateCountdown(t *testing.T) {
	now := time.Unix(1730000000, 1)
	expiry := time.Unix(253402300799, 0)
	result := certificateResult(ProbeResult{}, now, time.Time{}, expiry, time.Hour, false)
	if result.SecondsToExpiry == nil || *result.SecondsToExpiry != expiry.Unix()-now.Unix()-1 {
		t.Fatalf("incorrect long certificate countdown: %+v", result)
	}
}
