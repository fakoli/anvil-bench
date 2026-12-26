package edge

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestColocatedConnectLocalTunnelHonorsManifest(t *testing.T) {
	cases := []struct {
		name     string
		manifest bool
		override *bool
		want     bool
	}{
		{name: "manifest true, no override", manifest: true, want: true},
		{name: "manifest false, no override", manifest: false, want: false},
		{name: "manifest false, explicit true override", manifest: false, override: BoolPtr(true), want: true},
		{name: "manifest true, explicit false override", manifest: true, override: BoolPtr(false), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := sampleCloudflareManifest()
			m.Edge.LocalTunnelEnabled = tc.manifest
			cfg, err := BuildColocatedConnectConfig(m, LocalTunnelOptions{
				OriginProxyListen: DefaultOriginProxyListen,
				LocalTunnel:       tc.override,
			})
			if err != nil {
				t.Fatalf("BuildColocatedConnectConfig failed: %v", err)
			}
			if cfg.LocalTunnel != tc.want {
				t.Fatalf("expected local_tunnel=%v, got %v", tc.want, cfg.LocalTunnel)
			}
			raw, err := RenderColocatedConnectJSON(cfg)
			if err != nil {
				t.Fatalf("RenderColocatedConnectJSON failed: %v", err)
			}
			var decoded map[string]interface{}
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("unmarshal rendered colocated connect JSON: %v", err)
			}
			if decoded["local_tunnel"] != tc.want {
				t.Fatalf("expected local_tunnel: %v in JSON, got %v", tc.want, decoded["local_tunnel"])
			}
		})
	}
}

func TestColocatedConnectDeterministicAndDirectACMEInvariant(t *testing.T) {
	cfManifest := sampleCloudflareManifest()
	cfCfg, err := BuildColocatedConnectConfig(cfManifest, LocalTunnelOptions{
		OriginProxyListen: "127.0.0.1:18471",
	})
	if err != nil {
		t.Fatalf("BuildColocatedConnectConfig(cloudflare) failed: %v", err)
	}
	if !cfCfg.TrustCFConnectingIPOnLoopback {
		t.Fatal("expected trust_cf_connecting_ip_on_loopback to match cloudflare manifest (true)")
	}
	raw1, err := RenderColocatedConnectJSON(cfCfg)
	if err != nil {
		t.Fatalf("RenderColocatedConnectJSON failed: %v", err)
	}
	raw2, err := RenderColocatedConnectJSON(cfCfg)
	if err != nil {
		t.Fatalf("second RenderColocatedConnectJSON failed: %v", err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatal("expected deterministic JSON output")
	}

	// direct-acme follows the manifest local_tunnel_enabled value and forces
	// trust_cf_connecting_ip_on_loopback: false.
	acmeManifest := sampleDirectACMEManifest()
	acmeCfg, err := BuildColocatedConnectConfig(acmeManifest, LocalTunnelOptions{})
	if err != nil {
		t.Fatalf("BuildColocatedConnectConfig(direct-acme) failed: %v", err)
	}
	if !acmeCfg.LocalTunnel {
		t.Fatal("expected local_tunnel: true from direct-acme manifest")
	}
	if acmeCfg.TrustCFConnectingIPOnLoopback {
		t.Fatal("expected trust_cf_connecting_ip_on_loopback: false in direct-acme mode")
	}
	acmeRaw, err := RenderColocatedConnectJSON(acmeCfg)
	if err != nil {
		t.Fatalf("RenderColocatedConnectJSON(direct-acme) failed: %v", err)
	}
	if !strings.Contains(string(acmeRaw), `"trust_cf_connecting_ip_on_loopback": false`) {
		t.Fatalf("expected explicit trust_cf_connecting_ip_on_loopback: false in direct-acme JSON:\n%s", string(acmeRaw))
	}

	badACME := sampleDirectACMEManifest()
	badACME.Edge.TrustCFConnectingIPOnLoopback = true
	if _, err := BuildColocatedConnectConfig(badACME, LocalTunnelOptions{}); !errors.Is(err, ErrDirectACMETrustCFConnectingIP) {
		t.Fatalf("expected ErrDirectACMETrustCFConnectingIP, got %v", err)
	}
	acmeCfg.TrustCFConnectingIPOnLoopback = true
	if err := ValidateColocatedConnectConfig(acmeCfg); !errors.Is(err, ErrDirectACMETrustCFConnectingIP) {
		t.Fatalf("expected ErrDirectACMETrustCFConnectingIP, got %v", err)
	}
}

func TestColocatedConnectRejectsNonLoopbackOriginProxyListen(t *testing.T) {
	m := sampleCloudflareManifest()
	for _, listen := range []string{"0.0.0.0:18471", "localhost:18471", "100.64.0.10:18471"} {
		if _, err := BuildColocatedConnectConfig(m, LocalTunnelOptions{OriginProxyListen: listen}); err == nil {
			t.Fatalf("expected origin_proxy_listen %q to fail closed", listen)
		}
	}
}
