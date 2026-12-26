package edge

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fakoli/anvil-bench/internal/config"
)

func sampleCloudflareManifest() *config.Manifest {
	return &config.Manifest{
		Schema:       config.SchemaVersion,
		PublicOrigin: "https://bench.example.test",
		Edge: config.EdgeConfig{
			Mode:                          config.EdgeModeCloudflare,
			CaddyListen:                   "127.0.0.1:19443",
			LocalTunnelEnabled:            true,
			TrustCFConnectingIPOnLoopback: true,
			Cloudflare: &config.CloudflareConfig{
				AccountID:           "0123456789abcdef0123456789abcdef",
				ZoneName:            "example.test",
				TunnelID:            "11111111-2222-3333-4444-555555555555",
				CAPoolPath:          "/etc/anvil-bench/edge/ca.crt",
				TokenCredentialName: "cloudflare-tunnel-token",
			},
		},
		Identity: config.IdentityConfig{
			Mode:                config.IdentityModeBundledConnect,
			ConnectManifestPath: "/etc/anvil-connect/manifest.json",
			AuthOrigin:          "https://auth.example.test",
		},
		Storage: config.StorageConfig{
			DataRoot:         "/var/lib/anvil-bench",
			VolumeSizeBytes:  config.MinVolumeSizeBytes,
			VolumeInodeLimit: config.MinVolumeInodeLimit,
			TmpSizeBytes:     config.MinTmpSizeBytes,
			MinHostFreeBytes: config.MinHostFreeBytes,
			MaxSandboxes:     16,
		},
		Egress: config.EgressConfig{
			Transport:             config.EgressTransportUnixSocket,
			BindAddr:              "unix:///run/anvil-bench/egress.sock",
			AllowedPorts:          []int{80, 443},
			AllowDirectRegistries: false,
		},
		Runtime: config.RuntimeConfig{
			Adapter:        config.RuntimeAdapterPiRoam,
			SandboxBackend: config.SandboxBackendOpenShell,
			PortMin:        20000,
			PortMax:        20100,
			CPUs:           2,
			MemoryBytes:    config.MinRuntimeMemoryBytes,
		},
		AIEngines: config.AIEnginesConfig{
			RouterURL:        "http://127.0.0.1:8080",
			DefaultModel:     "primary",
			AutoEnrollMemory: false,
		},
		Backup: config.BackupConfig{
			Enabled:       true,
			Method:        config.BackupMethodRestic,
			Schedule:      "0 3 * * *",
			RetentionDays: 14,
			TargetDir:     "/var/backups/anvil-bench",
		},
	}
}

func sampleDirectACMEManifest() *config.Manifest {
	m := sampleCloudflareManifest()
	m.Edge = config.EdgeConfig{
		Mode:                          config.EdgeModeDirectACME,
		CaddyListen:                   ":443",
		LocalTunnelEnabled:            true,
		TrustCFConnectingIPOnLoopback: false,
	}
	return m
}

func TestPlanCloudflareAddPreserveUnrelatedAndCatchAllLast(t *testing.T) {
	m := sampleCloudflareManifest()

	// Fixture state includes an unrelated host rule, a misplaced 404 catch-all
	// in the middle, and an unrelated DNS record.
	current := CloudflareState{
		Ingress: []CloudflareIngressRule{
			{
				Hostname: "docs.example.test",
				Service:  "https://127.0.0.1:24443",
				OriginRequest: &CloudflareOriginRequest{
					CAPool:           "/etc/other/ca.crt",
					NoTLSVerify:      false,
					OriginServerName: "docs.example.test",
				},
			},
			{
				Service: DefaultCloudflareCatchAllService,
			},
			{
				Hostname: "status.example.test",
				Service:  "http://127.0.0.1:8088",
			},
		},
		DNSRecords: []CloudflareDNSRecord{
			{
				Type:    "CNAME",
				Name:    "docs.example.test",
				Content: "other-tunnel.cfargotunnel.com",
				Proxied: true,
			},
		},
	}

	plan, err := PlanCloudflare(m, current, CloudflarePlanOptions{})
	if err != nil {
		t.Fatalf("PlanCloudflare returned unexpected error: %v", err)
	}

	if !plan.HasChanges() {
		t.Fatal("expected plan.HasChanges() == true")
	}
	if len(plan.AddedHosts) != 2 || plan.AddedHosts[0] != "auth.example.test" || plan.AddedHosts[1] != "bench.example.test" {
		t.Fatalf("unexpected AddedHosts: %v", plan.AddedHosts)
	}
	if len(plan.PreservedUnrelatedHosts) != 2 || plan.PreservedUnrelatedHosts[0] != "docs.example.test" || plan.PreservedUnrelatedHosts[1] != "status.example.test" {
		t.Fatalf("unexpected PreservedUnrelatedHosts: %v", plan.PreservedUnrelatedHosts)
	}

	// Verify catch-all is strictly last and appears exactly once.
	if len(plan.Ingress) != 5 {
		t.Fatalf("expected 5 ingress rules (2 unrelated + 2 managed + 1 catch-all), got %d", len(plan.Ingress))
	}
	for i, rule := range plan.Ingress {
		if i < len(plan.Ingress)-1 && isCatchAllRule(rule) {
			t.Fatalf("catch-all rule found at non-final index %d", i)
		}
	}
	last := plan.Ingress[len(plan.Ingress)-1]
	if !isCatchAll404Rule(last) {
		t.Fatalf("expected final rule to be http_status:404 catch-all, got %+v", last)
	}

	// Verify unrelated rules were preserved untouched.
	if plan.Ingress[0].Hostname != "docs.example.test" || plan.Ingress[0].Service != "https://127.0.0.1:24443" {
		t.Fatalf("unrelated rule 0 mutated: %+v", plan.Ingress[0])
	}
	if plan.Ingress[1].Hostname != "status.example.test" || plan.Ingress[1].Service != "http://127.0.0.1:8088" {
		t.Fatalf("unrelated rule 1 mutated: %+v", plan.Ingress[1])
	}

	// Verify managed rules enforce caPool, noTLSVerify: false, and originServerName.
	for _, rule := range plan.Ingress[2:4] {
		if rule.Service != "https://127.0.0.1:19443" {
			t.Fatalf("expected origin service https://127.0.0.1:19443, got %q", rule.Service)
		}
		if rule.OriginRequest == nil {
			t.Fatalf("expected non-nil OriginRequest for %q", rule.Hostname)
		}
		if rule.OriginRequest.CAPool != "/etc/anvil-bench/edge/ca.crt" {
			t.Fatalf("unexpected caPool: %q", rule.OriginRequest.CAPool)
		}
		if rule.OriginRequest.NoTLSVerify {
			t.Fatalf("expected noTLSVerify false for %q", rule.Hostname)
		}
		if rule.OriginRequest.OriginServerName != rule.Hostname {
			t.Fatalf("expected originServerName %q, got %q", rule.Hostname, rule.OriginRequest.OriginServerName)
		}
	}

	// Verify marshaled tunnel config JSON explicitly emits "noTLSVerify": false.
	raw, err := plan.MarshalTunnelConfigJSON()
	if err != nil {
		t.Fatalf("MarshalTunnelConfigJSON failed: %v", err)
	}
	if !strings.Contains(string(raw), `"noTLSVerify": false`) {
		t.Fatalf("expected explicit noTLSVerify: false in rendered JSON:\n%s", string(raw))
	}

	// Verify unrelated DNS record preserved and desired CNAMEs added.
	if len(plan.DNSUpserts) != 2 {
		t.Fatalf("expected 2 DNSUpserts, got %d", len(plan.DNSUpserts))
	}
	if len(plan.DNSRecords) != 3 {
		t.Fatalf("expected 3 total DNS records (1 unrelated + 2 managed), got %d", len(plan.DNSRecords))
	}
	if plan.DNSRecords[0].Name != "docs.example.test" {
		t.Fatalf("expected unrelated DNS record preserved, got %+v", plan.DNSRecords[0])
	}
}

func TestPlanCloudflareRetireOrphansBehavior(t *testing.T) {
	m := sampleCloudflareManifest()
	tunnelTarget := m.Edge.Cloudflare.TunnelID + CloudflareTunnelDomainSuffix

	current := CloudflareState{
		ManagedHosts: []string{"auth.example.test", "bench.example.test", "legacy.example.test"},
		Ingress: []CloudflareIngressRule{
			{
				Hostname: "unrelated.example.test",
				Service:  "https://127.0.0.1:25443",
			},
			{
				Hostname: "auth.example.test",
				Service:  "https://127.0.0.1:19443",
				OriginRequest: &CloudflareOriginRequest{
					CAPool:           "/etc/anvil-bench/edge/ca.crt",
					NoTLSVerify:      false,
					OriginServerName: "auth.example.test",
				},
			},
			{
				Hostname: "bench.example.test",
				Service:  "https://127.0.0.1:19443",
				OriginRequest: &CloudflareOriginRequest{
					CAPool:           "/etc/anvil-bench/edge/ca.crt",
					NoTLSVerify:      false,
					OriginServerName: "bench.example.test",
				},
			},
			{
				Hostname: "legacy.example.test",
				Service:  "https://127.0.0.1:19443",
				OriginRequest: &CloudflareOriginRequest{
					CAPool:           "/etc/anvil-bench/edge/ca.crt",
					NoTLSVerify:      false,
					OriginServerName: "legacy.example.test",
				},
			},
			{
				Service: DefaultCloudflareCatchAllService,
			},
		},
		DNSRecords: []CloudflareDNSRecord{
			{Type: "CNAME", Name: "unrelated.example.test", Content: "other.cfargotunnel.com", Proxied: true},
			{Type: "CNAME", Name: "auth.example.test", Content: tunnelTarget, Proxied: true},
			{Type: "CNAME", Name: "bench.example.test", Content: tunnelTarget, Proxied: true},
			{Type: "CNAME", Name: "legacy.example.test", Content: tunnelTarget, Proxied: true},
		},
	}

	// Default (RetireOrphans: false): orphan is kept and reported cleanly.
	keepPlan, err := PlanCloudflare(m, current, CloudflarePlanOptions{RetireOrphans: false})
	if err != nil {
		t.Fatalf("PlanCloudflare(RetireOrphans=false) failed: %v", err)
	}
	if len(keepPlan.RetiredHosts) != 0 || len(keepPlan.DNSDeletes) != 0 {
		t.Fatalf("expected no retirements when RetireOrphans=false, got hosts=%v dns=%v", keepPlan.RetiredHosts, keepPlan.DNSDeletes)
	}
	if len(keepPlan.RetainedOrphans) != 1 || keepPlan.RetainedOrphans[0] != "legacy.example.test" {
		t.Fatalf("expected legacy.example.test in RetainedOrphans, got %v", keepPlan.RetainedOrphans)
	}
	if len(keepPlan.DNSRetainedOrphans) != 1 || keepPlan.DNSRetainedOrphans[0].Name != "legacy.example.test" {
		t.Fatalf("expected legacy.example.test in DNSRetainedOrphans, got %+v", keepPlan.DNSRetainedOrphans)
	}
	if !hasIngressHost(keepPlan.Ingress, "legacy.example.test") {
		t.Fatal("expected legacy.example.test to remain in Ingress when RetireOrphans=false")
	}
	if !hasIngressHost(keepPlan.Ingress, "unrelated.example.test") {
		t.Fatal("expected unrelated.example.test to remain in Ingress")
	}
	if !isCatchAll404Rule(keepPlan.Ingress[len(keepPlan.Ingress)-1]) {
		t.Fatal("expected http_status:404 catch-all strictly last")
	}

	// Explicit --retire-orphans (RetireOrphans: true): orphan is retired, unrelated preserved.
	retirePlan, err := PlanCloudflare(m, current, CloudflarePlanOptions{RetireOrphans: true})
	if err != nil {
		t.Fatalf("PlanCloudflare(RetireOrphans=true) failed: %v", err)
	}
	if len(retirePlan.RetainedOrphans) != 0 || len(retirePlan.DNSRetainedOrphans) != 0 {
		t.Fatalf("expected zero retained orphans when RetireOrphans=true, got %v", retirePlan.RetainedOrphans)
	}
	if len(retirePlan.RetiredHosts) != 1 || retirePlan.RetiredHosts[0] != "legacy.example.test" {
		t.Fatalf("expected legacy.example.test in RetiredHosts, got %v", retirePlan.RetiredHosts)
	}
	if len(retirePlan.DNSDeletes) != 1 || retirePlan.DNSDeletes[0].Name != "legacy.example.test" {
		t.Fatalf("expected legacy.example.test in DNSDeletes, got %+v", retirePlan.DNSDeletes)
	}
	if hasIngressHost(retirePlan.Ingress, "legacy.example.test") {
		t.Fatal("expected legacy.example.test removed from Ingress when RetireOrphans=true")
	}
	if !hasIngressHost(retirePlan.Ingress, "unrelated.example.test") {
		t.Fatal("expected unrelated.example.test preserved when RetireOrphans=true")
	}
	if !isCatchAll404Rule(retirePlan.Ingress[len(retirePlan.Ingress)-1]) {
		t.Fatal("expected http_status:404 catch-all strictly last")
	}
}

func TestPlanCloudflareOutsideZoneFailsClosed(t *testing.T) {
	cases := []struct {
		name         string
		publicOrigin string
		extraHosts   []string
	}{
		{
			name:         "different TLD",
			publicOrigin: "https://bench.other.test",
		},
		{
			name:         "suffix spoof without dot boundary",
			publicOrigin: "https://bench.evil-example.test",
		},
		{
			name:         "extra host outside zone",
			publicOrigin: "https://bench.example.test",
			extraHosts:   []string{"portal.outside.test"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := sampleCloudflareManifest()
			m.PublicOrigin = tc.publicOrigin

			_, err := PlanCloudflare(m, CloudflareState{}, CloudflarePlanOptions{
				ExtraHosts: tc.extraHosts,
			})
			if !errors.Is(err, ErrHostOutsideZone) {
				t.Fatalf("expected ErrHostOutsideZone, got %v", err)
			}
		})
	}
}

func TestPlanCloudflareNoTLSVerifyFailsClosed(t *testing.T) {
	m := sampleCloudflareManifest()
	if _, err := PlanCloudflare(m, CloudflareState{}, CloudflarePlanOptions{NoTLSVerify: true}); !errors.Is(err, ErrNoTLSVerifyForbidden) {
		t.Fatalf("expected ErrNoTLSVerifyForbidden from PlanCloudflare, got %v", err)
	}

	badReq := &CloudflareOriginRequest{
		CAPool:           "/etc/anvil-bench/edge/ca.crt",
		NoTLSVerify:      true,
		OriginServerName: "bench.example.test",
	}
	if err := ValidateCloudflareOriginRequest(badReq); !errors.Is(err, ErrNoTLSVerifyForbidden) {
		t.Fatalf("expected ErrNoTLSVerifyForbidden from ValidateCloudflareOriginRequest, got %v", err)
	}
}

func TestRenderCloudflaredSystemdUnitLoadCredential(t *testing.T) {
	m := sampleCloudflareManifest()
	cfg, err := CloudflaredSystemdConfigFromManifest(m, "/etc/anvil-bench/edge/cloudflare-tunnel-token")
	if err != nil {
		t.Fatalf("CloudflaredSystemdConfigFromManifest failed: %v", err)
	}
	cfg.MetricsListen = "127.0.0.1:20241"

	unit, err := RenderCloudflaredSystemdUnit(cfg)
	if err != nil {
		t.Fatalf("RenderCloudflaredSystemdUnit failed: %v", err)
	}

	if !strings.Contains(unit, "LoadCredential=cloudflare-tunnel-token:/etc/anvil-bench/edge/cloudflare-tunnel-token\n") {
		t.Fatalf("missing LoadCredential directive:\n%s", unit)
	}
	if !strings.Contains(unit, "ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate --metrics 127.0.0.1:20241 run --token-file %d/cloudflare-tunnel-token\n") {
		t.Fatalf("unexpected ExecStart line:\n%s", unit)
	}
	if strings.Contains(unit, " --token ") || strings.Contains(unit, "--token=") {
		t.Fatalf("unit must never pass --token CLI flag:\n%s", unit)
	}
	if strings.Contains(unit, "Environment=") || strings.Contains(unit, "EnvironmentFile=") || strings.Contains(unit, "TUNNEL_TOKEN") {
		t.Fatalf("unit must never pass tokens via environment variables:\n%s", unit)
	}
}

func TestRejectRawTokenShapedCredentialNames(t *testing.T) {
	rawTokens := []string{
		"eyJhIjoiMDEyMzQ1Njc4OWFiY2RlZiIsInQiOiIxMTExMTExMSJ9",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0dW5uZWwifQ.c2lnbmF0dXJl",
		"0123456789abcdef0123456789abcdef0123456789abcdef",
		"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5=",
		"token with spaces",
	}

	for _, tok := range rawTokens {
		if err := ValidateTokenCredentialName(tok); !errors.Is(err, ErrRawTokenRejected) {
			t.Fatalf("expected ErrRawTokenRejected for %q, got %v", tok, err)
		}
		_, err := RenderCloudflaredSystemdUnit(CloudflaredSystemdConfig{
			TokenCredentialName: tok,
			CredentialFilePath:  "/etc/anvil-bench/edge/cloudflare-tunnel-token",
		})
		if !errors.Is(err, ErrRawTokenRejected) {
			t.Fatalf("expected RenderCloudflaredSystemdUnit to reject raw token %q, got %v", tok, err)
		}
	}
}

func TestValidateCloudflaredUnitSecurityRejectsInsecureUnits(t *testing.T) {
	insecureUnits := []struct {
		name string
		unit string
	}{
		{
			name: "cli token flag",
			unit: "[Service]\nLoadCredential=cf:/etc/anvil-bench/edge/cf\nExecStart=/usr/bin/cloudflared tunnel run --token mytoken\n",
		},
		{
			name: "env tunnel token",
			unit: "[Service]\nEnvironment=TUNNEL_TOKEN=secret\nLoadCredential=cf:/etc/anvil-bench/edge/cf\nExecStart=/usr/bin/cloudflared tunnel run --token-file %d/cf\n",
		},
		{
			name: "missing LoadCredential",
			unit: "[Service]\nExecStart=/usr/bin/cloudflared tunnel run --token-file %d/cf\n",
		},
	}

	for _, tc := range insecureUnits {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateCloudflaredUnitSecurity(tc.unit); err == nil {
				t.Fatalf("expected ValidateCloudflaredUnitSecurity to reject %s", tc.name)
			}
		})
	}
}

func TestColocatedConnectLocalTunnelDefaultAndDirectACMEInvariant(t *testing.T) {
	// Default local_tunnel is true even if manifest field was false.
	cfManifest := sampleCloudflareManifest()
	cfManifest.Edge.LocalTunnelEnabled = false

	cfCfg, err := BuildColocatedConnectConfig(cfManifest, LocalTunnelOptions{
		OriginProxyListen: "127.0.0.1:18471",
	})
	if err != nil {
		t.Fatalf("BuildColocatedConnectConfig(cloudflare) failed: %v", err)
	}
	if !cfCfg.LocalTunnel {
		t.Fatal("expected local_tunnel to default to true")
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

	var decoded map[string]interface{}
	if err := json.Unmarshal(raw1, &decoded); err != nil {
		t.Fatalf("unmarshal rendered colocated connect JSON: %v", err)
	}
	if decoded["local_tunnel"] != true {
		t.Fatalf("expected local_tunnel: true in JSON, got %v", decoded["local_tunnel"])
	}

	// direct-acme defaults local_tunnel to true and forces trust_cf_connecting_ip_on_loopback: false.
	acmeManifest := sampleDirectACMEManifest()
	acmeCfg, err := BuildColocatedConnectConfig(acmeManifest, LocalTunnelOptions{})
	if err != nil {
		t.Fatalf("BuildColocatedConnectConfig(direct-acme) failed: %v", err)
	}
	if !acmeCfg.LocalTunnel {
		t.Fatal("expected local_tunnel: true in direct-acme mode")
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

	// direct-acme with trust_cf_connecting_ip_on_loopback: true MUST fail closed.
	badACME := sampleDirectACMEManifest()
	badACME.Edge.TrustCFConnectingIPOnLoopback = true
	if _, err := BuildColocatedConnectConfig(badACME, LocalTunnelOptions{}); !errors.Is(err, ErrDirectACMETrustCFConnectingIP) {
		t.Fatalf("expected ErrDirectACMETrustCFConnectingIP for direct-acme with trust_cf_connecting_ip_on_loopback=true, got %v", err)
	}

	acmeCfg.TrustCFConnectingIPOnLoopback = true
	if err := ValidateColocatedConnectConfig(acmeCfg); !errors.Is(err, ErrDirectACMETrustCFConnectingIP) {
		t.Fatalf("expected ErrDirectACMETrustCFConnectingIP, got %v", err)
	}

	// Explicit opt-out via LocalTunnel: BoolPtr(false) is respected.
	optOutCfg, err := BuildColocatedConnectConfig(cfManifest, LocalTunnelOptions{
		LocalTunnel: BoolPtr(false),
	})
	if err != nil {
		t.Fatalf("BuildColocatedConnectConfig(opt-out) failed: %v", err)
	}
	if optOutCfg.LocalTunnel {
		t.Fatal("expected explicit LocalTunnel=false override to be respected")
	}
}

func hasIngressHost(rules []CloudflareIngressRule, host string) bool {
	for _, r := range rules {
		if strings.EqualFold(r.Hostname, host) {
			return true
		}
	}
	return false
}

// Regression test for F1: historical current.ManagedHosts must be strictly inside zone_name.
func TestPlanCloudflareManagedHostsOutsideZoneFailsClosed(t *testing.T) {
	m := sampleCloudflareManifest()
	current := CloudflareState{
		ManagedHosts: []string{"legacy.other.test"},
		Ingress: []CloudflareIngressRule{
			{Hostname: "legacy.other.test", Service: "https://127.0.0.1:19443"},
			{Service: DefaultCloudflareCatchAllService},
		},
	}

	_, err := PlanCloudflare(m, current, CloudflarePlanOptions{RetireOrphans: true})
	if !errors.Is(err, ErrHostOutsideZone) {
		t.Fatalf("expected ErrHostOutsideZone for out-of-zone ManagedHosts, got %v", err)
	}
}

// Regression test for F2 (r1 & r2): orphan retirement preserves path-scoped rules
// AND keeps the host's CNAME record when a path-scoped ingress rule survives.
func TestPlanCloudflareRetireOrphansPreservesPathScopedRules(t *testing.T) {
	m := sampleCloudflareManifest()
	tunnelTarget := m.Edge.Cloudflare.TunnelID + CloudflareTunnelDomainSuffix
	current := CloudflareState{
		ManagedHosts: []string{"legacy.example.test"},
		Ingress: []CloudflareIngressRule{
			{
				Hostname: "legacy.example.test",
				Path:     "/webhooks/*",
				Service:  "http://127.0.0.1:9099",
			},
			{
				Hostname: "legacy.example.test",
				Service:  "https://127.0.0.1:19443",
				OriginRequest: &CloudflareOriginRequest{
					CAPool:           "/etc/anvil-bench/edge/ca.crt",
					NoTLSVerify:      false,
					OriginServerName: "legacy.example.test",
				},
			},
			{Service: DefaultCloudflareCatchAllService},
		},
		DNSRecords: []CloudflareDNSRecord{
			{Type: "CNAME", Name: "legacy.example.test", Content: tunnelTarget, Proxied: true},
		},
	}

	plan, err := PlanCloudflare(m, current, CloudflarePlanOptions{RetireOrphans: true})
	if err != nil {
		t.Fatalf("PlanCloudflare failed: %v", err)
	}

	var foundPathScoped, foundHostWide bool
	for _, r := range plan.Ingress {
		if strings.EqualFold(r.Hostname, "legacy.example.test") {
			if r.Path == "/webhooks/*" && r.Service == "http://127.0.0.1:9099" {
				foundPathScoped = true
			}
			if r.Path == "" {
				foundHostWide = true
			}
		}
	}
	if !foundPathScoped {
		t.Fatal("expected path-scoped rule on legacy.example.test to be preserved when RetireOrphans=true")
	}
	if foundHostWide {
		t.Fatal("expected host-wide managed orphan rule on legacy.example.test to be retired")
	}
	if len(plan.DNSDeletes) != 0 {
		t.Fatalf("expected CNAME for legacy.example.test NOT to be deleted while path-scoped rule survives, got %+v", plan.DNSDeletes)
	}
	var foundLegacyDNS bool
	for _, rec := range plan.DNSRecords {
		if strings.EqualFold(rec.Name, "legacy.example.test") {
			foundLegacyDNS = true
		}
	}
	if !foundLegacyDNS {
		t.Fatal("expected CNAME for legacy.example.test to remain in DNSRecords while path-scoped rule survives")
	}
}

// Regression test for F3: retained managed orphan rules must pass ValidateCloudflareOriginRequest.
func TestPlanCloudflareRetainedOrphanNoTLSVerifyFailsClosed(t *testing.T) {
	m := sampleCloudflareManifest()
	current := CloudflareState{
		ManagedHosts: []string{"legacy.example.test"},
		Ingress: []CloudflareIngressRule{
			{
				Hostname: "legacy.example.test",
				Service:  "https://127.0.0.1:19443",
				OriginRequest: &CloudflareOriginRequest{
					CAPool:           "/etc/anvil-bench/edge/ca.crt",
					NoTLSVerify:      true,
					OriginServerName: "legacy.example.test",
				},
			},
			{Service: DefaultCloudflareCatchAllService},
		},
	}

	_, err := PlanCloudflare(m, current, CloudflarePlanOptions{RetireOrphans: false})
	if !errors.Is(err, ErrNoTLSVerifyForbidden) {
		t.Fatalf("expected ErrNoTLSVerifyForbidden for retained orphan with noTLSVerify=true, got %v", err)
	}
}

// Regression test for F4: HasChanges detects catch-all-only repairs and duplicate host-wide collapses.
func TestPlanCloudflareHasChangesDetectsCatchAllRepairAndDuplicateCollapse(t *testing.T) {
	m := sampleCloudflareManifest()
	tunnelTarget := m.Edge.Cloudflare.TunnelID + CloudflareTunnelDomainSuffix

	authRule := CloudflareIngressRule{
		Hostname: "auth.example.test",
		Service:  "https://127.0.0.1:19443",
		OriginRequest: &CloudflareOriginRequest{
			CAPool:           "/etc/anvil-bench/edge/ca.crt",
			NoTLSVerify:      false,
			OriginServerName: "auth.example.test",
		},
	}
	benchRule := CloudflareIngressRule{
		Hostname: "bench.example.test",
		Service:  "https://127.0.0.1:19443",
		OriginRequest: &CloudflareOriginRequest{
			CAPool:           "/etc/anvil-bench/edge/ca.crt",
			NoTLSVerify:      false,
			OriginServerName: "bench.example.test",
		},
	}
	dns := []CloudflareDNSRecord{
		{Type: "CNAME", Name: "auth.example.test", Content: tunnelTarget, Proxied: true},
		{Type: "CNAME", Name: "bench.example.test", Content: tunnelTarget, Proxied: true},
	}

	// Clean idempotent state -> HasChanges() == false.
	cleanPlan, err := PlanCloudflare(m, CloudflareState{
		Ingress:    []CloudflareIngressRule{authRule, benchRule, {Service: DefaultCloudflareCatchAllService}},
		DNSRecords: dns,
	}, CloudflarePlanOptions{})
	if err != nil {
		t.Fatalf("clean PlanCloudflare failed: %v", err)
	}
	if cleanPlan.HasChanges() {
		t.Fatalf("expected clean idempotent plan HasChanges() == false, got true")
	}

	// Missing catch-all -> HasChanges() == true.
	missingCatchAllPlan, err := PlanCloudflare(m, CloudflareState{
		Ingress:    []CloudflareIngressRule{authRule, benchRule},
		DNSRecords: dns,
	}, CloudflarePlanOptions{})
	if err != nil {
		t.Fatalf("missing catch-all PlanCloudflare failed: %v", err)
	}
	if !missingCatchAllPlan.HasChanges() || !missingCatchAllPlan.IngressChanged {
		t.Fatal("expected HasChanges() == true when repairing missing catch-all")
	}

	// Duplicate host-wide rule -> collapsed and HasChanges() == true.
	dupPlan, err := PlanCloudflare(m, CloudflareState{
		Ingress:    []CloudflareIngressRule{authRule, benchRule, benchRule, {Service: DefaultCloudflareCatchAllService}},
		DNSRecords: dns,
	}, CloudflarePlanOptions{})
	if err != nil {
		t.Fatalf("duplicate rule PlanCloudflare failed: %v", err)
	}
	if !dupPlan.HasChanges() || !dupPlan.IngressChanged {
		t.Fatal("expected HasChanges() == true when collapsing duplicate host-wide rule")
	}
	if len(dupPlan.Ingress) != 3 {
		t.Fatalf("expected 3 ingress rules after collapsing duplicate, got %d", len(dupPlan.Ingress))
	}
}

// Regression test for F5: exact-host managed rules always precede wildcard/fallback rules.
func TestPlanCloudflareExactManagedRulesPrecedeWildcards(t *testing.T) {
	m := sampleCloudflareManifest()
	current := CloudflareState{
		Ingress: []CloudflareIngressRule{
			{
				Hostname: "*.example.test",
				Service:  "https://127.0.0.1:24443",
			},
			{
				Hostname: "bench.example.test",
				Service:  "https://127.0.0.1:19443",
				OriginRequest: &CloudflareOriginRequest{
					CAPool:           "/etc/anvil-bench/edge/ca.crt",
					NoTLSVerify:      false,
					OriginServerName: "bench.example.test",
				},
			},
			{Service: DefaultCloudflareCatchAllService},
		},
	}

	plan, err := PlanCloudflare(m, current, CloudflarePlanOptions{})
	if err != nil {
		t.Fatalf("PlanCloudflare failed: %v", err)
	}
	if len(plan.Ingress) != 4 {
		t.Fatalf("expected 4 ingress rules (auth, bench, *.example.test, 404), got %d", len(plan.Ingress))
	}
	if plan.Ingress[0].Hostname != "auth.example.test" || plan.Ingress[1].Hostname != "bench.example.test" {
		t.Fatalf("expected exact-host managed rules before wildcard, got %+v", plan.Ingress)
	}
	if plan.Ingress[2].Hostname != "*.example.test" {
		t.Fatalf("expected wildcard rule after exact-host managed rules, got %+v", plan.Ingress[2])
	}
	if !isCatchAll404Rule(plan.Ingress[3]) {
		t.Fatalf("expected http_status:404 strictly last, got %+v", plan.Ingress[3])
	}
}

// Regression test for F6: ValidateCloudflaredUnitSecurity requires matching non-empty credential names.
func TestValidateCloudflaredUnitSecurityRejectsMismatchedOrEmptyCreds(t *testing.T) {
	cases := []struct {
		name    string
		unit    string
		wantErr bool
	}{
		{
			name:    "empty %d/ credential name",
			unit:    "[Service]\nLoadCredential=cf:/etc/anvil-bench/edge/cf\nExecStart=/usr/bin/cloudflared tunnel run --token-file %d/\n",
			wantErr: true,
		},
		{
			name:    "mismatched credential name",
			unit:    "[Service]\nLoadCredential=cf-a:/etc/anvil-bench/edge/cf-a\nExecStart=/usr/bin/cloudflared tunnel run --token-file %d/cf-b\n",
			wantErr: true,
		},
		{
			name:    "mismatched --token-file= syntax",
			unit:    "[Service]\nLoadCredential=cf-a:/etc/anvil-bench/edge/cf-a\nExecStart=/usr/bin/cloudflared tunnel run --token-file=%d/cf-b\n",
			wantErr: true,
		},
		{
			name:    "matching --token-file= syntax",
			unit:    "[Service]\nLoadCredential=cf-a:/etc/anvil-bench/edge/cf-a\nExecStart=/usr/bin/cloudflared tunnel run --token-file=%d/cf-a\n",
			wantErr: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCloudflaredUnitSecurity(tc.unit)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil error for %s, got %v", tc.name, err)
			}
		})
	}
}

// Regression test for r2 F1: preserved path-scoped rules on a desired host stay
// strictly before its host-wide desired rule even when preceded by a wildcard.
func TestPlanCloudflarePathScopedRuleStaysBeforeHostWideRuleWithWildcard(t *testing.T) {
	m := sampleCloudflareManifest()
	current := CloudflareState{
		Ingress: []CloudflareIngressRule{
			{
				Hostname: "*.other.example.test",
				Service:  "https://127.0.0.1:24443",
			},
			{
				Hostname: "bench.example.test",
				Path:     "/status/*",
				Service:  "http://127.0.0.1:9099",
			},
			{
				Hostname: "bench.example.test",
				Service:  "https://127.0.0.1:19443",
				OriginRequest: &CloudflareOriginRequest{
					CAPool:           "/etc/anvil-bench/edge/ca.crt",
					NoTLSVerify:      false,
					OriginServerName: "bench.example.test",
				},
			},
			{Service: DefaultCloudflareCatchAllService},
		},
	}

	plan, err := PlanCloudflare(m, current, CloudflarePlanOptions{})
	if err != nil {
		t.Fatalf("PlanCloudflare failed: %v", err)
	}

	pathIdx, hostIdx, wildcardIdx := -1, -1, -1
	for i, r := range plan.Ingress {
		switch {
		case r.Hostname == "bench.example.test" && r.Path == "/status/*":
			pathIdx = i
		case r.Hostname == "bench.example.test" && r.Path == "":
			hostIdx = i
		case r.Hostname == "*.other.example.test":
			wildcardIdx = i
		}
	}
	if pathIdx < 0 || hostIdx < 0 || wildcardIdx < 0 {
		t.Fatalf("expected path, host-wide, and wildcard rules in ingress, got %+v", plan.Ingress)
	}
	if !(pathIdx < hostIdx && hostIdx < wildcardIdx) {
		t.Fatalf("expected path-scoped (%d) < host-wide (%d) < wildcard (%d), got %+v", pathIdx, hostIdx, wildcardIdx, plan.Ingress)
	}
}

// Regression test for r2 F3: retained managed orphan rules must use HTTPS loopback services.
func TestPlanCloudflareRetainedOrphanInsecureServiceFailsClosed(t *testing.T) {
	cases := []struct {
		name    string
		service string
	}{
		{name: "cleartext http loopback", service: "http://127.0.0.1:19443"},
		{name: "non-loopback https", service: "https://10.0.0.5:19443"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := sampleCloudflareManifest()
			current := CloudflareState{
				ManagedHosts: []string{"legacy.example.test"},
				Ingress: []CloudflareIngressRule{
					{
						Hostname: "legacy.example.test",
						Service:  tc.service,
						OriginRequest: &CloudflareOriginRequest{
							CAPool:           "/etc/anvil-bench/edge/ca.crt",
							NoTLSVerify:      false,
							OriginServerName: "legacy.example.test",
						},
					},
					{Service: DefaultCloudflareCatchAllService},
				},
			}

			if _, err := PlanCloudflare(m, current, CloudflarePlanOptions{RetireOrphans: false}); err == nil {
				t.Fatalf("expected error for retained orphan with service %q, got nil", tc.service)
			}
		})
	}
}

// Regression test for r2 F4: metadata-only stale ManagedHosts entry without ingress/DNS mutation
// must not report false-positive HasChanges() == true.
func TestPlanCloudflareMetadataOnlyOrphanHasNoChanges(t *testing.T) {
	m := sampleCloudflareManifest()
	tunnelTarget := m.Edge.Cloudflare.TunnelID + CloudflareTunnelDomainSuffix

	current := CloudflareState{
		ManagedHosts: []string{"auth.example.test", "bench.example.test", "ghost.example.test"},
		Ingress: []CloudflareIngressRule{
			{
				Hostname: "auth.example.test",
				Service:  "https://127.0.0.1:19443",
				OriginRequest: &CloudflareOriginRequest{
					CAPool:           "/etc/anvil-bench/edge/ca.crt",
					NoTLSVerify:      false,
					OriginServerName: "auth.example.test",
				},
			},
			{
				Hostname: "bench.example.test",
				Service:  "https://127.0.0.1:19443",
				OriginRequest: &CloudflareOriginRequest{
					CAPool:           "/etc/anvil-bench/edge/ca.crt",
					NoTLSVerify:      false,
					OriginServerName: "bench.example.test",
				},
			},
			{Service: DefaultCloudflareCatchAllService},
		},
		DNSRecords: []CloudflareDNSRecord{
			{Type: "CNAME", Name: "auth.example.test", Content: tunnelTarget, Proxied: true},
			{Type: "CNAME", Name: "bench.example.test", Content: tunnelTarget, Proxied: true},
		},
	}

	plan, err := PlanCloudflare(m, current, CloudflarePlanOptions{RetireOrphans: true})
	if err != nil {
		t.Fatalf("PlanCloudflare failed: %v", err)
	}
	if plan.HasChanges() {
		t.Fatalf("expected HasChanges() == false for metadata-only stale ManagedHosts entry (ingressChanged=%v dnsUpserts=%d dnsDeletes=%d)", plan.IngressChanged, len(plan.DNSUpserts), len(plan.DNSDeletes))
	}
}
