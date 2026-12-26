package edge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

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

func TestPlanCloudflareDNSRecordConflictsFailClosed(t *testing.T) {
	m := sampleCloudflareManifest()
	tunnelTarget := m.Edge.Cloudflare.TunnelID + CloudflareTunnelDomainSuffix

	conflicts := []struct {
		name string
		rec  CloudflareDNSRecord
		mgd  []string
	}{
		{name: "A", rec: CloudflareDNSRecord{Type: "A", Name: "bench.example.test", Content: "192.0.2.10"}},
		{name: "AAAA", rec: CloudflareDNSRecord{Type: "AAAA", Name: "auth.example.test", Content: "2001:db8::10"}},
		{name: "TXT", rec: CloudflareDNSRecord{Type: "TXT", Name: "bench.example.test", Content: "v=spf1 -all"}},
		{name: "MX", rec: CloudflareDNSRecord{Type: "MX", Name: "bench.example.test", Content: "mail.example.test"}},
		{name: "NS", rec: CloudflareDNSRecord{Type: "NS", Name: "bench.example.test", Content: "ns1.example.test"}},
		{name: "A even when host is managed", rec: CloudflareDNSRecord{Type: "A", Name: "bench.example.test", Content: "192.0.2.10"}, mgd: []string{"bench.example.test"}},
		{name: "unmanaged foreign CNAME", rec: CloudflareDNSRecord{Type: "CNAME", Name: "bench.example.test", Content: "other.example.test", Proxied: true}},
	}
	for _, tc := range conflicts {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PlanCloudflare(m, CloudflareState{DNSRecords: []CloudflareDNSRecord{tc.rec}, ManagedHosts: tc.mgd}, CloudflarePlanOptions{})
			if !errors.Is(err, ErrDNSRecordConflict) {
				t.Fatalf("expected ErrDNSRecordConflict, got %v", err)
			}
		})
	}

	allowed := []struct {
		name string
		rec  CloudflareDNSRecord
		mgd  []string
	}{
		{name: "managed comment CNAME", rec: CloudflareDNSRecord{Type: "CNAME", Name: "bench.example.test", Content: "stale.cfargotunnel.com", Proxied: true, Comment: CloudflareManagedComment}},
		{name: "managed host CNAME", rec: CloudflareDNSRecord{Type: "CNAME", Name: "bench.example.test", Content: "stale.cfargotunnel.com", Proxied: true}, mgd: []string{"bench.example.test"}},
		{name: "CNAME already on tunnel target", rec: CloudflareDNSRecord{Type: "CNAME", Name: "bench.example.test", Content: tunnelTarget, Proxied: true}},
		{name: "unrelated A record", rec: CloudflareDNSRecord{Type: "A", Name: "docs.example.test", Content: "192.0.2.20"}},
		{name: "apex MX unrelated", rec: CloudflareDNSRecord{Type: "MX", Name: "example.test", Content: "mail.example.test"}},
	}
	for _, tc := range allowed {
		t.Run("allowed "+tc.name, func(t *testing.T) {
			plan, err := PlanCloudflare(m, CloudflareState{DNSRecords: []CloudflareDNSRecord{tc.rec}, ManagedHosts: tc.mgd}, CloudflarePlanOptions{})
			if err != nil {
				t.Fatalf("expected plan to succeed, got %v", err)
			}
			for _, up := range plan.DNSUpserts {
				if up.Content != tunnelTarget || up.Comment != CloudflareManagedComment {
					t.Fatalf("unexpected upsert %+v", up)
				}
			}
		})
	}
}

func TestPlanCloudflareApexRequiresAllowApex(t *testing.T) {
	m := sampleCloudflareManifest()
	_, err := PlanCloudflare(m, CloudflareState{}, CloudflarePlanOptions{ExtraHosts: []string{"example.test"}})
	if !errors.Is(err, ErrApexHostNotAllowed) {
		t.Fatalf("expected ErrApexHostNotAllowed, got %v", err)
	}
	plan, err := PlanCloudflare(m, CloudflareState{}, CloudflarePlanOptions{ExtraHosts: []string{"example.test"}, AllowApex: true})
	if err != nil {
		t.Fatalf("expected AllowApex plan to succeed, got %v", err)
	}
	if !hasIngressHost(plan.Ingress, "example.test") {
		t.Fatal("expected apex ingress rule when AllowApex is set")
	}
}

func TestRenderCloudflaredSystemdUnitEncryptedCredential(t *testing.T) {
	m := sampleCloudflareManifest()
	cfg, err := CloudflaredSystemdConfigFromManifest(m, "/etc/credstore.encrypted/cloudflare-tunnel-token")
	if err != nil {
		t.Fatalf("CloudflaredSystemdConfigFromManifest failed: %v", err)
	}
	if !cfg.Encrypted {
		t.Fatal("expected /etc/credstore.encrypted path to select Encrypted")
	}
	unit, err := RenderCloudflaredSystemdUnit(cfg)
	if err != nil {
		t.Fatalf("RenderCloudflaredSystemdUnit(encrypted) failed: %v", err)
	}
	if !strings.Contains(unit, "\nLoadCredentialEncrypted=cloudflare-tunnel-token:/etc/credstore.encrypted/cloudflare-tunnel-token\n") {
		t.Fatalf("missing LoadCredentialEncrypted directive:\n%s", unit)
	}
	if strings.Contains(unit, "\nLoadCredential=") {
		t.Fatalf("encrypted unit must not use plaintext LoadCredential=:\n%s", unit)
	}
	if !strings.Contains(unit, "--token-file %d/cloudflare-tunnel-token\n") {
		t.Fatalf("expected --token-file %%d/<name>:\n%s", unit)
	}

	plain, err := CloudflaredSystemdConfigFromManifest(m, "/etc/anvil-bench/edge/cloudflare-tunnel-token")
	if err != nil {
		t.Fatalf("CloudflaredSystemdConfigFromManifest(plain) failed: %v", err)
	}
	if plain.Encrypted {
		t.Fatal("expected /etc/anvil-bench/edge path to select plaintext LoadCredential")
	}

	mismatches := []CloudflaredSystemdConfig{
		{TokenCredentialName: "cloudflare-tunnel-token", CredentialFilePath: "/etc/anvil-bench/edge/cloudflare-tunnel-token", Encrypted: true},
		{TokenCredentialName: "cloudflare-tunnel-token", CredentialFilePath: "/etc/credstore.encrypted/cloudflare-tunnel-token", Encrypted: false},
		{TokenCredentialName: "cloudflare-tunnel-token", CredentialFilePath: "/var/lib/anvil-bench/cloudflare-tunnel-token"},
	}
	for _, mc := range mismatches {
		if _, err := RenderCloudflaredSystemdUnit(mc); !errors.Is(err, ErrCredentialPathMismatch) {
			t.Fatalf("expected ErrCredentialPathMismatch for %+v, got %v", mc, err)
		}
	}

	if err := ValidateCloudflaredUnitSecurity("[Service]\nLoadCredentialEncrypted=cf:/etc/credstore.encrypted/cf\nExecStart=/usr/bin/cloudflared tunnel run --token-file %d/cf\n"); err != nil {
		t.Fatalf("expected LoadCredentialEncrypted unit to validate, got %v", err)
	}
	if err := ValidateCloudflaredUnitSecurity("[Service]\nLoadCredentialEncrypted=cf-a:/etc/credstore.encrypted/cf-a\nExecStart=/usr/bin/cloudflared tunnel run --token-file %d/cf-b\n"); err == nil {
		t.Fatal("expected mismatched LoadCredentialEncrypted name to fail")
	}
}

// --- Cloudflare REST client tests (httptest only; zero real API calls) ---

const (
	testCFAPICredential = "synthetic-cf-api-credential"
	testCFZoneID        = "zone-0001"
)

type fakeCloudflare struct {
	t        *testing.T
	mu       sync.Mutex
	records  []CloudflareDNSRecord
	config   map[string]json.RawMessage
	nextID   int
	requests []string // "METHOD path"
	mutating []string
	putBody  []byte
	badAuth  bool
}

func newFakeCloudflare(t *testing.T) *fakeCloudflare {
	return &fakeCloudflare{t: t, config: map[string]json.RawMessage{}, nextID: 100}
}

func (f *fakeCloudflare) writeOK(w http.ResponseWriter, result interface{}, info *cloudflareResultInfo) {
	raw, _ := json.Marshal(result)
	_ = json.NewEncoder(w).Encode(cloudflareEnvelope{Success: true, Result: raw, ResultInfo: info})
}

func (f *fakeCloudflare) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if r.Header.Get("Authorization") != "Bearer "+testCFAPICredential {
		f.badAuth = true
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
		return
	}
	if r.Method != http.MethodGet {
		f.mutating = append(f.mutating, r.Method+" "+r.URL.Path)
	}
	acctPath := "/accounts/0123456789abcdef0123456789abcdef/cfd_tunnel/11111111-2222-3333-4444-555555555555/configurations"
	recPrefix := "/zones/" + testCFZoneID + "/dns_records"
	switch {
	case r.URL.Path == "/zones" && r.Method == http.MethodGet:
		f.writeOK(w, []map[string]string{{"id": testCFZoneID, "name": r.URL.Query().Get("name")}}, &cloudflareResultInfo{Page: 1, TotalPages: 1})
	case r.URL.Path == acctPath && r.Method == http.MethodGet:
		f.writeOK(w, map[string]interface{}{"config": f.config}, nil)
	case r.URL.Path == acctPath && r.Method == http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		f.putBody = body
		var payload struct {
			Config map[string]json.RawMessage `json:"config"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			f.t.Errorf("bad tunnel config body: %v", err)
		}
		f.config = payload.Config
		f.writeOK(w, map[string]interface{}{"config": f.config}, nil)
	case r.URL.Path == recPrefix && r.Method == http.MethodGet:
		// Serve two records per page to exercise pagination.
		page := 1
		if p := r.URL.Query().Get("page"); p != "" {
			if n, err := strconv.Atoi(p); err == nil && n > 0 {
				page = n
			}
		}
		per := 2
		total := (len(f.records) + per - 1) / per
		if total == 0 {
			total = 1
		}
		start := (page - 1) * per
		end := start + per
		if start > len(f.records) {
			start = len(f.records)
		}
		if end > len(f.records) {
			end = len(f.records)
		}
		f.writeOK(w, f.records[start:end], &cloudflareResultInfo{Page: page, PerPage: per, TotalPages: total, TotalCount: len(f.records)})
	case r.URL.Path == recPrefix && r.Method == http.MethodPost:
		var rec CloudflareDNSRecord
		_ = json.NewDecoder(r.Body).Decode(&rec)
		f.nextID++
		rec.ID = "rec-" + strconv.Itoa(f.nextID)
		f.records = append(f.records, rec)
		f.writeOK(w, rec, nil)
	case strings.HasPrefix(r.URL.Path, recPrefix+"/"):
		id := strings.TrimPrefix(r.URL.Path, recPrefix+"/")
		for i, rec := range f.records {
			if rec.ID != id {
				continue
			}
			switch r.Method {
			case http.MethodPut:
				var upd CloudflareDNSRecord
				_ = json.NewDecoder(r.Body).Decode(&upd)
				upd.ID = id
				f.records[i] = upd
				f.writeOK(w, upd, nil)
			case http.MethodDelete:
				f.records = append(f.records[:i], f.records[i+1:]...)
				f.writeOK(w, map[string]string{"id": id}, nil)
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":81044,"message":"Record does not exist."}]}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":7003,"message":"No route"}]}`)
	}
}

func newTestCFClient(t *testing.T, srv *httptest.Server) *CloudflareAPIClient {
	t.Helper()
	c, err := NewCloudflareAPIClient(srv.URL, testCFAPICredential)
	if err != nil {
		t.Fatalf("NewCloudflareAPIClient failed: %v", err)
	}
	c.HTTPClient = srv.Client()
	c.Sleep = func(ctx context.Context, d time.Duration) error { return nil }
	return c
}

func TestCloudflareAPIClientPaginatesDNSRecords(t *testing.T) {
	f := newFakeCloudflare(t)
	for i := 0; i < 5; i++ {
		f.records = append(f.records, CloudflareDNSRecord{ID: "rec-" + strconv.Itoa(i), Type: "CNAME", Name: "h" + strconv.Itoa(i) + ".example.test", Content: "x.cfargotunnel.com"})
	}
	srv := httptest.NewServer(f)
	defer srv.Close()

	recs, err := newTestCFClient(t, srv).ListDNSRecords(context.Background(), testCFZoneID)
	if err != nil {
		t.Fatalf("ListDNSRecords failed: %v", err)
	}
	if len(recs) != 5 {
		t.Fatalf("expected 5 records across 3 pages, got %d", len(recs))
	}
	if len(f.requests) != 3 {
		t.Fatalf("expected 3 page requests, got %v", f.requests)
	}
	if f.badAuth {
		t.Fatal("expected bearer authorization on every request")
	}
}

func TestCloudflareAPIClientPaginationBounded(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = io.WriteString(w, `{"success":true,"result":[],"result_info":{"page":1,"per_page":100,"total_pages":1000}}`)
	}))
	defer srv.Close()
	c := newTestCFClient(t, srv)
	c.MaxPages = 3
	if _, err := c.ListDNSRecords(context.Background(), testCFZoneID); !errors.Is(err, ErrCloudflarePaginationLimit) {
		t.Fatalf("expected ErrCloudflarePaginationLimit, got %v", err)
	}
	if calls > 3 {
		t.Fatalf("expected at most 3 requests, got %d", calls)
	}
}

func TestCloudflareAPIClientRetryAfterBackoff(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n <= 2 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":10013,"message":"rate limited"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"success":true,"result":[],"result_info":{"page":1,"total_pages":1}}`)
	}))
	defer srv.Close()

	c := newTestCFClient(t, srv)
	var waits []time.Duration
	c.Sleep = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	if _, err := c.ListDNSRecords(context.Background(), testCFZoneID); err != nil {
		t.Fatalf("expected success after Retry-After backoff, got %v", err)
	}
	if len(waits) != 2 || waits[0] != 2*time.Second || waits[1] != 2*time.Second {
		t.Fatalf("expected two 2s Retry-After waits, got %v", waits)
	}

	// Exhausted retries fail closed.
	mu.Lock()
	calls = -100
	mu.Unlock()
	c.MaxRetries = 2
	waits = nil
	if _, err := c.ListDNSRecords(context.Background(), testCFZoneID); !errors.Is(err, ErrCloudflareRateLimited) {
		t.Fatalf("expected ErrCloudflareRateLimited, got %v", err)
	}
	if len(waits) != 2 {
		t.Fatalf("expected exactly MaxRetries waits, got %v", waits)
	}
}

func TestCloudflareAPIClientRetryAfterAboveCapFailsFast(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := newTestCFClient(t, srv)
	slept := false
	c.Sleep = func(ctx context.Context, d time.Duration) error { slept = true; return nil }
	if _, err := c.ListDNSRecords(context.Background(), testCFZoneID); !errors.Is(err, ErrCloudflareRateLimited) {
		t.Fatalf("expected ErrCloudflareRateLimited, got %v", err)
	}
	if slept {
		t.Fatal("expected no sleep when Retry-After exceeds MaxRetryAfter")
	}
}

func TestCloudflareAPIClientErrorsNeverLeakCredential(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":9106,"message":"Missing X-Auth-Key"}]}`)
	}))
	defer srv.Close()
	_, err := newTestCFClient(t, srv).ListDNSRecords(context.Background(), testCFZoneID)
	var apiErr *CloudflareAPIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || len(apiErr.Codes) != 1 || apiErr.Codes[0] != 9106 {
		t.Fatalf("expected CloudflareAPIError 400/9106, got %v", err)
	}
	if strings.Contains(err.Error(), testCFAPICredential) {
		t.Fatal("error must not contain the API credential")
	}
}

func TestCloudflareAPIClientValidatesInputs(t *testing.T) {
	for _, base := range []string{"http://bench.example.test", "http://100.64.0.10:8080", "ftp://127.0.0.1", "https://user:pw@api.example.test", "https://api.example.test/v4?x=1"} {
		if _, err := NewCloudflareAPIClient(base, testCFAPICredential); err == nil {
			t.Fatalf("expected base URL %q to be rejected", base)
		}
	}
	for _, base := range []string{"", "https://api.example.test/client/v4", "http://127.0.0.1:18080", "http://[::1]:18080"} {
		if _, err := NewCloudflareAPIClient(base, testCFAPICredential); err != nil {
			t.Fatalf("expected base URL %q to be accepted, got %v", base, err)
		}
	}
	if _, err := NewCloudflareAPIClient("", ""); err == nil {
		t.Fatal("expected empty credential to be rejected")
	}
	c, _ := NewCloudflareAPIClient("http://127.0.0.1:1", testCFAPICredential)
	if _, err := c.ListDNSRecords(context.Background(), "../accounts"); err == nil {
		t.Fatal("expected path-injection zone id to be rejected before dialing")
	}
}

func TestReadCloudflareAPITokenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cf-api")
	if err := os.WriteFile(path, []byte(testCFAPICredential+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCloudflareAPITokenFile(path)
	if err != nil || got != testCFAPICredential {
		t.Fatalf("expected trimmed credential, got %q err=%v", got, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCloudflareAPITokenFile(link); err == nil {
		t.Fatal("expected symlinked credential file to be rejected")
	}
	if _, err := ReadCloudflareAPITokenFile("relative"); err == nil {
		t.Fatal("expected relative path to be rejected")
	}
}

func TestSyncCloudflareAppliesIngressBeforeDNS(t *testing.T) {
	m := sampleCloudflareManifest()
	tunnelTarget := m.Edge.Cloudflare.TunnelID + CloudflareTunnelDomainSuffix
	f := newFakeCloudflare(t)
	f.config["warp-routing"] = json.RawMessage(`{"enabled":true}`)
	f.config["ingress"] = json.RawMessage(`[{"hostname":"docs.example.test","service":"https://127.0.0.1:24443"},{"hostname":"legacy.example.test","service":"https://127.0.0.1:19443","originRequest":{"caPool":"/etc/anvil-bench/edge/ca.crt","noTLSVerify":false,"originServerName":"legacy.example.test"}},{"service":"http_status:404"}]`)
	f.records = []CloudflareDNSRecord{
		{ID: "rec-1", Type: "CNAME", Name: "docs.example.test", Content: "other.cfargotunnel.com", Proxied: true},
		{ID: "rec-2", Type: "MX", Name: "example.test", Content: "mail.example.test"},
		{ID: "rec-3", Type: "CNAME", Name: "legacy.example.test", Content: tunnelTarget, Proxied: true, Comment: CloudflareManagedComment},
		{ID: "rec-4", Type: "CNAME", Name: "auth.example.test", Content: "stale.cfargotunnel.com", Proxied: true, Comment: CloudflareManagedComment},
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := newTestCFClient(t, srv)

	// Dry run performs zero mutations.
	plan, res, err := SyncCloudflare(context.Background(), c, m, CloudflareSyncOptions{DryRun: true, Plan: CloudflarePlanOptions{RetireOrphans: true}})
	if err != nil {
		t.Fatalf("SyncCloudflare(dry-run) failed: %v", err)
	}
	if !plan.HasChanges() || len(f.mutating) != 0 || res != (CloudflareApplyResult{}) {
		t.Fatalf("expected dry-run plan with zero mutations, got mutating=%v res=%+v", f.mutating, res)
	}

	_, res, err = SyncCloudflare(context.Background(), c, m, CloudflareSyncOptions{Plan: CloudflarePlanOptions{RetireOrphans: true}})
	if err != nil {
		t.Fatalf("SyncCloudflare failed: %v", err)
	}
	if !res.IngressUpdated || res.DNSCreated != 1 || res.DNSUpdated != 1 || res.DNSDeleted != 1 {
		t.Fatalf("unexpected apply result: %+v", res)
	}
	if len(f.mutating) != 4 || !strings.HasPrefix(f.mutating[0], "PUT /accounts/") {
		t.Fatalf("expected ingress PUT before any DNS mutation, got %v", f.mutating)
	}
	for _, mut := range f.mutating[1:] {
		if !strings.Contains(mut, "/dns_records") {
			t.Fatalf("unexpected mutation order %v", f.mutating)
		}
	}
	if !strings.HasPrefix(f.mutating[3], "DELETE ") {
		t.Fatalf("expected DNS deletes after upserts, got %v", f.mutating)
	}
	if f.badAuth {
		t.Fatal("expected bearer authorization on every request")
	}

	var put struct {
		Config struct {
			WarpRouting json.RawMessage         `json:"warp-routing"`
			Ingress     []CloudflareIngressRule `json:"ingress"`
		} `json:"config"`
	}
	if err := json.Unmarshal(f.putBody, &put); err != nil {
		t.Fatalf("decode PUT body: %v", err)
	}
	if string(put.Config.WarpRouting) != `{"enabled":true}` {
		t.Fatalf("expected unrelated tunnel config keys preserved, got %s", put.Config.WarpRouting)
	}
	if !isCatchAll404Rule(put.Config.Ingress[len(put.Config.Ingress)-1]) || hasIngressHost(put.Config.Ingress, "legacy.example.test") || !hasIngressHost(put.Config.Ingress, "docs.example.test") {
		t.Fatalf("unexpected PUT ingress: %+v", put.Config.Ingress)
	}

	names := map[string]CloudflareDNSRecord{}
	for _, r := range f.records {
		names[r.Type+" "+r.Name] = r
	}
	if names["CNAME bench.example.test"].Content != tunnelTarget || names["CNAME auth.example.test"].Content != tunnelTarget {
		t.Fatalf("expected desired CNAMEs on tunnel target, got %+v", f.records)
	}
	if _, ok := names["CNAME legacy.example.test"]; ok {
		t.Fatal("expected retired legacy CNAME deleted")
	}
	if _, ok := names["MX example.test"]; !ok {
		t.Fatal("expected unrelated apex MX preserved")
	}

	// Re-sync is a no-op.
	before := len(f.mutating)
	plan, _, err = SyncCloudflare(context.Background(), c, m, CloudflareSyncOptions{Plan: CloudflarePlanOptions{RetireOrphans: true}})
	if err != nil {
		t.Fatalf("second SyncCloudflare failed: %v", err)
	}
	if plan.HasChanges() || len(f.mutating) != before {
		t.Fatalf("expected idempotent re-sync, got changes=%v mutating=%v", plan.HasChanges(), f.mutating[before:])
	}
}

func TestSyncCloudflareDNSConflictMutatesNothing(t *testing.T) {
	m := sampleCloudflareManifest()
	f := newFakeCloudflare(t)
	f.records = []CloudflareDNSRecord{{ID: "rec-1", Type: "A", Name: "bench.example.test", Content: "192.0.2.10"}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	_, _, err := SyncCloudflare(context.Background(), newTestCFClient(t, srv), m, CloudflareSyncOptions{})
	if !errors.Is(err, ErrDNSRecordConflict) {
		t.Fatalf("expected ErrDNSRecordConflict, got %v", err)
	}
	if len(f.mutating) != 0 {
		t.Fatalf("expected zero mutations on conflict, got %v", f.mutating)
	}
}

func TestApplyCloudflarePlanRechecksConflicts(t *testing.T) {
	m := sampleCloudflareManifest()
	plan, err := PlanCloudflare(m, CloudflareState{}, CloudflarePlanOptions{})
	if err != nil {
		t.Fatalf("PlanCloudflare failed: %v", err)
	}
	if !plan.IngressChanged {
		t.Fatal("expected fresh plan to change ingress")
	}
	f := newFakeCloudflare(t)
	// An AAAA record appears between planning and apply.
	f.records = []CloudflareDNSRecord{{ID: "rec-9", Type: "AAAA", Name: "auth.example.test", Content: "2001:db8::9"}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	if _, err := newTestCFClient(t, srv).ApplyCloudflarePlan(context.Background(), testCFZoneID, plan); !errors.Is(err, ErrDNSRecordConflict) {
		t.Fatalf("expected ErrDNSRecordConflict at apply time, got %v", err)
	}
	if len(f.mutating) != 0 {
		t.Fatalf("expected zero mutations (no ingress PUT, no DNS writes) on apply-time conflict, got %v", f.mutating)
	}
}

func TestApplyCloudflarePlanRejectsUnmanagedCNAMEOverwrite(t *testing.T) {
	m := sampleCloudflareManifest()
	plan, err := PlanCloudflare(m, CloudflareState{}, CloudflarePlanOptions{})
	if err != nil {
		t.Fatalf("PlanCloudflare failed: %v", err)
	}
	f := newFakeCloudflare(t)
	// A foreign CNAME (no managed comment, not on the tunnel target, unknown
	// ID) appears for bench.example.test between planning and apply.
	f.records = []CloudflareDNSRecord{{ID: "rec-7", Type: "CNAME", Name: "bench.example.test", Content: "other.example.test", Proxied: true}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	if _, err := newTestCFClient(t, srv).ApplyCloudflarePlan(context.Background(), testCFZoneID, plan); !errors.Is(err, ErrDNSRecordConflict) {
		t.Fatalf("expected ErrDNSRecordConflict for unmanaged CNAME overwrite, got %v", err)
	}
	if len(f.mutating) != 0 {
		t.Fatalf("expected zero mutations, got %v", f.mutating)
	}
	if f.records[0].Content != "other.example.test" {
		t.Fatalf("foreign CNAME must be untouched, got %+v", f.records[0])
	}
}

func TestPlanCloudflareUpsertCarriesExistingRecordID(t *testing.T) {
	m := sampleCloudflareManifest()
	plan, err := PlanCloudflare(m, CloudflareState{DNSRecords: []CloudflareDNSRecord{
		{ID: "rec-5", Type: "CNAME", Name: "bench.example.test", Content: "stale.cfargotunnel.com", Proxied: true, Comment: CloudflareManagedComment},
	}}, CloudflarePlanOptions{})
	if err != nil {
		t.Fatalf("PlanCloudflare failed: %v", err)
	}
	for _, up := range plan.DNSUpserts {
		if up.Name == "bench.example.test" && up.ID != "rec-5" {
			t.Fatalf("expected upsert to carry existing record ID, got %+v", up)
		}
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"", 0, false},
		{"abc", 0, false},
		{"-1", 0, false},
		{"0", 0, true},
		{"7", 7 * time.Second, true},
		{"9223372036854775807", time.Duration(math.MaxInt64), true},
		{now.Add(30 * time.Second).Format(http.TimeFormat), 30 * time.Second, true},
		{now.Add(-30 * time.Second).Format(http.TimeFormat), 0, true},
	}
	for _, tc := range cases {
		got, ok := parseRetryAfter(tc.in, now)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("parseRetryAfter(%q) = (%v, %v), want (%v, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
