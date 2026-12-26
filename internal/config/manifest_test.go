package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
)

const (
	testAccountID      = "0123456789abcdef0123456789abcdef"
	testTunnelID       = "11111111-2222-3333-4444-555555555555"
	testAdminPrincipal = "human:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// validCloudflareMap builds a fresh, schema-valid manifest map in cloudflare mode.
func validCloudflareMap() map[string]any {
	return map[string]any{
		"schema":        SchemaVersion,
		"public_origin": "https://bench.example.test",
		"edge": map[string]any{
			"mode":                               EdgeModeCloudflare,
			"caddy_listen":                       "127.0.0.1:19443",
			"local_tunnel_enabled":               true,
			"trust_cf_connecting_ip_on_loopback": true,
			"cloudflare": map[string]any{
				"account_id":            testAccountID,
				"zone_name":             "example.test",
				"tunnel_id":             testTunnelID,
				"ca_pool_path":          "/etc/anvil-bench/cloudflare-ca.pem",
				"token_credential_name": "cf-tunnel-token.v1",
			},
		},
		"identity": map[string]any{
			"mode":                  IdentityModeBundledConnect,
			"connect_manifest_path": "/etc/anvil-bench/connect/manifest.json",
			"auth_origin":           "https://auth.example.test",
			"admin_host_principal":  testAdminPrincipal,
		},
		"storage": map[string]any{
			"data_root":           "/var/lib/anvil-bench",
			"volume_size_bytes":   int64(17179869184),
			"volume_inode_limit":  int64(524288),
			"tmp_size_bytes":      int64(268435456),
			"min_host_free_bytes": int64(21474836480),
			"max_sandboxes":       16,
		},
		"egress": map[string]any{
			"transport":               EgressTransportUnixSocket,
			"bind_addr":               "/run/anvil-bench/egress.sock",
			"allowed_ports":           []int{80, 443},
			"allow_direct_registries": false,
		},
		"runtime": map[string]any{
			"adapter":             RuntimeAdapterPiRoam,
			"sandbox_backend":     SandboxBackendOpenShell,
			"port_min":            19000,
			"port_max":            19127,
			"cpus":                2,
			"memory_bytes":        int64(4294967296),
			"anvil_state_enabled": true,
			"swarm_enabled":       true,
		},
		"ai_engines": map[string]any{
			"router_url":         "http://127.0.0.1:8080/v1",
			"default_model":      "anvil/llm.primary",
			"auto_enroll_memory": true,
		},
		"backup": map[string]any{
			"enabled":        true,
			"method":         BackupMethodRestic,
			"schedule":       "0 3 * * *",
			"retention_days": 30,
			"target_dir":     "/var/backups/anvil-bench",
		},
	}
}

// validDirectACMEMap builds a fresh, schema-valid manifest map in direct-acme mode.
func validDirectACMEMap() map[string]any {
	m := validCloudflareMap()
	edge := m["edge"].(map[string]any)
	edge["mode"] = EdgeModeDirectACME
	edge["caddy_listen"] = ":443"
	edge["trust_cf_connecting_ip_on_loopback"] = false
	delete(edge, "cloudflare")
	return m
}

func mustMarshalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent failed: %v", err)
	}
	return b
}

func requireIssue(t *testing.T, err error, wantField, wantCode string) *ValidationError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected validation error (field=%q code=%q), got nil", wantField, wantCode)
	}
	var valErr *ValidationError
	if !errors.As(err, &valErr) {
		t.Fatalf("expected *ValidationError, got %T: %v", err, err)
	}
	for _, issue := range valErr.Issues {
		fieldMatch := wantField == "" || issue.Field == wantField
		codeMatch := wantCode == "" || issue.Code == wantCode
		if fieldMatch && codeMatch {
			return valErr
		}
	}
	t.Fatalf("expected issue (field=%q code=%q), got issues: %+v", wantField, wantCode, valErr.Issues)
	return valErr
}

func TestParseAndLoadValidManifests(t *testing.T) {
	t.Run("cloudflare mode full manifest", func(t *testing.T) {
		raw := mustMarshalJSON(t, validCloudflareMap())
		m, err := ParseManifest(raw)
		if err != nil {
			t.Fatalf("ParseManifest failed: %v", err)
		}
		if m.Schema != SchemaVersion {
			t.Errorf("Schema = %q, want %q", m.Schema, SchemaVersion)
		}
		if m.Edge.Mode != EdgeModeCloudflare {
			t.Errorf("Edge.Mode = %q, want %q", m.Edge.Mode, EdgeModeCloudflare)
		}
		if m.Edge.Cloudflare == nil || m.Edge.Cloudflare.AccountID != testAccountID {
			t.Errorf("Edge.Cloudflare = %+v, want account_id %q", m.Edge.Cloudflare, testAccountID)
		}
		if !m.Edge.TrustCFConnectingIPOnLoopback {
			t.Errorf("expected TrustCFConnectingIPOnLoopback to be true")
		}
		if err := m.Validate(); err != nil {
			t.Fatalf("Validate() failed on parsed manifest: %v", err)
		}
		// JSON round-trip must also pass strict parsing.
		roundTripped, err := ParseManifest(mustMarshalJSON(t, m))
		if err != nil {
			t.Fatalf("round-trip ParseManifest failed: %v", err)
		}
		if !reflect.DeepEqual(m, roundTripped) {
			t.Errorf("round-trip mismatch:\ngot:  %+v\nwant: %+v", roundTripped, m)
		}
	})

	t.Run("direct-acme mode without cloudflare block", func(t *testing.T) {
		raw := mustMarshalJSON(t, validDirectACMEMap())
		m, err := ParseManifest(raw)
		if err != nil {
			t.Fatalf("ParseManifest failed: %v", err)
		}
		if m.Edge.Mode != EdgeModeDirectACME {
			t.Errorf("Edge.Mode = %q, want %q", m.Edge.Mode, EdgeModeDirectACME)
		}
		if m.Edge.Cloudflare != nil {
			t.Errorf("Edge.Cloudflare = %+v, want nil", m.Edge.Cloudflare)
		}
		if err := m.Validate(); err != nil {
			t.Fatalf("Validate() failed: %v", err)
		}
		if _, err := ParseManifest(mustMarshalJSON(t, m)); err != nil {
			t.Fatalf("round-trip ParseManifest failed for direct-acme: %v", err)
		}
	})

	t.Run("load valid manifest from regular file via LoadManifest", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "manifest.json")
		if err := os.WriteFile(path, mustMarshalJSON(t, validCloudflareMap()), 0o600); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
		m, err := LoadManifest(path)
		if err != nil {
			t.Fatalf("LoadManifest(%q) failed: %v", path, err)
		}
		if m.PublicOrigin != "https://bench.example.test" {
			t.Errorf("PublicOrigin = %q, want https://bench.example.test", m.PublicOrigin)
		}
	})

	t.Run("port_min equal to port_max and host-bridge egress with 127.0.0.1", func(t *testing.T) {
		doc := validDirectACMEMap()
		doc["storage"].(map[string]any)["max_sandboxes"] = 1
		doc["runtime"].(map[string]any)["port_min"] = 19200
		doc["runtime"].(map[string]any)["port_max"] = 19200
		doc["egress"].(map[string]any)["transport"] = EgressTransportHostBridge
		doc["egress"].(map[string]any)["bind_addr"] = "127.0.0.1:18471"
		doc["egress"].(map[string]any)["allowed_ports"] = []int{443}
		doc["ai_engines"].(map[string]any)["router_url"] = "https://router.example.ts.net/v1"
		delete(doc["identity"].(map[string]any), "admin_host_principal")
		delete(doc["runtime"].(map[string]any), "anvil_state_enabled")
		delete(doc["runtime"].(map[string]any), "swarm_enabled")

		m, err := ParseManifest(mustMarshalJSON(t, doc))
		if err != nil {
			t.Fatalf("ParseManifest failed: %v", err)
		}
		if m.Runtime.PortMin != 19200 || m.Runtime.PortMax != 19200 {
			t.Errorf("unexpected ports: %d..%d", m.Runtime.PortMin, m.Runtime.PortMax)
		}
		if m.Identity.AdminHostPrincipal != "" {
			t.Errorf("expected empty AdminHostPrincipal, got %q", m.Identity.AdminHostPrincipal)
		}
	})

	t.Run("IPv6 loopback router_url, optional backup.password_file, unix:// egress, and non-openshell resources", func(t *testing.T) {
		doc := validCloudflareMap()
		doc["ai_engines"].(map[string]any)["router_url"] = "http://[::1]:8080/v1"
		doc["backup"].(map[string]any)["password_file"] = "/etc/anvil-bench/backup/restic.key"
		doc["egress"].(map[string]any)["bind_addr"] = "unix:///run/anvil-bench/egress/egress.sock"
		doc["edge"].(map[string]any)["caddy_listen"] = "[::1]:19443"
		doc["runtime"].(map[string]any)["sandbox_backend"] = SandboxBackendFirecracker
		doc["runtime"].(map[string]any)["cpus"] = 8
		doc["runtime"].(map[string]any)["memory_bytes"] = int64(8589934592)

		m, err := ParseManifest(mustMarshalJSON(t, doc))
		if err != nil {
			t.Fatalf("ParseManifest failed: %v", err)
		}
		if m.AIEngines.RouterURL != "http://[::1]:8080/v1" {
			t.Errorf("RouterURL = %q", m.AIEngines.RouterURL)
		}
		if m.Backup.PasswordFile != "/etc/anvil-bench/backup/restic.key" {
			t.Errorf("PasswordFile = %q", m.Backup.PasswordFile)
		}
		if err := m.Validate(); err != nil {
			t.Fatalf("Validate() failed: %v", err)
		}
		roundTripped, err := ParseManifest(mustMarshalJSON(t, m))
		if err != nil {
			t.Fatalf("round-trip ParseManifest failed: %v", err)
		}
		if !reflect.DeepEqual(m, roundTripped) {
			t.Errorf("round-trip mismatch:\ngot:  %+v\nwant: %+v", roundTripped, m)
		}
	})
}

func TestSchemaDefaultsVsMissingRequiredFields(t *testing.T) {
	t.Run("all five schema-defaulted fields apply when omitted", func(t *testing.T) {
		doc := validCloudflareMap()
		delete(doc["edge"].(map[string]any), "mode")
		delete(doc["identity"].(map[string]any), "mode")
		delete(doc["egress"].(map[string]any), "transport")
		delete(doc["egress"].(map[string]any), "allow_direct_registries")
		delete(doc["backup"].(map[string]any), "method")

		m, err := ParseManifest(mustMarshalJSON(t, doc))
		if err != nil {
			t.Fatalf("ParseManifest with omitted defaulted fields failed: %v", err)
		}
		if m.Edge.Mode != DefaultEdgeMode {
			t.Errorf("Edge.Mode = %q, want default %q", m.Edge.Mode, DefaultEdgeMode)
		}
		if m.Identity.Mode != DefaultIdentityMode {
			t.Errorf("Identity.Mode = %q, want default %q", m.Identity.Mode, DefaultIdentityMode)
		}
		if m.Egress.Transport != DefaultEgressTransport {
			t.Errorf("Egress.Transport = %q, want default %q", m.Egress.Transport, DefaultEgressTransport)
		}
		if m.Egress.AllowDirectRegistries != DefaultAllowDirectRegistries {
			t.Errorf("Egress.AllowDirectRegistries = %v, want default %v", m.Egress.AllowDirectRegistries, DefaultAllowDirectRegistries)
		}
		if m.Backup.Method != DefaultBackupMethod {
			t.Errorf("Backup.Method = %q, want default %q", m.Backup.Method, DefaultBackupMethod)
		}
	})

	t.Run("omitted edge.mode defaults to cloudflare and still requires edge.cloudflare", func(t *testing.T) {
		doc := validCloudflareMap()
		delete(doc["edge"].(map[string]any), "mode")
		delete(doc["edge"].(map[string]any), "cloudflare")

		_, err := ParseManifest(mustMarshalJSON(t, doc))
		requireIssue(t, err, "edge.cloudflare", "required")
	})

	t.Run("explicit empty string or null on defaulted fields is rejected (not overwritten)", func(t *testing.T) {
		cases := []struct {
			name      string
			mutate    func(map[string]any)
			wantField string
			wantCode  string
		}{
			{
				name:      "empty edge.mode",
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["mode"] = "" },
				wantField: "edge.mode",
				wantCode:  "invalid_enum",
			},
			{
				name:      "null edge.mode",
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["mode"] = nil },
				wantField: "edge.mode",
				wantCode:  "invalid_type",
			},
			{
				name:      "empty identity.mode",
				mutate:    func(d map[string]any) { d["identity"].(map[string]any)["mode"] = "" },
				wantField: "identity.mode",
				wantCode:  "invalid_enum",
			},
			{
				name:      "null egress.allow_direct_registries",
				mutate:    func(d map[string]any) { d["egress"].(map[string]any)["allow_direct_registries"] = nil },
				wantField: "egress.allow_direct_registries",
				wantCode:  "invalid_type",
			},
			{
				name:      "empty backup.method",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["method"] = "" },
				wantField: "backup.method",
				wantCode:  "invalid_enum",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validCloudflareMap()
				tc.mutate(doc)
				_, err := ParseManifest(mustMarshalJSON(t, doc))
				requireIssue(t, err, tc.wantField, tc.wantCode)
			})
		}
	})

	t.Run("missing mandatory non-defaulted fields fail closed", func(t *testing.T) {
		requiredCases := []struct {
			name      string
			mutate    func(map[string]any)
			wantField string
		}{
			{"missing schema", func(d map[string]any) { delete(d, "schema") }, "schema"},
			{"missing public_origin", func(d map[string]any) { delete(d, "public_origin") }, "public_origin"},
			{"missing edge section", func(d map[string]any) { delete(d, "edge") }, "edge"},
			{"missing identity section", func(d map[string]any) { delete(d, "identity") }, "identity"},
			{"missing storage section", func(d map[string]any) { delete(d, "storage") }, "storage"},
			{"missing egress section", func(d map[string]any) { delete(d, "egress") }, "egress"},
			{"missing runtime section", func(d map[string]any) { delete(d, "runtime") }, "runtime"},
			{"missing ai_engines section", func(d map[string]any) { delete(d, "ai_engines") }, "ai_engines"},
			{"missing backup section", func(d map[string]any) { delete(d, "backup") }, "backup"},
			{"missing edge.caddy_listen", func(d map[string]any) { delete(d["edge"].(map[string]any), "caddy_listen") }, "edge.caddy_listen"},
			{"missing edge.local_tunnel_enabled bool", func(d map[string]any) { delete(d["edge"].(map[string]any), "local_tunnel_enabled") }, "edge.local_tunnel_enabled"},
			{"missing edge.cloudflare.account_id", func(d map[string]any) {
				delete(d["edge"].(map[string]any)["cloudflare"].(map[string]any), "account_id")
			}, "edge.cloudflare.account_id"},
			{"missing identity.auth_origin", func(d map[string]any) { delete(d["identity"].(map[string]any), "auth_origin") }, "identity.auth_origin"},
			{"missing storage.volume_size_bytes", func(d map[string]any) { delete(d["storage"].(map[string]any), "volume_size_bytes") }, "storage.volume_size_bytes"},
			{"missing egress.allowed_ports", func(d map[string]any) { delete(d["egress"].(map[string]any), "allowed_ports") }, "egress.allowed_ports"},
			{"missing runtime.port_min", func(d map[string]any) { delete(d["runtime"].(map[string]any), "port_min") }, "runtime.port_min"},
			{"missing ai_engines.auto_enroll_memory bool", func(d map[string]any) { delete(d["ai_engines"].(map[string]any), "auto_enroll_memory") }, "ai_engines.auto_enroll_memory"},
			{"missing backup.enabled bool", func(d map[string]any) { delete(d["backup"].(map[string]any), "enabled") }, "backup.enabled"},
		}

		for _, tc := range requiredCases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validCloudflareMap()
				tc.mutate(doc)
				_, err := ParseManifest(mustMarshalJSON(t, doc))
				requireIssue(t, err, tc.wantField, "required")
			})
		}
	})
}

func TestStrictJSONRejection(t *testing.T) {
	t.Run("unknown fields rejected at root and nested objects", func(t *testing.T) {
		cases := []struct {
			name      string
			mutate    func(map[string]any)
			wantField string
		}{
			{"root unknown", func(d map[string]any) { d["unexpected"] = true }, "unexpected"},
			{"case-mismatched root key", func(d map[string]any) { d["Public_Origin"] = "https://bench.example.test" }, "Public_Origin"},
			{"edge unknown", func(d map[string]any) { d["edge"].(map[string]any)["extra"] = 1 }, "edge.extra"},
			{"cloudflare unknown", func(d map[string]any) {
				d["edge"].(map[string]any)["cloudflare"].(map[string]any)["secret"] = "nope"
			}, "edge.cloudflare.secret"},
			{"identity unknown", func(d map[string]any) { d["identity"].(map[string]any)["extra"] = "x" }, "identity.extra"},
			{"storage unknown", func(d map[string]any) { d["storage"].(map[string]any)["extra"] = "x" }, "storage.extra"},
			{"egress unknown", func(d map[string]any) { d["egress"].(map[string]any)["extra"] = "x" }, "egress.extra"},
			{"runtime unknown", func(d map[string]any) { d["runtime"].(map[string]any)["extra"] = "x" }, "runtime.extra"},
			{"ai_engines unknown", func(d map[string]any) { d["ai_engines"].(map[string]any)["extra"] = "x" }, "ai_engines.extra"},
			{"backup unknown", func(d map[string]any) { d["backup"].(map[string]any)["extra"] = "x" }, "backup.extra"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validCloudflareMap()
				tc.mutate(doc)
				_, err := ParseManifest(mustMarshalJSON(t, doc))
				requireIssue(t, err, tc.wantField, "unknown_field")
			})
		}
	})

	t.Run("trailing data after root JSON object rejected", func(t *testing.T) {
		base := string(mustMarshalJSON(t, validCloudflareMap()))
		for _, suffix := range []string{` {"extra": 1}`, ` garbage`, ` 42`, ` null`} {
			_, err := ParseManifest([]byte(base + suffix))
			requireIssue(t, err, "", "trailing_data")
		}
	})

	t.Run("duplicate keys rejected at root and nested levels", func(t *testing.T) {
		rawRootDup := `{"schema": "anvil-bench-manifest/v1", "schema": "anvil-bench-manifest/v1"}`
		_, err := ParseManifest([]byte(rawRootDup))
		requireIssue(t, err, "schema", "duplicate_key")

		rawNestedDup := `{
			"schema": "anvil-bench-manifest/v1",
			"edge": {
				"mode": "cloudflare",
				"mode": "direct-acme"
			}
		}`
		_, err = ParseManifest([]byte(rawNestedDup))
		requireIssue(t, err, "edge.mode", "duplicate_key")

		rawDeepDup := `{
			"edge": {
				"cloudflare": {
					"account_id": "0123456789abcdef0123456789abcdef",
					"account_id": "fedcba9876543210fedcba9876543210"
				}
			}
		}`
		_, err = ParseManifest([]byte(rawDeepDup))
		requireIssue(t, err, "edge.cloudflare.account_id", "duplicate_key")
	})

	t.Run("non-integer floats and explicit nulls rejected", func(t *testing.T) {
		doc := validCloudflareMap()
		doc["storage"].(map[string]any)["volume_size_bytes"] = 4294967296.5
		_, err := ParseManifest(mustMarshalJSON(t, doc))
		requireIssue(t, err, "storage.volume_size_bytes", "invalid_type")

		doc2 := validCloudflareMap()
		doc2["edge"].(map[string]any)["cloudflare"] = nil
		_, err = ParseManifest(mustMarshalJSON(t, doc2))
		requireIssue(t, err, "edge.cloudflare", "invalid_type")

		doc3 := validCloudflareMap()
		doc3["identity"].(map[string]any)["admin_host_principal"] = nil
		_, err = ParseManifest(mustMarshalJSON(t, doc3))
		requireIssue(t, err, "identity.admin_host_principal", "invalid_type")
	})

	t.Run("empty input and non-object root rejected", func(t *testing.T) {
		_, err := ParseManifest([]byte("   "))
		requireIssue(t, err, "", "invalid_json")

		_, err = ParseManifest([]byte(`[]`))
		requireIssue(t, err, "", "invalid_type")
	})
}

func TestSecurityAndSemanticInvariants(t *testing.T) {
	t.Run("direct-acme with trust_cf_connecting_ip_on_loopback=true rejected", func(t *testing.T) {
		doc := validDirectACMEMap()
		doc["edge"].(map[string]any)["trust_cf_connecting_ip_on_loopback"] = true
		_, err := ParseManifest(mustMarshalJSON(t, doc))
		requireIssue(t, err, "edge.trust_cf_connecting_ip_on_loopback", "insecure_combination")

		// Also verify via in-memory Validate().
		m, err := ParseManifest(mustMarshalJSON(t, validDirectACMEMap()))
		if err != nil {
			t.Fatalf("setup ParseManifest failed: %v", err)
		}
		m.Edge.TrustCFConnectingIPOnLoopback = true
		requireIssue(t, m.Validate(), "edge.trust_cf_connecting_ip_on_loopback", "insecure_combination")
	})

	t.Run("localhost URLs and addresses rejected across all checked fields", func(t *testing.T) {
		cases := []struct {
			name      string
			mutate    func(map[string]any)
			wantField string
		}{
			{
				name:      "public_origin localhost",
				mutate:    func(d map[string]any) { d["public_origin"] = "https://localhost" },
				wantField: "public_origin",
			},
			{
				name:      "public_origin subdomain localhost",
				mutate:    func(d map[string]any) { d["public_origin"] = "https://bench.localhost" },
				wantField: "public_origin",
			},
			{
				name:      "identity.auth_origin localhost",
				mutate:    func(d map[string]any) { d["identity"].(map[string]any)["auth_origin"] = "https://localhost" },
				wantField: "identity.auth_origin",
			},
			{
				name:      "identity.auth_origin trailing dot localhost",
				mutate:    func(d map[string]any) { d["identity"].(map[string]any)["auth_origin"] = "https://localhost." },
				wantField: "identity.auth_origin",
			},
			{
				name:      "ai_engines.router_url http localhost with port",
				mutate:    func(d map[string]any) { d["ai_engines"].(map[string]any)["router_url"] = "http://localhost:8080/v1" },
				wantField: "ai_engines.router_url",
			},
			{
				name: "ai_engines.router_url subdomain localhost",
				mutate: func(d map[string]any) {
					d["ai_engines"].(map[string]any)["router_url"] = "https://router.localhost:8443/v1"
				},
				wantField: "ai_engines.router_url",
			},
			{
				name:      "edge.caddy_listen localhost:port",
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["caddy_listen"] = "localhost:19443" },
				wantField: "edge.caddy_listen",
			},
			{
				name:      "edge.caddy_listen uppercase LOCALHOST:port",
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["caddy_listen"] = "LOCALHOST:19443" },
				wantField: "edge.caddy_listen",
			},
			{
				name:      "edge.caddy_listen bare localhost",
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["caddy_listen"] = "localhost" },
				wantField: "edge.caddy_listen",
			},
			{
				name:      "edge.caddy_listen url localhost",
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["caddy_listen"] = "http://localhost:19443" },
				wantField: "edge.caddy_listen",
			},
			{
				name:      "edge.caddy_listen tcp/localhost:port",
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["caddy_listen"] = "tcp/localhost:19443" },
				wantField: "edge.caddy_listen",
			},
			{
				name:      "egress.bind_addr localhost:port",
				mutate:    func(d map[string]any) { d["egress"].(map[string]any)["bind_addr"] = "localhost:18472" },
				wantField: "egress.bind_addr",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validCloudflareMap()
				tc.mutate(doc)
				_, err := ParseManifest(mustMarshalJSON(t, doc))
				requireIssue(t, err, tc.wantField, "forbidden_localhost")
			})
		}
	})

	t.Run("patterns, enums, ranges, and port_min <= port_max enforced", func(t *testing.T) {
		cases := []struct {
			name      string
			mutate    func(map[string]any)
			wantField string
			wantCode  string
		}{
			{
				name:      "wrong schema const",
				mutate:    func(d map[string]any) { d["schema"] = "anvil-bench-manifest/v2" },
				wantField: "schema",
				wantCode:  "invalid_const",
			},
			{
				name:      "non-https public_origin",
				mutate:    func(d map[string]any) { d["public_origin"] = "http://bench.example.test" },
				wantField: "public_origin",
				wantCode:  "invalid_pattern",
			},
			{
				name: "bad cloudflare account_id",
				mutate: func(d map[string]any) {
					d["edge"].(map[string]any)["cloudflare"].(map[string]any)["account_id"] = "short"
				},
				wantField: "edge.cloudflare.account_id",
				wantCode:  "invalid_pattern",
			},
			{
				name: "short cloudflare zone_name",
				mutate: func(d map[string]any) {
					d["edge"].(map[string]any)["cloudflare"].(map[string]any)["zone_name"] = "ab"
				},
				wantField: "edge.cloudflare.zone_name",
				wantCode:  "invalid_length",
			},
			{
				name: "bad cloudflare tunnel_id",
				mutate: func(d map[string]any) {
					d["edge"].(map[string]any)["cloudflare"].(map[string]any)["tunnel_id"] = "not-a-tunnel-id"
				},
				wantField: "edge.cloudflare.tunnel_id",
				wantCode:  "invalid_pattern",
			},
			{
				name: "bad cloudflare token_credential_name",
				mutate: func(d map[string]any) {
					d["edge"].(map[string]any)["cloudflare"].(map[string]any)["token_credential_name"] = "bad/name"
				},
				wantField: "edge.cloudflare.token_credential_name",
				wantCode:  "invalid_pattern",
			},
			{
				name: "bad identity.admin_host_principal",
				mutate: func(d map[string]any) {
					d["identity"].(map[string]any)["admin_host_principal"] = "human:not64hex"
				},
				wantField: "identity.admin_host_principal",
				wantCode:  "invalid_pattern",
			},
			{
				name:      "volume_size_bytes below min",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["volume_size_bytes"] = MinVolumeSizeBytes - 1 },
				wantField: "storage.volume_size_bytes",
				wantCode:  "out_of_range",
			},
			{
				name:      "volume_inode_limit below min",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["volume_inode_limit"] = MinVolumeInodeLimit - 1 },
				wantField: "storage.volume_inode_limit",
				wantCode:  "out_of_range",
			},
			{
				name:      "tmp_size_bytes below min",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["tmp_size_bytes"] = MinTmpSizeBytes - 1 },
				wantField: "storage.tmp_size_bytes",
				wantCode:  "out_of_range",
			},
			{
				name:      "min_host_free_bytes below min",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["min_host_free_bytes"] = MinHostFreeBytes - 1 },
				wantField: "storage.min_host_free_bytes",
				wantCode:  "out_of_range",
			},
			{
				name:      "max_sandboxes above max",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["max_sandboxes"] = MaxMaxSandboxes + 1 },
				wantField: "storage.max_sandboxes",
				wantCode:  "out_of_range",
			},
			{
				name:      "egress allowed_ports empty",
				mutate:    func(d map[string]any) { d["egress"].(map[string]any)["allowed_ports"] = []int{} },
				wantField: "egress.allowed_ports",
				wantCode:  "invalid_length",
			},
			{
				name:      "egress allowed_ports invalid port",
				mutate:    func(d map[string]any) { d["egress"].(map[string]any)["allowed_ports"] = []int{443, 8080} },
				wantField: "egress.allowed_ports[1]",
				wantCode:  "invalid_enum",
			},
			{
				name:      "runtime invalid adapter",
				mutate:    func(d map[string]any) { d["runtime"].(map[string]any)["adapter"] = "unknown" },
				wantField: "runtime.adapter",
				wantCode:  "invalid_enum",
			},
			{
				name:      "runtime invalid sandbox_backend",
				mutate:    func(d map[string]any) { d["runtime"].(map[string]any)["sandbox_backend"] = "docker" },
				wantField: "runtime.sandbox_backend",
				wantCode:  "invalid_enum",
			},
			{
				name:      "runtime port_min below 1024",
				mutate:    func(d map[string]any) { d["runtime"].(map[string]any)["port_min"] = 1023 },
				wantField: "runtime.port_min",
				wantCode:  "out_of_range",
			},
			{
				name:      "runtime port_max above 65535",
				mutate:    func(d map[string]any) { d["runtime"].(map[string]any)["port_max"] = 65536 },
				wantField: "runtime.port_max",
				wantCode:  "out_of_range",
			},
			{
				name: "runtime port_min > port_max",
				mutate: func(d map[string]any) {
					d["runtime"].(map[string]any)["port_min"] = 20000
					d["runtime"].(map[string]any)["port_max"] = 19000
				},
				wantField: "runtime.port_max",
				wantCode:  "invalid_range",
			},
			{
				name:      "runtime cpus above max",
				mutate:    func(d map[string]any) { d["runtime"].(map[string]any)["cpus"] = 65 },
				wantField: "runtime.cpus",
				wantCode:  "out_of_range",
			},
			{
				name:      "runtime memory_bytes below min",
				mutate:    func(d map[string]any) { d["runtime"].(map[string]any)["memory_bytes"] = MinRuntimeMemoryBytes - 1 },
				wantField: "runtime.memory_bytes",
				wantCode:  "out_of_range",
			},
			{
				name:      "ai_engines router_url bad scheme",
				mutate:    func(d map[string]any) { d["ai_engines"].(map[string]any)["router_url"] = "ftp://127.0.0.1:8080" },
				wantField: "ai_engines.router_url",
				wantCode:  "invalid_pattern",
			},
			{
				name:      "ai_engines router_url invalid port",
				mutate:    func(d map[string]any) { d["ai_engines"].(map[string]any)["router_url"] = "http://127.0.0.1:99999/v1" },
				wantField: "ai_engines.router_url",
				wantCode:  "invalid_url",
			},
			{
				name:      "backup retention_days above 365",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["retention_days"] = 366 },
				wantField: "backup.retention_days",
				wantCode:  "out_of_range",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validCloudflareMap()
				tc.mutate(doc)
				_, err := ParseManifest(mustMarshalJSON(t, doc))
				requireIssue(t, err, tc.wantField, tc.wantCode)
			})
		}
	})
}

func TestLoadManifestSymlinkAndPathHardening(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	realFile := filepath.Join(realDir, "manifest.json")
	if err := os.WriteFile(realFile, mustMarshalJSON(t, validCloudflareMap()), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	t.Run("reject symlinked target file", func(t *testing.T) {
		linkFile := filepath.Join(base, "link-manifest.json")
		if err := os.Symlink(realFile, linkFile); err != nil {
			t.Fatalf("Symlink failed: %v", err)
		}
		_, err := LoadManifest(linkFile)
		requireIssue(t, err, "path", "symlink_path")
		if !errors.Is(err, ErrSymlinkPath) {
			t.Errorf("expected errors.Is(err, ErrSymlinkPath), got %v", err)
		}
	})

	t.Run("reject symlinked parent directory", func(t *testing.T) {
		linkDir := filepath.Join(base, "link-dir")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatalf("Symlink failed: %v", err)
		}
		_, err := LoadManifest(filepath.Join(linkDir, "manifest.json"))
		requireIssue(t, err, "path", "symlink_path")
		if !errors.Is(err, ErrSymlinkPath) {
			t.Errorf("expected errors.Is(err, ErrSymlinkPath), got %v", err)
		}
	})

	t.Run("reject symlinked ancestor hidden behind dotdot segment", func(t *testing.T) {
		linkDir := filepath.Join(base, "link-dotdot")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatalf("Symlink failed: %v", err)
		}
		// Construct raw path without filepath.Join collapsing "..".
		sneakyPath := linkDir + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "real" + string(os.PathSeparator) + "manifest.json"
		_, err := LoadManifest(sneakyPath)
		requireIssue(t, err, "path", "symlink_path")
		if !errors.Is(err, ErrSymlinkPath) {
			t.Errorf("expected errors.Is(err, ErrSymlinkPath), got %v", err)
		}
	})

	t.Run("load valid manifest via relative path ignores poisoned symlinked PWD", func(t *testing.T) {
		linkDir := filepath.Join(base, "pwd-link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatalf("Symlink failed: %v", err)
		}
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatalf("Getwd failed: %v", err)
		}
		if err := os.Chdir(realDir); err != nil {
			t.Fatalf("Chdir failed: %v", err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		// Poison $PWD with a symlink that stats to the same directory inode as cwd.
		// os.Getwd() would return linkDir, falsely failing or trusting $PWD;
		// syscall.Getwd() ignores $PWD and resolves the true kernel cwd.
		t.Setenv("PWD", linkDir)

		m, err := LoadManifest("manifest.json")
		if err != nil {
			t.Fatalf("LoadManifest relative path failed with poisoned PWD: %v", err)
		}
		if m.Schema != SchemaVersion {
			t.Errorf("Schema = %q, want %q", m.Schema, SchemaVersion)
		}

		// Explicit relative traversal through the symlink must still fail closed.
		_, err = LoadManifest(filepath.Join("..", "pwd-link", "manifest.json"))
		requireIssue(t, err, "path", "symlink_path")
		if !errors.Is(err, ErrSymlinkPath) {
			t.Errorf("expected errors.Is(err, ErrSymlinkPath), got %v", err)
		}
	})

	t.Run("reject dangling symlink", func(t *testing.T) {
		dangling := filepath.Join(base, "dangling.json")
		if err := os.Symlink(filepath.Join(base, "does-not-exist.json"), dangling); err != nil {
			t.Fatalf("Symlink failed: %v", err)
		}
		_, err := LoadManifest(dangling)
		requireIssue(t, err, "path", "symlink_path")
		if !errors.Is(err, ErrSymlinkPath) {
			t.Errorf("expected errors.Is(err, ErrSymlinkPath), got %v", err)
		}
	})

	t.Run("reject directory path", func(t *testing.T) {
		_, err := LoadManifest(realDir)
		requireIssue(t, err, "path", "not_regular_file")
		if !errors.Is(err, ErrNotRegularFile) {
			t.Errorf("expected errors.Is(err, ErrNotRegularFile), got %v", err)
		}
	})

	t.Run("reject FIFO named pipe without blocking", func(t *testing.T) {
		fifoPath := filepath.Join(base, "manifest.fifo")
		if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
			t.Fatalf("Mkfifo failed: %v", err)
		}
		_, err := LoadManifest(fifoPath)
		requireIssue(t, err, "path", "not_regular_file")
		if !errors.Is(err, ErrNotRegularFile) {
			t.Errorf("expected errors.Is(err, ErrNotRegularFile), got %v", err)
		}
	})

	t.Run("reject non-directory intermediate component", func(t *testing.T) {
		_, err := LoadManifest(filepath.Join(realFile, "child.json"))
		requireIssue(t, err, "path", "not_regular_file")
		if !errors.Is(err, ErrNotRegularFile) {
			t.Errorf("expected errors.Is(err, ErrNotRegularFile), got %v", err)
		}
	})

	t.Run("reject empty path and missing file", func(t *testing.T) {
		_, err := LoadManifest("   ")
		requireIssue(t, err, "path", "required")

		_, err = LoadManifest(filepath.Join(base, "missing.json"))
		requireIssue(t, err, "path", "read_error")
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected errors.Is(err, os.ErrNotExist), got %v", err)
		}
	})

	t.Run("reject oversized manifest file", func(t *testing.T) {
		bigPath := filepath.Join(realDir, "huge.json")
		bigData := make([]byte, DefaultMaxManifestBytes+16)
		for i := range bigData {
			bigData[i] = ' '
		}
		if err := os.WriteFile(bigPath, bigData, 0o600); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
		_, err := LoadManifest(bigPath)
		requireIssue(t, err, "path", "too_large")
		if !errors.Is(err, ErrManifestTooLarge) {
			t.Errorf("expected errors.Is(err, ErrManifestTooLarge), got %v", err)
		}
	})
}

func TestContractSchemaParity(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "contracts", "bench-manifest.schema.json")
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", schemaPath, err)
	}

	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("contracts/bench-manifest.schema.json failed to parse as JSON: %v", err)
	}

	mustObject := func(m map[string]any, key string) map[string]any {
		t.Helper()
		v, ok := m[key].(map[string]any)
		if !ok {
			t.Fatalf("schema key %q is not an object", key)
		}
		return v
	}
	mustStringSlice := func(m map[string]any, key string) []string {
		t.Helper()
		rawList, ok := m[key].([]any)
		if !ok {
			t.Fatalf("schema key %q is not an array", key)
		}
		out := make([]string, len(rawList))
		for i, item := range rawList {
			s, ok := item.(string)
			if !ok {
				t.Fatalf("schema key %q[%d] is not a string", key, i)
			}
			out[i] = s
		}
		return out
	}
	mustInt64 := func(m map[string]any, key string) int64 {
		t.Helper()
		f, ok := m[key].(float64)
		if !ok {
			t.Fatalf("schema key %q is not a number", key)
		}
		return int64(f)
	}
	checkNoAdditionalProps := func(name string, obj map[string]any) {
		t.Helper()
		ap, ok := obj["additionalProperties"].(bool)
		if !ok || ap {
			t.Errorf("schema %s must set additionalProperties=false, got %v", name, obj["additionalProperties"])
		}
	}
	checkStructFieldsMatchSchema := func(name string, structType reflect.Type, schemaObj map[string]any) {
		t.Helper()
		props := mustObject(schemaObj, "properties")
		schemaKeys := make([]string, 0, len(props))
		for k := range props {
			schemaKeys = append(schemaKeys, k)
		}
		sort.Strings(schemaKeys)

		goKeys := make([]string, 0, structType.NumField())
		for i := 0; i < structType.NumField(); i++ {
			tag := structType.Field(i).Tag.Get("json")
			key := strings.Split(tag, ",")[0]
			if key != "" && key != "-" {
				goKeys = append(goKeys, key)
			}
		}
		sort.Strings(goKeys)

		if !slices.Equal(schemaKeys, goKeys) {
			t.Errorf("%s property mismatch:\nschema: %v\ngo:     %v", name, schemaKeys, goKeys)
		}
	}

	checkNoAdditionalProps("root", schema)
	checkStructFieldsMatchSchema("Manifest", reflect.TypeOf(Manifest{}), schema)

	rootProps := mustObject(schema, "properties")
	if got := mustObject(rootProps, "schema")["const"]; got != SchemaVersion {
		t.Errorf("schema.const = %v, want %q", got, SchemaVersion)
	}
	if got := mustObject(rootProps, "public_origin")["pattern"]; got != PatternHTTPSOrigin {
		t.Errorf("public_origin.pattern = %v, want %q", got, PatternHTTPSOrigin)
	}

	// Edge & Cloudflare
	edgeSchema := mustObject(rootProps, "edge")
	checkNoAdditionalProps("edge", edgeSchema)
	checkStructFieldsMatchSchema("EdgeConfig", reflect.TypeOf(EdgeConfig{}), edgeSchema)
	edgeProps := mustObject(edgeSchema, "properties")
	if got := mustObject(edgeProps, "mode")["default"]; got != DefaultEdgeMode {
		t.Errorf("edge.mode.default = %v, want %q", got, DefaultEdgeMode)
	}
	if got := mustStringSlice(mustObject(edgeProps, "mode"), "enum"); !slices.Equal(got, []string{EdgeModeCloudflare, EdgeModeDirectACME}) {
		t.Errorf("edge.mode.enum = %v", got)
	}
	// Edge allOf conditional rules
	edgeAllOf, ok := edgeSchema["allOf"].([]any)
	if !ok || len(edgeAllOf) < 2 {
		t.Fatalf("edge.allOf must declare cloudflare and direct-acme conditional rules, got %v", edgeSchema["allOf"])
	}
	var hasCFReqRule, hasDirectACMECFHeaderRule bool
	for _, entry := range edgeAllOf {
		rule, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		ifObj, _ := rule["if"].(map[string]any)
		thenObj, _ := rule["then"].(map[string]any)
		ifProps, _ := ifObj["properties"].(map[string]any)
		modeCond, _ := ifProps["mode"].(map[string]any)
		switch modeCond["const"] {
		case EdgeModeCloudflare:
			req := mustStringSlice(thenObj, "required")
			if slices.Contains(req, "cloudflare") {
				hasCFReqRule = true
			}
		case EdgeModeDirectACME:
			thenProps, _ := thenObj["properties"].(map[string]any)
			trustCond, _ := thenProps["trust_cf_connecting_ip_on_loopback"].(map[string]any)
			if v, ok := trustCond["const"].(bool); ok && !v {
				hasDirectACMECFHeaderRule = true
			}
		}
	}
	if !hasCFReqRule {
		t.Errorf("edge.allOf missing cloudflare -> required: [cloudflare] rule")
	}
	if !hasDirectACMECFHeaderRule {
		t.Errorf("edge.allOf missing direct-acme -> trust_cf_connecting_ip_on_loopback: {const: false} rule")
	}

	cfSchema := mustObject(edgeProps, "cloudflare")
	checkNoAdditionalProps("edge.cloudflare", cfSchema)
	checkStructFieldsMatchSchema("CloudflareConfig", reflect.TypeOf(CloudflareConfig{}), cfSchema)
	cfProps := mustObject(cfSchema, "properties")
	if got := mustObject(cfProps, "account_id")["pattern"]; got != PatternCloudflareAccount {
		t.Errorf("edge.cloudflare.account_id.pattern = %v, want %q", got, PatternCloudflareAccount)
	}
	if got := mustInt64(mustObject(cfProps, "zone_name"), "minLength"); got != int64(MinZoneNameLength) {
		t.Errorf("edge.cloudflare.zone_name.minLength = %d, want %d", got, MinZoneNameLength)
	}
	if got := mustObject(cfProps, "tunnel_id")["pattern"]; got != PatternCloudflareTunnelID {
		t.Errorf("edge.cloudflare.tunnel_id.pattern = %v, want %q", got, PatternCloudflareTunnelID)
	}
	if got := mustObject(cfProps, "token_credential_name")["pattern"]; got != PatternTokenCredential {
		t.Errorf("edge.cloudflare.token_credential_name.pattern = %v, want %q", got, PatternTokenCredential)
	}

	// Identity
	idSchema := mustObject(rootProps, "identity")
	checkNoAdditionalProps("identity", idSchema)
	checkStructFieldsMatchSchema("IdentityConfig", reflect.TypeOf(IdentityConfig{}), idSchema)
	idProps := mustObject(idSchema, "properties")
	if got := mustObject(idProps, "mode")["default"]; got != DefaultIdentityMode {
		t.Errorf("identity.mode.default = %v, want %q", got, DefaultIdentityMode)
	}
	if got := mustStringSlice(mustObject(idProps, "mode"), "enum"); !slices.Equal(got, []string{IdentityModeSharedConnect, IdentityModeBundledConnect}) {
		t.Errorf("identity.mode.enum = %v", got)
	}
	if got := mustObject(idProps, "auth_origin")["pattern"]; got != PatternHTTPSOrigin {
		t.Errorf("identity.auth_origin.pattern = %v, want %q", got, PatternHTTPSOrigin)
	}
	if got := mustObject(idProps, "admin_host_principal")["pattern"]; got != PatternHumanPrincipal {
		t.Errorf("identity.admin_host_principal.pattern = %v, want %q", got, PatternHumanPrincipal)
	}

	// Storage
	storageSchema := mustObject(rootProps, "storage")
	checkNoAdditionalProps("storage", storageSchema)
	checkStructFieldsMatchSchema("StorageConfig", reflect.TypeOf(StorageConfig{}), storageSchema)
	storageProps := mustObject(storageSchema, "properties")
	if got := mustInt64(mustObject(storageProps, "volume_size_bytes"), "minimum"); got != MinVolumeSizeBytes {
		t.Errorf("storage.volume_size_bytes.minimum = %d, want %d", got, MinVolumeSizeBytes)
	}
	if got := mustInt64(mustObject(storageProps, "volume_inode_limit"), "minimum"); got != MinVolumeInodeLimit {
		t.Errorf("storage.volume_inode_limit.minimum = %d, want %d", got, MinVolumeInodeLimit)
	}
	if got := mustInt64(mustObject(storageProps, "tmp_size_bytes"), "minimum"); got != MinTmpSizeBytes {
		t.Errorf("storage.tmp_size_bytes.minimum = %d, want %d", got, MinTmpSizeBytes)
	}
	if got := mustInt64(mustObject(storageProps, "min_host_free_bytes"), "minimum"); got != MinHostFreeBytes {
		t.Errorf("storage.min_host_free_bytes.minimum = %d, want %d", got, MinHostFreeBytes)
	}
	if got := mustInt64(mustObject(storageProps, "max_sandboxes"), "minimum"); got != int64(MinMaxSandboxes) {
		t.Errorf("storage.max_sandboxes.minimum = %d, want %d", got, MinMaxSandboxes)
	}
	if got := mustInt64(mustObject(storageProps, "max_sandboxes"), "maximum"); got != int64(MaxMaxSandboxes) {
		t.Errorf("storage.max_sandboxes.maximum = %d, want %d", got, MaxMaxSandboxes)
	}

	// Egress
	egressSchema := mustObject(rootProps, "egress")
	checkNoAdditionalProps("egress", egressSchema)
	checkStructFieldsMatchSchema("EgressConfig", reflect.TypeOf(EgressConfig{}), egressSchema)
	egressProps := mustObject(egressSchema, "properties")
	if got := mustObject(egressProps, "transport")["default"]; got != DefaultEgressTransport {
		t.Errorf("egress.transport.default = %v, want %q", got, DefaultEgressTransport)
	}
	if got := mustStringSlice(mustObject(egressProps, "transport"), "enum"); !slices.Equal(got, []string{EgressTransportHostBridge, EgressTransportUnixSocket}) {
		t.Errorf("egress.transport.enum = %v", got)
	}
	if got := mustObject(egressProps, "allow_direct_registries")["default"]; got != DefaultAllowDirectRegistries {
		t.Errorf("egress.allow_direct_registries.default = %v, want %v", got, DefaultAllowDirectRegistries)
	}
	allowedPortsSchema := mustObject(egressProps, "allowed_ports")
	if got := mustInt64(allowedPortsSchema, "minItems"); got != 1 {
		t.Errorf("egress.allowed_ports.minItems = %d, want 1", got)
	}
	if uniq, ok := allowedPortsSchema["uniqueItems"].(bool); !ok || !uniq {
		t.Errorf("egress.allowed_ports.uniqueItems = %v, want true", allowedPortsSchema["uniqueItems"])
	}
	allowedPortItems := mustObject(allowedPortsSchema, "items")
	rawPortEnum, ok := allowedPortItems["enum"].([]any)
	if !ok || len(rawPortEnum) != 2 || int(rawPortEnum[0].(float64)) != 80 || int(rawPortEnum[1].(float64)) != 443 {
		t.Errorf("egress.allowed_ports.items.enum = %v, want [80 443]", allowedPortItems["enum"])
	}

	// Runtime
	runtimeSchema := mustObject(rootProps, "runtime")
	checkNoAdditionalProps("runtime", runtimeSchema)
	checkStructFieldsMatchSchema("RuntimeConfig", reflect.TypeOf(RuntimeConfig{}), runtimeSchema)
	runtimeProps := mustObject(runtimeSchema, "properties")
	if got := mustStringSlice(mustObject(runtimeProps, "adapter"), "enum"); !slices.Equal(got, []string{RuntimeAdapterPiRoam, RuntimeAdapterHermes}) {
		t.Errorf("runtime.adapter.enum = %v", got)
	}
	if got := mustStringSlice(mustObject(runtimeProps, "sandbox_backend"), "enum"); !slices.Equal(got, []string{SandboxBackendOpenShell, SandboxBackendFirecracker, SandboxBackendKata}) {
		t.Errorf("runtime.sandbox_backend.enum = %v", got)
	}
	if got := mustInt64(mustObject(runtimeProps, "port_min"), "minimum"); got != int64(MinRuntimePort) {
		t.Errorf("runtime.port_min.minimum = %d, want %d", got, MinRuntimePort)
	}
	if got := mustInt64(mustObject(runtimeProps, "port_min"), "maximum"); got != int64(MaxRuntimePort) {
		t.Errorf("runtime.port_min.maximum = %d, want %d", got, MaxRuntimePort)
	}
	if got := mustInt64(mustObject(runtimeProps, "port_max"), "minimum"); got != int64(MinRuntimePort) {
		t.Errorf("runtime.port_max.minimum = %d, want %d", got, MinRuntimePort)
	}
	if got := mustInt64(mustObject(runtimeProps, "port_max"), "maximum"); got != int64(MaxRuntimePort) {
		t.Errorf("runtime.port_max.maximum = %d, want %d", got, MaxRuntimePort)
	}
	if got := mustInt64(mustObject(runtimeProps, "cpus"), "minimum"); got != int64(MinRuntimeCPUs) {
		t.Errorf("runtime.cpus.minimum = %d, want %d", got, MinRuntimeCPUs)
	}
	if got := mustInt64(mustObject(runtimeProps, "cpus"), "maximum"); got != int64(MaxRuntimeCPUs) {
		t.Errorf("runtime.cpus.maximum = %d, want %d", got, MaxRuntimeCPUs)
	}
	if got := mustInt64(mustObject(runtimeProps, "memory_bytes"), "minimum"); got != MinRuntimeMemoryBytes {
		t.Errorf("runtime.memory_bytes.minimum = %d, want %d", got, MinRuntimeMemoryBytes)
	}
	runtimeAllOf, ok := runtimeSchema["allOf"].([]any)
	if !ok || len(runtimeAllOf) < 1 {
		t.Fatalf("runtime.allOf must declare openshell resource ceilings, got %v", runtimeSchema["allOf"])
	}
	var hasOpenShellCeilings bool
	for _, entry := range runtimeAllOf {
		rule, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		ifObj, _ := rule["if"].(map[string]any)
		thenObj, _ := rule["then"].(map[string]any)
		ifProps, _ := ifObj["properties"].(map[string]any)
		backendCond, _ := ifProps["sandbox_backend"].(map[string]any)
		if backendCond["const"] == SandboxBackendOpenShell {
			thenProps := mustObject(thenObj, "properties")
			if got := mustInt64(mustObject(thenProps, "cpus"), "maximum"); got != int64(MaxOpenShellCPUs) {
				t.Errorf("runtime.allOf openshell cpus.maximum = %d, want %d", got, MaxOpenShellCPUs)
			}
			if got := mustInt64(mustObject(thenProps, "memory_bytes"), "maximum"); got != MaxOpenShellMemoryBytes {
				t.Errorf("runtime.allOf openshell memory_bytes.maximum = %d, want %d", got, MaxOpenShellMemoryBytes)
			}
			hasOpenShellCeilings = true
		}
	}
	if !hasOpenShellCeilings {
		t.Errorf("runtime.allOf missing openshell ceiling rule")
	}

	// AI engines
	aiSchema := mustObject(rootProps, "ai_engines")
	checkNoAdditionalProps("ai_engines", aiSchema)
	checkStructFieldsMatchSchema("AIEnginesConfig", reflect.TypeOf(AIEnginesConfig{}), aiSchema)
	aiProps := mustObject(aiSchema, "properties")
	if got := mustObject(aiProps, "router_url")["pattern"]; got != PatternRouterURL {
		t.Errorf("ai_engines.router_url.pattern = %v, want %q", got, PatternRouterURL)
	}

	// Backup
	backupSchema := mustObject(rootProps, "backup")
	checkNoAdditionalProps("backup", backupSchema)
	checkStructFieldsMatchSchema("BackupConfig", reflect.TypeOf(BackupConfig{}), backupSchema)
	backupProps := mustObject(backupSchema, "properties")
	if got := mustObject(backupProps, "method")["default"]; got != DefaultBackupMethod {
		t.Errorf("backup.method.default = %v, want %q", got, DefaultBackupMethod)
	}
	if got := mustStringSlice(mustObject(backupProps, "method"), "enum"); !slices.Equal(got, []string{BackupMethodXFSReflink, BackupMethodRestic, BackupMethodBorg}) {
		t.Errorf("backup.method.enum = %v", got)
	}
	if got := mustInt64(mustObject(backupProps, "retention_days"), "minimum"); got != int64(MinBackupRetentionDays) {
		t.Errorf("backup.retention_days.minimum = %d, want %d", got, MinBackupRetentionDays)
	}
	if got := mustInt64(mustObject(backupProps, "retention_days"), "maximum"); got != int64(MaxBackupRetentionDays) {
		t.Errorf("backup.retention_days.maximum = %d, want %d", got, MaxBackupRetentionDays)
	}
	if slices.Contains(mustStringSlice(backupSchema, "required"), "password_file") {
		t.Errorf("backup.password_file must be optional, not in backup.required")
	}
	pwFileSchema := mustObject(backupProps, "password_file")
	if got := pwFileSchema["type"]; got != "string" {
		t.Errorf("backup.password_file.type = %v, want string", got)
	}
	if got := mustInt64(pwFileSchema, "minLength"); got != 1 {
		t.Errorf("backup.password_file.minLength = %d, want 1", got)
	}

	// Verify every exported pattern constant compiles as valid RE2 regex.
	for _, pat := range []string{
		PatternHTTPSOrigin,
		PatternCloudflareAccount,
		PatternCloudflareTunnelID,
		PatternTokenCredential,
		PatternHumanPrincipal,
		PatternRouterURL,
	} {
		if _, err := regexp.Compile(pat); err != nil {
			t.Errorf("regexp.Compile(%q) failed: %v", pat, err)
		}
	}
}

func TestValidateNilAndErrorFormatting(t *testing.T) {
	var nilManifest *Manifest
	err := nilManifest.Validate()
	requireIssue(t, err, "", "required")

	// Direct-acme with an invalid cloudflare block must still validate the block.
	doc := validDirectACMEMap()
	doc["edge"].(map[string]any)["cloudflare"] = map[string]any{
		"account_id":            "bad",
		"zone_name":             "example.test",
		"tunnel_id":             testTunnelID,
		"ca_pool_path":          "/etc/anvil-bench/ca.pem",
		"token_credential_name": "cf-token",
	}
	err = func() error {
		_, parseErr := ParseManifest(mustMarshalJSON(t, doc))
		return parseErr
	}()
	valErr := requireIssue(t, err, "edge.cloudflare.account_id", "invalid_pattern")
	if !strings.Contains(valErr.Error(), "edge.cloudflare.account_id") {
		t.Errorf("ValidationError.Error() = %q, expected field name", valErr.Error())
	}
}

func TestHardenedManifestValidators(t *testing.T) {
	t.Run("duplicate egress.allowed_ports rejected in ParseManifest and Validate", func(t *testing.T) {
		doc := validCloudflareMap()
		doc["egress"].(map[string]any)["allowed_ports"] = []int{443, 80, 443}
		_, err := ParseManifest(mustMarshalJSON(t, doc))
		requireIssue(t, err, "egress.allowed_ports[2]", "duplicate_item")

		m, err := ParseManifest(mustMarshalJSON(t, validCloudflareMap()))
		if err != nil {
			t.Fatalf("setup ParseManifest failed: %v", err)
		}
		m.Egress.AllowedPorts = []int{80, 80}
		requireIssue(t, m.Validate(), "egress.allowed_ports[1]", "duplicate_item")
	})

	t.Run("non-root clean absolute paths and non-overlap enforced", func(t *testing.T) {
		cases := []struct {
			name      string
			mutate    func(map[string]any)
			wantField string
			wantCode  string
		}{
			{
				name:      "storage.data_root root dir",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["data_root"] = "/" },
				wantField: "storage.data_root",
				wantCode:  "invalid_path",
			},
			{
				name:      "storage.data_root relative",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["data_root"] = "var/lib/anvil-bench" },
				wantField: "storage.data_root",
				wantCode:  "invalid_path",
			},
			{
				name:      "storage.data_root dotdot traversal",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["data_root"] = "/var/lib/../etc/anvil-bench" },
				wantField: "storage.data_root",
				wantCode:  "invalid_path",
			},
			{
				name:      "storage.data_root dot segment",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["data_root"] = "/var/lib/./anvil-bench" },
				wantField: "storage.data_root",
				wantCode:  "invalid_path",
			},
			{
				name:      "storage.data_root trailing slash",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["data_root"] = "/var/lib/anvil-bench/" },
				wantField: "storage.data_root",
				wantCode:  "invalid_path",
			},
			{
				name:      "storage.data_root double slash",
				mutate:    func(d map[string]any) { d["storage"].(map[string]any)["data_root"] = "/var//lib/anvil-bench" },
				wantField: "storage.data_root",
				wantCode:  "invalid_path",
			},
			{
				name:      "backup.target_dir root dir",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["target_dir"] = "/" },
				wantField: "backup.target_dir",
				wantCode:  "invalid_path",
			},
			{
				name:      "backup.target_dir dotdot",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["target_dir"] = "/var/backups/../tmp" },
				wantField: "backup.target_dir",
				wantCode:  "invalid_path",
			},
			{
				name:      "backup.password_file relative",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["password_file"] = "restic.key" },
				wantField: "backup.password_file",
				wantCode:  "invalid_path",
			},
			{
				name:      "backup.password_file dotdot",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["password_file"] = "/etc/anvil-bench/../restic.key" },
				wantField: "backup.password_file",
				wantCode:  "invalid_path",
			},
			{
				name:      "backup.password_file root",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["password_file"] = "/" },
				wantField: "backup.password_file",
				wantCode:  "invalid_path",
			},
			{
				name:      "backup.password_file null rejected",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["password_file"] = nil },
				wantField: "backup.password_file",
				wantCode:  "invalid_type",
			},
			{
				name:      "identity.connect_manifest_path dotdot",
				mutate:    func(d map[string]any) { d["identity"].(map[string]any)["connect_manifest_path"] = "/etc/../etc/manifest.json" },
				wantField: "identity.connect_manifest_path",
				wantCode:  "invalid_path",
			},
			{
				name: "edge.cloudflare.ca_pool_path relative",
				mutate: func(d map[string]any) {
					d["edge"].(map[string]any)["cloudflare"].(map[string]any)["ca_pool_path"] = "ca.pem"
				},
				wantField: "edge.cloudflare.ca_pool_path",
				wantCode:  "invalid_path",
			},
			{
				name:      "backup.target_dir equals storage.data_root",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["target_dir"] = "/var/lib/anvil-bench" },
				wantField: "backup.target_dir",
				wantCode:  "overlapping_path",
			},
			{
				name:      "backup.target_dir inside storage.data_root",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["target_dir"] = "/var/lib/anvil-bench/backups" },
				wantField: "backup.target_dir",
				wantCode:  "overlapping_path",
			},
			{
				name:      "storage.data_root inside backup.target_dir",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["target_dir"] = "/var/lib" },
				wantField: "backup.target_dir",
				wantCode:  "overlapping_path",
			},
			{
				name:      "backup.password_file inside backup.target_dir",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["password_file"] = "/var/backups/anvil-bench/restic.key" },
				wantField: "backup.password_file",
				wantCode:  "overlapping_path",
			},
			{
				name:      "backup.password_file inside storage.data_root",
				mutate:    func(d map[string]any) { d["backup"].(map[string]any)["password_file"] = "/var/lib/anvil-bench/restic.key" },
				wantField: "backup.password_file",
				wantCode:  "overlapping_path",
			},
			{
				name:      "egress UDS inside storage.data_root",
				mutate:    func(d map[string]any) { d["egress"].(map[string]any)["bind_addr"] = "/var/lib/anvil-bench/egress.sock" },
				wantField: "egress.bind_addr",
				wantCode:  "overlapping_path",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validCloudflareMap()
				tc.mutate(doc)
				_, err := ParseManifest(mustMarshalJSON(t, doc))
				requireIssue(t, err, tc.wantField, tc.wantCode)
			})
		}

		// Sibling directory sharing a string prefix must NOT trigger overlapping_path.
		sibling := validCloudflareMap()
		sibling["backup"].(map[string]any)["target_dir"] = "/var/lib/anvil-bench-backups"
		if _, err := ParseManifest(mustMarshalJSON(t, sibling)); err != nil {
			t.Fatalf("sibling target_dir should be accepted, got: %v", err)
		}
	})

	t.Run("mode-matched caddy_listen and egress.bind_addr (including 104-byte UDS cap)", func(t *testing.T) {
		exact104 := "/run/" + strings.Repeat("a", MaxUnixSocketPathBytes-len("/run/")-len(".sock")) + ".sock"
		if len(exact104) != MaxUnixSocketPathBytes {
			t.Fatalf("test bug: len(exact104)=%d, want %d", len(exact104), MaxUnixSocketPathBytes)
		}
		okDoc := validCloudflareMap()
		okDoc["egress"].(map[string]any)["bind_addr"] = exact104
		if _, err := ParseManifest(mustMarshalJSON(t, okDoc)); err != nil {
			t.Fatalf("expected 104-byte UDS path to succeed, got: %v", err)
		}

		over104 := exact104 + "x"
		cases := []struct {
			name      string
			base      func() map[string]any
			mutate    func(map[string]any)
			wantField string
			wantCode  string
		}{
			{
				name:      "cloudflare caddy_listen wildcard :443 rejected",
				base:      validCloudflareMap,
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["caddy_listen"] = ":443" },
				wantField: "edge.caddy_listen",
				wantCode:  "invalid_listen",
			},
			{
				name:      "cloudflare caddy_listen 0.0.0.0 rejected",
				base:      validCloudflareMap,
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["caddy_listen"] = "0.0.0.0:19443" },
				wantField: "edge.caddy_listen",
				wantCode:  "invalid_listen",
			},
			{
				name:      "direct-acme caddy_listen non-443 rejected",
				base:      validDirectACMEMap,
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["caddy_listen"] = ":8443" },
				wantField: "edge.caddy_listen",
				wantCode:  "invalid_listen",
			},
			{
				name:      "direct-acme caddy_listen loopback rejected",
				base:      validDirectACMEMap,
				mutate:    func(d map[string]any) { d["edge"].(map[string]any)["caddy_listen"] = "127.0.0.1:443" },
				wantField: "edge.caddy_listen",
				wantCode:  "invalid_listen",
			},
			{
				name:      "egress unix-socket rejects ip:port",
				base:      validCloudflareMap,
				mutate:    func(d map[string]any) { d["egress"].(map[string]any)["bind_addr"] = "127.0.0.1:18471" },
				wantField: "egress.bind_addr",
				wantCode:  "invalid_bind_addr",
			},
			{
				name:      "egress unix-socket rejects >104-byte path",
				base:      validCloudflareMap,
				mutate:    func(d map[string]any) { d["egress"].(map[string]any)["bind_addr"] = over104 },
				wantField: "egress.bind_addr",
				wantCode:  "invalid_bind_addr",
			},
			{
				name:      "egress unix-socket rejects dotdot",
				base:      validCloudflareMap,
				mutate:    func(d map[string]any) { d["egress"].(map[string]any)["bind_addr"] = "/run/anvil-bench/../egress.sock" },
				wantField: "egress.bind_addr",
				wantCode:  "invalid_bind_addr",
			},
			{
				name: "egress host-bridge rejects unix socket path",
				base: validCloudflareMap,
				mutate: func(d map[string]any) {
					d["egress"].(map[string]any)["transport"] = EgressTransportHostBridge
					d["egress"].(map[string]any)["bind_addr"] = "/run/anvil-bench/egress.sock"
				},
				wantField: "egress.bind_addr",
				wantCode:  "invalid_bind_addr",
			},
			{
				name: "egress host-bridge rejects unspecified 0.0.0.0",
				base: validCloudflareMap,
				mutate: func(d map[string]any) {
					d["egress"].(map[string]any)["transport"] = EgressTransportHostBridge
					d["egress"].(map[string]any)["bind_addr"] = "0.0.0.0:18471"
				},
				wantField: "egress.bind_addr",
				wantCode:  "invalid_bind_addr",
			},
			{
				name: "egress host-bridge rejects invalid IP 127.0.0.999",
				base: validCloudflareMap,
				mutate: func(d map[string]any) {
					d["egress"].(map[string]any)["transport"] = EgressTransportHostBridge
					d["egress"].(map[string]any)["bind_addr"] = "127.0.0.999:18471"
				},
				wantField: "egress.bind_addr",
				wantCode:  "invalid_bind_addr",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				doc := tc.base()
				tc.mutate(doc)
				_, err := ParseManifest(mustMarshalJSON(t, doc))
				requireIssue(t, err, tc.wantField, tc.wantCode)
			})
		}
	})

	t.Run("openshell resource ceilings enforced in ParseManifest and Validate", func(t *testing.T) {
		doc := validCloudflareMap()
		doc["runtime"].(map[string]any)["cpus"] = 3
		_, err := ParseManifest(mustMarshalJSON(t, doc))
		requireIssue(t, err, "runtime.cpus", "out_of_range")

		doc2 := validCloudflareMap()
		doc2["runtime"].(map[string]any)["memory_bytes"] = MaxOpenShellMemoryBytes + 1
		_, err = ParseManifest(mustMarshalJSON(t, doc2))
		requireIssue(t, err, "runtime.memory_bytes", "out_of_range")

		m, err := ParseManifest(mustMarshalJSON(t, validCloudflareMap()))
		if err != nil {
			t.Fatalf("setup ParseManifest failed: %v", err)
		}
		m.Runtime.CPUs = 4
		m.Runtime.MemoryBytes = MaxOpenShellMemoryBytes + 1024
		valErr := requireIssue(t, m.Validate(), "runtime.cpus", "out_of_range")
		foundMem := false
		for _, issue := range valErr.Issues {
			if issue.Field == "runtime.memory_bytes" && issue.Code == "out_of_range" {
				foundMem = true
			}
		}
		if !foundMem {
			t.Errorf("expected runtime.memory_bytes out_of_range issue, got %+v", valErr.Issues)
		}
	})

	t.Run("port pool capacity and reserved loopback port collisions (18468/19443/9091)", func(t *testing.T) {
		cases := []struct {
			name     string
			mutate   func(map[string]any)
			wantCode string
		}{
			{
				name: "collides with bench-api 18468",
				mutate: func(d map[string]any) {
					d["runtime"].(map[string]any)["port_min"] = 18460
					d["runtime"].(map[string]any)["port_max"] = 18520
				},
				wantCode: "port_collision",
			},
			{
				name: "collides with caddy 19443",
				mutate: func(d map[string]any) {
					d["runtime"].(map[string]any)["port_min"] = 19430
					d["runtime"].(map[string]any)["port_max"] = 19490
				},
				wantCode: "port_collision",
			},
			{
				name: "collides with authelia 9091",
				mutate: func(d map[string]any) {
					d["runtime"].(map[string]any)["port_min"] = 9080
					d["runtime"].(map[string]any)["port_max"] = 9120
				},
				wantCode: "port_collision",
			},
			{
				name: "collides with configured router_url loopback port",
				mutate: func(d map[string]any) {
					d["ai_engines"].(map[string]any)["router_url"] = "http://127.0.0.1:19050/v1"
				},
				wantCode: "port_collision",
			},
			{
				name: "insufficient capacity for max_sandboxes",
				mutate: func(d map[string]any) {
					d["storage"].(map[string]any)["max_sandboxes"] = 16
					d["runtime"].(map[string]any)["port_min"] = 19000
					d["runtime"].(map[string]any)["port_max"] = 19010
				},
				wantCode: "insufficient_capacity",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				doc := validCloudflareMap()
				tc.mutate(doc)
				_, err := ParseManifest(mustMarshalJSON(t, doc))
				requireIssue(t, err, "runtime.port_max", tc.wantCode)
			})
		}
	})

	t.Run("raw-token rejection on token_credential_name without leaking token", func(t *testing.T) {
		rawTokens := []string{
			"eyJhIjoiMDEyMzQ1Njc4OWFiY2RlZiIsInQiOiIxMTExIn0",
			"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig1234567890",
			"0123456789abcdef0123456789abcdef",
			"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop012345",
		}
		for _, tok := range rawTokens {
			doc := validCloudflareMap()
			doc["edge"].(map[string]any)["cloudflare"].(map[string]any)["token_credential_name"] = tok
			_, err := ParseManifest(mustMarshalJSON(t, doc))
			valErr := requireIssue(t, err, "edge.cloudflare.token_credential_name", "raw_token_rejected")
			if strings.Contains(valErr.Error(), tok) {
				t.Errorf("error message leaked raw token %q: %s", tok, valErr.Error())
			}
		}

		for _, bad := range []string{".", "..", "cf..token"} {
			doc := validCloudflareMap()
			doc["edge"].(map[string]any)["cloudflare"].(map[string]any)["token_credential_name"] = bad
			_, err := ParseManifest(mustMarshalJSON(t, doc))
			requireIssue(t, err, "edge.cloudflare.token_credential_name", "invalid_credential_name")
		}
	})

	t.Run("canonical UUID tunnel_id and strict netip router_url validation", func(t *testing.T) {
		for _, badTunnel := range []string{
			strings.Repeat("-", 36),
			"1111111-12222-3333-4444-555555555555",
			"11111111-2222-3333-4444-55555555555A",
		} {
			doc := validCloudflareMap()
			doc["edge"].(map[string]any)["cloudflare"].(map[string]any)["tunnel_id"] = badTunnel
			_, err := ParseManifest(mustMarshalJSON(t, doc))
			requireIssue(t, err, "edge.cloudflare.tunnel_id", "invalid_pattern")
		}

		for _, badRouter := range []string{
			"http://127.0.0.999:8080/v1",
			"http://127.0.0.01:8080/v1",
			"http://127.0.1:8080/v1",
			"http://[:::1]:8080/v1",
			"http://0.0.0.0:8080/v1",
			"http://[::]:8080/v1",
			"http://[::1]:0/v1",
			"http://127.0.0.1:08080/v1",
		} {
			doc := validCloudflareMap()
			doc["ai_engines"].(map[string]any)["router_url"] = badRouter
			_, err := ParseManifest(mustMarshalJSON(t, doc))
			requireIssue(t, err, "ai_engines.router_url", "invalid_url")
		}

		badOrigin := validCloudflareMap()
		badOrigin["public_origin"] = "https://127.0.0.999"
		_, err := ParseManifest(mustMarshalJSON(t, badOrigin))
		requireIssue(t, err, "public_origin", "invalid_url")
	})
}
