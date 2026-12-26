package edge

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fakoli/anvil-bench/internal/config"
)

func sampleCloudflareConfig() CaddyConfig {
	return CaddyConfig{
		Mode:                          config.EdgeModeCloudflare,
		Listen:                        "127.0.0.1:19443",
		PublicHosts:                   []string{"bench.example.test"},
		ConnectIngressSocket:          "/run/anvil-connect/ingress.sock",
		AuthHost:                      "auth.example.test",
		AuthUpstream:                  "127.0.0.1:9091",
		TrustCFConnectingIPOnLoopback: true,
		TLS: TLSConfig{
			CertFile: "/etc/anvil-bench/edge/leaf.crt",
			KeyFile:  "/etc/anvil-bench/edge/leaf.key",
		},
		OriginProxy: &OriginProxyConfig{
			Listen: "127.0.0.1:18471",
			Routes: []OriginProxyRoute{
				{
					PathPrefix:       "/",
					Upstream:         "127.0.0.1:18470",
					PreserveIdentity: true,
				},
				{
					PathPrefix:       "/api/v1/*",
					Upstream:         "127.0.0.1:18468",
					PreserveIdentity: true,
				},
				{
					PathPrefix: "/healthz",
					Upstream:   "127.0.0.1:18468",
					// PreserveIdentity omitted -> default false (fail-closed)
				},
			},
		},
	}
}

func sampleDirectACMEConfig() CaddyConfig {
	return CaddyConfig{
		Mode:                          config.EdgeModeDirectACME,
		Listen:                        ":443",
		PublicHosts:                   []string{"bench.example.test"},
		ConnectIngressSocket:          "/run/anvil-connect/ingress.sock",
		AuthHost:                      "auth.example.test",
		AuthUpstream:                  "127.0.0.1:9091",
		TrustCFConnectingIPOnLoopback: false,
		TLS: TLSConfig{
			ACMEEmail: "operator@example.test",
		},
	}
}

func decodeJSONMap(t *testing.T, raw []byte) map[string]interface{} {
	t.Helper()
	var doc map[string]interface{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("failed to unmarshal rendered Caddy JSON: %v", err)
	}
	return doc
}

func asMap(t *testing.T, v interface{}, ctx string) map[string]interface{} {
	t.Helper()
	m, ok := v.(map[string]interface{})
	if !ok {
		t.Fatalf("%s: expected JSON object, got %T", ctx, v)
	}
	return m
}

func asSlice(t *testing.T, v interface{}, ctx string) []interface{} {
	t.Helper()
	s, ok := v.([]interface{})
	if !ok {
		t.Fatalf("%s: expected JSON array, got %T", ctx, v)
	}
	return s
}

func TestAntiSpoofHeaderCountAndUniqueness(t *testing.T) {
	headers := AntiSpoofScrubHeaders()
	if len(headers) != 23 {
		t.Fatalf("expected exactly 23 anti-spoof headers, got %d", len(headers))
	}

	seen := make(map[string]struct{}, len(headers))
	for i, h := range headers {
		lower := strings.ToLower(h)
		if _, dup := seen[lower]; dup {
			t.Fatalf("duplicate anti-spoof header %q", h)
		}
		seen[lower] = struct{}{}
		if i > 0 && headers[i-1] > h {
			t.Fatalf("anti-spoof headers must be sorted deterministically: %q > %q", headers[i-1], h)
		}
	}

	required := []string{
		"Forwarded",
		"X-Forwarded-For",
		"X-Real-IP",
		"X-Anvil-Connect-Identity",
		"X-Anvil-Roam-Identity",
		"X-Auth-Request-User",
		"Remote-User",
		"Cf-Access-Jwt-Assertion",
		"X-Goog-Authenticated-User-Email",
		"X-Amzn-Oidc-Identity",
		"Tailscale-User-Login",
	}
	for _, req := range required {
		if _, ok := seen[strings.ToLower(req)]; !ok {
			t.Errorf("missing required anti-spoof header %q", req)
		}
	}
}

func TestRenderCaddyJSON_CloudflareMode(t *testing.T) {
	cfg := sampleCloudflareConfig()
	raw, err := RenderCaddyJSON(cfg)
	if err != nil {
		t.Fatalf("RenderCaddyJSON(cloudflare) failed: %v", err)
	}
	doc := decodeJSONMap(t, raw)

	// 1. admin.disabled: true
	admin := asMap(t, doc["admin"], "admin")
	if admin["disabled"] != true {
		t.Fatalf("expected admin.disabled=true, got %v", admin["disabled"])
	}

	// 2. apps.http.grace_period: "15s"
	apps := asMap(t, doc["apps"], "apps")
	httpApp := asMap(t, apps["http"], "apps.http")
	if httpApp["grace_period"] != "15s" {
		t.Fatalf("expected grace_period=\"15s\", got %v", httpApp["grace_period"])
	}

	// 3. Filtered secret-free JSON logs
	logging := asMap(t, doc["logging"], "logging")
	logs := asMap(t, logging["logs"], "logging.logs")
	defLog := asMap(t, logs["default"], "logging.logs.default")
	encoder := asMap(t, defLog["encoder"], "logging.logs.default.encoder")
	if encoder["format"] != "filter" {
		t.Fatalf("expected filter encoder, got %v", encoder["format"])
	}
	wrap := asMap(t, encoder["wrap"], "encoder.wrap")
	if wrap["format"] != "json" {
		t.Fatalf("expected json wrapped encoder, got %v", wrap["format"])
	}
	fields := asMap(t, encoder["fields"], "encoder.fields")
	for _, mustDelete := range []string{
		"headers",
		"request>headers",
		"request>headers>Authorization",
		"request>headers>Cookie",
		"request>headers>Set-Cookie",
		"request>headers>X-Anvil-Connect-Identity",
		"request>headers>X-Anvil-Roam-Identity",
		"request>headers>Proxy-Authorization",
		"request>uri",
		"resp_headers",
		"uri",
	} {
		rule, ok := fields[mustDelete].(map[string]interface{})
		if !ok || rule["filter"] != "delete" {
			t.Errorf("expected log field %q to have filter=delete, got %v", mustDelete, fields[mustDelete])
		}
	}

	// 4. Edge server: listen, automatic_https disabled, 23-header scrub, h2c vs WS split
	servers := asMap(t, httpApp["servers"], "apps.http.servers")
	edgeSrv := asMap(t, servers[ServerNameEdge], "servers.edge")
	listen := asSlice(t, edgeSrv["listen"], "servers.edge.listen")
	if len(listen) != 1 || listen[0] != "127.0.0.1:19443" {
		t.Fatalf("expected listen [127.0.0.1:19443], got %v", listen)
	}
	autoHTTPS := asMap(t, edgeSrv["automatic_https"], "servers.edge.automatic_https")
	if autoHTTPS["disable"] != true || autoHTTPS["disable_redirects"] != true {
		t.Fatalf("expected automatic_https disabled in cloudflare mode, got %v", autoHTTPS)
	}

	routes := asSlice(t, edgeSrv["routes"], "servers.edge.routes")
	if len(routes) < 4 {
		t.Fatalf("expected at least 4 edge routes, got %d", len(routes))
	}

	// Route 0: 23-header anti-spoof scrub
	scrubRoute := asMap(t, routes[0], "routes[0]")
	scrubHandle := asMap(t, asSlice(t, scrubRoute["handle"], "routes[0].handle")[0], "routes[0].handle[0]")
	if scrubHandle["handler"] != "headers" {
		t.Fatalf("expected first route handler to be headers, got %v", scrubHandle["handler"])
	}
	reqHeaders := asMap(t, scrubHandle["request"], "routes[0].handle[0].request")
	delList := asSlice(t, reqHeaders["delete"], "routes[0].handle[0].request.delete")
	if len(delList) != 23 {
		t.Fatalf("expected exact 23-header anti-spoof scrub in rendered JSON, got %d", len(delList))
	}
	setMap := asMap(t, reqHeaders["set"], "routes[0].handle[0].request.set")
	xff := asSlice(t, setMap["X-Forwarded-For"], "X-Forwarded-For")
	if len(xff) != 1 || xff[0] != "{http.request.remote.host}" {
		t.Fatalf("expected X-Forwarded-For={http.request.remote.host}, got %v", xff)
	}

	// Verify WS HTTP/1.1 split route and h2c route both exist in order.
	wsIdx, h2cIdx := -1, -1
	for i, rawRoute := range routes {
		rt := asMap(t, rawRoute, "route")
		handles := asSlice(t, rt["handle"], "route.handle")
		h0 := asMap(t, handles[0], "route.handle[0]")
		if h0["handler"] != "reverse_proxy" {
			continue
		}
		tr, hasTr := h0["transport"].(map[string]interface{})
		if !hasTr {
			continue
		}
		versions := asSlice(t, tr["versions"], "transport.versions")
		if len(versions) == 1 && versions[0] == "1.1" {
			wsIdx = i
			matches := asSlice(t, rt["match"], "ws.match")
			m0 := asMap(t, matches[0], "ws.match[0]")
			paths := asSlice(t, m0["path"], "ws.match[0].path")
			if len(paths) != 2 || paths[0] != "/chord" || paths[1] != "/chord/*" {
				t.Errorf("expected WS path restricted to [/chord /chord/*], got %v", paths)
			}
			hr := asMap(t, m0["header_regexp"], "ws.match[0].header_regexp")
			if hr["Connection"] == nil || hr["Upgrade"] == nil {
				t.Errorf("expected Connection and Upgrade header_regexp matchers, got %v", hr)
			}
		}
		if len(versions) == 2 && versions[0] == "h2c" && versions[1] == "2" {
			h2cIdx = i
		}
	}
	if wsIdx < 0 || h2cIdx < 0 {
		t.Fatalf("expected both WS HTTP/1.1 route (idx=%d) and h2c route (idx=%d)", wsIdx, h2cIdx)
	}
	if wsIdx >= h2cIdx {
		t.Fatalf("expected WS route (%d) to precede h2c route (%d)", wsIdx, h2cIdx)
	}

	// 5. TLS provided leaf cert/key (no ACME automation)
	tlsApp := asMap(t, apps["tls"], "apps.tls")
	if tlsApp["automation"] != nil {
		t.Fatalf("expected no ACME automation in cloudflare mode, got %v", tlsApp["automation"])
	}
	certs := asMap(t, tlsApp["certificates"], "apps.tls.certificates")
	loadFiles := asSlice(t, certs["load_files"], "certificates.load_files")
	if len(loadFiles) != 1 {
		t.Fatalf("expected 1 provided TLS cert/key entry, got %d", len(loadFiles))
	}
	lf0 := asMap(t, loadFiles[0], "load_files[0]")
	if lf0["certificate"] != "/etc/anvil-bench/edge/leaf.crt" || lf0["key"] != "/etc/anvil-bench/edge/leaf.key" {
		t.Fatalf("unexpected provided TLS cert/key: %v", lf0)
	}

	// 6. Origin proxy path mux with preserve_identity gating
	originSrv := asMap(t, servers[ServerNameOriginProxy], "servers.anvil_connect_origin_proxy")
	originRoutes := asSlice(t, originSrv["routes"], "origin_proxy.routes")
	if len(originRoutes) != 4 { // 3 routes + 404 catch-all
		t.Fatalf("expected 4 origin_proxy routes, got %d", len(originRoutes))
	}
	// Verify /healthz (preserve_identity=false) strips X-Anvil-Connect-Identity,
	// while /api/v1/* and / (preserve_identity=true) do not strip it, and "/" is last before 404.
	var routeOrder []string
	foundHealthz, foundAPI, foundRoot := false, false, false
	for _, rawRoute := range originRoutes[:3] {
		rt := asMap(t, rawRoute, "origin route")
		m0 := asMap(t, asSlice(t, rt["match"], "match")[0], "match[0]")
		pathVal := asSlice(t, m0["path"], "path")[0].(string)
		routeOrder = append(routeOrder, pathVal)
		handles := asSlice(t, rt["handle"], "handle")
		switch pathVal {
		case "/healthz":
			foundHealthz = true
			if len(handles) != 2 {
				t.Fatalf("/healthz must have 2 handlers (strip + reverse_proxy), got %d", len(handles))
			}
			h0 := asMap(t, handles[0], "healthz.handle[0]")
			if h0["handler"] != "headers" {
				t.Fatalf("/healthz first handler must be headers, got %v", h0["handler"])
			}
			del := asSlice(t, asMap(t, h0["request"], "req")["delete"], "delete")
			if len(del) != 1 || del[0] != "X-Anvil-Connect-Identity" {
				t.Fatalf("/healthz must delete X-Anvil-Connect-Identity, got %v", del)
			}
		case "/api/v1/*":
			foundAPI = true
			if len(handles) != 1 {
				t.Fatalf("/api/v1/* (preserve_identity=true) must have 1 handler, got %d", len(handles))
			}
		case "/*":
			foundRoot = true
			if len(handles) != 1 {
				t.Fatalf("/* (preserve_identity=true) must have 1 handler, got %d", len(handles))
			}
		}
	}
	if !foundHealthz || !foundAPI || !foundRoot {
		t.Fatalf("missing expected origin_proxy routes: healthz=%v api=%v root=%v", foundHealthz, foundAPI, foundRoot)
	}
	if routeOrder[len(routeOrder)-1] != "/*" {
		t.Fatalf("expected catch-all \"/*\" to be ordered after more specific prefixes, got %v", routeOrder)
	}
}

func TestRenderCaddyJSON_DirectACMEMode(t *testing.T) {
	cfg := sampleDirectACMEConfig()
	raw, err := RenderCaddyJSON(cfg)
	if err != nil {
		t.Fatalf("RenderCaddyJSON(direct-acme) failed: %v", err)
	}
	doc := decodeJSONMap(t, raw)

	admin := asMap(t, doc["admin"], "admin")
	if admin["disabled"] != true {
		t.Fatalf("expected admin.disabled=true")
	}

	apps := asMap(t, doc["apps"], "apps")
	httpApp := asMap(t, apps["http"], "apps.http")
	if httpApp["grace_period"] != "15s" {
		t.Fatalf("expected grace_period=15s, got %v", httpApp["grace_period"])
	}

	servers := asMap(t, httpApp["servers"], "servers")
	edgeSrv := asMap(t, servers[ServerNameEdge], "servers.edge")
	listen := asSlice(t, edgeSrv["listen"], "listen")
	if len(listen) != 1 || listen[0] != ":443" {
		t.Fatalf("expected listen [:443], got %v", listen)
	}
	autoHTTPS := asMap(t, edgeSrv["automatic_https"], "automatic_https")
	if autoHTTPS["disable"] != false || autoHTTPS["disable_redirects"] != false {
		t.Fatalf("expected automatic_https enabled in direct-acme mode, got %v", autoHTTPS)
	}

	// Route 0: 23-header anti-spoof scrub; Route 1: direct-acme Cf-Connecting-Ip scrub
	routes := asSlice(t, edgeSrv["routes"], "routes")
	r0 := asMap(t, routes[0], "routes[0]")
	del0 := asSlice(t, asMap(t, asMap(t, asSlice(t, r0["handle"], "h")[0], "h0")["request"], "req")["delete"], "delete")
	if len(del0) != 23 {
		t.Fatalf("expected 23 anti-spoof headers in direct-acme mode, got %d", len(del0))
	}

	r1 := asMap(t, routes[1], "routes[1]")
	del1 := asSlice(t, asMap(t, asMap(t, asSlice(t, r1["handle"], "h")[0], "h0")["request"], "req")["delete"], "delete")
	if len(del1) != 1 || del1[0] != "Cf-Connecting-Ip" {
		t.Fatalf("expected direct-acme route[1] to strip Cf-Connecting-Ip, got %v", del1)
	}

	// TLS automation policy with sorted subjects and acme issuer
	tlsApp := asMap(t, apps["tls"], "apps.tls")
	if tlsApp["certificates"] != nil {
		t.Fatalf("expected no static load_files in direct-acme mode, got %v", tlsApp["certificates"])
	}
	automation := asMap(t, tlsApp["automation"], "apps.tls.automation")
	policies := asSlice(t, automation["policies"], "automation.policies")
	if len(policies) != 1 {
		t.Fatalf("expected 1 ACME automation policy, got %d", len(policies))
	}
	p0 := asMap(t, policies[0], "policies[0]")
	subjects := asSlice(t, p0["subjects"], "policies[0].subjects")
	if len(subjects) != 2 || subjects[0] != "auth.example.test" || subjects[1] != "bench.example.test" {
		t.Fatalf("expected sorted ACME subjects [auth.example.test bench.example.test], got %v", subjects)
	}
	issuers := asSlice(t, p0["issuers"], "policies[0].issuers")
	i0 := asMap(t, issuers[0], "issuers[0]")
	if i0["module"] != "acme" || i0["email"] != "operator@example.test" {
		t.Fatalf("unexpected ACME issuer: %v", i0)
	}
}

func TestRenderCaddyJSON_Determinism(t *testing.T) {
	cfgA := sampleCloudflareConfig()
	cfgA.PublicHosts = []string{"portal.example.test", "bench.example.test", "bench.example.test"}
	cfgA.WebSocketPaths = []string{"/chord/*", "/chord"}
	cfgA.OriginProxy.Routes = []OriginProxyRoute{
		{PathPrefix: "/", Upstream: "127.0.0.1:18470", PreserveIdentity: true},
		{PathPrefix: "/healthz", Upstream: "127.0.0.1:18468"},
		{PathPrefix: "/api/v1/*", Upstream: "127.0.0.1:18468", PreserveIdentity: true},
	}

	cfgB := sampleCloudflareConfig()
	cfgB.PublicHosts = []string{"bench.example.test", "portal.example.test"}
	cfgB.WebSocketPaths = []string{"/chord", "/chord/*"}
	cfgB.OriginProxy.Routes = []OriginProxyRoute{
		{PathPrefix: "/api/v1/*", Upstream: "127.0.0.1:18468", PreserveIdentity: true},
		{PathPrefix: "/", Upstream: "127.0.0.1:18470", PreserveIdentity: true},
		{PathPrefix: "/healthz", Upstream: "127.0.0.1:18468"},
	}

	outA, err := RenderCaddyJSON(cfgA)
	if err != nil {
		t.Fatalf("RenderCaddyJSON(cfgA) failed: %v", err)
	}
	outB, err := RenderCaddyJSON(cfgB)
	if err != nil {
		t.Fatalf("RenderCaddyJSON(cfgB) failed: %v", err)
	}
	if !bytes.Equal(outA, outB) {
		t.Fatalf("rendered Caddy JSON is not deterministic across equivalent input orderings")
	}
}

func TestRenderCaddyJSON_FailClosedValidation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*CaddyConfig)
		substr string
	}{
		{
			name: "direct-acme rejects trust_cf_connecting_ip_on_loopback=true",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TrustCFConnectingIPOnLoopback = true
			},
			substr: "trust_cf_connecting_ip_on_loopback",
		},
		{
			name: "cloudflare rejects empty cert_file",
			mutate: func(c *CaddyConfig) {
				c.TLS.CertFile = ""
			},
			substr: "tls.cert_file",
		},
		{
			name: "cloudflare rejects relative cert_file",
			mutate: func(c *CaddyConfig) {
				c.TLS.CertFile = "relative/leaf.crt"
			},
			substr: "absolute",
		},
		{
			name: "cloudflare rejects empty key_file",
			mutate: func(c *CaddyConfig) {
				c.TLS.KeyFile = ""
			},
			substr: "tls.key_file",
		},
		{
			name: "cloudflare rejects relative key_file",
			mutate: func(c *CaddyConfig) {
				c.TLS.KeyFile = "leaf.key"
			},
			substr: "absolute",
		},
		{
			name: "cloudflare rejects parent traversal in cert_file",
			mutate: func(c *CaddyConfig) {
				c.TLS.CertFile = "/etc/anvil-bench/../secret.crt"
			},
			substr: "parent traversal",
		},
		{
			name: "cloudflare rejects non-loopback listen",
			mutate: func(c *CaddyConfig) {
				c.Listen = "0.0.0.0:19443"
			},
			substr: "loopback",
		},
		{
			name: "direct-acme rejects provided cert_file",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TLS.CertFile = "/etc/anvil-bench/edge/leaf.crt"
			},
			substr: "must be empty in direct-acme",
		},
		{
			name: "direct-acme rejects non-443 port",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.Listen = ":8443"
			},
			substr: "443",
		},
		{
			name: "direct-acme rejects non-https acme_ca",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TLS.ACMECA = "http://acme.example.test/dir"
			},
			substr: "https URL",
		},
		{
			name: "direct-acme rejects hostless acme_ca URL",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TLS.ACMECA = "https://:443/directory"
			},
			substr: "tls.acme_ca",
		},
		{
			name: "direct-acme rejects acme_ca with out-of-range port",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TLS.ACMECA = "https://acme.example.test:99999/directory"
			},
			substr: "port",
		},
		{
			name: "direct-acme rejects acme_ca with port zero",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TLS.ACMECA = "https://acme.example.test:0/directory"
			},
			substr: "port",
		},
		{
			name: "direct-acme rejects acme_ca with empty port colon",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TLS.ACMECA = "https://acme.example.test:/directory"
			},
			substr: "port",
		},
		{
			name: "direct-acme rejects bare @ acme_email",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TLS.ACMEEmail = "@"
			},
			substr: "tls.acme_email",
		},
		{
			name: "direct-acme rejects missing domain acme_email",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TLS.ACMEEmail = "operator@"
			},
			substr: "tls.acme_email",
		},
		{
			name: "direct-acme rejects display-name acme_email",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TLS.ACMEEmail = "Operator <operator@example.test>"
			},
			substr: "tls.acme_email",
		},
		{
			name: "direct-acme rejects single-label domain acme_email",
			mutate: func(c *CaddyConfig) {
				*c = sampleDirectACMEConfig()
				c.TLS.ACMEEmail = "operator@localhost"
			},
			substr: "tls.acme_email",
		},
		{
			name: "duplicate origin_proxy catch-all / and /* rejected",
			mutate: func(c *CaddyConfig) {
				c.OriginProxy.Routes = append(c.OriginProxy.Routes, OriginProxyRoute{
					PathPrefix: "/*",
					Upstream:   "127.0.0.1:18470",
				})
			},
			substr: "duplicate",
		},
		{
			name: "unknown mode rejected",
			mutate: func(c *CaddyConfig) {
				c.Mode = "custom"
			},
			substr: "unsupported edge mode",
		},
		{
			name: "empty public_hosts rejected",
			mutate: func(c *CaddyConfig) {
				c.PublicHosts = nil
			},
			substr: "public_hosts",
		},
		{
			name: "relative connect_ingress_socket rejected",
			mutate: func(c *CaddyConfig) {
				c.ConnectIngressSocket = "ingress.sock"
			},
			substr: "connect_ingress_socket",
		},
		{
			name: "root websocket path rejected",
			mutate: func(c *CaddyConfig) {
				c.WebSocketPaths = []string{"/*"}
			},
			substr: "non-root prefix",
		},
		{
			name: "non-loopback origin_proxy listen rejected",
			mutate: func(c *CaddyConfig) {
				c.OriginProxy.Listen = "0.0.0.0:18471"
			},
			substr: "loopback",
		},
		{
			name: "duplicate origin_proxy path rejected",
			mutate: func(c *CaddyConfig) {
				c.OriginProxy.Routes = append(c.OriginProxy.Routes, OriginProxyRoute{
					PathPrefix: "/healthz",
					Upstream:   "127.0.0.1:18468",
				})
			},
			substr: "duplicate",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := sampleCloudflareConfig()
			tc.mutate(&cfg)
			_, err := RenderCaddyJSON(cfg)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.substr)
			}
			if !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("expected error containing %q, got %q", tc.substr, err.Error())
			}
		})
	}
}

func TestCaddyConfigFromManifest(t *testing.T) {
	m := &config.Manifest{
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
			VolumeSizeBytes:  17179869184,
			VolumeInodeLimit: 524288,
			TmpSizeBytes:     1073741824,
			MinHostFreeBytes: 21474836480,
			MaxSandboxes:     16,
		},
		Egress: config.EgressConfig{
			Transport:             config.EgressTransportUnixSocket,
			BindAddr:              "/run/anvil-bench/egress/egress.sock",
			AllowedPorts:          []int{80, 443},
			AllowDirectRegistries: false,
		},
		Runtime: config.RuntimeConfig{
			Adapter:        config.RuntimeAdapterPiRoam,
			SandboxBackend: config.SandboxBackendOpenShell,
			PortMin:        19000,
			PortMax:        19100,
			CPUs:           2,
			MemoryBytes:    4294967296,
		},
		AIEngines: config.AIEnginesConfig{
			RouterURL:        "http://127.0.0.1:8080/v1",
			DefaultModel:     "llm.primary",
			AutoEnrollMemory: true,
		},
		Backup: config.BackupConfig{
			Enabled:       true,
			Method:        config.BackupMethodRestic,
			Schedule:      "0 3 * * *",
			RetentionDays: 14,
			TargetDir:     "/var/backups/anvil-bench",
		},
	}

	cfg, err := CaddyConfigFromManifest(m, ManifestRenderOptions{
		ConnectIngressSocket: "/run/anvil-connect/ingress.sock",
		AuthUpstream:         "127.0.0.1:9091",
		TLS: TLSConfig{
			CertFile: "/etc/anvil-bench/edge/leaf.crt",
			KeyFile:  "/etc/anvil-bench/edge/leaf.key",
		},
	})
	if err != nil {
		t.Fatalf("CaddyConfigFromManifest failed: %v", err)
	}

	raw, err := RenderCaddyJSON(cfg)
	if err != nil {
		t.Fatalf("RenderCaddyJSON(from manifest) failed: %v", err)
	}
	if !strings.Contains(string(raw), `"bench.example.test"`) || !strings.Contains(string(raw), `"auth.example.test"`) {
		t.Fatalf("rendered JSON missing expected hosts")
	}
}

func edgeRoutes(t *testing.T, raw []byte) ([]interface{}, map[string]interface{}) {
	t.Helper()
	doc := decodeJSONMap(t, raw)
	servers := asMap(t, asMap(t, asMap(t, doc["apps"], "apps")["http"], "apps.http")["servers"], "servers")
	edgeSrv := asMap(t, servers[ServerNameEdge], "servers.edge")
	return asSlice(t, edgeSrv["routes"], "servers.edge.routes"), edgeSrv
}

func TestDefaultSingleOriginProxyConfig(t *testing.T) {
	cfg := DefaultSingleOriginProxyConfig("", "", "")
	if cfg.Listen != DefaultOriginProxyListen {
		t.Fatalf("expected default listen %q, got %q", DefaultOriginProxyListen, cfg.Listen)
	}
	api, proxy := DefaultBenchAPIUpstream, DefaultBenchProxyUpstream
	want := []OriginProxyRoute{
		{PathPrefix: "/api/v1*", Upstream: api, PreserveIdentity: true},
		{PathPrefix: "/assets/anvil-bench-*", Upstream: api, PreserveIdentity: false},
		{PathPrefix: "/_anvil*", Upstream: proxy, PreserveIdentity: true},
		{PathPrefix: "/_pi-roam*", Upstream: proxy, PreserveIdentity: true},
		{PathPrefix: "/chord*", Upstream: proxy, PreserveIdentity: true},
		{PathPrefix: "/_runtime*", Upstream: proxy, PreserveIdentity: true},
		{PathPrefix: "/*", Upstream: api, PreserveIdentity: true},
	}
	if len(cfg.Routes) != len(want) {
		t.Fatalf("expected %d routes, got %d", len(want), len(cfg.Routes))
	}
	for i := range want {
		if cfg.Routes[i] != want[i] {
			t.Fatalf("route %d: expected %+v, got %+v", i, want[i], cfg.Routes[i])
		}
	}

	custom := DefaultSingleOriginProxyConfig("127.0.0.1:28471", "unix//run/anvil-bench/api.sock", "[::1]:28470")
	if custom.Listen != "127.0.0.1:28471" || custom.Routes[0].Upstream != "unix//run/anvil-bench/api.sock" || custom.Routes[2].Upstream != "[::1]:28470" {
		t.Fatalf("expected explicit arguments to be honored, got %+v", custom)
	}

	// Render on bench.example.test and verify all 7 routes + 404 catch-all.
	caddyCfg := sampleCloudflareConfig()
	caddyCfg.OriginProxy = &cfg
	raw, err := RenderCaddyJSON(caddyCfg)
	if err != nil {
		t.Fatalf("RenderCaddyJSON(single-origin) failed: %v", err)
	}
	doc := decodeJSONMap(t, raw)
	servers := asMap(t, asMap(t, asMap(t, doc["apps"], "apps")["http"], "apps.http")["servers"], "servers")
	originSrv := asMap(t, servers[ServerNameOriginProxy], "origin_proxy")
	routes := asSlice(t, originSrv["routes"], "origin_proxy.routes")
	if len(routes) != 8 {
		t.Fatalf("expected 7 single-origin routes + 404 catch-all, got %d", len(routes))
	}
	wantByPath := make(map[string]OriginProxyRoute, len(want))
	for _, r := range want {
		wantByPath[r.PathPrefix] = r
	}
	var order []string
	for i, rawRoute := range routes[:7] {
		rt := asMap(t, rawRoute, "origin route")
		path := asSlice(t, asMap(t, asSlice(t, rt["match"], "match")[0], "match[0]")["path"], "path")[0].(string)
		order = append(order, path)
		exp, ok := wantByPath[path]
		if !ok {
			t.Fatalf("unexpected rendered origin route %d path %q", i, path)
		}
		delete(wantByPath, path)
		handles := asSlice(t, rt["handle"], "handle")
		proxyHandle := asMap(t, handles[len(handles)-1], "reverse_proxy")
		dial := asMap(t, asSlice(t, proxyHandle["upstreams"], "upstreams")[0], "upstream")["dial"]
		if dial != exp.Upstream {
			t.Fatalf("route %q: expected upstream %q, got %v", path, exp.Upstream, dial)
		}
		if exp.PreserveIdentity && len(handles) != 1 {
			t.Fatalf("route %q preserves identity and must have 1 handler, got %d", path, len(handles))
		}
		if !exp.PreserveIdentity {
			if len(handles) != 2 {
				t.Fatalf("route %q must strip identity before proxying, got %d handlers", path, len(handles))
			}
			del := asSlice(t, asMap(t, asMap(t, handles[0], "strip")["request"], "req")["delete"], "delete")
			if len(del) != 1 || del[0] != "X-Anvil-Connect-Identity" {
				t.Fatalf("route %q must delete X-Anvil-Connect-Identity, got %v", path, del)
			}
		}
	}
	if len(wantByPath) != 0 {
		t.Fatalf("missing rendered single-origin routes: %v", wantByPath)
	}
	if order[len(order)-1] != "/*" {
		t.Fatalf("expected catch-all /* last, got %v", order)
	}
	last := asMap(t, asSlice(t, asMap(t, routes[7], "404")["handle"], "handle")[0], "404 handle")
	if last["handler"] != "static_response" || last["status_code"] != float64(404) {
		t.Fatalf("expected final 404 catch-all, got %v", last)
	}
}

func TestValidateUpstreamDialLoopbackOnly(t *testing.T) {
	accepted := []string{
		"127.0.0.1:18468",
		"127.9.9.9:80",
		"[::1]:9091",
		"unix//run/anvil-bench/api.sock",
	}
	for _, dial := range accepted {
		if err := validateUpstreamDial("upstream", dial); err != nil {
			t.Fatalf("expected %q to be accepted, got %v", dial, err)
		}
	}
	rejected := []string{
		"",
		"localhost:9091",
		"LOCALHOST:9091",
		"bench.example.test:443",
		"router.example.ts.net:8080",
		"10.0.0.5:80",
		"100.64.0.10:80",
		"0.0.0.0:80",
		"[::]:80",
		"[fe80::1%eth0]:80",
		"127.0.0.1",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"127.0.0.1:080",
		"unix/relative.sock",
		"unix/run/anvil-bench/api.sock",
		"unix//run/../etc/shadow",
	}
	for _, dial := range rejected {
		if err := validateUpstreamDial("upstream", dial); err == nil {
			t.Fatalf("expected %q to fail closed", dial)
		}
	}

	// auth_upstream and every origin_proxy route upstream go through the
	// same check when rendering.
	cfg := sampleCloudflareConfig()
	cfg.AuthUpstream = "localhost:9091"
	if _, err := RenderCaddyJSON(cfg); err == nil || !strings.Contains(err.Error(), "auth_upstream") {
		t.Fatalf("expected auth_upstream localhost to fail closed, got %v", err)
	}
	cfg = sampleCloudflareConfig()
	single := DefaultSingleOriginProxyConfig("", "", "192.0.2.10:18470")
	cfg.OriginProxy = &single
	if _, err := RenderCaddyJSON(cfg); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected non-loopback origin_proxy upstream to fail closed, got %v", err)
	}
}

func TestRenderCaddyJSON_CFConnectingIPTrustOnLoopback(t *testing.T) {
	// cloudflare + trust=true: loopback Cf-Connecting-Ip -> X-Forwarded-For.
	raw, err := RenderCaddyJSON(sampleCloudflareConfig())
	if err != nil {
		t.Fatalf("RenderCaddyJSON failed: %v", err)
	}
	routes, edgeSrv := edgeRoutes(t, raw)

	// Fallback XFF from the anti-spoof scrub is kept.
	scrubSet := asMap(t, asMap(t, asMap(t, asSlice(t, asMap(t, routes[0], "r0")["handle"], "h")[0], "h0")["request"], "req")["set"], "set")
	if xff := asSlice(t, scrubSet["X-Forwarded-For"], "xff"); xff[0] != "{http.request.remote.host}" {
		t.Fatalf("expected {http.request.remote.host} fallback, got %v", xff)
	}

	r1 := asMap(t, routes[1], "routes[1]")
	m0 := asMap(t, asSlice(t, r1["match"], "routes[1].match")[0], "routes[1].match[0]")
	ranges := asSlice(t, asMap(t, m0["remote_ip"], "remote_ip")["ranges"], "ranges")
	if len(ranges) != 2 || ranges[0] != "127.0.0.1/8" || ranges[1] != "::1/128" {
		t.Fatalf("expected loopback remote_ip ranges, got %v", ranges)
	}
	hr := asMap(t, asMap(t, m0["header_regexp"], "header_regexp")["Cf-Connecting-Ip"], "Cf-Connecting-Ip")
	if hr["pattern"] != cfConnectingIPPattern {
		t.Fatalf("expected non-empty IP-shaped Cf-Connecting-Ip matcher, got %v", hr)
	}
	if r1["terminal"] == true {
		t.Fatal("Cf-Connecting-Ip propagation route must not be terminal")
	}
	set := asMap(t, asMap(t, asMap(t, asSlice(t, r1["handle"], "h")[0], "h0")["request"], "req")["set"], "set")
	xff := asSlice(t, set["X-Forwarded-For"], "xff")
	if len(xff) != 1 || xff[0] != "{http.request.header.Cf-Connecting-Ip}" {
		t.Fatalf("expected X-Forwarded-For={http.request.header.Cf-Connecting-Ip}, got %v", xff)
	}

	// After propagation, Cf-Connecting-Ip is deleted unconditionally so
	// malformed or untrusted values never reach Authelia or Connect.
	r2 := asMap(t, routes[2], "routes[2]")
	if r2["match"] != nil {
		t.Fatalf("Cf-Connecting-Ip delete must be unconditional, got match %v", r2["match"])
	}
	del2 := asSlice(t, asMap(t, asMap(t, asSlice(t, r2["handle"], "h")[0], "h0")["request"], "req")["delete"], "delete")
	if len(del2) != 1 || del2[0] != "Cf-Connecting-Ip" {
		t.Fatalf("expected unconditional Cf-Connecting-Ip delete after propagation, got %v", del2)
	}

	// Propagation and scrub precede the Authelia host route and Connect dispatch.
	r3 := asMap(t, routes[3], "routes[3]")
	if hosts := asSlice(t, asMap(t, asSlice(t, r3["match"], "m")[0], "m0")["host"], "host"); hosts[0] != "auth.example.test" {
		t.Fatalf("expected Authelia host route after Cf-Connecting-Ip handling, got %v", hosts)
	}

	tp := asMap(t, edgeSrv["trusted_proxies"], "trusted_proxies")
	if tp["source"] != "static" {
		t.Fatalf("expected static trusted_proxies, got %v", tp)
	}
	tpr := asSlice(t, tp["ranges"], "trusted_proxies.ranges")
	if len(tpr) != 2 || tpr[0] != "127.0.0.1/8" || tpr[1] != "::1/128" {
		t.Fatalf("expected loopback-only trusted proxies, got %v", tpr)
	}
	cih := asSlice(t, edgeSrv["client_ip_headers"], "client_ip_headers")
	if len(cih) != 1 || cih[0] != "Cf-Connecting-Ip" {
		t.Fatalf("expected client_ip_headers [Cf-Connecting-Ip], got %v", cih)
	}

	// cloudflare + trust=false and direct-acme: delete Cf-Connecting-Ip, no trust.
	untrusted := sampleCloudflareConfig()
	untrusted.TrustCFConnectingIPOnLoopback = false
	for name, cfg := range map[string]CaddyConfig{
		"cloudflare-untrusted": untrusted,
		"direct-acme":          sampleDirectACMEConfig(),
	} {
		raw, err := RenderCaddyJSON(cfg)
		if err != nil {
			t.Fatalf("%s: RenderCaddyJSON failed: %v", name, err)
		}
		routes, edgeSrv := edgeRoutes(t, raw)
		r1 := asMap(t, routes[1], "routes[1]")
		if r1["match"] != nil {
			t.Fatalf("%s: Cf-Connecting-Ip strip must apply unconditionally, got match %v", name, r1["match"])
		}
		del := asSlice(t, asMap(t, asMap(t, asSlice(t, r1["handle"], "h")[0], "h0")["request"], "req")["delete"], "delete")
		if len(del) != 1 || del[0] != "Cf-Connecting-Ip" {
			t.Fatalf("%s: expected Cf-Connecting-Ip delete, got %v", name, del)
		}
		if edgeSrv["trusted_proxies"] != nil || edgeSrv["client_ip_headers"] != nil {
			t.Fatalf("%s: expected no trusted proxies or client_ip_headers", name)
		}
		if strings.Contains(string(raw), "{http.request.header.Cf-Connecting-Ip}") || strings.Contains(string(raw), `"remote_ip"`) {
			t.Fatalf("%s: unexpected Cf-Connecting-Ip propagation", name)
		}
	}
}

func TestCaddyConfigFromManifestPropagatesCFTrust(t *testing.T) {
	m := sampleCloudflareManifest()
	m.Edge.TrustCFConnectingIPOnLoopback = false
	single := DefaultSingleOriginProxyConfig("", "", "")
	cfg, err := CaddyConfigFromManifest(m, ManifestRenderOptions{
		ConnectIngressSocket: "/run/anvil-connect/ingress.sock",
		AuthUpstream:         "127.0.0.1:9091",
		OriginProxy:          &single,
		TLS: TLSConfig{
			CertFile: "/etc/anvil-bench/edge/leaf.crt",
			KeyFile:  "/etc/anvil-bench/edge/leaf.key",
		},
	})
	if err != nil {
		t.Fatalf("CaddyConfigFromManifest failed: %v", err)
	}
	raw, err := RenderCaddyJSON(cfg)
	if err != nil {
		t.Fatalf("RenderCaddyJSON failed: %v", err)
	}
	if strings.Contains(string(raw), "{http.request.header.Cf-Connecting-Ip}") {
		t.Fatal("trust=false manifest must not propagate Cf-Connecting-Ip")
	}

	m.Edge.TrustCFConnectingIPOnLoopback = true
	cfg, err = CaddyConfigFromManifest(m, ManifestRenderOptions{
		ConnectIngressSocket: "/run/anvil-connect/ingress.sock",
		TLS: TLSConfig{
			CertFile: "/etc/anvil-bench/edge/leaf.crt",
			KeyFile:  "/etc/anvil-bench/edge/leaf.key",
		},
	})
	if err != nil {
		t.Fatalf("CaddyConfigFromManifest(trust) failed: %v", err)
	}
	raw, err = RenderCaddyJSON(cfg)
	if err != nil {
		t.Fatalf("RenderCaddyJSON(trust) failed: %v", err)
	}
	if !strings.Contains(string(raw), "{http.request.header.Cf-Connecting-Ip}") {
		t.Fatal("trust=true manifest must propagate loopback Cf-Connecting-Ip")
	}
}
