package edge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/fakoli/anvil-bench/internal/config"
)

// Cloudflare Tunnel planner and systemd credential defaults.
const (
	DefaultCloudflareCatchAllService = "http_status:404"
	DefaultCloudflaredBinaryPath     = "/usr/bin/cloudflared"
	DefaultCloudflaredUser           = "cloudflared"
	DefaultCloudflaredGroup          = "cloudflared"
	DefaultCloudflareDNSType         = "CNAME"
	CloudflareTunnelDomainSuffix     = ".cfargotunnel.com"
)

// Sentinel errors for fail-closed Cloudflare planning and credential wiring.
var (
	ErrCloudflareModeRequired = errors.New("edge: cloudflare planner requires edge.mode == \"cloudflare\"")
	ErrNoTLSVerifyForbidden   = errors.New("edge: cloudflare originRequest.noTLSVerify must be false")
	ErrHostOutsideZone        = errors.New("edge: hostname falls outside declared cloudflare zone_name")
	ErrRawTokenRejected       = errors.New("edge: raw tunnel token values are forbidden; use a systemd LoadCredential name")
)

var (
	reCredentialName = regexp.MustCompile(config.PatternTokenCredential)
	reHexSecret      = regexp.MustCompile(`^[0-9a-fA-F]{40,}$`)
	reBase64Token    = regexp.MustCompile(`^[A-Za-z0-9+/_=-]{40,}$`)
	reJWTToken       = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	reSystemdUser    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// CloudflareOriginRequest configures TLS verification between cloudflared and
// the local Caddy edge listener.
type CloudflareOriginRequest struct {
	CAPool           string `json:"caPool"`
	NoTLSVerify      bool   `json:"noTLSVerify"`
	OriginServerName string `json:"originServerName"`
}

// CloudflareIngressRule represents a single Cloudflare Tunnel ingress entry.
type CloudflareIngressRule struct {
	Hostname      string                   `json:"hostname,omitempty"`
	Path          string                   `json:"path,omitempty"`
	Service       string                   `json:"service"`
	OriginRequest *CloudflareOriginRequest `json:"originRequest,omitempty"`
}

// CloudflareDNSRecord represents a DNS record in the Cloudflare zone.
type CloudflareDNSRecord struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	Comment string `json:"comment,omitempty"`
}

// CloudflareState represents an existing Cloudflare Tunnel + DNS snapshot
// against which declarative diffs are planned.
type CloudflareState struct {
	Ingress      []CloudflareIngressRule `json:"ingress"`
	DNSRecords   []CloudflareDNSRecord   `json:"dns_records"`
	ManagedHosts []string                `json:"managed_hosts,omitempty"`
}

// CloudflarePlanOptions controls declarative Cloudflare Tunnel planning.
type CloudflarePlanOptions struct {
	// RetireOrphans mirrors --retire-orphans: previously managed hosts removed
	// from the manifest are retired only when true; otherwise they are retained
	// and reported in RetainedOrphans.
	RetireOrphans bool
	// ExtraHosts declares additional managed hostnames to publish alongside the
	// manifest's public_origin (and auth_origin in bundled-connect mode).
	ExtraHosts []string
	// IncludeAuthOrigin forces inclusion of identity.auth_origin even in
	// shared-connect mode.
	IncludeAuthOrigin bool
	// ExcludeAuthOrigin omits identity.auth_origin even in bundled-connect mode.
	ExcludeAuthOrigin bool
	// OriginService overrides the default "https://<caddy_listen>" origin target.
	OriginService string
	// OriginServerName overrides the per-host TLS SNI verification name. When
	// empty, each ingress rule sets originServerName to its own hostname.
	OriginServerName string
	// NoTLSVerify must always remain false; setting true fails closed.
	NoTLSVerify bool
}

// CloudflarePlan captures the deterministic diff and resulting Cloudflare
// Tunnel ingress and DNS CNAME configuration.
type CloudflarePlan struct {
	AccountID               string                  `json:"account_id"`
	ZoneName                string                  `json:"zone_name"`
	TunnelID                string                  `json:"tunnel_id"`
	TunnelTarget            string                  `json:"tunnel_target"`
	RetireOrphans           bool                    `json:"retire_orphans"`
	IngressChanged          bool                    `json:"ingress_changed"`
	DesiredHosts            []string                `json:"desired_hosts"`
	AddedHosts              []string                `json:"added_hosts"`
	UpdatedHosts            []string                `json:"updated_hosts"`
	UnchangedHosts          []string                `json:"unchanged_hosts"`
	RetiredHosts            []string                `json:"retired_hosts"`
	RetainedOrphans         []string                `json:"retained_orphans"`
	PreservedUnrelatedHosts []string                `json:"preserved_unrelated_hosts"`
	Ingress                 []CloudflareIngressRule `json:"ingress"`
	DNSUpserts              []CloudflareDNSRecord   `json:"dns_upserts"`
	DNSDeletes              []CloudflareDNSRecord   `json:"dns_deletes"`
	DNSRetainedOrphans      []CloudflareDNSRecord   `json:"dns_retained_orphans"`
	DNSRecords              []CloudflareDNSRecord   `json:"dns_records"`
}

// HasChanges reports whether applying the plan would mutate any ingress rule
// or DNS record.
func (p *CloudflarePlan) HasChanges() bool {
	if p == nil {
		return false
	}
	return p.IngressChanged ||
		len(p.DNSUpserts) > 0 ||
		len(p.DNSDeletes) > 0
}

// MarshalTunnelConfigJSON renders the deterministic Cloudflare Tunnel API
// configuration document containing the planned ingress list.
func (p *CloudflarePlan) MarshalTunnelConfigJSON() ([]byte, error) {
	if p == nil {
		return nil, errors.New("edge: cloudflare plan must not be nil")
	}
	if len(p.Ingress) == 0 || !isCatchAll404Rule(p.Ingress[len(p.Ingress)-1]) {
		return nil, errors.New("edge: cloudflare ingress must terminate with http_status:404 catch-all")
	}
	payload := struct {
		Config struct {
			Ingress []CloudflareIngressRule `json:"ingress"`
		} `json:"config"`
	}{}
	payload.Config.Ingress = p.Ingress
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("edge: marshal cloudflare tunnel config: %w", err)
	}
	return append(raw, '\n'), nil
}

// ValidateCloudflareOriginRequest enforces verified local origin TLS settings:
// caPool must be a safe absolute path, noTLSVerify must be false, and
// originServerName must be a valid non-empty hostname.
func ValidateCloudflareOriginRequest(req *CloudflareOriginRequest) error {
	if req == nil {
		return errors.New("edge: cloudflare originRequest must not be nil")
	}
	if req.NoTLSVerify {
		return ErrNoTLSVerifyForbidden
	}
	if err := validateAbsoluteSafePath("cloudflare.originRequest.caPool", req.CAPool); err != nil {
		return err
	}
	sni := strings.ToLower(strings.TrimSpace(req.OriginServerName))
	if err := validateHostname("cloudflare.originRequest.originServerName", sni); err != nil {
		return err
	}
	return nil
}

// ValidateHostInZone verifies that host is a valid hostname strictly within
// zoneName (either equal to zoneName or a subdomain of zoneName).
func ValidateHostInZone(host, zoneName string) error {
	h := strings.ToLower(strings.TrimSpace(host))
	z := strings.ToLower(strings.TrimSpace(zoneName))
	if err := validateHostname("cloudflare.zone_name", z); err != nil {
		return err
	}
	if err := validateHostname("cloudflare.hostname", h); err != nil {
		return err
	}
	if h == z || strings.HasSuffix(h, "."+z) {
		return nil
	}
	return fmt.Errorf("%w: host %q is outside zone %q", ErrHostOutsideZone, h, z)
}

// PlanCloudflare computes a deterministic, fail-closed Cloudflare Tunnel
// ingress and DNS CNAME plan from a validated unified manifest and current
// Cloudflare state.
func PlanCloudflare(m *config.Manifest, current CloudflareState, opts CloudflarePlanOptions) (*CloudflarePlan, error) {
	if m == nil {
		return nil, errors.New("edge: manifest must not be nil")
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("edge: invalid manifest: %w", err)
	}
	if m.Edge.Mode != config.EdgeModeCloudflare || m.Edge.Cloudflare == nil {
		return nil, ErrCloudflareModeRequired
	}
	if opts.NoTLSVerify {
		return nil, ErrNoTLSVerifyForbidden
	}

	cf := m.Edge.Cloudflare
	zoneName := strings.ToLower(strings.TrimSpace(cf.ZoneName))
	if err := validateHostname("edge.cloudflare.zone_name", zoneName); err != nil {
		return nil, err
	}
	if err := validateAbsoluteSafePath("edge.cloudflare.ca_pool_path", cf.CAPoolPath); err != nil {
		return nil, err
	}
	if err := ValidateTokenCredentialName(cf.TokenCredentialName); err != nil {
		return nil, err
	}

	originService, err := resolveOriginService(m.Edge.CaddyListen, opts.OriginService)
	if err != nil {
		return nil, err
	}

	overrideSNI := strings.ToLower(strings.TrimSpace(opts.OriginServerName))
	if overrideSNI != "" {
		if err := validateHostname("cloudflare.originServerName", overrideSNI); err != nil {
			return nil, err
		}
	}

	desiredHosts, err := deriveDesiredCloudflareHosts(m, opts)
	if err != nil {
		return nil, err
	}
	for _, host := range desiredHosts {
		if err := ValidateHostInZone(host, zoneName); err != nil {
			return nil, err
		}
	}

	desiredSet := make(map[string]struct{}, len(desiredHosts))
	for _, h := range desiredHosts {
		desiredSet[h] = struct{}{}
	}

	managedSet := make(map[string]struct{}, len(current.ManagedHosts))
	for _, raw := range current.ManagedHosts {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" {
			continue
		}
		if err := ValidateHostInZone(h, zoneName); err != nil {
			return nil, err
		}
		managedSet[h] = struct{}{}
	}

	tunnelTarget := cf.TunnelID + CloudflareTunnelDomainSuffix

	// Build desired ingress rules and desired DNS CNAME records keyed by host.
	desiredRules := make(map[string]CloudflareIngressRule, len(desiredHosts))
	desiredDNS := make(map[string]CloudflareDNSRecord, len(desiredHosts))
	for _, host := range desiredHosts {
		sni := host
		if overrideSNI != "" {
			sni = overrideSNI
		}
		originReq := &CloudflareOriginRequest{
			CAPool:           cf.CAPoolPath,
			NoTLSVerify:      false,
			OriginServerName: sni,
		}
		if err := ValidateCloudflareOriginRequest(originReq); err != nil {
			return nil, err
		}
		desiredRules[host] = CloudflareIngressRule{
			Hostname:      host,
			Service:       originService,
			OriginRequest: originReq,
		}
		desiredDNS[host] = CloudflareDNSRecord{
			Type:    DefaultCloudflareDNSType,
			Name:    host,
			Content: tunnelTarget,
			Proxied: true,
			Comment: "managed-by:anvil-bench",
		}
	}

	plan := &CloudflarePlan{
		AccountID:               cf.AccountID,
		ZoneName:                zoneName,
		TunnelID:                cf.TunnelID,
		TunnelTarget:            tunnelTarget,
		RetireOrphans:           opts.RetireOrphans,
		DesiredHosts:            desiredHosts,
		AddedHosts:              []string{},
		UpdatedHosts:            []string{},
		UnchangedHosts:          []string{},
		RetiredHosts:            []string{},
		RetainedOrphans:         []string{},
		PreservedUnrelatedHosts: []string{},
		Ingress:                 []CloudflareIngressRule{},
		DNSUpserts:              []CloudflareDNSRecord{},
		DNSDeletes:              []CloudflareDNSRecord{},
		DNSRetainedOrphans:      []CloudflareDNSRecord{},
		DNSRecords:              []CloudflareDNSRecord{},
	}

	// Classify orphan hosts once from managedSet \ desiredSet.
	for host := range managedSet {
		if _, isDesired := desiredSet[host]; isDesired {
			continue
		}
		if opts.RetireOrphans {
			plan.RetiredHosts = append(plan.RetiredHosts, host)
		} else {
			plan.RetainedOrphans = append(plan.RetainedOrphans, host)
		}
	}

	// Track existing host-wide desired rules, preserve unrelated rules and
	// non-wildcard positions, and ensure exact-host managed rules always
	// precede wildcard/fallback rules.
	existingHostRules := make(map[string]CloudflareIngressRule)
	emittedDesired := make(map[string]bool, len(desiredHosts))
	preservedUnrelatedSeen := make(map[string]struct{})
	var headRules []CloudflareIngressRule
	var wildcardTail []CloudflareIngressRule
	seenWildcard := false

	appendPreserved := func(r CloudflareIngressRule) {
		if isWildcardOrFallbackRule(r) {
			seenWildcard = true
		}
		if seenWildcard {
			wildcardTail = append(wildcardTail, r)
		} else {
			headRules = append(headRules, r)
		}
	}

	for _, rule := range current.Ingress {
		// Strip existing catch-all rules; we always append http_status:404 strictly last.
		if isCatchAllRule(rule) {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(rule.Hostname))
		if host == "" {
			// Path-only fallback rule: preserve untouched in wildcard/fallback tail.
			appendPreserved(cloneIngressRule(rule))
			continue
		}
		if _, isDesired := desiredSet[host]; isDesired {
			if rule.Path != "" {
				// Keep preserved path-scoped rules strictly ahead of their
				// corresponding host-wide desired rule (never shadowed behind it
				// in wildcardTail).
				if !emittedDesired[host] {
					headRules = append(headRules, cloneIngressRule(rule))
				} else {
					appendPreserved(cloneIngressRule(rule))
				}
				continue
			}
			if _, seen := existingHostRules[host]; !seen {
				existingHostRules[host] = rule
				// Keep in place only if not shadowed by an earlier wildcard/fallback rule.
				if !seenWildcard {
					headRules = append(headRules, desiredRules[host])
					emittedDesired[host] = true
				}
			}
			continue
		}
		if _, isManaged := managedSet[host]; isManaged {
			if rule.Path != "" {
				// Never retire unrelated path-scoped rules on a managed host.
				appendPreserved(cloneIngressRule(rule))
				continue
			}
			// Host-wide previously managed orphan rule.
			if !opts.RetireOrphans {
				if _, err := resolveOriginService("", rule.Service); err != nil {
					return nil, err
				}
				if err := ValidateCloudflareOriginRequest(rule.OriginRequest); err != nil {
					return nil, err
				}
				appendPreserved(cloneIngressRule(rule))
			}
			continue
		}
		// Unrelated existing ingress rule: preserve untouched.
		appendPreserved(cloneIngressRule(rule))
		if _, seen := preservedUnrelatedSeen[host]; !seen {
			preservedUnrelatedSeen[host] = struct{}{}
			plan.PreservedUnrelatedHosts = append(plan.PreservedUnrelatedHosts, host)
		}
	}

	// Emit remaining desired managed rules (newly added or previously shadowed
	// by a wildcard) before wildcardTail so exact-host rules are never shadowed.
	plan.Ingress = append(plan.Ingress, headRules...)
	for _, host := range desiredHosts {
		desired := desiredRules[host]
		existing, existed := existingHostRules[host]
		if !existed {
			plan.AddedHosts = append(plan.AddedHosts, host)
		} else if ingressRulesEqual(existing, desired) {
			plan.UnchangedHosts = append(plan.UnchangedHosts, host)
		} else {
			plan.UpdatedHosts = append(plan.UpdatedHosts, host)
		}
		if !emittedDesired[host] {
			plan.Ingress = append(plan.Ingress, desired)
		}
	}
	plan.Ingress = append(plan.Ingress, wildcardTail...)

	// Guarantee http_status:404 catch-all is strictly last.
	plan.Ingress = append(plan.Ingress, CloudflareIngressRule{
		Service: DefaultCloudflareCatchAllService,
	})
	plan.IngressChanged = !ingressSlicesEqual(current.Ingress, plan.Ingress)

	// Track hostnames that still have at least one surviving ingress rule
	// (e.g., preserved path-scoped rules) so DNS reconciliation never deletes
	// CNAME records required by surviving routes.
	survivingIngressHosts := make(map[string]struct{}, len(plan.Ingress))
	for _, r := range plan.Ingress {
		if h := strings.ToLower(strings.TrimSpace(r.Hostname)); h != "" {
			survivingIngressHosts[h] = struct{}{}
		}
	}

	// Plan DNS CNAME records while preserving unrelated records untouched.
	existingDNSByName := make(map[string]CloudflareDNSRecord)
	for _, rec := range current.DNSRecords {
		name := strings.ToLower(strings.TrimSpace(rec.Name))
		if _, isDesired := desiredSet[name]; isDesired && strings.EqualFold(rec.Type, DefaultCloudflareDNSType) {
			existingDNSByName[name] = rec
			continue
		}
		if _, isManaged := managedSet[name]; isManaged && strings.EqualFold(rec.Type, DefaultCloudflareDNSType) {
			if opts.RetireOrphans {
				if _, hasSurvivingIngress := survivingIngressHosts[name]; hasSurvivingIngress {
					plan.DNSRecords = append(plan.DNSRecords, rec)
				} else {
					plan.DNSDeletes = append(plan.DNSDeletes, rec)
				}
			} else {
				plan.DNSRetainedOrphans = append(plan.DNSRetainedOrphans, rec)
				plan.DNSRecords = append(plan.DNSRecords, rec)
			}
			continue
		}
		// Unrelated DNS record: preserve untouched.
		plan.DNSRecords = append(plan.DNSRecords, rec)
	}

	for _, host := range desiredHosts {
		desiredRec := desiredDNS[host]
		existingRec, existed := existingDNSByName[host]
		if !existed || !dnsRecordsEqual(existingRec, desiredRec) {
			plan.DNSUpserts = append(plan.DNSUpserts, desiredRec)
		}
		plan.DNSRecords = append(plan.DNSRecords, desiredRec)
	}

	sort.Strings(plan.AddedHosts)
	sort.Strings(plan.UpdatedHosts)
	sort.Strings(plan.UnchangedHosts)
	sort.Strings(plan.RetiredHosts)
	sort.Strings(plan.RetainedOrphans)
	sort.Strings(plan.PreservedUnrelatedHosts)
	sort.Slice(plan.DNSDeletes, func(i, j int) bool {
		return plan.DNSDeletes[i].Name < plan.DNSDeletes[j].Name
	})
	sort.Slice(plan.DNSRetainedOrphans, func(i, j int) bool {
		return plan.DNSRetainedOrphans[i].Name < plan.DNSRetainedOrphans[j].Name
	})

	return plan, nil
}

func deriveDesiredCloudflareHosts(m *config.Manifest, opts CloudflarePlanOptions) ([]string, error) {
	publicHost, err := hostFromHTTPSOrigin(m.PublicOrigin)
	if err != nil {
		return nil, fmt.Errorf("edge: invalid public_origin: %w", err)
	}
	rawHosts := []string{publicHost}

	includeAuth := opts.IncludeAuthOrigin || (m.Identity.Mode == config.IdentityModeBundledConnect && !opts.ExcludeAuthOrigin)
	if includeAuth {
		authHost, err := hostFromHTTPSOrigin(m.Identity.AuthOrigin)
		if err != nil {
			return nil, fmt.Errorf("edge: invalid identity.auth_origin: %w", err)
		}
		rawHosts = append(rawHosts, authHost)
	}
	rawHosts = append(rawHosts, opts.ExtraHosts...)

	return normalizeHosts("cloudflare.hosts", rawHosts)
}

func resolveOriginService(caddyListen, override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		svc := strings.TrimSpace(override)
		if !strings.HasPrefix(svc, "https://") {
			return "", fmt.Errorf("edge: cloudflare origin service %q must use https://", svc)
		}
		hostPort := strings.TrimPrefix(svc, "https://")
		if err := validateEdgeListen(config.EdgeModeCloudflare, hostPort); err != nil {
			return "", err
		}
		return svc, nil
	}

	listen := strings.TrimSpace(caddyListen)
	if err := validateEdgeListen(config.EdgeModeCloudflare, listen); err != nil {
		return "", err
	}
	return "https://" + listen, nil
}

func isCatchAllRule(r CloudflareIngressRule) bool {
	return strings.TrimSpace(r.Hostname) == "" && strings.TrimSpace(r.Path) == ""
}

func isCatchAll404Rule(r CloudflareIngressRule) bool {
	return isCatchAllRule(r) && r.Service == DefaultCloudflareCatchAllService
}

func isWildcardOrFallbackRule(r CloudflareIngressRule) bool {
	h := strings.TrimSpace(r.Hostname)
	return h == "" || strings.Contains(h, "*")
}

func ingressSlicesEqual(a, b []CloudflareIngressRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !ingressRulesEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

func cloneIngressRule(r CloudflareIngressRule) CloudflareIngressRule {
	out := r
	if r.OriginRequest != nil {
		cp := *r.OriginRequest
		out.OriginRequest = &cp
	}
	return out
}

func ingressRulesEqual(a, b CloudflareIngressRule) bool {
	if strings.ToLower(strings.TrimSpace(a.Hostname)) != strings.ToLower(strings.TrimSpace(b.Hostname)) {
		return false
	}
	if a.Path != b.Path || a.Service != b.Service {
		return false
	}
	if (a.OriginRequest == nil) != (b.OriginRequest == nil) {
		return false
	}
	if a.OriginRequest == nil {
		return true
	}
	return a.OriginRequest.CAPool == b.OriginRequest.CAPool &&
		a.OriginRequest.NoTLSVerify == b.OriginRequest.NoTLSVerify &&
		strings.EqualFold(a.OriginRequest.OriginServerName, b.OriginRequest.OriginServerName)
}

func dnsRecordsEqual(a, b CloudflareDNSRecord) bool {
	return strings.EqualFold(a.Type, b.Type) &&
		strings.EqualFold(a.Name, b.Name) &&
		strings.EqualFold(a.Content, b.Content) &&
		a.Proxied == b.Proxied
}

// --- Systemd LoadCredential wiring for cloudflared ---

// CloudflaredSystemdConfig defines the non-secret parameters for rendering a
// hardened cloudflared systemd unit backed by LoadCredential.
type CloudflaredSystemdConfig struct {
	TokenCredentialName string
	CredentialFilePath  string
	BinaryPath          string
	User                string
	Group               string
	MetricsListen       string
}

// CloudflaredSystemdConfigFromManifest derives a CloudflaredSystemdConfig from
// a validated unified manifest and a 0600 root-owned credential file path.
func CloudflaredSystemdConfigFromManifest(m *config.Manifest, credentialFilePath string) (CloudflaredSystemdConfig, error) {
	if m == nil {
		return CloudflaredSystemdConfig{}, errors.New("edge: manifest must not be nil")
	}
	if err := m.Validate(); err != nil {
		return CloudflaredSystemdConfig{}, fmt.Errorf("edge: invalid manifest: %w", err)
	}
	if m.Edge.Mode != config.EdgeModeCloudflare || m.Edge.Cloudflare == nil {
		return CloudflaredSystemdConfig{}, ErrCloudflareModeRequired
	}
	return CloudflaredSystemdConfig{
		TokenCredentialName: m.Edge.Cloudflare.TokenCredentialName,
		CredentialFilePath:  credentialFilePath,
		BinaryPath:          DefaultCloudflaredBinaryPath,
		User:                DefaultCloudflaredUser,
		Group:               DefaultCloudflaredGroup,
	}, nil
}

// ValidateTokenCredentialName validates that name is a safe systemd
// LoadCredential identifier and rejects raw token-shaped values (JWTs,
// base64/hex tunnel tokens, or whitespace/control characters).
func ValidateTokenCredentialName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed != name {
		return errors.New("edge: token_credential_name must be non-empty without surrounding whitespace")
	}
	if looksLikeRawToken(trimmed) {
		return fmt.Errorf("%w: %q", ErrRawTokenRejected, redactedPreview(trimmed))
	}
	if !reCredentialName.MatchString(trimmed) {
		return fmt.Errorf("edge: token_credential_name %q must match %s", trimmed, config.PatternTokenCredential)
	}
	if trimmed == "." || trimmed == ".." || strings.Contains(trimmed, "..") {
		return fmt.Errorf("edge: token_credential_name %q must not contain path traversal", trimmed)
	}
	return nil
}

// looksLikeRawToken detects common Cloudflare tunnel tokens (base64-encoded
// JSON blobs starting with "eyJ"), JWTs, long hex strings, or strings with
// base64 padding/delimiters.
func looksLikeRawToken(s string) bool {
	if strings.HasPrefix(s, "eyJ") && len(s) >= 20 {
		return true
	}
	if reJWTToken.MatchString(s) {
		return true
	}
	if reHexSecret.MatchString(s) {
		return true
	}
	if strings.ContainsAny(s, "=+/\n\r\t ") {
		return true
	}
	if len(s) >= 40 && reBase64Token.MatchString(s) && !strings.Contains(s, "-") {
		return true
	}
	return false
}

func redactedPreview(s string) string {
	if len(s) <= 8 {
		return "<redacted>"
	}
	return s[:4] + "...<redacted>"
}

// execArgContainsRawToken inspects an ExecStart CLI argument for raw tunnel
// tokens while permitting legitimate binary and %d/<credential> paths.
func execArgContainsRawToken(arg string) bool {
	if strings.HasPrefix(arg, "--") {
		if _, val, ok := strings.Cut(arg, "="); ok {
			return execArgContainsRawToken(val)
		}
		return false
	}
	if strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "%d/") {
		for _, seg := range strings.Split(arg, "/") {
			if seg != "" && looksLikeRawToken(seg) {
				return true
			}
		}
		return false
	}
	return looksLikeRawToken(arg)
}

// RenderCloudflaredSystemdUnit renders a hardened systemd service unit for
// cloudflared that supplies the tunnel token exclusively via LoadCredential
// and --token-file %d/<token_credential_name> (zero token exposure in CLI
// flags, ExecStart, or environment variables).
func RenderCloudflaredSystemdUnit(cfg CloudflaredSystemdConfig) (string, error) {
	if err := ValidateTokenCredentialName(cfg.TokenCredentialName); err != nil {
		return "", err
	}
	if err := validateAbsoluteSafePath("credential_file_path", cfg.CredentialFilePath); err != nil {
		return "", err
	}
	for _, seg := range strings.Split(cfg.CredentialFilePath, "/") {
		if seg != "" && looksLikeRawToken(seg) {
			return "", fmt.Errorf("%w: credential_file_path contains token-shaped segment", ErrRawTokenRejected)
		}
	}

	binaryPath := strings.TrimSpace(cfg.BinaryPath)
	if binaryPath == "" {
		binaryPath = DefaultCloudflaredBinaryPath
	}
	if err := validateAbsoluteSafePath("binary_path", binaryPath); err != nil {
		return "", err
	}

	user := strings.TrimSpace(cfg.User)
	if user == "" {
		user = DefaultCloudflaredUser
	}
	if !reSystemdUser.MatchString(user) {
		return "", fmt.Errorf("edge: invalid systemd user %q", user)
	}

	group := strings.TrimSpace(cfg.Group)
	if group == "" {
		group = DefaultCloudflaredGroup
	}
	if !reSystemdUser.MatchString(group) {
		return "", fmt.Errorf("edge: invalid systemd group %q", group)
	}

	execArgs := []string{
		binaryPath,
		"tunnel",
		"--no-autoupdate",
	}

	if metrics := strings.TrimSpace(cfg.MetricsListen); metrics != "" {
		host, portStr, err := net.SplitHostPort(metrics)
		if err != nil {
			return "", fmt.Errorf("edge: invalid metrics_listen %q: %w", metrics, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("edge: invalid metrics_listen port in %q", metrics)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", fmt.Errorf("edge: metrics_listen %q must bind a loopback address", metrics)
		}
		execArgs = append(execArgs, "--metrics", metrics)
	}

	execArgs = append(execArgs,
		"run",
		"--token-file",
		"%d/"+cfg.TokenCredentialName,
	)

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Anvil Bench Cloudflare Named Tunnel\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n")
	b.WriteString("\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "User=%s\n", user)
	fmt.Fprintf(&b, "Group=%s\n", group)
	fmt.Fprintf(&b, "LoadCredential=%s:%s\n", cfg.TokenCredentialName, cfg.CredentialFilePath)
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(execArgs, " "))
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=5s\n")
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("PrivateTmp=true\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("ProtectHome=true\n")
	b.WriteString("\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")

	unit := b.String()
	if err := ValidateCloudflaredUnitSecurity(unit); err != nil {
		return "", err
	}
	return unit, nil
}

// ValidateCloudflaredUnitSecurity verifies that a rendered cloudflared systemd
// unit uses LoadCredential + --token-file %d/<name> with matching credential
// names and contains zero raw tunnel tokens in CLI flags or environment directives.
func ValidateCloudflaredUnitSecurity(unit string) error {
	loadedCreds := make(map[string]struct{})
	var tokenFileCreds []string

	for _, rawLine := range strings.Split(unit, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "Environment=") || strings.HasPrefix(line, "EnvironmentFile=") {
			upper := strings.ToUpper(line)
			if strings.Contains(upper, "TOKEN") {
				return errors.New("edge: cloudflared unit must not pass tunnel tokens via environment variables")
			}
		}
		if strings.HasPrefix(line, "LoadCredential=") {
			val := strings.TrimPrefix(line, "LoadCredential=")
			name, path, ok := strings.Cut(val, ":")
			if !ok || ValidateTokenCredentialName(name) != nil || validateAbsoluteSafePath("LoadCredential", path) != nil {
				return fmt.Errorf("edge: invalid LoadCredential directive %q", line)
			}
			loadedCreds[name] = struct{}{}
		}
		if strings.HasPrefix(line, "ExecStart=") {
			cmd := strings.TrimPrefix(line, "ExecStart=")
			fields := strings.Fields(cmd)
			for i, tok := range fields {
				if tok == "--token" || strings.HasPrefix(tok, "--token=") {
					return errors.New("edge: cloudflared ExecStart must not pass --token on the command line")
				}
				if tok == "--token-file" {
					if i+1 >= len(fields) {
						return errors.New("edge: cloudflared --token-file flag requires %d/<name> argument")
					}
					credName, err := parseCredentialTokenFileArg(fields[i+1])
					if err != nil {
						return err
					}
					tokenFileCreds = append(tokenFileCreds, credName)
				} else if strings.HasPrefix(tok, "--token-file=") {
					credName, err := parseCredentialTokenFileArg(strings.TrimPrefix(tok, "--token-file="))
					if err != nil {
						return err
					}
					tokenFileCreds = append(tokenFileCreds, credName)
				}
				if execArgContainsRawToken(tok) {
					return ErrRawTokenRejected
				}
			}
		}
	}

	if len(loadedCreds) == 0 {
		return errors.New("edge: cloudflared unit must declare LoadCredential=<name>:<path>")
	}
	if len(tokenFileCreds) == 0 {
		return errors.New("edge: cloudflared ExecStart must pass --token-file %d/<name>")
	}
	for _, credName := range tokenFileCreds {
		if _, ok := loadedCreds[credName]; !ok {
			return fmt.Errorf("edge: cloudflared --token-file credential %q does not match any LoadCredential directive", credName)
		}
	}
	return nil
}

func parseCredentialTokenFileArg(arg string) (string, error) {
	if !strings.HasPrefix(arg, "%d/") {
		return "", fmt.Errorf("edge: cloudflared --token-file %q must reference %%d/<credential_name>", arg)
	}
	credName := strings.TrimPrefix(arg, "%d/")
	if err := ValidateTokenCredentialName(credName); err != nil {
		return "", fmt.Errorf("edge: invalid --token-file credential name: %w", err)
	}
	return credName, nil
}
