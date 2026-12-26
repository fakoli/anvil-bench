package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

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
	CloudflareManagedComment         = "managed-by:anvil-bench"

	// CredstoreEncryptedDir holds systemd-creds encrypted credentials loaded
	// with LoadCredentialEncrypted=; PlainCredentialDir holds root-owned 0600
	// plaintext credentials loaded with LoadCredential=.
	CredstoreEncryptedDir = "/etc/credstore.encrypted/"
	PlainCredentialDir    = "/etc/anvil-bench/edge/"
)

// Sentinel errors for fail-closed Cloudflare planning and credential wiring.
var (
	ErrCloudflareModeRequired = errors.New("edge: cloudflare planner requires edge.mode == \"cloudflare\"")
	ErrNoTLSVerifyForbidden   = errors.New("edge: cloudflare originRequest.noTLSVerify must be false")
	ErrHostOutsideZone        = errors.New("edge: hostname falls outside declared cloudflare zone_name")
	ErrRawTokenRejected       = errors.New("edge: raw tunnel token values are forbidden; use a systemd LoadCredential name")
	// ErrDNSRecordConflict is returned when an existing non-CNAME record (A,
	// AAAA, TXT, MX, NS, ...) or an unmanaged foreign CNAME already occupies a
	// hostname the planner would publish.
	ErrDNSRecordConflict = errors.New("edge: conflicting cloudflare dns record")
	// ErrApexHostNotAllowed is returned when a desired host equals the zone
	// apex without CloudflarePlanOptions.AllowApex.
	ErrApexHostNotAllowed = errors.New("edge: publishing the bare zone apex requires allow_apex")
	// ErrCredentialPathMismatch is returned when the credential directive and
	// credential file location disagree (encrypted vs plaintext).
	ErrCredentialPathMismatch = errors.New("edge: cloudflared credential path does not match credential directive")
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
	// ID is the Cloudflare record identifier when read from the API.
	ID      string `json:"id,omitempty"`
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
	// AllowApex permits publishing a desired host equal to the bare zone apex.
	AllowApex bool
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
		if host == zoneName && !opts.AllowApex {
			return nil, fmt.Errorf("%w: %q", ErrApexHostNotAllowed, host)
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
			Comment: CloudflareManagedComment,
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

	// Plan DNS CNAME records while preserving unrelated records untouched and
	// failing closed on records that would collide with a desired CNAME: a
	// CNAME cannot coexist with any other record type at the same name, and an
	// unmanaged foreign CNAME must never be silently hijacked.
	existingDNSByName := make(map[string]CloudflareDNSRecord)
	for _, rec := range current.DNSRecords {
		name := strings.ToLower(strings.TrimSpace(rec.Name))
		if _, isDesired := desiredSet[name]; isDesired {
			if !strings.EqualFold(rec.Type, DefaultCloudflareDNSType) {
				return nil, fmt.Errorf("%w: existing %s record at %q collides with desired CNAME", ErrDNSRecordConflict, strings.ToUpper(rec.Type), name)
			}
			_, isManaged := managedSet[name]
			ownsRecord := isManaged ||
				rec.Comment == CloudflareManagedComment ||
				strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(rec.Content), "."), tunnelTarget)
			if !ownsRecord {
				return nil, fmt.Errorf("%w: unmanaged CNAME at %q points to %q", ErrDNSRecordConflict, name, rec.Content)
			}
			if _, dup := existingDNSByName[name]; dup {
				return nil, fmt.Errorf("%w: duplicate CNAME records at %q", ErrDNSRecordConflict, name)
			}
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
		if existed {
			desiredRec.ID = existingRec.ID
		}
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
// hardened cloudflared systemd unit backed by LoadCredential (plaintext under
// PlainCredentialDir) or LoadCredentialEncrypted (systemd-creds under
// CredstoreEncryptedDir).
type CloudflaredSystemdConfig struct {
	TokenCredentialName string
	CredentialFilePath  string
	// Encrypted selects LoadCredentialEncrypted= and requires
	// CredentialFilePath under CredstoreEncryptedDir; false selects
	// LoadCredential= and requires CredentialFilePath under PlainCredentialDir.
	Encrypted     bool
	BinaryPath    string
	User          string
	Group         string
	MetricsListen string
}

// CloudflaredSystemdConfigFromManifest derives a CloudflaredSystemdConfig from
// a validated unified manifest and a credential file path. Paths under
// CredstoreEncryptedDir select LoadCredentialEncrypted=; all others select
// LoadCredential= with a 0600 root-owned plaintext file.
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
		Encrypted:           strings.HasPrefix(credentialFilePath, CredstoreEncryptedDir),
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
	credDirective := "LoadCredential"
	if cfg.Encrypted {
		credDirective = "LoadCredentialEncrypted"
		if !strings.HasPrefix(cfg.CredentialFilePath, CredstoreEncryptedDir) {
			return "", fmt.Errorf("%w: encrypted credential %q must live under %s", ErrCredentialPathMismatch, cfg.CredentialFilePath, CredstoreEncryptedDir)
		}
	} else if !strings.HasPrefix(cfg.CredentialFilePath, PlainCredentialDir) {
		return "", fmt.Errorf("%w: plaintext credential %q must live under %s (set Encrypted for %s)", ErrCredentialPathMismatch, cfg.CredentialFilePath, PlainCredentialDir, CredstoreEncryptedDir)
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
	fmt.Fprintf(&b, "%s=%s:%s\n", credDirective, cfg.TokenCredentialName, cfg.CredentialFilePath)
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
// unit uses LoadCredential= or LoadCredentialEncrypted= plus --token-file
// %d/<name> with matching credential names and contains zero raw tunnel
// tokens in CLI flags or environment directives.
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
		if strings.HasPrefix(line, "LoadCredential=") || strings.HasPrefix(line, "LoadCredentialEncrypted=") {
			_, val, _ := strings.Cut(line, "=")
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
		return errors.New("edge: cloudflared unit must declare LoadCredential=<name>:<path> or LoadCredentialEncrypted=<name>:<path>")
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

// --- Bounded, paginated Cloudflare REST sync client ---

// Cloudflare REST client defaults. Every loop is bounded: pagination by
// MaxPages, 429 retries by MaxRetries, and each Retry-After wait by
// MaxRetryAfter.
const (
	DefaultCloudflareAPIBaseURL       = "https://api.cloudflare.com/client/v4"
	DefaultCloudflareAPIPerPage       = 100
	DefaultCloudflareAPIMaxPages      = 50
	DefaultCloudflareAPIMaxRetries    = 5
	DefaultCloudflareAPIMaxRetryAfter = 60 * time.Second
	DefaultCloudflareAPITimeout       = 30 * time.Second

	maxCloudflareAPIResponseBytes = 8 << 20
	maxCloudflareAPITokenBytes    = 4096
)

// Sentinel errors for the Cloudflare REST sync client.
var (
	ErrCloudflarePaginationLimit  = errors.New("edge: cloudflare api pagination exceeds max_pages")
	ErrCloudflareRateLimited      = errors.New("edge: cloudflare api rate limit retries exhausted")
	ErrCloudflareResponseTooLarge = errors.New("edge: cloudflare api response exceeds size limit")
)

var reCloudflareID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// CloudflareAPIError describes a non-success Cloudflare API response. It never
// includes request headers or the API token.
type CloudflareAPIError struct {
	Method     string
	Path       string
	StatusCode int
	Codes      []int
	Messages   []string
}

func (e *CloudflareAPIError) Error() string {
	return fmt.Sprintf("edge: cloudflare api %s %s failed: status=%d codes=%v messages=%q", e.Method, e.Path, e.StatusCode, e.Codes, e.Messages)
}

// CloudflareAPIClient is a minimal, bounded Cloudflare v4 REST client used to
// sync tunnel ingress and DNS records. The token is held in memory only and
// is never logged or included in errors.
type CloudflareAPIClient struct {
	BaseURL       string
	Token         string
	HTTPClient    *http.Client
	PerPage       int
	MaxPages      int
	MaxRetries    int
	MaxRetryAfter time.Duration
	// Sleep waits between 429 retries; tests may inject a fake clock.
	Sleep func(ctx context.Context, d time.Duration) error
}

// NewCloudflareAPIClient validates baseURL (https, or http only on a literal
// loopback IP for local test servers) and returns a client with bounded
// defaults. An empty baseURL selects DefaultCloudflareAPIBaseURL.
func NewCloudflareAPIClient(baseURL, token string) (*CloudflareAPIClient, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultCloudflareAPIBaseURL
	}
	if err := validateCloudflareAPIBaseURL(baseURL); err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" || strings.ContainsAny(token, " \t\r\n\x00") {
		return nil, errors.New("edge: cloudflare api token must be non-empty without whitespace")
	}
	return &CloudflareAPIClient{
		BaseURL:       strings.TrimSuffix(baseURL, "/"),
		Token:         token,
		HTTPClient:    &http.Client{Timeout: DefaultCloudflareAPITimeout},
		PerPage:       DefaultCloudflareAPIPerPage,
		MaxPages:      DefaultCloudflareAPIMaxPages,
		MaxRetries:    DefaultCloudflareAPIMaxRetries,
		MaxRetryAfter: DefaultCloudflareAPIMaxRetryAfter,
	}, nil
}

// ReadCloudflareAPITokenFile reads a bounded API token from a regular file
// (for example a systemd $CREDENTIALS_DIRECTORY entry) without following
// symlinks into unexpected locations.
func ReadCloudflareAPITokenFile(path string) (string, error) {
	if err := validateAbsoluteSafePath("cloudflare_api_token_file", path); err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("edge: stat cloudflare api token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("edge: cloudflare api token file must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("edge: open cloudflare api token file: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCloudflareAPITokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("edge: read cloudflare api token file: %w", err)
	}
	if len(raw) > maxCloudflareAPITokenBytes {
		return "", errors.New("edge: cloudflare api token file exceeds size limit")
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || strings.ContainsAny(token, " \t\r\n\x00") {
		return "", errors.New("edge: cloudflare api token file must contain a single non-empty token")
	}
	return token, nil
}

func validateCloudflareAPIBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("edge: invalid cloudflare api base url %q", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		ip := net.ParseIP(u.Hostname())
		if ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("edge: cloudflare api base url %q must use https (http only on a loopback IP)", raw)
}

func validateCloudflareID(field, id string) error {
	if !reCloudflareID.MatchString(id) {
		return fmt.Errorf("edge: invalid cloudflare %s %q", field, id)
	}
	return nil
}

type cloudflareAPIMessage struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cloudflareResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
}

type cloudflareEnvelope struct {
	Success    bool                   `json:"success"`
	Errors     []cloudflareAPIMessage `json:"errors"`
	Result     json.RawMessage        `json:"result"`
	ResultInfo *cloudflareResultInfo  `json:"result_info"`
}

func (c *CloudflareAPIClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: DefaultCloudflareAPITimeout}
}

func (c *CloudflareAPIClient) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func positiveOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// parseRetryAfter interprets a Retry-After header as delta-seconds or an
// HTTP-date. ok is false when the header is missing or malformed.
func parseRetryAfter(h string, now time.Time) (time.Duration, bool) {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(h); err == nil {
		if secs < 0 {
			return 0, false
		}
		if int64(secs) > math.MaxInt64/int64(time.Second) {
			return time.Duration(math.MaxInt64), true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(h); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

// do performs one bounded API call, retrying only on 429 with Retry-After
// backoff, and decodes the Cloudflare response envelope.
func (c *CloudflareAPIClient) do(ctx context.Context, method, path string, query url.Values, body []byte) (*cloudflareEnvelope, error) {
	if err := validateCloudflareAPIBaseURL(c.BaseURL); err != nil {
		return nil, err
	}
	endpoint := strings.TrimSuffix(c.BaseURL, "/") + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	maxRetries := c.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	maxRetryAfter := c.MaxRetryAfter
	if maxRetryAfter <= 0 {
		maxRetryAfter = DefaultCloudflareAPIMaxRetryAfter
	}

	for attempt := 0; ; attempt++ {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
		if err != nil {
			return nil, fmt.Errorf("edge: build cloudflare api request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+c.Token)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.httpClient().Do(req)
		if err != nil {
			return nil, fmt.Errorf("edge: cloudflare api %s %s: %w", method, path, err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxCloudflareAPIResponseBytes+1))
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("edge: read cloudflare api %s %s: %w", method, path, readErr)
		}
		if len(raw) > maxCloudflareAPIResponseBytes {
			return nil, fmt.Errorf("%w: %s %s", ErrCloudflareResponseTooLarge, method, path)
		}

		if resp.StatusCode == http.StatusTooManyRequests {
			if attempt >= maxRetries {
				return nil, fmt.Errorf("%w: %s %s after %d retries", ErrCloudflareRateLimited, method, path, attempt)
			}
			wait, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
			if !ok {
				shift := attempt
				if shift > 30 {
					shift = 30
				}
				wait = time.Second << uint(shift)
			}
			if wait > maxRetryAfter {
				if ok {
					return nil, fmt.Errorf("%w: %s %s Retry-After %s exceeds max %s", ErrCloudflareRateLimited, method, path, wait, maxRetryAfter)
				}
				wait = maxRetryAfter
			}
			if err := c.sleep(ctx, wait); err != nil {
				return nil, err
			}
			continue
		}

		var env cloudflareEnvelope
		decodeErr := json.Unmarshal(raw, &env)
		if resp.StatusCode < 200 || resp.StatusCode > 299 || decodeErr != nil || !env.Success {
			apiErr := &CloudflareAPIError{Method: method, Path: path, StatusCode: resp.StatusCode}
			for _, m := range env.Errors {
				apiErr.Codes = append(apiErr.Codes, m.Code)
				apiErr.Messages = append(apiErr.Messages, m.Message)
			}
			return nil, apiErr
		}
		return &env, nil
	}
}

// listAll walks every page of a paginated list endpoint, bounded by MaxPages
// using result_info.total_pages.
func (c *CloudflareAPIClient) listAll(ctx context.Context, path string, query url.Values, visit func(json.RawMessage) error) error {
	perPage := positiveOr(c.PerPage, DefaultCloudflareAPIPerPage)
	maxPages := positiveOr(c.MaxPages, DefaultCloudflareAPIMaxPages)
	for page := 1; ; page++ {
		q := url.Values{}
		for k, v := range query {
			q[k] = append([]string(nil), v...)
		}
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", strconv.Itoa(perPage))
		env, err := c.do(ctx, http.MethodGet, path, q, nil)
		if err != nil {
			return err
		}
		if err := visit(env.Result); err != nil {
			return err
		}
		if env.ResultInfo == nil || env.ResultInfo.TotalPages <= page {
			return nil
		}
		if env.ResultInfo.TotalPages > maxPages {
			return fmt.Errorf("%w: %s reports %d pages (max %d)", ErrCloudflarePaginationLimit, path, env.ResultInfo.TotalPages, maxPages)
		}
	}
}

// LookupZoneID resolves zoneName (scoped to accountID) to exactly one zone ID.
func (c *CloudflareAPIClient) LookupZoneID(ctx context.Context, zoneName, accountID string) (string, error) {
	zone := strings.ToLower(strings.TrimSpace(zoneName))
	if err := validateHostname("cloudflare.zone_name", zone); err != nil {
		return "", err
	}
	if err := validateCloudflareID("account_id", accountID); err != nil {
		return "", err
	}
	var ids []string
	q := url.Values{"name": {zone}, "account.id": {accountID}}
	err := c.listAll(ctx, "/zones", q, func(raw json.RawMessage) error {
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(raw, &zones); err != nil {
			return fmt.Errorf("edge: decode cloudflare zones: %w", err)
		}
		for _, z := range zones {
			if strings.EqualFold(z.Name, zone) {
				ids = append(ids, z.ID)
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if len(ids) != 1 {
		return "", fmt.Errorf("edge: expected exactly one cloudflare zone named %q, found %d", zone, len(ids))
	}
	if err := validateCloudflareID("zone_id", ids[0]); err != nil {
		return "", err
	}
	return ids[0], nil
}

// ListDNSRecords returns every DNS record in zoneID across all pages.
func (c *CloudflareAPIClient) ListDNSRecords(ctx context.Context, zoneID string) ([]CloudflareDNSRecord, error) {
	if err := validateCloudflareID("zone_id", zoneID); err != nil {
		return nil, err
	}
	var out []CloudflareDNSRecord
	err := c.listAll(ctx, "/zones/"+zoneID+"/dns_records", nil, func(raw json.RawMessage) error {
		var recs []CloudflareDNSRecord
		if err := json.Unmarshal(raw, &recs); err != nil {
			return fmt.Errorf("edge: decode cloudflare dns records: %w", err)
		}
		out = append(out, recs...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func tunnelConfigPath(accountID, tunnelID string) (string, error) {
	if err := validateCloudflareID("account_id", accountID); err != nil {
		return "", err
	}
	if err := validateCloudflareID("tunnel_id", tunnelID); err != nil {
		return "", err
	}
	return "/accounts/" + accountID + "/cfd_tunnel/" + tunnelID + "/configurations", nil
}

// getTunnelConfig returns the raw remotely managed tunnel config object so
// unrelated top-level keys (for example warp-routing) survive ingress updates.
func (c *CloudflareAPIClient) getTunnelConfig(ctx context.Context, path string) (map[string]json.RawMessage, error) {
	env, err := c.do(ctx, http.MethodGet, path, nil, nil)
	if err != nil {
		return nil, err
	}
	var result struct {
		Config map[string]json.RawMessage `json:"config"`
	}
	if len(env.Result) > 0 && string(env.Result) != "null" {
		if err := json.Unmarshal(env.Result, &result); err != nil {
			return nil, fmt.Errorf("edge: decode cloudflare tunnel config: %w", err)
		}
	}
	if result.Config == nil {
		result.Config = map[string]json.RawMessage{}
	}
	return result.Config, nil
}

// GetTunnelIngress returns the current remotely managed tunnel ingress rules.
func (c *CloudflareAPIClient) GetTunnelIngress(ctx context.Context, accountID, tunnelID string) ([]CloudflareIngressRule, error) {
	path, err := tunnelConfigPath(accountID, tunnelID)
	if err != nil {
		return nil, err
	}
	cfg, err := c.getTunnelConfig(ctx, path)
	if err != nil {
		return nil, err
	}
	var ingress []CloudflareIngressRule
	if raw, ok := cfg["ingress"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &ingress); err != nil {
			return nil, fmt.Errorf("edge: decode cloudflare tunnel ingress: %w", err)
		}
	}
	return ingress, nil
}

// PutTunnelIngress replaces the tunnel ingress list (which must end with the
// http_status:404 catch-all) while preserving other config keys.
func (c *CloudflareAPIClient) PutTunnelIngress(ctx context.Context, accountID, tunnelID string, ingress []CloudflareIngressRule) error {
	if len(ingress) == 0 || !isCatchAll404Rule(ingress[len(ingress)-1]) {
		return errors.New("edge: cloudflare ingress must terminate with http_status:404 catch-all")
	}
	path, err := tunnelConfigPath(accountID, tunnelID)
	if err != nil {
		return err
	}
	cfg, err := c.getTunnelConfig(ctx, path)
	if err != nil {
		return err
	}
	rawIngress, err := json.Marshal(ingress)
	if err != nil {
		return fmt.Errorf("edge: marshal cloudflare ingress: %w", err)
	}
	cfg["ingress"] = rawIngress
	body, err := json.Marshal(map[string]interface{}{"config": cfg})
	if err != nil {
		return fmt.Errorf("edge: marshal cloudflare tunnel config: %w", err)
	}
	_, err = c.do(ctx, http.MethodPut, path, nil, body)
	return err
}

type cloudflareDNSPayload struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl"`
	Comment string `json:"comment,omitempty"`
}

func dnsPayload(rec CloudflareDNSRecord) ([]byte, error) {
	return json.Marshal(cloudflareDNSPayload{
		Type:    rec.Type,
		Name:    rec.Name,
		Content: rec.Content,
		Proxied: rec.Proxied,
		TTL:     1,
		Comment: rec.Comment,
	})
}

// FetchCloudflareState reads the current tunnel ingress and DNS records.
// ManagedHosts is derived from CNAME records carrying CloudflareManagedComment.
func (c *CloudflareAPIClient) FetchCloudflareState(ctx context.Context, accountID, zoneID, tunnelID string) (CloudflareState, error) {
	ingress, err := c.GetTunnelIngress(ctx, accountID, tunnelID)
	if err != nil {
		return CloudflareState{}, err
	}
	records, err := c.ListDNSRecords(ctx, zoneID)
	if err != nil {
		return CloudflareState{}, err
	}
	managed := map[string]struct{}{}
	for _, r := range records {
		if strings.EqualFold(r.Type, DefaultCloudflareDNSType) && r.Comment == CloudflareManagedComment {
			managed[strings.ToLower(strings.TrimSpace(r.Name))] = struct{}{}
		}
	}
	hosts := make([]string, 0, len(managed))
	for h := range managed {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return CloudflareState{Ingress: ingress, DNSRecords: records, ManagedHosts: hosts}, nil
}

// CloudflareApplyResult summarizes the mutations performed by ApplyCloudflarePlan.
type CloudflareApplyResult struct {
	IngressUpdated bool `json:"ingress_updated"`
	DNSCreated     int  `json:"dns_created"`
	DNSUpdated     int  `json:"dns_updated"`
	DNSDeleted     int  `json:"dns_deleted"`
}

// ApplyCloudflarePlan applies plan with ingress-before-DNS ordering: the
// tunnel ingress is published first so new CNAMEs never resolve to a tunnel
// that cannot serve them, then DNS upserts, then DNS deletions. Live DNS is
// re-read and every planned upsert and delete is validated (collisions,
// CNAME ownership, record IDs) before the first write, so an
// ErrDNSRecordConflict never leaves a partially applied plan.
func (c *CloudflareAPIClient) ApplyCloudflarePlan(ctx context.Context, zoneID string, plan *CloudflarePlan) (CloudflareApplyResult, error) {
	var res CloudflareApplyResult
	if plan == nil {
		return res, errors.New("edge: cloudflare plan must not be nil")
	}
	if err := validateCloudflareID("zone_id", zoneID); err != nil {
		return res, err
	}

	type dnsWrite struct {
		method string
		path   string
		body   []byte
		kind   *int
	}
	var writes []dnsWrite
	base := "/zones/" + zoneID + "/dns_records"

	if len(plan.DNSUpserts) > 0 || len(plan.DNSDeletes) > 0 {
		records, err := c.ListDNSRecords(ctx, zoneID)
		if err != nil {
			return res, err
		}
		byName := make(map[string][]CloudflareDNSRecord, len(records))
		for _, r := range records {
			name := strings.ToLower(strings.TrimSpace(r.Name))
			byName[name] = append(byName[name], r)
		}

		// Phase 1: validate every planned DNS mutation without writing.
		for _, up := range plan.DNSUpserts {
			name := strings.ToLower(strings.TrimSpace(up.Name))
			var existing *CloudflareDNSRecord
			for i := range byName[name] {
				r := &byName[name][i]
				if !strings.EqualFold(r.Type, DefaultCloudflareDNSType) {
					return res, fmt.Errorf("%w: existing %s record at %q collides with desired CNAME", ErrDNSRecordConflict, strings.ToUpper(r.Type), name)
				}
				if existing != nil {
					return res, fmt.Errorf("%w: duplicate CNAME records at %q", ErrDNSRecordConflict, name)
				}
				existing = r
			}
			body, err := dnsPayload(up)
			if err != nil {
				return res, fmt.Errorf("edge: marshal cloudflare dns record: %w", err)
			}
			if existing == nil {
				writes = append(writes, dnsWrite{method: http.MethodPost, path: base, body: body, kind: &res.DNSCreated})
				continue
			}
			owned := existing.Comment == CloudflareManagedComment ||
				(plan.TunnelTarget != "" && strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(existing.Content), "."), plan.TunnelTarget)) ||
				(up.ID != "" && existing.ID == up.ID)
			if !owned {
				return res, fmt.Errorf("%w: unmanaged CNAME at %q points to %q", ErrDNSRecordConflict, name, existing.Content)
			}
			if err := validateCloudflareID("dns_record_id", existing.ID); err != nil {
				return res, err
			}
			writes = append(writes, dnsWrite{method: http.MethodPut, path: base + "/" + existing.ID, body: body, kind: &res.DNSUpdated})
		}
		for _, del := range plan.DNSDeletes {
			name := strings.ToLower(strings.TrimSpace(del.Name))
			id := ""
			for _, r := range byName[name] {
				if strings.EqualFold(r.Type, del.Type) && strings.EqualFold(r.Content, del.Content) && (del.ID == "" || r.ID == del.ID) {
					id = r.ID
					break
				}
			}
			if id == "" {
				continue // already gone
			}
			if err := validateCloudflareID("dns_record_id", id); err != nil {
				return res, err
			}
			writes = append(writes, dnsWrite{method: http.MethodDelete, path: base + "/" + id, kind: &res.DNSDeleted})
		}
	}

	// Phase 2: ingress first, then DNS upserts, then DNS deletes.
	if plan.IngressChanged {
		if err := c.PutTunnelIngress(ctx, plan.AccountID, plan.TunnelID, plan.Ingress); err != nil {
			return res, err
		}
		res.IngressUpdated = true
	}
	for _, w := range writes {
		if _, err := c.do(ctx, w.method, w.path, nil, w.body); err != nil {
			return res, err
		}
		*w.kind++
	}
	return res, nil
}

// CloudflareSyncOptions controls SyncCloudflare.
type CloudflareSyncOptions struct {
	Plan   CloudflarePlanOptions
	DryRun bool
}

// SyncCloudflare resolves the zone, fetches live state, plans, and (unless
// DryRun or the plan is a no-op) applies the plan with ingress-before-DNS
// ordering.
func SyncCloudflare(ctx context.Context, c *CloudflareAPIClient, m *config.Manifest, opts CloudflareSyncOptions) (*CloudflarePlan, CloudflareApplyResult, error) {
	var res CloudflareApplyResult
	if c == nil {
		return nil, res, errors.New("edge: cloudflare api client must not be nil")
	}
	if m == nil {
		return nil, res, errors.New("edge: manifest must not be nil")
	}
	if m.Edge.Mode != config.EdgeModeCloudflare || m.Edge.Cloudflare == nil {
		return nil, res, ErrCloudflareModeRequired
	}
	cf := m.Edge.Cloudflare
	zoneID, err := c.LookupZoneID(ctx, cf.ZoneName, cf.AccountID)
	if err != nil {
		return nil, res, err
	}
	state, err := c.FetchCloudflareState(ctx, cf.AccountID, zoneID, cf.TunnelID)
	if err != nil {
		return nil, res, err
	}
	plan, err := PlanCloudflare(m, state, opts.Plan)
	if err != nil {
		return nil, res, err
	}
	if opts.DryRun || !plan.HasChanges() {
		return plan, res, nil
	}
	res, err = c.ApplyCloudflarePlan(ctx, zoneID, plan)
	return plan, res, err
}
