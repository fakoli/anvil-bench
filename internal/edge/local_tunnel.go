package edge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/fakoli/anvil-bench/internal/config"
)

// Colocated Anvil Connect configuration defaults.
const (
	ColocatedConnectSchema      = "anvil-connect-local-tunnel/v1"
	DefaultConnectIngressSocket = "/run/anvil-connect/ingress.sock"
)

// ErrDirectACMETrustCFConnectingIP is returned when trust_cf_connecting_ip_on_loopback
// is enabled in direct-acme mode.
var ErrDirectACMETrustCFConnectingIP = errors.New(`edge: direct-acme mode forces trust_cf_connecting_ip_on_loopback to false`)

// ColocatedConnectConfig represents the emitted colocated Anvil Connect edge
// configuration. local_tunnel (driven by edge.local_tunnel_enabled) eliminates
// the four-hop Cloudflare boomerang for colocated deployments.
type ColocatedConnectConfig struct {
	Schema                        string `json:"schema"`
	EdgeMode                      string `json:"edge_mode"`
	IdentityMode                  string `json:"identity_mode"`
	ConnectManifestPath           string `json:"connect_manifest_path"`
	PublicOrigin                  string `json:"public_origin"`
	AuthOrigin                    string `json:"auth_origin"`
	CaddyListen                   string `json:"caddy_listen"`
	ConnectIngressSocket          string `json:"connect_ingress_socket"`
	LocalTunnel                   bool   `json:"local_tunnel"`
	TrustCFConnectingIPOnLoopback bool   `json:"trust_cf_connecting_ip_on_loopback"`
	OriginProxyListen             string `json:"origin_proxy_listen,omitempty"`
}

// LocalTunnelOptions controls colocated Anvil Connect configuration emission.
type LocalTunnelOptions struct {
	// ConnectIngressSocket overrides DefaultConnectIngressSocket.
	ConnectIngressSocket string
	// OriginProxyListen optionally records the loopback origin_proxy bind address.
	OriginProxyListen string
	// LocalTunnel explicitly overrides the manifest's edge.local_tunnel_enabled
	// value when non-nil.
	LocalTunnel *bool
}

// BoolPtr returns a pointer to v for optional boolean overrides.
func BoolPtr(v bool) *bool {
	return &v
}

// BuildColocatedConnectConfig derives a validated colocated Anvil Connect
// configuration from a unified manifest. local_tunnel follows the manifest's
// edge.local_tunnel_enabled (overridden only by an explicit
// opts.LocalTunnel), and direct-acme mode strictly forces
// trust_cf_connecting_ip_on_loopback to false (failing closed if true).
func BuildColocatedConnectConfig(m *config.Manifest, opts LocalTunnelOptions) (*ColocatedConnectConfig, error) {
	if m == nil {
		return nil, errors.New("edge: manifest must not be nil")
	}
	if m.Edge.Mode == config.EdgeModeDirectACME && m.Edge.TrustCFConnectingIPOnLoopback {
		return nil, ErrDirectACMETrustCFConnectingIP
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("edge: invalid manifest: %w", err)
	}

	ingressSocket := strings.TrimSpace(opts.ConnectIngressSocket)
	if ingressSocket == "" {
		ingressSocket = DefaultConnectIngressSocket
	}

	localTunnel := m.Edge.LocalTunnelEnabled
	if opts.LocalTunnel != nil {
		localTunnel = *opts.LocalTunnel
	}

	cfg := &ColocatedConnectConfig{
		Schema:                        ColocatedConnectSchema,
		EdgeMode:                      m.Edge.Mode,
		IdentityMode:                  m.Identity.Mode,
		ConnectManifestPath:           m.Identity.ConnectManifestPath,
		PublicOrigin:                  m.PublicOrigin,
		AuthOrigin:                    m.Identity.AuthOrigin,
		CaddyListen:                   m.Edge.CaddyListen,
		ConnectIngressSocket:          ingressSocket,
		LocalTunnel:                   localTunnel,
		TrustCFConnectingIPOnLoopback: m.Edge.TrustCFConnectingIPOnLoopback,
		OriginProxyListen:             strings.TrimSpace(opts.OriginProxyListen),
	}

	if err := ValidateColocatedConnectConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ValidateColocatedConnectConfig validates all security and transport
// invariants on a ColocatedConnectConfig.
func ValidateColocatedConnectConfig(cfg *ColocatedConnectConfig) error {
	if cfg == nil {
		return errors.New("edge: colocated connect config must not be nil")
	}
	if cfg.Schema != ColocatedConnectSchema {
		return fmt.Errorf("edge: unsupported colocated connect schema %q (expected %q)", cfg.Schema, ColocatedConnectSchema)
	}
	switch cfg.EdgeMode {
	case config.EdgeModeCloudflare, config.EdgeModeDirectACME:
	default:
		return fmt.Errorf("edge: unsupported edge_mode %q", cfg.EdgeMode)
	}
	if cfg.EdgeMode == config.EdgeModeDirectACME && cfg.TrustCFConnectingIPOnLoopback {
		return ErrDirectACMETrustCFConnectingIP
	}
	switch cfg.IdentityMode {
	case config.IdentityModeBundledConnect, config.IdentityModeSharedConnect:
	default:
		return fmt.Errorf("edge: unsupported identity_mode %q", cfg.IdentityMode)
	}
	if err := validateAbsoluteSafePath("connect_manifest_path", cfg.ConnectManifestPath); err != nil {
		return err
	}
	if _, err := hostFromHTTPSOrigin(cfg.PublicOrigin); err != nil {
		return fmt.Errorf("edge: invalid public_origin: %w", err)
	}
	if _, err := hostFromHTTPSOrigin(cfg.AuthOrigin); err != nil {
		return fmt.Errorf("edge: invalid auth_origin: %w", err)
	}
	if err := validateEdgeListen(cfg.EdgeMode, cfg.CaddyListen); err != nil {
		return err
	}
	if err := validateAbsoluteSafePath("connect_ingress_socket", cfg.ConnectIngressSocket); err != nil {
		return err
	}
	if cfg.OriginProxyListen != "" {
		host, portStr, err := net.SplitHostPort(cfg.OriginProxyListen)
		if err != nil {
			return fmt.Errorf("edge: invalid origin_proxy_listen %q: %w", cfg.OriginProxyListen, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("edge: invalid origin_proxy_listen port in %q", cfg.OriginProxyListen)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("edge: origin_proxy_listen %q must bind a loopback address", cfg.OriginProxyListen)
		}
	}
	return nil
}

// RenderColocatedConnectJSON validates cfg and serializes deterministic JSON
// with a trailing newline.
func RenderColocatedConnectJSON(cfg *ColocatedConnectConfig) ([]byte, error) {
	if err := ValidateColocatedConnectConfig(cfg); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("edge: marshal colocated connect config: %w", err)
	}
	return append(raw, '\n'), nil
}
