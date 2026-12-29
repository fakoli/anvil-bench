package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/fakoli/anvil-bench/internal/config"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/provisioner"
	"github.com/fakoli/anvil-bench/internal/proxy"
	"github.com/fakoli/anvil-bench/internal/swarmbridge"
)

const (
	// DefaultSocketRoot is the canonical host runtime directory holding per-sandbox
	// and singleton Track A operator UDS sockets.
	DefaultSocketRoot = "/run/anvil-bench"

	stateSocketFilename = "state.sock"
	swarmSocketFilename = "swarm.sock"
)

// RouteReaderFunc optionally supplies a snapshot of active routes (e.g. from routes.json)
// when RouteResolver is configured without an admin.sock RPC client.
type RouteReaderFunc func(ctx context.Context) ([]proxy.Route, error)

// RouteResolverConfig configures the concrete production swarmbridge.RouteResolver.
type RouteResolverConfig struct {
	// Client resolves authorized benches over bench-provisioner's admin.sock (preferred).
	Client AdminRPCClient

	// SocketPath overrides the admin.sock path when both Client and RouteReader are nil.
	SocketPath string

	// Timeout bounds admin.sock RPC calls when Client is constructed from SocketPath.
	Timeout time.Duration

	// RouteReader optionally supplies routes directly when Client is nil.
	RouteReader RouteReaderFunc

	// SocketRoot configures the host UDS root directory (defaults to /run/anvil-bench).
	// Track B guests emit unix://<SocketRoot>/sandboxes/<sandbox_id>/{state,swarm}.sock.
	// Track A singleton operator emits unix://<SocketRoot>/operator/{state,swarm}.sock.
	SocketRoot string
}

// RouteResolver implements swarmbridge.RouteResolver with strict owner/collaborator
// and Track A admin_only authorization checks, failing closed with swarmbridge.ErrForbidden.
type RouteResolver struct {
	client      AdminRPCClient
	routeReader RouteReaderFunc
	socketRoot  string
}

var _ swarmbridge.RouteResolver = (*RouteResolver)(nil)

// NewRouteResolver constructs a validated swarmbridge.RouteResolver.
func NewRouteResolver(cfg RouteResolverConfig) (*RouteResolver, error) {
	socketRoot := strings.TrimSpace(cfg.SocketRoot)
	if socketRoot == "" {
		socketRoot = DefaultSocketRoot
	}
	if !filepath.IsAbs(socketRoot) || hasControlChars(socketRoot) || strings.Contains(socketRoot, "..") {
		return nil, fmt.Errorf("%w: invalid SocketRoot %q", swarmbridge.ErrInvalidConfig, cfg.SocketRoot)
	}
	socketRoot = filepath.Clean(socketRoot)
	if socketRoot == "/" {
		return nil, fmt.Errorf("%w: SocketRoot must not be filesystem root", swarmbridge.ErrInvalidConfig)
	}

	if cfg.Client == nil && cfg.RouteReader != nil {
		return &RouteResolver{
			routeReader: cfg.RouteReader,
			socketRoot:  socketRoot,
		}, nil
	}

	client, err := resolveAdminClient(cfg.Client, cfg.SocketPath, cfg.Timeout)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", swarmbridge.ErrInvalidConfig, err)
	}
	return &RouteResolver{
		client:      client,
		routeReader: cfg.RouteReader,
		socketRoot:  socketRoot,
	}, nil
}

// FileRouteReader reads routes safely (refusing symlinks) from a routes.json file.
func FileRouteReader(routesPath string) RouteReaderFunc {
	reader := &provisioner.AtomicRouteFileWriter{Path: strings.TrimSpace(routesPath)}
	return func(ctx context.Context) ([]proxy.Route, error) {
		return reader.ReadRoutes(ctx)
	}
}

// Resolve resolves the authenticated caller's authorized bench UDS endpoints.
// Authorized owners and Track B collaborators receive unix:// state/swarm socket URLs;
// unauthorized, cross-tenant, or non-existent targets fail closed with swarmbridge.ErrForbidden.
func (r *RouteResolver) Resolve(ctx context.Context, caller swarmbridge.Caller, benchID string) (swarmbridge.BenchRoute, error) {
	if r == nil || (r.client == nil && r.routeReader == nil) {
		return swarmbridge.BenchRoute{}, swarmbridge.ErrUpstreamUnavailable
	}
	if strings.TrimSpace(caller.Principal) == "" {
		return swarmbridge.BenchRoute{}, swarmbridge.ErrUnauthenticated
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return swarmbridge.BenchRoute{}, swarmbridge.ErrForbidden
	}

	if benchID != "" {
		if strings.TrimSpace(benchID) != benchID || !db.IsValidSandboxID(benchID) {
			return swarmbridge.BenchRoute{}, swarmbridge.ErrForbidden
		}
	}

	if r.client != nil {
		return r.resolveViaAdminRPC(ctx, caller, benchID)
	}
	return r.resolveViaRouteReader(ctx, caller, benchID)
}

func (r *RouteResolver) resolveViaAdminRPC(ctx context.Context, caller swarmbridge.Caller, benchID string) (swarmbridge.BenchRoute, error) {
	req := provisioner.AdminRequest{
		Action:    "get_bench",
		ChannelID: caller.ChannelID,
		Actor:     caller.Principal,
	}
	if benchID != "" {
		req.SandboxID = benchID
	} else {
		req.PrincipalID = caller.Principal
	}

	resp, err := r.client.Call(ctx, req)
	if err != nil {
		return swarmbridge.BenchRoute{}, fmt.Errorf("%w: %v", swarmbridge.ErrUpstreamUnavailable, err)
	}
	if !resp.OK || resp.Bench == nil {
		switch resp.Error {
		case "not_found", "forbidden", "denied", "invalid_request":
			// Fail closed with uniform ErrForbidden so cross-tenant probes cannot
			// distinguish sibling bench existence.
			return swarmbridge.BenchRoute{}, swarmbridge.ErrForbidden
		default:
			return swarmbridge.BenchRoute{}, swarmbridge.ErrUpstreamUnavailable
		}
	}

	b := resp.Bench
	isOperator := b.Track == provisioner.TrackOperator

	// Enforce authorization BEFORE inspecting bench phase to avoid cross-tenant state oracles.
	limited := !isAuthorizedForBench(caller, b.OwnerPrincipal, b.Collaborators, isOperator)
	if limited {
		if caller.Principal == b.OwnerPrincipal || benchID == "" || caller.ChannelID == "" || len(resp.ChannelInvites) != 1 {
			return swarmbridge.BenchRoute{}, swarmbridge.ErrForbidden
		}
		grant := resp.ChannelInvites[0]
		if grant.Outgoing || grant.ChannelID != caller.ChannelID || grant.SandboxID != b.SandboxID {
			return swarmbridge.BenchRoute{}, swarmbridge.ErrForbidden
		}
	}

	if b.Phase != provisioner.PhaseRunning {
		return swarmbridge.BenchRoute{}, swarmbridge.ErrBenchStopped
	}

	routeSandboxID := effectiveSandboxID(b)
	if benchID != "" && routeSandboxID != benchID && b.SandboxID != benchID {
		return swarmbridge.BenchRoute{}, swarmbridge.ErrForbidden
	}
	if !db.IsValidSandboxID(b.SandboxID) || !db.IsValidSandboxID(routeSandboxID) {
		return swarmbridge.BenchRoute{}, swarmbridge.ErrForbidden
	}

	route, err := r.buildBenchRoute(routeSandboxID, b.SandboxID, b.OwnerPrincipal, isOperator)
	if caller.ChannelID != "" {
		route.ChannelParticipants = participantRoster(routeSandboxID, resp.ChannelParticipants)
	}
	if limited {
		route.StateUpstream = ""
		route.ChannelOnly = caller.ChannelID
		route.ChannelAccess = resp.ChannelInvites[0].ChannelAccess
	}
	return route, err
}

func (r *RouteResolver) resolveViaRouteReader(ctx context.Context, caller swarmbridge.Caller, benchID string) (swarmbridge.BenchRoute, error) {
	routes, err := r.routeReader(ctx)
	if err != nil {
		return swarmbridge.BenchRoute{}, fmt.Errorf("%w: %v", swarmbridge.ErrUpstreamUnavailable, err)
	}

	var matched *proxy.Route
	for i := range routes {
		cand := &routes[i]
		if benchID == "" {
			if cand.OwnerPrincipal == caller.Principal {
				matched = cand
				break
			}
		} else if cand.SandboxID == benchID {
			matched = cand
			break
		}
	}
	if matched == nil {
		return swarmbridge.BenchRoute{}, swarmbridge.ErrForbidden
	}
	if !isAuthorizedForBench(caller, matched.OwnerPrincipal, matched.Collaborators, matched.AdminOnly) {
		return swarmbridge.BenchRoute{}, swarmbridge.ErrForbidden
	}
	if !db.IsValidSandboxID(matched.SandboxID) {
		return swarmbridge.BenchRoute{}, swarmbridge.ErrForbidden
	}
	route, err := r.buildBenchRoute(matched.SandboxID, matched.SandboxID, matched.OwnerPrincipal, matched.AdminOnly)
	if caller.ChannelID != "" {
		route.ChannelParticipants = participantRoster(matched.SandboxID, matched.Collaborators)
	}
	return route, err
}

// Match the swarm viewer ID without passing other callers' principals to the guest.
func participantRoster(sandboxID string, participants []string) string {
	owners := []string{"bench"}
	for _, principal := range participants {
		raw, _ := json.Marshal([]string{sandboxID, principal})
		sum := sha256.Sum256(raw)
		owners = append(owners, fmt.Sprintf("%x", sum[:16]))
	}
	return strings.Join(owners, ",")
}

func isAuthorizedForBench(caller swarmbridge.Caller, ownerPrincipal string, collaborators []string, isOperator bool) bool {
	if isOperator {
		// Track A singleton operator bench is strictly admin_only and owner-only.
		return caller.Principal == ownerPrincipal && caller.Role == "admin"
	}
	if caller.Principal == ownerPrincipal {
		return true
	}
	return containsString(collaborators, caller.Principal)
}

func (r *RouteResolver) buildBenchRoute(routeSandboxID, storageSandboxID, ownerPrincipal string, isOperator bool) (swarmbridge.BenchRoute, error) {
	var statePath, swarmPath string
	if isOperator {
		statePath = filepath.Join(r.socketRoot, "operator", stateSocketFilename)
		swarmPath = filepath.Join(r.socketRoot, "operator", swarmSocketFilename)
	} else {
		statePath = filepath.Join(r.socketRoot, "sandboxes", storageSandboxID, stateSocketFilename)
		swarmPath = filepath.Join(r.socketRoot, "sandboxes", storageSandboxID, swarmSocketFilename)
	}

	if err := validateUnixSocketEndpoint(r.socketRoot, statePath); err != nil {
		return swarmbridge.BenchRoute{}, err
	}
	if err := validateUnixSocketEndpoint(r.socketRoot, swarmPath); err != nil {
		return swarmbridge.BenchRoute{}, err
	}

	return swarmbridge.BenchRoute{
		SandboxID:      routeSandboxID,
		OwnerPrincipal: ownerPrincipal,
		StateUpstream:  "unix://" + statePath,
		SwarmUpstream:  "unix://" + swarmPath,
	}, nil
}

func validateUnixSocketEndpoint(root, sockPath string) error {
	clean := filepath.Clean(sockPath)
	if !filepath.IsAbs(clean) || hasControlChars(clean) || strings.Contains(clean, "..") {
		return fmt.Errorf("%w: unsafe unix socket path", swarmbridge.ErrInvalidUpstream)
	}
	rel, err := filepath.Rel(root, clean)
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
		return fmt.Errorf("%w: unix socket path escapes configured socket root", swarmbridge.ErrInvalidUpstream)
	}
	if len(clean) > config.MaxUnixSocketPathBytes {
		return fmt.Errorf("%w: unix socket path length %d exceeds %d bytes", swarmbridge.ErrInvalidUpstream, len(clean), config.MaxUnixSocketPathBytes)
	}
	return nil
}
