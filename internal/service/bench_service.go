// Package service provides concrete production service adapters bridging
// bench-api (UID bench-api) to bench-provisioner (UID root) over admin.sock,
// resolving authorized per-sandbox UDS routes for swarmbridge, and wiring
// bench-provisioner's grant roster, storage volume ensurer, offline identity
// layer builder, and personal Hindsight memory enroller.
package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/fakoli/anvil-bench/internal/api"
	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/provisioner"
)

const (
	// DefaultRuntimeAdapter is the default guest runtime adapter identifier.
	DefaultRuntimeAdapter = "pi-roam"

	// DefaultRuntimeDisplayName is the human-readable runtime display name.
	DefaultRuntimeDisplayName = "Pi Roam"

	// DefaultRuntimeVersion is the pinned default Pi Roam runtime version.
	DefaultRuntimeVersion = "1.11.0"

	// DefaultPublicOrigin is the synthetic fallback public origin when omitted.
	DefaultPublicOrigin = "https://bench.example.test"

	maxSecretFileBytes int64 = 16 * 1024
)

var defaultToolchains = []string{
	"node",
	"python",
	"rust",
	"zig",
	"pixi",
	"uv",
	"gh",
	"chrome",
	"anvil-rs",
}

// AdminRPCClient is the bounded NDJSON RPC client seam talking to
// bench-provisioner over /run/anvil-bench/api-bridge/admin.sock (Owner Decision A2).
type AdminRPCClient interface {
	Call(ctx context.Context, req provisioner.AdminRequest) (provisioner.AdminResponse, error)
	SubscribeEvents(ctx context.Context, principalID, lastEventID string) (<-chan provisioner.ProgressEvent, error)
}

var _ AdminRPCClient = (*provisioner.UnixAdminClient)(nil)

// DiskStatFunc optionally returns live storage and inode metrics for a mount target.
type DiskStatFunc func(mountTarget string) (usedBytes, limitBytes, usedInodes, limitInodes int64, ok bool)

// BenchServiceConfig configures the concrete admin.sock-backed api.BenchService.
type BenchServiceConfig struct {
	// Client communicates with bench-provisioner over admin.sock.
	// If nil, SocketPath is used to construct a provisioner.UnixAdminClient.
	Client AdminRPCClient

	// SocketPath overrides the admin.sock path when Client is nil
	// (defaults to provisioner.DefaultAdminSocketPath).
	SocketPath string

	// Timeout bounds individual admin.sock RPC calls when Client is nil.
	Timeout time.Duration

	// PublicOrigin is the canonical HTTPS origin (e.g. https://bench.example.test).
	PublicOrigin string

	// EmbedURL is the single-origin or isolated runtime iframe URL advertised in runtime.ui.embed_url
	// (defaults to PublicOrigin + "/_runtime/").
	EmbedURL string

	// RuntimeAdapter, RuntimeDisplayName, RuntimeVersion, and Toolchains describe the active runtime.
	RuntimeAdapter     string
	RuntimeDisplayName string
	RuntimeVersion     string
	Toolchains         []string

	// DefaultModels lists models advertised on GET /api/v1/me/capabilities when router status omits them.
	DefaultModels []string

	// InternetEgressEnabled controls capabilities.internet_egress on GET /api/v1/me/bench.
	InternetEgressEnabled bool

	// AutoProvisionOnGet queues async provisioning when GET /api/v1/me/bench encounters a
	// granted caller whose bench does not yet exist.
	AutoProvisionOnGet bool

	// Optional operator-configured helper URLs exposed on GET /api/v1/me/capabilities.
	DeviceLoginURL string
	AccountURL     string
	CLIDownloadURL string

	// Fallback storage quota bounds when a bench does not yet carry a volume receipt.
	VolumeSizeBytes  int64
	VolumeInodeLimit int64

	// DiskStat optionally queries live disk/inode usage; failures degrade safely to receipt bounds.
	DiskStat DiskStatFunc
}

type localRouterKeyState struct {
	summary api.RouterKeySummary
}

type localMemoryState struct {
	bankID    string
	enrolled  bool
	content   string
	updatedAt time.Time
}

// BenchService implements api.BenchService, api.CapabilitiesMutationService,
// api.ScopedBenchService, and api.AuditRecorder strictly over bench-provisioner's
// scoped admin.sock NDJSON RPC (bench-api never opens control.db).
type BenchService struct {
	client                AdminRPCClient
	publicOrigin          string
	embedURL              string
	runtimeAdapter        string
	runtimeDisplayName    string
	runtimeVersion        string
	toolchains            []string
	defaultModels         []string
	internetEgressEnabled bool
	autoProvisionOnGet    bool
	deviceLoginURL        string
	accountURL            string
	cliDownloadURL        string
	volumeSizeBytes       int64
	volumeInodeLimit      int64
	diskStat              DiskStatFunc

	mu          sync.RWMutex
	routerKeys  map[string]map[string]localRouterKeyState // principal -> key_id -> state
	memoryNotes map[string]localMemoryState               // principal -> memory profile
}

var (
	_ api.BenchService                = (*BenchService)(nil)
	_ api.CapabilitiesMutationService = (*BenchService)(nil)
	_ api.ScopedBenchService          = (*BenchService)(nil)
	_ api.AuditRecorder               = (*BenchService)(nil)
)

// NewBenchService constructs a validated admin.sock-backed BenchService.
func NewBenchService(cfg BenchServiceConfig) (*BenchService, error) {
	client, err := resolveAdminClient(cfg.Client, cfg.SocketPath, cfg.Timeout)
	if err != nil {
		return nil, err
	}

	publicOrigin := strings.TrimSpace(cfg.PublicOrigin)
	if publicOrigin == "" {
		publicOrigin = DefaultPublicOrigin
	}
	publicOrigin, err = validateHTTPSOrigin(publicOrigin)
	if err != nil {
		return nil, fmt.Errorf("%w: PublicOrigin: %v", api.ErrInvalidConfig, err)
	}

	embedURL := strings.TrimSpace(cfg.EmbedURL)
	if embedURL == "" {
		embedURL = publicOrigin + "/_runtime/"
	} else {
		embedURL, err = validateHTTPSURL("EmbedURL", embedURL)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", api.ErrInvalidConfig, err)
		}
	}

	deviceLoginURL, err := validateOptionalHTTPSURL("DeviceLoginURL", cfg.DeviceLoginURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", api.ErrInvalidConfig, err)
	}
	accountURL, err := validateOptionalHTTPSURL("AccountURL", cfg.AccountURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", api.ErrInvalidConfig, err)
	}
	cliDownloadURL, err := validateOptionalHTTPSURL("CLIDownloadURL", cfg.CLIDownloadURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", api.ErrInvalidConfig, err)
	}

	adapter := strings.TrimSpace(cfg.RuntimeAdapter)
	if adapter == "" {
		adapter = DefaultRuntimeAdapter
	}
	displayName := strings.TrimSpace(cfg.RuntimeDisplayName)
	if displayName == "" {
		displayName = DefaultRuntimeDisplayName
	}
	version := strings.TrimSpace(cfg.RuntimeVersion)
	if version == "" {
		version = DefaultRuntimeVersion
	}

	toolchains := cloneStrings(cfg.Toolchains)
	if len(toolchains) == 0 {
		toolchains = cloneStrings(defaultToolchains)
	}

	volSize := cfg.VolumeSizeBytes
	if volSize <= 0 {
		volSize = db.DefaultVolumeSizeBytes
	}
	volInodes := cfg.VolumeInodeLimit
	if volInodes <= 0 {
		volInodes = db.DefaultVolumeInodeLimit
	}

	return &BenchService{
		client:                client,
		publicOrigin:          publicOrigin,
		embedURL:              embedURL,
		runtimeAdapter:        adapter,
		runtimeDisplayName:    displayName,
		runtimeVersion:        version,
		toolchains:            toolchains,
		defaultModels:         cloneStrings(cfg.DefaultModels),
		internetEgressEnabled: cfg.InternetEgressEnabled,
		autoProvisionOnGet:    cfg.AutoProvisionOnGet,
		deviceLoginURL:        deviceLoginURL,
		accountURL:            accountURL,
		cliDownloadURL:        cliDownloadURL,
		volumeSizeBytes:       volSize,
		volumeInodeLimit:      volInodes,
		diskStat:              cfg.DiskStat,
		routerKeys:            make(map[string]map[string]localRouterKeyState),
		memoryNotes:           make(map[string]localMemoryState),
	}, nil
}

// GetMyBench returns the authenticated caller's owned bench state, storage metrics,
// runtime UI capabilities, and attached inference/memory capability flags.
func (s *BenchService) GetMyBench(ctx context.Context, caller api.Caller) (api.BenchResponse, error) {
	if s == nil || s.client == nil {
		return api.BenchResponse{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.BenchResponse{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}

	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "get_bench",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	})
	if err != nil {
		return api.BenchResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		if resp.Error == "not_found" && s.autoProvisionOnGet {
			return s.ensureAndDescribeMyBench(ctx, caller)
		}
		return api.BenchResponse{}, mapAdminRPCError(resp)
	}
	if resp.Bench == nil {
		return api.BenchResponse{}, fmt.Errorf("%w: bench record missing", api.ErrNotFound)
	}
	if resp.Bench.OwnerPrincipal != caller.Principal {
		return api.BenchResponse{}, fmt.Errorf("%w: bench ownership mismatch", api.ErrForbidden)
	}
	return s.toBenchResponse(caller, resp.Bench), nil
}

// GetBenchByID resolves a specific bench_id strictly when caller is the owner
// (or an authorized Track B collaborator; Track A operator benches are owner+admin only).
func (s *BenchService) GetBenchByID(ctx context.Context, caller api.Caller, benchID string) (api.BenchResponse, error) {
	if s == nil || s.client == nil {
		return api.BenchResponse{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.BenchResponse{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}
	benchID = strings.TrimSpace(benchID)
	if benchID == "" {
		return s.GetMyBench(ctx, caller)
	}
	if !db.IsValidSandboxID(benchID) || strings.Contains(benchID, "..") {
		return api.BenchResponse{}, fmt.Errorf("%w: invalid bench_id", api.ErrInvalidInput)
	}

	b, err := s.fetchAuthorizedBench(ctx, caller, benchID)
	if err != nil {
		return api.BenchResponse{}, err
	}
	return s.toBenchResponse(caller, b), nil
}

// SubscribeBenchEventsForBench streams provisioning/upgrade SSE events for an
// authorized bench_id (owned or collaborated Track B bench).
func (s *BenchService) SubscribeBenchEventsForBench(ctx context.Context, caller api.Caller, benchID, lastEventID string) (<-chan api.BenchEvent, error) {
	if s == nil || s.client == nil {
		return nil, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return nil, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}
	benchID = strings.TrimSpace(benchID)
	if benchID == "" {
		return s.SubscribeBenchEvents(ctx, caller, lastEventID)
	}
	if !db.IsValidSandboxID(benchID) || strings.Contains(benchID, "..") {
		return nil, fmt.Errorf("%w: invalid bench_id", api.ErrInvalidInput)
	}
	if hasControlChars(lastEventID) || len(lastEventID) > 128 {
		return nil, fmt.Errorf("%w: invalid Last-Event-ID", api.ErrInvalidInput)
	}

	b, err := s.fetchAuthorizedBench(ctx, caller, benchID)
	if err != nil {
		return nil, err
	}

	upstream, err := s.client.SubscribeEvents(ctx, b.OwnerPrincipal, strings.TrimSpace(lastEventID))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}

	routeSID := effectiveSandboxID(b)
	out := make(chan api.BenchEvent, 64)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-upstream:
				if !ok {
					return
				}
				if ev.Principal != "" && ev.Principal != b.OwnerPrincipal {
					continue
				}
				if ev.SandboxID != "" && ev.SandboxID != b.SandboxID && ev.SandboxID != routeSID {
					continue
				}
				mapped := api.BenchEvent{
					ID:         ev.ID,
					Event:      ev.Event,
					SandboxID:  ev.SandboxID,
					Stage:      ev.Stage,
					Step:       ev.Step,
					TotalSteps: ev.TotalSteps,
					Message:    ev.Message,
				}
				select {
				case out <- mapped:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func (s *BenchService) fetchAuthorizedBench(ctx context.Context, caller api.Caller, benchID string) (*provisioner.AdminBenchRecord, error) {
	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:    "get_bench",
		Actor:     caller.Principal,
		SandboxID: benchID,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK || resp.Bench == nil {
		switch resp.Error {
		case "not_found", "forbidden", "denied", "invalid_request":
			return nil, fmt.Errorf("%w: not authorized for target bench", api.ErrForbidden)
		default:
			return nil, mapAdminRPCError(resp)
		}
	}

	b := resp.Bench
	if b.Track == provisioner.TrackOperator {
		if b.OwnerPrincipal != caller.Principal || caller.Role != "admin" {
			return nil, fmt.Errorf("%w: not authorized for target bench", api.ErrForbidden)
		}
		return b, nil
	}
	if b.OwnerPrincipal != caller.Principal && !containsString(b.Collaborators, caller.Principal) {
		return nil, fmt.Errorf("%w: not authorized for target bench", api.ErrForbidden)
	}
	return b, nil
}

func (s *BenchService) ensureAndDescribeMyBench(ctx context.Context, caller api.Caller) (api.BenchResponse, error) {
	ens, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "ensure_bench",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
		Async:       true,
	})
	if err != nil {
		return api.BenchResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !ens.OK {
		if ens.Provision != nil && (ens.Provision.Status == "denied" || ens.Provision.Status == "forbidden") {
			return api.BenchResponse{}, fmt.Errorf("%w: %s", api.ErrForbidden, sanitizeErrMessage(ens.Provision.Message))
		}
		return api.BenchResponse{}, mapAdminRPCError(ens)
	}

	if ens.Provision != nil && ens.Provision.Status == "ready" {
		getResp, gErr := s.client.Call(ctx, provisioner.AdminRequest{
			Action:      "get_bench",
			Actor:       caller.Principal,
			PrincipalID: caller.Principal,
		})
		if gErr == nil && getResp.OK && getResp.Bench != nil && getResp.Bench.OwnerPrincipal == caller.Principal {
			return s.toBenchResponse(caller, getResp.Bench), nil
		}
	}

	stage := provisioner.ProvisionStageAllocatingSandbox
	if progResp, pErr := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "get_progress",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	}); pErr == nil && progResp.OK && progResp.Progress != nil && progResp.Progress.Stage != "" {
		stage = progResp.Progress.Stage
	}

	return api.BenchResponse{
		Principal:         caller.Principal,
		Username:          caller.Username,
		Role:              caller.Role,
		Track:             provisioner.TrackGuest,
		Status:            provisioner.PhaseProvisioning,
		ProvisioningStage: stage,
		OpenURL:           s.publicOrigin + "/",
		Storage: api.StorageMetrics{
			LimitBytes:  s.volumeSizeBytes,
			LimitInodes: s.volumeInodeLimit,
		},
		Runtime: s.buildRuntimeInfo(true, true),
		Capabilities: api.BenchCapabilities{
			InferenceAttached: false,
			MemoryEnrolled:    false,
			InternetEgress:    s.internetEgressEnabled,
		},
	}, nil
}

// SubscribeBenchEvents streams 6-step provisioning/upgrade SSE events for caller.Principal
// strictly scoped to the caller over admin.sock.
func (s *BenchService) SubscribeBenchEvents(ctx context.Context, caller api.Caller, lastEventID string) (<-chan api.BenchEvent, error) {
	if s == nil || s.client == nil {
		return nil, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return nil, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}
	if hasControlChars(lastEventID) || len(lastEventID) > 128 {
		return nil, fmt.Errorf("%w: invalid Last-Event-ID", api.ErrInvalidInput)
	}

	upstream, err := s.client.SubscribeEvents(ctx, caller.Principal, strings.TrimSpace(lastEventID))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}

	out := make(chan api.BenchEvent, 64)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-upstream:
				if !ok {
					return
				}
				// Defense in depth: never forward another principal's progress event.
				if ev.Principal != "" && ev.Principal != caller.Principal {
					continue
				}
				mapped := api.BenchEvent{
					ID:         ev.ID,
					Event:      ev.Event,
					SandboxID:  ev.SandboxID,
					Stage:      ev.Stage,
					Step:       ev.Step,
					TotalSteps: ev.TotalSteps,
					Message:    ev.Message,
				}
				select {
				case out <- mapped:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

// ListMyBenches returns the caller's owned bench, any Track B benches where the
// caller is an authorized collaborator, and active invites on the caller's owned bench.
func (s *BenchService) ListMyBenches(ctx context.Context, caller api.Caller) (api.BenchesResponse, error) {
	if s == nil || s.client == nil {
		return api.BenchesResponse{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.BenchesResponse{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}

	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "list_benches",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	})
	if err != nil {
		return api.BenchesResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.BenchesResponse{}, mapAdminRPCError(resp)
	}

	out := api.BenchesResponse{
		Owned:   make([]api.BenchSummary, 0),
		Invited: make([]api.BenchSummary, 0),
		Invites: make([]api.InviteRecord, 0),
	}

	var ownedGuestSandboxID string
	for i := range resp.Benches {
		b := &resp.Benches[i]
		sid := effectiveSandboxID(b)
		storage := s.buildStorageMetrics(b)

		if b.OwnerPrincipal == caller.Principal {
			out.ActiveSandboxID = sid
			if b.Track != provisioner.TrackOperator {
				ownedGuestSandboxID = b.SandboxID
			}
			out.Owned = append(out.Owned, api.BenchSummary{
				SandboxID:      sid,
				OwnerPrincipal: b.OwnerPrincipal,
				OwnerUsername:  b.OwnerUsername,
				Track:          b.Track,
				Status:         b.Phase,
				Relationship:   "owner",
				SwitchPath:     "/_anvil/mine",
				Storage:        &storage,
				Toolchains:     cloneStrings(s.toolchains),
			})
			continue
		}

		// Defense in depth: collaborators are NEVER admitted to Track A operator benches
		// and must be explicitly present in the bench's collaborator list.
		if b.Track == provisioner.TrackOperator || !containsString(b.Collaborators, caller.Principal) {
			continue
		}
		out.Invited = append(out.Invited, api.BenchSummary{
			SandboxID:      sid,
			OwnerPrincipal: b.OwnerPrincipal,
			OwnerUsername:  b.OwnerUsername,
			Track:          b.Track,
			Status:         b.Phase,
			Relationship:   "collaborator",
			SwitchPath:     "/_anvil/switch/" + sid,
			Storage:        &storage,
			Toolchains:     cloneStrings(s.toolchains),
		})
	}

	if ownedGuestSandboxID != "" {
		invResp, invErr := s.client.Call(ctx, provisioner.AdminRequest{
			Action:    "list_invites",
			Actor:     caller.Principal,
			SandboxID: ownedGuestSandboxID,
		})
		if invErr != nil {
			return api.BenchesResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, invErr)
		}
		if !invResp.OK {
			return api.BenchesResponse{}, mapAdminRPCError(invResp)
		}
		for _, inv := range invResp.Invites {
			out.Invites = append(out.Invites, toAPIInviteRecord(inv))
		}
	}

	return out, nil
}

// CreateInvite creates an expiring single-origin invite link for the caller's owned Track B bench.
func (s *BenchService) CreateInvite(ctx context.Context, caller api.Caller, req api.CreateInviteRequest) (api.InviteRecord, error) {
	if s == nil || s.client == nil {
		return api.InviteRecord{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.InviteRecord{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}
	if hasControlChars(req.Label) || utf8.RuneCountInString(req.Label) > 120 {
		return api.InviteRecord{}, fmt.Errorf("%w: invalid invite label", api.ErrInvalidInput)
	}

	benchResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "get_bench",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	})
	if err != nil {
		return api.InviteRecord{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !benchResp.OK {
		return api.InviteRecord{}, mapAdminRPCError(benchResp)
	}
	if benchResp.Bench == nil {
		return api.InviteRecord{}, fmt.Errorf("%w: caller has no bench", api.ErrNotFound)
	}
	if benchResp.Bench.OwnerPrincipal != caller.Principal {
		return api.InviteRecord{}, fmt.Errorf("%w: only bench owner may create invites", api.ErrForbidden)
	}
	if benchResp.Bench.Track == provisioner.TrackOperator {
		return api.InviteRecord{}, fmt.Errorf("%w: invites are disabled on Track A operator benches", api.ErrForbidden)
	}

	createResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:     "create_invite",
		Actor:      caller.Principal,
		SandboxID:  benchResp.Bench.SandboxID,
		Label:      strings.TrimSpace(req.Label),
		TTLSeconds: req.TTLSeconds,
		MaxUses:    req.MaxUses,
	})
	if err != nil {
		return api.InviteRecord{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !createResp.OK {
		return api.InviteRecord{}, mapAdminRPCError(createResp)
	}
	if createResp.Invite == nil {
		return api.InviteRecord{}, fmt.Errorf("%w: provisioner returned empty invite record", api.ErrBackendUnavailable)
	}
	return toAPIInviteRecord(*createResp.Invite), nil
}

// RevokeInvite revokes an invite owned by caller.Principal.
func (s *BenchService) RevokeInvite(ctx context.Context, caller api.Caller, inviteID string) error {
	if s == nil || s.client == nil {
		return fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}
	inviteID = strings.TrimSpace(inviteID)
	if inviteID == "" || len(inviteID) > 128 || hasControlChars(inviteID) {
		return fmt.Errorf("%w: invalid invite_id", api.ErrInvalidInput)
	}

	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:   "revoke_invite",
		Actor:    caller.Principal,
		InviteID: inviteID,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return mapAdminRPCError(resp)
	}
	return nil
}

// GetMyCapabilities returns the caller's personal memory enrollment status,
// non-secret scoped router key metadata, and available models.
func (s *BenchService) GetMyCapabilities(ctx context.Context, caller api.Caller) (api.CapabilitiesResponse, error) {
	if s == nil || s.client == nil {
		return api.CapabilitiesResponse{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.CapabilitiesResponse{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}

	out := api.CapabilitiesResponse{
		AvailableModels: cloneStrings(s.defaultModels),
		RouterKeys:      make([]api.RouterKeySummary, 0),
		DeviceLoginURL:  s.deviceLoginURL,
		AccountURL:      s.accountURL,
		CLIDownloadURL:  s.cliDownloadURL,
	}

	benchResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "get_bench",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	})
	if err != nil {
		return api.CapabilitiesResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if benchResp.OK && benchResp.Bench != nil && benchResp.Bench.OwnerPrincipal == caller.Principal {
		out.MemoryEnrolled = benchResp.Bench.MemoryAttached
		out.MemoryBankID = benchResp.Bench.MemoryBankID
	} else if !benchResp.OK && benchResp.Error != "not_found" {
		return api.CapabilitiesResponse{}, mapAdminRPCError(benchResp)
	}

	keysResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "list_router_keys",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	})
	if err != nil {
		return api.CapabilitiesResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !keysResp.OK {
		return api.CapabilitiesResponse{}, mapAdminRPCError(keysResp)
	}

	modelSet := make(map[string]struct{}, len(out.AvailableModels))
	for _, m := range out.AvailableModels {
		modelSet[m] = struct{}{}
	}

	s.mu.RLock()
	localKeys := s.routerKeys[caller.Principal]
	localMem, hasLocalMem := s.memoryNotes[caller.Principal]
	seenKeys := make(map[string]struct{}, len(keysResp.RouterKeys))
	for _, k := range keysResp.RouterKeys {
		if k.Owner != caller.Principal {
			continue
		}
		seenKeys[k.KeyID] = struct{}{}
		status := "active"
		if k.RevokedAt != nil {
			status = "revoked"
		}
		models := cloneStrings(k.AllowedModels)
		if models == nil {
			models = []string{}
		}
		summary := api.RouterKeySummary{
			KeyID:         k.KeyID,
			Label:         k.Prefix,
			AllowedModels: models,
			Status:        status,
			CreatedAt:     k.CreatedAt,
		}
		if override, hasOverride := localKeys[k.KeyID]; hasOverride {
			summary = cloneRouterKeySummary(override.summary)
		}
		for _, m := range summary.AllowedModels {
			if _, seen := modelSet[m]; !seen && summary.Status == "active" {
				modelSet[m] = struct{}{}
				out.AvailableModels = append(out.AvailableModels, m)
			}
		}
		out.RouterKeys = append(out.RouterKeys, summary)
	}

	var extraKeys []api.RouterKeySummary
	for keyID, state := range localKeys {
		if _, exists := seenKeys[keyID]; exists {
			continue
		}
		cp := cloneRouterKeySummary(state.summary)
		for _, m := range cp.AllowedModels {
			if _, seen := modelSet[m]; !seen && cp.Status == "active" {
				modelSet[m] = struct{}{}
				out.AvailableModels = append(out.AvailableModels, m)
			}
		}
		extraKeys = append(extraKeys, cp)
	}
	s.mu.RUnlock()

	sort.Slice(extraKeys, func(i, j int) bool {
		if !extraKeys[i].CreatedAt.Equal(extraKeys[j].CreatedAt) {
			return extraKeys[i].CreatedAt.Before(extraKeys[j].CreatedAt)
		}
		return extraKeys[i].KeyID < extraKeys[j].KeyID
	})
	out.RouterKeys = append(out.RouterKeys, extraKeys...)

	if hasLocalMem {
		if !out.MemoryEnrolled && localMem.enrolled {
			out.MemoryEnrolled = true
		}
		if out.MemoryBankID == "" && localMem.bankID != "" {
			out.MemoryBankID = localMem.bankID
		}
	}

	if len(out.AvailableModels) == 0 {
		if stResp, stErr := s.client.Call(ctx, provisioner.AdminRequest{Action: "status"}); stErr == nil && stResp.OK && stResp.Status != nil && strings.TrimSpace(stResp.Status.DefaultModel) != "" {
			out.AvailableModels = []string{strings.TrimSpace(stResp.Status.DefaultModel)}
		}
	}
	if out.AvailableModels == nil {
		out.AvailableModels = []string{}
	}
	return out, nil
}

// CreateRouterKey creates a scoped router API key for caller.Principal, returning
// the non-secret summary and one-time plaintext value while auditing the creation
// without recording the secret.
func (s *BenchService) CreateRouterKey(ctx context.Context, caller api.Caller, req api.CreateRouterKeyRequest) (api.CreateRouterKeyResponse, error) {
	if s == nil || s.client == nil {
		return api.CreateRouterKeyResponse{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.CreateRouterKeyResponse{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}
	label := strings.TrimSpace(req.Label)
	if label == "" || utf8.RuneCountInString(label) > 120 || hasControlChars(label) {
		return api.CreateRouterKeyResponse{}, fmt.Errorf("%w: invalid router key label", api.ErrInvalidInput)
	}
	models, err := sanitizeModelList(req.AllowedModels)
	if err != nil {
		return api.CreateRouterKeyResponse{}, fmt.Errorf("%w: %v", api.ErrInvalidInput, err)
	}

	var idRaw [8]byte
	if _, err := io.ReadFull(rand.Reader, idRaw[:]); err != nil {
		return api.CreateRouterKeyResponse{}, fmt.Errorf("%w: generate key id: %v", api.ErrBackendUnavailable, err)
	}
	var secretRaw [24]byte
	if _, err := io.ReadFull(rand.Reader, secretRaw[:]); err != nil {
		return api.CreateRouterKeyResponse{}, fmt.Errorf("%w: generate key secret: %v", api.ErrBackendUnavailable, err)
	}

	keyID := "rk-" + hex.EncodeToString(idRaw[:])
	plaintextKey := "ak_live_" + hex.EncodeToString(secretRaw[:])
	now := time.Now().UTC()

	summary := api.RouterKeySummary{
		KeyID:         keyID,
		Label:         label,
		AllowedModels: models,
		Status:        "active",
		CreatedAt:     now,
	}

	s.mu.Lock()
	if s.routerKeys == nil {
		s.routerKeys = make(map[string]map[string]localRouterKeyState)
	}
	if s.routerKeys[caller.Principal] == nil {
		s.routerKeys[caller.Principal] = make(map[string]localRouterKeyState)
	}
	s.routerKeys[caller.Principal][keyID] = localRouterKeyState{summary: cloneRouterKeySummary(summary)}
	s.mu.Unlock()

	_, _ = s.AppendAuditEvent(ctx, db.AuditEvent{
		At:      now,
		Actor:   caller.Principal,
		Action:  "capabilities.router_key.create",
		Outcome: "success",
		Detail: map[string]any{
			"key_id":      keyID,
			"label":       label,
			"model_count": len(models),
		},
	})

	return api.CreateRouterKeyResponse{
		Key:          cloneRouterKeySummary(summary),
		PlaintextKey: plaintextKey,
	}, nil
}

// UpdateRouterKeyModels updates allowed_models for an active router key owned by caller.Principal.
func (s *BenchService) UpdateRouterKeyModels(ctx context.Context, caller api.Caller, keyID string, req api.UpdateRouterKeyModelsRequest) (api.RouterKeySummary, error) {
	if s == nil || s.client == nil {
		return api.RouterKeySummary{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.RouterKeySummary{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" || len(keyID) > 128 || hasControlChars(keyID) || strings.Contains(keyID, "/") {
		return api.RouterKeySummary{}, fmt.Errorf("%w: invalid key_id", api.ErrInvalidInput)
	}
	models, err := sanitizeModelList(req.AllowedModels)
	if err != nil {
		return api.RouterKeySummary{}, fmt.Errorf("%w: %v", api.ErrInvalidInput, err)
	}

	existing, err := s.lookupOwnedRouterKey(ctx, caller, keyID)
	if err != nil {
		return api.RouterKeySummary{}, err
	}
	if existing.Status == "revoked" {
		return api.RouterKeySummary{}, fmt.Errorf("%w: cannot update a revoked router key", api.ErrConflict)
	}

	existing.AllowedModels = models

	s.mu.Lock()
	if s.routerKeys == nil {
		s.routerKeys = make(map[string]map[string]localRouterKeyState)
	}
	if s.routerKeys[caller.Principal] == nil {
		s.routerKeys[caller.Principal] = make(map[string]localRouterKeyState)
	}
	s.routerKeys[caller.Principal][keyID] = localRouterKeyState{summary: cloneRouterKeySummary(existing)}
	s.mu.Unlock()

	_, _ = s.AppendAuditEvent(ctx, db.AuditEvent{
		At:      time.Now().UTC(),
		Actor:   caller.Principal,
		Action:  "capabilities.router_key.update",
		Outcome: "success",
		Detail: map[string]any{
			"key_id":      keyID,
			"model_count": len(models),
		},
	})

	return cloneRouterKeySummary(existing), nil
}

// RevokeRouterKey revokes a router key owned by caller.Principal.
func (s *BenchService) RevokeRouterKey(ctx context.Context, caller api.Caller, keyID string) (api.RevokeRouterKeyResponse, error) {
	if s == nil || s.client == nil {
		return api.RevokeRouterKeyResponse{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.RevokeRouterKeyResponse{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" || len(keyID) > 128 || hasControlChars(keyID) || strings.Contains(keyID, "/") {
		return api.RevokeRouterKeyResponse{}, fmt.Errorf("%w: invalid key_id", api.ErrInvalidInput)
	}

	existing, err := s.lookupOwnedRouterKey(ctx, caller, keyID)
	if err != nil {
		return api.RevokeRouterKeyResponse{}, err
	}
	existing.Status = "revoked"

	s.mu.Lock()
	if s.routerKeys == nil {
		s.routerKeys = make(map[string]map[string]localRouterKeyState)
	}
	if s.routerKeys[caller.Principal] == nil {
		s.routerKeys[caller.Principal] = make(map[string]localRouterKeyState)
	}
	s.routerKeys[caller.Principal][keyID] = localRouterKeyState{summary: cloneRouterKeySummary(existing)}
	s.mu.Unlock()

	_, _ = s.AppendAuditEvent(ctx, db.AuditEvent{
		At:      time.Now().UTC(),
		Actor:   caller.Principal,
		Action:  "capabilities.router_key.revoke",
		Outcome: "success",
		Detail: map[string]any{
			"key_id": keyID,
		},
	})

	return api.RevokeRouterKeyResponse{
		KeyID:  keyID,
		Status: "revoked",
	}, nil
}

// GetMyMemory returns caller.Principal's personal memory bank enrollment and saved notes.
func (s *BenchService) GetMyMemory(ctx context.Context, caller api.Caller) (api.MemoryProfileResponse, error) {
	if s == nil || s.client == nil {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}

	out := api.MemoryProfileResponse{}
	benchResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "get_bench",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	})
	if err != nil {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if benchResp.OK && benchResp.Bench != nil && benchResp.Bench.OwnerPrincipal == caller.Principal {
		out.Enrolled = benchResp.Bench.MemoryAttached
		out.BankID = benchResp.Bench.MemoryBankID
	} else if !benchResp.OK && benchResp.Error != "not_found" {
		return api.MemoryProfileResponse{}, mapAdminRPCError(benchResp)
	}

	s.mu.RLock()
	local, ok := s.memoryNotes[caller.Principal]
	s.mu.RUnlock()
	if ok {
		out.Content = local.content
		if !local.updatedAt.IsZero() {
			ts := local.updatedAt
			out.UpdatedAt = &ts
		}
		if local.bankID != "" {
			out.BankID = local.bankID
		}
		out.Enrolled = out.Enrolled || local.enrolled
	}
	return out, nil
}

// UpdateMyMemory saves personal memory profile notes for caller.Principal and audits
// the update without recording raw memory content.
func (s *BenchService) UpdateMyMemory(ctx context.Context, caller api.Caller, req api.UpdateMemoryProfileRequest) (api.MemoryProfileResponse, error) {
	if s == nil || s.client == nil {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}
	bankID := strings.TrimSpace(req.BankID)
	if bankID != "" && (len(bankID) > 128 || hasControlChars(bankID) || strings.ContainsAny(bankID, " \t/\\")) {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: invalid bank_id", api.ErrInvalidInput)
	}
	if len(req.Content) > 32*1024 || !utf8.ValidString(req.Content) || strings.IndexByte(req.Content, 0) >= 0 {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: invalid memory content", api.ErrInvalidInput)
	}

	var benchEnrolled bool
	var benchBankID string
	benchResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "get_bench",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	})
	if err != nil {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if benchResp.OK && benchResp.Bench != nil && benchResp.Bench.OwnerPrincipal == caller.Principal {
		benchEnrolled = benchResp.Bench.MemoryAttached
		benchBankID = benchResp.Bench.MemoryBankID
	} else if !benchResp.OK && benchResp.Error != "not_found" {
		return api.MemoryProfileResponse{}, mapAdminRPCError(benchResp)
	}

	now := time.Now().UTC()

	s.mu.Lock()
	if s.memoryNotes == nil {
		s.memoryNotes = make(map[string]localMemoryState)
	}
	prev := s.memoryNotes[caller.Principal]
	if bankID == "" {
		if benchBankID != "" {
			bankID = benchBankID
		} else {
			bankID = prev.bankID
		}
	}
	enrolled := benchEnrolled || prev.enrolled || bankID != ""
	s.memoryNotes[caller.Principal] = localMemoryState{
		bankID:    bankID,
		enrolled:  enrolled,
		content:   req.Content,
		updatedAt: now,
	}
	s.mu.Unlock()

	_, _ = s.AppendAuditEvent(ctx, db.AuditEvent{
		At:      now,
		Actor:   caller.Principal,
		Action:  "capabilities.memory.update",
		Outcome: "success",
		Detail: map[string]any{
			"bank_id":       bankID,
			"content_bytes": len(req.Content),
		},
	})

	ts := now
	return api.MemoryProfileResponse{
		BankID:    bankID,
		Enrolled:  enrolled,
		Content:   req.Content,
		UpdatedAt: &ts,
	}, nil
}

func (s *BenchService) lookupOwnedRouterKey(ctx context.Context, caller api.Caller, keyID string) (api.RouterKeySummary, error) {
	s.mu.RLock()
	if local, ok := s.routerKeys[caller.Principal][keyID]; ok {
		s.mu.RUnlock()
		return cloneRouterKeySummary(local.summary), nil
	}
	s.mu.RUnlock()

	keysResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "list_router_keys",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	})
	if err != nil {
		return api.RouterKeySummary{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !keysResp.OK {
		return api.RouterKeySummary{}, mapAdminRPCError(keysResp)
	}
	for _, k := range keysResp.RouterKeys {
		if k.Owner != caller.Principal || k.KeyID != keyID {
			continue
		}
		status := "active"
		if k.RevokedAt != nil {
			status = "revoked"
		}
		models := cloneStrings(k.AllowedModels)
		if models == nil {
			models = []string{}
		}
		return api.RouterKeySummary{
			KeyID:         k.KeyID,
			Label:         k.Prefix,
			AllowedModels: models,
			Status:        status,
			CreatedAt:     k.CreatedAt,
		}, nil
	}
	return api.RouterKeySummary{}, fmt.Errorf("%w: router key %q not found", api.ErrNotFound, keyID)
}

func cloneRouterKeySummary(in api.RouterKeySummary) api.RouterKeySummary {
	out := in
	out.AllowedModels = cloneStrings(in.AllowedModels)
	if out.AllowedModels == nil {
		out.AllowedModels = []string{}
	}
	if in.LastUsedAt != nil {
		ts := *in.LastUsedAt
		out.LastUsedAt = &ts
	}
	return out
}

func sanitizeModelList(models []string) ([]string, error) {
	if len(models) == 0 {
		return nil, errors.New("allowed_models must contain at least 1 model")
	}
	if len(models) > 128 {
		return nil, errors.New("allowed_models exceeds maximum 128 entries")
	}
	seen := make(map[string]struct{}, len(models))
	out := make([]string, 0, len(models))
	for i, m := range models {
		if m == "" || len(m) > 160 || strings.TrimSpace(m) != m || hasControlChars(m) {
			return nil, fmt.Errorf("allowed_models[%d] is invalid", i)
		}
		if _, dup := seen[m]; dup {
			return nil, fmt.Errorf("duplicate model %q in allowed_models", m)
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	return out, nil
}

// AppendAuditEvent records a control-plane audit event over admin.sock so bench-api
// never opens control.db directly (Owner Decision A2).
func (s *BenchService) AppendAuditEvent(ctx context.Context, evt db.AuditEvent) (int64, error) {
	if s == nil || s.client == nil {
		return 0, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:       "append_audit",
		Actor:        evt.Actor,
		SandboxID:    evt.SandboxID,
		AuditAction:  evt.Action,
		AuditOutcome: evt.Outcome,
		AuditDetail:  evt.Detail,
	})
	if err != nil {
		return 0, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return 0, mapAdminRPCError(resp)
	}
	if resp.AuditSeq == nil {
		return 0, nil
	}
	return *resp.AuditSeq, nil
}

// CheckRevocation checks whether principal is actively revoked via admin.sock.
// Fails closed (returns revoked=true) on invalid principals or backend RPC failure.
func (s *BenchService) CheckRevocation(ctx context.Context, principal string) (bool, string) {
	if s == nil || s.client == nil || !db.IsValidPrincipalID(principal) {
		return true, "revocation_check_unavailable"
	}
	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "check_revocation",
		PrincipalID: principal,
	})
	if err != nil || !resp.OK || resp.Revoked == nil {
		return true, "revocation_check_unavailable"
	}
	return *resp.Revoked, resp.RevokeReason
}

// LookupUsername resolves a verified principal to its display username over admin.sock.
func (s *BenchService) LookupUsername(ctx context.Context, principal string) string {
	if s == nil || s.client == nil || !db.IsValidPrincipalID(principal) {
		return ""
	}
	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "get_user",
		PrincipalID: principal,
	})
	if err != nil || !resp.OK || resp.User == nil {
		return ""
	}
	return strings.TrimSpace(resp.User.Username)
}

func (s *BenchService) toBenchResponse(caller api.Caller, b *provisioner.AdminBenchRecord) api.BenchResponse {
	username := strings.TrimSpace(b.OwnerUsername)
	if username == "" {
		username = caller.Username
	}
	role := strings.TrimSpace(caller.Role)
	if role == "" {
		role = b.OwnerRole
	}
	return api.BenchResponse{
		Principal:         caller.Principal,
		Username:          username,
		Role:              role,
		Track:             b.Track,
		SandboxID:         effectiveSandboxID(b),
		Status:            b.Phase,
		ProvisioningStage: b.ProvisioningStage,
		OpenURL:           s.publicOrigin + "/",
		Storage:           s.buildStorageMetrics(b),
		Runtime:           s.buildRuntimeInfo(b.ImageCurrent, b.Track != provisioner.TrackOperator && b.OwnerPrincipal == caller.Principal),
		Capabilities: api.BenchCapabilities{
			InferenceAttached: b.Phase == provisioner.PhaseRunning,
			MemoryEnrolled:    b.MemoryAttached,
			InternetEgress:    s.internetEgressEnabled,
		},
	}
}

func (s *BenchService) buildRuntimeInfo(imageCurrent, guestInvites bool) api.RuntimeInfo {
	return api.RuntimeInfo{
		Adapter:      s.runtimeAdapter,
		Version:      s.runtimeVersion,
		ImageCurrent: imageCurrent,
		Toolchains:   cloneStrings(s.toolchains),
		UI: api.RuntimeUICapabilities{
			Adapter:     s.runtimeAdapter,
			DisplayName: s.runtimeDisplayName,
			Version:     s.runtimeVersion,
			EmbedURL:    s.embedURL,
			Capabilities: api.RuntimeCapabilityFlags{
				EmbeddedViewport:     true,
				DeepLinkConversation: true,
				NativeSwarmBoard:     true,
				GuestInvites:         guestInvites,
				ThemeSync:            true,
			},
		},
	}
}

func (s *BenchService) buildStorageMetrics(b *provisioner.AdminBenchRecord) api.StorageMetrics {
	return computeStorageMetrics(b, s.volumeSizeBytes, s.volumeInodeLimit, s.diskStat)
}

func computeStorageMetrics(b *provisioner.AdminBenchRecord, defaultBytes, defaultInodes int64, diskStat DiskStatFunc) api.StorageMetrics {
	limitBytes := b.VolumeSizeBytes
	if limitBytes <= 0 {
		limitBytes = defaultBytes
	}
	limitInodes := b.VolumeInodeLimit
	if limitInodes <= 0 {
		limitInodes = defaultInodes
	}
	m := api.StorageMetrics{
		LimitBytes:  limitBytes,
		LimitInodes: limitInodes,
	}
	if diskStat != nil && strings.TrimSpace(b.MountTarget) != "" {
		if ub, lb, ui, li, ok := diskStat(b.MountTarget); ok {
			m.UsedBytes = ub
			if lb > 0 {
				m.LimitBytes = lb
			}
			m.UsedInodes = ui
			if li > 0 {
				m.LimitInodes = li
			}
		}
	}
	return m
}

func toAPIInviteRecord(inv provisioner.AdminInviteRecord) api.InviteRecord {
	return api.InviteRecord{
		InviteID:  inv.InviteID,
		SandboxID: inv.SandboxID,
		JoinPath:  inv.JoinPath,
		Label:     inv.Label,
		CreatedAt: inv.CreatedAt,
		ExpiresAt: inv.ExpiresAt,
		MaxUses:   inv.MaxUses,
		Uses:      inv.Uses,
	}
}

// --- Shared package helpers ---

func resolveAdminClient(client AdminRPCClient, socketPath string, timeout time.Duration) (AdminRPCClient, error) {
	if client != nil {
		return client, nil
	}
	path := strings.TrimSpace(socketPath)
	if path == "" {
		path = provisioner.DefaultAdminSocketPath
	}
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\x00\r\n") {
		return nil, fmt.Errorf("%w: invalid admin socket path %q", api.ErrInvalidConfig, socketPath)
	}
	return provisioner.NewUnixAdminClient(path, timeout), nil
}

func mapAdminRPCError(resp provisioner.AdminResponse) error {
	msg := sanitizeErrMessage(resp.Message)
	switch resp.Error {
	case "not_found":
		return fmt.Errorf("%w: %s", api.ErrNotFound, msg)
	case "conflict":
		return fmt.Errorf("%w: %s", api.ErrConflict, msg)
	case "forbidden":
		if strings.Contains(strings.ToLower(msg), "protected") {
			return fmt.Errorf("%w: %w: %s", api.ErrForbidden, api.ErrProtectedPrincipal, msg)
		}
		return fmt.Errorf("%w: %s", api.ErrForbidden, msg)
	case "denied":
		return fmt.Errorf("%w: %s", api.ErrForbidden, msg)
	case "invalid_request":
		return fmt.Errorf("%w: %s", api.ErrInvalidInput, msg)
	case "server_busy", "not_configured":
		return fmt.Errorf("%w: %s", api.ErrBackendUnavailable, msg)
	default:
		return fmt.Errorf("%w: %s", api.ErrBackendUnavailable, msg)
	}
}

func sanitizeErrMessage(msg string) string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return "operation failed"
	}
	var b strings.Builder
	b.Grow(len(msg))
	for i := 0; i < len(msg) && b.Len() < 256; i++ {
		c := msg[i]
		if c < 0x20 || c == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func effectiveSandboxID(b *provisioner.AdminBenchRecord) string {
	if b == nil {
		return ""
	}
	if strings.TrimSpace(b.RouteSandboxID) != "" {
		return strings.TrimSpace(b.RouteSandboxID)
	}
	return strings.TrimSpace(b.SandboxID)
}

func validateHTTPSURL(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlChars(trimmed) {
		return "", fmt.Errorf("invalid %s: must be a non-empty HTTPS URL without control characters", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("invalid %s: must be an https:// URL without userinfo", field)
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return "", fmt.Errorf("invalid %s: must not use localhost", field)
	}
	return trimmed, nil
}

func validateOptionalHTTPSURL(field, raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		if hasControlChars(raw) {
			return "", fmt.Errorf("invalid %s: contains forbidden control characters", field)
		}
		return "", nil
	}
	return validateHTTPSURL(field, raw)
}

func validateHTTPSOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlChars(trimmed) {
		return "", errors.New("origin is required and must not contain control characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("origin %q must be a clean https://<host> URL", raw)
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return "", errors.New("origin must not use localhost")
	}
	return "https://" + u.Host, nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// readStrictSecretFile opens filePath via descriptor-relative openat(O_NOFOLLOW)
// from "/", rejecting any symlink component, non-regular file, permissions wider
// than 0600, or oversized file.
func readStrictSecretFile(filePath string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(filePath) == "" || strings.IndexByte(filePath, 0) >= 0 || strings.HasSuffix(filePath, string(os.PathSeparator)) {
		return nil, errors.New("invalid secret file path")
	}
	if maxBytes <= 0 {
		maxBytes = maxSecretFileBytes
	}

	var segments []string
	if filepath.IsAbs(filePath) {
		segments = splitPathSegments(filePath)
	} else {
		wd, err := syscall.Getwd()
		if err != nil {
			return nil, fmt.Errorf("resolve cwd: %w", err)
		}
		segments = append(splitPathSegments(wd), splitPathSegments(filePath)...)
	}
	if len(segments) == 0 {
		return nil, errors.New("empty secret file path")
	}

	dirFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	dirFD, err := openNoEINTR(string(os.PathSeparator), dirFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("open root: %w", err)
	}
	defer func() {
		if dirFD >= 0 {
			_ = syscall.Close(dirFD)
		}
	}()

	for _, seg := range segments[:len(segments)-1] {
		nextFD, err := openatNoEINTR(dirFD, seg, dirFlags, 0)
		if err != nil {
			return nil, fmt.Errorf("traverse secret dir %q: %w", seg, err)
		}
		_ = syscall.Close(dirFD)
		dirFD = nextFD
	}

	fileFlags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	fileFD, err := openatNoEINTR(dirFD, segments[len(segments)-1], fileFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("open secret file: %w", err)
	}
	_ = syscall.Close(dirFD)
	dirFD = -1

	f := os.NewFile(uintptr(fileFD), filePath)
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat secret file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("secret path is not a regular file")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secret file permissions %#o are too permissive; require 0600 or stricter", fi.Mode().Perm())
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("secret file exceeds maximum %d bytes", maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read secret file: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("secret file exceeds maximum %d bytes", maxBytes)
	}
	return raw, nil
}

func splitPathSegments(p string) []string {
	parts := strings.Split(p, string(os.PathSeparator))
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

func openNoEINTR(path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Open(path, flags, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fd, err
	}
}

func openatNoEINTR(dirFD int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Openat(dirFD, name, flags, mode)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return fd, err
	}
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
