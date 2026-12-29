// Package service provides concrete production service adapters bridging
// bench-api (UID bench-api) to bench-provisioner (UID root) over admin.sock,
// resolving authorized per-sandbox UDS routes for swarmbridge, and wiring
// bench-provisioner's grant roster, storage volume ensurer, offline identity
// layer builder, and personal Hindsight memory enroller.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	GuestUnits bool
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

// BenchService implements api.BenchService, api.CapabilitiesMutationService,
// api.ScopedBenchService, and api.AuditRecorder strictly over bench-provisioner's
// scoped admin.sock NDJSON RPC (bench-api never opens control.db).
type BenchService struct {
	guestUnits            bool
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
		guestUnits:            cfg.GuestUnits,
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

	for _, grant := range resp.ChannelInvites {
		out.ChannelInvites = append(out.ChannelInvites, toAPIInviteRecord(grant))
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
				if len(b.Collaborators) > 0 {
					out.Collaborators = make(map[string]string, len(b.Collaborators))
					for _, principal := range b.Collaborators {
						out.Collaborators[principal] = s.LookupUsername(ctx, principal)
					}
				}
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

	if ownedGuestSandboxID != "" && !s.guestUnits {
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
	if s != nil && s.guestUnits && (req.ChannelID == "" || req.Recipient == "") {
		return api.InviteRecord{}, api.ErrForbidden
	}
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
	if benchResp.Bench.Track == provisioner.TrackOperator &&
		(caller.Role != "admin" || req.ChannelID == "" || req.Recipient == "") {
		return api.InviteRecord{}, fmt.Errorf("%w: operator benches only allow named channel invitations", api.ErrForbidden)
	}

	createResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:    "create_invite",
		ChannelID: req.ChannelID, Username: req.Recipient, ChannelAccess: req.ChannelAccess, ChannelExpiry: req.ChannelExpiry,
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
	for _, k := range keysResp.RouterKeys {
		if k.Owner != caller.Principal {
			continue
		}
		summary := toAPIRouterKeySummary(k)
		for _, m := range summary.AllowedModels {
			if _, seen := modelSet[m]; !seen && summary.Status == "active" {
				modelSet[m] = struct{}{}
				out.AvailableModels = append(out.AvailableModels, m)
			}
		}
		out.RouterKeys = append(out.RouterKeys, summary)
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

// CreateRouterKey durably creates a hashed router API key for caller.Principal over
// admin.sock (control.db router_keys), returning non-secret metadata and the one-time
// plaintext key.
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
	if err := api.ValidateModelList("allowed_models", req.AllowedModels, true); err != nil {
		return api.CreateRouterKeyResponse{}, fmt.Errorf("%w: %v", api.ErrInvalidInput, err)
	}

	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:        "create_router_key",
		Actor:         caller.Principal,
		PrincipalID:   caller.Principal,
		Label:         label,
		AllowedModels: cloneStrings(req.AllowedModels),
	})
	if err != nil {
		return api.CreateRouterKeyResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.CreateRouterKeyResponse{}, mapAdminRPCError(resp)
	}
	if resp.RouterKey == nil || resp.PlaintextKey == "" {
		return api.CreateRouterKeyResponse{}, fmt.Errorf("%w: provisioner returned incomplete router key response", api.ErrBackendUnavailable)
	}
	if resp.RouterKey.Owner != caller.Principal {
		return api.CreateRouterKeyResponse{}, fmt.Errorf("%w: router key ownership mismatch", api.ErrForbidden)
	}
	return api.CreateRouterKeyResponse{
		Key:          toAPIRouterKeySummary(*resp.RouterKey),
		PlaintextKey: resp.PlaintextKey,
	}, nil
}

// UpdateRouterKeyModels durably updates allowed_models for an active router key
// owned by caller.Principal over admin.sock.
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
	if err := api.ValidateModelList("allowed_models", req.AllowedModels, true); err != nil {
		return api.RouterKeySummary{}, fmt.Errorf("%w: %v", api.ErrInvalidInput, err)
	}

	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:        "update_router_key",
		Actor:         caller.Principal,
		PrincipalID:   caller.Principal,
		KeyID:         keyID,
		AllowedModels: cloneStrings(req.AllowedModels),
	})
	if err != nil {
		return api.RouterKeySummary{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.RouterKeySummary{}, mapAdminRPCError(resp)
	}
	if resp.RouterKey == nil {
		return api.RouterKeySummary{}, fmt.Errorf("%w: provisioner returned empty router key record", api.ErrBackendUnavailable)
	}
	if resp.RouterKey.Owner != caller.Principal {
		return api.RouterKeySummary{}, fmt.Errorf("%w: router key ownership mismatch", api.ErrForbidden)
	}
	return toAPIRouterKeySummary(*resp.RouterKey), nil
}

// RevokeRouterKey durably revokes a router key owned by caller.Principal over admin.sock.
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

	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "revoke_router_key",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
		KeyID:       keyID,
	})
	if err != nil {
		return api.RevokeRouterKeyResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.RevokeRouterKeyResponse{}, mapAdminRPCError(resp)
	}
	return api.RevokeRouterKeyResponse{
		KeyID:  keyID,
		Status: "revoked",
	}, nil
}

// GetMyMemory returns caller.Principal's authoritative personal memory enrollment
// from their bench record and their durable memory draft from control.db over admin.sock.
func (s *BenchService) GetMyMemory(ctx context.Context, caller api.Caller) (api.MemoryProfileResponse, error) {
	if s == nil || s.client == nil {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}

	enrolled, bankID, err := s.lookupBenchMemoryEnrollment(ctx, caller)
	if err != nil {
		return api.MemoryProfileResponse{}, err
	}

	draftResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "get_memory_draft",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	})
	if err != nil {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !draftResp.OK {
		return api.MemoryProfileResponse{}, mapAdminRPCError(draftResp)
	}

	out := api.MemoryProfileResponse{
		BankID:   bankID,
		Enrolled: enrolled,
	}
	if draftResp.MemoryDraft != nil {
		out.Content = draftResp.MemoryDraft.Content
		if draftResp.MemoryDraft.UpdatedAt != nil {
			ts := draftResp.MemoryDraft.UpdatedAt.UTC()
			out.UpdatedAt = &ts
		}
	}
	return out, nil
}

// UpdateMyMemory durably saves caller.Principal's personal memory draft over admin.sock.
// Enrollment and bank_id are derived strictly from the caller's bench record; a client-supplied
// bank_id can never self-enroll an unenrolled caller or override another bank_id.
func (s *BenchService) UpdateMyMemory(ctx context.Context, caller api.Caller, req api.UpdateMemoryProfileRequest) (api.MemoryProfileResponse, error) {
	if s == nil || s.client == nil {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: bench service not initialized", api.ErrBackendUnavailable)
	}
	if !db.IsValidPrincipalID(caller.Principal) {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: invalid caller principal", api.ErrForbidden)
	}
	reqBankID := strings.TrimSpace(req.BankID)
	if reqBankID != "" && (len(reqBankID) > 128 || hasControlChars(reqBankID) || strings.ContainsAny(reqBankID, " \t/\\")) {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: invalid bank_id", api.ErrInvalidInput)
	}
	if len(req.Content) > 32*1024 || !utf8.ValidString(req.Content) || strings.IndexByte(req.Content, 0) >= 0 {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: invalid memory content", api.ErrInvalidInput)
	}

	enrolled, bankID, err := s.lookupBenchMemoryEnrollment(ctx, caller)
	if err != nil {
		return api.MemoryProfileResponse{}, err
	}
	if reqBankID != "" && (!enrolled || bankID == "" || reqBankID != bankID) {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: bank_id does not match enrolled personal memory bank", api.ErrInvalidInput)
	}

	resp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "upsert_memory_draft",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
		Content:     req.Content,
	})
	if err != nil {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if !resp.OK {
		return api.MemoryProfileResponse{}, mapAdminRPCError(resp)
	}
	if resp.MemoryDraft == nil {
		return api.MemoryProfileResponse{}, fmt.Errorf("%w: provisioner returned empty memory draft", api.ErrBackendUnavailable)
	}

	var updatedAt *time.Time
	if resp.MemoryDraft.UpdatedAt != nil {
		ts := resp.MemoryDraft.UpdatedAt.UTC()
		updatedAt = &ts
	}
	return api.MemoryProfileResponse{
		BankID:    bankID,
		Enrolled:  enrolled,
		Content:   resp.MemoryDraft.Content,
		UpdatedAt: updatedAt,
	}, nil
}

func (s *BenchService) lookupBenchMemoryEnrollment(ctx context.Context, caller api.Caller) (enrolled bool, bankID string, err error) {
	benchResp, err := s.client.Call(ctx, provisioner.AdminRequest{
		Action:      "get_bench",
		Actor:       caller.Principal,
		PrincipalID: caller.Principal,
	})
	if err != nil {
		return false, "", fmt.Errorf("%w: %v", api.ErrBackendUnavailable, err)
	}
	if benchResp.OK && benchResp.Bench != nil && benchResp.Bench.OwnerPrincipal == caller.Principal {
		return benchResp.Bench.MemoryAttached, benchResp.Bench.MemoryBankID, nil
	}
	if !benchResp.OK && benchResp.Error != "not_found" {
		return false, "", mapAdminRPCError(benchResp)
	}
	return false, "", nil
}

func toAPIRouterKeySummary(k provisioner.AdminRouterKeyRecord) api.RouterKeySummary {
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
	}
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
				GuestInvites:         guestInvites && !s.guestUnits,
				HostManagedGuests:    s.guestUnits,
				StateUnavailable:     s.guestUnits,
				ThemeSync:            true,
			},
		},
	}
}

func (s *BenchService) buildStorageMetrics(b *provisioner.AdminBenchRecord) api.StorageMetrics {
	// The operator runtime has no implicit guest volume. Trust only its own measurements.
	if b.Track == provisioner.TrackOperator {
		return computeStorageMetrics(b, 0, 0, s.diskStat)
	}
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
		ChannelID: inv.ChannelID, Recipient: inv.Recipient, ChannelAccess: inv.ChannelAccess, UntilRevoked: inv.UntilRevoked, OwnerUsername: inv.OwnerUsername, Outgoing: inv.Outgoing,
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

// JoinBench sends only a digest to the provisioner. Access requires a valid
// invitation for this sandbox and an enabled, authenticated recipient.
func (s *BenchService) JoinBench(ctx context.Context, caller api.Caller, sandboxID, code string) error {
	if s != nil && s.guestUnits {
		return api.ErrForbidden
	}
	if !db.IsValidPrincipalID(caller.Principal) || !db.IsValidSandboxID(sandboxID) || len(code) != 32 {
		return api.ErrInvalidInput
	}
	digest := sha256.Sum256([]byte(code))
	resp, err := s.client.Call(ctx, provisioner.AdminRequest{Action: "join_bench", Actor: caller.Principal, SandboxID: sandboxID, InviteDigest: hex.EncodeToString(digest[:])})
	if err != nil {
		return api.ErrBackendUnavailable
	}
	if !resp.OK {
		return mapAdminRPCError(resp)
	}
	return nil
}

// RemoveCollaborator always resolves the caller's own guest bench. A selected
// collaborator bench or a separate channel invitation cannot grant this right.
func (s *BenchService) RemoveCollaborator(ctx context.Context, caller api.Caller, principal string) error {
	if !db.IsValidPrincipalID(caller.Principal) || !db.IsValidPrincipalID(principal) {
		return api.ErrInvalidInput
	}
	resp, err := s.client.Call(ctx, provisioner.AdminRequest{Action: "get_bench", Actor: caller.Principal, PrincipalID: caller.Principal})
	if err != nil {
		return api.ErrBackendUnavailable
	}
	if !resp.OK {
		return mapAdminRPCError(resp)
	}
	b := resp.Bench
	if b == nil || b.OwnerPrincipal != caller.Principal || b.Track != provisioner.TrackGuest || !containsString(b.Collaborators, principal) {
		return api.ErrForbidden
	}
	resp, err = s.client.Call(ctx, provisioner.AdminRequest{Action: "revoke_collaborator", Actor: caller.Principal, SandboxID: b.SandboxID, CollaboratorID: principal})
	if err != nil {
		return api.ErrBackendUnavailable
	}
	if !resp.OK {
		return mapAdminRPCError(resp)
	}
	return nil
}
