package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fakoli/anvil-bench/internal/db"
	"github.com/fakoli/anvil-bench/internal/health"
)

var (
	reUsername = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)
	reGrant    = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,63}$`)
)

// AdminUser describes a user account and its grants in Operator Console.
type AdminUser struct {
	Principal              string    `json:"principal"`
	Username               string    `json:"username"`
	Email                  string    `json:"email"`
	Role                   string    `json:"role"`
	Track                  string    `json:"track,omitempty"`
	Grants                 []string  `json:"grants"`
	Disabled               bool      `json:"disabled"`
	Protected              bool      `json:"protected,omitempty"`
	SandboxID              string    `json:"sandbox_id,omitempty"`
	PasswordSetupRequested bool      `json:"password_setup_requested,omitempty"`
	CreatedAt              time.Time `json:"created_at"`
}

// AdminUsersResponse is returned by GET /api/v1/admin/users.
type AdminUsersResponse struct {
	ConnectEnrollment bool        `json:"connect_enrollment,omitempty"`
	Users             []AdminUser `json:"users"`
}

// CreateUserRequest matches $defs.CreateUserRequest in contracts/control-api.v1.json.
type CreateUserRequest struct {
	Username               string   `json:"username"`
	Email                  string   `json:"email"`
	Role                   string   `json:"role"`
	Grants                 []string `json:"grants"`
	SendPasswordSetupEmail bool     `json:"send_password_setup_email"`
}

// UpdateUserRequest is accepted by PATCH /api/v1/admin/users/{principal}.
type UpdateUserRequest struct {
	Role     *string  `json:"role,omitempty"`
	Grants   []string `json:"grants,omitempty"`
	HasGrant bool     `json:"-"`
	Disabled *bool    `json:"disabled,omitempty"`
}

// DeleteUserRequest is accepted by DELETE /api/v1/admin/users/{principal}.
type DeleteUserRequest struct {
	ConfirmUsername string `json:"confirm_username"`
	Confirm         bool   `json:"confirm,omitempty"`
}

// RouterApprovalRequest describes a pending or decided router API key access request.
type RouterApprovalRequest struct {
	ApprovalID      string     `json:"approval_id"`
	Principal       string     `json:"principal"`
	Username        string     `json:"username"`
	RequestedModels []string   `json:"requested_models"`
	ApprovedModels  []string   `json:"approved_models,omitempty"`
	Reason          string     `json:"reason,omitempty"`
	Status          string     `json:"status"`
	CreatedAt       time.Time  `json:"created_at"`
	DecidedAt       *time.Time `json:"decided_at,omitempty"`
	DecidedBy       string     `json:"decided_by,omitempty"`
}

// AdminApprovalsResponse is returned by GET /api/v1/admin/approvals.
type AdminApprovalsResponse struct {
	Approvals []RouterApprovalRequest `json:"approvals"`
}

// ApprovalDecisionRequest is accepted by POST /api/v1/admin/approvals/{approval_id}.
type ApprovalDecisionRequest struct {
	Decision       string   `json:"decision"`
	Reason         string   `json:"reason,omitempty"`
	ApprovedModels []string `json:"approved_models,omitempty"`
}

// FleetCapacity summarizes global sandbox and storage headroom.
type FleetCapacity struct {
	ActiveGuests     int   `json:"active_guests"`
	MaxSandboxes     int   `json:"max_sandboxes"`
	DataFreeBytes    int64 `json:"data_free_bytes"`
	DataMinFreeBytes int64 `json:"data_min_free_bytes"`
}

// FleetEdgeStatus summarizes edge ingress, certificates, and daemon readiness.
type FleetEdgeStatus struct {
	TelemetryUnavailable             bool  `json:"telemetry_unavailable,omitempty"`
	TunnelHealthy                    bool  `json:"tunnel_healthy"`
	ActiveConnectors                 int   `json:"active_connectors"`
	CaddyLeafExpiresInSeconds        int64 `json:"caddy_leaf_expires_in_seconds"`
	ConnectGatewayCertExpiresSeconds int64 `json:"connect_gateway_cert_expires_in_seconds"`
	AutheliaHealthy                  bool  `json:"authelia_healthy"`
	ProxyHealthy                     bool  `json:"proxy_healthy"`
	ProvisionerHealthy               bool  `json:"provisioner_healthy"`
	EgressProxyHealthy               bool  `json:"egress_proxy_healthy"`
}

// FleetSandbox summarizes one sandbox entry in GET /api/v1/admin/fleet.
type FleetSandbox struct {
	SandboxID           string `json:"sandbox_id"`
	Username            string `json:"username"`
	Role                string `json:"role"`
	Phase               string `json:"phase"`
	Port                int    `json:"port"`
	DiskUsedBytes       int64  `json:"disk_used_bytes"`
	DiskLimitBytes      int64  `json:"disk_limit_bytes"`
	InodesUsed          int64  `json:"inodes_used"`
	InodesLimit         int64  `json:"inodes_limit"`
	MemoryAttached      bool   `json:"memory_attached"`
	ImageCurrent        bool   `json:"image_current"`
	ActiveWSConnections int    `json:"active_ws_connections"`
}

// FleetResponse is returned by GET /api/v1/admin/fleet.
type FleetResponse struct {
	Capacity  FleetCapacity   `json:"capacity"`
	Edge      FleetEdgeStatus `json:"edge"`
	Sandboxes []FleetSandbox  `json:"sandboxes"`
}

// SandboxActionRequest matches $defs.SandboxActionRequest in contracts/control-api.v1.json.
type SandboxActionRequest struct {
	Action  string `json:"action"`
	Confirm bool   `json:"confirm"`
}

// SandboxActionResponse is returned by POST /api/v1/admin/sandboxes/{sandbox_id}/action.
type SandboxActionResponse struct {
	SandboxID string `json:"sandbox_id"`
	Action    string `json:"action"`
	Status    string `json:"status"`
	Message   string `json:"message,omitempty"`
}

// BackupHealthSummary reports the latest verified backup drill status.
type BackupHealthSummary struct {
	Healthy          bool       `json:"healthy"`
	Method           string     `json:"method,omitempty"`
	LastSnapshotID   string     `json:"last_snapshot_id,omitempty"`
	LastSnapshotAt   *time.Time `json:"last_snapshot_at,omitempty"`
	LastVerifiedAt   *time.Time `json:"last_verified_at,omitempty"`
	Status           string     `json:"status"`
	PreservesDataDir bool       `json:"preserves_data_dir,omitempty"`
}

// AdminHealthResponse is returned by GET /api/v1/admin/health.
type AdminHealthResponse struct {
	Status    health.Status        `json:"status"`
	CheckedAt time.Time            `json:"checked_at"`
	Probes    []health.ProbeResult `json:"probes"`
	Backup    *BackupHealthSummary `json:"backup,omitempty"`
}

// AdminService implements backend operations for /api/v1/admin/* endpoints.
type AdminService interface {
	ListUsers(ctx context.Context, caller Caller) (AdminUsersResponse, error)
	GetUser(ctx context.Context, caller Caller, principal string) (AdminUser, error)
	CreateUser(ctx context.Context, caller Caller, req CreateUserRequest) (AdminUser, error)
	UpdateUser(ctx context.Context, caller Caller, principal string, req UpdateUserRequest) (AdminUser, error)
	DeleteUser(ctx context.Context, caller Caller, principal string, confirmUsername string) error
	ListApprovals(ctx context.Context, caller Caller) (AdminApprovalsResponse, error)
	DecideApproval(ctx context.Context, caller Caller, approvalID string, req ApprovalDecisionRequest) (RouterApprovalRequest, error)
	GetFleet(ctx context.Context, caller Caller) (FleetResponse, error)
	SandboxAction(ctx context.Context, caller Caller, sandboxID string, req SandboxActionRequest) (SandboxActionResponse, error)
}

// HealthService supplies operator health telemetry for GET /api/v1/admin/health.
type HealthService interface {
	GetHealth(ctx context.Context, caller Caller) (AdminHealthResponse, error)
}

// ProbeHealthService adapts internal/health.Runner + probes into a HealthService.
type ProbeHealthService struct {
	HostDirectory string
	Runner        *health.Runner
	Probes        []health.Probe
	BackupLookup  func(ctx context.Context) (*BackupHealthSummary, error)
}

// GetHealth runs all configured probes concurrently and attaches optional backup drill status.
func (p *ProbeHealthService) GetHealth(ctx context.Context, _ Caller) (AdminHealthResponse, error) {
	runner := p.Runner
	if runner == nil {
		runner = health.NewRunner()
	}
	probes := p.Probes
	if p.HostDirectory != "" {
		probes = append(append([]health.Probe(nil), probes...), health.HostProbes(p.HostDirectory, time.Now().UTC())...)
	}
	report := runner.RunAll(ctx, probes...)
	resp := AdminHealthResponse{
		Status:    report.Status,
		CheckedAt: report.CheckedAt,
		Probes:    report.Probes,
	}
	if resp.Probes == nil {
		resp.Probes = []health.ProbeResult{}
	}
	if p.BackupLookup != nil {
		summary, err := p.BackupLookup(ctx)
		if err != nil {
			resp.Backup = &BackupHealthSummary{
				Healthy: false,
				Status:  "unavailable",
			}
			if resp.Status == health.StatusHealthy {
				resp.Status = health.StatusDegraded
			}
		} else if summary != nil {
			resp.Backup = summary
			if !summary.Healthy && resp.Status == health.StatusHealthy {
				resp.Status = health.StatusDegraded
			}
		}
	}
	return resp, nil
}

var adminAPIRoutes = []apiRouteSpec{
	{Method: http.MethodGet, Path: "/admin/users", Scope: "admin"},
	{Method: http.MethodPost, Path: "/admin/users", Scope: "admin", CSRF: true},
	{Method: http.MethodPatch, Path: "/admin/users/{principal}", Scope: "admin", CSRF: true},
	{Method: http.MethodDelete, Path: "/admin/users/{principal}", Scope: "admin", CSRF: true},
	{Method: http.MethodGet, Path: "/admin/approvals", Scope: "admin"},
	{Method: http.MethodPost, Path: "/admin/approvals/{approval_id}", Scope: "admin", CSRF: true},
	{Method: http.MethodGet, Path: "/admin/fleet", Scope: "admin"},
	{Method: http.MethodPost, Path: "/admin/sandboxes/{sandbox_id}/action", Scope: "admin", CSRF: true},
	{Method: http.MethodGet, Path: "/admin/health", Scope: "admin"},
}

// handleAdmin routes all /api/v1/admin/* requests.
// Server-side role === "admin" and CSRF validation are enforced by serveAPI
// before dispatch reaches handleAdmin.
func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request, caller Caller) {
	rel := strings.TrimPrefix(r.URL.Path, apiBasePath+"/admin")

	switch {
	case rel == "/users":
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.handleAdminListUsers(w, r, caller)
		case http.MethodPost:
			s.handleAdminCreateUser(w, r, caller)
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/admin/users")
		}

	case strings.HasPrefix(rel, "/users/"):
		principal := strings.TrimPrefix(rel, "/users/")
		if strings.Contains(principal, "/") || !db.IsValidPrincipalID(principal) {
			writeAPIError(w, http.StatusBadRequest, "invalid_principal", "principal must match human:<64-lowercase-hex>")
			return
		}
		switch r.Method {
		case http.MethodPatch:
			s.handleAdminUpdateUser(w, r, caller, principal)
		case http.MethodDelete:
			s.handleAdminDeleteUser(w, r, caller, principal)
		default:
			w.Header().Set("Allow", "PATCH, DELETE")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/admin/users/{principal}")
		}

	case rel == "/approvals":
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.handleAdminListApprovals(w, r, caller)
		default:
			w.Header().Set("Allow", "GET, HEAD")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/admin/approvals")
		}

	case strings.HasPrefix(rel, "/approvals/"):
		approvalID := strings.TrimPrefix(rel, "/approvals/")
		if strings.Contains(approvalID, "/") || !isSafePathSegment(approvalID) {
			writeAPIError(w, http.StatusBadRequest, "invalid_approval_id", "invalid approval identifier")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/admin/approvals/{approval_id}")
			return
		}
		s.handleAdminDecideApproval(w, r, caller, approvalID)

	case rel == "/fleet":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/admin/fleet")
			return
		}
		s.handleAdminFleet(w, r, caller)

	case strings.HasPrefix(rel, "/sandboxes/"):
		rest := strings.TrimPrefix(rel, "/sandboxes/")
		parts := strings.Split(rest, "/")
		if len(parts) != 2 || parts[1] != "action" {
			writeAPIError(w, http.StatusNotFound, "not_found", "unknown admin sandbox endpoint")
			return
		}
		sandboxID := parts[0]
		if !isSafeSandboxID(sandboxID) {
			writeAPIError(w, http.StatusBadRequest, "invalid_sandbox_id", "invalid sandbox identifier")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/admin/sandboxes/{sandbox_id}/action")
			return
		}
		s.handleAdminSandboxAction(w, r, caller, sandboxID)

	case rel == "/health":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed on /api/v1/admin/health")
			return
		}
		s.handleAdminHealth(w, r, caller)

	default:
		writeAPIError(w, http.StatusNotFound, "not_found", "unknown admin API endpoint")
	}
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.adminService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "admin service is not configured")
		return
	}
	resp, err := s.adminService.ListUsers(r.Context(), caller)
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	if resp.Users == nil {
		resp.Users = []AdminUser{}
	}
	writeAPIJSON(w, r, http.StatusOK, resp)
}

var allowedCreateUserKeys = map[string]struct{}{
	"username":                  {},
	"email":                     {},
	"role":                      {},
	"grants":                    {},
	"send_password_setup_email": {},
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.adminService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "admin service is not configured")
		return
	}
	fields, ok := s.readStrictJSONBody(w, r, allowedCreateUserKeys, true)
	if !ok {
		return
	}

	req, err := parseCreateUserRequest(fields)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	created, err := s.adminService.CreateUser(r.Context(), caller, req)
	if err != nil {
		s.recordAudit(r.Context(), caller.Principal, "admin.user.create", "", "error", map[string]any{
			"username": req.Username,
			"role":     req.Role,
		})
		s.writeBackendError(w, err)
		return
	}

	s.recordAudit(r.Context(), caller.Principal, "admin.user.create", "", "success", map[string]any{
		"target_principal": created.Principal,
		"username":         created.Username,
		"role":             created.Role,
		"grant_count":      len(created.Grants),
	})
	writeAPIJSON(w, r, http.StatusCreated, created)
}

var allowedUpdateUserKeys = map[string]struct{}{
	"role":     {},
	"grants":   {},
	"disabled": {},
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request, caller Caller, principal string) {
	if s.adminService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "admin service is not configured")
		return
	}
	fields, ok := s.readStrictJSONBody(w, r, allowedUpdateUserKeys, true)
	if !ok {
		return
	}

	req, err := parseUpdateUserRequest(fields)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	// Guard against disabling or demoting self or the protected operator principal.
	disablingOrDemoting := (req.Disabled != nil && *req.Disabled) || (req.Role != nil && *req.Role != "admin")
	if principal == caller.Principal && disablingOrDemoting {
		s.recordAudit(r.Context(), caller.Principal, "admin.user.update", "", "denied", map[string]any{
			"target_principal": principal,
			"reason":           "cannot_modify_self",
		})
		writeAPIError(w, http.StatusForbidden, "cannot_modify_self", "administrators cannot disable or demote their own account")
		return
	}
	if s.isProtectedOperator(principal) && disablingOrDemoting {
		s.recordAudit(r.Context(), caller.Principal, "admin.user.update", "", "denied", map[string]any{
			"target_principal": principal,
			"reason":           "protected_principal",
		})
		writeAPIError(w, http.StatusForbidden, "protected_principal", "protected operator principal cannot be disabled or demoted")
		return
	}

	// Allow 0 grants ONLY when disabling an existing user (or if already disabled),
	// reject re-enabling a user whose resulting grants would be empty, and enforce
	// operator/protected account guards from AdminService state.
	reEnablingWithoutGrants := req.Disabled != nil && !*req.Disabled && !req.HasGrant
	needExisting := disablingOrDemoting || (req.HasGrant && len(req.Grants) == 0 && req.Disabled == nil) || reEnablingWithoutGrants
	if needExisting {
		existing, getErr := s.adminService.GetUser(r.Context(), caller, principal)
		if getErr != nil {
			s.writeBackendError(w, getErr)
			return
		}
		if disablingOrDemoting && (existing.Protected || existing.Track == "operator") {
			s.recordAudit(r.Context(), caller.Principal, "admin.user.update", "", "denied", map[string]any{
				"target_principal": principal,
				"reason":           "protected_operator_account",
			})
			writeAPIError(w, http.StatusForbidden, "protected_principal", "operator account cannot be disabled or demoted")
			return
		}
		if req.HasGrant && len(req.Grants) == 0 && req.Disabled == nil && !existing.Disabled {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "grants may only be empty when disabling an existing user")
			return
		}
		if reEnablingWithoutGrants && len(existing.Grants) == 0 {
			writeAPIError(w, http.StatusBadRequest, "invalid_request", "cannot re-enable user with zero grants; supply at least 1 service in grants")
			return
		}
	}
	if req.HasGrant && len(req.Grants) == 0 && req.Disabled != nil && !*req.Disabled {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "grants must contain at least 1 service for an active user")
		return
	}

	updated, err := s.adminService.UpdateUser(r.Context(), caller, principal, req)
	if err != nil {
		s.recordAudit(r.Context(), caller.Principal, "admin.user.update", "", "error", map[string]any{
			"target_principal": principal,
		})
		s.writeBackendError(w, err)
		return
	}

	s.recordAudit(r.Context(), caller.Principal, "admin.user.update", "", "success", map[string]any{
		"target_principal": updated.Principal,
		"role":             updated.Role,
		"disabled":         updated.Disabled,
		"grant_count":      len(updated.Grants),
	})
	writeAPIJSON(w, r, http.StatusOK, updated)
}

var allowedDeleteUserKeys = map[string]struct{}{
	"confirm_username": {},
	"confirm":          {},
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, caller Caller, principal string) {
	if s.adminService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "admin service is not configured")
		return
	}

	// Prevent deleting self or configured protected operator principal before decoding body.
	if principal == caller.Principal {
		s.recordAudit(r.Context(), caller.Principal, "admin.user.delete", "", "denied", map[string]any{
			"target_principal": principal,
			"reason":           "cannot_delete_self",
		})
		writeAPIError(w, http.StatusForbidden, "cannot_delete_self", "administrators cannot delete their own account")
		return
	}
	if s.isProtectedOperator(principal) {
		s.recordAudit(r.Context(), caller.Principal, "admin.user.delete", "", "denied", map[string]any{
			"target_principal": principal,
			"reason":           "protected_principal",
		})
		writeAPIError(w, http.StatusForbidden, "protected_principal", "protected operator principal cannot be deleted")
		return
	}

	fields, ok := s.readStrictJSONBody(w, r, allowedDeleteUserKeys, true)
	if !ok {
		return
	}

	rawConfirmUser, hasConfirmUser := fields["confirm_username"]
	if !hasConfirmUser {
		writeAPIError(w, http.StatusBadRequest, "confirmation_required", "confirm_username is required to permanently delete a user")
		return
	}
	confirmUsername, err := decodeStrictString(rawConfirmUser)
	if err != nil || strings.TrimSpace(confirmUsername) == "" || confirmUsername != strings.TrimSpace(confirmUsername) {
		writeAPIError(w, http.StatusBadRequest, "confirmation_required", "confirm_username must be a non-empty string")
		return
	}
	if rawConfirm, hasConfirm := fields["confirm"]; hasConfirm {
		confirmed, err := decodeStrictBool(rawConfirm)
		if err != nil || !confirmed {
			writeAPIError(w, http.StatusBadRequest, "confirmation_required", "confirm must be true when supplied")
			return
		}
	}

	target, err := s.adminService.GetUser(r.Context(), caller, principal)
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	if target.Protected || target.Track == "operator" {
		s.recordAudit(r.Context(), caller.Principal, "admin.user.delete", "", "denied", map[string]any{
			"target_principal": principal,
			"reason":           "protected_operator_account",
		})
		writeAPIError(w, http.StatusForbidden, "protected_principal", "operator account cannot be deleted")
		return
	}
	if subtle.ConstantTimeCompare([]byte(confirmUsername), []byte(target.Username)) != 1 {
		s.recordAudit(r.Context(), caller.Principal, "admin.user.delete", "", "denied", map[string]any{
			"target_principal": principal,
			"reason":           "confirmation_mismatch",
		})
		writeAPIError(w, http.StatusBadRequest, "confirmation_mismatch", "typed confirm_username does not match target username")
		return
	}

	if err := s.adminService.DeleteUser(r.Context(), caller, principal, confirmUsername); err != nil {
		s.recordAudit(r.Context(), caller.Principal, "admin.user.delete", "", "error", map[string]any{
			"target_principal": principal,
		})
		s.writeBackendError(w, err)
		return
	}

	s.recordAudit(r.Context(), caller.Principal, "admin.user.delete", "", "success", map[string]any{
		"target_principal": principal,
		"username":         target.Username,
	})
	writeAPIJSON(w, r, http.StatusOK, map[string]any{
		"principal": principal,
		"username":  target.Username,
		"deleted":   true,
	})
}

func (s *Server) handleAdminListApprovals(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.adminService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "admin service is not configured")
		return
	}
	resp, err := s.adminService.ListApprovals(r.Context(), caller)
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	if resp.Approvals == nil {
		resp.Approvals = []RouterApprovalRequest{}
	}
	writeAPIJSON(w, r, http.StatusOK, resp)
}

var allowedApprovalDecisionKeys = map[string]struct{}{
	"decision":        {},
	"reason":          {},
	"approved_models": {},
}

func (s *Server) handleAdminDecideApproval(w http.ResponseWriter, r *http.Request, caller Caller, approvalID string) {
	if s.adminService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "admin service is not configured")
		return
	}
	fields, ok := s.readStrictJSONBody(w, r, allowedApprovalDecisionKeys, true)
	if !ok {
		return
	}

	req, err := parseApprovalDecisionRequest(fields)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	updated, err := s.adminService.DecideApproval(r.Context(), caller, approvalID, req)
	if err != nil {
		s.recordAudit(r.Context(), caller.Principal, "admin.approval.decide", "", "error", map[string]any{
			"approval_id": approvalID,
			"decision":    req.Decision,
		})
		s.writeBackendError(w, err)
		return
	}

	s.recordAudit(r.Context(), caller.Principal, "admin.approval.decide", "", "success", map[string]any{
		"approval_id": approvalID,
		"decision":    req.Decision,
		"status":      updated.Status,
	})
	writeAPIJSON(w, r, http.StatusOK, updated)
}

func (s *Server) handleAdminFleet(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.adminService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "admin service is not configured")
		return
	}
	resp, err := s.adminService.GetFleet(r.Context(), caller)
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	if resp.Sandboxes == nil {
		resp.Sandboxes = []FleetSandbox{}
	}
	writeAPIJSON(w, r, http.StatusOK, resp)
}

var allowedSandboxActionKeys = map[string]struct{}{
	"action":  {},
	"confirm": {},
}

func (s *Server) handleAdminSandboxAction(w http.ResponseWriter, r *http.Request, caller Caller, sandboxID string) {
	if s.adminService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "admin service is not configured")
		return
	}
	fields, ok := s.readStrictJSONBody(w, r, allowedSandboxActionKeys, true)
	if !ok {
		return
	}

	req, err := parseSandboxActionRequest(fields)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	resp, err := s.adminService.SandboxAction(r.Context(), caller, sandboxID, req)
	if err != nil {
		s.recordAudit(r.Context(), caller.Principal, "admin.sandbox."+req.Action, sandboxID, "error", map[string]any{
			"action": req.Action,
		})
		s.writeBackendError(w, err)
		return
	}

	s.recordAudit(r.Context(), caller.Principal, "admin.sandbox."+req.Action, sandboxID, "success", map[string]any{
		"action": req.Action,
		"status": resp.Status,
	})
	writeAPIJSON(w, r, http.StatusOK, resp)
}

func (s *Server) handleAdminHealth(w http.ResponseWriter, r *http.Request, caller Caller) {
	if s.healthService == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "backend_unavailable", "health service is not configured")
		return
	}
	resp, err := s.healthService.GetHealth(r.Context(), caller)
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	if resp.Probes == nil {
		resp.Probes = []health.ProbeResult{}
	}
	writeAPIJSON(w, r, http.StatusOK, resp)
}

func (s *Server) isProtectedOperator(principal string) bool {
	if s.protectedOperatorPrincipal == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(principal), []byte(s.protectedOperatorPrincipal)) == 1
}

func parseCreateUserRequest(fields map[string]json.RawMessage) (CreateUserRequest, error) {
	rawUsername, ok := fields["username"]
	if !ok {
		return CreateUserRequest{}, errors.New("username is required")
	}
	username, err := decodeStrictString(rawUsername)
	if err != nil {
		return CreateUserRequest{}, fmt.Errorf("username %v", err)
	}
	if !reUsername.MatchString(username) {
		return CreateUserRequest{}, errors.New("username must match ^[a-z0-9][a-z0-9-]{1,31}$")
	}

	rawEmail, ok := fields["email"]
	if !ok {
		return CreateUserRequest{}, errors.New("email is required")
	}
	email, err := decodeStrictString(rawEmail)
	if err != nil {
		return CreateUserRequest{}, fmt.Errorf("email %v", err)
	}
	if err := validateEmail(email); err != nil {
		return CreateUserRequest{}, err
	}

	rawRole, ok := fields["role"]
	if !ok {
		return CreateUserRequest{}, errors.New("role is required")
	}
	role, err := decodeStrictString(rawRole)
	if err != nil {
		return CreateUserRequest{}, fmt.Errorf("role %v", err)
	}
	if role != "member" && role != "admin" {
		return CreateUserRequest{}, fmt.Errorf("invalid role %q: must be member or admin", role)
	}

	rawGrants, ok := fields["grants"]
	if !ok {
		return CreateUserRequest{}, errors.New("grants is required")
	}
	grants, err := decodeStrictStringSlice(rawGrants)
	if err != nil {
		return CreateUserRequest{}, fmt.Errorf("grants %v", err)
	}
	if len(grants) < 1 {
		return CreateUserRequest{}, errors.New("grants must contain at least 1 service")
	}
	if err := validateGrants(grants); err != nil {
		return CreateUserRequest{}, err
	}

	rawSendEmail, ok := fields["send_password_setup_email"]
	if !ok {
		return CreateUserRequest{}, errors.New("send_password_setup_email is required")
	}
	sendSetupEmail, err := decodeStrictBool(rawSendEmail)
	if err != nil {
		return CreateUserRequest{}, fmt.Errorf("send_password_setup_email %v", err)
	}

	return CreateUserRequest{
		Username:               username,
		Email:                  email,
		Role:                   role,
		Grants:                 grants,
		SendPasswordSetupEmail: sendSetupEmail,
	}, nil
}

func parseUpdateUserRequest(fields map[string]json.RawMessage) (UpdateUserRequest, error) {
	if len(fields) == 0 {
		return UpdateUserRequest{}, errors.New("at least one field (role, grants, or disabled) is required")
	}

	var req UpdateUserRequest

	if rawRole, ok := fields["role"]; ok {
		role, err := decodeStrictString(rawRole)
		if err != nil {
			return UpdateUserRequest{}, fmt.Errorf("role %v", err)
		}
		if role != "member" && role != "admin" {
			return UpdateUserRequest{}, fmt.Errorf("invalid role %q: must be member or admin", role)
		}
		req.Role = &role
	}

	if rawGrants, ok := fields["grants"]; ok {
		grants, err := decodeStrictStringSlice(rawGrants)
		if err != nil {
			return UpdateUserRequest{}, fmt.Errorf("grants %v", err)
		}
		if err := validateGrants(grants); err != nil {
			return UpdateUserRequest{}, err
		}
		req.Grants = grants
		req.HasGrant = true
	}

	if rawDisabled, ok := fields["disabled"]; ok {
		disabled, err := decodeStrictBool(rawDisabled)
		if err != nil {
			return UpdateUserRequest{}, fmt.Errorf("disabled %v", err)
		}
		req.Disabled = &disabled
	}

	return req, nil
}

func parseApprovalDecisionRequest(fields map[string]json.RawMessage) (ApprovalDecisionRequest, error) {
	rawDecision, ok := fields["decision"]
	if !ok {
		return ApprovalDecisionRequest{}, errors.New("decision is required")
	}
	decision, err := decodeStrictString(rawDecision)
	if err != nil {
		return ApprovalDecisionRequest{}, fmt.Errorf("decision %v", err)
	}
	if decision != "approve" && decision != "decline" {
		return ApprovalDecisionRequest{}, fmt.Errorf("invalid decision %q: must be approve or decline", decision)
	}

	req := ApprovalDecisionRequest{
		Decision: decision,
	}

	if rawReason, ok := fields["reason"]; ok {
		reason, err := decodeStrictString(rawReason)
		if err != nil {
			return ApprovalDecisionRequest{}, fmt.Errorf("reason %v", err)
		}
		if utf8.RuneCountInString(reason) > 512 || hasControlChars(reason) {
			return ApprovalDecisionRequest{}, errors.New("reason must be <= 512 printable characters")
		}
		req.Reason = strings.TrimSpace(reason)
	}

	if rawModels, ok := fields["approved_models"]; ok {
		models, err := decodeStrictStringSlice(rawModels)
		if err != nil {
			return ApprovalDecisionRequest{}, fmt.Errorf("approved_models %v", err)
		}
		if err := ValidateModelList("approved_models", models, false); err != nil {
			return ApprovalDecisionRequest{}, err
		}
		req.ApprovedModels = models
	}

	return req, nil
}

// ValidateModelList enforces canonical bounds, printable trimmed identifiers, and uniqueness
// on router model allowlists across Control API handlers and concrete services.
func ValidateModelList(field string, models []string, requireNonEmpty bool) error {
	if requireNonEmpty && len(models) == 0 {
		return fmt.Errorf("%s must contain at least 1 model", field)
	}
	if len(models) > 128 {
		return fmt.Errorf("%s exceeds maximum 128 entries", field)
	}
	seen := make(map[string]struct{}, len(models))
	for i, m := range models {
		if m == "" || len(m) > 160 || strings.TrimSpace(m) != m || hasControlChars(m) {
			return fmt.Errorf("%s[%d] is invalid", field, i)
		}
		if _, dup := seen[m]; dup {
			return fmt.Errorf("duplicate model %q in %s", m, field)
		}
		seen[m] = struct{}{}
	}
	return nil
}

func parseSandboxActionRequest(fields map[string]json.RawMessage) (SandboxActionRequest, error) {
	rawAction, ok := fields["action"]
	if !ok {
		return SandboxActionRequest{}, errors.New("action is required")
	}
	action, err := decodeStrictString(rawAction)
	if err != nil {
		return SandboxActionRequest{}, fmt.Errorf("action %v", err)
	}
	switch action {
	case "start", "stop", "revoke", "upgrade":
	default:
		return SandboxActionRequest{}, fmt.Errorf("invalid action %q: must be start, stop, revoke, or upgrade", action)
	}

	rawConfirm, ok := fields["confirm"]
	if !ok {
		return SandboxActionRequest{}, errors.New("confirm is required and must be true")
	}
	confirm, err := decodeStrictBool(rawConfirm)
	if err != nil {
		return SandboxActionRequest{}, fmt.Errorf("confirm %v", err)
	}
	if !confirm {
		return SandboxActionRequest{}, errors.New("confirm must be true to execute sandbox action")
	}

	return SandboxActionRequest{
		Action:  action,
		Confirm: true,
	}, nil
}

func validateEmail(email string) error {
	if len(email) < 3 || len(email) > 254 || strings.TrimSpace(email) != email || hasControlChars(email) {
		return errors.New("email must be a valid email address")
	}
	if strings.ContainsAny(email, " \t\r\n<>\"'\\") {
		return errors.New("email must be a bare email address without display name or whitespace")
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Name != "" || addr.Address != email {
		return errors.New("email must be a valid email address")
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at >= len(email)-1 {
		return errors.New("email must contain local and domain parts")
	}
	domain := email[at+1:]
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return errors.New("email domain must be a valid hostname")
	}
	return nil
}

func validateGrants(grants []string) error {
	seen := make(map[string]struct{}, len(grants))
	for i, g := range grants {
		if !reGrant.MatchString(g) {
			return fmt.Errorf("grants[%d] %q is invalid", i, g)
		}
		if _, dup := seen[g]; dup {
			return fmt.Errorf("duplicate grant %q", g)
		}
		seen[g] = struct{}{}
	}
	return nil
}
