package swarmbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

const (
	maxAdaptedRepositories    = 32
	maxReportedRepositoryIDs  = 64
)

type repositoryFilterRequiredResponse struct {
	Error           string   `json:"error"`
	Message         string   `json:"message"`
	Service         string   `json:"service"`
	RepositoryCount int      `json:"repository_count"`
	MaxRepositories int      `json:"max_repositories"`
	Repositories    []string `json:"repositories"`
}

var (
	errUpstreamRedirect         = errors.New("swarmbridge: upstream attempted disallowed redirect")
	errUpstreamResponseTooLarge = errors.New("swarmbridge: upstream response exceeds size bound")
)

type anvilCatalogResponse struct {
	APIVersion   string                   `json:"api_version"`
	Repositories []anvilCatalogRepository `json:"repositories"`
}

type anvilCatalogRepository struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	ProjectID string `json:"project_id"`
}

type anvilSnapshotEnvelope struct {
	APIVersion     string                            `json:"api_version"`
	Repository     anvilCatalogRepository            `json:"repository"`
	Snapshot       anvilSnapshotInner                `json:"snapshot"`
	ClaimTelemetry map[string]anvilClaimTelemetryRec `json:"claim_telemetry"`
}

type anvilSnapshotInner struct {
	Payload anvilSnapshotPayload `json:"payload"`
}

type anvilSnapshotPayload struct {
	PRDs         []anvilSnapshotPRD   `json:"prds"`
	Tasks        []anvilSnapshotTask  `json:"tasks"`
	ActiveClaims []anvilSnapshotClaim `json:"active_claims"`
}

type anvilSnapshotPRD struct {
	ID            string          `json:"id"`
	PRDID         string          `json:"prd_id"`
	LocalID       string          `json:"local_id"`
	Title         string          `json:"title"`
	Name          string          `json:"name"`
	Status        string          `json:"status"`
	Revision      int             `json:"revision"`
	OpenDecisions *int            `json:"open_decisions"`
	OpenQuestions *int            `json:"open_questions"`
	Decisions     []anvilDecision `json:"decisions"`
}

type anvilDecision struct {
	Status string `json:"status"`
}

type anvilTaskRef struct {
	PRDID  string `json:"prd_id"`
	TaskID string `json:"task_id"`
}

type anvilSnapshotTask struct {
	ID             string         `json:"id"`
	LocalID        string         `json:"local_id"`
	PRDID          string         `json:"prd_id"`
	Title          string         `json:"title"`
	Status         string         `json:"status"`
	Priority       string         `json:"priority"`
	Wave           int            `json:"wave"`
	DependsOn      []string       `json:"depends_on"`
	DependencyRefs []anvilTaskRef `json:"dependency_refs"`
	ActiveClaimID  string         `json:"active_claim_id"`
	Holder         string         `json:"holder"`
	WorktreePath   string         `json:"worktree_path"`
	Branch         string         `json:"branch"`
}

type anvilSnapshotClaim struct {
	ClaimID      string `json:"claim_id"`
	TaskID       string `json:"task_id"`
	PRDID        string `json:"prd_id"`
	Holder       string `json:"holder"`
	ClaimedBy    string `json:"claimed_by"`
	Branch       string `json:"branch"`
	WorktreePath string `json:"worktree_path"`
}

type anvilClaimTelemetryRec struct {
	ClaimID   string `json:"claim_id"`
	ClaimedBy string `json:"claimed_by"`
}

type anvilConflictsResponse struct {
	APIVersion     string                `json:"api_version"`
	RepositoryID   string                `json:"repository_id"`
	PRDID          string                `json:"prd_id"`
	ConflictGroups []anvilConflictGroup  `json:"conflict_groups"`
	ActiveClaims   []anvilSnapshotClaim  `json:"active_claims"`
}

type anvilConflictGroup struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	TaskIDs       []string `json:"task_ids"`
	Reason        string   `json:"reason"`
	ActiveTaskIDs []string `json:"active_task_ids"`
}

// StatePRDSummary is the canonical PRD summary projected for /api/v1/me/state/prds.
type StatePRDSummary struct {
	ID            string `json:"id"`
	PRDID         string `json:"prd_id,omitempty"`
	Title         string `json:"title,omitempty"`
	Status        string `json:"status,omitempty"`
	Revision      int    `json:"revision"`
	OpenDecisions int    `json:"open_decisions"`
	ReadyTasks    int    `json:"ready_tasks"`
	ActiveClaims  int    `json:"active_claims"`
	TotalTasks    int    `json:"total_tasks"`
	ConflictCount int    `json:"conflict_count"`
}

// StateTaskItem is the canonical task item projected for /api/v1/me/state/tasks.
type StateTaskItem struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Status         string   `json:"status"`
	Priority       string   `json:"priority,omitempty"`
	Wave           int      `json:"wave"`
	Holder         *string  `json:"holder"`
	Dependencies   []string `json:"dependencies"`
	Conflict       bool     `json:"conflict"`
	ConflictReason string   `json:"conflict_reason,omitempty"`
	ConflictFiles  []string `json:"conflict_files"`
	WorktreePath   *string  `json:"worktree_path"`
	Branch         *string  `json:"branch"`
}

// StateStatusCounts summarizes task states for a projected PRD task list.
type StateStatusCounts struct {
	Ready     int `json:"ready"`
	Active    int `json:"active"`
	InReview  int `json:"in_review"`
	Done      int `json:"done"`
	Blocked   int `json:"blocked"`
	Conflicts int `json:"conflicts"`
}

type statePRDsResponse struct {
	PRDs []StatePRDSummary `json:"prds"`
}

type stateTasksResponse struct {
	PRD          string            `json:"prd,omitempty"`
	Tasks        []StateTaskItem   `json:"tasks"`
	StatusCounts StateStatusCounts `json:"status_counts"`
}

// proxyStateAdapter projects /api/v1/me/state/prds and /api/v1/me/state/tasks
// over real anvil-rs web 0.1.0 API v2 endpoints (/api/v2/catalog,
// /api/v2/repositories/{id}/snapshot, and /api/v2/repositories/{id}/conflicts),
// while falling back cleanly to direct upstream proxying when a legacy fixture
// serves /api/v2/prds and /api/v2/tasks directly (returning 404 on /api/v2/catalog).
func (b *Bridge) proxyStateAdapter(
	w http.ResponseWriter,
	r *http.Request,
	upstream resolvedUpstream,
	caller Caller,
	sandboxID string,
	route matchedRoute,
	sanitizedQuery string,
) {
	reqCtx, cancel := context.WithTimeout(r.Context(), b.requestTimeout)
	defer cancel()

	catStatus, catHdr, catBody, err := b.fetchStateUpstreamBounded(
		reqCtx,
		r.Header,
		upstream,
		caller,
		sandboxID,
		b.stateUpstreamPrefix+"/catalog",
		"",
	)
	if err != nil {
		b.writeStateFetchError(w, r.Context(), err)
		return
	}

	// Backward compatibility: legacy fixtures without /api/v2/catalog serve /api/v2/{prds,tasks} directly.
	if catStatus == http.StatusNotFound {
		b.proxyHTTP(w, r, upstream, caller, sandboxID, route, sanitizedQuery, nil, "")
		return
	}
	if catStatus == http.StatusServiceUnavailable && !isJSONContentType(catHdr.Get("Content-Type")) {
		b.writeBackendUnavailable(w, serviceState)
		return
	}
	if catStatus != http.StatusOK {
		writeFilteredUpstreamResponse(w, r.Method, catStatus, catHdr, catBody)
		return
	}

	// Verify response looks like an anvil-rs web v2 catalog (contains "repositories" field).
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(catBody, &rawObj); err != nil {
		writeJSONError(w, http.StatusBadGateway, ErrorResponse{
			Error:   "invalid_upstream_response",
			Message: "bench state upstream returned malformed catalog JSON",
			Service: string(serviceState),
		})
		return
	}
	if _, hasRepos := rawObj["repositories"]; !hasRepos {
		// Generic mock server returning non-catalog JSON for any path: forward safely.
		writeFilteredUpstreamResponse(w, r.Method, catStatus, catHdr, catBody)
		return
	}

	var catalog anvilCatalogResponse
	if err := json.Unmarshal(catBody, &catalog); err != nil {
		writeJSONError(w, http.StatusBadGateway, ErrorResponse{
			Error:   "invalid_upstream_response",
			Message: "bench state upstream returned invalid catalog schema",
			Service: string(serviceState),
		})
		return
	}

	qVals, _ := url.ParseQuery(sanitizedQuery)
	prdFilter := strings.TrimSpace(qVals.Get("prd"))
	if prdFilter == "" {
		prdFilter = strings.TrimSpace(qVals.Get("prd_id"))
	}
	repoFilter := strings.TrimSpace(qVals.Get("repo"))
	if repoFilter == "" {
		repoFilter = strings.TrimSpace(qVals.Get("repository_id"))
	}

	allValidRepos := make([]anvilCatalogRepository, 0, len(catalog.Repositories))
	for _, repo := range catalog.Repositories {
		if !isSafePathSegment(repo.ID) {
			b.logger.Warn("swarmbridge rejected unsafe repository id from anvil-rs catalog")
			writeJSONError(w, http.StatusBadGateway, ErrorResponse{
				Error:   "invalid_upstream_response",
				Message: "bench state upstream returned an unsafe repository identifier",
				Service: string(serviceState),
			})
			return
		}
		allValidRepos = append(allValidRepos, repo)
	}

	var selectedRepos []anvilCatalogRepository
	if repoFilter != "" {
		selectedRepos = make([]anvilCatalogRepository, 0, 1)
		for _, repo := range allValidRepos {
			if repo.ID == repoFilter {
				selectedRepos = append(selectedRepos, repo)
			}
		}
	} else {
		if len(allValidRepos) > maxAdaptedRepositories {
			listedCount := len(allValidRepos)
			if listedCount > maxReportedRepositoryIDs {
				listedCount = maxReportedRepositoryIDs
			}
			repoIDs := make([]string, 0, listedCount)
			for i := 0; i < listedCount; i++ {
				repoIDs = append(repoIDs, allValidRepos[i].ID)
			}
			writeAdapterJSON(w, r.Method, http.StatusUnprocessableEntity, repositoryFilterRequiredResponse{
				Error:           "repository_filter_required",
				Message:         fmt.Sprintf("catalog contains %d repositories, exceeding the unfiltered limit of %d; pass ?repo=<id> or ?repository_id=<id>", len(allValidRepos), maxAdaptedRepositories),
				Service:         string(serviceState),
				RepositoryCount: len(allValidRepos),
				MaxRepositories: maxAdaptedRepositories,
				Repositories:    repoIDs,
			})
			return
		}
		selectedRepos = allValidRepos
	}

	if route.kind == routeStatePRDs {
		prds := make([]StatePRDSummary, 0)
		for _, repo := range selectedRepos {
			snap, conf, fetchErr := b.fetchRepoSnapshotAndConflicts(reqCtx, r.Header, upstream, caller, sandboxID, repo.ID, "")
			if fetchErr != nil {
				b.writeStateFetchError(w, r.Context(), fetchErr)
				return
			}
			prds = append(prds, projectPRDSummaries(snap, conf)...)
		}
		writeAdapterJSON(w, r.Method, http.StatusOK, statePRDsResponse{PRDs: prds})
		return
	}

	// routeStateTasks
	allTasks := make([]StateTaskItem, 0)
	for _, repo := range selectedRepos {
		snap, conf, fetchErr := b.fetchRepoSnapshotAndConflicts(reqCtx, r.Header, upstream, caller, sandboxID, repo.ID, prdFilter)
		if fetchErr != nil {
			b.writeStateFetchError(w, r.Context(), fetchErr)
			return
		}
		allTasks = append(allTasks, projectTasks(snap, conf, prdFilter)...)
	}

	counts := computeStateStatusCounts(allTasks)
	writeAdapterJSON(w, r.Method, http.StatusOK, stateTasksResponse{
		PRD:          prdFilter,
		Tasks:        allTasks,
		StatusCounts: counts,
	})
}

func (b *Bridge) fetchRepoSnapshotAndConflicts(
	ctx context.Context,
	clientHdr http.Header,
	upstream resolvedUpstream,
	caller Caller,
	sandboxID string,
	repoID string,
	prdFilter string,
) (*anvilSnapshotEnvelope, *anvilConflictsResponse, error) {
	snapPath := b.stateUpstreamPrefix + "/repositories/" + repoID + "/snapshot"
	snapStatus, _, snapBody, err := b.fetchStateUpstreamBounded(ctx, clientHdr, upstream, caller, sandboxID, snapPath, "")
	if err != nil {
		return nil, nil, err
	}
	if snapStatus == http.StatusServiceUnavailable {
		return nil, nil, ErrUpstreamUnavailable
	}
	if snapStatus != http.StatusOK {
		return nil, nil, fmt.Errorf("snapshot endpoint returned HTTP %d", snapStatus)
	}

	var snap anvilSnapshotEnvelope
	if err := json.Unmarshal(snapBody, &snap); err != nil {
		return nil, nil, fmt.Errorf("invalid snapshot JSON: %w", err)
	}

	confPath := b.stateUpstreamPrefix + "/repositories/" + repoID + "/conflicts"
	confQuery := ""
	if prdFilter != "" {
		q := url.Values{}
		q.Set("prd_id", prdFilter)
		confQuery = q.Encode()
	}
	confStatus, _, confBody, err := b.fetchStateUpstreamBounded(ctx, clientHdr, upstream, caller, sandboxID, confPath, confQuery)
	if err != nil {
		return nil, nil, err
	}
	if confStatus == http.StatusServiceUnavailable {
		return nil, nil, ErrUpstreamUnavailable
	}

	var conf anvilConflictsResponse
	if confStatus == http.StatusOK {
		if err := json.Unmarshal(confBody, &conf); err != nil {
			return nil, nil, fmt.Errorf("invalid conflicts JSON: %w", err)
		}
	} else if confStatus != http.StatusNotFound {
		return nil, nil, fmt.Errorf("conflicts endpoint returned HTTP %d", confStatus)
	}

	return &snap, &conf, nil
}

func (b *Bridge) fetchStateUpstreamBounded(
	ctx context.Context,
	clientHdr http.Header,
	upstream resolvedUpstream,
	caller Caller,
	sandboxID string,
	path string,
	rawQuery string,
) (int, http.Header, []byte, error) {
	outReq, err := upstream.buildRequest(ctx, http.MethodGet, path, rawQuery, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	populateSafeRequestHeaders(outReq.Header, clientHdr, caller, sandboxID, false, "")

	resp, err := b.httpTransport.RoundTrip(outReq)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if isRedirectStatus(resp.StatusCode) {
		return 0, nil, nil, errUpstreamRedirect
	}

	data, readErr := io.ReadAll(io.LimitReader(resp.Body, b.maxBodyBytes+1))
	if readErr != nil {
		return 0, nil, nil, readErr
	}
	if int64(len(data)) > b.maxBodyBytes {
		return 0, nil, nil, errUpstreamResponseTooLarge
	}
	return resp.StatusCode, resp.Header.Clone(), data, nil
}

func (b *Bridge) writeStateFetchError(w http.ResponseWriter, reqCtx context.Context, err error) {
	if errors.Is(reqCtx.Err(), context.Canceled) {
		return
	}
	switch {
	case errors.Is(err, ErrForbiddenSocketPath):
		writeJSONError(w, http.StatusForbidden, ErrorResponse{
			Error:   "forbidden_upstream",
			Message: "bench upstream socket failed security validation",
			Service: string(serviceState),
		})
	case errors.Is(err, ErrInvalidUpstream):
		writeJSONError(w, http.StatusBadGateway, ErrorResponse{
			Error:   "invalid_upstream",
			Message: "bench upstream route failed safety validation",
			Service: string(serviceState),
		})
	case errors.Is(err, errUpstreamRedirect):
		b.logger.Warn("swarmbridge rejected upstream redirect on state adapter")
		writeJSONError(w, http.StatusBadGateway, ErrorResponse{
			Error:   "invalid_upstream_response",
			Message: "bench upstream attempted a disallowed redirect",
			Service: string(serviceState),
		})
	case errors.Is(err, errUpstreamResponseTooLarge):
		b.logger.Warn("swarmbridge rejected oversized state upstream payload")
		writeJSONError(w, http.StatusBadGateway, ErrorResponse{
			Error:   "upstream_response_too_large",
			Message: "bench state upstream response exceeded maximum allowed size",
			Service: string(serviceState),
		})
	case errors.Is(err, ErrUpstreamUnavailable):
		b.writeBackendUnavailable(w, serviceState)
	default:
		b.logger.Warn("swarmbridge state adapter upstream error", "error", err)
		b.writeBackendUnavailable(w, serviceState)
	}
}

func writeFilteredUpstreamResponse(w http.ResponseWriter, method string, status int, srcHdr http.Header, body []byte) {
	dst := w.Header()
	copySafeResponseHeaders(dst, srcHdr, false)
	dst.Set("Cache-Control", "no-store")
	dst.Set("X-Content-Type-Options", "nosniff")
	dst.Set("Content-Security-Policy", "default-src 'none'")
	w.WriteHeader(status)
	if method != http.MethodHead && len(body) > 0 {
		_, _ = w.Write(body)
	}
}

func writeAdapterJSON(w http.ResponseWriter, method string, status int, payload any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(payload); err != nil {
		writeJSONError(w, http.StatusInternalServerError, ErrorResponse{
			Error:   "encode_error",
			Message: "failed to encode state response",
			Service: string(serviceState),
		})
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "application/json; charset=utf-8")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Security-Policy", "default-src 'none'")
	w.WriteHeader(status)
	if method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

type taskConflictInfo struct {
	reason string
	files  []string
}

func buildTaskConflicts(tasks []anvilSnapshotTask, conf *anvilConflictsResponse) map[string]taskConflictInfo {
	result := make(map[string]taskConflictInfo)
	if conf == nil || len(conf.ConflictGroups) == 0 {
		return result
	}

	taskByID := make(map[string]anvilSnapshotTask, len(tasks))
	for _, t := range tasks {
		taskByID[t.ID] = t
	}

	addConflict := func(taskID, file, reason string) {
		info := result[taskID]
		if info.reason == "" && reason != "" {
			info.reason = reason
		}
		if file != "" && !stringSliceContains(info.files, file) {
			info.files = append(info.files, file)
		}
		result[taskID] = info
	}

	for _, g := range conf.ConflictGroups {
		if len(g.ActiveTaskIDs) >= 2 {
			for _, tid := range g.ActiveTaskIDs {
				addConflict(tid, g.Name, g.Reason)
			}
			continue
		}
		if len(g.ActiveTaskIDs) == 1 {
			// Active task conflicts if any other non-terminal task shares this group.
			nonTerminal := filterNonTerminalTaskIDs(g.TaskIDs, taskByID)
			if len(nonTerminal) >= 2 {
				for _, tid := range nonTerminal {
					addConflict(tid, g.Name, g.Reason)
				}
			}
			continue
		}
		// No active_task_ids reported: flag only when >=2 non-terminal tasks in the
		// same PRD share this conflict group (avoiding false positives on historical done PRDs).
		byPRD := make(map[string][]string)
		for _, tid := range filterNonTerminalTaskIDs(g.TaskIDs, taskByID) {
			prdKey := ""
			if t, ok := taskByID[tid]; ok {
				prdKey = canonicalPRDKey(t.PRDID)
			}
			byPRD[prdKey] = append(byPRD[prdKey], tid)
		}
		for _, prdTasks := range byPRD {
			if len(prdTasks) >= 2 {
				for _, tid := range prdTasks {
					addConflict(tid, g.Name, g.Reason)
				}
			}
		}
	}

	return result
}

func filterNonTerminalTaskIDs(ids []string, taskByID map[string]anvilSnapshotTask) []string {
	out := make([]string, 0, len(ids))
	for _, tid := range ids {
		if t, ok := taskByID[tid]; ok && isTerminalTaskStatus(t.Status) {
			continue
		}
		out = append(out, tid)
	}
	return out
}

func isTerminalTaskStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "done", "completed", "merged", "cancelled", "canceled", "archived":
		return true
	default:
		return false
	}
}

func projectPRDSummaries(snap *anvilSnapshotEnvelope, conf *anvilConflictsResponse) []StatePRDSummary {
	if snap == nil {
		return nil
	}
	conflictsByTask := buildTaskConflicts(snap.Snapshot.Payload.Tasks, conf)
	activeClaimByTask := make(map[string]bool)
	for _, c := range snap.Snapshot.Payload.ActiveClaims {
		if c.TaskID != "" {
			activeClaimByTask[c.TaskID] = true
		}
	}
	if conf != nil {
		for _, c := range conf.ActiveClaims {
			if c.TaskID != "" {
				activeClaimByTask[c.TaskID] = true
			}
		}
	}

	out := make([]StatePRDSummary, 0, len(snap.Snapshot.Payload.PRDs))
	for _, prd := range snap.Snapshot.Payload.PRDs {
		id := strings.TrimSpace(prd.ID)
		prdID := strings.TrimSpace(prd.PRDID)
		if id == "" {
			id = prdID
		}
		if id == "" {
			continue
		}
		key := canonicalPRDKey(id)
		if prdID != "" {
			key = canonicalPRDKey(prdID)
		}

		title := strings.TrimSpace(prd.Title)
		if title == "" {
			title = strings.TrimSpace(prd.Name)
		}
		rev := prd.Revision
		if rev < 1 {
			rev = 1
		}

		openDecisions := 0
		switch {
		case prd.OpenDecisions != nil:
			openDecisions = *prd.OpenDecisions
		case prd.OpenQuestions != nil:
			openDecisions = *prd.OpenQuestions
		default:
			for _, d := range prd.Decisions {
				switch strings.ToLower(strings.TrimSpace(d.Status)) {
				case "open", "pending", "unresolved":
					openDecisions++
				}
			}
		}
		if openDecisions < 0 {
			openDecisions = 0
		}

		var totalTasks, readyTasks, activeClaims, conflictCount int
		for _, t := range snap.Snapshot.Payload.Tasks {
			if canonicalPRDKey(t.PRDID) != key && canonicalPRDKey(extractTaskPRDPrefix(t.ID)) != key {
				continue
			}
			totalTasks++
			st := strings.ToLower(strings.TrimSpace(t.Status))
			switch st {
			case "ready", "open", "todo":
				readyTasks++
			case "claimed", "in_progress", "active", "working":
				activeClaims++
			default:
				if t.ActiveClaimID != "" || activeClaimByTask[t.ID] {
					activeClaims++
				}
			}
			if _, hasConflict := conflictsByTask[t.ID]; hasConflict {
				conflictCount++
			}
		}

		out = append(out, StatePRDSummary{
			ID:            id,
			PRDID:         prdID,
			Title:         title,
			Status:        strings.TrimSpace(prd.Status),
			Revision:      rev,
			OpenDecisions: openDecisions,
			ReadyTasks:    readyTasks,
			ActiveClaims:  activeClaims,
			TotalTasks:    totalTasks,
			ConflictCount: conflictCount,
		})
	}
	return out
}

func projectTasks(snap *anvilSnapshotEnvelope, conf *anvilConflictsResponse, prdFilter string) []StateTaskItem {
	if snap == nil {
		return nil
	}
	filterKey := canonicalPRDKey(prdFilter)

	filtered := make([]anvilSnapshotTask, 0, len(snap.Snapshot.Payload.Tasks))
	for _, t := range snap.Snapshot.Payload.Tasks {
		if filterKey != "" {
			tKey := canonicalPRDKey(t.PRDID)
			if tKey == "" {
				tKey = canonicalPRDKey(extractTaskPRDPrefix(t.ID))
			}
			if tKey != filterKey {
				continue
			}
		}
		filtered = append(filtered, t)
	}

	// Build holder, branch, and worktree lookup maps from claims & telemetry.
	holderByTask := make(map[string]string)
	branchByTask := make(map[string]string)
	worktreeByTask := make(map[string]string)

	for tid, tel := range snap.ClaimTelemetry {
		if tel.ClaimedBy != "" {
			holderByTask[tid] = tel.ClaimedBy
		}
	}
	for _, c := range snap.Snapshot.Payload.ActiveClaims {
		if c.TaskID == "" {
			continue
		}
		if c.Holder != "" {
			holderByTask[c.TaskID] = c.Holder
		} else if c.ClaimedBy != "" {
			holderByTask[c.TaskID] = c.ClaimedBy
		}
		if c.Branch != "" {
			branchByTask[c.TaskID] = c.Branch
		}
		if c.WorktreePath != "" {
			worktreeByTask[c.TaskID] = c.WorktreePath
		}
	}
	if conf != nil {
		for _, c := range conf.ActiveClaims {
			if c.TaskID == "" {
				continue
			}
			if c.ClaimedBy != "" {
				holderByTask[c.TaskID] = c.ClaimedBy
			} else if c.Holder != "" {
				holderByTask[c.TaskID] = c.Holder
			}
			if c.Branch != "" {
				branchByTask[c.TaskID] = c.Branch
			}
			if c.WorktreePath != "" {
				worktreeByTask[c.TaskID] = c.WorktreePath
			}
		}
	}

	conflictsByTask := buildTaskConflicts(filtered, conf)
	depsByTask := make(map[string][]string, len(filtered))
	for _, t := range filtered {
		depsByTask[t.ID] = extractTaskDependencies(t)
	}
	waves := computeTaskWaves(filtered, depsByTask)

	out := make([]StateTaskItem, 0, len(filtered))
	for _, t := range filtered {
		title := strings.TrimSpace(t.Title)
		if title == "" {
			title = t.ID
		}
		status := strings.ToLower(strings.TrimSpace(t.Status))
		if status == "" {
			status = "ready"
		}

		holderStr := strings.TrimSpace(t.Holder)
		if holderStr == "" {
			holderStr = strings.TrimSpace(holderByTask[t.ID])
		}
		var holderPtr *string
		if holderStr != "" {
			h := holderStr
			holderPtr = &h
		}

		wtStr := strings.TrimSpace(t.WorktreePath)
		if wtStr == "" {
			wtStr = strings.TrimSpace(worktreeByTask[t.ID])
		}
		var wtPtr *string
		if wtStr != "" {
			p := wtStr
			wtPtr = &p
		}

		branchStr := strings.TrimSpace(t.Branch)
		if branchStr == "" {
			branchStr = strings.TrimSpace(branchByTask[t.ID])
		}
		var branchPtr *string
		if branchStr != "" {
			br := branchStr
			branchPtr = &br
		}

		deps := depsByTask[t.ID]
		if deps == nil {
			deps = []string{}
		}

		cInfo, hasConflict := conflictsByTask[t.ID]
		conflictFiles := cInfo.files
		if conflictFiles == nil {
			conflictFiles = []string{}
		}

		out = append(out, StateTaskItem{
			ID:             t.ID,
			Title:          title,
			Status:         status,
			Priority:       strings.TrimSpace(t.Priority),
			Wave:           waves[t.ID],
			Holder:         holderPtr,
			Dependencies:   deps,
			Conflict:       hasConflict,
			ConflictReason: cInfo.reason,
			ConflictFiles:  conflictFiles,
			WorktreePath:   wtPtr,
			Branch:         branchPtr,
		})
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Wave != out[j].Wave {
			return out[i].Wave < out[j].Wave
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func extractTaskDependencies(t anvilSnapshotTask) []string {
	seen := make(map[string]struct{})
	deps := make([]string, 0, len(t.DependsOn)+len(t.DependencyRefs))
	add := func(dep string) {
		dep = strings.TrimSpace(dep)
		if dep == "" {
			return
		}
		if _, ok := seen[dep]; ok {
			return
		}
		seen[dep] = struct{}{}
		deps = append(deps, dep)
	}
	for _, d := range t.DependsOn {
		add(d)
	}
	for _, ref := range t.DependencyRefs {
		if ref.PRDID != "" && ref.TaskID != "" {
			add(ref.PRDID + ":" + ref.TaskID)
		} else if ref.TaskID != "" {
			add(ref.TaskID)
		}
	}
	return deps
}

func computeTaskWaves(tasks []anvilSnapshotTask, depsByTask map[string][]string) map[string]int {
	inSet := make(map[string]anvilSnapshotTask, len(tasks))
	byLocal := make(map[string]string, len(tasks))
	for _, t := range tasks {
		inSet[t.ID] = t
		if t.LocalID != "" {
			byLocal[t.LocalID] = t.ID
		}
	}

	memo := make(map[string]int, len(tasks))
	visiting := make(map[string]bool, len(tasks))

	var calc func(id string) int
	calc = func(id string) int {
		if w, ok := memo[id]; ok {
			return w
		}
		t, ok := inSet[id]
		if !ok {
			return 0
		}
		if t.Wave > 0 {
			memo[id] = t.Wave
			return t.Wave
		}
		if visiting[id] {
			return 1
		}
		visiting[id] = true
		maxDep := 0
		for _, dep := range depsByTask[id] {
			depID := dep
			if _, exists := inSet[depID]; !exists {
				if mapped, ok := byLocal[dep]; ok {
					depID = mapped
				} else {
					continue
				}
			}
			if dw := calc(depID); dw > maxDep {
				maxDep = dw
			}
		}
		visiting[id] = false
		w := maxDep + 1
		memo[id] = w
		return w
	}

	for _, t := range tasks {
		calc(t.ID)
	}
	return memo
}

func computeStateStatusCounts(tasks []StateTaskItem) StateStatusCounts {
	var counts StateStatusCounts
	for _, t := range tasks {
		if t.Conflict {
			counts.Conflicts++
		}
		switch t.Status {
		case "ready", "open", "todo":
			counts.Ready++
		case "in_progress", "claimed", "active", "working":
			counts.Active++
		case "in_review", "review", "submitted":
			counts.InReview++
		case "done", "completed", "merged":
			counts.Done++
		case "blocked", "failed":
			counts.Blocked++
		}
	}
	return counts
}

func canonicalPRDKey(id string) string {
	s := strings.TrimSpace(id)
	if strings.HasPrefix(s, "PRD-") {
		s = strings.TrimPrefix(s, "PRD-")
	}
	return s
}

func extractTaskPRDPrefix(taskID string) string {
	if idx := strings.IndexByte(taskID, ':'); idx > 0 {
		return taskID[:idx]
	}
	return ""
}

func stringSliceContains(xs []string, target string) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}
