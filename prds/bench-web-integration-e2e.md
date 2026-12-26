# Project: Anvil Bench Single-Origin Web Integration, Shell Plugin, Accessibility, and Real E2E Gate

**Depends on PRDs:** PRD-bench-security-and-ipc, PRD-bench-boot-and-runtime, PRD-bench-state-swarm-live

## Summary

Complete full-stack integration across `contracts/control-api.v1.json`, `internal/api`, `plugins/anvil-bench-shell`, `web/`, embedded `web/dist/`, and real Go-backed Chrome CDP qualification suites—resolving audit tickets `AB-004` (API/web), `AB-007` (shell plugin packaging), `AB-010` (StatePanel), `AB-011`, `AB-012`, `AB-029` (web), `AB-031` (web), `AB-032`, `AB-033`, `AB-034`, `AB-035`, `AB-047` (SwarmBoard SSE), `AB-048`, `AB-049`, and `AB-053`.

## Problem Statement & Why Now

The initial frontend and plugin tasks passed isolated Vitest/Node mocks while masking severe end-to-end integration bugs: all four `Capabilities` mutations had zero API endpoints or callbacks, `plugins/anvil-bench-shell` lacked a `plugin.json`/build and called React hook `useOpenConversation()` inside a DOM event listener, `anvil:focus-worktree` dropped real `WorktreeManager` paths, `api.mutateSwarmMember()` sent fields rejected `400` by `swarmbridge`, `SwarmBoard` had no `update_budget` UI and discarded `members.json`, `connect_gateway_cert_expires_seconds` mismatched Go's JSON tag, `AdminFleet` latched `Access denied` on any `403`, translucent amber/red badges and Night primary buttons in `theme.css` failed WCAG `4.5:1`, and `test_ui_viewports.py` ran against a GET-only Python stub instead of the real Go server.

## Target Users & Journeys

- **Invited Developer (`member`):** Uses one unified single-origin `https://bench.example.test` shell with embedded `/_runtime/` viewport, working `Capabilities` router-key and memory-draft persistence, collaborator `?bench_id=` scoping, budget editing and dual replay export in `SwarmBoard`, working `focus-worktree`/`open-conversation` deep links, and WCAG 2.2 AA contrast and keyboard navigation.
- **Fleet Operator (`admin`):** Views live `fleet.edge` readiness, manages sandboxes without false `403` lockouts on CSRF/protected-principal errors, sees pending approval badges immediately, and signs out cleanly.

## Goals

- Complete `contracts/control-api.v1.json` and `internal/api` with `/me/session`, `/me/signout`, `Capabilities` mutations, single-origin `/_runtime/` `embed_url`, `?bench_id=` / `__Host-roam-target` scoping, tight CSP (no DOM nonce exposure), case-insensitive API path guards, and bidirectional parity testing.
- Ship a compiled browser-loadable `plugins/anvil-bench-shell` bundle with `plugin.json`, legal React hook usage, dynamic single-origin `postMessage`, active-context/connection telemetry, sandboxed `focus-worktree` acceptance, and WCAG-compliant Night buttons.
- Align `web/src/` types, error handling, CSRF recovery, WCAG `4.5:1` contrast, keyboard/ARIA semantics, `update_budget` UI, dual `board.jsonl`/`members.json` replay export, and real `anvil-rs` v2 parsing across all five workspaces.
- Rebuild deterministic `web/dist/` guarded by `web/embed_test.go`, package `anvil.bench-shell` into the guest `Dockerfile`, and upgrade `tests/qualification/` to exercise real Go daemons, dialogs, SSE, and compiled `anvil.bench-shell` in headless Chrome.

## Non-Goals

- Changing the visual world away from **Vellum Drafting** daylight / **Blueprint Night** defined in `DESIGN.md`.
- Adding external CDNs, third-party fonts, or pay-per-token analytics.

## Success Metrics & KPIs

- All four `Capabilities` mutations, `SwarmBoard` `update_budget`, dual replay export, and bench switching succeed end-to-end inside `<App />` with zero mocked callbacks.
- Alpha-composited WCAG contrast tests pass `>= 4.5:1` across both themes in `web/src/styles/tokens.css` and `plugins/anvil-bench-shell/theme.css`.
- `test_ui_viewports.py` and `test_mvp_e2e.py` pass against real compiled `anvil-bench` daemons with `0` console errors and `0px` horizontal overflow across `1280×800` and `390×844` (including `<dialog>` modals).

## Requirements

- R001: `contracts/control-api.v1.json` and `internal/api` expose `GET /me/session`, `POST /me/signout` (expiring `__Host-anvil-csrf`), `POST/PATCH/DELETE /me/capabilities/router-keys*`, `GET/PUT /me/capabilities/memory`, complete swarm/state `$defs`, single-origin `embed_url: "https://bench.example.test/_runtime/"`, optional `branch` on `anvil:focus-worktree`, `?bench_id=` + verified `__Host-roam-target` fallback, tight `buildHTMLCSP` (zero unused DOM nonce), case-insensitive `isAPIPath`/`isInternalProxyPath`, and bidirectional `TestControlAPIContractParity`.
- R002: `plugins/anvil-bench-shell` ships `plugin.json` (`"id": "anvil.bench-shell"`), builds browser ESM `dist/web.js`, resolves `allowedOrigin` dynamically from `window.location.origin`/host config, invokes `useOpenConversation()` inside `AnvilBenchTitleBarView` render, emits `runtime:active-context` and `runtime:connection`, accepts normalized `/sandbox/data/...` paths (rejecting `..` segments) and optional `branch`, and fixes Blueprint Night primary buttons (`>= 4.5:1`) with scoped CSS selectors.
- R003: `web/index.html`, `api.ts`, `App.tsx`, `Shell.tsx`, and `tokens.css`/`shell.css` remove `<meta name="csp-nonce">`, wire all new endpoints/aligned DTOs (`MutateSwarmMemberRequest`, `connect_gateway_cert_expires_in_seconds`, `HealthProbeResult`), auto-recover `403 csrf_*`, map `cannot_modify_self`/`cannot_delete_self`/`protected_principal`, keep switching in-shell over `/_runtime/` + `?bench_id=`, fall back to pathname routes, wire nav badges + `linkedPrd`, fix `--amber: #8a5000` / Night `--mark-red: #ff8075`, hide closed mobile `#nav-rail` (`visibility: hidden` + `inert`), and fix `⌘K` `combobox`/`aria-activedescendant` + `#identity-menu` Escape/Arrow focus.
- R004: `ActiveBench`, `Benches`, `Capabilities`, `AdminFleet`, and `AdminHealth` validate single-origin `/_runtime/`, add `data-anvil-runtime="true"`, include `allow-modals allow-popups-to-escape-sandbox`, enforce all 5 `RuntimeCapabilityFlags`, copy full `${origin}${joinPath}` invite URLs, default `Capabilities` to `context.api.*` with real CLI/origin snippets, render `fleet.edge`, latch `Access denied` strictly on `admin_required`/`revoked`, and drop `ExtendedHealthProbe`.
- R005: `SwarmBoard` and `StatePanel` use typed `apiClient.mutateSwarmMember()`, add **Edit budget** (`update_budget` + `force`), accept `{ boardId, board }`, export both `board.jsonl` and `members.json`, split `lastPostSeqRef` (`?since=`) vs `lastEventIdRef` (`Last-Event-ID`), handle `member.updated`/`member.budget_limit`/`board.updated`/`policy.updated`, reload on `activeBenchId`, parse `ref.prd_id`/`dependency_refs`/`needs_review`/`anvil-rs prd parse`, fix ARIA `toolbar`/roving `tablist`/Escape focus, align `PRIMARY_FILTER_TABS`, and match backend case-sensitive `extractMentions`.
- R006: Deterministic `web/dist/` rebuilds cleanly with `web/embed_test.go` verifying every asset reference resolves in `SubDistFS()` with zero external CDNs, zero `runtime.bench.*` references, and zero `<meta name="csp-nonce">`.
- R007: Guest `Dockerfile` packages compiled `plugins/anvil-bench-shell` into `/etc/pi/plugins/anvil.bench-shell`, and `tests/qualification/{test_guest_images,test_ui_viewports,test_mvp_e2e}.py` verify real compiled `anvil-bench` daemons, `anvil-rs web 0.1.0`, `anvil.swarm`, compiled `anvil.bench-shell`, dialogs, CSRF mutations, 6-step SSE, non-admin `403`, cross-tenant switch denial, and multi-collaborator invite joins.

## Architecture & Technical Constraints

- Single-origin `/_runtime/` embedding uses `frame-src 'self'` on `bench-api` and `frame-ancestors 'self'` + `Service-Worker-Allowed` stripping on `bench-proxy` (zero `allow-top-navigation` on the iframe `sandbox`).
- Keep zero external CDNs/fonts and zero `localhost` URLs in `web/dist/` and `plugins/anvil-bench-shell/`.
- Keep `web/dist/` assets cleanly tracked (fixed by `T601` `.gitignore` anchor) and validated by `web/embed_test.go`.

## Edge Cases & Failure Modes

- Mixed-case `/API/v1/me/bench` returns `401`/`404` JSON instead of `index.html`.
- `403 csrf_invalid` refreshes the CSRF token automatically once without locking out the session; `403 protected_principal` in `AdminFleet` displays an inline error without latching `Access denied`.
- `focus-worktree` accepts `/sandbox/data/workspace.worktrees/wt-1` (even with `branch: ""`) while rejecting `/etc/passwd` and `/sandbox/data/../etc/passwd`.
- Receiving `id: 100\nevent: member.updated` updates `Last-Event-ID: 100` while keeping `?since=` anchored to the last `BoardPost.seq`.
- Typing `@Verifier`, `bob+dev@example.test`, or `@@verifier` does not render false-positive `@mention` highlights.

## Acceptance Criteria

- When `TestControlAPIContractParity` runs in `internal/api`, then every server route and contract endpoint matches bidirectionally with single-origin `embed_url` and working `Capabilities`/`signout` routes.
- When compiled `plugins/anvil-bench-shell/dist/web.js` mounts in React 19, then `useOpenConversation()` runs legally, `sendActiveContext`/`sendConnection` emit, `focus-worktree` accepts sandbox paths, and Night primary buttons meet `>= 4.5:1`.
- When `npm --prefix web test` executes, then contrast checks, CSRF recovery, `AdminFleet` `403` guards, `update_budget`, dual replay export, SSE cursor separation, ARIA rules, `@mention` parity, and `Capabilities` mutations all pass.
- When `go test -race ./web/...` runs, then every `dist/index.html` asset resolves in `SubDistFS()` with zero external CDNs, zero `runtime.bench.*`, and zero `<meta name="csp-nonce">`.
- When `tests/qualification/{test_guest_images,test_ui_viewports,test_mvp_e2e}.py` run, then real Go daemons, dialogs, SSE, mutations, isolation checks, and `1280×800` / `390×844` viewports all pass with `0` console errors and `0px` horizontal overflow.

## Risks

- Re-anchoring `ActiveBench` onto single-origin `/_runtime/` requires updating test fixtures referencing `runtime.bench.example.test` cleanly in the same PR wave.
- Real Go-backed Chrome CDP qualification must allocate ephemeral temp ports/short `/tmp/ab-*` UDS paths so parallel CI runs never collide.

## Rollout, Observability & Rollback

- Land `T901` (`control-api.v1.json` + `internal/api`) first, then `T902` (`anvil-bench-shell`) and `T903` (shell/api/CSS) in parallel, then `T904` and `T905` views in parallel, then `T906` (`web/dist/`), and finally `T907` (guest packaging + real E2E gate).
- Emit structured plain-language UI error alerts for every `400`/`403`/`429`/`503` error code.
- Rollback reverts the PR and rebuilds `web/dist/` deterministically from git source.

## Decisions

- D001: Owner authorized full continuous execution of all four remediation PRDs (`A1`).
- D002: Single-writer SQLite per UID (`A2`).
- D003: Single-origin `https://bench.example.test` with `/_runtime/` path routing (`A3`).
- D004: Per-sandbox host UDS `/.openshell/run/{state,swarm}.sock` (`A4`).
- D005: Include full `AB-001`..`AB-053` remediation scope (`A5`).

## Features

### F001: Complete Control API Contract and Single-Origin Runtime Shell Plugin

Close undocumented/missing endpoints in `internal/api` and ship the browser-ready `anvil.bench-shell` plugin.

**Requirements:** R001, R002

### F002: Unified Frontend Wiring, Accessibility, and Embedded Bundle Guard

Align `web/src/` contracts, CSRF/error recovery, WCAG `4.5:1`/ARIA compliance, Swarm/State features, and verified `web/dist/` embedding.

**Requirements:** R003, R004, R005, R006

### F003: Guest Shell Packaging and Real Go-Backed E2E Qualification Gate

Install `anvil.bench-shell` into the guest image and replace mock-only qualification scripts with live Go/Node/Chrome E2E tests.

**Requirements:** R007

## Tasks

### T901: Complete `control-api.v1.json` and `internal/api` endpoints, CSP, `?bench_id=`, and 2-way parity

**Feature:** F001
**Priority:** critical
**Likely files:** contracts/control-api.v1.json, internal/api/server.go, internal/api/admin.go, internal/api/api_test.go
**Dependencies:** None

Add `/me/session`, `/me/signout`, `POST/PATCH/DELETE /me/capabilities/router-keys*`, `GET/PUT /me/capabilities/memory`, and complete `$defs` (single-origin `embed_url: "https://bench.example.test/_runtime/"`, optional `branch` on `anvil:focus-worktree`); support `?bench_id=` + verified `__Host-roam-target` fallback; tighten `buildHTMLCSP` (no unused DOM nonce); classify `isAPIPath`/`isInternalProxyPath` case-insensitively; assert bidirectional `TestControlAPIContractParity`.

**Acceptance criteria:**
- When `Capabilities` mutations, `/me/session`, `/me/signout`, `?bench_id=`, or mixed-case `/API/v1/me/bench` hit `internal/api`, then authorized calls enforce CSRF and succeed, `/API/*` fails closed (`401`/`404` JSON), and CSP exposes no DOM nonce.
- When `TestControlAPIContractParity` runs, then server routes and `control-api.v1.json` match bidirectionally.

**Verification:**
- `go test -race ./internal/api/...` (covers 1, 2)

### T902: Bundle `plugins/anvil-bench-shell`, fix React hook crash, dynamic origin, `focus-worktree`, and Night buttons

**Feature:** F001
**Priority:** critical
**Likely files:** plugins/anvil-bench-shell/package.json, plugins/anvil-bench-shell/plugin.json, plugins/anvil-bench-shell/web.tsx, plugins/anvil-bench-shell/theme.css, plugins/anvil-bench-shell/web.test.ts, plugins/anvil-bench-shell/dist/web.js
**Dependencies:** T901

Add `plugin.json` (`"id": "anvil.bench-shell"`) and ESM build (`dist/web.js`), resolve `allowedOrigin` dynamically, invoke `useOpenConversation()` inside `AnvilBenchTitleBarView` render body (ref opener), wire `sendActiveContext`/`sendConnection`, accept normalized `/sandbox/data/...` paths (rejecting `..` segments) and optional `branch`, fix Night primary button tokens (`>= 4.5:1`), and scope button CSS instead of bare `button`.

**Acceptance criteria:**
- When compiled `dist/web.js` mounts in React 19, then `useOpenConversation()` executes without hook errors, `sendActiveContext`/`sendConnection` emit, and `/sandbox/data/workspace.worktrees/wt-1` (empty or set `branch`) succeeds while `/etc/passwd` and `/sandbox/data/../etc/passwd` drop.
- When Night button tokens and CSS selectors are checked, then primary buttons meet `>= 4.5:1` contrast and bare `button` tags are not globally overridden.

**Verification:**
- `npm --prefix plugins/anvil-bench-shell test` (covers 1, 2)

### T903: Update `web/index.html`, `api.ts`, `App.tsx`, `Shell.tsx`, and `tokens.css`/`shell.css`

**Feature:** F002
**Priority:** critical
**Likely files:** web/index.html, web/src/api.ts, web/src/App.tsx, web/src/components/Shell.tsx, web/src/styles/tokens.css, web/src/styles/shell.css, web/src/Shell.test.tsx
**Dependencies:** T901

Remove `<meta name="csp-nonce">`; update `api.ts` (Capabilities mutations, `signOut`, aligned `MutateSwarmMemberRequest`, `connect_gateway_cert_expires_in_seconds`, `HealthProbeResult`, `?bench_id=`, `403 csrf_*` auto-refresh, `cannot_modify_self`/`cannot_delete_self`/`protected_principal` copy); update `App.tsx` (in-shell `/_runtime/` bench switching, pathname fallback, live nav badges + `linkedPrd`, terminating sign-out); fix `--amber: #8a5000` / Night `--mark-red: #ff8075` (`>= 4.5:1` composited contrast), mobile `#nav-rail` `visibility: hidden`+`inert`, `⌘K` `combobox`/`aria-activedescendant`, and `#identity-menu` Escape/Arrow focus.

**Acceptance criteria:**
- When `Shell.test.tsx` checks alpha-composited WCAG contrast, mobile closed rail tabbing, `⌘K` combobox ARIA, `#identity-menu` Escape focus, and `403 csrf_invalid` recovery, then every assertion passes.
- When `App.tsx` switches benches, navigates to `/operator` or `/swarm`, or signs out, then switching stays in-shell on `/#active`, pathname routes resolve cleanly, and sign-out calls `POST /api/v1/me/signout`.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T904: Update `ActiveBench`, `Benches`, `Capabilities`, `AdminFleet`, and `AdminHealth`

**Feature:** F002
**Priority:** high
**Likely files:** web/src/views/ActiveBench.tsx, web/src/views/Benches.tsx, web/src/views/Capabilities.tsx, web/src/views/AdminFleet.tsx, web/src/views/AdminHealth.tsx, web/src/views/ActiveBench.test.tsx, web/src/views/Capabilities.test.tsx, web/src/views/AdminFleet.test.tsx
**Dependencies:** T903

Switch `ActiveBench` to single-origin `/_runtime/`, add `data-anvil-runtime="true"`, `allow-modals allow-popups-to-escape-sandbox`, enforce all 5 `RuntimeCapabilityFlags`, and drive activity pulse from live events; copy full `${origin}${joinPath}` invite URLs and gate on `guest_invites` in `Benches`; default `Capabilities` to `context.api.*` mutations with dynamic origin and real CLI snippets; render `fleet.edge`, latch `Access denied` strictly on `admin_required`/`revoked`, and drop `ExtendedHealthProbe` in `AdminFleet`/`AdminHealth`.

**Acceptance criteria:**
- When `Capabilities` mutations run with zero override props, `Benches` copies an invite URL, or `ActiveBench` enforces `guest_invites: false` / `deep_link_conversation: false`, then API calls fire, full URLs copy, and disabled capabilities render clean notices.
- When `AdminFleet` receives `403 csrf_invalid` or `403 protected_principal`, then the fleet table stays interactive with an inline error while `fleet.edge` telemetry renders.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T905: Update `SwarmBoard.tsx` and `StatePanel.tsx` (`update_budget`, dual replay, SSE cursor split, v2, ARIA, `@mention`)

**Feature:** F002
**Priority:** high
**Likely files:** web/src/views/SwarmBoard.tsx, web/src/views/StatePanel.tsx, web/src/views/SwarmBoard.test.tsx, web/src/views/Benches.test.tsx
**Dependencies:** T903

Use typed `apiClient.mutateSwarmMember()`, add **Edit budget** dialog (`update_budget` + `force` resume), accept `{ boardId, board }`, download both `board.jsonl` and `members.json`, separate `lastPostSeqRef` (`?since=`) from `lastEventIdRef` (`Last-Event-ID`), handle `member.updated`/`member.budget_limit`/`board.updated`/`policy.updated`, reload on `activeBenchId` with `?bench_id=`, update `StatePanel` (`ref.prd_id`, `dependency_refs`, `needs_review`, `anvil-rs prd parse`), fix ARIA `toolbar`/roving `tablist`/Escape focus, align `PRIMARY_FILTER_TABS`, port exact case-sensitive `extractMentions`, and update single-origin URLs in `Benches.test.tsx`.

**Acceptance criteria:**
- When a bot hits `maxTokens`, `Export replay` runs, `id: 100\nevent: member.updated` arrives, or `activeBenchId` changes, then **Edit budget** unlocks/resumes, both files download, `?since=` stays anchored to `BoardPost.seq`, and `?bench_id=` reloads cleanly.
- When `@Verifier`, `bob+dev@example.test`, or `@@verifier` render, then zero false-positive `<mark>` highlights appear, and primary filter tabs show `All`, `Messages`, `Decisions`, `Reviews`.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T906: Rebuild deterministic `web/dist/` and add `web/embed_test.go` integrity guard

**Feature:** F002
**Priority:** high
**Likely files:** web/embed.go, web/embed_test.go, web/dist/index.html
**Dependencies:** T904, T905

Rebuild `web/dist/` via `npm --prefix web run build` (including updated hashed assets under `web/dist/assets/`) and add `web/embed_test.go` verifying every `<script src>`/`<link href>` resolves in `SubDistFS()`, with zero external CDNs, zero `runtime.bench.*`, and zero `<meta name="csp-nonce">`.

**Acceptance criteria:**
- When `go test -race ./web/...` executes, then every referenced asset resolves inside `SubDistFS()` and zero forbidden origin/CDN/nonce strings exist.
- When `git diff --exit-code -- web/dist` runs after `npm --prefix web run build`, then output matches committed `web/dist/` identically.

**Verification:**
- `go test -race ./web/...` (covers 1, 2)

### T907: Package `anvil.bench-shell` into guest image and upgrade E2E / Chrome CDP qualification suite

**Feature:** F003
**Priority:** critical
**Likely files:** adapters/pi-roam/guest/Dockerfile, adapters/pi-roam/guest/pi.json, tests/qualification/test_guest_images.py, tests/qualification/test_ui_viewports.py, tests/qualification/test_mvp_e2e.py
**Dependencies:** T902, T906

Copy compiled `plugins/anvil-bench-shell` (`plugin.json`, `dist/web.js`, `theme.css`) into `/etc/pi/plugins/anvil.bench-shell`, append `"anvil.bench-shell"` to `adapters/pi-roam/guest/pi.json` `"required"`, assert all 3 required plugins in `test_guest_images.py`, and upgrade `test_ui_viewports.py` + `test_mvp_e2e.py` to exercise real compiled `anvil-bench` daemons, `internal/api`, UDS `swarmbridge`, `anvil.swarm`, `anvil-rs web 0.1.0`, and compiled `anvil.bench-shell` inside single-origin `/_runtime/`—covering all 5 workspaces, `<dialog>` modals at `1280×800` and `390×844`, CSRF mutations, 6-step SSE, non-admin `403`, cross-tenant denial (`403`), and multi-collaborator joins.

**Acceptance criteria:**
- When `test_guest_images.py`, `test_ui_viewports.py`, and `test_mvp_e2e.py` run, then all three `pi.json` plugins install cleanly, real Go API/bridge/swarm mutations succeed, cross-tenant switches return `403`, and multiple collaborators join sequentially.
- When desktop (`1280×800`) and mobile (`390×844`) Chrome CDP checks run across all workspaces and open `<dialog>` modals, then `0` console errors and `0px` horizontal overflow are verified.

**Verification:**
- `python3 -m unittest tests/qualification/test_guest_images.py tests/qualification/test_ui_viewports.py tests/qualification/test_mvp_e2e.py` (covers 1, 2)
