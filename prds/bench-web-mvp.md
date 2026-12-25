# Project: Anvil Bench Dedicated Production Frontend, Control API, and First-Customer MVP Gate

**Depends on PRDs:** bench-edge-and-egress, bench-runtime-and-storage, bench-state-and-swarm

## Summary

Build and ship **`anvil-bench api`** (`127.0.0.1:18468`, per-resource HMAC key, CSRF, SSE) and the **new standalone production frontend (`web/` → `web/dist/` embedded via Go `embed.FS`)** unifying Workbench Launcher + live SSE provisioning, Collaboration Switcher & Invite Hub, **Anvil State RS PRD/Task & Persistent Bot Agent Message Board UI**, and Operator Console (one-screen Create User, Grants, Fleet Ops, Edge & Cert Health), culminating in the end-to-end First-Customer MVP qualification gate.

## Problem Statement & Why Now

Even after backend layers are unified, a collection of separate portals, hardcoded `HTTP 202` HTML pages, raw `/_anvil/*` URLs, and CLI-only `users create` commands does not feel like a finished product to first customers. Shipping one dedicated, accessible, strict-CSP frontend embedded in the `anvil-bench` binary turns the entire stack into a cohesive, ready-to-launch product.

## Target Users & Journeys

- **First Customer (`member`):** Opens `https://bench.example.test/`, watches real-time SSE provisioning steps, launches their `16 GiB` bench, shares invite links visually, manages `anvil-rs` PRDs/tasks, hires persistent bot swarms, and chats with `@prd-lead`, `@impl-1`, and `@verifier` directly on the live Agent Message Board.
- **Operator (`admin`):** Creates a new customer account directly in the Operator Console (closing the CLI-only gap), adjusts grants, inspects live `16 GiB` disk/inode usage, triggers Stop/Start/Revoke/Upgrade actions, and monitors tunnel, TLS leaf cert, Connect 24h cert, and backup health.

## Goals

- Serve embedded `web/dist/` static assets and authenticated `/api/v1/*` + SSE routes from `anvil-bench api` using a single per-resource `0600` HMAC key and strict CSRF enforcement.
- Display live SSE provisioning stages, `16 GiB` storage/inode gauges, runtime toolchain badges, and one-click Open/My Bench/Restart controls in the Workbench Launcher.
- Display owned and invited benches plus visual invite link creation and one-click switching inside the Collaboration Hub.
- Display `anvil-rs` PRDs/tasks, persistent bot role/budget cards, worktree badges, transcript links, and an interactive `@mention` composer for the live Agent Message Board.
- Allow operators to create users, assign grants, stop/start/revoke/upgrade sandboxes, and verify edge/certificate/backup health entirely inside the Operator Console.
- Verify the complete end-to-end MVP across two isolated users, SSRF blocks, crash-consistent backup/restore, and desktop/mobile live browser viewports.

## Non-Goals

- Adding third-party analytics, external CDNs, or browser-side host secrets.
- Implementing billing, SaaS Stripe checkout, or public anonymous sign-up in v1.0.
- Implementing multi-node cluster scheduling UI (post-MVP v2.0).

## Success Metrics & KPIs

- Fresh user onboarding from Operator Console **Create User** to ready `16 GiB` bench + live Agent Message Board requires zero SSH commands.
- Desktop (`1280×800`) and mobile (`390×844`) browser checks return HTTP `200`, zero console errors, zero horizontal overflow, and strict CSP compliance.
- Two-user qualification suite passes 100% of isolation, SSRF, revocation, persistence, swarm board, and backup/restore checks.

## Requirements

- R001: `anvil-bench api` binds loopback `127.0.0.1:18468`, verifies `acai1` using its dedicated per-resource HMAC key (never shared `gateway.env`), enforces CSRF on all mutating `POST`/`PATCH` routes, serves `web/dist/` via Go `embed.FS`, sets strict nonce/hash CSP and `Cache-Control: no-store` on API responses, and implements every endpoint in `contracts/control-api.v1.json`.
- R002: `web/` builds deterministically into `web/dist/` with zero external CDNs, self-hosted assets, WCAG 2.2 keyboard/ARIA support, and responsive layouts across `1280×800` desktop and `390×844` mobile viewports.
- R003: The Workbench Launcher displays bench status (`ready`, `provisioning`, `stopped`, `revoked`, `upgrading`), step-by-step SSE provisioning progress (replacing 3-second meta-refresh), `16 GiB` storage/inode meter, active toolchain badges, and Open/My Bench/Restart controls.
- R004: The Collaboration & Switcher Hub lists owned and invited benches, generates/copies single-origin invite links (`/_anvil/join/<id>/<token>`), shows collaborator state, and performs one-click switching (`/_anvil/switch/<id>`).
- R005: The **Anvil State & Agent Message Board** workspace displays PRD revisions, open decisions, task waves, persistent bot cards (`@name`, role/provenance badge, worktree mode, model, live `tokensUsed`/`maxTokens`, paused/fallback state, transcript link), and a live SSE Agent Message Board feed with inline `@mention` composer and Hire/Pause/Resume/Budget controls.
- R006: The Operator Console (strictly gated to `admin`) provides one-screen **Create User** (`username`, `email`, initial grants, password-setup email dispatch), role/grant/disable controls, live fleet table with Stop/Start/Revoke/Upgrade actions, `max_sandboxes` and `/data` free-space gauges, and Edge/Auth/Cert/Backup health indicators.
- R007: The First-Customer MVP qualification suite validates end-to-end two-user isolation, SSRF denial, live `/chord` revocation, `16 GiB` persistence across restart and upgrade, live `anvil-rs` + persistent bot board coordination, crash-consistent backup/restore drill, and desktop/mobile browser rendering.

## Architecture & Technical Constraints

- Zero Node runtime required in production to serve `web/dist/` (embedded directly into the Go `anvil-bench` binary).
- All `/api/v1/admin/*` routes verify `role === "admin"` server-side on every request; UI hiding is never treated as authorization.
- External CDNs, third-party fonts, and inline script tags without nonces are forbidden by CSP.

## Edge Cases & Failure Modes

- SSE stream disconnects gracefully reconnect with backoff and resume from last seen board `seq`.
- Mutating requests missing or carrying an invalid CSRF token return `HTTP 403` without invoking backend actions.
- Non-admin callers hitting `/api/v1/admin/*` return `HTTP 403`.
- Empty states (zero swarms, zero invites, zero secondary users) render clear next actions rather than blank screens.

## Acceptance Criteria

- When `anvil-bench api` serves `web/dist/` and `/api/v1/*`, then valid requests match `contracts/control-api.v1.json`, missing CSRF returns `403`, and non-admin callers hitting `/api/v1/admin/*` receive `403`.
- When a user opens the Launcher while provisioning runs, then SSE progress events advance step-by-step until the bench reaches `ready` without full-page meta-refresh flicker.
- When a user opens the State & Swarm Board view, then PRDs/tasks, persistent bot role/budget cards, and live `@mention` posts render and submitting a message posts idempotently with `request_id`.
- When an operator creates a user and triggers sandbox Stop/Start/Revoke/Upgrade in the Operator Console, then each mutation dispatches through the expected backend contract and refreshes state cleanly.
- When desktop (`1280×800`) and mobile (`390×844`) qualification tests run against the built frontend, then all views render with HTTP `200`, `0` horizontal overflow, and `0` console errors.

## Risks

- Re-rendering high-frequency SSE swarm board updates can cause jank on large boards; virtualize or window post lists and batch state updates.
- Embedding `web/dist/` inside the Go binary requires keeping committed `web/dist/` output deterministic and clean in CI.
- Misconfigured CSP could break SSE or styles; test exact response headers inside automated Playwright/Chrome verification.

## Rollout, Observability & Rollback

- Gate first-customer release on the complete checklist in `docs/design/14-v1-mvp-roadmap.md`.
- Record UI/admin actions in SQLite `audit_events` with actor principal and outcome.
- Roll back to prior `anvil-bench` binary release without mutating `control.db` or user volumes.

## Open Questions

- Choose the `web/` frontend stack (React 19 + Vite matching `anvil-state-rs/apps/web` vs. lighter Preact/TypeScript bundle).
- Should the default landing view after login open the Launcher (`/`) directly or jump into the user's bench when already `ready`?
- Confirm whether `web/` should include a dark/light theme toggle or follow system color preference automatically.

## Features

### F001: Authenticated Control API (`anvil-bench api`)

Deliver the loopback HTTP/SSE server embedding `web/dist/` with strict `acai1`, CSRF, and admin authorization.

**Requirements:** R001

### F002: Dedicated Production Frontend (`web/`)

Deliver the responsive launcher, switcher/invite hub, **Anvil State & Agent Message Board** UI, and Operator Console.

**Requirements:** R002, R003, R004, R005, R006

### F003: First-Customer MVP End-to-End Qualification

Deliver automated two-user isolation, SSRF, swarm board, backup/restore, and desktop/mobile browser qualification.

**Requirements:** R007

## Tasks

### T501: Implement `anvil-bench api` HTTP/SSE server and `embed.FS` hosting

**Feature:** F001
**Priority:** critical
**Likely files:** internal/api/server.go, internal/api/csrf.go, internal/api/admin.go, internal/api/api_test.go
**Dependencies:** None

Build the `127.0.0.1:18468` HTTP/SSE server using `internal/crypto` per-resource `acai1` verification, CSRF checks on all mutations, strict CSP + `no-store` headers, Go `embed.FS` serving of `web/dist/`, and every endpoint declared in `contracts/control-api.v1.json`.

**Acceptance criteria:**
- When valid member and admin requests hit `/api/v1/me/*` and `/api/v1/admin/*`, then responses match `contracts/control-api.v1.json` with strict CSP and `no-store`.
- When CSRF is missing or a `member` calls `/api/v1/admin/*`, then `anvil-bench api` rejects with `HTTP 403`.

**Verification:**
- `go test ./internal/api/...` (covers 1, 2)

### T502: Scaffold standalone `web/` build and strict-CSP design tokens

**Feature:** F002
**Priority:** high
**Likely files:** web/package.json, web/index.html, web/src/styles.css, web/src/main.tsx, web/src/api.ts
**Dependencies:** T501

Initialize the standalone frontend build producing deterministic static `web/dist/` bundles with zero external CDNs, responsive grid tokens, accessible focus/ARIA primitives, and typed `bench-api` client helpers.

**Acceptance criteria:**
- When `npm --prefix web test` and build run, then static `web/dist/` compiles cleanly with zero external CDN URLs.
- When `api.ts` sends a mutating request or handles a `403`/`503` response, then it attaches the CSRF token and surfaces structured error messages cleanly.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T503: Build Workbench Launcher with live SSE provisioning and storage meter

**Feature:** F002
**Priority:** high
**Likely files:** web/src/views/Launcher.tsx, web/src/views/Launcher.test.tsx
**Dependencies:** T502

Implement the customer landing view displaying bench status, step-by-step SSE provisioning progress with reconnect backoff, `16 GiB` disk and `524,288`-inode meters, toolchain badges, and Open/My Bench/Restart actions.

**Acceptance criteria:**
- When `provisioning_progress` SSE events arrive, then step indicators advance cleanly and transition to **Open Bench** on `ready`.
- When SSE disconnects transiently or storage nears quota, then reconnect backoff engages and warning status renders accessibly.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T504: Build Collaboration Switcher and Visual Invite Hub

**Feature:** F002
**Priority:** medium
**Likely files:** web/src/views/Collaborate.tsx, web/src/views/Collaborate.test.tsx
**Dependencies:** T502

Implement owned and invited bench cards, visual invite link creation and copy controls (`/_anvil/join/<id>/<token>`), collaborator roster, and one-click switching (`/_anvil/switch/<id>`).

**Acceptance criteria:**
- When an owner generates an invite link, then the UI displays the copyable `/_anvil/join/` URL and updates collaborator counts.
- When the user has zero invites or switches to an unauthorized bench, then clear empty or `403` error states display.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T505: Build Anvil State PRD/Task and Persistent Bot Agent Message Board UI

**Feature:** F002
**Priority:** critical
**Likely files:** web/src/views/SwarmBoard.tsx, web/src/views/StatePanel.tsx, web/src/views/SwarmBoard.test.tsx
**Dependencies:** T502

Implement the integrated `anvil-rs` PRD/task wave panel, persistent bot cards (`@name`, role/provenance badge, worktree mode, model, `tokensUsed`/`maxTokens`, paused/fallback state, transcript link), live SSE Agent Message Board feed with highlighted `@mentions`, idempotent inline composer, and Hire/Pause/Resume/Budget controls.

**Acceptance criteria:**
- When live SSE board posts and budget alerts arrive, then entries appear in monotonic `seq` order with highlighted `@mentions` and updated member token meters.
- When posting fails or a user hits an unavailable `anvil-rs` backend, then the draft message is preserved and an actionable retry error displays.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T506: Build Operator Console (Create User, Grants, Fleet Ops, Edge/Cert Health)

**Feature:** F002
**Priority:** critical
**Likely files:** web/src/views/AdminConsole.tsx, web/src/views/AdminConsole.test.tsx
**Dependencies:** T502

Implement the admin-only Operator Console with one-screen **Create User** (`username`, `email`, initial grants, password-setup email toggle), role/grant/disable controls, live fleet table with confirmed Stop/Start/Revoke/Upgrade actions, `max_sandboxes` and `/data` free-space gauges, and Edge/Auth/Cert/Backup health cards.

**Acceptance criteria:**
- When an operator submits **Create User** or triggers a confirmed sandbox `upgrade`, then `bench-api` receives schema-valid JSON and the UI updates status cleanly.
- When a `403` response is returned for a non-admin session, then the Operator Console displays an access-denied screen without exposing fleet data.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T507: Build First-Customer MVP E2E qualification and viewport suite

**Feature:** F003
**Priority:** critical
**Likely files:** tests/qualification/test_mvp_e2e.py, tests/qualification/test_ui_viewports.py
**Dependencies:** T503, T504, T505, T506

Author automated E2E qualification verifying two-user isolation, SSRF denial matrix, live WebSocket revocation, `16 GiB` persistence across restart/upgrade, live `anvil-rs` + persistent bot swarm board coordination, crash-consistent backup/restore drill, and `1280×800` / `390×844` browser rendering checks.

**Acceptance criteria:**
- When the qualification suite runs against a staging MVP stack, then every isolation, SSRF, revocation, persistence, swarm board, and restore assertion passes.
- When desktop (`1280×800`) and mobile (`390×844`) viewport checks run, then every view returns HTTP `200`, `0` console errors, and `scrollWidth <= clientWidth`.

**Verification:**
- `python3 -m unittest discover -s tests/qualification -p "test_mvp_*.py"` (covers 1, 2)
