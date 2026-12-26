# Project: Anvil Bench Dedicated Production Frontend, Control API, and First-Customer MVP Gate

**Depends on PRDs:** bench-edge-and-egress, bench-runtime-and-storage, bench-state-and-swarm

## Summary

Build and ship **`anvil-bench api`** (`127.0.0.1:18468`, per-resource HMAC key, CSRF, SSE), the **standalone Vellum Drafting production frontend (`web/` → `web/dist/` via Go `embed.FS`, React 19 + Vite + TypeScript)**, and the **zero-fork Pi Roam `1.11.0` reskin/bridge plugin (`anvil.bench-shell`)**—unifying Active Bench (origin-isolated runtime viewport + live 6-step SSE cold boot), **State & Swarm Control Room** (`anvil-rs` PRDs/waves + `#seq` Agent Message Board + Persistent Bot Roster), Benches & Invites, tabbed Capabilities, and the admin-only Operator Console (one-screen Create User, Router Approvals, Fleet Ops, Edge & Cert Health), culminating in the First-Customer MVP qualification gate.

## Problem Statement & Why Now

Even after backend layers are unified, fragmented portals, raw `/_anvil/*` URLs, blind meta-refresh provisioning pages, raw JSON proxy errors, and CLI-only `users create` commands do not deliver a finished product to first customers. Shipping one dedicated, strict-CSP, runtime-agnostic Operate shell—styled with **Vellum Drafting** daylight and paired **Blueprint Night** (`DESIGN.md`)—turns the entire stack into a cohesive product that can swap Pi Roam for Hermes without rebuilding UI chrome.

## Target Users & Journeys

- **First Customer (`member`):** Signs in once via Anvil Connect, lands directly on their **Active Bench** when ready (or watches live 6-step SSE provisioning when cold), switches or shares benches via `⌘K` without raw URLs, manages `anvil-rs` PRDs/tasks, hires persistent bot swarms, and coordinates `@prd-lead`, `@impl-1`, and `@verifier` directly on the live Agent Message Board.
- **Operator (`admin`):** Creates a new customer account directly in the Operator Console (`+ Create user`, closing the CLI-only gap), reviews pending router approvals in a dedicated queue, adjusts grants, inspects live `16 GiB` disk/inode usage, triggers confirmed Start/Stop/Revoke/Upgrade actions, and monitors tunnel, TLS leaf cert, Connect 24h cert, and backup health.

## Goals

- Serve embedded `web/dist/` static assets and authenticated `/api/v1/*` + SSE routes from `anvil-bench api` using a dedicated per-resource `0600` HMAC key and strict CSRF enforcement.
- Implement the locked **Vellum Drafting** daylight and **Blueprint Night** visual system (`DESIGN.md`) with persistent top bar (`⌘K` Bench Switcher), amber guest-session banner, collapsible left rail, and clean signed-out recovery card.
- Isolate the active runtime on `https://runtime.bench.example.test` (`frame-ancestors https://bench.example.test`) over an origin-pinned 6-message `postMessage` bridge so Pi Roam `1.11.0` plugs in zero-fork via `anvil.bench-shell` and future Hermes runtimes drop in cleanly.
- Render live 6-step SSE provisioning inside Active Bench and Vellum-styled `bench-proxy` HTML interstitials for cross-site invites and `403`/`503` errors—never raw JSON or meta-refresh loops.
- Deliver the 3-pane **State & Swarm Control Room**, **Benches & Invites**, tabbed **Capabilities** (with idle blur-lock memory edit protection), and admin-only **Operator Console**.
- Verify the complete end-to-end MVP across two isolated users, SSRF blocks, crash-consistent backup/restore, and desktop/mobile live browser viewports.

## Non-Goals

- Adding third-party analytics, external CDNs, or browser-side host secrets.
- Implementing billing, SaaS Stripe checkout, or public anonymous sign-up in v1.0.
- Forking upstream Pi Roam frontend bundles or adding multi-node cluster scheduling UI (post-MVP v2.0).

## Success Metrics & KPIs

- Fresh user onboarding from Operator Console **Create User** to ready `16 GiB` bench + live Agent Message Board requires zero SSH commands and zero raw `/_anvil/*` URLs.
- Desktop (`1280×800`) and mobile (`390×844`) browser checks return HTTP `200`, `0` console errors, `0px` horizontal overflow, and strict CSP compliance.
- Two-user qualification suite passes 100% of isolation, SSRF, revocation, persistence, swarm board, bridge handshake, and backup/restore checks.

## Requirements

- R001: `anvil-bench api` binds loopback `127.0.0.1:18468`, verifies `acai1` using its dedicated per-resource HMAC key (never shared `gateway.env`), enforces CSRF on all mutating `POST`/`PATCH`/`DELETE` routes, serves `web/dist/` via Go `embed.FS`, sets strict nonce/hash CSP and `Cache-Control: no-store` on API responses, and implements every endpoint in `contracts/control-api.v1.json`.
- R002: `web/` (**React 19 + Vite + TypeScript**) builds deterministically into `web/dist/` implementing **Vellum Drafting** daylight + **Blueprint Night** (`DESIGN.md`) with zero external CDNs, `>= 4.5:1` WCAG 2.2 AA contrast, `12px` minimum text, `44px` minimum interactive targets, `3px` amber focus rings, persistent shell chrome (`48px` top bar, `⌘K` switcher, amber guest-session banner, collapsible rail, signed-out recovery card), and responsive layouts across `1280×800` desktop and `390×844` mobile viewports.
- R003: The **Active Bench** workspace lands directly on the ready session (or inline 6-step SSE provisioning when cold/upgrading), displaying the Architectural Title-Block Strip, origin-isolated `runtime.bench.example.test` viewport, toggleable right State & Swarm drawer, and `bench-proxy` HTML interstitials for cross-site invites and plain-language `403`/`503` errors.
- R004: The **Benches & Invites** and tabbed **Capabilities** workspaces provide `16 GiB` storage/inode meters, toolchain chips, owned/invited bench switching, visual invite link creation/copy/revoke, Router API Keys (model search + `Select all / Clear`, consistent `/v1/models` dirty tracking, one-time reveal), Personal Memory (idle blur-lock preserving unsaved edits across tab switches), CLI/SSH login helpers, and Account links.
- R005: The 3-pane **State & Swarm Control Room** displays `anvil-rs` PRD revisions, task waves, conflict flags, `#seq` Agent Message Board with 4 primary filter tabs + `More ▾` popover, `<form>` `⌘/Ctrl+Enter` composer with inline `@` autocomplete, `+ Hire role`, `Export replay`, and role-colored Persistent Bot Roster cards with scoped per-bot pending state, inline model switcher, `Open transcript` (`postMessage` deep-link), and `<dialog>`-confirmed `Archive` + `Archived agents` Restore disclosure.
- R006: The admin-only **Operator Console** (server-enforced `HTTP 403` on `/api/v1/admin/*`) separates **Users & Grants** (search, `+ Create user` modal, collapsed row drawers, dirty-checked inline Save, 0-service allowed when disabled, typed-username `<dialog>` Delete), **Router Approvals**, **Fleet & Storage** (confirmed Start/Stop/Revoke/Upgrade), and **Edge & Health**.
- R007: The zero-fork Pi Roam `1.11.0` plugin (`anvil.bench-shell`) hides duplicate sign-out/chrome via `HostKeepsSignIn` and `TitleBarView`, applies `'self'`-hosted Elanor CSS variable overrides matching `DESIGN.md`, and enforces strict origin-pinned `window.postMessage` using `RuntimeBridgeMessage`.
- R008: The First-Customer MVP qualification suite validates end-to-end two-user isolation, SSRF denial, live `/chord` revocation, `16 GiB` persistence across restart and upgrade, live `anvil-rs` + persistent bot board coordination, origin-pinned `postMessage` bridge, crash-consistent backup/restore drill, and desktop/mobile browser rendering.

## Architecture & Technical Constraints

- Frontend stack locked to **React 19 + Vite + TypeScript** embedded directly into the Go `anvil-bench` binary via `embed.FS` (zero Node runtime required in production).
- Visual system locked to **Vellum Drafting** daylight + paired **Blueprint Night** (`DESIGN.md`, `PRODUCT.md`, `.impeccable/design.json`).
- Default post-login landing opens **Active Bench** when `ready` and transitions cleanly through live 6-step SSE provisioning when cold/stopped/upgrading.
- Control shell (`https://bench.example.test`) and runtime viewport (`https://runtime.bench.example.test`) are strictly origin-isolated (`frame-ancestors https://bench.example.test`) so runtime Service Workers and `localStorage` tokens cannot shadow API routes or CSRF tokens.
- All `/api/v1/admin/*` routes verify `role === "admin"` server-side on every request; UI hiding is never treated as authorization.
- External CDNs, third-party fonts, and inline script tags without nonces are forbidden by CSP.

## Edge Cases & Failure Modes

- SSE stream disconnects gracefully reconnect with backoff and resume from last seen board `seq`.
- Mutating requests missing or carrying an invalid CSRF token return `HTTP 403` without invoking backend actions.
- Non-admin callers hitting `/api/v1/admin/*` return `HTTP 403`.
- Cross-site `/_anvil/join/` or `/_anvil/switch/` links and `403`/`503` proxy failures render Vellum-styled HTML recovery pages when `Accept: text/html` is present.
- Switching browser tabs during Memory Review blurs content after idle timeout without discarding unsaved drafts.
- Empty states (zero swarms, zero invites, zero filtered posts, zero archived bots) render clear next actions rather than blank screens.

## Acceptance Criteria

- When `anvil-bench api` serves `web/dist/` and `/api/v1/*`, then valid requests match `contracts/control-api.v1.json`, missing CSRF returns `403`, and non-admin callers hitting `/api/v1/admin/*` receive `403`.
- When a user opens Active Bench while provisioning runs or hits a cold cross-site invite link, then SSE progress steps advance cleanly without reloads and proxy interstitials render styled HTML with recovery actions.
- When a user opens Benches & Invites or Capabilities, then invite creation/revocation, model search + `Select all`, and Memory Review blur-lock edit preservation work cleanly.
- When a user opens the State & Swarm Control Room, then PRDs/tasks, `#seq` filtered board posts with `⌘↵` `@`-autocomplete, scoped per-bot controls, confirm-gated Archive/Restore, and `Open transcript` deep-links work cleanly.
- When an operator creates a user, approves a router request, or triggers sandbox Start/Stop/Revoke/Upgrade in Operator Console, then each mutation dispatches cleanly with inline feedback and typed confirmation on permanent deletion.
- When `anvil.bench-shell` loads inside the origin-isolated iframe, then duplicate sign-out/chrome are suppressed, Vellum/Night tokens apply without inline `<style>`, and mismatched `event.origin` `postMessage` frames are rejected.
- When desktop (`1280×800`) and mobile (`390×844`) qualification tests run against the built frontend, then all 5 workspaces render with HTTP `200`, `0px` horizontal overflow, and `0` console errors.

## Risks

- Re-rendering high-frequency SSE swarm board updates can cause jank on large boards; virtualize or window post lists and batch state updates.
- Embedding `web/dist/` inside the Go binary requires keeping committed `web/dist/` output deterministic and clean in CI.
- Misconfigured CSP or `frame-ancestors` could block SSE, styles, or embedded runtime framing; test exact response headers inside automated Playwright/Chrome verification.

## Rollout, Observability & Rollback

- Gate first-customer release on the complete checklist in `docs/design/14-v1-mvp-roadmap.md` and `docs/design/15-web-ui-and-runtime-shell-design.md`.
- Record UI/admin actions in SQLite `audit_events` with actor principal and outcome.
- Roll back to prior `anvil-bench` binary release without mutating `control.db` or user volumes.

## Decisions

- D001: Frontend stack is locked to React 19 + Vite + TypeScript compiled into deterministic `web/dist/` assets and embedded via Go `embed.FS`.
- D002: Default post-login landing opens **Active Bench** immediately when `ready`, or transitions through inline 6-step SSE provisioning when cold/stopped/upgrading.
- D003: Visual system is locked to **Vellum Drafting** daylight + paired **Blueprint Night** (`DESIGN.md`, `PRODUCT.md`, `.impeccable/design.json`).
- D004: Runtime integration uses an origin-isolated embedded viewport (`https://runtime.bench.example.test`, `frame-ancestors https://bench.example.test`) over the 6-message `postMessage` `RuntimeBridgeMessage` contract (`docs/design/15-web-ui-and-runtime-shell-design.md`).

## Features

### F001: Authenticated Control API (`anvil-bench api`)

Deliver the loopback HTTP/SSE server embedding `web/dist/` with strict `acai1`, CSRF, and admin authorization.

**Requirements:** R001

### F002: Dedicated Production Frontend (`web/`)

Deliver the Vellum Drafting Operate shell, Active Bench + SSE provisioning, Benches & Invites, tabbed Capabilities, 3-pane **State & Swarm Control Room**, and admin-only Operator Console.

**Requirements:** R002, R003, R004, R005, R006

### F003: Zero-Fork Runtime Reskin & Bridge (`anvil.bench-shell`)

Deliver the thin root-owned Pi Roam `1.11.0` shell plugin and `bench-proxy` HTML interstitials enabling drop-in Hermes parity.

**Requirements:** R007

### F004: First-Customer MVP End-to-End Qualification

Deliver automated two-user isolation, SSRF, swarm board, bridge handshake, backup/restore, and desktop/mobile browser qualification.

**Requirements:** R008

## Tasks

### T501: Implement `anvil-bench api` HTTP/SSE server and `embed.FS` hosting

**Feature:** F001
**Priority:** critical
**Likely files:** internal/api/server.go, internal/api/csrf.go, internal/api/admin.go, internal/api/api_test.go
**Dependencies:** None

Build the `127.0.0.1:18468` HTTP/SSE server using `internal/crypto` per-resource `acai1` verification, CSRF checks on all mutations, strict CSP + `no-store` headers, Go `embed.FS` serving of `web/dist/`, and every endpoint declared in `contracts/control-api.v1.json` (including `DELETE /me/invites/{id}`, `GET /me/swarms/{id}/replay`, `DELETE /admin/users/{principal}`, and `/admin/approvals`).

**Acceptance criteria:**
- When valid member and admin requests hit `/api/v1/me/*` and `/api/v1/admin/*`, then responses match `contracts/control-api.v1.json` with strict CSP and `no-store`.
- When CSRF is missing or a `member` calls `/api/v1/admin/*`, then `anvil-bench api` rejects with `HTTP 403`.

**Verification:**
- `go test ./internal/api/...` (covers 1, 2)

### T502: Scaffold Vellum Drafting shell, tokens, and `⌘K` switcher

**Feature:** F002
**Priority:** high
**Likely files:** web/package.json, web/index.html, web/src/styles/tokens.css, web/src/components/Shell.tsx, web/src/api.ts
**Dependencies:** T501

Initialize the React 19 + Vite + TypeScript build producing deterministic static `web/dist/` bundles implementing **Vellum Drafting** daylight and **Blueprint Night** (`DESIGN.md`) with zero external CDNs, persistent `48px` Prussian top bar, `⌘K` Bench Switcher dialog, amber guest-session banner, collapsible left rail + mobile bottom tabs, signed-out recovery card, and typed CSRF-aware API client.

**Acceptance criteria:**
- When `npm --prefix web test` and build run, then static `web/dist/` compiles cleanly with zero external CDN URLs and passes contrast/size token checks.
- When `api.ts` sends a mutating request or handles a `403`/`503` response, then it attaches the CSRF token and surfaces plain-language error messages cleanly.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T503: Build Active Bench viewport and live 6-step SSE provisioning

**Feature:** F002
**Priority:** high
**Likely files:** web/src/views/ActiveBench.tsx, web/src/views/ActiveBench.test.tsx
**Dependencies:** T502

Implement the default post-login workspace featuring the Architectural Title-Block Strip (`Bench / Owner`, `Runtime Adapter`, `Linked PRD`, `Viewport State`, SVG `Activity Pulse`), origin-isolated `runtime.bench.example.test` iframe + origin-pinned `postMessage` listener, toggleable right State & Swarm drawer, and inline 6-step SSE provisioning progress with reconnect backoff and `Back to Benches` recovery.

**Acceptance criteria:**
- When `provisioning_progress` SSE events arrive, then steps advance cleanly and transition to the ready embedded viewport without page reloads.
- When the runtime adapter swaps or emits `runtime:active-context`, then the title block updates dynamically without hardcoding `"Pi Roam"`.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T504: Build Benches & Invites workspace

**Feature:** F002
**Priority:** medium
**Likely files:** web/src/views/Benches.tsx, web/src/views/Benches.test.tsx
**Dependencies:** T502

Implement the **Benches & Invites** workspace displaying `16 GiB` volume and `524k`-inode meters, toolchain chips, shared guest bench cards with 1-click switching, and visual invite link create/copy/revoke (`<dialog>`).

**Acceptance criteria:**
- When an owner creates or revokes an invite link, then the UI updates active links and displays copyable `/_anvil/join/` paths cleanly.
- When a user has zero invites or switches to an unauthorized bench, then clear empty or `403` error states display.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T510: Build tabbed Capabilities workspace (Router API Keys, Memory blur-lock, CLI/SSH, Account)

**Feature:** F002
**Priority:** high
**Likely files:** web/src/views/Capabilities.tsx, web/src/views/Capabilities.test.tsx
**Dependencies:** T502

Implement the tabbed **Capabilities** workspace covering Router API Keys (model search + `Select all / Clear`, consistent `/v1/models` dirty tracking, one-time masked reveal, `<dialog>` revoke), Personal Memory (idle blur-lock preserving unsaved edits across tab switches), CLI/SSH device login, and Account security links.

**Acceptance criteria:**
- When a user filters models, toggles `Select all / Clear`, or revokes a key in Router API Keys, then dirty tracking matches `/v1/models` accurately and revocation requires `<dialog>` confirmation.
- When a user edits a Memory Review draft and triggers tab blur-lock, then resuming restores the exact unsaved text without data loss.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T505: Build 3-pane State & Swarm Control Room

**Feature:** F002
**Priority:** critical
**Likely files:** web/src/views/SwarmBoard.tsx, web/src/views/StatePanel.tsx, web/src/views/SwarmBoard.test.tsx
**Dependencies:** T502

Implement the 3-pane `anvil-rs` PRDs/waves + `#seq` Agent Message Board (4 primary filter tabs + `More ▾` popover, `<form>` auto-expanding `<textarea>`, `⌘/Ctrl+Enter` submit, inline `@` autocomplete, `+ Hire role`, `Export replay`) and role-colored Persistent Bot Roster with per-bot scoped pending state, inline model switching, `Open transcript` (`postMessage` deep-link), and `<dialog>`-confirmed `Archive` + `Archived agents` Restore disclosure.

**Acceptance criteria:**
- When live SSE board posts and budget alerts arrive, then entries appear in monotonic `#seq` order with highlighted `@mentions` and updated member token meters.
- When pausing one bot or archiving/restoring a bot, then sibling controls stay interactive and archive requires confirmation with restore available.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T506: Build Operator Console — Users, Grants, Create User, and Router Approvals

**Feature:** F002
**Priority:** critical
**Likely files:** web/src/views/AdminUsers.tsx, web/src/views/AdminApprovals.tsx, web/src/views/AdminUsers.test.tsx
**Dependencies:** T502

Implement the admin-only **Users & Grants** tab (search, `+ Create user` modal with initial grants and password-setup email dispatch, collapsed row drawers, dirty-checked inline Save allowing 0 services when disabled, typed-username `<dialog>` Delete) and the dedicated **Router Approvals** queue separated from personal Router API Keys.

**Acceptance criteria:**
- When an operator creates a user, saves grants, deletes a user after typing the username, or approves/declines a router request, then `bench-api` receives schema-valid JSON and the UI updates inline state cleanly.
- When a `403` response is returned for a non-admin session, then an access-denied screen renders without exposing user records.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T511: Build Operator Console — Fleet, Storage, and Edge/Cert Health

**Feature:** F002
**Priority:** high
**Likely files:** web/src/views/AdminFleet.tsx, web/src/views/AdminHealth.tsx, web/src/views/AdminFleet.test.tsx
**Dependencies:** T502

Implement the admin-only **Fleet & Storage** tab (`max_sandboxes` and `/data` gauges, guest sandbox table with `<dialog>`-confirmed Start/Stop/Revoke/Upgrade actions) and **Edge & Health** tab (Cloudflare Tunnel, Caddy TLS leaf, Connect 24h cert restart window, daemon liveness, and latest verified backup drill).

**Acceptance criteria:**
- When an operator views Fleet & Storage or triggers a confirmed sandbox `upgrade`, then gauges, staleness stamps, and action responses update cleanly.
- When a non-admin caller receives `403` or a health probe fails, then an access-denied or degraded indicator renders cleanly without leaking tenant telemetry.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T507: Build zero-fork `anvil.bench-shell` Pi Roam `1.11.0` reskin and `postMessage` bridge plugin

**Feature:** F003
**Priority:** high
**Likely files:** plugins/anvil-bench-shell/package.json, plugins/anvil-bench-shell/web.tsx, plugins/anvil-bench-shell/theme.css, plugins/anvil-bench-shell/web.test.ts
**Dependencies:** T501

Implement the zero-fork root-owned Pi Roam `1.11.0` plugin using `HostKeepsSignIn`, `TitleBarView` (`home: null`, `account: null`), `'self'`-hosted Elanor CSS overrides for Vellum Drafting / Blueprint Night, and origin-pinned `window.postMessage` using `RuntimeBridgeMessage`.

**Acceptance criteria:**
- When `anvil.bench-shell` mounts inside `https://bench.example.test`, then duplicate sign-out/chrome are suppressed and Vellum/Night CSS tokens apply without inline `<style>`.
- When a `postMessage` frame arrives from any origin other than `https://bench.example.test`, then it is dropped silently.

**Verification:**
- `npm --prefix plugins/anvil-bench-shell test` (covers 1, 2)

### T509: Build `bench-proxy` Vellum-styled HTML interstitials and error recovery pages

**Feature:** F003
**Priority:** critical
**Likely files:** internal/proxy/interstitials.go, internal/proxy/interstitials_test.go
**Dependencies:** T501

Implement content-negotiated `Accept: text/html` Vellum-styled cross-site invite/switch confirmations and plain-language `403`/`404`/`503` recovery pages in `bench-proxy`, preserving structured JSON for non-HTML API callers.

**Acceptance criteria:**
- When a browser sends `Accept: text/html` to a cross-site `/_anvil/join/` or `/_anvil/switch/` link, then `bench-proxy` returns a nonce-CSP Vellum confirmation page instead of raw `403` JSON.
- When `403`/`404`/`503` failures occur, then browsers receive plain-language HTML recovery pages while non-HTML clients continue receiving structured JSON.

**Verification:**
- `go test ./internal/proxy/...` (covers 1, 2)

### T508: Build First-Customer MVP E2E qualification and viewport suite

**Feature:** F004
**Priority:** critical
**Likely files:** tests/qualification/test_mvp_e2e.py, tests/qualification/test_ui_viewports.py
**Dependencies:** T503, T504, T505, T506, T507, T509, T510, T511

Author automated E2E qualification verifying two-user isolation, SSRF denial matrix, live WebSocket revocation, `16 GiB` persistence across restart/upgrade, live `anvil-rs` + persistent bot swarm board coordination, origin-pinned `postMessage` bridge, crash-consistent backup/restore drill, and `1280×800` / `390×844` browser rendering checks.

**Acceptance criteria:**
- When the qualification suite runs against a staging MVP stack, then every isolation, SSRF, revocation, persistence, swarm board, bridge, and restore assertion passes.
- When desktop (`1280×800`) and mobile (`390×844`) viewport checks run, then all 5 workspaces return HTTP `200`, `0` console errors, and `scrollWidth <= clientWidth`.

**Verification:**
- `python3 -m unittest tests/qualification/test_mvp_e2e.py tests/qualification/test_ui_viewports.py` (covers 1, 2)
