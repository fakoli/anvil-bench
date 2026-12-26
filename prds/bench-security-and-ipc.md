# Project: Anvil Bench Security, Multi-UID IPC, and Single-Origin Edge Remediation

**Depends on PRDs:** PRD-bench-foundation, PRD-bench-edge-and-egress, PRD-bench-web-mvp

## Summary

Harden the security, authorization, revocation, database, edge-routing, egress-socket, health-probe, and CI foundations of Anvil Bench to resolve audit tickets `AB-002`, `AB-003`, `AB-004` (edge/proxy), `AB-005`, `AB-014`, `AB-015`, `AB-016`, `AB-017`, `AB-020`, `AB-021`, `AB-036`, `AB-040`, `AB-041`, `AB-042`, `AB-043`, `AB-044`, `AB-045` (egress), `AB-050` (gitignore), and `AB-051`. This PRD locks in three binding owner architecture decisions: single-writer SQLite ownership per UID with a standalone FK-free `revocations.db` for `bench-proxy`, single-origin consolidation on `https://bench.example.test` with `/_runtime/` path routing (retiring the separate runtime subdomain), and offline zero-spend CI with repo-wide public-safety hygiene checks.

## Problem Statement & Why Now

The initial five PRDs achieved green isolated package unit tests, yet deep-dive multi-session audits uncovered critical cross-boundary security and reliability defects: `Proxy.authorizeRoute` fails open when `Collaborators` is empty, `control.sock` revocations use logical `AND` filters that leave cross-bench WebSockets open, `db.Open` enforces single-UID `0700`/`0600` permissions incompatible with the four-UID deployment, Caddy collapses client IPs to `127.0.0.1` in `X-Forwarded-For` behind `cloudflared` (enabling global Authelia lockout), `egress.listenUnixSocket` unlinks live sockets without checking `ECONNREFUSED`, unanchored `dist/` in `.gitignore` hides rebuilt `web/dist/` assets, and no GitHub Actions CI workflow exists. Fixing these foundational boundaries first eliminates security bypasses and CI blind spots before runtime and UI wiring proceed.

## Target Users & Journeys

- **Invited Developer (`member`):** Connects over a single public origin (`https://bench.example.test`), switches between owned and invited benches in-shell without cross-tenant authorization leaks, and relies on immediate fail-closed revocation cutoffs.
- **Fleet Operator (`admin`):** Operates four OS-isolated systemd services where each UID owns its own SQLite database, hits zero global Authelia lockouts behind Cloudflare Tunnel, rotates signing keys without downtime, and relies on accurate health probes and automated offline CI gates.
- **Contributor / Reviewer:** Runs `go test ./...` and GitHub Actions CI offline with zero paid API calls while automatically catching stale `web/dist/` bundles or public-hygiene regressions.

## Goals

- Prevent uninvited cross-tenant bench switching, HTTP forwarding, and WebSocket access by making `Proxy.authorizeRoute` fail closed while keeping sequential multi-collaborator invite redemption functional.
- Enforce immediate global principal and sandbox-wide revocation cutoffs that close active HTTP streams and `/chord` WebSockets across all benches and persist across proxy restarts without foreign-key drops.
- Establish single-writer SQLite custody per OS UID (`provisioner` `control.db` Schema v2, `proxy` standalone FK-free `revocations.db`, `0660 root:bench-api` `admin.sock` bridge contract) and lock `owners.json` with cross-process `flock`.
- Consolidate edge and proxy routing onto one public origin (`https://bench.example.test`) using ordered Caddy `origin_proxy` path routes, `/_runtime/` prefix stripping, `frame-ancestors 'self'`, `Service-Worker-Allowed` stripping, and client-IP scrubbing before guest forwarding.
- Validate `Cf-Connecting-Ip` forwarding to Authelia, atomic symlink-safe `bench-egress` UDS binding with concurrency/dial caps, key-rotation rings with per-subject replay quotas, accurate JSON/loopback health probes, tracked `web/dist/` assets, and offline CI checks.

## Non-Goals

- Wiring `cmd/anvil-bench` subcommands or building guest container images (owned by `PRD-bench-boot-and-runtime`).
- Implementing the persistent SQLite `anvil.swarm` HTTP/SSE daemon or `anvil-rs web 0.1.0` adapter (owned by `PRD-bench-state-swarm-live`).
- Updating React frontend components or `plugins/anvil-bench-shell` (owned by `PRD-bench-web-integration-e2e`).

## Success Metrics & KPIs

- Uninvited cross-tenant `/_anvil/switch/` requests return `HTTP 403` with zero upstream requests, and `N >= 2` invited collaborators redeem sequentially.
- Revoking a principal closes both their own sessions on collaborated benches and collaborators' sessions on the revoked bench across reloads and restarts.
- Every `go test -race` suite across `internal/{config,crypto,db,proxy,edge,egress,health}` passes offline in under 60 seconds with zero `localhost` URLs or secret leaks.
- `.github/workflows/ci.yml` executes zero pay-per-token API calls and fails immediately on stale `web/dist/` or public-hygiene violations.

## Requirements

- R001: Root `.gitignore` anchors `/dist/` so `web/dist/assets/*` stays tracked, ignores `.impeccable/questions/`, and `internal/config/hygiene_test.go` verifies repo-wide public-safe hygiene across all tracked files.
- R002: `.github/workflows/ci.yml` runs offline checks on pushes to `main` and pull requests (with `*_API_KEY` env vars unset): `web` tests/build + `git diff --exit-code -- web/dist`, `anvil-bench-shell` tests, Node plugin/swarm tests, `go vet ./...`, `go test -race ./...`, and Python qualification tests.
- R003: `internal/crypto` supports hitless multi-key verification rings for `acai1`, `ari1`, and `hrt1`, enforces `^human:[0-9a-f]{64}$` on `Sub`, enforces per-`sub` live JTI quotas (`2048` default returning `ErrReplayScopeQuotaExceeded` / `HTTP 429`) ahead of the global `50000` cap (`HTTP 503`), and `contracts/sso-contract.v1.json` replaces the hardcoded `public_origin` `const` with a pattern.
- R004: `internal/db` migrates `control.db` to Schema v2 (`grants`, `invites` with SHA-256 digests only, `bench_collaborators`, `router_keys`, `router_approvals`, `memory_drafts`, `principals.{email,role,protected,password_setup_requested}`), drops the `audit_events.sandbox_id` foreign key, constrains `sandbox_id` to `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$` (rejecting `"."`/`".."`), uses `BEGIN IMMEDIATE` on write transactions, adds `UpdateOwnersMirror` with cross-process `flock`, expands secret scrubbing (`csrf1`, `hrt1`, `__Host-anvil-csrf`, `passphrase`, join tokens, URL userinfo), expands `IsUnsafeWALMountType` for network FUSE/distributed filesystems, and exposes a standalone FK-free `RevocationStore` for `bench-proxy`.
- R005: `internal/proxy` defaults `DefaultControlSocketPath` to `/run/anvil-bench/proxy/control.sock`, backs `ControlServer` with `db.RevocationStore` (nullable `sub`/`sandbox_id`), always cuts matching WebSockets and active HTTP streams even on persistence failure, fails closed in `authorizeRoute` when `Collaborators` is empty while allowing valid multi-collaborator `/_anvil/join/` redemption, strips `/_runtime` after `acai1` verification with `frame-ancestors 'self'` and `Service-Worker-Allowed` deletion, blocks `Sec-Fetch-Site: same-site` and empty Fetch-Metadata on state-changing `GET /_anvil/{switch,join}`, serves loopback-only `GET /healthz`, enforces WS idle timeouts and non-101 caps, strips client IP headers before guest forwarding, and triggers `ReloadRoutes` when `EnsureBench` returns `ready`.
- R006: `internal/edge` renders the 7-route single-origin Caddy `origin_proxy` mapping on `bench.example.test`, enforces literal loopback IP or `unix/` upstreams, deletes `Cf-Connecting-Ip` when `direct-acme || !trustCFConnectingIPOnLoopback`, propagates `Cf-Connecting-Ip` into `X-Forwarded-For` from loopback when `cloudflare && trustCFConnectingIPOnLoopback`, honors `manifest.Edge.LocalTunnelEnabled`, supports `LoadCredentialEncrypted=` vs `LoadCredential=`, rejects conflicting `A`/`AAAA`/`TXT`/foreign `CNAME` records in `PlanCloudflare`, and provides a bounded paginated Cloudflare REST sync client.
- R007: `internal/egress` binds `egress.sock` atomically inside a `0700` staging directory with `openat(O_NOFOLLOW)` ancestor checks, `ECONNREFUSED`-only stale cleanup, `SocketGroup` ownership, and `os.SameFile` close unlinking; normalizes `unix://` paths; enforces `MaxConcurrentTunnels` (`512`, `HTTP 503`), max 4 DNS IPs + bounded dial budget, `Accept()` backoff, and `2001::/23` IPv6 blocking.
- R008: `internal/health` validates JSON `{"status":"OK"}` in `AutheliaProbe`, supports NDJSON `{"action":"status"}` socket checks, and opens files with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` plus `IsRegular()`.

## Architecture & Technical Constraints

- **Single-writer SQLite per UID (Owner Decision A2):** `bench-provisioner` (`root`) owns `/var/lib/anvil-bench/provisioner/control.db` (`0600`); `bench-proxy` (`bench-proxy`) owns standalone FK-free `/var/lib/anvil-bench/proxy/revocations.db` (`0600`); `bench-api` (`bench-api`) communicates over scoped `/run/anvil-bench/api-bridge/admin.sock` (`0660 root:bench-api`).
- **Single-origin consolidation (Owner Decision A3):** Retire `runtime.bench.example.test`; route `/api/v1*`, `/assets/anvil-bench-*`, and `/*` to `bench-api` (`127.0.0.1:18468`), and `/_anvil*`, `/_pi-roam*`, `/chord*`, and `/_runtime*` to `bench-proxy` (`127.0.0.1:18470`) on `https://bench.example.test`.
- **Zero-spend hygiene:** CI and tests run with `*_API_KEY` env vars stripped and synthetic `example.test` / `127.0.0.1` placeholders only.

## Edge Cases & Failure Modes

- A single authenticated tenant flooding 50,000 JTIs hits per-subject `HTTP 429` (`ErrReplayScopeQuotaExceeded`) without triggering global `HTTP 503` for other tenants.
- Revoking a principal absent from `principals` or a sandbox with unlisted collaborators still cuts live `/chord` WebSockets and HTTP streams and persists across `reload`/`SIGHUP`/restart.
- A duplicate `bench-egress` start against a live listening socket fails closed without unlinking the active listener.
- A non-101 WebSocket upgrade reply streaming an unbounded body times out with hop-by-hop headers stripped.
- Pointing `readBoundedFile` at a FIFO or symlink returns immediately without blocking a goroutine.
- Existing `A`/`AAAA`/`TXT` DNS records colliding with a desired Cloudflare `CNAME` fail closed with `ErrDNSRecordConflict`.

## Acceptance Criteria

- When `go test ./internal/config/...` checks tracked files and `.gitignore`, then `web/dist/assets/test.js` is not ignored, `.impeccable/questions/` is ignored, and public-hygiene checks report zero violations.
- When `internal/crypto` verifies overlapping old/new keys or handles a single-subject JTI flood, then valid rotation keys succeed, non-`human:<64-hex>` subjects fail, and flooding hits `ErrReplayScopeQuotaExceeded` before global saturation.
- When `internal/db` runs concurrent `Open` + `BindAlias`, records audit events for nonexistent `sandbox_id`, updates `owners.json` concurrently, or scrubs `csrf1`/`hrt1`/`passphrase`/join tokens/URL credentials, then zero `SQLITE_BUSY` or lost updates occur and all secrets redact.
- When `internal/proxy` serves `/_anvil/switch/`, `/_anvil/join/`, `/_runtime/`, `/healthz`, and `control.sock` revokes, then uninvited switches return `403`, multiple collaborators join sequentially, `same-site`/empty Fetch-Metadata triggers confirmation, `/_runtime` strips cleanly with `frame-ancestors 'self'` and no `Service-Worker-Allowed`, and revokes cut both cross-bench and collaborator streams.
- When `internal/edge` renders Caddy and Cloudflare configs, then all 7 single-origin routes use loopback upstreams, `Cf-Connecting-Ip` forwards into `X-Forwarded-For` from loopback when enabled (deleted otherwise), `LocalTunnelEnabled` is honored, and DNS conflicts fail closed.
- When `internal/egress` starts twice on a live socket, hits tunnel saturation, or resolves `2001:5::1`, then the live listener stays intact, saturation returns `503`, and `2001:5::1` is denied.
- When `internal/health` probes an HTML `200` Authelia page, a FIFO, or a loopback `proxy.Proxy`, then HTML/FIFO fail cleanly and `proxy.Proxy` returns `StatusHealthy`.

## Risks

- Changing `proxy` from single-host root routing to `/_runtime/` stripping must keep `/chord` and `/_pi-roam` unstripped so zero-fork Pi Roam `1.11.0` continues working cleanly.
- Removing FKs on `revocations.db` relies on strict regex validation inside `RevocationStore` and `ControlServer` to reject malformed identifiers.
- Enabling `Cf-Connecting-Ip` forwarding into `X-Forwarded-For` must strictly require loopback peer `remote_ip` matching so direct internet traffic can never spoof client IPs.

## Rollout, Observability & Rollback

- Land `T601` (`.gitignore` + hygiene) and `T602` (CI workflow) first so every subsequent PR runs automated regression checks.
- Emit structured secret-scrubbed JSON audit logs on all authorization denials, revocations, and DNS conflict errors.
- Rollback reverts individual squash-merged PRs cleanly with zero schema-destructive down-migrations against existing `owners.json` or guest volumes.

## Decisions

- D001: Owner authorized full continuous execution (parse, approve, plan, PR, review, CI, squash-merge, closeout) of all four remediation PRDs (`A1`).
- D002: Single-writer SQLite ownership per UID (`provisioner` `control.db` `0600 root`, `proxy` standalone FK-free `revocations.db` `0600 bench-proxy`, `bench-api` via `0660 root:bench-api` `/run/anvil-bench/api-bridge/admin.sock`) (`A2`).
- D003: Single-origin consolidation on `https://bench.example.test` with `/_runtime/` path routing, retiring `runtime.bench.example.test` (`A3`).
- D004: Per-sandbox host Unix domain sockets under `/.openshell/run/{state,swarm}.sock` for `anvil-rs web` and `anvil.swarm` (`A4`).
- D005: Include all 53 audit tickets (`AB-001`..`AB-053`) across the four remediation PRDs (`A5`).

## Features

### F001: Repository Hygiene and Offline CI Gate

Fix `.gitignore` tracking of `web/dist/`, add repo-wide public-hygiene tests, and ship the `$0`-spend GitHub Actions CI workflow.

**Requirements:** R001, R002

### F002: Crypto Rotation, Replay Quotas, and Multi-UID Database Foundation

Add hitless key rotation, per-subject replay quotas, SQLite Schema v2, standalone FK-free `RevocationStore`, `flock` `owners.json`, and expanded secret scrubbing.

**Requirements:** R003, R004

### F003: Fail-Closed Single-Origin Proxy, Edge, Egress, and Health Hardening

Consolidate single-origin `/_runtime/` routing, fix authorization/revocation/CSRF/XFF bugs, harden egress UDS binding, and fix health probes.

**Requirements:** R005, R006, R007, R008

## Tasks

### T601: Fix `.gitignore` `/dist/` anchor and add repo-wide public-hygiene test

**Feature:** F001
**Priority:** high
**Likely files:** .gitignore, internal/config/hygiene_test.go
**Dependencies:** None

Anchor `/dist/` to repository root so `web/dist/assets/*` remains tracked, ignore `.impeccable/questions/`, and add `internal/config/hygiene_test.go` verifying zero personal paths, real tailnet hosts/IPs, emails, secrets, or disallowed `localhost` URLs across git-tracked files.

**Acceptance criteria:**
- When `git check-ignore --no-index` tests `web/dist/assets/test.js`, `dist/test`, and `.impeccable/questions/run.log`, then `web/dist/assets/test.js` is tracked while `/dist/` and `.impeccable/questions/` are ignored.
- When `go test ./internal/config/...` executes `hygiene_test.go`, then every tracked file passes public-safe regex checks and negative fixture inputs are caught cleanly.

**Verification:**
- `go test ./internal/config/...` (covers 1, 2)

### T602: Add offline zero-spend GitHub Actions CI workflow

**Feature:** F001
**Priority:** high
**Likely files:** .github/workflows/ci.yml, tests/qualification/test_ci_workflow.py
**Dependencies:** T601

Author `.github/workflows/ci.yml` running hygiene, `web` tests/build + `git diff --exit-code -- web/dist`, `plugins/anvil-bench-shell` tests, Node plugin/swarm tests, `go vet ./...`, `go test -race ./...`, and Python qualification tests with all `*_API_KEY` env vars unset, plus static workflow validation in `test_ci_workflow.py`.

**Acceptance criteria:**
- When `test_ci_workflow.py` parses `.github/workflows/ci.yml`, then all Go, Node, Web, `web/dist` drift, and Python jobs are declared on `push` and `pull_request` with zero paid AI API usage.
- When any job step references pay-per-token API keys or deprecated CLIs, then `test_ci_workflow.py` fails closed.

**Verification:**
- `python3 -m unittest tests/qualification/test_ci_workflow.py` (covers 1, 2)

### T603: Add crypto key-rotation rings, per-`sub` replay quota, strict `Sub` regex, and SSO schema pattern

**Feature:** F002
**Priority:** critical
**Likely files:** internal/crypto/acai.go, internal/crypto/ari.go, internal/crypto/hrt.go, internal/crypto/replay.go, internal/crypto/crypto_test.go, contracts/sso-contract.v1.json
**Dependencies:** None

Add multi-key verification rings (`AdditionalKeys`, `AdditionalPublicKeys`, `PreviousSecrets`), per-subject live JTI quota (`2048`, `ErrReplayScopeQuotaExceeded`), strict `^human:[0-9a-f]{64}$` `Sub` validation across `acai1`/`ari1`/`hrt1`, and replace the hardcoded `const` on `public_origin` in `contracts/sso-contract.v1.json`.

**Acceptance criteria:**
- When old and new keys/KIDs are verified concurrently during rotation, then both succeed while unknown keys and non-`human:<64-hex>` subjects fail closed.
- When a single subject floods live JTIs beyond `2048`, then `ErrReplayScopeQuotaExceeded` is returned without causing global `ErrReplayCacheFull` for other subjects.

**Verification:**
- `go test -race ./internal/crypto/...` (covers 1, 2)

### T604: Upgrade SQLite Schema v2, add standalone FK-free `RevocationStore`, `BEGIN IMMEDIATE`, `flock` `owners.json`, and scrubber

**Feature:** F002
**Priority:** critical
**Likely files:** internal/db/schema.sql, internal/db/store.go, internal/db/revocations_store.go, internal/db/store_test.go
**Dependencies:** None

Add Schema v2 tables (`grants`, `invites` with SHA-256 digests, `bench_collaborators`, `router_keys`, `router_approvals`, `memory_drafts`, `principals.{email,role,protected,password_setup_requested}`), drop `audit_events.sandbox_id` FK, tighten `sandbox_id` to `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$` (rejecting `"."`/`".."`), add standalone FK-free `RevocationStore` with nullable `sub`/`sandbox_id` and expiration pruning, switch write txns/migrations to `BEGIN IMMEDIATE`, add `flock`-guarded `UpdateOwnersMirror`, expand audit secret scrubbing, and widen `IsUnsafeWALMountType`.

**Acceptance criteria:**
- When `db.Open` and `BindAlias` execute concurrently on a fresh database, then Schema v2 tables exist with zero `SQLITE_BUSY` errors and audit events for nonexistent `sandbox_id`s persist with `csrf1`/`hrt1`/`__Host-anvil-csrf`/`passphrase`/join tokens/URL userinfo redacted.
- When `RevocationStore` persists nullable `sub` or `sandbox_id` rows, `UpdateOwnersMirror` runs concurrently, or `IsUnsafeWALMountType` checks `fuse.sshfs`/`ceph`/`vboxsf`, then revocations filter expired rows, zero owner entries are lost, and unsafe mounts are rejected.

**Verification:**
- `go test -race ./internal/db/...` (covers 1, 2)

### T605: Implement single-origin `/_runtime/` proxy, fail-closed auth, wildcard revocations, CSRF guard, `/healthz`, and WS deadlines

**Feature:** F003
**Priority:** critical
**Likely files:** internal/proxy/proxy.go, internal/proxy/switch.go, internal/proxy/control.go, internal/proxy/interstitials.go, internal/proxy/proxy_test.go, internal/proxy/interstitials_test.go
**Dependencies:** T603, T604

Set `DefaultControlSocketPath` to `/run/anvil-bench/proxy/control.sock`, wire `db.RevocationStore` cutting live WebSockets/HTTP streams even if persistence fails, make `authorizeRoute` fail closed while allowing sequential multi-collaborator `/_anvil/join/` redemption, strip `/_runtime` after `acai1` verification with `frame-ancestors 'self'` and `Service-Worker-Allowed` deletion, strip client IP headers before guest forwarding, tighten `Sec-Fetch-Site: same-site`/empty checks, map `ErrReplayScopeQuotaExceeded` to `429`, add loopback-only `GET /healthz`, add WS idle + non-101 stream caps, and call `ReloadRoutes` when `EnsureBench` returns `ready`.

**Acceptance criteria:**
- When an uninvited user targets `/_anvil/switch/bob` (even with empty `Collaborators`) or sends `Sec-Fetch-Site: same-site` / empty Fetch-Metadata on `GET /_anvil/{switch,join}`, then access is denied (`403`) or gated behind the Vellum confirmation interstitial while multiple valid invitees redeem sequentially.
- When `/_runtime/` requests, revokes, `GET /healthz`, or non-101/idle WS connections run, then prefixes strip cleanly with `frame-ancestors 'self'` and no `Service-Worker-Allowed`/`Cf-Connecting-Ip`, wildcard revokes survive reload/restart, `/healthz` returns `200`, and stalled upgrades terminate cleanly.

**Verification:**
- `go test -race ./internal/proxy/...` (covers 1, 2)

### T606: Configure single-origin Caddy routes, `Cf-Connecting-Ip` XFF fix, `LocalTunnelEnabled`, `LoadCredential`, and Cloudflare sync

**Feature:** F003
**Priority:** critical
**Likely files:** internal/edge/caddy.go, internal/edge/caddy_test.go, internal/edge/cloudflare.go, internal/edge/cloudflare_test.go, internal/edge/local_tunnel.go, internal/edge/local_tunnel_test.go
**Dependencies:** None

Add `DefaultSingleOriginProxyConfig` with the 7 ordered path routes on `bench.example.test`, restrict `origin_proxy`/`auth_upstream` dials to loopback IP or `unix/`, fix `TrustCFConnectingIPOnLoopback` handling and loopback `Cf-Connecting-Ip` → `X-Forwarded-For` propagation for Authelia, honor `LocalTunnelEnabled`, support `LoadCredentialEncrypted=` vs `LoadCredential=`, reject conflicting DNS records (`ErrDNSRecordConflict`), and add a bounded paginated Cloudflare REST client.

**Acceptance criteria:**
- When Caddy JSON renders in `cloudflare` mode with `TrustCFConnectingIPOnLoopback` true vs false, then `true` forwards loopback `Cf-Connecting-Ip` to `X-Forwarded-For`, `false` deletes `Cf-Connecting-Ip`, all 7 single-origin routes match loopback-only upstreams, and non-loopback upstreams fail closed.
- When `BuildColocatedConnectConfig` and `PlanCloudflare` run with `LocalTunnelEnabled: false`, encrypted creds, or colliding `A`/`AAAA` records, then `LocalTunnel` is `false`, `LoadCredentialEncrypted=` renders, and DNS collisions return `ErrDNSRecordConflict`.

**Verification:**
- `go test -race ./internal/edge/...` (covers 1, 2)

### T607: Harden `bench-egress` UDS atomic staging, live-socket protection, concurrency/dial caps, relay backoff, and `2001::/23`

**Feature:** F003
**Priority:** critical
**Likely files:** internal/egress/proxy.go, internal/egress/filter.go, internal/egress/proxy_test.go, internal/egress/filter_test.go
**Dependencies:** None

Replace `egress.listenUnixSocket`/`removeSocketIfSocket` with `openat(O_NOFOLLOW)` traversal, `ECONNREFUSED`-only stale removal, `0700` staging dir atomic bind + `SocketGroup` chown + `0660` chmod + rename, `os.SameFile` close unlink, and `unix://` normalization; add `MaxConcurrentTunnels` (`512`, `503`), max 4 DNS IPs + overall dial timeout, `Accept()` backoff, and `2001::/23` IPv6 denial.

**Acceptance criteria:**
- When a second `egress.Proxy` starts on an active listening socket or through a symlinked ancestor, then startup fails closed without unlinking the active listener.
- When tunnel concurrency saturates, DNS returns 20 blackholed records, or `2001:5::1` is checked, then saturation returns `503`, dialing terminates within the overall budget, and `IsPublicUnicastIP` rejects `2001:5::1`.

**Verification:**
- `go test -race ./internal/egress/...` (covers 1, 2)

### T608: Harden `internal/health` probes (`AutheliaProbe` JSON, NDJSON socket check, non-blocking regular-file reads)

**Feature:** F003
**Priority:** high
**Likely files:** internal/health/probes.go, internal/health/probes_test.go
**Dependencies:** None

Require valid JSON `{"status":"OK"}` in `AutheliaProbe.Check`, add NDJSON `{"action":"status"}` probing for `provisioner`/`admin.sock`, and open files with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` plus `IsRegular()` verification in `readBoundedFile`.

**Acceptance criteria:**
- When `AutheliaProbe` receives a `200 OK` HTML page or empty body, then it reports `StatusUnhealthy` with `ErrCodeMalformedResponse`.
- When `readBoundedFile` targets a symlink or FIFO, then it fails closed immediately without blocking.

**Verification:**
- `go test -race ./internal/health/...` (covers 1, 2)
