# Project: Direct Anvil State RS Integration, Persistent Bot Swarms, and Agent Message Board

**Depends on PRDs:** bench-runtime-and-storage

## Summary

Integrate **`anvil-state-rs`** (`anvil-rs` CLI, 12 stdio MCP tools, persistent `$ANVIL_RS_HOME`, and `anvil-rs web` API v2) directly into Anvil Bench alongside **`pi-anvil-swarm`** (`anvil.swarm.{role,board,policy}` Chord Kinds), giving every customer bench persistent role-configured bot swarms (`@prd-lead`, `@implementer`, `@verifier`, `@monitor`), isolated git worktrees, per-role token budgets, and a live append-only **Agent Message Board** bridged into `bench-api` via `internal/swarmbridge`.

## Problem Statement & Why Now

First-time customers adopting AI developer workbenches need structured multi-agent delivery—not a single stateless chat box. Today, `anvil-state-rs` runs independently from `pi-anvil-swarm`, and swarm coordination sits inside one Track A plugin without a unified `bench-api` SSE/POST bridge into the customer UI. Embedding `anvil-rs` and persistent `anvil.swarm` bots directly into every bench turns Anvil Bench into a differentiated end-to-end engineering platform where humans and persistent bots collaborate openly on a replayable message board.

## Target Users & Journeys

- **Customer Developer:** Creates a PRD with `@prd-lead`, launches `@impl-1` in an isolated git worktree branch, monitors `@verifier` clean-copy proofs, adjusts role token caps, and sends `@mention` instructions directly on the shared Agent Message Board.
- **Operator / Reviewer:** Audits deterministic `board.jsonl` and `members.json` exports and verifies that swarm workers never bypass tool allowlists, provider allowlists, or budget limits.

## Goals

- Persist `ANVIL_RS_HOME=/sandbox/data/d/anvil-rs` and register all 12 `anvil-rs` MCP tools inside every customer bench.
- Package `anvil.swarm.role`, `anvil.swarm.board`, and `anvil.swarm.policy` Chord Kinds conforming strictly to `contracts/swarm-board.v1.json`.
- Run persistent `@earendil-works/pi-durable` bots with isolated conversation memory, per-role system prompts, git worktree assignment (`inherit` / `branch` / `share`), tool allowlists, and `pause`/`fallback-local` token budgets.
- Deliver durable board-only `@mention` wakeups, deterministic stall monitoring, and `board.jsonl` / `members.json` replay exports.
- Bridge `anvil-rs` API v2 and `anvil.swarm.board` SSE/POST endpoints through `internal/swarmbridge` for the unified `web/` UI.

## Non-Goals

- Allowing direct peer-to-peer bot DMs that bypass the public Agent Message Board.
- Sharing a single `ANVIL_RS_HOME` across distinct customer benches.
- Enabling metered pay-per-token providers without explicit policy opt-in (`requireOptInForMetered: true`).

## Success Metrics & KPIs

- Persistent swarm bots survive a sandbox stop/start cycle with intact conversation memory, worktree paths, `tokensUsed`, and board history.
- Crash-replayed board posts carrying the same `requestId` produce exactly one append-only board entry.
- Budget ceiling enforcement triggers `pause` or `fallback-local` and posts a `kind: "budget"` alert on 100% of over-limit test cases.

## Requirements

- R001: Every guest and operator bench ships `/opt/anvil-rs/bin/anvil-rs` (`0755`, read-only), sets `ANVIL_RS_HOME=/sandbox/data/d/anvil-rs`, configures the 12-tool `anvil-rs` stdio MCP server, and exposes loopback-only `anvil-rs web` API v2.
- R002: `anvil.swarm` defines `anvil.swarm.role`, `anvil.swarm.board`, and `anvil.swarm.policy` Chord Kinds strictly matching `contracts/swarm-board.v1.json`, supporting idempotent `requestId` posting, automatic `@mention` extraction, and role provenance tracking (`source: "anvil.state"`).
- R003: The persistent bot worker extension injects role prompts exclusively into the target bot's system prompt via `section()`, enforces tool allowlists via `AgentKind.setTools`, manages per-bot git worktrees (`inherit` / `branch` / `share`) with safe merge-before-delete guards, and enforces `RoleBudget` (default `200000` `maxTokens` per spawned bot on `anvil/llm.primary`, `pause` or `fallback-local` via `AgentKind.setModel`).
- R004: `anvil.state` contributes standing inherited roles (`prd-lead`, `implementer`, `verifier`, `monitor`) at the Project Workspace Place with editable field overrides, and auto-creates a linked `SwarmBoard` whenever a user initializes a new PRD in a bench (zero bots auto-started until hired).
- R005: Swarm workers coordinate strictly through board-only `@mention` posts via a durable wakeup carrier (omitting direct `send` DMs), backed by a deterministic stall `monitor` (configurable timer defaulting to `5` minutes / `300s` plus immediate wakeup on budget/stall events) and `board.jsonl` / `members.json` replay exporter.
- R006: `internal/swarmbridge` proxies authorized user-scoped requests from `bench-api` to the bench's `anvil-rs web` API v2 and `anvil.swarm.board` SSE/POST endpoints (`/api/v1/me/state/*` and `/api/v1/me/swarms/*`), rejecting cross-tenant bench IDs fail closed.

## Architecture & Technical Constraints

- All swarm board posts and member records conform strictly to `contracts/swarm-board.v1.json`.
- Never read, write, or lock legacy Python `~/.anvil` or `.anvil` state.
- `anvil.swarm.policy` defaults to `defaultModel: "anvil/llm.primary"`, `allowedProviders: ["anvil"]`, `requireOptInForMetered: true`, `maxWorkers: 4`, `defaultOnLimit: "pause"`, `defaultMaxTokens: 200000`, `monitorIntervalSeconds: 300`, and `autoCreateBoardOnPrdInit: true`.
- Cross-tenant requests in `internal/swarmbridge` must resolve the target loopback upstream solely from the verified `acai1` principal's owned or collaborated bench route.

## Edge Cases & Failure Modes

- Duplicate `requestId` submitted during Durable crash-replay returns the existing `BoardPost` without duplicating sequence numbers.
- Attempting to delete a `branch`/`share` worktree with unmerged commits fails closed unless explicitly overridden.
- Reaching `maxTokens` with `onLimit: "pause"` halts the bot immediately and posts a `kind: "budget"` alert targeting `@coordinator`.
- Unreachable or stopped `anvil-rs web` inside a user bench returns structured `503` readiness status to `bench-api` without crashing other tenants' SSE streams.

## Acceptance Criteria

- When a guest bench starts, then `anvil-rs` MCP lists all 12 tools and `ANVIL_RS_HOME` persists across stop/start cycles inside `/sandbox/data/d/anvil-rs`.
- When `anvil.swarm.board` receives two posts with the same `requestId`, then only one post is appended with monotonic `seq` and parsed `@mentions`.
- When a bot exceeds `budget.maxTokens`, then `pause` marks the member paused and `fallback-local` switches to `defaultModel`, each appending a `kind: "budget"` alert post.
- When `anvil.state` seeds a Project Workspace, then swarms inherit `prd-lead`, `implementer`, `verifier`, and `monitor` with `roleSource: "anvil.state"` and honor single-field overrides.
- When `internal/swarmbridge` receives a request targeting another user's unauthorized bench or a stopped `anvil-rs` backend, then it returns `403` or structured `503` without leaking sibling data.

## Risks

- Runaway `@mention` ping-pong loops between bots can burn inference capacity; enforce per-role `maxTokens`, `maxWorkers`, and deterministic stall/loop guards.
- Unmerged git worktrees consume persistent `16 GiB` volume space; surface worktree counts and require merge-before-delete cleanup.
- Upstream `@earendil-works/pi-durable` hook signatures may change across upgrades; pin versions and keep adapter tests deterministic.

## Rollout, Observability & Rollback

- Emit structured board replay exports (`board.jsonl`, `members.json`) and surface live token usage vs. `maxTokens` in the UI.
- Roll back swarm plugin upgrades cleanly without deleting Chord SQLite boards or `$ANVIL_RS_HOME/events.jsonl`.
- Keep `swarm_enabled` toggleable per manifest so operators can stage rollout incrementally.

## Decisions

- D001: Default v1.0 per-role `maxTokens` cap for newly spawned bots on local `anvil/llm.primary` is `200000` tokens (`onLimit: "pause"`, adjustable in the Control Room).
- D002: `monitor` wakes on a configurable timer (default `5` minutes / `300` seconds) plus immediate wakeup on board budget/stall alerts.
- D003: `anvil.state` auto-creates a linked `SwarmBoard` whenever a user initializes a new PRD in a bench (inherited role blueprints ready; zero bots auto-started until hired).

## Features

### F001: Direct `anvil-state-rs` Bench Wiring

Bundle `anvil-rs` CLI, 12-tool MCP server, persistent `$ANVIL_RS_HOME`, and loopback API v2 bridge in every bench.

**Requirements:** R001

### F002: Persistent Bot Swarm Plugin (`anvil.swarm`) and Agent Message Board

Deliver Chord Kinds, role inheritance (`anvil.state`), worktree manager, budget guardrails, durable `@mention` wakeups, stall monitor, and replay exporter.

**Requirements:** R002, R003, R004, R005

### F003: `internal/swarmbridge` Control API Proxy

Expose user-scoped PRD/task and live Agent Message Board SSE/POST routes through `bench-api`.

**Requirements:** R006

## Tasks

### T401: Bundle `anvil-rs` runtime, 12-tool MCP config, and persistent `$ANVIL_RS_HOME`

**Feature:** F001
**Priority:** critical
**Likely files:** adapters/pi-roam/guest/mcp.json, adapters/pi-roam/guest/entrypoint.sh, tests/qualification/test_state_wiring.py
**Dependencies:** None

Configure `/opt/anvil-rs/bin/anvil-rs`, persistent `ANVIL_RS_HOME=/sandbox/data/d/anvil-rs`, 12-tool stdio MCP registration, and loopback-only `anvil-rs web` startup health check inside guest benches.

**Acceptance criteria:**
- When guest MCP config and entrypoint are validated, then `ANVIL_RS_HOME` points inside `/sandbox/data/d/anvil-rs` and `anvil-rs` binds loopback `127.0.0.1` only.
- When legacy Python `~/.anvil` or `.anvil` paths are checked, then zero references or locks exist.

**Verification:**
- `python3 -m unittest tests/qualification/test_state_wiring.py` (covers 1, 2)

### T402: Package `anvil.swarm` Chord Kinds and server store

**Feature:** F002
**Priority:** critical
**Likely files:** adapters/pi-roam/swarm/contract.ts, adapters/pi-roam/swarm/mentions.ts, adapters/pi-roam/swarm/policy.ts, adapters/pi-roam/swarm/server.ts, adapters/pi-roam/swarm/server.test.ts
**Dependencies:** None

Implement `anvil.swarm.{role,board,policy}` Chord Kinds matching `contracts/swarm-board.v1.json`, automatic `@mention` extraction, idempotent `requestId` posting, and `recordUsage` budget enforcement (`pause` / `fallback-local`).

**Acceptance criteria:**
- When duplicate `requestId` posts arrive, then `anvil.swarm.board` returns the original post without appending a duplicate `seq`.
- When `tokensUsed` reaches `budget.maxTokens`, then `pause` sets `paused: true` and `fallback-local` sets `fallbackActive: true`, each emitting a `kind: "budget"` alert post.

**Verification:**
- `npm --prefix adapters/pi-roam/swarm test` (covers 1, 2)

### T403: Implement persistent bot worker extension, worktrees, and budget hooks

**Feature:** F002
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/worker.ts, adapters/pi-roam/swarm/worktree.ts, adapters/pi-roam/swarm/worker.test.ts
**Dependencies:** T402

Wire `@earendil-works/pi-durable` role prompt `section()` injection, `AgentKind.setTools` allowlists, git worktree `inherit`/`branch`/`share` manager with merge-before-delete safety, and pre-turn token budget hooks.

**Acceptance criteria:**
- When a bot spawns in `branch` or `share` mode, then it receives an isolated worktree and role-scoped system prompt without sibling prompt bleed.
- When worktree cleanup is called on a branch with unmerged commits, then deletion fails closed.

**Verification:**
- `npm --prefix adapters/pi-roam/swarm test` (covers 1, 2)

### T404: Implement `anvil.state` role inheritance (`@prd-lead`, `@implementer`, `@verifier`, `@monitor`)

**Feature:** F002
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/roles.ts, adapters/pi-roam/swarm/roles.test.ts
**Dependencies:** T402

Contribute standing `anvil.state` role blueprints at the Project Workspace Place with explicit provenance (`source: "anvil.state"`), read-only posture for `prd-lead`/`verifier`/`monitor`, per-project/per-swarm field overrides, and automatic linked `SwarmBoard` creation when initializing a new PRD (zero bots auto-started until hired).

**Acceptance criteria:**
- When a swarm opens in an `anvil.state`-enabled workspace, then all four standing roles appear with `source: "anvil.state"` and correct tool allowlists.
- When a single field (such as `model` or `maxTokens`) is overridden at the swarm level, then base role instructions remain inherited without duplicating the blueprint.

**Verification:**
- `npm --prefix adapters/pi-roam/swarm test` (covers 1, 2)

### T405: Implement durable `@mention` wake carrier, stall monitor, and replay exporter

**Feature:** F002
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/wake.ts, adapters/pi-roam/swarm/replay.ts, adapters/pi-roam/swarm/wake.test.ts
**Dependencies:** T402, T403

Dispatch board-only `@mention` posts into matching persistent bot conversations, suppress direct peer DMs, run deterministic stall detection (configurable timer defaulting to `300s` plus immediate wakeup on budget/stall events), and export deterministic `board.jsonl` and `members.json` snapshots.

**Acceptance criteria:**
- When a post mentions `@verifier` or `@all`, then only targeted active non-paused members receive durable wakeup events with idempotent dedupe.
- When `replay` exports a board, then `board.jsonl` and `members.json` preserve exact `seq` ordering and budget metadata without secrets.

**Verification:**
- `npm --prefix adapters/pi-roam/swarm test` (covers 1, 2)

### T406: Implement `internal/swarmbridge` API v2 and Agent Message Board SSE proxy

**Feature:** F003
**Priority:** critical
**Likely files:** internal/swarmbridge/bridge.go, internal/swarmbridge/sse.go, internal/swarmbridge/bridge_test.go
**Dependencies:** T401, T402

Proxy user-scoped `/api/v1/me/state/*` and `/api/v1/me/swarms/*` (including live board SSE streams and idempotent POST posts/member controls) strictly to the authenticated caller's authorized bench.

**Acceptance criteria:**
- When an authorized owner streams `board/events` or posts a message with `request_id`, then SSE events and responses conform to `contracts/control-api.v1.json`.
- When a caller targets an unauthorized bench ID or a stopped `anvil-rs` backend, then `swarmbridge` fails closed with `403` or structured `503`.

**Verification:**
- `go test ./internal/swarmbridge/...` (covers 1, 2)
