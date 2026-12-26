# Project: Anvil Bench Live State RS & Persistent SQLite Swarm Daemon

**Depends on PRDs:** PRD-bench-boot-and-runtime, PRD-bench-state-and-swarm

## Summary

Upgrade `adapters/pi-roam/swarm`, `internal/swarmbridge`, and guest image wiring so `anvil-rs web 0.1.0` and `anvil.swarm` operate end-to-end over per-sandbox Unix domain sockets (`/.openshell/run/{state,swarm}.sock`) backed by persistent `node:sqlite` WAL storage—resolving audit tickets `AB-007` (swarm plugin packaging), `AB-010`, `AB-013`, `AB-029` (backend/contract), `AB-030`, `AB-031` (replay.ts), `AB-042` (replay.ts scrubber), and `AB-047` (TS + bridge).

## Problem Statement & Why Now

The initial swarm library is purely in-memory with zero HTTP/SSE server, zero SQLite persistence, and zero `plugin.json`/`pi-durable` registration; `[loop-guard]` and `[stall-alert]` system posts embed `@<member>` handles causing self-waking token storms; `SwarmWorkerExtension` skips syncing non-fallback operator model switches and lacks per-conversation turn locking; `writeBoardReplay` is vulnerable to symlink overwrites (`CWE-59`); and `internal/swarmbridge` rewrites `/api/v1/me/state/{prds,tasks}` to nonexistent `/api/v2/{prds,tasks}` (`HTTP 404` on real `anvil-rs web 0.1.0`) while lacking UDS dialing, SSE heartbeats, and write deadlines.

## Target Users & Journeys

- **Invited Developer (`member`):** Opens State & Swarm in a running bench and sees real `anvil-rs` PRDs/waves and a durable Agent Message Board whose history, `#seq`, `tokensUsed`, and wake dedup keys survive container restarts.
- **Persistent Swarm Bot (`@prd-lead`, `@impl-1`, `@verifier`, `@monitor`):** Wakes reliably without infinite loop-guard storms, respects operator model switches and turn serialization, spawns on fresh `git init` repos, and exports symlink-safe replay bundles.

## Goals

- Persist `anvil.swarm` boards, posts, members, roles, policy, latches, and wake dedup keys in `node:sqlite` WAL (`swarm.db`) and serve `/api/v1/swarms*` HTTP/SSE over `/.openshell/run/swarm.sock`.
- Project real `anvil-rs web 0.1.0` `/api/v2/catalog`, `/repositories/{id}/snapshot`, and `/conflicts` responses through `internal/swarmbridge` over `openat(O_NOFOLLOW)` UDS dialing (plus `127.0.0.1` HTTP for unit tests).
- Prevent runaway `[loop-guard]`/`[stall-alert]` wake storms, sync operator model switches to `AgentKind`, serialize concurrent turns per conversation, and scale post processing linearly (`O(M)`).
- Harden `writeBoardReplay` against symlink overwrites, expand secret scrubbing (`hrt1`, `csrf1`, padded base64, URL userinfo), fix `./roles` exports, `WorktreeManager` unborn HEAD/prune/branch cleanup, and `Username` (`64`-char) parity.

## Non-Goals

- Modifying `web/src/views/SwarmBoard.tsx` or `StatePanel.tsx` React components (owned by `PRD-bench-web-integration-e2e`).
- Replacing `anvil-state-rs`'s own storage engine or running paid external models.

## Success Metrics & KPIs

- Kill/restart of the `anvil.swarm` daemon preserves 100% of boards, `#seq`, `tokensUsed`, `requestId` idempotency, and wake deduplication keys.
- Loop-guard trips emit zero wake events to suppressed workers; stall alerts wake only `@monitor`.
- Real `anvil-rs web 0.1.0` returns `HTTP 200` through `internal/swarmbridge` over UDS for both `/api/v1/me/state/prds` and `/api/v1/me/state/tasks?prd=<id>`.

## Requirements

- R001: `contracts/swarm-board.v1.json` and `adapters/pi-roam/swarm/contract.ts` allow `BoardPost.from` up to `64` chars; `SwarmStore` adds idempotent `hireMember` (`hiresByRequestId`), `getBoardSummary()`, and clears member latches when `!limitReached`; `SwarmWakeCarrier` drops `@` on worker names in `[loop-guard]`/`[stall-alert]`, wakes only `monitor`/`coordinator` on stall alerts, and cleans deleted boards; `replay.ts` uses symlink-safe atomic `0600` temp writes and scrubs `hrt1`/`csrf1`/padded base64/URL userinfo while preserving `Unexpected token: }`.
- R002: `adapters/pi-roam/swarm/package.json` exports `./roles`; `SwarmWorkerExtension` syncs operator `setMemberModel` changes to `AgentKind`, serializes per-conversation turns (`beforeTurn` → `afterTurn`), honors `RoleInheritanceRegistry`, aligns canonical tool IDs, and removes archived worktrees; `WorktreeManager` handles unborn `HEAD` in `inherit` mode, slugs long/colon `boardId`s, runs `git worktree prune`, and deletes tracked managed branch names.
- R003: `adapters/pi-roam/swarm` ships `plugin.json` (`"id": "anvil.swarm"`), `plugin.ts` (`pi-durable` binding), `sqlite-store.ts` (`node:sqlite` WAL at `/sandbox/data/d/anvil-swarm/swarm.db`, `0700`/`0600`, `O_NOFOLLOW`), and `http-server.ts` serving `/api/v1/swarms*` HTTP/SSE/replay on `/.openshell/run/swarm.sock` (`0660`) and optional `127.0.0.1` port verifying `X-Anvil-Caller-*`.
- R004: `internal/swarmbridge` dials both `unix:///run/anvil-bench/sandboxes/<id>/{state,swarm}.sock` (and singleton Track A `unix:///run/anvil-bench/operator/{state,swarm}.sock`, verified under `AllowedSocketRoots` via `openat(O_NOFOLLOW)`, `<= 104` bytes) and `http://127.0.0.1:<port>`, adapts `/api/v1/me/state/{prds,tasks}` over real `anvil-rs web 0.1.0` `/api/v2/catalog` + `/snapshot` + `/conflicts`, enforces strict member-control validation (required `action`+`name`, URL-vs-body match, single `Content-Type: application/json`), and emits `15s` SSE keepalives with downstream write deadlines.
- R005: `adapters/pi-roam/guest/{Dockerfile,entrypoint.sh}` packages `anvil.swarm` into `/etc/pi/plugins/anvil.swarm`, starts and supervises it on `/.openshell/run/swarm.sock` (`0660`), and `tests/qualification/test_state_wiring.py` verifies live round-trips against both real `anvil-rs web 0.1.0` and real `anvil.swarm` over UDS.

## Architecture & Technical Constraints

- **Per-sandbox Unix domain sockets (Owner Decision A4):** `anvil-rs web` (`127.0.0.1:18472` bridged by `socat` to `/.openshell/run/state.sock`) and `anvil.swarm` (`/.openshell/run/swarm.sock`) both live inside the guest's `02770 1000:bench-api` bind mount; `internal/swarmbridge` rejects symlinks, non-socket leaves, and paths outside `AllowedSocketRoots`.
- Test Unix socket paths must use short temp directories (`os.MkdirTemp("/tmp", "ab-*")`) to stay within POSIX's 104-byte `sun_path` limit.
- Zero external Node database native addons: use Node's built-in `node:sqlite`.

## Edge Cases & Failure Modes

- A symlink placed at `board.jsonl`, `members.json`, or `dirPath` causes `writeBoardReplay` to fail closed without modifying the target.
- A stalled downstream SSE client hits `SetWriteDeadline` and frees `activeStreams` cleanly instead of blocking until OS TCP timeout.
- Spawning `@prd-lead` (`inherit`) on a brand-new `git init` repository with zero commits succeeds with `headSha: null`; `branch`/`share` return clear `UNBORN_HEAD`.
- Sending `{}` to `POST /members`, mismatched URL/body on `/members/impl-1/pause`, or duplicate `Content-Type` headers returns `HTTP 400`/`415`.
- Raising `maxTokens` from `200000` to `400000` and later lowering back to `200000` while over limit emits a fresh `kind: "budget"` alert.

## Acceptance Criteria

- When `SwarmWakeCarrier` trips `[loop-guard]` or detects a stall, then zero worker `WakeEvent`s emit and only `monitor`/`coordinator` wake on stalls.
- When `SwarmStore`, `SwarmWorkerExtension`, `WorktreeManager`, and `replay.ts` tests execute, then 64-char usernames post, duplicate `hire` `request_id`s succeed idempotently, model switches sync to `AgentKind`, concurrent turns serialize, unborn `inherit` spawns succeed, symlinks fail closed, and secrets scrub cleanly.
- When `http-server.ts` restarts against an existing `swarm.db`, then all boards, `#seq`, `tokensUsed`, and wake dedup keys remain intact over `swarm.sock`.
- When `internal/swarmbridge` proxies against real `anvil-rs web 0.1.0` and `anvil.swarm` over UDS, then PRDs/tasks return `200`, peer sockets outside `AllowedSocketRoots` fail closed, quiet SSE streams emit `: keepalive`, and slow writers time out cleanly.

## Risks

- Node `node:sqlite` experimental warnings must not corrupt stdout JSON/NDJSON or socket framing.
- Long temp paths during tests can exceed Linux/POSIX `sun_path` limits; enforce explicit validation and short temp dirs.
- Re-reading full `anvil-rs` snapshots in `state_adapter.go` must enforce bounded body sizes matching `DefaultMaxBodyBytes`.

## Rollout, Observability & Rollback

- Land `T801`–`T803` (`anvil.swarm`) and `T804` (`internal/swarmbridge`) in parallel before integrating `T805` into the guest image and `test_state_wiring.py`.
- Emit structured secret-scrubbed logs on UDS validation errors, SSE write timeouts, and loop-guard trips.
- Rollback disables the updated plugin bundle without deleting `/sandbox/data/d/anvil-swarm/swarm.db`.

## Decisions

- D001: Owner authorized full continuous execution of all four remediation PRDs (`A1`).
- D002: Single-writer SQLite per UID (`A2`).
- D003: Single-origin `https://bench.example.test` with `/_runtime/` (`A3`).
- D004: Per-sandbox host UDS `/.openshell/run/{state,swarm}.sock` with UDS dialing in `internal/swarmbridge` (`A4`).
- D005: Include full `AB-001`..`AB-053` remediation scope (`A5`).

## Features

### F001: Durable `anvil.swarm` Contracts, Worker Safety, and SQLite UDS Daemon

Harden swarm contracts, wakeups, workers, worktrees, replay safety, and ship the `node:sqlite` HTTP/SSE UDS daemon.

**Requirements:** R001, R002, R003

### F002: `internal/swarmbridge` UDS Transport, `anvil-rs web` v2 Adapter, and Guest Packaging

Connect `internal/swarmbridge` to real `anvil-rs web 0.1.0` and `anvil.swarm` over validated Unix domain sockets and package the daemon into the guest image.

**Requirements:** R004, R005

## Tasks

### T801: Fix `swarm-board.v1.json` (`from: 64`), idempotent `hire`, wake storms, `O(M)` summary, and `CWE-59` `replay.ts`

**Feature:** F001
**Priority:** critical
**Likely files:** contracts/swarm-board.v1.json, adapters/pi-roam/swarm/contract.ts, adapters/pi-roam/swarm/server.ts, adapters/pi-roam/swarm/wake.ts, adapters/pi-roam/swarm/replay.ts, adapters/pi-roam/swarm/server.test.ts, adapters/pi-roam/swarm/wake.test.ts
**Dependencies:** None

Raise `BoardPost.from` `maxLength` to `64`, add `hiresByRequestId`, `getBoardSummary()`, and latch clearing on `!limitReached`, remove `@` on worker names in `[loop-guard]`/`[stall-alert]` restricting wakes to `monitor`/`coordinator`, purge deleted board keys, harden `writeBoardReplay` (`lstatSync`, `O_CREAT|O_EXCL|O_NOFOLLOW` `0600`, `fsyncSync`, `renameSync`), and expand `replay.ts` secret scrubbing.

**Acceptance criteria:**
- When `[loop-guard]` trips, a stall fires, a 64-char username posts, or a `hire` retries with identical `request_id`, then zero worker wake storms occur, 64-char posts succeed, duplicate hires return the existing member, and latch resets emit fresh alerts after re-lowering `maxTokens`.
- When `writeBoardReplay` hits a symlink or `scrubSecretsFromText` processes `hrt1.`, `csrf1.`, padded `acai1.=`, git URL userinfo, or `Unexpected token: }`, then symlinks fail closed, all secrets redact, and `Unexpected token: }` stays intact.

**Verification:**
- `node --test adapters/pi-roam/swarm/server.test.ts adapters/pi-roam/swarm/wake.test.ts` (covers 1, 2)

### T802: Export `./roles`, sync worker model switches with turn lock, and fix `WorktreeManager` edge cases

**Feature:** F001
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/package.json, adapters/pi-roam/swarm/roles.ts, adapters/pi-roam/swarm/worker.ts, adapters/pi-roam/swarm/worktree.ts, adapters/pi-roam/swarm/roles.test.ts, adapters/pi-roam/swarm/worker.test.ts
**Dependencies:** T801

Add `"./roles": "./roles.ts"` export, always call `await agent.setModel(targetModel)` in `beforeTurn` (plus subscribe to updates), add per-`conversationId` FIFO turn locking, wire `RoleInheritanceRegistry` + canonical tool IDs, clean archived worktrees, allow `headSha: null` on unborn `HEAD` in `inherit` mode, slug long/colon `boardId`s, run `git worktree prune`, and delete managed branches deterministically.

**Acceptance criteria:**
- When `setMemberModel` updates a worker or two `@mention` wakeups arrive concurrently, then `agent.getModel()` matches before the turn and turns serialize without budget overshoot.
- When `import("@anvil-bench/pi-roam-anvil-swarm/roles")` runs, an `inherit` bot spawns on an empty `git init` repo, or a detached worktree is removed, then imports resolve, `headSha` is `null`, and the managed branch cleans up.

**Verification:**
- `node --test adapters/pi-roam/swarm/roles.test.ts adapters/pi-roam/swarm/worker.test.ts` (covers 1, 2)

### T803: Implement `node:sqlite` WAL `swarm.db`, `/.openshell/run/swarm.sock` HTTP/SSE daemon, and `plugin.json`

**Feature:** F001
**Priority:** critical
**Likely files:** adapters/pi-roam/swarm/plugin.json, adapters/pi-roam/swarm/plugin.ts, adapters/pi-roam/swarm/sqlite-store.ts, adapters/pi-roam/swarm/http-server.ts, adapters/pi-roam/swarm/http-server.test.ts
**Dependencies:** T802

Persist boards, posts, members, roles, policy, latches, opt-ins, and `deliveredWakeKeys` transactionally via Node `node:sqlite` (`0700`/`0600`, `O_NOFOLLOW`), serve `/api/v1/swarms*` HTTP/SSE/replay on `swarm.sock` (`0660`) and optional `127.0.0.1` verifying `X-Anvil-Caller-*`, and add `plugin.json` (`"id": "anvil.swarm"`) + `plugin.ts` binding `pi-durable`.

**Acceptance criteria:**
- When `http-server.ts` creates boards/posts/members, restarts against the same `swarm.db`, and serves HTTP/SSE/replay over a Unix socket, then all state, `#seq`, `tokensUsed`, and wake dedup keys persist identically.
- When a symlinked DB path or missing `X-Anvil-Caller-*` header is presented, then the daemon fails closed cleanly.

**Verification:**
- `node --test adapters/pi-roam/swarm/http-server.test.ts` (covers 1, 2)

### T804: Add `openat(O_NOFOLLOW)` UDS dialing, `anvil-rs web 0.1.0` v2 adapter, strict validation, and SSE keepalives in `internal/swarmbridge`

**Feature:** F002
**Priority:** critical
**Likely files:** internal/swarmbridge/bridge.go, internal/swarmbridge/uds.go, internal/swarmbridge/state_adapter.go, internal/swarmbridge/sse.go, internal/swarmbridge/bridge_test.go
**Dependencies:** None

Support `unix:///run/anvil-bench/sandboxes/<id>/{state,swarm}.sock` and singleton Track A `unix:///run/anvil-bench/operator/{state,swarm}.sock` validated under `AllowedSocketRoots` via `openat(O_NOFOLLOW)` (`<= 104` bytes) alongside `http://127.0.0.1:<port>`; project `/api/v1/me/state/{prds,tasks}` from `anvil-rs web 0.1.0` `/api/v2/catalog` + `/snapshot` + `/conflicts`; require `action`+`name`, canonicalize keys, enforce URL-vs-body match, require single `Content-Type: application/json`; add `15s` SSE keepalive + downstream `SetWriteDeadline`.

**Acceptance criteria:**
- When `swarmbridge` dials a valid UDS under `AllowedSocketRoots` or adapts an `anvil-rs` `/api/v2/catalog`+`/snapshot`+`/conflicts` fixture, then responses return `200` with canonical PRD/task projections and keepalive SSE frames.
- When a symlink/out-of-root UDS, `{}` member mutation, mismatched URL/body, duplicate `Content-Type`, or stalled SSE writer occurs, then requests fail closed (`400`/`403`/`415`) and stalled streams abort cleanly.

**Verification:**
- `go test -race ./internal/swarmbridge/...` (covers 1, 2)

### T805: Package `anvil.swarm` UDS daemon into guest image and run live `anvil-rs web` + `anvil.swarm` UDS test

**Feature:** F002
**Priority:** high
**Likely files:** adapters/pi-roam/guest/Dockerfile, adapters/pi-roam/guest/entrypoint.sh, adapters/pi-roam/guest/pi.json, tests/qualification/test_state_wiring.py
**Dependencies:** T803, T804

Copy `adapters/pi-roam/swarm` into `/etc/pi/plugins/anvil.swarm`, append `"anvil.swarm"` to `adapters/pi-roam/guest/pi.json` `"required"`, start/supervise `anvil.swarm` on `/.openshell/run/swarm.sock` (`0660`) in `entrypoint.sh`, and test live UDS round-trips against real `anvil-rs web 0.1.0` (with parsed sample PRD) and real `anvil.swarm` SQLite daemon in `test_state_wiring.py`.

**Acceptance criteria:**
- When `test_state_wiring.py` runs against real `anvil-rs web 0.1.0` and real `anvil.swarm` over temp Unix sockets, then PRDs, tasks, board posts, and SSE updates round-trip end-to-end.
- When `Dockerfile` and `entrypoint.sh` are inspected, then `/etc/pi/plugins/anvil.swarm` installs cleanly and `entrypoint.sh` starts and supervises `swarm.sock` (`0660`).

**Verification:**
- `python3 -m unittest tests/qualification/test_state_wiring.py` (covers 1, 2)
