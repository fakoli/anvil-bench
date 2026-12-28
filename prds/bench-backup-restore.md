# Project: Restore one member’s bench from a verified backup

**Depends on PRDs:** PRD-bench-boot-and-runtime

## Summary

An operator can recover Alice’s missing bench without rewinding Bob’s work or replacing the shared identity store. Alice signs in, opens an old conversation, inspects a worker’s patch and saves new work on the recovered guest.

## Problem Statement

The backup timer runs `backup --verify`. Restic is the default, yet `cmd/anvil-bench/commands_backup.go` rejects control-plane verification for Restic and Borg and cannot restore their control-plane snapshots. A single `--sandbox` backup omits the control database. The live staging check reads backup health without starting a restored guest. The operator needs proof that a specific recovery point can reopen.

## Goals

- An operator can list complete recovery points, select one by ID, preview the affected owner and restore into an isolated target.
- A member can retrieve their files, messages, projects and Git history from the recovered bench and save a new change that survives another restart.

## Non-Goals

- No in-place overwrite, global database rollback for one user, reset of shared identity systems or automatic remote Git publication. Whole-host reconstruction has a separate PRD.
- No raw copies of mounted volume images. The initial mandatory end-to-end path uses Restic. Qualify other methods independently before claiming equivalent recovery.

## Requirements

- R001: Operators can identify a complete recovery set by an immutable ID, capture interval, release, schema, method, owner and sandbox binding, artifact references, checksums and sizes. An incomplete set stays unavailable.
- R002: The 30-minute timer and manual backup can create and verify a default Restic set including control state, ownership receipts and the selected persistent guest data. Verification must work with the source host unavailable.
- R003: The operator can preview and stage one bench, validate current ownership and grants, start the replacement privately and switch only that bench after explicit confirmation. Every failed attempt preserves a working return path.
- R004: Members can resume work after recovery. Operators can distinguish creation, integrity verification and a successful running restore drill, including recovery time and observed data loss.

## Acceptance Criteria

- On two disposable real guests record a file with executable mode, an upload, chat sequence, agent settings and history, a draft with questions, completed task evidence, Git commits, an uncommitted edit and linked worktrees. Capture the selected recovery point with writes safely quiesced. Record an additional change after the cutoff and revoke a prior invitation.
- On an isolated copy simulate loss of only Alice’s guest. Keep Bob active and changing a known file. With no source mount, recover Alice from the repository and current control authority. Check all pre-cutoff markers and the absence of the later change. Confirm Bob’s file, route, grants and live session are unchanged.
- Sign in as Alice, open the restored project in Chrome, inspect the original patch, send a message and make a new local commit. Restart the replacement and read both back. The revoked invite stays denied and no worker starts from a stale lease.
- Repeat with a missing artifact, damaged data, wrong owner and interruption before promotion. No failed run may take over a live route or mark a drill successful. Rehearse promotion and reversal only on the isolated copy.

## Risks

- A valid database snapshot and a valid volume from different times can disagree. Fence writes, drain active claims or postpone capture, checkpoint application state using supported interfaces, and release every pause on timeout. Keep the last complete set until its successor is verified.
- Git worktree links can contain absolute paths. Preserve the guest layout or repair links using Git inside the recovered environment. Never follow a path back to the source. Keep repository access material separate from backups and reports.

## Rollout, Observability & Rollback

Verify the scheduled path against a private off-host repository. Compare the last durable marker with the recovered marker to measure the recovery point. Measure time from declared loss to a successful authenticated write and readback. Keep the original volume and route quarantined until the operator accepts the replacement. Stop writes and preserve any new work before reversal.

## Decisions

- D001: Recover a point no more than one hour before declared loss. Within 30 minutes of that declaration the member must sign in, write and read the result back. Capture every 30 minutes and alert before a missed or failed run puts the one-hour limit at risk.
- D002: Keep every 30-minute point for 48 hours, then 30 daily and 12 monthly points in encrypted off-host storage. The deployment owner alone holds the independent restore credentials in a separate vault with an offline recovery copy. Scheduled jobs receive only the access needed for their work.

## Features

### F001: Create a coherent recovery point

Capture and verify every required component as one recoverable set.

**Requirements:** R001, R002

### F002: Restore one owner

Recover a member’s guest and worktrees without changing unrelated users.

**Requirements:** R003

### F003: Prove the recovered bench works

Show recovery evidence and validate a real browser session after restoration.

**Requirements:** R004

## Tasks

### T1201: Define the recovery record and lifecycle

**Feature:** F001
**Priority:** high
**Likely files:** contracts/backup-set.v1.json, tests/qualification/test_backup_contract.py
**Dependencies:** None

Specify versioned metadata, capture boundaries, durable owner references, complete versus partial sets, retention and backward compatibility. Identify the additional identity artifacts needed for host recovery.

**Acceptance criteria:**
- A valid set resolves exact control and volume objects without relying on the live snapshot table.
- The validator rejects mixed generations, duplicate IDs, missing artifacts and a volume-only export labeled as a full set.

**Verification:**
- `python3 -m unittest tests/qualification/test_backup_contract.py` (covers 1, 2)

### T1202: Verify and restore control artifacts from Restic

**Feature:** F001
**Priority:** high
**Likely files:** internal/storage/backup.go, internal/storage/backup_test.go, internal/storage/control_restore.go, internal/storage/control_restore_test.go
**Dependencies:** T1201

Use the existing online SQLite snapshot and custody mirror. Restore a chosen repository snapshot to a new private directory and verify it against recorded metadata without a running source database.

**Acceptance criteria:**
- A real disposable Restic repository returns an intact database and matching owner receipts after the source is removed from the test environment.
- Missing credentials, checksum disagreement, wrong repository or a nonempty destination produce an error before activation.

**Verification:**
- `go test -count=1 ./internal/storage` (covers 1, 2)

### T1203: Coordinate the capture boundary

**Feature:** F001
**Priority:** high
**Likely files:** internal/provisioner/admin_socket.go, internal/provisioner/recovery_test.go, internal/storage/backup.go, internal/storage/backup_test.go
**Dependencies:** T1202

Coordinate supported application quiescence with ownership and volume capture. Include SQLite WAL state, agent and State data, uploads, project repositories and linked worktrees on persistent storage. Publish the set only after all components succeed.

**Acceptance criteria:**
- An interrupted capture can be retried. The last verified set remains selectable and all affected writers resume.
- An active claim that cannot drain, a changed owner or a missing required volume aborts capture with a bounded timeout.

**Verification:**
- `go test -race ./internal/provisioner ./internal/storage` (covers 1, 2)

### T1204: Make the scheduled backup verifiable

**Feature:** F001
**Priority:** high
**Likely files:** cmd/anvil-bench/commands_backup.go, cmd/anvil-bench/main_test.go, deploy/systemd/anvil-bench-backup.service, deploy/systemd/anvil-bench-backup.timer
**Dependencies:** T1203

Route CLI and timer through the same set verification, honor the configured repository and retention policy and keep credential delivery scoped. Preserve explicit support errors for unqualified methods.

**Acceptance criteria:**
- The installed timer runs every 30 minutes. Verify encrypted off-host control and volume snapshots, matching receipts and the 48-hour, 30-day and 12-month retention tiers. A simulated missed run alerts before the one-hour limit.
- A failed verification exits nonzero and cannot advance last success or prune the last usable set. A missing backend never triggers a silent method change.

**Verification:**
- `go test -count=1 ./cmd/anvil-bench ./internal/config` (covers 1, 2)

### T1205: Plan and stage a single-owner restore

**Feature:** F002
**Priority:** high
**Likely files:** cmd/anvil-bench/commands_backup.go, cmd/anvil-bench/main_test.go, internal/storage/restore_plan.go, internal/storage/restore_plan_test.go
**Dependencies:** T1204

Extend restore with a read-only plan and a separate stage step. Reconcile the chosen set against current owner and capacity, then materialize only that sandbox in a fresh target. Preserve verify-only behavior.

**Acceptance criteria:**
- The preview names the owner, restore point, data cutoff and affected paths. Staging restores files, permissions and worktrees without touching the source.
- An owner conflict, insufficient space, live target or invalid set blocks all writes. No unrelated control rows are replaced.

**Verification:**
- `go test -count=1 ./cmd/anvil-bench ./internal/storage` (covers 1, 2)

### T1206: Promote or reverse one staged guest

**Feature:** F002
**Priority:** high
**Likely files:** internal/provisioner/recovery.go, internal/provisioner/recovery_test.go, cmd/anvil-bench/commands_backup.go, cmd/anvil-bench/main_test.go
**Dependencies:** T1205

Boot the staged guest without public routing or automatic worker dispatch. Validate identity, grants, State integrity and linked branches. Require explicit operator confirmation tied to the checked set and unchanged target before switching.

**Acceptance criteria:**
- Only the selected owner switches once. An interrupted promotion resumes safely or returns to the prior mapping, preserving both data copies.
- A changed grant, invalid worktree, missing control authority or failed startup leaves the replacement private. Reversal preserves any post-switch work.

**Verification:**
- `go test -race ./internal/provisioner ./cmd/anvil-bench` (covers 1, 2)

### T1207: Report recovery evidence separately from backup health

**Feature:** F003
**Priority:** high
**Likely files:** contracts/control-api.v1.json, tests/qualification/test_backup_contract.py
**Dependencies:** T1204

Specify operator-only timestamps and results for capture, verification and the last real reopen drill. Include the selected set, freshness, method and actionable failure stage.

**Acceptance criteria:**
- The operator can tell which set was actually reopened and when the last timer succeeded.
- A missing, stale or incomplete drill cannot qualify as a successful recovery. Reports exclude personal data, paths and credentials.

**Verification:**
- `python3 -m unittest tests/qualification/test_backup_contract.py` (covers 1, 2)

### T1208: Connect admin health to verified receipts

**Feature:** F003
**Priority:** high
**Likely files:** internal/api/admin.go, internal/api/api_test.go, cmd/anvil-bench/commands_daemons.go, cmd/anvil-bench/main_test.go
**Dependencies:** T1207

Wire the existing backup health lookup to durable, scoped provisioner records. Keep verification and drill outcomes distinct after daemon restart.

**Acceptance criteria:**
- Real daemon health exposes the last completed backup and a separate last successful drill using the agreed response.
- Missing evidence or an unavailable lookup degrades the status. Unauthorized callers receive no recovery details.

**Verification:**
- `go test -race ./internal/api ./cmd/anvil-bench` (covers 1, 2)

### T1209: Reopen the recovered bench and prove isolation

**Feature:** F003
**Priority:** high
**Likely files:** tests/qualification/test_bench_recovery.py, tests/qualification/test_mvp_e2e.py, docs/recovery.md
**Dependencies:** T1206, T1208

Document preview, stage, verify, promotion and rollback using supported commands. Add an opt-in drill and offline validation of the before/after report. In each mode validate the ordered T1012 and T1107 reports with the shared validator before starting. Use that pair’s actual guests. Exercise every PRD acceptance criterion on an isolated copy, including all file, project and history markers, loss of source access, absence of the later edit, revoked access, Chrome inspection, restart readback and promotion reversal.

**Acceptance criteria:**
- Each report proves the timer run, all comparisons, fresh sign-in, new durable write and uninterrupted peer. Reject data loss over one hour or restoration over 30 minutes using the roadmap’s measurements. Rehearse recovery from the owner’s offline copy without relying on the source host or online vault. Require denial of promotion with missing or damaged data, wrong owner and interrupted staging.
- The release check rejects missing or mismatched prerequisite reports, health-only evidence, stale worker activity, an accepted revoked invite, missing data or a peer interruption.

**Verification:**
- `python3 -m unittest tests/qualification/test_bench_recovery.py` (covers 1, 2)

### T1210: Align recovery guidance with the supported contracts

**Feature:** F003
**Priority:** high
**Likely files:** docs/design/04-runtime-storage-and-toolchains.md, docs/design/09-frontend-and-control-api.md, tests/qualification/test_backup_contract.py
**Dependencies:** T1209

Document the recovery record, verification levels, admin response and supported storage methods alongside the implementation. Validate the published examples against the same fixtures as the CLI.

**Acceptance criteria:**
- A reviewer can follow a documented recovery record to the matching verification and drill status.
- The documentation test rejects a stale field, unsupported restore method or example equating a file check with a successful boot.

**Verification:**
- `python3 -m unittest tests/qualification/test_backup_contract.py` (covers 1, 2)
