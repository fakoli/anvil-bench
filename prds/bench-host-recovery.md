# Project: Rebuild Anvil Bench on an empty host

**Depends on PRDs:** PRD-bench-production-sso, PRD-bench-guest-provisioning, PRD-bench-backup-restore

## Summary

After losing a host, the operator can restore the service from an off-host recovery set, a pinned release and independently held credentials. Members can return to the same benches, continue their projects and collaborate under current access rules.

## Problem Statement

A working guest restore assumes a surviving control plane. Losing the host also removes the local snapshot catalog, control database, ownership receipts, service configuration and possibly the identity services. The operator must be able to recover without consulting the old disk or relying on a cached browser session.

## Goals

- An operator can complete a documented rebuild on a clean supported Linux host with the source machine inaccessible.
- Two members can retrieve their own work, make new changes and return after reboot. Expired or revoked access remains denied.

## Requirements

- R001: The operator can select a complete off-host set without the original control database and verify all prerequisites before changing the destination.
- R002: The operator can recover the bundled identity authority or reconnect a surviving shared authority. Current access must come from a source that survives host loss and advances after each backup. Keep the target closed until the operator verifies that record through the loss and applies all changes.
- R003: The operator can restore the control plane, every included guest and the operator desktop to a private target, reconcile names, volumes and linked worktrees, and validate all four service identities.
- R004: A reviewer can verify a staged cutover, rollback, post-recovery backup and independent readback. Members never write to two active copies.

## Non-Goals

- No automatic failover, multi-node scheduler, DNS change or customer cutover during a drill. An isolated test hostname and private mailbox are mandatory.
- Do not copy provider secrets into product metadata, restore a shared provider over other applications or reconstruct external model and memory services from guest files. The serving operator owns the external inference service and its recovery. Bench must reconnect to the approved local route and external memory service. The recovery set excludes the external memory database.

## Acceptance Criteria

- Run the drill twice on blank targets. One run restores a bundled Connect and Authelia installation. The other reattaches to an existing shared authority. Start with no source files, source mounts, saved sessions or local snapshot catalog available to either target.
- Compare owners, quotas and guests with the pre-capture inventory and access with the current authority. Verify real login, both personal desktops, scoped channel sharing, chat history, PRD revisions, task evidence, linked branches and a local model reply. Require an operator login to the restored desktop and compare its existing workspace, settings and file markers. Reboot and verify new writes persist on every desktop. Verify scoped external memory readback and reject access by the other member.
- Before capture, use T1012’s setup step. Verify all three objects are valid against the authority and journal. After capture, revoke the recorded invitation, let the recorded temporary grant expire and disable the recorded test subject’s Bench access. Verify all three denials after recovery in both modes. Missing, stale or incomplete current access evidence keeps the target closed. No pre-loss session, job or claim may silently resume.
- Rehearse the switch and reversal with isolated traffic. Reject data loss over one hour or completion over four hours, including operator desktop readback and both external service checks. Produce a fresh backup on the rebuilt host and restore a selected bench from it to another isolated target.

## Risks

- A restored identity snapshot can predate an access change. Reconcile against independent current revocation and grant records. If freshness is unknown, keep the target closed. A capture-time snapshot alone cannot establish current access.
- Duplicating an active host could send mail, publish routes, run project work or mutate external memory. Keep those effects disabled until the appropriate test or promotion gate. Use the provider's supported backup, restore and credential rotation mechanisms.
- A recovery set that depends on its own decryption material cannot be used after disk loss. Rehearse the documented independent custody path with test material.

## Rollout, Observability & Rollback

Keep the original deployment untouched and unreachable from the recovery network. Check release compatibility, restore the authority and control data, recover guests and validate privately before admitting test traffic. Fence writes before any switch. On failure isolate the target, retain diagnostics and recover the last accepted state without losing writes made after promotion. A real incident requires separate operator authorization.

## Decisions

- D001: After total loss, recover state no more than one hour old and complete authenticated writes and readbacks within four hours of declared loss. Include the operator desktop and every required bench. Current access restrictions apply even if the backup predates them.
- D002: Restore the operator desktop along with member workspaces, files, chat, projects and agent state. Reconnect to existing inference and external memory services and test both. Their owners recover the underlying services and databases separately.

## Features

### F001: Assemble the recovery set

Bind a portable deployment inventory and provider-specific recovery material to one complete set.

**Requirements:** R001, R002

### F002: Rebuild privately

Restore current identity and custody, then reattach the original data to compatible services.

**Requirements:** R002, R003

### F003: Rehearse service return

Validate the restored environment and its next backup before accepting recovery.

**Requirements:** R004

## Tasks

### T1301: Inventory the dependencies of a full rebuild

**Feature:** F001
**Priority:** high
**Likely files:** contracts/backup-set.v1.json, tests/qualification/test_backup_contract.py
**Dependencies:** None

Extend the recovery record with the host profile, release and image digests, service configuration, inventory of required owners, custody records, proxy revocation state and provider recovery references. Bind the T1013 journal version, location and sequence to the recovery record from T1201. Require the T1203 capture boundary. For the required external inference service, record the responsible operator, route and protected reference for fresh credentials.

**Acceptance criteria:**
- A reviewer can account for each required component from an off-host inventory. A complete set identifies every guest recovery point, the operator desktop’s independent backup and the approved external memory endpoint and custody references.
- A missing authority reference, incompatible version or volume-only set blocks a full restore. No raw secrets enter the inventory.

**Verification:**
- `python3 -m unittest tests/qualification/test_backup_contract.py` (covers 1, 2)

### T1302: Capture the authority and deployment state

**Feature:** F001
**Priority:** high
**Likely files:** internal/storage/host_backup.go, internal/storage/host_backup_test.go, cmd/anvil-bench/commands_backup.go, cmd/anvil-bench/main_test.go
**Dependencies:** T1301

Capture a consistent off-host set every 30 minutes, including protected configuration, provider exports and the operator desktop’s durable workspace and settings. Exclude login sessions and credentials. Verify each component before publishing the set. Bundle the required durable state for local providers. For shared mode preserve the approved mapping and a reconnection procedure. Bind the set to the matching access sequence and verify that later records remain independently retrievable.

**Acceptance criteria:**
- The off-host copy resolves configuration, control state, all guest objects and provider recovery material using independently supplied access.
- A provider export failure or inconsistent capture leaves the set incomplete. Shared identity data outside the Bench scope is excluded.

**Verification:**
- `go test -count=1 ./internal/storage ./cmd/anvil-bench` (covers 1, 2)

### T1303: Preflight an empty recovery target

**Feature:** F002
**Priority:** high
**Likely files:** cmd/anvil-bench/host_restore.go, cmd/anvil-bench/main_test.go, internal/storage/restore_plan.go, internal/storage/restore_plan_test.go
**Dependencies:** T1302

Add a read-only host plan to the restore command. Validate release compatibility, artifact integrity, capacity, expected paths, identity mode, credential availability and an empty isolated target without reaching the old machine. Verify that the current access record and the operator-supplied inference route are reachable from the target.

**Acceptance criteria:**
- The operator can enumerate the entire recovery order from a protected repository on a blank host. The plan writes no service or tenant data.
- A missing artifact, occupied path, insufficient capacity or unsupported version aborts before any state is activated.

**Verification:**
- `go test -count=1 ./cmd/anvil-bench ./internal/storage` (covers 1, 2)

### T1304: Restore sign-in and reconcile current access

**Feature:** F002
**Priority:** high
**Likely files:** internal/initcli/identity.go, internal/initcli/identity_test.go, internal/provisioner/recovery.go, internal/provisioner/recovery_test.go
**Dependencies:** T1303

Use provider-native recovery for bundled mode and scoped re-registration for shared mode. Stage the control data and ownership receipts together and invalidate pre-loss sessions. Reconcile the staged control data against the independent baseline and all later changes through the confirmed sequence. Recheck expirations and current provider status before enabling access. Require fresh enrollment for invalidated factors. Recheck for newer changes before cutover.

**Acceptance criteria:**
- Fresh sign-in maps both members to their original owners. A surviving shared authority retains unrelated registrations.
- A disabled principal, stale session, expired grant, conflicting mapping or missing current revocation record is denied pending reconciliation.

**Verification:**
- `go test -race ./internal/initcli ./internal/provisioner` (covers 1, 2)

### T1305: Reconstruct the four services and guest volumes

**Feature:** F002
**Priority:** high
**Likely files:** cmd/anvil-bench/host_restore.go, cmd/anvil-bench/main_test.go, internal/provisioner/recovery.go, internal/provisioner/recovery_test.go
**Dependencies:** T1304

Start from T1304’s reconciled state without reloading the older snapshot. Use the process and UID matrix in `docs/design/13-project-structure-and-architecture.md` and pinned unit configuration. Verify four distinct UIDs. `bench-proxy` handles signing and cookies. `bench-egress` filters outbound connections without provider credentials. `bench-api` serves the UI with its own resource key. The provisioner runs as root to manage volumes and protected router access. Recreate mount units, sockets and private routes. Reconnect the approved model route with fresh scoped credentials and verify an authenticated reply. Stage each guest through the single-bench restore path with scheduling paused. Reconcile Anvil through its supported interfaces.

**Acceptance criteria:**
- After private boot each expected guest has exactly one valid mount, owner, route and working State and swarm bridge. The operator can resume an interrupted rebuild.
- A missing receipt, unresolved claim, invalid branch link, repeated UID, unexpected credential access or failed inference check blocks activation. No empty replacement or duplicate task is created.

**Verification:**
- `go test -race ./cmd/anvil-bench ./internal/provisioner` (covers 1, 2)

### T1307: Restore the operator desktop and reconnect external memory

**Feature:** F002
**Priority:** high
**Likely files:** internal/provisioner/recovery.go, internal/provisioner/recovery_test.go, cmd/anvil-bench/host_restore.go, cmd/anvil-bench/main_test.go
**Dependencies:** T1305

Restore the operator workspace, settings and original ownership from the verified recovery set. Require fresh authentication. Reattach external memory using protected deployment references.

**Acceptance criteria:**
- The operator can read a pre-loss marker, save a change and read it again after reboot. Guest identities cannot access the operator desktop.
- Verify the authorized memory test record, deny cross-member reads and block acceptance if the desktop, inference or memory check fails. Do not replace external memory contents.

**Verification:**
- `go test -race ./internal/provisioner ./cmd/anvil-bench` (covers 1, 2)

### T1306: Rehearse cutover and reversal in isolation

**Feature:** F003
**Priority:** high
**Likely files:** tests/qualification/test_host_recovery.py, docs/recovery.md, docs/design/04-runtime-storage-and-toolchains.md, docs/design/08-edge-ingress-and-identity-stack.md
**Dependencies:** T1307

In each mode require the ordered T1012, T1107 and T1209 reports before the live rebuild. Validate authority and subject continuity against that chain. Exercise every PRD acceptance criterion including source fencing, inventory comparison, both desktop and project journeys, all three access denials, private promotion and reversal. Add an opt-in drill with isolated routing and offline report checks. Enforce the roadmap’s recovery measurements and limits. For each denial verify the original binding and sequence, post-capture revocation or disable sequence or expiry time, and observed refusal after recovery. Test the offline verifier with missing, incomplete, mismatched and substituted records for each case in both modes. Exercise the post-capture denials, a missing log segment and a stale sequence. Withhold the inference route and verify activation stops without fallback, then restore the route and require a local reply.

**Acceptance criteria:**
- Each mode completes sign-in, write, reboot and readback, followed by a new backup and a successful independent restore from it. The offline check requires every step and comparison including current access, operator desktop recovery, both external services, at most one hour of data loss and completion within four hours.
- The verifier rejects skipped stages, concurrent writers, old-host dependencies, lost post-switch writes, silent fallback or stale permissions. Reversal is tested before accepting the result.

**Verification:**
- `python3 -m unittest tests/qualification/test_host_recovery.py` (covers 1, 2)
