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
- R002: The operator can recover the bundled identity authority or reconnect a surviving shared authority. The operator can validate current grants and disable stale access before serving traffic.
- R003: The operator can restore the control plane and every included guest to a private target, reconcile names, volumes and linked worktrees, and validate all four service identities.
- R004: A reviewer can verify a staged cutover, rollback, post-recovery backup and independent readback. Members never write to two active copies.

## Non-Goals

- No automatic failover, multi-node scheduler, DNS change or customer cutover during a drill. An isolated test hostname and private mailbox are mandatory.
- Do not copy provider secrets into product metadata, restore a shared provider over other applications or reconstruct external model and memory services from guest files.

## Acceptance Criteria

- Run the drill twice on blank targets. One run restores a bundled Connect and Authelia installation. The other reattaches to an existing shared authority. Start with no source files, source mounts, saved sessions or local snapshot catalog available to either target.
- Compare every expected owner, quota, grant and guest with the pre-capture inventory. Verify real login, both personal desktops, scoped channel sharing, chat history, PRD revisions, task evidence, linked branches and a local model reply. Reboot and verify new writes persist.
- A revoked invitation, expired grant and account disabled after capture must stay denied. With missing current authority evidence the target stays closed. No pre-loss session, job or claim may silently resume.
- Rehearse the switch and reversal with isolated traffic. Record the last durable transaction restored and time to all required write/read checks. Produce a fresh backup on the rebuilt host and restore a selected bench from it to another isolated target.

## Risks

- A restored identity snapshot can predate an access change. Reconcile against independent current revocation and grant records. If freshness is unknown, suspend affected access until the operator revalidates it.
- Duplicating an active host could send mail, publish routes, run project work or mutate external memory. Keep those effects disabled until the appropriate test or promotion gate. Use the provider's supported backup, restore and credential rotation mechanisms.
- A recovery set that depends on its own decryption material cannot be used after disk loss. Rehearse the documented independent custody path with test material.

## Rollout, Observability & Rollback

Keep the original deployment untouched and unreachable from the recovery network. Check release compatibility, restore the authority and control data, recover guests and validate privately before admitting test traffic. Fence writes before any switch. On failure isolate the target, retain diagnostics and recover the last accepted state without losing writes made after promotion. A real incident requires separate operator authorization.

## Open Questions

- OQ001: What is the maximum service-wide recovery time and acceptable data-loss window after total host loss?
- OQ002: Does the first deployment require recovery of an optional operator desktop or external memory content in addition to reconnecting those services?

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

Extend the recovery record with the host profile, release and image digests, service configuration, inventory of required owners, custody records, proxy revocation state and provider recovery references. Mark external dependencies explicitly.

**Acceptance criteria:**
- A reviewer can account for each required component from an off-host inventory. A complete set identifies every guest recovery point.
- A missing authority reference, incompatible version or volume-only set blocks a full restore. No raw secrets enter the inventory.

**Verification:**
- `python3 -m unittest tests/qualification/test_backup_contract.py` (covers 1, 2)

### T1302: Capture the authority and deployment state

**Feature:** F001
**Priority:** high
**Likely files:** internal/storage/host_backup.go, internal/storage/host_backup_test.go, cmd/anvil-bench/commands_backup.go, cmd/anvil-bench/main_test.go
**Dependencies:** T1301

Coordinate supported provider exports and protected configuration capture with the existing set writer. Bundle the required durable state for local providers. For shared mode preserve the approved mapping and a reconnection procedure.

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

Add a read-only host plan to the restore command. Validate release compatibility, artifact integrity, capacity, expected paths, identity mode, credential availability and an empty isolated target without reaching the old machine.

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

Use provider-native recovery for bundled mode and scoped re-registration for shared mode. Invalidate pre-loss sessions, restore current revocation cutoffs and reconcile subject bindings and grants before allowing access.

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

Restore control state and ownership receipts together. Recreate service identities, mount units, sockets and private routes from configuration. Stage each guest through the single-bench restore path with scheduling paused. Reconcile Anvil through its supported interfaces.

**Acceptance criteria:**
- After private boot each expected guest has exactly one valid mount, owner, route and working State and swarm bridge. The operator can resume an interrupted rebuild.
- A missing receipt, unresolved claim or invalid branch link blocks activation. No empty replacement or duplicate task is created.

**Verification:**
- `go test -race ./cmd/anvil-bench ./internal/provisioner` (covers 1, 2)

### T1306: Rehearse cutover and reversal in isolation

**Feature:** F003
**Priority:** high
**Likely files:** tests/qualification/test_host_recovery.py, docs/recovery.md, docs/design/04-runtime-storage-and-toolchains.md, docs/design/08-edge-ingress-and-identity-stack.md
**Dependencies:** T1305

Document the cold start, source fencing, private validation, manual promotion and reversal. Add an opt-in drill with isolated routing and offline report checks. Capture step durations and recovery objectives.

**Acceptance criteria:**
- Both installation modes complete a real sign-in, write, reboot and readback, followed by a new backup and a successful independent restore from it.
- The verifier rejects skipped stages, concurrent writers, old-host dependencies, lost post-switch writes or stale permissions. Reversal is tested before accepting the result.

**Verification:**
- `python3 -m unittest tests/qualification/test_host_recovery.py` (covers 1, 2)
