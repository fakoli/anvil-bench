# Project: Channel repositories and project worktrees

## Summary

A channel has a working directory. When Git is used, several PRDs can share the same repository. The owner can choose isolated branches or a serialized shared workspace.

## Goals

- Keep existing local plans readable.
- Review branch changes without publishing them.

## Non-Goals

- No automatic push, repository creation on GitHub, arbitrary host paths or modification of a user checkout.

## Requirements

- R001: Bind a channel to one managed repository or an explicitly configured local repository. Preserve the source checkout and earlier plans.
- R002: Isolated workers use separate branches and claims. Shared mode serializes writes. Both modes expose reviewable changes.

## Open Questions

- OQ001: Should one channel support several repositories at once?
- OQ002: Which review or branch protection conditions should a coordinator require before a requested remote push?

## Features

### F001: Repository ownership

Bind a channel to one managed repository or an explicitly configured local repository. Preserve the source checkout and earlier plans.

**Requirements:** R001

### F002: Worker changes

Isolated workers use separate branches and claims. Shared mode serializes writes. Both modes expose reviewable changes.

**Requirements:** R002

## Tasks

### T201: Create independent project branches in one repository

**Feature:** F001
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/project-workspace.ts, adapters/pi-roam/swarm/projects.ts, adapters/pi-roam/swarm/projects.test.ts
**Dependencies:** None

Create branch worktrees from a pinned base. Keep Anvil revisions and task identifiers scoped per project. Do not modify a legacy standalone project.

**Acceptance criteria:**
- Two PRDs have different branches with one common Git directory and unchanged primary checkout. A restart reopens the same worktrees.

**Verification:**
- `node --test adapters/pi-roam/swarm/projects.test.ts` (covers 1)

### T202: Run claimed tasks and retain evidence

**Feature:** F002
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/projects.ts, adapters/pi-roam/swarm/project-workspace.ts, adapters/pi-roam/swarm/projects.test.ts
**Dependencies:** T201

Use the correct base for worker branches. Record each task commit, show its diff and merge only verified work. Preserve failures for review.

**Acceptance criteria:**
- A claim never changes another project branch. Shared mode cannot concurrently write the same workspace.

**Verification:**
- `node --test adapters/pi-roam/swarm/projects.test.ts` (covers 1)

### T203: Expose workspace and review controls

**Feature:** F002
**Priority:** high
**Likely files:** web/src/views/ChannelProject.tsx, web/src/views/AgentProfile.tsx, web/src/views/ChannelProject.test.tsx
**Dependencies:** T202

Show project branch, workspace mode and changed files with an inspectable patch.

**Acceptance criteria:**
- The owner can choose the worker mode before Start and members can inspect completed changes.

**Verification:**
- `npm --prefix web test` (covers 1)

### T204: Record workspace behavior and limits

**Feature:** F002
**Priority:** high
**Likely files:** contracts/control-api.v1.json, docs/design/11-anvil-state-and-swarm-integration.md
**Dependencies:** T201

Describe workspace identity, branch naming, review and optional publishing.

**Acceptance criteria:**
- The contract documents local-only operation and owner control.

**Verification:**
- `python3 -m json.tool contracts/control-api.v1.json` (covers 1)
