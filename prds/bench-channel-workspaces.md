# Project: Channel repositories and project worktrees

## Summary

A channel has a working directory with a default repository and named folders. Multiple PRDs can share a folder. The owner can choose isolated branches or a serialized shared workspace.

## Goals

- Keep existing local plans readable.
- Review branch changes without publishing them.

## Non-Goals

- No automatic push, repository creation on GitHub, arbitrary host paths or modification of a user checkout.

## Requirements

- R001: Let the owner add folders and clone selected public or private GitHub repositories. Preserve the default local repository, configured sources and earlier plans.
- R002: Isolated workers use separate branches and claims. Shared mode serializes writes. Both modes expose reviewable changes.

## Decisions

- D001: One folder is active for new PRDs. Each existing PRD keeps its repository, worktree and branch when the owner changes the selection.
- D002: Private clones on the single-owner trial use the owner's existing GitHub CLI sign-in. Shared deployments require the separate [GitHub App](bench-github-app.md).

## Open Questions

- OQ002: Which review or branch protection conditions should a coordinator require before a requested remote push?

## Features

### F001: Repository ownership

Add named folders alongside the channel default. Pin each PRD to the folder selected at draft time.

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

### T205: Pin new drafts to a named checkout

**Feature:** F001
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/project-workspace.ts, adapters/pi-roam/swarm/projects.ts, adapters/pi-roam/swarm/plugin.ts, adapters/pi-roam/swarm/projects.test.ts, adapters/pi-roam/swarm/http-server.test.ts
**Dependencies:** T201

Create blank folders or import a selected GitHub repository under the channel root. Use the host CLI only for explicit private requests on an enabled personal bench.

**Acceptance criteria:**
- Members cannot import. Failed imports leave the prior selection intact. No credential reaches a checkout, worker or response.
- A PRD created before a folder switch still publishes locally to its original repository after restart.

**Verification:**
- `node --test adapters/pi-roam/swarm/projects.test.ts adapters/pi-roam/swarm/http-server.test.ts` (covers 1, 2)

### T206: Select the folder for future PRDs

**Feature:** F001
**Priority:** high
**Likely files:** web/src/views/ChannelProject.tsx, web/src/views/ChannelProject.css, web/src/views/ChannelProject.test.tsx
**Dependencies:** T205

Keep the selected folder and each PRD's original folder visible in Projects.

**Acceptance criteria:**
- An owner can add, clone and switch folders with existing plans present. Members see the selected folder without mutation controls.

**Verification:**
- `npm --prefix web test` (covers 1)
