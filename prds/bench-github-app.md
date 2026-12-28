# Project: Clone private repositories through a GitHub App

## Summary

A bench owner can connect a GitHub App installation, select a repository and import it into a channel folder. Each owner controls their own grants, even on a shared host. The personal trial currently uses a single owner's GitHub CLI session.

## Goals

- Make private imports available without installing personal credentials on a shared host.
- Keep the existing folder picker, project worktrees and owner approval flow.

## Non-Goals

- No remote writes, continuous sync, automatic invitations, new GitHub repositories or arbitrary Git hosts.

## Requirements

- R001: Bind a verified installation to the signed-in bench owner and bench. Verify both the owner's access and the installation's selected repositories. A collaborator cannot borrow the grant.
- R002: Authorize the requested repository again at clone time. Issue a short-lived, repository-specific credential with contents read access only. Keep the App key and credentials on the host, outside logs, guest files, URLs, browser data, task context and backups.
- R003: Disable new private imports after removal, suspension, loss of access or disconnect. Report failure without changing the active folder. Never fall back to ambient credentials. Preserve local PRDs and clearly explain that disconnecting cannot recall existing copies.

## Open Questions

- OQ001: Should installation registration be operator-managed only, or should each organization be able to register its own App?

## Features

### F001: Connect a selected installation

An owner can connect, inspect and disconnect the installation from the intended bench. Only repositories the owner can import are selectable.

**Requirements:** R001, R003

### F002: Import a private repository

The host transfers a credential-free checkout to the selected channel. Owners see progress, a usable folder or an actionable error.

**Requirements:** R002, R003

## Tasks

### T1501: Bind and revoke owner installations

**Feature:** F001
**Priority:** high
**Likely files:** internal/api/github.go, internal/api/github_test.go, contracts/control-api.v1.json
**Dependencies:** None

Validate the signed-in owner, callback state, installation ownership and selected repositories. Recheck grants on each import and fail closed if verification is unavailable.

**Acceptance criteria:**
- Two disposable owners can connect independent installations. Cross-bench selection, expired callbacks and mismatched installations are denied.
- Removing a repository, disconnecting or suspending the App prevents the next import.

**Verification:**
- `go test ./internal/api/...` (covers 1, 2)

### T1502: Deliver a read-only checkout to one channel

**Feature:** F002
**Priority:** high
**Likely files:** internal/provisioner/github.go, internal/provisioner/github_test.go, adapters/pi-roam/swarm/project-workspace.ts, adapters/pi-roam/swarm/projects.test.ts
**Dependencies:** T1501

Use [installation authentication](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation) and [scope each access token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) to the verified repository. Authorize one import to one destination. Discard temporary data and credentials on completion or failure.

**Acceptance criteria:**
- A permitted repository yields a clean checkout and a pinned PRD. Unselected or revoked repositories leave no folder behind.
- A disposable credential marker is absent from browser responses, logs, guest data, worker inputs, Git configuration and backups.

**Verification:**
- `go test ./internal/provisioner/...` (covers 1, 2)
- `node --test adapters/pi-roam/swarm/projects.test.ts` (covers 1, 2)

### T1503: Show repository access in Projects

**Feature:** F001
**Priority:** high
**Likely files:** web/src/views/ChannelProject.tsx, web/src/views/ChannelProject.test.tsx, web/src/api.ts, docs/guide.md
**Dependencies:** T1502

Show the connected account and authorized repository picker. Confirm the channel destination and audience. Document switching from the personal helper, revocation and rollback to public-only imports.

**Acceptance criteria:**
- The owner can import, switch folders, disconnect and reopen the original PRD. Members never see installation controls or the repository catalog.
- A two-owner exercise with a disposable private repository proves the production path with the CLI helper disabled. Record redacted evidence and clean up test grants.

**Verification:**
- `npm --prefix web test` (covers 1)
- Run the documented two-owner exercise against the candidate build (covers 2).
