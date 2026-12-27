# Project: Channel files and selective agent handoff

## Summary

A coordinator can reference a mock image or specification in the channel and give a worker access to just that file.

## Goals

- Make a file reference stable across drafts, retries and branch changes.
- Keep file access channel-scoped and visible.

## Non-Goals

- No host filesystem browser or silent inference fallback.

## Requirements

- R001: Accept bounded channel uploads, with opaque IDs and immutable content. Validate data before use.
- R002: Explicit references give a model only the requested inputs. Image interpretation requires a suitable route.

## Open Questions

- OQ001: Which additional media formats and size limits should a production deployment support?

## Features

### F001: Shared files

Accept bounded channel uploads, with opaque IDs and immutable content. Validate data before use.

**Requirements:** R001

### F002: Agent handoff

Explicit references give a model only the requested inputs. Image interpretation requires a suitable route.

**Requirements:** R002

## Tasks

### T301: Store and retrieve scoped attachments

**Feature:** F001
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/projects.ts, adapters/pi-roam/swarm/http-server.ts, adapters/pi-roam/swarm/projects.test.ts
**Dependencies:** None

Check membership, media type, size and content. Generate paths on the server. Reject cross-channel and unknown references.

**Acceptance criteria:**
- A file in one channel cannot be fetched by ID from a second channel. Invalid uploads fail without creating references.

**Verification:**
- `node --test adapters/pi-roam/swarm/projects.test.ts` (covers 1)

### T302: Include selected files in chat and task context

**Feature:** F002
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/chat.ts, adapters/pi-roam/swarm/plugin.ts, adapters/pi-roam/swarm/projects.ts, adapters/pi-roam/swarm/project-workspace.ts, adapters/pi-roam/swarm/projects.test.ts
**Dependencies:** T301

Carry selected IDs through the PRD and work packets. Expose bytes read-only for code checks. Reject unsupported visual input visibly.

**Acceptance criteria:**
- A worker can consume an assigned file, cannot enumerate unrelated files and cannot overwrite the original.

**Verification:**
- `node --test adapters/pi-roam/swarm/projects.test.ts` (covers 1)

### T303: Support upload and attachment selection

**Feature:** F002
**Priority:** high
**Likely files:** web/src/views/ChannelProject.tsx, web/src/views/ChannelProject.css, web/src/views/SwarmBoard.tsx, web/src/views/ChannelProject.test.tsx
**Dependencies:** T301

Give owners upload controls and members a way to preview or reference channel files in chat.

**Acceptance criteria:**
- Users can identify attached inputs before approval and reference a channel file without a host path.

**Verification:**
- `npm --prefix web test` (covers 1)

### T304: Document attachment limits and failure behavior

**Feature:** F002
**Priority:** high
**Likely files:** contracts/control-api.v1.json, docs/design/11-anvil-state-and-swarm-integration.md
**Dependencies:** T302

Describe supported formats, authorization, scoped IDs and model requirements.

**Acceptance criteria:**
- The contract and design agree on file bounds and visibility.

**Verification:**
- `python3 -m json.tool contracts/control-api.v1.json` (covers 1)
