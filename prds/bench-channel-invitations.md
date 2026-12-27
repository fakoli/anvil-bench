# Project: Channel invitations and bench navigation

## Summary

An owner can invite a registered person to one channel. The recipient can enter that channel and bring agent settings without gaining general bench access.

## Goals

- Distinguish owned benches, shared benches and specific channel invitations.
- Keep existing full-bench permissions independent.

## Non-Goals

- No sharing of an operator bench, private model credentials, personal transcripts or arbitrary runtime access.

## Requirements

- R001: Owners can grant and revoke expiring access to one channel for a verified principal.
- R002: Only allowed channel resources cross the guest boundary. An invited member can return to their own bench and bring eligible personal agents.

## Open Questions

- OQ001: Should channel invitations support guest roles with read-only access?
- OQ002: Should the owner be able to set a different lifetime for agents brought by guests?

## Features

### F001: Named grants

Owners can grant and revoke expiring access to one channel for a verified principal.

**Requirements:** R001

### F002: Scoped navigation

Only allowed channel resources cross the guest boundary. An invited member can return to their own bench and bring eligible personal agents.

**Requirements:** R002

## Tasks

### T401: Persist named channel invitations

**Feature:** F001
**Priority:** high
**Likely files:** internal/db/schema.sql, internal/provisioner/admin_socket.go, internal/provisioner/channel_invites.go, internal/provisioner/socket_test.go
**Dependencies:** None

Bind a unique active recipient to an exact guest sandbox and channel. Keep channel grants separate from collaborators.

**Acceptance criteria:**
- An invitation cannot grant an operator bench or authorize a different principal. Revoke and expiry remove access.

**Verification:**
- `go test ./internal/db ./internal/provisioner` (covers 1)

### T402: Expose channel invitation records

**Feature:** F001
**Priority:** high
**Likely files:** internal/api/server.go, internal/service/bench_service.go, internal/service/service_test.go
**Dependencies:** T401

Provide authenticated issue, discovery and revoke operations without exposing the full bench to a recipient.

**Acceptance criteria:**
- The recipient sees the shared channel and no general switch path or runtime grant.

**Verification:**
- `go test ./internal/api ./internal/service` (covers 1)

### T403: Scope the bridge and live streams

**Feature:** F002
**Priority:** high
**Likely files:** internal/service/route_resolver.go, internal/swarmbridge/bridge.go, internal/swarmbridge/bridge_test.go, internal/service/service_test.go
**Dependencies:** T401

Check the exact channel for every access and revalidate streams. Deny bench state, other boards and owner writes.

**Acceptance criteria:**
- One shared channel is accessible, its siblings and bench state remain forbidden, and revocation closes live access.

**Verification:**
- `go test -race ./internal/service ./internal/swarmbridge` (covers 1)

### T404: Add channel sharing and navigation to chat

**Feature:** F002
**Priority:** high
**Likely files:** web/src/api.ts, web/src/views/SwarmBoard.tsx, web/src/views/SwarmBoard.css, web/src/views/SwarmBoard.test.tsx
**Dependencies:** T402, T403

Support invitation, discovery, entry, revocation and returning to owned channels. Reset stale requests when switching.

**Acceptance criteria:**
- A guest sees only the invited channel on the shared bench and can copy eligible bot settings from home.

**Verification:**
- `npm --prefix web test` (covers 1)

### T405: Document access, limits and revocation

**Feature:** F002
**Priority:** high
**Likely files:** contracts/control-api.v1.json, docs/design/09-frontend-and-control-api.md
**Dependencies:** T402, T403

Document scoped invites separately from runtime links and full collaborators.

**Acceptance criteria:**
- The API and UI descriptions specify what changes after expiry.

**Verification:**
- `python3 -m json.tool contracts/control-api.v1.json` (covers 1)
