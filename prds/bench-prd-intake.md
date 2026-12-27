# Project: PRD Lead interviews and approval

## Summary

A person can ask a PRD Lead in a channel to turn a conversation into an Anvil draft. Unanswered questions belong in the draft so the owner can resolve them before committing to work.

## Goals

- Keep interview, draft, approval and Start distinct.
- Preserve authorship and decisions across restarts and task splits.

## Non-Goals

- No automatic approval, code execution during intake or use of personal memory from another bench.

## Requirements

- R001: The PRD Lead asks about gaps or requests permission to begin an interview. The owner can generate an attributed draft from a lead reply.
- R002: Channel members can read questions and the owner can answer them before scoring and execution.

## Open Questions

- OQ001: Should a guest PRD Lead be able to propose edits to an existing draft without the owner requesting them?

## Features

### F001: Interview and authoring

The PRD Lead asks about gaps or requests permission to begin an interview. The owner can generate an attributed draft from a lead reply.

**Requirements:** R001

### F002: Project review

Channel members can read questions and the owner can answer them before scoring and execution.

**Requirements:** R002

## Tasks

### T101: Interview before finalizing requirements

**Feature:** F001
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/chat.ts, adapters/pi-roam/swarm/http-server.test.ts
**Dependencies:** None

Distinguish direct requests and coordinator assignments. Ask about concrete missing outcomes, constraints and acceptance criteria. Never invent owner decisions.

**Acceptance criteria:**
- A direct authoring request yields a question even when the model forgets to ask one. Delegated reports still return to the coordinator.

**Verification:**
- `node --test adapters/pi-roam/swarm/http-server.test.ts` (covers 1)

### T102: Create and revise question-bearing PRDs

**Feature:** F001
**Priority:** high
**Likely files:** adapters/pi-roam/swarm/projects.ts, adapters/pi-roam/swarm/projects.test.ts
**Dependencies:** T101

Use the selected lead and its approved model to derive tasks and open questions. Persist numbered questions and owner answers in Anvil. Reject attempts to approve unanswered or superseded revisions.

**Acceptance criteria:**
- An unanswered draft cannot run or be approved. Recording answers produces a new reviewable revision with no implicit approval.

**Verification:**
- `node --test adapters/pi-roam/swarm/projects.test.ts` (covers 1)

### T103: Add lead and decision controls to Projects

**Feature:** F002
**Priority:** high
**Likely files:** web/src/views/SwarmBoard.tsx, web/src/views/ChannelProject.tsx, web/src/views/ChannelProject.test.tsx, web/src/views/ChannelProject.css
**Dependencies:** T102

Expose eligible author messages, draft provenance and an accessible question form. Preserve explicit review, Fibonacci scoring and Start.

**Acceptance criteria:**
- A reader cannot submit answers. An owner must review the resulting revision before approval.

**Verification:**
- `npm --prefix web test` (covers 1)

### T104: Document project actions and approval boundaries

**Feature:** F002
**Priority:** high
**Likely files:** contracts/control-api.v1.json, docs/design/11-anvil-state-and-swarm-integration.md
**Dependencies:** T102

Specify source, digest, revision, numbered questions and decisions.

**Acceptance criteria:**
- The published contract describes stale revision rejection and owner-only actions.

**Verification:**
- `python3 -m json.tool contracts/control-api.v1.json` (covers 1)
