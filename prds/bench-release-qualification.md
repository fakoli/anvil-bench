# Project: Qualify a production release of Anvil Bench

**Depends on PRDs:** PRD-bench-host-recovery

## Summary

The operator and reviewer can decide whether one specific release is fit for a first deployment. They can trace each claim to a real browser journey on that release, identify missing evidence and stop rollout without affecting existing benches.

## Problem Statement

The preview exercised chat, invites, planning, scoring and code tasks with test identities and provisioning. It left real deployment and recovery unproven. The remaining project journeys need proof of an operator-supplied checkout, a real image, simultaneous worker claims and tests that consume the original deliverable.

## Goals

- A reviewer can validate the same build across installation, sign-in, collaboration, project execution, backup, recovery and upgrade.
- Operators can measure latency, identify the failed step and roll back a trial deployment while retaining all guest data.

## Non-Goals

- No automatic approval of an Anvil plan, remote Git push, public rollout, real customer invitation or billing. Keep multi-node scheduling, multiple personal benches and a replacement sandbox outside this release.

## Requirements

- R001: The operator can install the release on a clean supported host from a pinned bundle and documented external inputs. Record build, image, identity, policy, local route and configuration versions.
- R002: Two members can use the single-origin desktop and chat on desktop and mobile, switch benches, revoke access, use a real image and complete owner-approved work against a disposable checkout.
- R003: A reviewer can compare worker assignments and changes with Anvil events, Git history and independently executed checks. Shared work is serialized and isolated work overlaps within the configured limit.
- R004: Operators can see stale backups, capacity pressure and failed service dependencies, rehearse upgrades and stop promotion when evidence is missing or stale.

## Acceptance Criteria

- Run the identity, provisioning, single-bench recovery and whole-host recovery journeys against the candidate. Tie each result to its artifact digests, installation mode, time, step outcomes and private evidence location. Validate the same release after rollback and reinstallation.
- In Chrome at 1280 × 800 and 390 × 844 capture the start and end of each user-visible wait. Cover first sign-in to usable desktop, send to first response, delegation to final plan, approval to score, Start to first claim and revocation to disconnect. Record retries and manual reloads. Enforce every D001 limit. Measure first output when a member sees actual model content. A typing indicator does not count.
- A release verdict fails on any missing or skipped required case, mismatched artifact, unreviewed change, unverified restore, lost data, misrouted access, incorrect result or exceeded budget. Published evidence contains no identities, credentials, private origins or conversations.

## Risks

- A passing component suite can hide an unexecuted live journey. Distinguish offline tests, live evidence and release approval. Require separate authorization for the isolated staging run, test PRD approvals and any actual cutover.
- Separate model variation from infrastructure timing by recording the selected route, concurrency and context budget. Use approved local inference only.

## Rollout, Observability & Rollback

Use disposable tenants and private staging data. Prepare the prior release, compatible recovery set and rollback criteria before upgrading. Keep the preview label until the candidate passes CI, independent review and every live journey. An operator separately decides whether to promote it.

## Decisions

- D001: Run four active members for 24 hours including the two-member project journey at both Chrome viewport sizes. Require 99.5% availability or better, desktop and chat ready within 60 seconds, first model output within 20 seconds, final delegated plan within five minutes, scoring within 30 seconds, first claim within ten seconds and disconnection within five seconds of revocation. Reports must match the build and configuration and be at most seven days old at verdict time.
- D002: Qualify real image input on the existing local `llm.primary` route. Verify the effective model and route. Missing image capability or silent substitution fails release. Prove four simultaneous dynamic workers in isolated worktrees per project and one in a shared workspace.

## Features

### F001: Reproduce the candidate

Package the release and collect attributable deployment and operating evidence.

**Requirements:** R001, R004

### F002: Verify work in the browser

Exercise collaboration and inspect real worker assignments, source changes and results.

**Requirements:** R002, R003

### F003: Make a release decision

Combine operational drills, timing and CI with a manual release decision.

**Requirements:** R004

## Tasks

### T1401: Build a reproducible, installable release

**Feature:** F001
**Priority:** high
**Likely files:** scripts/package_release.py, tests/qualification/test_release_package.py
**Dependencies:** None

Inventory build and artifact digests, embedded client, guest image, edge dependencies, identity providers, T1013 journal interface, toolchain, policy and project runtime. Match the private deployment report to those versions and its mode, configuration, local route and concurrency. Record when the candidate was packaged and verify the documented clean installation path.

**Acceptance criteria:**
- A clean host can preview, install and validate the selected build from the published package and declared inputs. Running setup again preserves ownership.
- A missing dependency, incompatible schema or mismatched digest stops setup before user traffic. No operator state enters the public archive.

**Verification:**
- `python3 -m unittest tests/qualification/test_release_package.py` (covers 1, 2)

### T1402: Verify the two-member browser journey

**Feature:** F002
**Priority:** high
**Likely files:** tests/qualification/test_ui_viewports.py, tests/qualification/test_collaboration_journey.py
**Dependencies:** T1401

Time sign-in, first output, delegation through final plan and revocation at both viewport sizes, including retries and reloads. Follow a fresh owner and guest through enrollment, desktop, folder creation, invite, bench switch, guest agent selection and return home. Test direct mentions, room broadcast, two specialist reports under one coordinator answer and a revoked channel while both profiles remain open.

**Acceptance criteria:**
- Both viewport sizes support the journey with keyboard access, readable controls, no overflow and recorded waits. Each member retains their own bench and bot settings.
- After channel removal the live guest loses access and their brought-in agent stops accepting work there. A missed report or duplicate coordinator answer fails the check.

**Verification:**
- `python3 -m unittest tests/qualification/test_collaboration_journey.py` (covers 1, 2)

### T1403: Trace the image and repository through an approved plan

**Feature:** F002
**Priority:** high
**Likely files:** tests/qualification/test_project_journey.py, docs/guide.md
**Dependencies:** T1401

Use a disposable checkout at a known commit and a fresh image with a randomized visual detail absent from the prompt, filename and metadata. Submit the actual image to `anvil/llm.primary` and record the resolved model and route. Ask the PRD lead for a draft with an open question. Resolve it, score, revise a task above five Fibonacci points and request separate approval for the revision. Observe explicit Start. Measure approval to score on both viewports, with retries and reloads.

**Acceptance criteria:**
- The selected worker identifies image detail absent from the text. Two projects share a source while retaining independent branches. Approval and Start are distinct recorded actions.
- Reject missing image access, an incorrect detail, a substituted route or missing vision support. Unresolved questions, stale approvals and unsplit oversized tasks block execution. The source checkout and remote remain unchanged.

**Verification:**
- `python3 -m unittest tests/qualification/test_project_journey.py` (covers 1, 2)

### T1404: Prove parallel claims and serial shared writes

**Feature:** F002
**Priority:** high
**Likely files:** tests/qualification/test_project_journey.py, tests/qualification/test_worker_evidence.py
**Dependencies:** T1403

Use five eligible tasks and a dependent wave. Reserve four worker slots in addition to the coordinator and other active agents. Set project parallelism to four, capture overlapping claim intervals on separate worktrees and compare with an owner-approved shared-mode run. Include a paused task and retry. Measure Start to first claim, retries and reloads on both viewports.

**Acceptance criteria:**
- The isolated run reaches four simultaneous claims without a fifth. Shared mode peaks at one. The dependent wave starts only after its prerequisites finish.
- A leaked claim, overlapping shared writes, premature next wave or duplicate output after retry fails the check. A model report alone cannot close the task.

**Verification:**
- `python3 -m unittest tests/qualification/test_worker_evidence.py` (covers 1, 2)

### T1405: Check the actual worker deliverable

**Feature:** F002
**Priority:** high
**Likely files:** tests/qualification/test_worker_evidence.py, tests/qualification/test_project_journey.py
**Dependencies:** T1404

Attribute both viewport timing records to the corresponding task events. Match profile, thread, Anvil claim, completion event, branch, commit and changed paths. Run an independent downstream check against the original module. In a disposable copy remove that module and require the dependent check to fail.

**Acceptance criteria:**
- The original passes. The negative control fails. A reviewer can trace the change after a worker is reused and later archived.
- The verifier rejects copied implementations, empty test runs, premature completion and missing evidence even if a worker says the task passed.

**Verification:**
- `python3 -m unittest tests/qualification/test_worker_evidence.py` (covers 1, 2)

### T1406: Rehearse operational failure and upgrade rollback

**Feature:** F003
**Priority:** high
**Likely files:** tests/qualification/test_release_operations.py, docs/getting-started.md
**Dependencies:** T1401

Repeat T1305’s checks against the process and UID matrix in `docs/design/13-project-structure-and-architecture.md` before and after rollback. Reject shared service UIDs or unexpected credential access. Before the disruptive drills, run the four-member workload for 24 hours. Probe authenticated chat and desktop availability every minute. Count any missed or failed interval as unavailable. Require at least 1,433 successful intervals out of 1,440. Verify journal continuity across upgrade, outage and rollback. Check startup dependencies, certificate renewal, quota and inode warnings, stale-backup alert, dependency outage and recovery. Before upgrade, write a distinct durable marker for each member. Record both workspace inventories, file digests, ownership, quotas and grants. Exercise one guest before a staged fleet upgrade and rollback. Verify the original records at every transition. Reinstall the identical candidate, compare its digests and repeat the comparison. Each member must sign in afresh, open the desktop, read the original marker and save and reopen a new change.

**Acceptance criteria:**
- The 24-hour report proves at least 99.5% availability. Operator-visible failures identify the affected service or guest, recovery clears the alert and every guest retains its files, quotas and grants across rollback.
- A failed canary, expired certificate, low-space limit or missing rollback artifact stops rollout. No unrelated tenant is restarted to repair one guest.

**Verification:**
- `python3 -m unittest tests/qualification/test_release_operations.py` (covers 1, 2)

### T1407: Require complete release evidence

**Feature:** F003
**Priority:** high
**Likely files:** scripts/qualify_release.py, tests/qualification/test_release_verdict.py
**Dependencies:** T1402, T1405, T1406

Provide a short offline command to check sanitized reports against one release and the approved targets. Apply T1012’s validator and the roadmap’s version, identity and recovery checks. Require a complete T1012 → T1107 → T1209 → T1306 chain for each mode. Reject cross-authority matches, missing prerequisites or incorrect order. Check every required wait, retry and reload on both viewports. Reject unattributed, missing or over-budget results. Verify all three denial cases and their journal records per authority. Reject evidence older than seven days at verdict time, a mismatched build or configuration, inadequate availability, missing image proof and concurrency results outside D002. Require passing CI, independent review, rollback and reinstallation evidence including matching candidate digests, original marker readbacks, unchanged workspaces, owners, quotas and grants, and successful live checks for both members. Fail a negative control that replaces either workspace with an empty one.

**Acceptance criteria:**
- A complete report lists each journey, result, measurements, build identity and reviewer evidence. Validation has no deployment or approval side effects.
- Missing, stale, skipped, simulated or mismatched live results fail closed. An unset target or unresolved review cannot pass.

**Verification:**
- `python3 -m unittest tests/qualification/test_release_verdict.py` (covers 1, 2)

### T1408: Publish the operator release procedure

**Feature:** F003
**Priority:** high
**Likely files:** docs/design/14-v1-mvp-roadmap.md, docs/getting-started.md, tests/qualification/test_release_verdict.py
**Dependencies:** T1407

Document the tested commands, responsible roles, failure dispositions, redaction rules and explicit go or hold decision. Keep private evidence outside the repository.

**Acceptance criteria:**
- The operator can reproduce the decision from the signed-off candidate and identify the exact remaining blockers.
- A sample missing recovery evidence remains on hold. A passing technical result never initiates cutover or removes the preview label by itself.

**Verification:**
- `python3 -m unittest tests/qualification/test_release_verdict.py` (covers 1, 2)
