# Project: Provision a real guest from first sign-in

**Depends on PRDs:** PRD-bench-web-integration-e2e

## Summary

A new member signs in, watches their personal bench start and opens a working desktop and project chat without operator intervention. The operator can recover a failed start or reverse an image upgrade without losing the member's files.

## Problem Statement

The collaboration trial used test provisioning. The guest entrypoint supervises the State and chat sockets, but the stock image does not enable channel projects. The staging persistence check currently compares usage and quotas. A nonempty volume cannot establish that the right files survived.

## Goals

- A member can complete setup from a fresh browser, open an OpenShell guest and save a file without a manually seeded bench, refresh or shell repair.
- An operator can distinguish a rejected request, a failed start and a ready guest, and recover the same workspace after a restart.

## Requirements

- R001: Operators can build a digest-pinned image on a clean Linux host and verify the project dependencies under the deployed guest policy.
- R002: Each granted member receives exactly one private guest with a durable ownership receipt. Concurrent first visits and retries reuse the assignment.
- R003: Members see accurate progress, desktop readiness, local model access and project capabilities. Unsupported capabilities show a reason.
- R004: Members retain files, chat, worktrees and settings through service restart, host restart, image upgrade and rollback. The operator sees capacity refusals before allocation.

## Non-Goals

- No replacement sandbox backend or extra personal bench. Target the supported single-host trust model. Hosting arbitrary hostile workloads requires a separate isolation decision.
- No automatic model substitution, public model billing or connection to a member's host home directory.

## Acceptance Criteria

- Start with clean guest storage under the existing T1012 authority in each mode. Preserve both subject-to-owner bindings. Do not reinstall identity services or transfer accounts. Add two disposable load-test members under the same authority. Start all four concurrently in separate profiles, with a second tab for one member. Verify exactly four owners, receipts, mounts and working desktops. Keep the original pair for subsequent journeys.
- Create a channel, send a local model request, load a project, run a disposable approved code task under the installed sandbox and inspect the test result. Confirm missing isolation blocks execution.
- Check the configured byte and inode limits against the real mounts. Compare file contents, permissions and branch tips after each lifecycle transition. Record click-to-ready time, stage durations, first reply latency and recovery time. A missing measurement or skipped step blocks acceptance.

## Risks

- A running process can hide a failed socket or unavailable model. Exercise authenticated State and chat requests from the actual API user and check the selected model route.
- Overlapping startup and cleanup can strand resources. Keep ownership durable, block conflicting reuse and release failed reservations without deleting existing data.

## Rollout, Observability & Rollback

Start with two dedicated staging members and the proposed release image. Keep the previous image pinned. Stop rollout on any ownership mismatch or persistence error. Roll back a single guest before retrying the rest. Keep the four service identities separate throughout, following the process and UID matrix in `docs/design/13-project-structure-and-architecture.md`.

## Decisions

- D001: With the release image already installed, four members must be able to start at once. Each must reach a usable desktop and project chat within 60 seconds of the first authenticated request. Measure time to first model reply separately.
- D002: Enable Projects for new guests by default only after local inference, Anvil, writable storage, scoring and sandbox isolation checks pass. Operators may disable Projects. Keep chat available with a clear reason when a check fails and block project execution.

## Features

### F001: Build a working guest

Pin the artifact set and prove the installed image can run the selected capabilities.

**Requirements:** R001

### F002: Allocate and open one guest

Handle simultaneous visits, capacity checks, scoped mounts and the first authenticated session.

**Requirements:** R002, R003

### F003: Preserve guest data

Prove recovery across failure, restart and image changes on the deployed stack.

**Requirements:** R004

## Tasks

### T1101: Package the dependencies for project execution

**Feature:** F001
**Priority:** high
**Likely files:** adapters/pi-roam/guest/Dockerfile.toolchain, adapters/pi-roam/guest/Dockerfile, tests/qualification/test_guest_images.py
**Dependencies:** None

Pin the existing runtime inputs, Git, Python scorer environment, Anvil RS, Node, Bubblewrap and prlimit. Retain the offline final build and non-root entrypoint.

**Acceptance criteria:**
- An image built from the pinned inputs can run the scorer and a minimal isolated check as the guest user.
- A missing artifact or invalid digest stops the build. No operator configuration or model credentials enter the image.

**Verification:**
- `python3 -m unittest tests/qualification/test_guest_images.py` (covers 1, 2)

### T1102: Check the project policy at startup

**Feature:** F001
**Priority:** high
**Likely files:** adapters/pi-roam/guest/entrypoint.sh, adapters/pi-roam/guest/policy.yaml, tests/qualification/test_guest_images.py
**Dependencies:** T1101

Check the configured project directory, Anvil, local inference, scorer and runtime isolation under OpenShell. Honor an explicit operator opt-out.

**Acceptance criteria:**
- A healthy new guest enables Projects automatically and can score a fixture and run Python and CommonJS tests with no direct network access.
- Fail each prerequisite in turn. The chat stays available, explains what failed and blocks Projects. Verify operator opt-out on a healthy guest. No test executes directly on the host as a fallback.

**Verification:**
- `python3 -m unittest tests/qualification/test_guest_images.py` (covers 1, 2)

### T1103: Make first-visit allocation recoverable

**Feature:** F002
**Priority:** high
**Likely files:** internal/provisioner/provisioner.go, internal/provisioner/provisioner_test.go, internal/storage/volume.go, internal/storage/volume_test.go
**Dependencies:** None

Exercise concurrent first access, interruption after the ownership receipt and retry after restart. Reconcile the existing owner, mount, guest and route before allocating.

**Acceptance criteria:**
- Concurrent requests for one principal result in a single guest, volume and active route. Retry preserves the original files.
- A disabled grant, ownership conflict, exhausted capacity or low disk floor rejects allocation without affecting another guest.

**Verification:**
- `go test -race ./internal/provisioner ./internal/storage` (covers 1, 2)

### T1104: Verify actual OpenShell mounts and resource limits

**Feature:** F002
**Priority:** high
**Likely files:** internal/sandbox/openshell.go, internal/sandbox/openshell_test.go, tests/qualification/test_guest_runtime.py
**Dependencies:** T1102, T1103

Inspect the UID, loop mount, byte and inode quotas, resource limits, permitted egress and socket mappings after creation. Verify default 16 GiB and 524,288 inodes against filesystem metadata.

**Acceptance criteria:**
- The real guest can persist a file and use only the designated runtime sockets and managed routes. Both members receive independent limits.
- An invalid mount, wrong owner or absent limit prevents readiness and preserves the backing volume for inspection.

**Verification:**
- `go test -race ./internal/sandbox` (covers 1, 2)

### T1105: Report readiness from the actual user path

**Feature:** F002
**Priority:** high
**Likely files:** internal/service/bench_service.go, internal/service/service_test.go, internal/provisioner/provisioner.go, internal/provisioner/provisioner_test.go
**Dependencies:** T1104

Separate runtime readiness from model availability. Check the desktop route, State and chat bridges before completing setup. Preserve reconnectable progress and identify the failed stage.

**Acceptance criteria:**
- A browser reconnect reaches the current stage with no refresh. A live session can open the desktop and read the correct channel.
- A bridge failure prevents readiness. An unavailable model displays a degraded state and does not replace the selected route.

**Verification:**
- `go test -race ./internal/service ./internal/provisioner` (covers 1, 2)

### T1106: Guard rollback and data retention

**Feature:** F003
**Priority:** high
**Likely files:** internal/provisioner/provisioner.go, internal/provisioner/provisioner_test.go, internal/sandbox/openshell.go, internal/sandbox/openshell_test.go
**Dependencies:** T1105

Record the prior runnable image and persistent mount before upgrading. Check compatibility before activation. Stop if a state change would make rollback unsafe.

**Acceptance criteria:**
- An upgrade and a rollback each preserve ownership, runtime data and the previous image through the health check.
- An upgrade failure restores the previous compatible image or pauses with explicit recovery instructions. It never initializes a blank volume.

**Verification:**
- `go test -race ./internal/provisioner ./internal/sandbox` (covers 1, 2)

### T1107: Qualify the full lifecycle with empty guest storage

**Feature:** F003
**Priority:** high
**Likely files:** tests/qualification/test_guest_runtime.py, tests/qualification/test_mvp_e2e.py, docs/getting-started.md
**Dependencies:** T1106

For each mode require T1012’s validator and passing report before live testing. Keep the same identity services, subjects and owner mappings. Only T1306 reconstructs the bundled authority after loss. Keep the earlier test workspace intact. Begin with empty guest storage and no assignments on the new deployment. Verify all PRD acceptance criteria including concurrent tabs, distinct owners and mounts, byte and inode limits, journaled grants and refusal when isolation is missing. Record all four cold starts, toolchain probes, local inference, desktop and project activity. Compare unique files, modes, chat sequence and Git history at every transition.

**Acceptance criteria:**
- Each report proves desktop and chat readiness within 60 seconds for every member, separate first reply measurements, automatic project enablement and safe chat-only operation, successful project checks and matching data after stop/start, host restart, upgrade and rollback.
- The offline check rejects missing or mismatched identity evidence, test provisioning, skipped actions, missing original files or a new empty volume even when used bytes are positive.

**Verification:**
- `python3 -m unittest tests/qualification/test_guest_runtime.py` (covers 1, 2)
