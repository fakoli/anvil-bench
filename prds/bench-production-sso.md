# Project: Sign in to Anvil Bench through real SSO

**Depends on PRDs:** PRD-bench-web-integration-e2e

## Summary

An operator can install a new Anvil Connect and Authelia stack or attach Bench to a shared one. A member receives an invitation, signs in and gets the same personal bench on the next visit. An operator can see when enrollment failed and retry safely.

## Problem Statement

The API assembly in `cmd/anvil-bench/commands_daemons.go` passes neither the identity synchronizer nor the mailer to `NewAdminService`. Both are optional in `internal/service/admin_service.go`. A local user record alone cannot demonstrate a delivered invitation or a working login. The sign-out handler clears the CSRF cookie and returns a logout URL if configured. The browser must also end the corresponding upstream session.

## Goals

- An operator can bootstrap both `bundled-connect` and `shared-connect` from documented inputs.
- Two members can sign in from clean browser profiles, sign out and return to their own benches. Removing access closes the affected live connections.

## Non-Goals

- No new identity provider, change to shared identity administration or new service with unrestricted host access. No real customer messages in qualification.

## Requirements

- R001: The operator can preview changes, install a pinned bundled stack on a clean host and rerun setup. Shared mode registers only the Bench resource with the existing authority.
- R002: The operator can distinguish pending identity setup, delivery failure, enrollment and disabled access. A retry preserves the original principal and grant set.
- R003: A member can follow the real setup flow, register a supported factor, sign in and sign out. Verified identity links to exactly one owner across retries and restarts.
- R004: A disabled account loses access across the API, chat streams and desktop. A revoked channel stops working while the member's personal bench stays available.

## Acceptance Criteria

- For **each** installation mode, give the reviewer a clean-install or attachment record and two independent browser journeys through the real HTTPS edge and a controlled test mailbox. Show the first operator, invitation, factor setup, login, logout, recovery, role change, channel revocation and account disablement.
- Record delivery, first login and revocation times along with the release and provider versions. The reviewer must reject a supplied browser session or synthetic identity as enrollment evidence.

## Risks

- Partial sync across Connect, Authelia and Bench can create duplicate owners. Preserve a pending operation across restart, reconcile with the source authority and block access on disagreement.
- Keep identity administration and mail credentials outside the UI, guests and API service. Use scoped operations through the existing privileged boundary. Never store setup links, mailbox contents or session values in evidence.

## Rollout, Observability & Rollback

Test with an isolated resource and disposable identities. On failure, stop new enrollment, preserve the last working operator path and revert only the Bench changes from this run. Never remove a shared account or roll back unrelated grants. End-to-end admission to a real guest must also pass the guest PRD.

## Open Questions

- OQ001: Which second factor must every member enroll, and what recovery path is allowed when that factor is lost?
- OQ002: How quickly must a disable or role change take effect on already open sessions? Measure from the authority's acknowledgment through the final affected stream closure.

## Features

### F001: Deploy identity services

Bootstrap a clean installation and attach an existing authority without changing unrelated resources.

**Requirements:** R001

### F002: Enroll a member

Give the operator a recoverable, observable path from Create user to first sign-in.

**Requirements:** R002, R003

### F003: End access

Validate browser sign-out, scoped revocation and isolation through the full stack.

**Requirements:** R003, R004

## Tasks

### T1001: Define both installation paths

**Feature:** F001
**Priority:** high
**Likely files:** contracts/bench-manifest.schema.json, contracts/sso-contract.v1.json, docs/design/08-edge-ingress-and-identity-stack.md, docs/design/02-identity-sso-and-routing.md
**Dependencies:** None

Specify ownership of bootstrap, verified subject mapping, logout, mail delivery and revocation. Use protected references and document the upstream version requirements.

**Acceptance criteria:**
- Both modes have an example with an operator recovery path and an explicit owner of each operation.
- The contract rejects missing authority configuration and prevents the shared path from taking over provider state.

**Verification:**
- `go test -count=1 ./internal/config` (covers 1, 2)

### T1002: Validate deployment inputs before setup

**Feature:** F001
**Priority:** high
**Likely files:** internal/config/manifest.go, internal/config/manifest_test.go, internal/initcli/wizard.go, internal/initcli/wizard_test.go
**Dependencies:** T1001

Validate the mode-specific inputs. Preview the intended changes, missing prerequisites and required trust settings without executing them.

**Acceptance criteria:**
- An operator can distinguish installation from registration in a dry run with zero writes.
- Invalid origins, absent references and conflicting settings cause a useful error before installation.

**Verification:**
- `go test -count=1 ./internal/config ./internal/initcli` (covers 1, 2)

### T1003: Prepare the bundled installer and shared registration

**Feature:** F001
**Priority:** high
**Likely files:** internal/initcli/render.go, internal/initcli/identity.go, internal/initcli/identity_test.go
**Dependencies:** T1002

Implement reversible setup through versioned provider interfaces. In bundled mode install pinned services, configure the edge and enroll the first operator. In shared mode validate the operator and register the scoped resource.

**Acceptance criteria:**
- Second setup preserves the operator, grants and existing keys without duplicate resources.
- A failed provider readiness check blocks enrollment and leaves an existing shared stack unchanged.

**Verification:**
- `go test -count=1 ./internal/initcli` (covers 1, 2)

### T1004: Run identity setup from the installer

**Feature:** F001
**Priority:** high
**Likely files:** cmd/anvil-bench/commands_ops.go, cmd/anvil-bench/main_test.go
**Dependencies:** T1003

Expose the selected identity setup through the existing init flow. Show planned changes, completed steps and safe recovery after an interruption.

**Acceptance criteria:**
- The real setup command reaches the selected installer and returns a redacted receipt. Dry runs have no side effects.
- An invalid prerequisite blocks setup. Retry resumes without repeating completed steps.

**Verification:**
- `go test -count=1 ./cmd/anvil-bench` (covers 1, 2)

### T1005: Preserve enrollment progress across restarts

**Feature:** F002
**Priority:** high
**Likely files:** internal/db/schema.sql, internal/db/store.go, internal/db/store_test.go
**Dependencies:** T1001

Store the pending operation, authority binding, grant reconciliation and delivery state through the existing single writer. Migrate existing users without inferring enrollment from an email address.

**Acceptance criteria:**
- A pending user keeps one principal across restart and a completed operation can be read back.
- A duplicate request cannot allocate a second owner. A missing provider confirmation never becomes an active enrollment.

**Verification:**
- `go test -race ./internal/db` (covers 1, 2)

### T1006: Reconcile account creation and delivery

**Feature:** F002
**Priority:** high
**Likely files:** internal/provisioner/admin_socket.go, internal/provisioner/enrollment.go, internal/provisioner/enrollment_test.go
**Dependencies:** T1005

Persist pending work through the provisioner. Reconcile provider identity and effective grants before enabling access. Track delivery separately and support resending setup without recreating the account.

**Acceptance criteria:**
- A retried create after restart returns the same principal. A verified first sign-in binds it once.
- A failed sync or conflicting subject grants no access. A mail failure stays visible and can be retried without deleting an existing identity.

**Verification:**
- `go test -race ./internal/provisioner` (covers 1, 2)

### T1007: Connect the running daemon to enrollment and mail

**Feature:** F002
**Priority:** high
**Likely files:** cmd/anvil-bench/commands_daemons.go, cmd/anvil-bench/main_test.go, internal/service/admin_service.go, internal/service/service_test.go
**Dependencies:** T1004, T1006

Wire the supported provider operations into the real service path. Route setup mail through the configured authority or scoped sender and return accurate delivery state.

**Acceptance criteria:**
- A compiled daemon uses the selected authority on create, resend, role change and disable.
- A missing adapter or delivery error never reports a sent invitation. The unprivileged service receives no provider administration credentials.

**Verification:**
- `go test -race ./cmd/anvil-bench ./internal/service` (covers 1, 2)

### T1008: Complete provider logout and revoke live access

**Feature:** F003
**Priority:** high
**Likely files:** internal/api/server.go, internal/api/api_test.go, cmd/anvil-bench/commands_daemons.go, cmd/anvil-bench/main_test.go
**Dependencies:** T1007

Wire the trusted same-origin logout route and verify session termination through Connect. Exercise existing revocation propagation for channel and account changes, including reconnects.

**Acceptance criteria:**
- Sign-out requires fresh authentication. Revoking a channel ends its stream while the personal bench still works.
- Unavailable authority or failed sign-out cannot produce a false success. Disabled access remains denied after a service restart.

**Verification:**
- `go test -race ./internal/api ./cmd/anvil-bench ./internal/proxy ./internal/swarmbridge` (covers 1, 2)

### T1009: Show enrollment and recovery actions in the console

**Feature:** F002
**Priority:** high
**Likely files:** web/src/api.ts, web/src/views/AdminUsers.tsx, web/src/views/AdminUsers.test.tsx, contracts/control-api.v1.json
**Dependencies:** T1007

Describe delivery status and scoped resend in the control API. Display enrollment progress and recovery actions in the console.

**Acceptance criteria:**
- The operator can recover a failed delivery without recreating a user.
- The console shows a delivery error after an unsuccessful resend and denies the operator action to members.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T1010: Give members a complete sign-out flow

**Feature:** F003
**Priority:** high
**Likely files:** web/src/App.tsx, web/src/Shell.test.tsx
**Dependencies:** T1008

Follow the validated logout route. Clear local state and distinguish a completed logout from an interrupted provider handoff.

**Acceptance criteria:**
- A member completes sign-out from the shell and returns through the normal sign-in screen.
- A missing logout route or failed request produces a useful warning without a success claim.

**Verification:**
- `npm --prefix web test` (covers 1, 2)

### T1011: Ship the verified sign-in and operator screens

**Feature:** F003
**Priority:** high
**Likely files:** web/dist/index.html, web/dist/assets, web/embed_test.go
**Dependencies:** T1009, T1010

Regenerate the production client and verify the Go binary serves the new console and sign-out flow. Count every changed asset toward the file budget.

**Acceptance criteria:**
- The packaged build loads the updated application and its assets without stale references.
- A missing or mismatched asset fails the embedded client check.

**Verification:**
- `go test -count=1 ./web` (covers 1, 2)

### T1012: Qualify two members in each identity mode

**Feature:** F003
**Priority:** high
**Likely files:** tests/qualification/test_identity_journey.py, docs/getting-started.md
**Dependencies:** T1011

Add an opt-in staging journey and a check for its sanitized results. Exercise sign-in from a clean profile, setup mail, reset, sign-out, scope loss and disabling one member while the second stays connected.

**Acceptance criteria:**
- Both modes produce distinct successful records. Each confirms stable ownership, fresh authentication after logout and observed stream closure times.
- The release check rejects fixtures, skipped steps, stale results, missing mail or a still-connected revoked user. Offline tests cover those rejections.

**Verification:**
- `python3 -m unittest tests/qualification/test_identity_journey.py` (covers 1, 2)
