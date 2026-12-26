# Project: Anvil Bench Foundation, Unified Manifest, and Multi-UID Control Plane Base

## Summary

Establish the Go monorepo foundation for Anvil Bench v1: a single compiled binary (`anvil-bench`) that will be deployed across four OS-isolated systemd units, validated JSON Schema contracts under `contracts/`, an interactive `anvil-bench init` CLI wizard, a canonical `acai1`/`ari1`/`hrt1` cryptography and fail-closed replay library, and a SQLite WAL control-plane store carrying `principal_aliases` for future identity-provider portability.

## Problem Statement & Why Now

The working lab setup splits configuration across Connect manifests, Cloudflare edge config, provisioner JSON, version pins, and more than ten Ansible playbooks. It also runs five drifting `acai1` verifiers across Python and Node with inconsistent clock-skew and replay semantics, and shares a single `gateway.env` file holding seven HMAC keys across multiple services. Building Anvil Bench v1 on a single canonical Go binary, schema-validated manifest, and shared crypto/storage foundation removes drift before edge, runtime, swarm, and frontend layers are implemented.

## Target Users & Journeys

- **Platform Operator:** Runs `anvil-bench init` on a fresh Linux host, answers interactive prompts (or passes `--yes --dry-run --json`), inspects the validated manifest and rendered four-UID systemd units, and validates contract parity without copy-paste shell scripts.
- **Contributor / Reviewer:** Runs `go test ./...` offline and verifies schema, crypto, replay-saturation, and SQLite WAL invariants deterministically without live infrastructure.

## Goals

- Create a single Go module and `cmd/anvil-bench` CLI entrypoint dispatching `init`, `validate`, `proxy`, `egress`, `api`, `provisioner`, `backup`, and `restore` subcommands.
- Validate the unified deployment manifest and versioned wire/API/swarm contracts strictly against JSON Schema definitions under `contracts/`.
- Provide one canonical `internal/crypto` implementation for `acai1`, Ed25519 `ari1`, and `__Host-roam-target` (`hrt1`) with bounded fail-closed replay protection.
- Record durable control-plane state (`principals`, `principal_aliases`, `benches`, `volume_receipts`, `backup_snapshots`, `revocations`, `audit_events`) in SQLite WAL with unsafe-mount rejection.
- Prevent cross-service privilege escalation by rendering four separate OS-isolated systemd units and per-resource `0600` secret env files.

## Non-Goals

- Implementing live proxy, egress, OpenShell, or frontend handlers (owned by downstream PRDs).
- Replacing Anvil Connect, Caddy, or Authelia inside this PRD.
- Introducing third-party pay-per-token services or telemetry calls.

## Success Metrics & KPIs

- `anvil-bench init --dry-run --json` produces a schema-valid manifest and four systemd units with zero manual edits.
- All five contract/crypto/db test suites pass offline in under 30 seconds with zero network calls.
- Zero tracked files contain real operator names, private hostnames, non-synthetic IPs, or literal credentials.

## Requirements

- R001: The `anvil-bench` binary exposes `init`, `validate`, `proxy`, `egress`, `api`, `provisioner`, `backup`, and `restore` subcommands with machine-readable `--json` output and non-zero exit codes on invalid input.
- R002: Manifest loading rejects unknown fields, invalid port ranges, `localhost` URLs, missing required sections, and insecure `trust_cf_connecting_ip_on_loopback: true` when `edge.mode` is `direct-acme`.
- R003: `anvil-bench init` runs an interactive step-by-step TUI supporting `--yes`, `--dry-run`, and `--json`, defaulting `edge.mode` to `"cloudflare"` (with `"direct-acme"` selectable) and `identity.mode` to `"bundled-connect"` (with `"shared-connect"` supported), writing non-secret config to a conventional path and emitting secret-file references without printing secret values.
- R004: `internal/crypto` verifies `acai1` HMAC-SHA256, signs and verifies Ed25519 `ari1`, and signs and verifies `__Host-roam-target` (`hrt1`) with constant-time comparison, bounded clock skew (`<= 5s`), and fail-closed bounded JTI replay caches (default capacity `50000` entries per service) returning saturation errors (`HTTP 503`).
- R005: Control-plane SQLite WAL storage enforces foreign keys, immutable `principal_id` bindings, `principal_aliases` lookup for future IdP migrations, persisted revocations, append-only secret-scrubbed `audit_events`, and rejects unsafe WAL mounts (`virtiofs`, `nfs`, `cifs`, `9p`).
- R006: Systemd deployment templates define four distinct OS users (`bench-proxy`, `bench-egress`, `bench-api`, `root` for `provisioner`), `IPAddressDeny=any` on `bench-proxy`, `InaccessiblePaths` isolating `bench-egress` from proxy and provisioner paths, and per-resource `0600` HMAC env files.

## Architecture & Technical Constraints

- Go single binary (`cmd/anvil-bench`) with clean `internal/` package boundaries so proxy, egress, API, and provisioner share crypto and config without sharing an OS UID.
- Never mount a shared multi-resource `gateway.env` into `bench-api` or any single-resource service.
- All loopback defaults use `127.0.0.1` and synthetic examples use `example.test`.

## Edge Cases & Failure Modes

- Saturated JTI replay cache returns explicit `ErrReplayCacheFull` (mapped to HTTP `503`), never silently evicting live unexpired JTIs or growing unbounded.
- Malformed or symlinked manifest paths fail closed during `validate` and `init`.
- Attempting writable SQLite WAL startup on `virtiofs`, `nfs`, `cifs`, or `9p` fails closed with an actionable diagnostic error.
- Re-running `anvil-bench init` against an existing valid manifest refuses destructive overwrite unless `--force` is passed.

## Acceptance Criteria

- When `anvil-bench validate` checks valid and invalid manifests against `contracts/bench-manifest.schema.json`, then valid fixtures exit `0` and unknown-field or insecure-combination fixtures exit non-zero with structured errors.
- When `anvil-bench init --yes --dry-run --json` runs on an empty temp directory, then it emits a valid manifest, four distinct-UID systemd units, and zero literal secrets.
- When `internal/crypto` receives expired, forged, future-skewed, mismatched-host, or replayed `acai1`/`ari1`/`hrt1` tokens, then every invalid token is rejected and cache saturation returns `ErrReplayCacheFull`.
- When `internal/db` opens a temp SQLite WAL database and inserts duplicate `sandbox_id` owners or runs against a mocked `nfs` mount, then duplicate ownership and unsafe mounts are rejected cleanly.
- When `deploy/systemd/` templates are inspected by unit tests, then `bench-proxy`, `bench-egress`, and `bench-api` run under separate non-root users with `InaccessiblePaths` protecting proxy keys and sockets from `bench-egress`.

## Risks

- Rewriting mature lab logic into Go carries parity risk; keep strict JSON contract fixtures synchronized with `contracts/`.
- Changing systemd user names during live fleet migration requires careful file-ownership transitions and backups before cutover.
- Unbounded replay tracking or silent eviction under burst traffic could cause either OOM or replay windows; enforce fail-closed bounded caps in `internal/crypto`.

## Rollout, Observability & Rollback

- Ship Foundation as an offline library and CLI release with zero live traffic cutover until `bench-edge-and-egress` and `bench-runtime-and-storage` pass qualification.
- Emit structured JSON logs with secret redaction across every subcommand.
- Rollback restores previous binary and manifest snapshot without mutating existing `owners.json` or user volumes.

## Decisions

- D001: `anvil-bench init` defaults `edge.mode` to `"cloudflare"` (zero open inbound ports, hides host IP), with `"direct-acme"` selectable as a first-class option.
- D002: `anvil-bench init` defaults `identity.mode` to `"bundled-connect"` for turnkey single-host installs, while supporting `"shared-connect"` on existing multi-app hosts.
- D003: Default maximum JTI replay cache capacity per service is `50000` entries before returning fail-closed `ErrReplayCacheFull` (`HTTP 503`).

## Features

### F001: Go Binary Scaffold and Unified Manifest CLI

Provide the single Go binary CLI dispatcher, strict manifest loader, and interactive `anvil-bench init` TUI.

**Requirements:** R001, R002, R003

### F002: Canonical Cryptography and Fail-Closed Replay Guards

Provide one shared `internal/crypto` implementation for `acai1`, `ari1`, and `hrt1` eliminating verifier drift.

**Requirements:** R004

### F003: Control-Plane SQLite WAL Store and Multi-UID Hardening

Provide persistent tenancy/alias/revocation/audit storage and hardened four-UID systemd templates.

**Requirements:** R005, R006

## Tasks

### T101: Scaffold Go module and `cmd/anvil-bench` CLI dispatcher

**Feature:** F001
**Priority:** critical
**Likely files:** go.mod, cmd/anvil-bench/main.go, cmd/anvil-bench/main_test.go
**Dependencies:** None

Initialize the Go module and thin subcommand dispatcher for `init`, `validate`, `proxy`, `egress`, `api`, `provisioner`, `backup`, and `restore` supporting `--json` and strict error exits.

**Acceptance criteria:**
- When `anvil-bench --help` and each subcommand `--help` run, then all eight subcommands are listed and exit `0`.
- When an unknown flag or missing required argument is passed with `--json`, then the CLI exits non-zero and prints structured JSON error output without panicking.

**Verification:**
- `go test ./cmd/anvil-bench/...` (covers 1, 2)

### T102: Implement unified manifest loader and contract validator

**Feature:** F001
**Priority:** critical
**Likely files:** internal/config/manifest.go, internal/config/manifest_test.go, contracts/bench-manifest.schema.json
**Dependencies:** T101

Parse and validate deployment manifests strictly against `contracts/bench-manifest.schema.json`, rejecting unknown fields, `localhost` URLs, invalid port ranges, symlinks, and unsafe `direct-acme` + `trust_cf_connecting_ip_on_loopback` combinations.

**Acceptance criteria:**
- When a valid manifest is loaded, then parsed fields match schema defaults and return zero validation errors.
- When an unknown field, symlink path, `localhost` URL, or `direct-acme` with `trust_cf_connecting_ip_on_loopback: true` is supplied, then validation fails closed with a structured error naming the offending field.

**Verification:**
- `go test ./internal/config/...` (covers 1, 2)

### T103: Build interactive `anvil-bench init` CLI wizard

**Feature:** F001
**Priority:** high
**Likely files:** internal/initcli/wizard.go, internal/initcli/wizard_test.go, internal/initcli/render.go
**Dependencies:** T102

Implement the step-by-step interactive TUI wizard supporting `--yes`, `--dry-run`, and `--json`, defaulting `edge.mode` to `"cloudflare"` and `identity.mode` to `"bundled-connect"`, writing secret references only, and refusing to overwrite an existing manifest unless `--force` is set.

**Acceptance criteria:**
- When `init --yes --dry-run --json` runs in a clean temp directory, then it returns a schema-valid manifest, four rendered unit paths, and zero literal secrets.
- When `init` targets an existing manifest without `--force`, then it refuses to overwrite and exits non-zero.

**Verification:**
- `go test ./internal/initcli/...` (covers 1, 2)

### T104: Implement canonical `acai1`, `ari1`, and `hrt1` crypto library

**Feature:** F002
**Priority:** critical
**Likely files:** internal/crypto/acai.go, internal/crypto/ari.go, internal/crypto/hrt.go, internal/crypto/replay.go, internal/crypto/crypto_test.go
**Dependencies:** T101

Implement constant-time HMAC-SHA256 `acai1` verification, Ed25519 `ari1` signing/verification, HMAC-SHA256 `hrt1` target-cookie signing/verification, consistent `<= 5s` clock skew, and bounded fail-closed JTI replay cache (default `50000` entries per service) returning `ErrReplayCacheFull`.

**Acceptance criteria:**
- When valid `acai1`, `ari1`, and `hrt1` tokens are verified inside TTL and skew bounds, then verification succeeds and records each `jti` once.
- When forged, expired, wrong-host, wrong-sandbox, replayed tokens, or a saturated replay cache are presented, then verification fails closed and saturation returns `ErrReplayCacheFull` without evicting live entries.

**Verification:**
- `go test ./internal/crypto/...` (covers 1, 2)

### T105: Implement SQLite WAL control store with `principal_aliases`

**Feature:** F003
**Priority:** critical
**Likely files:** internal/db/store.go, internal/db/schema.sql, internal/db/store_test.go
**Dependencies:** T101

Create the SQLite WAL schema (`principals`, `principal_aliases`, `benches`, `volume_receipts`, `backup_snapshots`, `revocations`, `audit_events`), atomic migrations, `owners.json` mirror helper, and unsafe WAL mount rejection (`virtiofs`, `nfs`, `cifs`, `9p`).

**Acceptance criteria:**
- When `Open` initializes a temp directory on a local filesystem, then all seven tables exist with foreign keys enabled and `principal_aliases` resolves legacy `iss`/`sub` to one immutable `principal_id`.
- When duplicate `owner_principal` assignment or an unsafe WAL mount type (`nfs`, `virtiofs`, `cifs`, `9p`) is encountered, then the store rejects the operation cleanly without mutating existing rows.

**Verification:**
- `go test ./internal/db/...` (covers 1, 2)

### T106: Author four-UID systemd hardening templates and static guard test

**Feature:** F003
**Priority:** critical
**Likely files:** deploy/systemd/anvil-bench-proxy.service, deploy/systemd/anvil-bench-egress.service, deploy/systemd/anvil-bench-api.service, deploy/systemd/anvil-bench-provisioner.service, internal/config/systemd_test.go
**Dependencies:** T102

Author hardened systemd unit templates enforcing four distinct OS users, `IPAddressDeny=any` on `bench-proxy`, `InaccessiblePaths` isolating `bench-egress`, and per-resource `0600` HMAC env file binding on `bench-api`.

**Acceptance criteria:**
- When unit tests parse all four systemd files, then `bench-proxy`, `bench-egress`, and `bench-api` run under distinct non-root users with `NoNewPrivileges=true` and `ProtectSystem=strict`.
- When `anvil-bench-egress.service` or `anvil-bench-api.service` is checked for forbidden access, then `bench-egress` declares `InaccessiblePaths` covering proxy keys and sockets and `bench-api` never references a shared multi-resource `gateway.env`.

**Verification:**
- `go test ./internal/config/...` (covers 1, 2)
