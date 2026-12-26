# Project: Anvil Bench Stateful Runtimes, Toolchains, Provisioner, and Crash-Consistent Backups

**Depends on PRDs:** bench-foundation, bench-edge-and-egress

## Summary

Implement the `SandboxBackend` abstraction (OpenShell v1 driver), the privilege-dropping `anvil-bench provisioner` daemon, the `16 GiB / 524,288`-inode persistent `ext4` volume manager with crash-consistent backups (defaulting to **mounted-tree `restic`** for encrypted deduplicated snapshots, with optional `fsfreeze` + XFS reflink local snapshots), the digest-pinned `PiRoamRuntime` two-layer guest image stack (Node `v26.15.1`, Rust, Zig, Pixi, Headless Chrome, `uv`, `gh`, loopback-to-UDS egress relay), the root-owned `anvil.connect` Ed25519 verifier plugin, and opt-in Track A host-native operator pairing.

## Problem Statement & Why Now

Live guest provisioning is currently duplicated verbatim across 1,104 lines of Ansible (`guest-pi-roam.yml`) and 2,226 lines of Python (`provisioner.py`), with `provisioner.py` importing private `anvil-connect-ctl` internals over `sys.path`. Guest `16 GiB` `ext4` volumes have zero automated backups, retired `.mount` units have accumulated, and stale `4 GiB` wording remains. Consolidating into one Go provisioner and `SandboxBackend` eliminates drift, protects customer data with verified backups, and keeps the door open for Firecracker/Kata in v2.

## Target Users & Journeys

- **Customer (Guest User):** Receives an isolated `16 GiB` stateful bench with Rust, Zig, Pixi, Headless Chrome, `uv`, `gh`, Node, Python, and C/C++ pre-installed; installs user-space packages under `/sandbox/data` that survive restarts and image upgrades.
- **Operator:** Grants or revokes access in Connect and watches provisioning, memory enrollment, non-destructive revocation, explicit `--upgrade-existing` rollouts, and verified crash-consistent backups run automatically.

## Goals

- Abstract sandbox execution behind `SandboxBackend` with an OpenShell v1 implementation enforcing resource ceilings, L7 credential injection, and 19-character workspace hashing.
- Run one authoritative `anvil-bench provisioner` reconciling Connect grants every 60 seconds and handling instant first-visit `provision.sock` requests with strict privilege drop.
- Manage `16 GiB / 524,288`-inode persistent `ext4` volumes with durable `owners.json` custody, retired `.mount` cleanup, and crash-consistent backups defaulting to mounted-tree `restic` (optional `fsfreeze` + XFS reflink supported).
- Build digest-pinned two-layer `PiRoamRuntime` guest images plus immutable `/etc/pi/` policies and root-owned `anvil.connect` Ed25519 verification.
- Support opt-in pairing of a designated operator `admin` principal (`identity.admin_host_principal`) to a host-native Track A bench (`admin_only: true`) without counting against guest capacity.

## Non-Goals

- Implementing Firecracker or Kata drivers in v1.0 (only the `SandboxBackend` interface seam).
- Automatically restarting active customer sandboxes during background 60-second reconciliation when base images change.
- Deleting customer `16 GiB` volumes on grant revocation.

## Success Metrics & KPIs

- Fresh guest boots with all pinned toolchains passing smoke checks, persists `npm`/`uv`/`cargo` installs across stop/start and `--upgrade-existing`, and passes an isolated backup restore drill.
- Single source of truth for provisioning eliminates duplicate Ansible volume/image/sandbox code.
- Zero raw router, memory, HMAC, or Ed25519 private keys exist inside any guest image or volume.

## Requirements

- R001: `internal/sandbox` defines `SandboxBackend` (`Ensure`, `Start`, `Stop`, `Upgrade`, `Inspect`, `AttachProvider`, `Exec`) and ships the OpenShell v1 driver enforcing `2` CPU, `4 GiB` RAM, `0` swap, `256` supervisor PIDs, zero GPU, zero host bind mounts, deterministic `<= 19`-char workspace names (`g-<sha256[:12]>`), and L7 `rest`/`enforce` credential injection.
- R002: `anvil-bench provisioner` reconciles Connect grants every 60 seconds and serves `0660 root:bench-proxy` `provision.sock` (`ensure` re-verifying against Connect's roster), drops root privileges to runtime UID `1000` for `openshell`/`systemctl --user`/router-key commands, enforces single-flight locking, `max_sandboxes`, `24 GiB` `/data` floor, and `owners.json` non-reassignment.
- R003: Grant revocation cuts active sessions via `control.sock`, stops the forward unit and sandbox, removes the route, and reloads `bench-proxy` while preserving the `16 GiB` volume and durable ownership record. Base-image/policy upgrades run only via explicit `--upgrade-existing`.
- R004: `internal/storage` creates `16 GiB / 524,288`-inode loop-backed `ext4` volumes (`nosuid,nodev`) as the default customer tier, cleans verified-retired `.mount` units only, and executes crash-consistent backups defaulting to mounted-tree `restic` (encrypted, deduplicated, off-host ready; optional `fsfreeze -f` + XFS `cp --reflink=always` + `fsfreeze -u` supported—never raw copies of live mounted `.ext4` files) with isolated restore verification.
- R005: `adapters/pi-roam/guest/` defines digest-pinned Layer 1 toolchain (`ubuntu:26.04`, Rust `1.101.0`, Zig `0.17.1`, Pixi `v0.87.0`, Headless Chrome `159.0.8154.112`, C/C++/Python/CLI tools) and `--network=none` Layer 2 runtime (Node `v26.15.1`, `pi-roam 1.11.0`, `uv 0.12.10`, `gh 2.100.0`, `PI_ROAM_MODEL_CATALOG=disabled`, short XDG paths, persistent `/sandbox/data` env vars, in-container loopback-to-UDS egress relay targeting `127.0.0.1` with `allow_direct_registries: false`, immutable `/etc/pi/`).
- R006: `adapters/pi-roam/plugin/` verifies Ed25519 `ari1` against `/etc/pi/roam-proxy.pub` and `/etc/pi/sandbox.json`, rejects uninvited callers (`403`, `makes: "none"`), enforces `admin_only: true` on opt-in Track A host-native operator pairing (`identity.admin_host_principal`), and disables invites on Track A.

## Architecture & Technical Constraints

- `/tmp` inside OpenShell containers is `noexec` (`256 MiB` tmpfs); toolchains and docs direct runnable binaries to `/sandbox/data`.
- Headless Chrome wrapper passes `--no-sandbox --no-zygote --disable-dev-shm-usage --disable-gpu` for OpenShell compatibility (documented honestly for v2 Firecracker hardening).
- Host-local inference and memory endpoints replace `*.ts.net` references in `policy.yaml` and guest env defaults.

## Edge Cases & Failure Modes

- Attempting to copy a mounted live `.ext4` image without `fsfreeze` fails closed in `internal/storage`.
- Insufficient `/data` free space (`< min_host_free_bytes`) or reaching `max_sandboxes` rejects new provisioning with clear structured errors without disturbing existing sandboxes.
- Revoking a `sandbox_id` and creating a different user with the same username assigns a disambiguated ID suffix rather than reusing the previous owner's volume.
- Deferred personal Hindsight memory enrollment never blocks initial sandbox creation; subsequent 60-second reconciles attach and verify the provider automatically.

## Acceptance Criteria

- When `SandboxBackend` provisions a guest fixture, then workspace names never exceed 19 characters, resource limits match `2` CPU / `4 GiB` RAM / `0` swap, and GPU/bind-mount assertions pass.
- When `anvil-bench provisioner` receives an ungranted principal on `provision.sock`, then it returns `denied`; when granted, it queues single-flight provisioning and records ownership in `owners.json`.
- When a backup runs against a mounted guest volume fixture, then `internal/storage` executes the `fsfreeze` + reflink (or mounted `restic`) sequence, verifies checksums, records `backup_snapshots`, and restores cleanly into an isolated target.
- When Layer 1 and Layer 2 images are validated statically, then all toolchain archives carry pinned SHA-256 digests, Layer 2 builds `--network=none`, and `/etc/pi/` contains zero private keys or raw tokens.
- When `anvil.connect` receives valid owner, collaborator, uninvited, forged, replayed, and wrong-sandbox `ari1` assertions, then only authorized callers pass and `admin_only` rejects non-admin or invite-redeem requests with `403`.

## Risks

- `fsfreeze` pauses guest writes briefly during XFS reflink snapshots; enforce short timeout and guaranteed `fsfreeze -u` in `defer`.
- Unsandboxed Headless Chrome (`--no-sandbox`) on a shared Linux kernel is acceptable for invited/trusted collaborators in v1.0, not hostile anonymous internet tenants (mitigated by v2 Firecracker seam).
- `pi-roam` `1.11.0` requires `PI_ROAM_MODEL_CATALOG=disabled` (empty string triggers upstream fetches); guard with automated checks.

## Rollout, Observability & Rollback

- Log every provision, memory-enroll, upgrade, revoke, backup, and restore event into SQLite `audit_events` and structured stdout JSON.
- Run scheduled backup timer daily with automated retention and periodic isolated restore verification.
- Rollback on image upgrade preserves `/sandbox/data` and reverts only the container image tag.

## Decisions

- D001: Default guest volume backup method is mounted-tree `restic` (encrypted, deduplicated snapshots ready for off-host replication), with optional `fsfreeze` + XFS reflink local snapshots supported and raw copies of live mounted `.ext4` images strictly forbidden fail-closed.
- D002: Default v1.0 guest customer tier remains `16 GiB / 524,288` inodes.
- D003: Track A host-native operator pairing (`admin_only: true`) is opt-in via `identity.admin_host_principal` so fresh installs start every user in an isolated Track B guest bench unless explicitly configured.

## Features

### F001: Pluggable `SandboxBackend` and Authoritative Provisioner

Provide the OpenShell v1 backend driver and single privilege-dropping provisioner reconciling grants and handling `provision.sock`.

**Requirements:** R001, R002, R003

### F002: Persistent Volumes and Crash-Consistent Backups

Provide `16 GiB` `ext4` volume management, retired `.mount` pruning, and verified crash-consistent backups.

**Requirements:** R004

### F003: `PiRoamRuntime` Guest Images, Ed25519 Plugin, and Track A Pairing

Provide the digest-pinned polyglot guest images, root-owned `anvil.connect` verifier, and operator host-native pairing.

**Requirements:** R005, R006

## Tasks

### T301: Define `SandboxBackend` interface and OpenShell v1 driver

**Feature:** F001
**Priority:** critical
**Likely files:** internal/sandbox/backend.go, internal/sandbox/openshell.go, internal/sandbox/openshell_test.go
**Dependencies:** None

Define `SandboxBackend` and implement the OpenShell v1 driver enforcing `2` CPU / `4 GiB` RAM / `0` swap / zero GPU / zero host bind mounts, deterministic `<= 19`-char workspace hashing, and L7 `rest`/`enforce` provider attachment.

**Acceptance criteria:**
- When a `sandbox_id` exceeds 13 characters, then `DeriveWorkspaceName` hashes deterministically to `g-<12-hex>` (`<= 19` chars).
- When a container inspect fixture includes GPU `DeviceRequests` or a host bind mount outside `/.openshell/`, then verification fails closed.

**Verification:**
- `go test ./internal/sandbox/...` (covers 1, 2)

### T302: Implement `anvil-bench provisioner` reconciler and `provision.sock`

**Feature:** F001
**Priority:** critical
**Likely files:** internal/provisioner/provisioner.go, internal/provisioner/socket.go, internal/provisioner/provisioner_test.go
**Dependencies:** T301

Implement the 60-second grant reconciler, single-flight `provision.sock` handler, privilege drop to runtime UID `1000`, `max_sandboxes` / `24 GiB` floor checks, non-destructive revocation via `control.sock`, deferred memory retry, and explicit `--upgrade-existing`.

**Acceptance criteria:**
- When a granted user is missing a route, then the reconciler creates volume, identity layer, router key, forward unit, and route; revoked users lose active sessions and route while keeping their volume.
- When `provision.sock` receives an ungranted principal or capacity is full, then it denies cleanly without invoking `SandboxBackend.Ensure`.

**Verification:**
- `go test ./internal/provisioner/...` (covers 1, 2)

### T303: Implement `16 GiB` `ext4` volume manager and `owners.json` custody

**Feature:** F002
**Priority:** critical
**Likely files:** internal/storage/volume.go, internal/storage/volume_test.go
**Dependencies:** None

Implement idempotent `16 GiB / 524,288`-inode `ext4` creation (`nosuid,nodev`), `owners.json` custody checks, `/data` free-space floor enforcement, and verified-retired `.mount` pruning.

**Acceptance criteria:**
- When a new guest volume is created or reconciled, then `ext4` formatting enforces `16 GiB / 524,288` inodes with `nosuid,nodev` and prunes only verified-retired `.mount` units.
- When `owners.json` belongs to another principal or `/data` free space falls below threshold, then volume operations fail closed.

**Verification:**
- `go test ./internal/storage/...` (covers 1, 2)

### T307: Implement crash-consistent mounted-tree `restic` and `fsfreeze`/reflink backup and restore

**Feature:** F002
**Priority:** critical
**Likely files:** internal/storage/backup.go, internal/storage/backup_test.go, deploy/systemd/anvil-bench-backup.timer
**Dependencies:** T303

Implement crash-consistent backup and isolated restore defaulting to mounted-tree `restic` (encrypted, deduplicated, off-host ready) with optional `fsfreeze -f` + XFS `cp --reflink=always` + guaranteed `fsfreeze -u` in `defer`.

**Acceptance criteria:**
- When a backup runs on a volume fixture, then mounted-tree `restic` (or `fsfreeze` + reflink with guaranteed unfreeze on failure) records `backup_snapshots` and restores cleanly into an isolated verification path.
- When a raw copy of a live mounted `.ext4` image is requested, then the backup operation fails closed.

**Verification:**
- `go test ./internal/storage/...` (covers 1, 2)

### T304: Package `PiRoamRuntime` two-layer digest-pinned guest images

**Feature:** F003
**Priority:** high
**Likely files:** adapters/pi-roam/guest/Dockerfile.toolchain, adapters/pi-roam/guest/Dockerfile, adapters/pi-roam/guest/policy.yaml, adapters/pi-roam/guest/pi.json, adapters/pi-roam/guest/models.json, adapters/pi-roam/guest/mcp.json, tests/qualification/test_guest_images.py
**Dependencies:** None

Move and parameterize the two-layer guest image stack (Node `v26.15.1`, Rust `1.101.0`, Zig `0.17.1`, Pixi `v0.87.0`, Headless Chrome `159.0.8154.112`, `uv 0.12.10`, `gh 2.100.0`, `PI_ROAM_MODEL_CATALOG=disabled`, persistent `/sandbox/data` env vars, in-container loopback-to-UDS egress relay with `allow_direct_registries: false`, host-local router placeholders, immutable `/etc/pi/`).

**Acceptance criteria:**
- When static guest image contract checks run, then every downloaded archive has a pinned SHA-256, `Dockerfile` sets `PI_ROAM_MODEL_CATALOG=disabled`, and `/etc/pi/models.json` and `mcp.json` contain env placeholders only.
- When `policy.yaml` is checked, then `anvil_router` enforces `protocol: rest` and `enforcement: enforce` with zero hardcoded tailnet hostnames.

**Verification:**
- `python3 -m unittest tests/qualification/test_guest_images.py` (covers 1, 2)

### T305: Package `anvil.connect` Ed25519 runtime verifier plugin

**Feature:** F003
**Priority:** critical
**Likely files:** adapters/pi-roam/plugin/package.json, adapters/pi-roam/plugin/plugin.json, adapters/pi-roam/plugin/plugin.ts, adapters/pi-roam/plugin/server.ts, adapters/pi-roam/plugin/server.test.mjs
**Dependencies:** None

Package the root-owned `anvil.connect` plugin verifying Ed25519 `ari1` against `/etc/pi/roam-proxy.pub` and `/etc/pi/sandbox.json`, supporting owner auto sign-in, collaborator invite redemption, uninvited `403`, and `admin_only: true` enforcement.

**Acceptance criteria:**
- When valid owner and redeemed collaborator `ari1` assertions arrive, then sessions are admitted with matching roles.
- When uninvited, forged, expired, replayed, wrong-sandbox, or Track A invite-redeem requests arrive, then the plugin returns `HTTP 403` with `makes: "none"`.

**Verification:**
- `node --test adapters/pi-roam/plugin/server.test.mjs` (covers 1, 2)

### T306: Package Track A host-native operator bench pairing

**Feature:** F003
**Priority:** medium
**Likely files:** adapters/pi-roam/operator/install.py, adapters/pi-roam/operator/anvil-bench-operator.service, adapters/pi-roam/operator/test_install.py
**Dependencies:** T302, T305

Package the opt-in Track A isolated Node `v26.15.1` operator bench setup (activated via `identity.admin_host_principal`) with `admin_only: true` Connect routing, leaving host default Node `v24.20.0` untouched and excluding Track A from `max_sandboxes`.

**Acceptance criteria:**
- When `install.py --dry-run` renders the operator config, then `sandbox.json` sets `"admin_only": true`, `PI_ROAM_MODEL_CATALOG=disabled`, and binds loopback `127.0.0.1:8799`.
- When a non-owner or `member` principal is evaluated by the provisioner for Track A, then host-native pairing is denied.

**Verification:**
- `python3 -m unittest adapters/pi-roam/operator/test_install.py` (covers 1, 2)
