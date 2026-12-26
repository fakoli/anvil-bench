# Project: Anvil Bench Bootable CLI, Four-UID Systemd, Storage, and Guest Runtime Remediation

**Depends on PRDs:** PRD-bench-security-and-ipc, PRD-bench-runtime-and-storage

## Summary

Turn the compiled `anvil-bench` binary, four-UID systemd units, interactive `init` wizard, OpenShell driver, `ext4` volume/backup stack, Track A operator installer, and `PiRoamRuntime` guest image into a bootable, end-to-end working platform—resolving audit tickets `AB-001`, `AB-005` (systemd/socket), `AB-006`, `AB-007` (guest Dockerfile/anvil-rs), `AB-008`, `AB-009`, `AB-010` (mounts/socket dirs), `AB-018`, `AB-019`, `AB-021` (initcli), `AB-022`, `AB-023`, `AB-024`, `AB-025`, `AB-026`, `AB-027`, `AB-028`, `AB-036` (manifest), `AB-037`, `AB-038`, `AB-039`, `AB-040` (release packager), `AB-045` (sandbox/volume), `AB-046`, `AB-050` (manifest), and `AB-052`.

## Problem Statement & Why Now

Deep-dive audits verified that all eight `cmd/anvil-bench` subcommands are `unimplementedHandler` stubs, zero production adapters implement `BenchService`/`AdminService`/`RouteResolver`/`GrantRoster`/`IdentityLayerBuilder`/`MemoryEnroller`/`VolumeEnsurer`, `anvil-bench-provisioner.service` blocks `/dev/loop*` (`ProtectClock=true`) and traps mounts in a private mount namespace, `initcli.RenderSystemdUnits` diverges from `deploy/systemd/*.service`, `anvil-bench-backup.service` and `anvil-bench-forward@.service` are missing, guest `Dockerfile` overwrites `entrypoint.sh` with a 16-line stub without installing `anvil-rs`, `OpenShellDriver` blocks `/run/anvil-bench/egress/egress.sock` and `/.openshell/run`, `mkfs.ext4` formats root-only `0:0` volumes disconnected from OpenShell named volumes, and Restic/Borg digest verification stages up to 32 GiB in `/tmp`. Closing these defects makes the entire four-UID Linux platform bootable, mountable, and recoverable end-to-end.

## Target Users & Journeys

- **Platform Operator:** Runs `anvil-bench init`, installs `sysusers.d`/`tmpfiles.d` and rendered systemd units, boots all four isolated services plus the backup timer, provisions a guest bench with persistent `16 GiB` storage and outbound egress, and executes crash-consistent backup/restore drills.
- **Invited Developer (`member`):** Boots into a guest container with writable `/sandbox/data`, working `anvil-rs` + egress relay, consistent L7 inference/memory endpoints, and live 6-step SSE provisioning updates.
- **Track A Operator (`admin`):** Pairs the opt-in host-native operator bench with matching `sandbox_id`, writable systemd state directory, and required `--admin-host-principal` verification.

## Goals

- Wire all eight `cmd/anvil-bench` subcommands to concrete production adapters in `internal/service` with clean `SIGINT`/`SIGTERM` shutdown and `SIGHUP` proxy reload.
- Synchronize `contracts/bench-manifest.schema.json`, `internal/config/manifest.go`, `deploy/systemd/*.service`, `sysusers.d`/`tmpfiles.d`, and `internal/initcli` onto one validated source of truth.
- Enable host-visible `ext4` loop mounts owned by `1000:1000`, bound directly into OpenShell named volumes, with `flock`-protected pre-rename custody and streaming/safe backup and restore.
- Expose exact `/.openshell/egress.sock` and `/.openshell/run` UDS bind mounts inside OpenShell while keeping control-plane secret directories blocked, and align L7 provider names, ports, and `mcp.json` `cwd`.
- Ship a bootable guest `Dockerfile` copying the real `entrypoint.sh`, verifying `ANVIL_RS_SHA256`, setting UID `1000` `pw_dir=/sandbox/data/h`, supervising sidecars, and fixing Track A and `anvil.connect` persistence defects.

## Non-Goals

- Implementing the `node:sqlite` `anvil.swarm` HTTP/SSE daemon or `internal/swarmbridge` UDS/v2 adapter (owned by `PRD-bench-state-swarm-live`).
- Updating `web/` React components, `plugins/anvil-bench-shell`, or Chrome CDP E2E tests (owned by `PRD-bench-web-integration-e2e`).

## Success Metrics & KPIs

- Zero `unimplementedHandler` stubs remain in `cmd/anvil-bench/`.
- `initcli.RenderSystemdUnits` passes every assertion in the shared `ValidateSystemdUnitMap` hardening suite.
- Guest volumes are writable by UID/GID `1000:1000` and mounted in PID 1's mount namespace via `.mount` units.
- Restic/Borg backups stage zero bytes inside `/tmp` and preserve `+x` modes, FIFOs, PAX headers, and hardlink isolation.

## Requirements

- R001: `contracts/bench-manifest.schema.json` and `internal/config/manifest.go` enforce `edge.mode` conditional rules, `uniqueItems` on `allowed_ports`, optional `backup.password_file`, non-root non-overlapping absolute paths, mode-matched `caddy_listen`/`egress.bind_addr` (`<= 104` bytes), OpenShell `cpus <= 2` / `memory_bytes <= 4 GiB`, port-pool capacity without colliding with `18468`/`19443`/`9091`, raw-token rejection on `token_credential_name`, IPv6 `[::1]` `router_url` with `netip.ParseAddr`, canonical UUID `tunnel_id`, and `$PWD`-safe no-symlink loading.
- R002: `deploy/systemd/` ships updated `proxy`, `egress`, `api`, `provisioner` units plus `anvil-bench-backup.service`, `anvil-bench-forward@.service`, `anvil-bench.sysusers`, and `anvil-bench.tmpfiles`; `provisioner` allows `/dev/loop-control` + `block-loop` and replaces `ProtectHome=true` with `InaccessiblePaths=/root`; `proxy` owns `StateDirectory=anvil-bench/proxy`; `api` accesses `api-bridge`/`sandboxes` while isolating `proxy`/`provisioner` secrets and `volumes`/`mounts`.
- R003: `internal/initcli` renders from the shared canonical systemd templates, includes backup `.service`/`.timer` (`/var/backups/anvil-bench`), aligns `LoadCredential` + `backup.key` secret refs, sets defaults `cpus=2` / `24 GiB` / `256 MiB`, validates every interactive prompt immediately, adds `--systemd-dir` and `--yes` override flags, and rolls back partial writes on error.
- R004: `internal/sandbox` permits exact `/run/anvil-bench/egress/egress.sock` → `/.openshell/egress.sock` and owner-matched `/run/anvil-bench/sandboxes/<id>` → `/.openshell/run`, removes violating containers on post-create/upgrade failures, verifies expected `spec.Providers` and `/tmp` `tmpfs` options, carries `UpgradeSpec.Env`, bans `ANVIL_*_API_KEY`, and scopes generic hex-run filtering to sensitive env key names.
- R005: `internal/storage` formats `.ext4` with `-E root_owner=1000:1000`, activates `.mount` units via `systemctl enable --now`, binds host loop mounts into Docker named volumes `bench-<id>`, commits `db.UpdateOwnersMirror` before `.ext4` rename, supports monotonic expansion, stream-hashes/stages backup digests off `/tmp`, fixes `extractTarSafely` (PAX `'g'`, FIFOs, hardlinks, `mode & 0o777`), recovers stale `.freeze-<id>.lock` via `fsfreeze -u`, handles lock wait/idempotent prune/uniform restore layout, and backs up `control.db` (`VACUUM INTO`) + `owners.json`.
- R006: `internal/provisioner` sanitizes UID-`1000` drop env/groups, writes per-instance forward env files, writes router keys `0600 root:root` in parent, creates `/run/anvil-bench/sandboxes/<id>` (`02770 1000:bench-api`), attaches egress + run UDS mounts, emits dual global+sandbox revokes, chowns `routes.json` `0640 root:bench-proxy`, aligns L7 `ANVIL_ROUTER_KEY`/`ANVIL_MEMORY_KEY` + `Binaries`/`AllowedPaths`/`Headers` + `TmpSizeBytes` + `reservedLoopbackPorts` + `DefaultProvisionSocketGroup`, prevents 1s `HTTP 202` wedges and `PhaseError` leaks, adds a 6-step SSE broker, syncs Track A `sandbox_id`, and exposes scoped NDJSON RPC on `/run/anvil-bench/api-bridge/admin.sock` (`0660 root:bench-api`).
- R007: `internal/service` provides concrete production `BenchService`, `AdminService`, `RouteResolver` (returning `unix:///run/anvil-bench/sandboxes/<id>/{state,swarm}.sock` for Track B guests and `unix:///run/anvil-bench/operator/{state,swarm}.sock` for singleton Track A), `GrantRoster`, `VolumeEnsurer`, `IdentityLayerBuilder`, and `MemoryEnroller`; `cmd/anvil-bench` wires all eight subcommands, fixes `normalizeSubcommandArgs`, adds backup/restore flags, and ships `scripts/package_release.py` (`SHA256SUMS`).
- R008: `adapters/pi-roam/plugin` persists `FileAccessStore`, protects single-use invites on owner visits, caps/drains `POST` bodies, rejects `.localhost`, and serves `theme.css`; `adapters/pi-roam/operator` requires `admin_host_principal` and adds writable state/runtime/UDS dirs; `adapters/pi-roam/guest` copies real `entrypoint.sh`, verifies `ANVIL_RS_SHA256`, sets `pw_dir=/sandbox/data/h`, bridges `state.sock` (`0660`), supervises children with `wait -n`, aligns `policy.yaml`/`models.json`/`mcp.json` (`cwd: "/sandbox/data/workspace"`), and installs `anvil.connect`.

## Architecture & Technical Constraints

- All privileged `mount`/loop operations run through PID 1 `.mount` units so guest storage survives `provisioner` restarts and stays visible to Docker/OpenShell/backups.
- Per-sandbox UDS directory `/run/anvil-bench/sandboxes/<sandbox_id>` (`02770 1000:bench-api`) inherits GID `bench-api` via `setgid`, while parent `/run/anvil-bench/sandboxes` uses `0711 root:root` so tenants cannot list peer sandbox IDs.
- Guest `Dockerfile` enforces `PI_ROAM_MODEL_CATALOG=disabled` and zero hardcoded secrets or host `$HOME` mounts.

## Edge Cases & Failure Modes

- A `SIGKILL` during `fsfreeze -f` leaves `.freeze-<id>.lock`; the next backup/startup issues idempotent `fsfreeze -u` (ignoring `EINVAL`).
- A crash between `createExt4Image` and volume mount recovers cleanly for the rightful owner because `owners.json` is already committed under `flock` before rename.
- Transient `ControlClient.Reload` errors never leave users wedged in a 1s `HTTP 202` loop; `PhaseRunning` commits only after reload succeeds.
- Passing `backup --output --verify` exits `2` (`missing_argument`) instead of writing backups into `./--verify`.
- Post-create OpenShell inspection failures trigger best-effort `stop` + `rm` via `context.WithoutCancel(ctx)`.

## Acceptance Criteria

- When `cmd/anvil-bench` subcommands run in tests against temp manifests, sockets, and volumes, then all eight subcommands execute real logic with zero `not_implemented` stubs and `backup --output --verify` returns exit `2`.
- When `initcli.RenderSystemdUnits` output and `deploy/systemd/` units are checked by `ValidateSystemdUnitMap`, then both pass loop-device, `api-bridge`, `sandboxes`, `proxy` state, and secret-isolation assertions.
- When `OpenShellDriver.Ensure` attaches `/run/anvil-bench/egress/egress.sock` and `/run/anvil-bench/sandboxes/<id>` or fails post-create inspect, then authorized mounts pass, peer/control sockets fail closed, and violating containers are stopped and removed.
- When `internal/storage` creates/backs up/restores a volume fixture, then `mkfs.ext4` sets `root_owner=1000:1000`, `owners.json` commits pre-rename under `flock`, digests avoid `/tmp`, Borg tar preserves `+x`/FIFOs/PAX/hardlinks, and `control.db` + `owners.json` are backed up cleanly.
- When `internal/provisioner` runs privilege drop, Track A promotion, or reconciler loops, then UID `1000` receives clean env/groups, `admin.sock` serves scoped RPC, `routes.json` is `0640 root:bench-proxy`, Track A `sandbox_id` matches `sandbox.json`, and 6-step SSE events fire.
- When `adapters/pi-roam/{plugin,operator,guest}` tests execute, then owner visits preserve single-use invites, `install.py` requires `admin_host_principal`, guest `Dockerfile` copies real `entrypoint.sh` + verifies `ANVIL_RS_SHA256`, `pw_dir` is `/sandbox/data/h`, and `mcp.json` uses `/sandbox/data/workspace`.

## Risks

- Re-owning `routes.json` and `sandboxes/<id>` directories requires matching `sysusers.d` group definitions across tests and production hosts.
- Delegating `.mount` activation to PID 1 introduces `systemctl enable --now` interactions that must remain mockable via `OSSystemOps` in offline unit tests.
- Monotonic volume resize must fail closed on shrinkage requests to prevent filesystem corruption.

## Rollout, Observability & Rollback

- Land schema/systemd/sandbox/storage/provisioner foundations before wiring `internal/service` and `cmd/anvil-bench`.
- Log structured JSON diagnostics for every failed privilege drop, stale freeze recovery, and post-create sandbox cleanup.
- Rollback restores the prior `anvil-bench` binary/SHA-256 release package and manifest snapshot without deleting persistent guest `.ext4` volumes or `owners.json`.

## Decisions

- D001: Owner authorized full continuous execution of all four remediation PRDs (`A1`).
- D002: Single-writer SQLite per UID + scoped `0660 root:bench-api` `/run/anvil-bench/api-bridge/admin.sock` (`A2`).
- D003: Single-origin `https://bench.example.test` with `/_runtime/` path routing (`A3`).
- D004: Per-sandbox host UDS `/.openshell/run/{state,swarm}.sock` inside `02770 1000:bench-api` directory (`A4`).
- D005: Include full `AB-001`..`AB-053` remediation scope (`A5`).

## Features

### F001: Manifest Validation, Four-UID Systemd Units, and Interactive `init`

Synchronize schema, systemd hardening units (plus backup/forward/sysusers/tmpfiles), and the `init` wizard onto one verified source of truth.

**Requirements:** R001, R002, R003

### F002: Sandbox, Storage, Provisioner, Service Glue, and Real CLI Binary

Enable safe OpenShell UDS mounts, writable `1000:1000` volumes, crash-consistent backups, `admin.sock` RPC, `internal/service` adapters, and all eight wired CLI subcommands.

**Requirements:** R004, R005, R006, R007

### F003: `anvil.connect`, Track A Operator, and Bootable Guest Image

Harden plugin persistence, operator pairing, and the digest-pinned guest `Dockerfile`/`entrypoint.sh`/L7 configs.

**Requirements:** R008

## Tasks

### T701: Sync `bench-manifest.schema.json` and `internal/config/manifest.go` validators

**Feature:** F001
**Priority:** critical
**Likely files:** contracts/bench-manifest.schema.json, internal/config/manifest.go, internal/config/manifest_test.go
**Dependencies:** None

Add `allOf`/`if`-`then` mode rules, `uniqueItems: true` on `allowed_ports`, and optional `backup.password_file` to the JSON Schema; tighten path, non-overlap, listen/transport, OpenShell ceiling, port-pool collision (`18468`/`19443`/`9091`), raw-token `token_credential_name`, IPv6 `[::1]` `router_url`, UUID `tunnel_id`, and `$PWD`-safe `openRegularNoSymlinkFile` checks.

**Acceptance criteria:**
- When valid IPv6 `[::1]` `router_url` or optional `backup.password_file` manifests load, then validation succeeds matching JSON Schema defaults.
- When raw-token credential names, 36-hyphen tunnel IDs, `127.0.0.999`, `..` paths, overlapping `data_root`/`target_dir`, or `direct-acme` with `trust_cf_connecting_ip_on_loopback: true` load, then validation fails closed with structured field errors.

**Verification:**
- `go test -race ./internal/config/...` (covers 1, 2)

### T702: Update four-UID systemd units and add `backup.service` and `forward@.service`

**Feature:** F001
**Priority:** critical
**Likely files:** deploy/systemd/anvil-bench-proxy.service, deploy/systemd/anvil-bench-egress.service, deploy/systemd/anvil-bench-api.service, deploy/systemd/anvil-bench-provisioner.service, deploy/systemd/anvil-bench-backup.service, deploy/systemd/anvil-bench-forward@.service, internal/config/systemd_test.go
**Dependencies:** T701

Add loop `DeviceAllow=` and replace `ProtectHome=true` with `InaccessiblePaths=/root` on `provisioner` (plus `mounts` state and `api-bridge`/`sandboxes` runtime dirs); give `proxy` `StateDirectory=anvil-bench/proxy`; mask `volumes`/`mounts`/`sandboxes`/`api-bridge` on `proxy` and `egress`; grant `api` `api-bridge`/`sandboxes` while isolating `proxy`/`provisioner` secrets; ship `anvil-bench-backup.service` and `anvil-bench-forward@.service`; export shared `ValidateSystemdUnitMap`.

**Acceptance criteria:**
- When `ValidateSystemdUnitMap` parses all six systemd units, then loop devices, `api-bridge`, `sandboxes`, `proxy` state, and `mounts` masking satisfy every four-UID isolation rule.
- When any unit leaks peer secret directories or omits `NoNewPrivileges=true` on non-root services, then `ValidateSystemdUnitMap` fails closed.

**Verification:**
- `go test -race ./internal/config/...` (covers 1, 2)

### T703: Ship `sysusers.d`/`tmpfiles.d` and unify `internal/initcli` renderer and wizard

**Feature:** F001
**Priority:** high
**Likely files:** deploy/systemd/anvil-bench.sysusers, deploy/systemd/anvil-bench.tmpfiles, deploy/systemd/anvil-bench-backup.timer, deploy/cloudflare/README.md, internal/initcli/render.go, internal/initcli/wizard.go, internal/initcli/wizard_test.go
**Dependencies:** T702

Add `sysusers.d`/`tmpfiles.d` defining all service users/groups and directories, move backup timer default target to `/var/backups/anvil-bench`, unify `RenderSystemdUnits` with canonical `deploy/systemd/` templates (rendering backup units too), align `LoadCredential` + `backup.key` refs, set `cpus=2` / `24 GiB` / `256 MiB` defaults, add per-prompt validators, `--systemd-dir`, `--yes` override flags, and partial-write rollback.

**Acceptance criteria:**
- When `initcli.RenderSystemdUnits` renders all units, then output matches canonical templates and passes `ValidateSystemdUnitMap` identically.
- When `--config /etc/anvil-bench/manifest.json` is passed explicitly, an interactive Step 1 prompt fails validation, or unit write fails mid-way, then `unit_dir` stays `/etc/systemd/system`, Step 1 retries immediately, and newly written partial files roll back.

**Verification:**
- `go test -race ./internal/initcli/... ./internal/config/...` (covers 1, 2)

### T704: Harden `OpenShellDriver` UDS mounts, post-create cleanup, provider/`/tmp` checks, and `UpgradeSpec.Env`

**Feature:** F002
**Priority:** critical
**Likely files:** internal/sandbox/backend.go, internal/sandbox/openshell.go, internal/sandbox/openshell_test.go
**Dependencies:** None

Allow exact `/run/anvil-bench/egress/egress.sock` → `/.openshell/egress.sock` and owner-matched `/run/anvil-bench/sandboxes/<ws>` → `/.openshell/run` while blocking control/peer sockets; add `Remove()` and run best-effort `stop`+`rm` on post-create/upgrade failures; verify expected `spec.Providers`, `/tmp` `tmpfs` flags, and `/sandbox/data` source; add `UpgradeSpec.Env`; ban `ANVIL_*_API_KEY`; scope hex-run filtering to sensitive env names.

**Acceptance criteria:**
- When `Ensure`/`Upgrade` receives the egress socket, its own sandbox run dir, `GIT_SHA=<40-hex>`, or `ANVIL_PRINCIPAL=human:<64-hex>`, then validation succeeds and preserves `UpgradeSpec.Env`.
- When a peer sandbox dir, `/run/anvil-bench/proxy/*`, missing requested provider, `CUSTOM_TOKEN=<32-hex>`, or post-create inspection failure occurs, then operations fail closed and clean up the violating container.

**Verification:**
- `go test -race ./internal/sandbox/...` (covers 1, 2)

### T705: Harden `internal/storage` (`root_owner`, PID 1 `.mount`, Docker volume, `flock` custody, streaming digests, Borg tar, `fsfreeze`)

**Feature:** F002
**Priority:** critical
**Likely files:** internal/storage/volume.go, internal/storage/volume_test.go, internal/storage/backup.go, internal/storage/backup_test.go
**Dependencies:** None

Format `.ext4` with `-E root_owner=1000:1000`, activate `.mount` units via `systemctl enable --now`, register local bind-backed `bench-<id>` volume, commit `db.UpdateOwnersMirror` before `.ext4` rename, allow monotonic expansion, eliminate `/tmp` backup staging, fix `extractTarSafely` (PAX `'g'`, FIFOs, hardlinks, `mode & 0o777`), add `.freeze-<id>.lock` `fsfreeze -u` recovery, pass lock-wait flags, make `PruneSnapshots` idempotent, normalize `restic`/`borg` restore roots, and add `BackupControlPlane` (`VACUUM INTO`).

**Acceptance criteria:**
- When a volume is created and backed up, then `mkfs.ext4` sets `root_owner=1000:1000`, `owners.json` commits pre-rename under `flock`, zero bytes stage in `/tmp`, and `control.db` + `owners.json` snapshot cleanly.
- When a Borg tar contains PAX `'g'`, FIFOs, `+x` scripts, and hardlinks, a stale freeze lock exists, or an expired snapshot is already missing remotely, then restore preserves modes/isolation, `fsfreeze -u` runs idempotently, and prune completes cleanly.

**Verification:**
- `go test -race ./internal/storage/...` (covers 1, 2)

### T706: Harden `internal/provisioner` and add scoped `0660 root:bench-api` `admin.sock` server

**Feature:** F002
**Priority:** critical
**Likely files:** internal/provisioner/provisioner.go, internal/provisioner/socket.go, internal/provisioner/admin_socket.go, internal/provisioner/provisioner_test.go, internal/provisioner/socket_test.go
**Dependencies:** T704, T705

Sanitize UID-`1000` drop env and non-root supplementary groups, write per-instance forward env files, capture router keys via stdout/temp into `0600 root:root` files, create `/run/anvil-bench/sandboxes/<id>` (`02770 1000:bench-api`), attach `/.openshell/egress.sock` and `/.openshell/run`, send dual global+sandbox revokes, chown `routes.json` `0640 root:bench-proxy`, align L7 provider specs/`TmpSizeBytes`/`reservedLoopbackPorts`/`DefaultProvisionSocketGroup`, commit `PhaseRunning` post-reload, stop `PhaseError` sandboxes, restart crashed running guests on reconcile, add 6-step SSE broker, sync Track A `sandbox_id`, and serve NDJSON RPC on `/run/anvil-bench/api-bridge/admin.sock`.

**Acceptance criteria:**
- When a guest provisions, upgrades, or revokes, then UID `1000` receives clean env/groups, `routes.json` is `0640 root:bench-proxy`, dual revokes fire, 6 SSE steps emit, and `PhaseError` stops any started container.
- When `admin.sock` receives scoped status/action requests or Track B promotes to Track A, then authorized calls succeed and Track A `sandbox_id` matches `sandbox.json`.

**Verification:**
- `go test -race ./internal/provisioner/...` (covers 1, 2)

### T707: Implement concrete `internal/service` production adapters

**Feature:** F002
**Priority:** critical
**Likely files:** internal/service/bench_service.go, internal/service/admin_service.go, internal/service/provisioner_adapters.go, internal/service/route_resolver.go, internal/service/service_test.go
**Dependencies:** T706

Implement production `api.BenchService`, `api.AdminService` (over `admin.sock` RPC + Authelia/Connect user/grant sync + CRLF-safe password-setup email dispatch), `swarmbridge.RouteResolver` (emitting `unix:///run/anvil-bench/sandboxes/<id>/{state,swarm}.sock` for Track B and `unix:///run/anvil-bench/operator/{state,swarm}.sock` for singleton Track A), `provisioner.GrantRoster`, `provisioner.VolumeEnsurer`, `provisioner.IdentityLayerBuilder`, and `provisioner.MemoryEnroller`.

**Acceptance criteria:**
- When `RouteResolver`, `BenchService`, and `AdminService` run against temp SQLite/sockets, then authorized owners/collaborators resolve per-sandbox UDS paths and unauthorized callers receive `ErrForbidden`.
- When CRLF injection is attempted in email headers or ungranted callers hit `GrantRoster`, then operations fail closed with zero secret leakage.

**Verification:**
- `go test -race ./internal/service/...` (covers 1, 2)

### T708: Wire all eight `cmd/anvil-bench` subcommands, fix flag-swallowing, and add release packager

**Feature:** F002
**Priority:** critical
**Likely files:** cmd/anvil-bench/main.go, cmd/anvil-bench/commands_ops.go, cmd/anvil-bench/commands_daemons.go, cmd/anvil-bench/commands_backup.go, cmd/anvil-bench/main_test.go, scripts/package_release.py
**Dependencies:** T703, T707

Replace all `unimplementedHandler` stubs with real `internal/*` wiring (`SIGINT`/`SIGTERM` + `SIGHUP` on `proxy`), default `init --config` to `""` and expose `--binary-path`, add `--password-file`/`--sandbox`/`--snapshot`/`--target` flags on `backup`/`restore`, reject omitted flag values before consuming sibling flags in `normalizeSubcommandArgs`, replace `not_implemented` tests with real integration tests, and add `scripts/package_release.py` generating `SHA256SUMS`.

**Acceptance criteria:**
- When `init --output-dir <tmp> --yes --dry-run --json`, `validate`, `proxy`, `egress`, `api`, `provisioner`, `backup`, and `restore` execute, then zero `not_implemented` paths exist and daemons start/stop cleanly on ephemeral temp addresses.
- When `backup --output --verify --json` or `init --config --yes --json` runs, then the CLI exits `2` with `error.code == "missing_argument"`.

**Verification:**
- `go test -race ./cmd/anvil-bench/...` (covers 1, 2)

### T709: Harden `adapters/pi-roam/plugin` persistence, invite protection, `POST` drain, and `theme.css` route

**Feature:** F003
**Priority:** high
**Likely files:** adapters/pi-roam/plugin/plugin.ts, adapters/pi-roam/plugin/server.ts, adapters/pi-roam/plugin/server.test.mjs
**Dependencies:** None

Add symlink-safe `FileAccessStore` (`/sandbox/data/d/anvil-connect-access.json`, `0600`) with expiry pruning, short-circuit `if (isOwner)` before `redeemInvite`, cap/drain `POST` bodies (`4 KiB`), reject `.endsWith(".localhost")` origins, and serve `/_pi-roam/plugins/anvil-bench-shell/theme.css` (`text/css`).

**Acceptance criteria:**
- When an owner visits their own single-use invite link or the plugin restarts, then `uses` stays `0` for the invitee and persisted collaborators survive restart.
- When a `.localhost` origin or oversized `POST` body arrives, then the plugin rejects cleanly without corrupting HTTP/1.1 keep-alive connections.

**Verification:**
- `node --test adapters/pi-roam/plugin/server.test.mjs` (covers 1, 2)

### T710: Harden Track A `adapters/pi-roam/operator` installer and writable systemd unit

**Feature:** F003
**Priority:** high
**Likely files:** adapters/pi-roam/operator/install.py, adapters/pi-roam/operator/anvil-bench-operator.service, adapters/pi-roam/operator/test_install.py
**Dependencies:** None

Require `--config` or explicit non-empty `--admin-host-principal` in `install.py` (never skipping opt-in verification), and add `StateDirectory=anvil-bench/operator`, `RuntimeDirectory=anvil-bench/operator`, `HOME=/var/lib/anvil-bench/operator`, egress UDS relay env, and `state.sock`/`swarm.sock` runtime wiring to `anvil-bench-operator.service`.

**Acceptance criteria:**
- When `install.py` runs without `--config` and without `--admin-host-principal`, then it fails closed before writing files.
- When `anvil-bench-operator.service` is checked, then it declares writable state/runtime directories and `HOME=/var/lib/anvil-bench/operator` under `ProtectSystem=strict`.

**Verification:**
- `python3 -m unittest adapters/pi-roam/operator/test_install.py` (covers 1, 2)

### T711: Fix guest `Dockerfile`, `entrypoint.sh`, `ANVIL_RS_SHA256`, `pw_dir`, UDS relays, and L7 configs

**Feature:** F003
**Priority:** critical
**Likely files:** adapters/pi-roam/guest/Dockerfile, adapters/pi-roam/guest/entrypoint.sh, adapters/pi-roam/guest/pi.json, adapters/pi-roam/guest/policy.yaml, adapters/pi-roam/guest/models.json, adapters/pi-roam/guest/mcp.json, tests/qualification/test_guest_images.py
**Dependencies:** T709

Copy canonical `entrypoint.sh`, require/verify `ANVIL_RS_SHA256` installing `/opt/anvil-rs/bin/anvil-rs`, set UID `1000` `pw_dir=/sandbox/data/h`, copy `anvil.connect` into `/etc/pi/plugins/anvil.connect`, set `pi.json` `"required": ["anvil.connect"]` (downstream `T805` appends `"anvil.swarm"` and `T907` appends `"anvil.bench-shell"` as each plugin is built and installed), set `ANVIL_EGRESS_SOCKET=/.openshell/egress.sock`, bridge `anvil-rs web` (`127.0.0.1:18472`) to `/.openshell/run/state.sock` (`0660`), supervise children with `wait -n`, align `policy.yaml`/`models.json`/`mcp.json` (`cwd: "/sandbox/data/workspace"`), and assert all checks in `test_guest_images.py`.

**Acceptance criteria:**
- When `test_guest_images.py` validates `Dockerfile`, `entrypoint.sh`, `pi.json`, `policy.yaml`, `models.json`, and `mcp.json`, then real `entrypoint.sh` is copied, `ANVIL_RS_SHA256` is enforced, `pw_dir` is `/sandbox/data/h`, and all provider/env/socket/CWD values match.
- When `PI_ROAM_MODEL_CATALOG` is unset or empty, or any archive digest is placeholder/invalid, then static contract verification fails closed.

**Verification:**
- `python3 -m unittest tests/qualification/test_guest_images.py` (covers 1, 2)
