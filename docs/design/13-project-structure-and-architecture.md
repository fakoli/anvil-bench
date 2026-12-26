# 13 — Project Structure and v1 Architecture

Incorporating the findings of our end-to-end architecture audit, Anvil Bench v1 ships **one compiled Go binary (`anvil-bench`)** deployed as **four separate, OS-isolated systemd services running under four distinct UIDs**, paired with a statically built frontend embedded via `embed.FS`, Caddy at the `SO_PEERCRED` edge boundary, and pluggable `SandboxBackend` / `RuntimeAdapter` interfaces.

> **Why one binary, four UIDs (never one root daemon):** Collapsing HTTP proxy parsing, hostile guest SSRF/`CONNECT` handling, API serving, and root volume mounting into a single OS process would turn any parser or API bug into full host root + signing-key compromise. Sharing one compiled Go binary eliminates duplicate language runtimes and drifting `acai1` verifiers while four distinct systemd units preserve strict kernel privilege boundaries.

## Process, UID, and Hardening Matrix

| Systemd unit | Subcommand | OS user / group | Network policy | Readable secrets | Key capabilities / notes |
| --- | --- | --- | --- | --- | --- |
| `anvil-bench-proxy.service` | `anvil-bench proxy` | `bench-proxy` | `IPAddressDeny=any`<br>`IPAddressAllow=localhost` | `connect-identity.key`, `ed25519.key`, `cookie.key` (`0640 root:bench-proxy`) | Zero caps, `NoNewPrivileges=true`, `ProtectSystem=strict`, `StateDirectory=anvil-bench/proxy` (`revocations.db`), `/run/anvil-bench/proxy/control.sock`. Masks `volumes`, `mounts`, `sandboxes`, `api-bridge`. |
| `anvil-bench-egress.service` | `anvil-bench egress` | `bench-egress` *(dedicated)* | Outbound public `80`/`443` only (SSRF filter) | None (`InaccessiblePaths=/etc/anvil-bench/proxy /run/anvil-bench/proxy /run/anvil-bench/provisioner /var/lib/anvil-bench/volumes /var/lib/anvil-bench/mounts /run/anvil-bench/sandboxes /run/anvil-bench/api-bridge`) | Dedicated UID binds `/run/anvil-bench/egress/egress.sock` (`0660 bench-egress:bench-egress-clients`), zero `tailscaled`. |
| `anvil-bench-api.service` | `anvil-bench api` | `bench-api` | Loopback `127.0.0.1:18468` | Per-resource `bench-api-identity.key` only *(never shared `gateway.env`)* | Serves embedded `web/dist/` (`embed.FS`), `/api/v1/*`, SSE progress, `swarmbridge` over `/run/anvil-bench/sandboxes/<id>/{state,swarm}.sock` (Track A: `/run/anvil-bench/operator/{state,swarm}.sock`), and scoped RPC client to `/run/anvil-bench/api-bridge/admin.sock` (`0660 root:bench-api`). |
| `anvil-bench-provisioner.service` | `anvil-bench provisioner` | `root` | Unix sockets (`provision.sock` `0660 root:bench-proxy`, `api-bridge/admin.sock` `0660 root:bench-api`) + Docker | `control.db`, `owners.json`, router/memory keys (`0600 root:root`) | `DeviceAllow=/dev/loop-control rw` + `block-loop rw`, `InaccessiblePaths=/root` (preserving `/run/user/1000`), PID 1 `.mount` units, drops to UID `1000` for `openshell`/`systemctl --user` (`anvil-bench-forward@.service`). |
| `anvil-bench-backup.service` / `.timer` | `anvil-bench backup` | `root` | Local + optional encrypted off-host | `/etc/anvil-bench/provisioner/backup.key` (`0600 root:root`) | Oneshot mounted-tree `restic` (or `fsfreeze` + reflink) backing up guest volumes + online `VACUUM INTO` `control.db` + `owners.json` to `/var/backups/anvil-bench`. |
| `anvil-connect-caddy.service` | Caddy `v2.11.9` | `edge` *(distinct from `gateway`)* | `127.0.0.1:19443` (or `:443` direct ACME) | Edge TLS leaf cert/key | **Kept in v1:** preserves `GatewayUID != EdgeUID` `SO_PEERCRED` check and `h2c` normalization required by Connect's `ValidateHead`. |

## Finalized v1 Monorepo Directory Tree

```text
anvil-bench/
├── go.mod                          # Single Go workspace for control plane + CLI
├── cmd/
│   └── anvil-bench/                # Main binary: init, proxy, egress, api, provisioner, backup, restore, validate
├── internal/
│   ├── config/                     # Unified manifest loader & JSON Schema validator
│   ├── initcli/                    # Interactive `anvil-bench init` TUI (--yes, --dry-run, --json)
│   ├── crypto/                     # Single canonical acai1, ari1 (Ed25519), hrt1 + fail-closed JTI replay cache
│   ├── db/                         # SQLite WAL control store, migrations, PrincipalAlias, audit events
│   ├── proxy/                      # acai1 -> ari1 proxy, __Host-roam-target, /chord WS revocation, provision.sock client
│   ├── egress/                     # SSRF-hardened HTTP/CONNECT proxy (host-local bridge/UDS, public-unicast DNS dialer)
│   ├── storage/                    # 16 GiB / 524,288-inode ext4 manager, owners.json, fsfreeze/reflink/restic backups
│   ├── sandbox/                    # SandboxBackend interface + OpenShell v1 driver (v2: Firecracker/Kata)
│   ├── provisioner/                # 60s Connect grant reconciler, privilege drop, --upgrade-existing
│   ├── swarmbridge/                # Bridge to bench anvil-rs API v2 + anvil.swarm.board SSE/POST
│   ├── api/                        # bench-api HTTP/SSE router, CSRF, embed.FS static web/dist/ server
│   ├── edge/                       # Caddy JSON renderer, optional Cloudflare Tunnel & direct ACME helpers
│   └── health/                     # Tunnel, Caddy leaf cert, Connect 24h cert, Authelia, capacity probes
├── web/                            # Standalone production frontend (builds deterministically to web/dist/)
│   ├── package.json
│   ├── src/                        # Launcher, SSE setup, Switcher/Invites, State/Swarm Board, Operator Console
│   └── dist/                       # Embedded into anvil-bench binary via Go embed.FS
├── adapters/
│   ├── pi-roam/                    # PiRoamRuntime v1: plugin (anvil.connect), guest Dockerfiles, operator bench
│   │   ├── plugin/                 # Root-owned Ed25519 verifier
│   │   ├── guest/                  # Dockerfile.toolchain, Dockerfile, policy.yaml, /etc/pi/{pi,models,mcp}.json
│   │   └── operator/               # Track A host-native isolated Node v26.15.1 runtime
│   └── hermes/                     # Reserved future HermesRuntime adapter boundary
├── contracts/                      # Versioned JSON Schemas & wire contracts
│   ├── bench-manifest.schema.json
│   ├── sso-contract.v1.json
│   ├── control-api.v1.json
│   └── swarm-board.v1.json
├── deploy/
│   ├── caddy/                      # Hardened Caddy templates (23-header scrub, filtered logs)
│   ├── cloudflare/                 # Optional cloudflared unit + tunnel watchdog
│   ├── authelia/                   # Authelia 4.39 templates, CRLF setup emails, branding
│   ├── connect/                    # Pinned Anvil Connect deployment manifests (local_tunnel enabled)
│   ├── openshell/                  # Guest OpenShell gateway units & policy baseline
│   └── systemd/                    # 4 isolated anvil-bench-*.service units, backup service/timer, forward@.service, sysusers.d, tmpfiles.d
├── prds/                           # Parser-verified Anvil State RS PRDs (bench-foundation .. bench-web-integration-e2e)
├── tests/
│   ├── integration/                # End-to-end proxy/egress/api/swarmbridge tests
│   └── qualification/              # Two-user isolation, SSRF matrix, backup/restore drill, live browser checks
└── docs/design/                    # Specs 01 through 14
```

## Key Architectural Decisions (Post-Audit)

| Decision | Rationale |
| --- | --- |
| **Single Go binary, 4 isolated UIDs** | Eliminates duplicate Node `v26.15.1` host proxy copies, Python `sys.path` coupling into `anvil-connect-ctl`, and 5 drifting `acai1` verifiers—while keeping strict OS privilege separation. |
| **Remove `tailscaled` from guest data path** | Same-host guest inference, Hindsight memory, and egress move to a host-local bridge/UDS endpoint, eliminating Tailscale as a SPOF and unblocking self-hosters without Tailscale. |
| **Per-resource `0600` HMAC env files** | Never mount a shared `gateway.env` containing multiple apps' `signed-identity` keys into any single service (`bench-api` receives only its own key). |
| **Keep Caddy (`v2.11.9`)** | Preserves Anvil Connect's `GatewayUID != EdgeUID` `SO_PEERCRED` check, `h2c` `ValidateHead` invariant, Authelia routing, and `origin_proxy` without absorbing `certmagic` complexity. |
| **Enable `local_tunnel` by default** | Eliminates the 4-hop Cloudflare boomerang on colocated deployments immediately without waiting for `wstunnel` replacement. |
| **Optional `cloudflared` vs. direct ACME** | Supports both zero-inbound-port Cloudflare Tunnel (with `<30s` heartbeats beating the 100s idle cap) and direct ACME `:443` (explicitly disabling `Cf-Connecting-Ip` loopback trust when direct). |
| **`SandboxBackend` wraps OpenShell v1** | Ships fast today with L7 secret non-disclosure; cleanly leaves a v2 swap seam for Firecracker/Kata if untrusted internet multi-tenancy requires dedicated guest kernels for Chrome. |
| **Stage Authelia replacement behind `PrincipalAlias`** | Avoids rushing high-risk custom auth in v1 while protecting existing `human:<64-hex>` principals, `owners.json` volumes, and Hindsight banks for future migration. |
| **Keep `pi-roam` strictly inside `adapters/pi-roam/`** | Core Go packages never hardcode `/chord` or `pi.sign-in` outside the adapter interface. |
