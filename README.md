# Anvil Bench

A complete, self-hosted, end-to-end production platform for multi-tenant, stateful, zero-trust AI developer workbenches—unifying public edge ingress (**Cloudflare Named Tunnels** or direct ACME + **Caddy**), identity & authority (**Authelia** + **Anvil Connect**), a dedicated production frontend & control API (**`web/`** + **`anvil-bench api`**), direct **`anvil-state-rs`** PRD/task management and **`pi-anvil-swarm`** persistent bot swarms over a live **Agent Message Board**, automated lifecycle & host-local SSRF-hardened egress, and persistent polyglot toolchains.

> **Status:** **Remediation PRDs Authored (Phases 5–8, `31` tasks across 4 PRDs).** Initial M1 PRDs (`36/36` tasks) landed package-level foundations and unit tests on `main`. Four follow-up remediation PRDs (`bench-security-and-ipc` through `bench-web-integration-e2e`) are authored to resolve all 53 deep-dive audit tickets (`AB-001`–`AB-053`) end-to-end—wiring the CLI/service binary, fixing cross-UID IPC and revocation boundaries, consolidating single-origin `/_runtime/` routing on `https://bench.example.test`, and adding per-sandbox host Unix domain sockets (`/.openshell/run/{state,swarm}.sock`).

## End-to-End Architecture

```mermaid
flowchart LR
    Browser["Browser / CLI"] --> Edge["Cloudflare Tunnel (optional)\nor Direct ACME :443"]
    Edge --> Caddy["Caddy Edge\n(SO_PEERCRED, 23-header scrub)"]
    Caddy --> Authelia["Authelia 4.39\n(OIDC, Passkeys, TOTP)"]
    Caddy -->|"ingress.sock"| Connect["Anvil Connect\n(acai1 + local_tunnel)"]
    Connect --> API["anvil-bench api\n(embedded web/dist/, :18468)"]
    Connect --> Proxy["anvil-bench proxy\n(ari1 Ed25519, :18470)"]
    Proxy -->|"admin_only: true"| TrackA["Track A: Operator Bench\n(127.0.0.1:8799)"]
    Proxy -->|"per-user route"| TrackB["Track B: Guest OpenShell\n(16 GiB /sandbox/data)"]
    API -.->|"PRDs / tasks / SSE board"| Swarm["anvil-rs + anvil.swarm\n(Persistent Bots & Board)"]
    Swarm --- TrackB
    API -.->|"provision / admin / health"| Prov["anvil-bench provisioner\n(root -> UID 1000 drop)"]
    Prov -.->|"routes & revoke"| Proxy
    Prov -.->|"volumes & backups"| TrackB
    TrackB -->|"L7 rest enforce\n$ANVIL_ROUTER_KEY / $ANVIL_MEMORY_KEY"| Router["Anvil Router & Memory\n(host-local endpoint)"]
    TrackB -->|"host-local bridge / UDS"| Egress["anvil-bench egress\n(dedicated UID, SSRF filter)"]
    Egress -->|"ports 80/443\npublic unicast only"| Internet["Public Internet"]
```

## Five-Layer Product Stack

| Layer | Components | Responsibility |
| --- | --- | --- |
| **1. Edge Ingress** | Optional Cloudflare Named Tunnels + Caddy (`v2.11.9`) | Public DNS, `local_tunnel: true` (zero boomerang hops), `SO_PEERCRED` 2-UID edge boundary, 23-header scrub, `h2c`/WS split. |
| **2. Identity & Authority** | Authelia `4.39` + Anvil Connect | Passkeys/TOTP OIDC login, opaque subjects, `principal_aliases` portability, scoped API keys, `acai1` signed identity. |
| **3. Frontend & Control Plane** | Single Go binary (`anvil-bench`) as **4 isolated UIDs** + embedded `web/dist/` | `bench-api` (`web/` Launcher, Switcher, State/Swarm UI, Operator Console), `bench-proxy`, `bench-egress`, `bench-provisioner`. |
| **4. Runtimes & State/Swarms** | OpenShell `0.1.6-guest.1` (`SandboxBackend`) + `PiRoamRuntime` + **`anvil-rs` & `anvil.swarm`** | Digest-pinned images (Node, Python, C/C++, Rust, Zig, Pixi, `uv`, `gh`, Headless Chrome), `16 GiB` ext4 volumes + crash-consistent backups, persistent bots & Agent Message Board. |
| **5. Governed AI Capabilities** | Anvil Router (`llm.primary`) + personal Hindsight (`memory_user`) | Credential-injected L7 inference and per-user isolated memory with zero raw host secrets inside guest containers. |

## Anvil State RS PRDs (v1 → First-Customer MVP)

| PRD | Phase | Rev | Status | Open Questions | Summary |
| --- | --- | --- | --- | --- | --- |
| [`bench-foundation`](prds/bench-foundation.md) | Phase 0 | `2` | `approved` | 0 | Go binary scaffold, `contracts/` validator, `anvil-bench init` TUI (`cloudflare` + `bundled-connect` defaults), canonical `acai1`/`ari1`/`hrt1` (`50000` JTI cap), 4-UID systemd units, SQLite WAL + `principal_aliases`. |
| [`bench-edge-and-egress`](prds/bench-edge-and-egress.md) | Phase 1 | `4` | `approved` | 0 | `anvil-bench proxy`, dedicated-UID UDS `anvil-bench egress` (`allow_direct_registries: false`, zero `tailscaled`), Caddy renderer, Cloudflare (`LoadCredential`-only) / direct ACME, health probes. |
| [`bench-runtime-and-storage`](prds/bench-runtime-and-storage.md) | Phase 2 | `5` | `approved` | 0 | `SandboxBackend` + OpenShell v1, `anvil-bench provisioner`, split `16 GiB` ext4 custody (`T303`) & mounted-tree `restic` backups (`T307`), `PiRoamRuntime` images, `anvil.connect` (`critical`), opt-in Track A pairing. |
| [`bench-state-and-swarm`](prds/bench-state-and-swarm.md) | Phase 3 | `3` | `approved` | 0 | Direct `anvil-rs` + 12 MCP tools, `anvil.swarm.{role,board,policy}` (`200k` default cap, `300s` monitor, auto-board on PRD init), persistent bots + worktrees + `@mention` board, `internal/swarmbridge`. |
| [`bench-web-mvp`](prds/bench-web-mvp.md) | Phase 4 | `7` | `approved` | 0 | `anvil-bench api` + embedded `web/dist/` (**Vellum Drafting** / **Blueprint Night**), Active Bench/SSE, **State & Swarm Control Room**, split Benches/Capabilities, Users/Fleet Console, `anvil.bench-shell` & `bench-proxy` HTML interstitials, MVP gate. |
| [`bench-security-and-ipc`](prds/bench-security-and-ipc.md) | Phase 5 | `1` | `ready-for-plan` | 0 | Fail-closed `authorizeRoute`, wildcard revocations, single-writer SQLite per UID (Schema v2 + FK-free `revocations.db`), single-origin `/_runtime/` proxy & Caddy XFF fix, egress UDS hardening, key-rotation rings, `.gitignore` & offline CI. |
| [`bench-boot-and-runtime`](prds/bench-boot-and-runtime.md) | Phase 6 | `1` | `ready-for-plan` | 0 | Wire all 8 `cmd/anvil-bench` subcommands + `internal/service`, systemd loop/`api-bridge`/`sandboxes` units, `sysusers.d`/`tmpfiles.d`, `root_owner=1000:1000` volumes, streaming backups, Track A & `anvil.connect` fixes, bootable guest `Dockerfile`. |
| [`bench-state-swarm-live`](prds/bench-state-swarm-live.md) | Phase 7 | `1` | `ready-for-plan` | 0 | Persistent `node:sqlite` WAL `anvil.swarm` HTTP/SSE daemon on `swarm.sock`, `anvil-rs web 0.1.0` v2 projection & UDS dialing in `swarmbridge`, wake-storm fixes, model sync/turn lock, symlink-safe replay export. |
| [`bench-web-integration-e2e`](prds/bench-web-integration-e2e.md) | Phase 8 | `1` | `ready-for-plan` | 0 | `Capabilities` mutations, `/me/session` & `/me/signout`, compiled `anvil.bench-shell` plugin, single-origin `/_runtime/` + `?bench_id=` wiring, WCAG `4.5:1`/ARIA fixes, `web/embed_test.go`, real Go-backed Chrome E2E suite. |

## Design Documents & Contracts

- **Architecture & Product Specs (`docs/design/`):**
  - [01 — Overview and Trust Model](docs/design/01-overview-and-trust-model.md)
  - [02 — Identity, SSO, and Routing](docs/design/02-identity-sso-and-routing.md)
  - [03 — Provisioning and Lifecycle](docs/design/03-provisioning-and-lifecycle.md)
  - [04 — Runtime, Storage, and Toolchains](docs/design/04-runtime-storage-and-toolchains.md)
  - [05 — Egress and Built-in Capabilities](docs/design/05-egress-and-capabilities.md)
  - [06 — Runtime Adapter Boundary](docs/design/06-runtime-adapter-boundary.md)
  - [07 — Component Inventory and Migration](docs/design/07-component-inventory-and-migration.md)
  - [08 — Edge Ingress and Zero-Trust Identity Stack](docs/design/08-edge-ingress-and-identity-stack.md)
  - [09 — Dedicated Frontend and Control API](docs/design/09-frontend-and-control-api.md)
  - [10 — Production Gaps and Roadmap](docs/design/10-production-gaps-and-roadmap.md)
  - [11 — Anvil State RS and Persistent Bot Swarm Integration](docs/design/11-anvil-state-and-swarm-integration.md)
  - [12 — Contracts and Canonical Data Model](docs/design/12-contracts-and-data-model.md)
  - [13 — Project Structure and v1 Architecture](docs/design/13-project-structure-and-architecture.md)
  - [14 — v1 Foundational to First-Customer MVP Roadmap](docs/design/14-v1-mvp-roadmap.md)
  - [15 — Unified Web UI and Runtime-Agnostic Shell](docs/design/15-web-ui-and-runtime-shell-design.md)

- **Product & Visual System:**
  - [`PRODUCT.md`](PRODUCT.md) — Durable product truth, personas, origin-isolation invariants, and accessibility commitments.
  - [`DESIGN.md`](DESIGN.md) — **Vellum Drafting** daylight and **Blueprint Night** visual system tokens, components, and rules.

- **Machine-Readable Contracts (`contracts/`):**
  - [`bench-manifest.schema.json`](contracts/bench-manifest.schema.json)
  - [`sso-contract.v1.json`](contracts/sso-contract.v1.json)
  - [`control-api.v1.json`](contracts/control-api.v1.json)
  - [`swarm-board.v1.json`](contracts/swarm-board.v1.json)

## Anvil Family Boundaries

| Repository | Role |
| --- | --- |
| `anvil-bench` *(this repo)* | Complete end-to-end workbench product: edge/auth packaging, 4-UID Go control plane, embedded `web/` UI, `anvil-state-rs` + `pi-anvil-swarm` message board UX, and runtime adapters. |
| [`anvil-serving`](https://github.com/fakoli/anvil-serving) | Upstream model serving, capability router, Hindsight memory engines, and shared Anvil Connect Go/Python implementation. |
| [`anvil-state-rs`](https://github.com/fakoli/anvil-state-rs) | Rust event-sourced project-state engine, 12-tool MCP server, and API v2 Workbench embedded in benches. |
| [`anvil-review`](https://github.com/fakoli/anvil-review) | Adversarial code-review engine used to gate product changes. |

## License

MIT — see [LICENSE](LICENSE).
