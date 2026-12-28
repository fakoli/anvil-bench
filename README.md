<img src="docs/assets/anvil-bench.png" alt="" width="100">

# Anvil Bench

**A self-hosted project chat for people and AI agents.** Give a channel a working directory, invite a teammate and ask the coordinator to collect proposals. When the plan looks right, turn it into a product requirements document (PRD). Anvil tracks the revisions and tasks. You decide when workers start.

[Website and videos](https://fakoli.github.io/anvil-bench/) · [User guide](docs/guide.md) · [Operator setup](docs/getting-started.md) · [Roadmap](docs/design/14-v1-mvp-roadmap.md) · [MIT](LICENSE)

[![A coordinator summarizes two specialist reports in the launch channel](docs/assets/channel.jpg)](https://fakoli.github.io/anvil-bench/#films)

> **Developer preview.** Two people, local inference, channel invites, PRD revisions and sandboxed tasks have been exercised with test identities and provisioning. The [production readiness PRDs](docs/design/14-v1-mvp-roadmap.md#production-readiness-prds) describe the remaining sign-in, guest, recovery and release tests. Channel projects are opt-in.

## See it work

| Walkthrough | What to look for |
| --- | --- |
| [Choose a folder and coordinate two agents](https://fakoli.github.io/anvil-bench/assets/channel.mp4) · 57 seconds | A single coordinator answer with the original reports in its thread. A direct mention gets a direct reply. |
| [Draft a PRD and inspect a worker’s patch](https://fakoli.github.io/anvil-bench/assets/project.mp4) · 59 seconds | Open questions, wave dependencies and scoring on a draft, then a completed example with an archived worker. |

## Build the control plane

From the repository root on Linux with Go 1.26 or later, build with the checked-in web bundle and preview the deployment configuration.

```sh
go build -trimpath -o ./anvil-bench ./cmd/anvil-bench
./anvil-bench init --yes --dry-run --json
```

This dry run writes no deployment files. To serve a bench, follow [the operator guide](docs/getting-started.md) for identity, the four services, guest runtime, model routes and project prerequisites. For an existing deployment, start with [your first channel](docs/guide.md#channel-and-agents).

## How work moves

1. **Discuss.** Each bench has channels. The owner’s coordinator handles shared requests. Teammates can bring selected roles into a channel with fresh memory.
2. **Decide.** Save multiple PRDs per channel. Answer open questions and review the exact revision before approval. By default, tasks over five Fibonacci points trigger a new draft for approval.
3. **Run.** Choose Start to dispatch ready work. Workers get a task brief or explicit project context. Isolated worktrees allow parallel tasks. Shared mode runs one at a time.
4. **Review.** Workers edit approved source paths in isolated worktrees and run a selected offline test suite. [Review the diff](docs/guide.md#check-what-changed) before merging locally by default. Bench never pushes worker changes.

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
    TrackB -->|"L7 proxy"| Router["Anvil Router & Memory\n(host-local endpoint)"]
    TrackB -->|"host-local bridge / UDS"| Egress["anvil-bench egress\n(dedicated UID, SSRF filter)"]
    Egress -->|"ports 80/443\npublic unicast only"| Internet["Public Internet"]
```

<details>
<summary>Component inventory and project history</summary>

## Five-Layer Product Stack

| Layer | Components | Responsibility |
| --- | --- | --- |
| **1. Edge Ingress** | Optional Cloudflare Named Tunnels + Caddy (`v2.11.9`) | Public DNS, `local_tunnel: true` (zero boomerang hops), `SO_PEERCRED` 2-UID edge boundary, 23-header scrub, `h2c`/WS split. |
| **2. Identity & Authority** | Authelia `4.39` + Anvil Connect | Passkeys/TOTP OIDC login, opaque subjects, `principal_aliases` portability, scoped API keys, `acai1` signed identity. |
| **3. Frontend & Control Plane** | Single Go binary (`anvil-bench`) as **4 isolated UIDs** + embedded `web/dist/` | `bench-api` (`web/` Launcher, Switcher, State/Swarm UI, Operator Console), `bench-proxy`, `bench-egress`, `bench-provisioner`. |
| **4. Runtimes & State/Swarms** | OpenShell `0.1.6-guest.1` (`SandboxBackend`) + `PiRoamRuntime` + **`anvil-rs` & `anvil.swarm`** | Digest-pinned images (Node, Python, C/C++, Rust, Zig, Pixi, `uv`, `gh`, Headless Chrome), `16 GiB` ext4 volumes + crash-consistent backups, persistent bots & Agent Message Board. |
| **5. Governed AI Capabilities** | Anvil Router (`llm.primary`) + personal Hindsight (`memory_user`) | Credential-injected L7 inference and per-user isolated memory with zero raw host secrets inside guest containers. |

## Anvil State RS PRDs (v1 → First-Customer MVP)

| PRD | Phase | Revision | Status | Open Questions | Summary |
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
| [PRD intake](prds/bench-prd-intake.md) | Channels | 1 | Draft | 1 | Lead interviews, owner decisions and revision review. |
| [Channel workspaces](prds/bench-channel-workspaces.md) | Channels | 2 | Draft | 1 | Folder selection, GitHub clones and pinned project branches. |
| [GitHub App](prds/bench-github-app.md) | Channels | 1 | Draft | 1 | Read-only private imports for shared deployments. |
| [Channel files](prds/bench-channel-files.md) | Channels | 1 | Draft | 1 | Selective file access for agents. |
| [Channel invitations](prds/bench-channel-invitations.md) | Channels | 1 | Draft | 2 | Expiring grants for one channel and switching back home. |
| [Real SSO](prds/bench-production-sso.md) | Production 1A | 6 | Approved | 0 | Enroll members through bundled and shared Connect with Authelia. |
| [Guest provisioning](prds/bench-guest-provisioning.md) | Production 1B | 4 | Approved | 0 | Prove first login, desktop access and persistence on real guests. |
| [Single-bench recovery](prds/bench-backup-restore.md) | Production 1C | 4 | Approved | 0 | Recover one owner from a scheduled backup while another stays active. |
| [Full-host recovery](prds/bench-host-recovery.md) | Production 2 | 5 | Approved | 0 | Rebuild both identity configurations without access to the original host. |
| [Release qualification](prds/bench-release-qualification.md) | Production 3 | 4 | Approved | 0 | Check browser journeys, worker results, upgrade and rollback on one candidate. |

</details>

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
| `anvil-bench` *(this repo)* | Workbench source and deployment design for edge/auth packaging, 4-UID Go control plane, embedded `web/` UI, `anvil-state-rs` + `pi-anvil-swarm` message board UX, and runtime adapters. |
| [`anvil-serving`](https://github.com/fakoli/anvil-serving) | Upstream model serving, capability router, Hindsight memory engines, and shared Anvil Connect Go/Python implementation. |
| [`anvil-state-rs`](https://github.com/fakoli/anvil-state-rs) | Rust event-sourced project-state engine, 12-tool MCP server, and API v2 Workbench embedded in benches. |
| [`anvil-review`](https://github.com/fakoli/anvil-review) | Adversarial code-review engine used to gate product changes. |

## License

MIT — see [LICENSE](LICENSE).
