# Anvil Bench

Self-hosted, stateful, zero-trust multi-tenant AI developer workbenches backed by local inference, personal memory, SSRF-hardened internet egress, and pre-installed polyglot toolchains.

> **Status:** Design & Consolidation Phase. The core components described here are currently staged and operating live across the Anvil fleet; this repository establishes the unified product architecture, contracts, and migration plan.

## Architecture Overview

Anvil Bench separates the operator's host-native workbench (**Track A**) from isolated guest containers (**Track B**) behind a single Anvil Connect origin and an unprivileged host authenticating proxy.

```mermaid
flowchart LR
    Browser["Browser"] --> Connect["Anvil Connect\n(acai1 HMAC)"]
    Connect --> Proxy["bench-proxy\n(127.0.0.1:18470\nari1 Ed25519)"]
    Proxy -->|"admin_only: true"| TrackA["Track A: Operator Bench\n(127.0.0.1:8799)"]
    Proxy -->|"per-user route"| TrackB["Track B: Guest OpenShell\n(16 GiB /sandbox/data)"]
    Provisioner["bench-provisioner\n(60s + Unix socket)"] -.->|"roster"| Connect
    Provisioner -.->|"routes & revoke"| Proxy
    Provisioner -.->|"volumes & lifecycle"| TrackB
    TrackB -->|"L7 rest enforce\n$ANVIL_ROUTER_KEY / $ANVIL_MEMORY_KEY"| Router["Anvil Router & Memory\n(router.example.ts.net:443)"]
    TrackB -->|"L4 tls: skip"| Egress["bench-egress-proxy\n(100.64.0.10:18469)"]
    Egress -->|"ports 80/443\npublic unicast only"| Internet["Public Internet"]
```

## Core Capabilities

| Capability | Design |
| --- | --- |
| Dual-track isolation | Host-native operator bench paired with per-user OpenShell guest containers (`2` CPU, `4 GiB` RAM, zero GPU, zero host bind mounts). |
| Two-hop asymmetric SSO | Anvil Connect `acai1` HMAC verified on host, stripped, and re-signed as 30-second sandbox-bound Ed25519 `ari1` assertions. |
| Grant-driven provisioning | 60-second Connect grant reconciler plus instant first-visit Unix socket provisioning (`HTTP 202` auto-refresh setup page). |
| Stateful `16 GiB` workspaces | Loop-backed `16 GiB` / `524,288`-inode ext4 volumes with persistent user-space package managers (`npm`, `uv`, `pip`, `cargo`, `pixi`, `zig`, `go`). |
| Pre-installed dev toolchain | Digest-pinned two-layer image shipping Node, Python, C/C++, Rust, Zig, Pixi, `uv`, `gh`, and Headless Chrome. |
| SSRF-hardened internet egress | Host proxy allowing public unicast HTTP/HTTPS (`80`/`443`) while keeping inference and personal memory on OpenShell's credential-injecting L7 path. |
| Non-destructive lifecycle | Grant revocation cuts live `/chord` WebSockets and stops sandboxes while preserving `16 GiB` user volumes and durable ID ownership. |
| Pluggable runtime boundary | Control plane designed around a clean adapter contract starting with `PiRoamRuntime` and extensible to Hermes and other runtimes. |

## Anvil Family Boundaries

| Repository | Role |
| --- | --- |
| [`anvil-serving`](https://github.com/fakoli/anvil-serving) | Model serving, capability router, Anvil Connect identity/grants, and personal Hindsight memory banks. |
| [`anvil-state-python`](https://github.com/fakoli/anvil-state-python) | Project-state engine and `anvil-rs` MCP bundled inside workbenches. |
| [`anvil-review`](https://github.com/fakoli/anvil-review) | Adversarial code-review engine used to gate changes. |
| `anvil-bench` *(this repo)* | Multi-tenant workbench control plane, SSO proxy, SSRF egress proxy, volume lifecycle, and runtime adapters. |

## Design Documents

- [01 — Overview and Trust Model](docs/design/01-overview-and-trust-model.md)
- [02 — Identity, SSO, and Routing](docs/design/02-identity-sso-and-routing.md)
- [03 — Provisioning and Lifecycle](docs/design/03-provisioning-and-lifecycle.md)
- [04 — Runtime, Storage, and Toolchains](docs/design/04-runtime-storage-and-toolchains.md)
- [05 — Egress and Built-in Capabilities](docs/design/05-egress-and-capabilities.md)
- [06 — Runtime Adapter Boundary](docs/design/06-runtime-adapter-boundary.md)
- [07 — Component Inventory and Migration](docs/design/07-component-inventory-and-migration.md)

## License

MIT — see [LICENSE](LICENSE).
