# Anvil Bench

A complete, self-hosted, end-to-end production platform for multi-tenant, stateful, zero-trust AI developer workbenches—unifying public edge ingress (**Cloudflare Named Tunnels** + **Caddy**), identity & authority (**Authelia** + **Anvil Connect**), a dedicated production frontend & control API (**`web/`** + **`bench-api`**), automated lifecycle & SSRF-hardened egress, and persistent polyglot toolchains backed by local inference and private memory.

> **Status:** Design & Consolidation Phase (**M1**). Every core runtime, edge, and identity component is already operating live in the Anvil lab; this repository designs and consolidates them into one turnkey end-to-end product.

## End-to-End Architecture

```mermaid
flowchart LR
    Browser["Browser / CLI"] --> CF["Cloudflare DNS\n& Named Tunnel"]
    CF -->|"TLS 1.3 + CA leaf\n127.0.0.1:19443"| Caddy["Caddy Edge\n(23-header scrub)"]
    Caddy --> Authelia["Authelia 4.39\n(OIDC, Passkeys, TOTP)"]
    Caddy -->|"ingress.sock"| Connect["Anvil Connect\n(acai1 + wstunnel)"]
    Connect --> Web["web/ Frontend\n& bench-api (:18468)"]
    Connect --> Proxy["bench-proxy (:18470\nari1 Ed25519)"]
    Proxy -->|"admin_only: true"| TrackA["Track A: Operator Bench\n(127.0.0.1:8799)"]
    Proxy -->|"per-user route"| TrackB["Track B: Guest OpenShell\n(16 GiB /sandbox/data)"]
    Web -.->|"provision / revoke / users"| Provisioner["bench-provisioner\n(60s + Unix socket)"]
    Provisioner -.->|"roster & admin"| Connect
    Provisioner -.->|"routes & revoke"| Proxy
    Provisioner -.->|"volumes & lifecycle"| TrackB
    TrackB -->|"L7 rest enforce\n$ANVIL_ROUTER_KEY / $ANVIL_MEMORY_KEY"| Router["Anvil Router & Memory\n(router.example.ts.net:443)"]
    TrackB -->|"L4 tls: skip"| Egress["bench-egress-proxy\n(100.64.0.10:18469)"]
    Egress -->|"ports 80/443\npublic unicast only"| Internet["Public Internet"]
```

## Five-Layer Product Stack

| Layer | Components | Responsibility |
| --- | --- | --- |
| **1. Edge Ingress** | Cloudflare Named Tunnels (`cloudflared`) + Caddy (`provided`/`acme` TLS) | Public DNS, encrypted ingress, 23-header anti-spoof scrubbing, `h2c`/WebSocket split, secret-free logging. |
| **2. Identity & Zero-Trust Authority** | Authelia `4.39` + Anvil Connect (`bbolt`, `wstunnel` + inner mTLS) | Passkeys/TOTP OIDC login, opaque subject grants, scoped API keys, `acai1` signed identity, outbound origin tunneling. |
| **3. Frontend & Control Plane** | Dedicated `web/` bundle + `bench-api`, `bench-proxy`, `bench-provisioner`, `bench-egress-proxy` | Unified launcher, live SSE provisioning, visual switcher/invites, UI user onboarding, fleet ops, `acai1` → `ari1` SSO, SSRF filter. |
| **4. Stateful Runtimes & Toolchains** | OpenShell `0.1.6-guest.1` + pluggable adapters (`PiRoamRuntime` v1) + Track A Operator Bench | Digest-pinned images (Node, Python, C/C++, Rust, Zig, Pixi, `uv`, `gh`, Headless Chrome), `16 GiB` persistent ext4 volumes. |
| **5. Governed AI Capabilities** | Anvil Router (`llm.primary`), personal Hindsight (`memory_user`), `anvil-rs`, `pi-swarm`, `workbench` | Credential-injected L7 inference and per-user isolated memory with zero raw host secrets inside guest containers. |

## Anvil Family Boundaries

| Repository | Role |
| --- | --- |
| `anvil-bench` *(this repo)* | Complete end-to-end workbench product: edge ingress, auth/Connect packaging, dedicated `web/` frontend, `bench-api`, control plane, and runtime adapters. |
| [`anvil-serving`](https://github.com/fakoli/anvil-serving) | Upstream model serving, capability router, Hindsight memory engines, and shared Anvil Connect Go/Python implementation. |
| [`anvil-state-python`](https://github.com/fakoli/anvil-state-python) | Project-state engine and `anvil-rs` MCP bundled inside workbenches. |
| [`anvil-review`](https://github.com/fakoli/anvil-review) | Adversarial code-review engine used to gate product changes. |

## Design Documents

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

## License

MIT — see [LICENSE](LICENSE).
