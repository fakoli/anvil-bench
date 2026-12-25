# 01 — Overview and Trust Model

Anvil Bench is a complete, self-hosted, end-to-end production platform for multi-tenant AI developer workbenches. It owns the entire path from public DNS and encrypted ingress through zero-trust authentication, a dedicated frontend and control API, automated sandbox lifecycle, SSRF-hardened internet egress, and persistent polyglot toolchains—backed by local inference and private long-term memory.

## Problem Statement

Developers need persistent workspaces with real compilers, package managers, headless browsers, and internet access alongside local AI inference and private memory. Sharing a single host account or mounting operator directories into guest sessions breaks tenant isolation; conversely, ephemeral containers wipe installed software on every restart. Stitching edge proxies, auth servers, and container scripts together by hand also produces brittle, fragmented operations.

Anvil Bench solves both problems with one cohesive five-layer architecture separating the operator's host-native bench (**Track A**) from isolated, stateful, whole-process OpenShell guest benches (**Track B**).

## Dual-Track Model

| Track | Target user | Isolation & access | Exposure |
| --- | --- | --- | --- |
| **Track A — Operator Bench** | Designated host operator (`admin`) | Isolated Node `v26.15.1` prefix (leaving default host Node `v24.20.0` untouched), native access to operator workspaces and fleet `pi-env` over SSH. | Loopback `127.0.0.1:8799`, private tailnet HTTPS `:8461`, and owner-only Connect `admin_only: true` route at `https://bench.example.test/`. |
| **Track B — Guest Benches** | Invited Connect users (`member` or `admin`) | One whole-process OpenShell container per user on a dedicated guest gateway (`0.1.6-guest.1`, `127.0.0.1:17671`), zero host bind mounts, zero GPU, immutable root-owned `/etc/pi/`, persistent `16 GiB` ext4 volume at `/sandbox/data`. | Single public origin `https://bench.example.test/` via Cloudflare Tunnel, Caddy, Authelia, Anvil Connect, and `bench-proxy` (`127.0.0.1:18470`). |

## End-to-End Trust Boundaries

```mermaid
flowchart TD
    subgraph External["Untrusted External Network"]
        Browser["User Browser / CLI"]
        PublicNet["Public Internet (80/443)"]
    end

    subgraph Edge["Layer 1–2: Edge & Zero-Trust Identity"]
        CF["Cloudflare DNS & Named Tunnel\n(cloudflared)"]
        Caddy["Caddy Edge\n(127.0.0.1:19443, 23-header scrub)"]
        Authelia["Authelia 4.39\n(OIDC, Passkeys, TOTP)"]
        Connect["Anvil Connect Gateway\n(bbolt, acai1 HMAC, wstunnel)"]
    end

    subgraph Control["Layer 3: Frontend & Host Control Plane"]
        Web["web/ Static Frontend\n& bench-api (:18468)"]
        Proxy["bench-proxy (unprivileged)\n(Ed25519 Private Key, Cookie Key)"]
        Provisioner["bench-provisioner (root -> privilege drop)\n(ext4 mounts, secret custody, roster)"]
        Egress["bench-egress-proxy (unprivileged)\n(100.64.0.10:18469, SSRF filter)"]
        TrackA["Track A: Operator Bench\n(127.0.0.1:8799, admin_only: true)"]
    end

    subgraph Guest["Layer 4: Per-User Guest Boundary (OpenShell)"]
        Container["Guest Bench Container\n(UID/GID 1000, read-only /etc/pi,\nEd25519 Public Key only)"]
        Volume["16 GiB ext4 Volume\n(/sandbox/data, nosuid,nodev)"]
    end

    subgraph Capabilities["Layer 5: Governed AI Engines"]
        Router["Anvil Router & Personal Memory\n(router.example.ts.net:443)"]
    end

    Browser --> CF --> Caddy
    Caddy --> Authelia
    Caddy --> Connect
    Connect --> Web
    Connect --> Proxy
    Web -.-> Provisioner
    Proxy --> TrackA
    Proxy -->|"ari1 Ed25519"| Container
    Provisioner -.->|"control.sock / routes.json"| Proxy
    Provisioner -.->|"lifecycle"| Container
    Container --- Volume
    Container -->|"L7 credential injection"| Router
    Container -->|"L4 tls: skip"| Egress
    Egress --> PublicNet
```

For deep dives on Layers 1–3, see [08 — Edge Ingress and Zero-Trust Identity Stack](08-edge-ingress-and-identity-stack.md), [09 — Dedicated Frontend and Control API](09-frontend-and-control-api.md), and [10 — Production Gaps and Roadmap](10-production-gaps-and-roadmap.md).

## Security Invariants

| Invariant | Enforcement |
| --- | --- |
| No host secrets in guest containers or browser | Anvil Connect's `acai1` HMAC secret, `bench-proxy`'s Ed25519 private key, cookie key, Cloudflare token, raw router keys, and raw memory keys never enter guest images, volumes, or frontend bundles. Guests hold only `/etc/pi/roam-proxy.pub` (SPKI public key) and receive inference/memory auth via OpenShell L7 credential injection. |
| Non-root guest execution | Guest workloads execute as UID/GID `1000`. Policy files and required plugins under `/etc/pi/` are root-owned (`0:0`, `0755`/`0644`) and immutable to the guest user. |
| Fail-closed auth and routing | Missing/expired/replayed `acai1` or `ari1` assertions, mismatched `sandbox_id`, uninvited collaborators, and missing/malformed `routes.json` entries fail closed with `HTTP 401`/`403`/`404`. |
| Fail-closed SSRF egress | The host egress proxy requires an explicit non-empty `ALLOWED_PEER_IPS` same-host allowlist, permits only ports `80`/`443`, validates every resolved DNS record as public unicast, and dials the validated IP directly. |
| Privilege drop on host control plane | `bench-provisioner` holds `root` strictly for loop-backed ext4 formatting/mounting and `0600` secret custody, dropping to the unprivileged host runtime user for `openshell`, `systemctl --user`, and router-key CLI commands. |
| Non-destructive revocation | Removing a grant immediately invalidates Connect sessions, terminates live `/chord` WebSockets, stops the forward unit and sandbox, and unregisters the route while keeping the user's `16 GiB` volume and durable `owners.json` ID reservation intact. |
| No silent disruption of active sessions | Background reconciliation never restarts or deletes running guest sandboxes solely because a newer base image or policy exists; rollouts happen explicitly via `--upgrade-existing`. |

## Product Boundaries

Anvil Bench packages and operates the full E2E workbench stack—including edge tunneling, Caddy, Authelia, Anvil Connect deployment, the dedicated `web/` frontend, `bench-api`, host daemons, and pluggable runtimes. It deliberately draws clean boundaries around three areas:

- **Model serving & Hindsight memory engines:** Remain owned by [`anvil-serving`](https://github.com/fakoli/anvil-serving) and consumed over versioned L7 contracts (`llm.primary` and personal `memory.user`).
- **Host-native operator isolation:** Invited `admin` guests never gain access to Track A host workspaces or SSH fleet credentials.
- **Hardware & socket exposure:** Guest sandboxes receive zero GPUs, zero Docker sockets, and zero host bind mounts.
