# 01 — Overview and Trust Model

Anvil Bench turns a single self-hosted compute host into a multi-tenant AI developer workbench platform without sacrificing isolation, sovereign inference, or persistent user environments.

## Problem Statement

Developers need persistent workspaces with real compilers, package managers, headless browsers, and internet access alongside local AI inference and private long-term memory. Sharing a single host account or mounting operator directories into guest sessions breaks tenant isolation; conversely, ephemeral containers wipe installed packages and caches on every restart.

Anvil Bench resolves this by separating the operator's host-native environment (**Track A**) from dedicated, stateful, whole-process OpenShell guest containers (**Track B**) behind a single Anvil Connect origin.

## Dual-Track Model

| Track | Target user | Isolation & access | Exposure |
| --- | --- | --- | --- |
| **Track A — Operator Bench** | Designated host operator (`admin`) | Isolated Node `v26.15.1` prefix (leaving default host Node `v24.20.0` untouched), native access to operator workspaces and fleet `pi-env` over SSH. | Loopback `127.0.0.1:8799`, private tailnet HTTPS `:8461`, and owner-only Connect `admin_only: true` route at `https://bench.example.test/`. |
| **Track B — Guest Benches** | Invited Connect users (`member` or `admin`) | One whole-process OpenShell container per user on a dedicated guest gateway (`0.1.6-guest.1`, `127.0.0.1:17671`), zero host bind mounts, zero GPU, immutable root-owned `/etc/pi/`, persistent `16 GiB` ext4 volume at `/sandbox/data`. | Single public origin `https://bench.example.test/` via Anvil Connect and host `bench-proxy` (`127.0.0.1:18470`). |

## Trust Boundaries

```mermaid
flowchart TD
    subgraph External["Untrusted External Network"]
        Browser["User Browser"]
        PublicNet["Public Internet (80/443)"]
    end

    subgraph Host["Host Trust Boundary (primary-node)"]
        Connect["Anvil Connect Edge\n(acai1 HMAC Secret)"]
        Proxy["bench-proxy (unprivileged)\n(Ed25519 Private Key, Cookie Key)"]
        Provisioner["bench-provisioner (root -> privilege drop)\n(ext4 mounts, secret custody, roster)"]
        Egress["bench-egress-proxy (unprivileged)\n(100.64.0.10:18469, SSRF filter)"]
        Router["Anvil Router & Personal Memory\n(router.example.ts.net:443)"]
        TrackA["Track A: Operator Bench\n(127.0.0.1:8799, admin_only: true)"]
    end

    subgraph Guest["Per-User Guest Boundary (OpenShell)"]
        Container["Guest Bench Container\n(UID/GID 1000, read-only /etc/pi,\nEd25519 Public Key only)"]
        Volume["16 GiB ext4 Volume\n(/sandbox/data, nosuid,nodev)"]
    end

    Browser --> Connect
    Connect --> Proxy
    Proxy --> TrackA
    Proxy -->|"ari1 Ed25519"| Container
    Provisioner -.->|"control.sock / routes.json"| Proxy
    Provisioner -.->|"lifecycle"| Container
    Container --- Volume
    Container -->|"L7 credential injection"| Router
    Container -->|"L4 tls: skip"| Egress
    Egress --> PublicNet
```

## Security Invariants

| Invariant | Enforcement |
| --- | --- |
| No host secrets in guest containers | Anvil Connect's `acai1` HMAC secret, `bench-proxy`'s Ed25519 private key, cookie key, raw router keys, and raw memory keys never enter guest images or volumes. Guests hold only `/etc/pi/roam-proxy.pub` (SPKI public key) and receive inference/memory auth via OpenShell L7 credential injection. |
| Non-root guest execution | Guest workloads execute as UID/GID `1000`. Policy files and required plugins under `/etc/pi/` are root-owned (`0:0`, `0755`/`0644`) and immutable to the guest user. |
| Fail-closed auth and routing | Missing/expired/replayed `acai1` or `ari1` assertions, mismatched `sandbox_id`, uninvited collaborators, and missing/malformed `routes.json` entries fail closed with `HTTP 401`/`403`/`404`. |
| Fail-closed SSRF egress | The host egress proxy requires an explicit non-empty `ALLOWED_PEER_IPS` same-host allowlist, permits only ports `80`/`443`, validates every resolved DNS record as public unicast, and dials the validated IP directly. |
| Privilege drop on host control plane | `bench-provisioner` holds `root` strictly for loop-backed ext4 formatting/mounting and `0600` secret custody, dropping to the unprivileged host runtime user for `openshell`, `systemctl --user`, and router-key CLI commands. |
| Non-destructive revocation | Removing a grant immediately invalidates Connect sessions, terminates live `/chord` WebSockets, stops the forward unit and sandbox, and unregisters the route while keeping the user's `16 GiB` volume and durable `owners.json` ID reservation intact. |
| No silent disruption of active sessions | Background reconciliation never restarts or deletes running guest sandboxes solely because a newer base image or policy exists; rollouts happen explicitly via `--upgrade-existing`. |

## Non-Goals

- Replacing Anvil Connect, Anvil Router, or Hindsight memory engines (those remain owned by `anvil-serving`).
- Sharing host-native operator workspaces or SSH fleet credentials with invited `admin` guests.
- Exposing GPUs, Docker sockets, or host bind mounts to guest sandboxes.
