# 09 — Dedicated Frontend and Control API

To ship Anvil Bench as a complete end-to-end product rather than a collection of CLI commands and portal fragments, the platform introduces a **new, separately built production frontend (`web/`)** backed by an authenticated **Control API (`bench-api`)**.

## Why a Dedicated Build

Today's working lab UX is split across four disconnected surfaces:

- Authelia's standalone login and account pages.
- Anvil Connect's minimal built-in service portal (`/_anvil-connect/home`).
- A hardcoded `HTTP 202` HTML meta-refresh page emitted by `bench-proxy` during first-visit provisioning.
- Hidden URL endpoints (`/_anvil/mine`, `/_anvil/switch/<id>`, `/_anvil/join/<id>/<token>`) and CLI-only new-user creation (`users create`).

The new `web/` application unifies launcher, live provisioning progress, collaboration/invites, personal capabilities, user onboarding, fleet operations, and edge health inside one cohesive, responsive interface.

## Frontend and Control API Architecture

```mermaid
flowchart LR
    Browser["Browser (Desktop / Mobile)"] --> Edge["Cloudflare + Caddy\n+ Anvil Connect (acai1)"]
    Edge -->|"Static assets"| Web["web/dist/\n(Strict CSP, zero external CDNs)"]
    Edge -->|"/api/v1/*"| API["bench-api\n(127.0.0.1:18468\nverifies acai1)"]
    API -->|"ensure / status / upgrade"| Prov["bench-provisioner\n(provision.sock)"]
    API -->|"revoke / live connections"| Proxy["bench-proxy\n(control.sock)"]
    API -->|"create user / grants / sessions"| Conn["Anvil Connect\n(admin.sock)"]
    API -->|"read-only probes"| Health["Edge & Service Health\n(Tunnel, Caddy, Authelia, /data)"]
```

## Build and Security Contract

| Requirement | Design |
| --- | --- |
| Standalone build artifact | Built independently into `web/dist/` as static HTML/CSS/JS bundles served over loopback behind Anvil Connect—zero Node runtime needed in production to serve UI assets. |
| Strict CSP & zero external CDNs | Nonce/hash-locked Content Security Policy, self-hosted fonts and icons, zero third-party analytics or CDN dependencies. |
| Zero client-side secrets | No `acai1` keys, Ed25519 keys, router keys, memory keys, or Cloudflare tokens ever reach the browser. All dynamic `/api/v1/*` responses emit `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. |
| Independent auth verification | `bench-api` verifies `X-Anvil-Connect-Identity` (`acai1`) on every request, enforces CSRF tokens on mutating `POST` routes, and gates `/api/v1/admin/*` strictly to verified Connect operators / `admin` role. |
| Responsive & accessible | Clean desktop (`1280×800`) and mobile (`390×844`) layouts, keyboard navigation, high-contrast surfaces, and WCAG 2.2 ARIA live regions for provisioning progress and alerts. |

## User-Facing Workbench Portal

| View | Capabilities | Backend route(s) |
| --- | --- | --- |
| **Workbench Home & Launcher** | Live bench state (`ready`, `provisioning`, `stopped`, `revoked`, `upgrading`), step-by-step **SSE provisioning progress** (replacing 3s meta-refresh), `16 GiB` storage & inode meter, active runtime/toolchain badges, one-click **Open Bench**, **My Bench**, and **Restart**. | `GET /api/v1/me/bench`<br>`GET /api/v1/me/bench/events`<br>`GET /_anvil/mine` |
| **Collaboration & Switcher Hub** | Unified grid of owned and invited benches, visual invite link creator/copy tool (`/_anvil/join/<id>/<token>`), collaborator roster, and one-click bench switching (`/_anvil/switch/<id>`). | `GET /api/v1/me/benches`<br>`POST /api/v1/me/invites`<br>`GET /_anvil/switch/<id>` |
| **Personal Capabilities** | Personal Hindsight memory enrollment status, scoped router API key management, and SSH/CLI device-login approval shortcut. | `GET /api/v1/me/capabilities`<br>Connect key/memory endpoints |

## Operator Console (Admin-Only)

| View | Capabilities | Backend route(s) |
| --- | --- | --- |
| **Users & Grants** | One-screen **Create User** flow (`username`, `email`, initial grants, password-setup email dispatch—closing the CLI-only gap), role editor (`No access` / `Member` / `Admin`), account disable/delete, and password-setup resend. | `GET /api/v1/admin/users`<br>`POST /api/v1/admin/users`<br>`PATCH /api/v1/admin/users/{principal}` |
| **Sandbox Fleet Operations** | Live table of every guest bench (state, port, CPU/RAM, disk/inodes used, base-image staleness, memory attached), one-click **Stop**, **Start**, **Revoke Live Sessions**, and **Upgrade Image** (`--upgrade-existing`), plus global `max_sandboxes` and `/data` free-space bars. | `GET /api/v1/admin/fleet`<br>`POST /api/v1/admin/sandboxes/{id}/action` |
| **Edge & Auth Health** | Live status for Cloudflare tunnel connectors, Caddy TLS leaf certificate expiry, Connect gateway 24-hour cert restart window, Authelia, `bench-proxy`, `bench-provisioner`, and `bench-egress-proxy`. | `GET /api/v1/admin/health` |

## Control API (`bench-api`) Contracts

### `GET /api/v1/me/bench`

```json
{
  "principal": "human:<64-hex-principal>",
  "username": "alice",
  "role": "member",
  "track": "guest",
  "sandbox_id": "alice",
  "status": "provisioning",
  "provisioning_stage": "creating_volume",
  "open_url": "https://bench.example.test/",
  "storage": {
    "used_bytes": 1488977920,
    "limit_bytes": 17179869184,
    "used_inodes": 42180,
    "limit_inodes": 524288
  },
  "runtime": {
    "adapter": "pi-roam",
    "version": "1.11.0",
    "image_current": true,
    "toolchains": ["node", "python", "rust", "zig", "pixi", "chrome", "uv", "gh"]
  },
  "capabilities": {
    "inference_attached": true,
    "memory_enrolled": true,
    "internet_egress": true
  }
}
```

### `GET /api/v1/me/bench/events` (SSE)

Streams structured progress events during cold provisioning or image upgrades:

```json
{
  "event": "provisioning_progress",
  "sandbox_id": "alice",
  "stage": "starting_sandbox",
  "step": 5,
  "total_steps": 6,
  "message": "Starting isolated container and waiting for Ready phase"
}
```

### `GET /api/v1/admin/fleet`

```json
{
  "capacity": {
    "active_guests": 3,
    "max_sandboxes": 16,
    "data_free_bytes": 96636764160,
    "data_min_free_bytes": 25769803776
  },
  "edge": {
    "tunnel_healthy": true,
    "active_connectors": 1,
    "caddy_leaf_expires_in_seconds": 518400,
    "connect_gateway_cert_expires_in_seconds": 64200,
    "authelia_healthy": true,
    "proxy_healthy": true,
    "provisioner_healthy": true,
    "egress_proxy_healthy": true
  },
  "sandboxes": [
    {
      "sandbox_id": "alice",
      "username": "alice",
      "role": "member",
      "phase": "Ready",
      "port": 18473,
      "disk_used_bytes": 1488977920,
      "disk_limit_bytes": 17179869184,
      "inodes_used": 42180,
      "inodes_limit": 524288,
      "memory_attached": true,
      "image_current": true,
      "active_ws_connections": 1
    }
  ]
}
```

### `POST /api/v1/admin/users`

```json
{
  "username": "bob",
  "email": "bob@example.test",
  "role": "member",
  "grants": ["bench:member"],
  "send_password_setup_email": true
}
```

### `POST /api/v1/admin/sandboxes/{sandbox_id}/action`

```json
{
  "action": "upgrade",
  "confirm": true
}
```

Supported `action` values: `start`, `stop`, `revoke`, `upgrade` (preserving `/sandbox/data`).

## Working Lab References

| Existing baseline | Repository | Source path(s) |
| --- | --- | --- |
| Built-in portal UI baseline | `fakoli/anvil-serving` | `connect/internal/httpedge/portal/home.html`, `connect/internal/httpedge/portal/home.js` |
| Portal & admin HTTP handlers | `fakoli/anvil-serving` | `connect/internal/httpedge/portal.go`, `access_administration.go`, `router_keys.go`, `memory.go` |
| Temporary `202` & switch HTML | Fleet Ops Staging | `modern/services/pi-roam-proxy/proxy.mjs` (`buildProvisioningHtml`, `buildSwitchHtml`) |
