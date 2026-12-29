# 15 — Unified Web UI and Runtime-Agnostic Shell

Anvil Bench consolidates the **permanent Operate-mode product shell** and the **embedded agent runtime viewport** onto a single public origin (`https://bench.example.test`). Every request traverses Caddy → Anvil Connect (`ingress.sock`, minting `acai1`) → Connect's loopback `origin_proxy`, which routes `/api/v1*`, `/assets/anvil-bench-*`, and `/*` to `bench-api` (`127.0.0.1:18468`) and `/_anvil*`, `/_pi-roam*`, `/chord*`, and `/_runtime*` to `bench-proxy` (`127.0.0.1:18470`). This gives customers one cohesive interface with native same-host `__Host-roam-target` cookie scoping while letting operators swap the underlying runtime—**Pi Roam `1.11.0`** today, **Hermes** or another persistent-agent runtime tomorrow—without rebuilding navigation, bench switching, invites, `anvil-state-rs` PRDs, the Agent Message Board, or fleet administration.

The canonical visual language (**Vellum Drafting** daylight + paired **Blueprint Night**) is defined in [`DESIGN.md`](../../DESIGN.md) and [`PRODUCT.md`](../../PRODUCT.md).

## Architecture Overview

```mermaid
flowchart TB
    subgraph Shell["Anvil Bench Operate Shell (https://bench.example.test — web/dist/ via Go embed.FS)"]
        TopBar["56px Prussian Top Bar: Bench Switcher (Cmd+K) · Share · Theme · Identity"]
        Rail["Collapsible Rail (240px / 56px / mobile bottom tabs): 5 Workspaces"]
        Main["Active Workspace (Active Bench · State & Swarm · Benches · Capabilities · Operator)"]
        TopBar --- Main
        Rail --- Main
    end

    subgraph Runtime["Embedded Runtime Viewport (https://bench.example.test/_runtime/)"]
        Adapter["Swappable Runtime Adapter\n(v1: PiRoamRuntime + anvil.bench-shell)\n(v2+: HermesRuntime + hermes-bench-bridge)"]
    end

    subgraph Control["Anvil Bench Control Plane (127.0.0.1:18468 & :18470)"]
        API["anvil-bench api\n(acai1 + CSRF + SSE + embed.FS, frame-src 'self')"]
        Bridge["internal/swarmbridge\n(per-sandbox UDS state.sock + swarm.sock)"]
        Proxy["anvil-bench proxy\n(acai1 -> ari1, /_runtime strip, frame-ancestors 'self')"]
    end

    Main -->|"HTTPS / SSE /api/v1/*"| API
    API --> Bridge
    Main <-->|"Origin-pinned postMessage\n(theme, open-conversation, focus-worktree, ready)"| Adapter
    Proxy --> Adapter
```

## Single-Origin Path Routing & Framing Defense

Consolidating shell and runtime onto `https://bench.example.test` eliminates cross-origin `__Host-roam-target` cookie gaps and DNS/TLS overhead while enforcing three explicit defense boundaries:

- **Ordered `origin_proxy` path routes (behind Caddy → Anvil Connect `ingress.sock`):** `/api/v1*`, `/assets/anvil-bench-*`, and `/*` route to `bench-api` (`127.0.0.1:18468`); `/_anvil*`, `/_pi-roam*`, `/chord*`, and `/_runtime*` route to `bench-proxy` (`127.0.0.1:18470`). Every hop preserves verified `acai1` identity from Anvil Connect (`preserve_identity: false` on `/assets/anvil-bench-*`). `bench-proxy` verifies `acai1` over the unmodified inbound target first, then strips `/_runtime` before forwarding HTTP upstream (keeping `/chord*` and `/_pi-roam*` intact).
- **Isolated operator desktop.** For a dedicated single-owner installation, start the proxy with `--operator-socket /run/anvil-bench/desktop/roam.sock`. Both HTTP and WebSocket requests require the signed administrator to match the configured owner and the admin-only route. The proxy removes cookies and dials only that Unix socket, including after a runtime restart. Keep the runtime behind a separate UID or container, mount only the public verification key and its own sandbox metadata, and keep the socket directory private to the runtime and proxy. Use a separate proxy for guest traffic.
- **Service Worker & cookie containment:** `bench-proxy` unconditionally deletes `Service-Worker-Allowed` and `Set-Cookie` on upstream responses so embedded runtimes cannot register root-scoped Service Workers over `/` or `/api/v1/*`.
- **Framing & CSRF defense (documented same-origin trade-off):** `bench-api` sends `frame-src 'self'; frame-ancestors 'none'; script-src 'self'; style-src 'self'` (zero unused DOM `<meta name="csp-nonce">`); `bench-proxy` sends `frame-ancestors 'self'` on runtime responses and HTML interstitials, while the iframe `sandbox` omits `allow-top-navigation`. Because same-origin iframes with `allow-same-origin` share DOM/storage scope with the shell (required for `localStorage['pi.sign-in']` and origin-pinned `postMessage`), security relies on trusted root-owned runtime plugins (`/etc/pi/plugins/`), `HttpOnly; SameSite=Lax` cookies, CSRF tokens on mutating `/api/v1/*`, CSP script restrictions, and server-side `role === "admin"` enforcement. *(Note: deployments hosting untrusted third-party scripts inside the runtime viewport should run an isolated origin in a future configuration mode.)*

## Runtime UI Adapter Contract (`RuntimeUIAdapter`)

### 1. Discovery (`runtime.ui` on `GET /api/v1/me/bench`)

The outer shell reads runtime display names and feature flags from `GET /api/v1/me/bench` instead of hardcoding `"Pi Roam"`:

```json
{
  "adapter": "pi-roam",
  "display_name": "Pi Roam",
  "version": "1.11.0",
  "embed_url": "https://bench.example.test/_runtime/",
  "capabilities": {
    "embedded_viewport": true,
    "deep_link_conversation": true,
    "native_swarm_board": true,
    "guest_invites": true,
    "theme_sync": true
  }
}
```

### 2. Origin-Pinned `window.postMessage` Bridge

Both sides validate `event.origin` strictly against the configured deployment origin (`window.location.origin`, e.g. `https://bench.example.test`) before processing any message. Unknown message types and mismatched origins are dropped silently.

| Direction | `type` | Payload | Purpose |
| --- | --- | --- | --- |
| Shell → Runtime | `anvil:theme` | `{ "theme": "vellum" \| "night" }` | Synchronizes daylight Vellum Drafting or Blueprint Night palette immediately. |
| Shell → Runtime | `anvil:open-conversation` | `{ "conversationKey": "<key>" }` | Jumps directly to a persistent bot's transcript when clicking **Transcript** on a roster card. |
| Shell → Runtime | `anvil:focus-worktree` | `{ "path": "<rel-path>", "branch": "<ref>" }` | Opens the active git worktree context linked to an `anvil-rs` task. |
| Runtime → Shell | `runtime:ready` | `{ "adapter": "<id>", "version": "<ver>", "capabilities": { ... } }` | Confirms handshake and lets the shell send initial theme state. |
| Runtime → Shell | `runtime:active-context` | `{ "title": "<str>", "conversationKey": "<key>" }` | Updates the compact runtime header without polling. |
| Runtime → Shell | `runtime:connection` | `{ "state": "connected" \| "reconnecting" \| "offline" }` | Drives the top-bar connection status indicator. |

### 3. Zero-Fork Pi Roam `1.11.0` Plugin (`anvil.bench-shell`)

Pi Roam `1.11.0` natively exposes host-embedding extension points designed for outer shells. Anvil Bench ships one small root-owned plugin at `/etc/pi/plugins/anvil-bench-shell/` without modifying upstream Pi Roam bundles:

| Reskin Layer | Pi Roam `1.11.0` Hook | Behavior |
| --- | --- | --- |
| Suppress duplicate Sign-Out | `HostKeepsSignIn` registry | Returns `true` when `window.self !== window.top`, letting Anvil Connect own session sign-out. |
| Strip duplicate chrome | `TitleBarView` component token | Wraps `BuiltIn` in embedded mode with `home: null` and `account: null` while preserving in-runtime view items and connection chip. |
| Token-level reskin | Elanor semantic CSS variables (`--semantic-color-*`) + `pi.chrome.remembered-theme` | Serves a `'self'`-hosted stylesheet (compliant with `style-src 'self'`, zero inline `<style>`) remapping surfaces onto **Vellum Drafting** and **Blueprint Night** tokens from `DESIGN.md`. |
| Deep-link bridge | `useOpenConversation()` + `window.addEventListener("message", ...)` | Validates `event.origin` strictly and emits/handles the six `RuntimeBridgeMessage` envelopes above. |

### 4. Future Hermes Parity (`hermes-bench-bridge`)

Any future persistent-agent runtime (such as Hermes) plugs straight into the unchanged Anvil Bench shell by satisfying four small requirements:

1. Serve its web UI under `frame-ancestors 'self'` accepting `X-Anvil-Roam-Identity`.
2. Hide global navigation and sign-out controls when embedded (`hostOwnsAuth: true` / `?embed=1`).
3. Map its CSS variables onto the Anvil Bench Vellum Drafting / Blueprint Night palette.
4. Implement the six-message `RuntimeBridgeMessage` protocol (`anvil:*` / `runtime:*`) and advertise capabilities via `runtime.ui`.

## Persistent Outer Chrome

- **Top Bar (`56px` sticky Prussian frame `#0e1b2a`):**
  - Brand mark (`Anvil Bench`) and desktop rail collapse toggle (`240px` ↔ `56px`).
  - **Active Bench Switcher (`⌘K`):** Displays active owner, live status dot, and runtime badge (`@alice · Ready · Pi Roam 1.11.0`). Clicking or pressing `⌘/Ctrl+K` opens a keyboard-searchable `<dialog>` to switch benches, swap runtime adapter views, jump to workspaces, or launch `+ Create user`.
  - **Share Bench**, **Vellum / Night theme toggle**, and **Identity Menu** (`Admin`/`Member` role pill, Authelia password/passkeys `↗`, router keys, memory, **Sign out** transitioning to a clean recovery card with **Sign in again**).
- **Amber Guest-Session Banner:** Pins immediately beneath the top bar whenever viewing a collaborator's bench (`Viewing @bob's bench · [Return to my bench]`).
- **Collapsible Navigation Rail:** Houses the five Operate workspaces with live tabular badges (`State & Swarm`, `Operator Console` gated to `admin`), volume/inode summary, and mobile slide-over drawer + `56px` 5-tab bottom bar (`<= 768px`).

## Five Operate-Mode Workspaces

| # | Workspace | Layout & Core Workflows |
| --- | --- | --- |
| **1** | **Active Bench** (`#active`) | **Ready** benches have a compact runtime header, linked PRD, origin-isolated embedded viewport, and toggleable `368px` right **State & Swarm** drawer. **Cold / Upgrading:** Inline 6-step **SSE provisioning card** (`GET /api/v1/me/bench/events`) with elapsed timer, `aria-live="polite"`, retry, and `Back to Benches`. **Cold edge links:** `bench-proxy` content-negotiates `Accept: text/html` to render Vellum-styled cross-site invite confirmations (`Continue to @bob's bench?`) and plain-language `403`/`503` recovery pages—never raw JSON or unstyled white flashes. |
| **2** | **Project chat** (`#swarm`) | The root opens here on a ready bench with native board support. Select a channel from the rail. **Project** opens the PRD selector and expandable task waves. **Members** groups agents by person, with disclosure rows for usage and a settings gear for owned agents. Below 961px use Project, Chat and Members tabs. Enter sends, Shift+Enter inserts a line break, and @ completes a handle. **All agents** inserts `@all`. **My coordinator** selects the caller’s coordinator. The board shows live replies, activity, filters and replay export. See [channel execution](11-anvil-state-and-swarm-integration.md#channel-chat-in-the-guest-daemon). |
| **3** | **Benches & Invites** (`#benches`) | **My Bench** card (`16 GiB` volume & `524k`-inode meters, toolchain chips, `Open bench`, `Restart`, `Share bench`), **Shared with me** collaborator bench grid with 1-click switching, and **Active invite links** table with visual link generation, copy button, and `<dialog>`-confirmed revoke. |
| **4** | **Capabilities** (`#capabilities`) | Horizontal sub-tabs (never stacked): **Router API Keys** (model search + `Select all / Clear`, one-time masked reveal, `<dialog>` revoke, consistent `/v1/models` dirty tracking), **Personal Memory** (idle blur-lock replacing instant `visibilitychange` wipes so unsaved edits survive tab switches), **CLI & SSH** (device login commands + dynamic config-driven release links), and **Account & Security** (Authelia password/passkey links `↗`). |
| **5** | **Operator Console** (`#admin`, `admin` only) | Strictly separated from personal tools (every `/api/v1/admin/*` route enforces `role === "admin"` server-side with `HTTP 403`). Sub-tabs: **Users & Grants** (search, `+ Create user` modal with initial grants & password-setup email dispatch, collapsed row drawers, dirty-checked inline Save, 0-service allowed when disabled, typed-username `<dialog>` Delete), **Router Approvals** (dedicated queue with live nav badge count), **Fleet & Storage** (global `max_sandboxes` & `/data` gauges, confirmed `Start / Stop / Revoke / Upgrade`), and **Edge & Health** (Cloudflare Tunnel, Caddy TLS leaf, Connect 24h cert restart window, Authelia, `bench-proxy`, `bench-provisioner`, `bench-egress-proxy`, latest verified backup drill). |

## Visual System, Accessibility & Security Requirements

- **Stack:** React 19 + Vite + TypeScript compiled into deterministic `web/dist/` and embedded in the single Go binary via `embed.FS` (zero Node runtime required in production).
- **Strict CSP & Zero External Assets:** Self-hosted system fonts/SVG icons only, zero external CDNs, nonce/hash CSP, `Cache-Control: no-store` on `/api/v1/*`, CSRF header on all mutating calls.
- **Accessibility (WCAG 2.2 AA):** `>= 4.5:1` contrast across all default/hover/active states, `12px` minimum font size, `tabular-nums` on telemetry, `44px` minimum interactive height on primary controls (and all compact controls on mobile), `3px solid #f5ad35` focus rings, scoped `aria-label`s naming `@bot` / `@user` on repeated row buttons, semantic landmarks, `aria-live="polite"` regions, and `prefers-reduced-motion: reduce`.
- **Responsive Viewports:** Verified `0px` horizontal overflow (`scrollWidth <= clientWidth`) across all five workspaces at desktop (`1280×800`) and mobile (`390×844`).

Fleet lists guest runtimes only. The operator desktop has no guest lifecycle
controls. When the edge provider is absent, the API sets
`edge.telemetry_unavailable`. Only the provisioner status is measured in this
case. System health indicates partial coverage if expected probes are missing.
The storage gauge compares free space on the guest volume filesystem against
twice its safety floor.

The Account tab opens the configured HTTPS identity origin for account
management. An operator without a volume receipt or measured filesystem
limits has no reported storage quota. Guest defaults apply only to guests.

### Channel access on an operator bench

The signed operator owner can invite an active Bench member by username
from the channel. A named grant is separate from a bench invite. It allows
the scoped chat and member routes only. It never selects another desktop,
creates a collaborator, or unlocks the State service. The bridge rechecks
the channel on each request and every three seconds for a live stream.
**Benches & Invites** lists channel grants separately from whole-bench links.
Owners open **Invite** from chat or edit a grant from **Members**. Only platform
admins can look up eligible usernames. Other owners enter an exact username.
Pick **Read only**, **Read and post** or **Read, post and bring agents**. All
three include history. The last allows a member to bring an agent with their
settings and the receiving channel's history. Removing that permission archives
the member’s agents on the next roster reconciliation. Return to the previous
channel with the back arrow. Each channel keeps its own unsent draft.

The API accepts `channel_access` values `read`, `post` and `agents` (legacy
default). Choose either `ttl_seconds` from 60 to 2592000 or `channel_expiry`
with a future RFC 3339 time or `never`. Whole-bench links retain their seven-day
limit. Reissuing a named grant updates it in place. The API and bridge check
posting and member writes separately.

The agent form exposes participation, reply length, cooldown and optional
follow-up questions for persistent channel bots. Members shows the effective
level in each expanded card. The channel owner can change **Guest participation
limit** here, independently of the invitation and guest settings. It defaults
to Direct only. The server stores this channel setting on the shared
coordinator via `update_budget`. Lowering it leaves guest preferences intact.
Direct mentions, broadcasts and delegated reports retain their usual routing.
A conversation that needs model judgment still uses tokens.

### Managed member invitations

With `api --member-enrollment-socket`, Users & access offers **Invite member**.
Only the protected administrator can submit a member, a single `bench` grant
and a required setup email. The host helper accepts one newline-delimited
JSON object with `username` and `email` over a restricted Unix socket. It
creates a new Connect account, verifies the member grant, binds the returned
principal through the admin socket and queues provisioning. It returns the
verified `principal`, or `conflict: true` for duplicates. The API checks the
bound record before confirming. A timeout requires checking Connect and
Bench before retrying. Setup requests do not guarantee delivery. Disabling
access is local to Bench. Role changes and account deletion stay in Connect.

For an isolated unit deployment, set `--guest-units` on the API and provisioner,
and supply both `--operator-socket` and `--guest-socket-root` to the proxy.
The host installs a fixed `anvil-bench-guest@.service` with an offline runtime,
a separate chat database, scoped relay and the reserved member's mounted
volume. It reads the immutable identity from `provisioner/guests/ID.json` under
the data root. Its start must wait for both the board and desktop sockets.
Only the signed owner reaches `ID/io/roam.sock` below the guest socket root.
No desktop sharing, per-user provider injection or automatic upgrades are
available in this mode. The default OpenShell lifecycle is unchanged.

Hosts advertising `host_managed_guests` manage their own image versions. The
fleet UI omits individual image upgrades. With `state_unavailable`, channel
projects remain usable without a separate Bench state panel.
