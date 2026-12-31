# 09 — Dedicated Frontend and Control API

To ship Anvil Bench as a complete end-to-end product rather than a collection of CLI commands and portal fragments, the platform introduces a **new, separately built production frontend (`web/`)** backed by an authenticated **Control API (`bench-api`)**.

## Why a Dedicated Build

Today's working lab UX is split across four disconnected surfaces:

- Authelia's standalone login and account pages.
- Anvil Connect's minimal built-in service portal (`/_anvil-connect/home`).
- A hardcoded `HTTP 202` HTML meta-refresh page emitted by `bench-proxy` during first-visit provisioning.
- Hidden URL endpoints (`/_anvil/mine`, `/_anvil/switch/<id>`, `/#benches/_anvil/join/<id>/<code>`) and CLI-only new-user creation (`users create`).

The new `web/` application (**React 19 + Vite + TypeScript**, compiled to `web/dist/` and embedded via Go `embed.FS`, styled with **Vellum Drafting** daylight + **Blueprint Night** from [`DESIGN.md`](../../DESIGN.md)) unifies Active Bench, live SSE provisioning, State & Swarm coordination, Benches & Invites, personal Capabilities, and the admin-only Operator Console inside one persistent single-origin shell—framing the swappable agent runtime at `https://bench.example.test/_runtime/`.

See [15 — Unified Web UI and Runtime-Agnostic Shell](15-web-ui-and-runtime-shell-design.md) for the full 5-workspace information architecture, zero-fork Pi Roam `1.11.0` reskin plugin (`anvil.bench-shell`), Hermes swap contract, and `postMessage` bridge.

## Frontend and Control API Architecture

```mermaid
flowchart LR
    Browser["Browser (Desktop / Mobile)"] --> Edge["Cloudflare + Caddy\n+ Anvil Connect (acai1)"]
    Edge -->|"Static assets"| Web["web/dist/\n(Strict CSP, zero external CDNs)"]
    Edge -->|"/api/v1/*"| API["bench-api\n(127.0.0.1:18468\nverifies acai1)"]
    API -->|"ensure / status / upgrade / admin"| Prov["bench-provisioner\n(api-bridge/admin.sock)"]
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

Use the top bar to switch benches. The sidebar lists channels above Project chat, Desktop, Benches & Invites and My tools. On phones, open the navigation menu to see channels and administration. Projects and Members stay in the channel.

The full API can persist private account drafts and reading positions across devices. Set `api --chat-state-dir /var/lib/anvil-bench/api/chat` on a single API instance. Use an API-owned 0700 directory outside runtime mounts. Treat these files as sensitive plaintext in backups and remove them when retiring an account or resetting the site. Without this option drafts use tab storage and clear on sign-out.

The API adds a `chat_resume` hint to `GET /me/benches` when enabled. It contains the authorized parent bench, target bench, channel and optional channel invitation ID. Empty identifiers mean there is no authorized saved location. The client rechecks the live board list before opening the channel. `POST /me/chat-state` requires CSRF protection, a matching principal, the same location fields and one of three actions.

* `open` records the selection and returns this caller’s draft, position and their independent versions. A shared grant authorizes only its exact incoming invitation, bench and channel. Only a full grant can select a runtime.
* `draft` compares `version` against `draftVersion` before saving exact text (up to 32 KiB), category and optional request ID. A failed send retains that ID until the next edit. Confirming the matching request or discarding a draft saves an empty version, so stale clients cannot restore it. A conflict returns 409 and preserves the local edit for copying. Only explicit submission posts a message.
* `position` compares `version` against `positionVersion`. Save the top message sequence and a fraction of its height to account for changed screen sizes. Sequence zero follows new messages. After a conflict, choose **Save my place here** to use this device’s latest position. Until then, the newer server position stays intact.

The default request limit for chat state is 200 KiB to accommodate escaped text. An explicit API body limit also applies to encoded drafts and can reduce the effective text limit. The per-account file is limited to 4 MiB. Wait for **Draft saved** before switching devices. Page hide triggers a best-effort flush. If sync fails, keep the tab open and retry. A temporary sync outage still allows explicit posts. A lost grant closes the composer. Shorten oversized drafts to sync them. Signing out clears in-memory and tab state while the private server copy remains available after authentication. Test with `BENCH_TEST_CHROME=/usr/bin/google-chrome go test ./internal/api -run TestBrowserChatResume -count=1` after building the web bundle. The test uses fresh browser processes, synthetic identities and a disposable API directory.

The **Aa** control opens the composer toolbar. The composer stores Markdown as text and uses the same renderer for preview, channel messages, threads and profile history. The web client builds React elements from Markdown tokens. Raw HTML is text, remote images do not load and only HTTP and HTTPS links are active. The browser and offline swarm daemon share a generated Markdown lexer. Rebuild it with `npm --prefix web run build:lexer` when changing the parser or its version. CI checks for drift. Only prose and explicit link labels can address agents. Code, link destinations and automatic URL labels stay literal.

Coordinator replies initially show at most eight source lines or 420 characters. Expanding the text is local to each reply. Questions, threads and the PRD action remain outside the fold.

The composer shares keyboard and touch suggestions between mentions and slash commands. `/clear` hides messages through the last received sequence for the current channel view. New replies can bring their thread back into view. `/restore`, channel changes and reloads reset the cutoff. The full timeline remains available to profiles and PRD previews. `/projects` and `/members` navigate locally. Only an eligible owner sees `/prd` in suggestions.

Within the same bench and session, changing pages keeps the chat mounted and connected. Return to a channel to resume its unsent text, reading position, thread, panel and unfinished answers. Threads, panels and unfinished answers live in the tab and clear on reload, sign-out, detected access loss or a change of bench or identity. For a server that provides only session and chat routes, build with `npm --prefix web run build -- --mode chat-only`. This hides unsupported controls. The server must authenticate each request and enforce its own route permissions. Use the default build for the full control plane.

| View | Capabilities | Backend route(s) |
| --- | --- | --- |
| **Desktop** (`#active`) | compact runtime header, embedded `/_runtime/` viewport (`frame-ancestors 'self'`, `Service-Worker-Allowed` stripped), toggleable right State & Swarm drawer, inline **6-step SSE provisioning** when cold/upgrading, and Vellum-styled `bench-proxy` HTML interstitials for cross-site invites and `403`/`502`/`503` errors. | `GET /api/v1/me/session`<br>`GET /api/v1/me/bench`<br>`GET /api/v1/me/bench/events`<br>`GET /_anvil/mine` |
| **Project chat** (`#swarm`) | Default on ready benches with native boards. Projects and Members open on demand. Agent profiles show channel messages, saved sessions and recorded file changes, including archived work. With `channelProjects`, the owner can keep multiple plans, configure scoring per plan and review waves. The default splits tasks above 5 Fibonacci points. Each split shows the original points and replacement IDs. Every revised draft needs a new owner approval before Start. The owner selects exact source paths, offline tests and the local merge policy. Review decisions identify the revision, task, commit and target. Members and Projects group the bench catalog by plugin, skill and MCP server. Owners can toggle an entire server or select individual methods. Search leaves selections outside the filter intact. Agent profiles and task details show stacked per-tool context reservations. | `GET /api/v1/me/state/*`, `GET/POST /api/v1/me/swarms`, `GET /api/v1/me/swarms/{id}/board/events`, `POST /api/v1/me/swarms/{id}/board/posts`, `POST /api/v1/me/swarms/{id}/members`, `GET/POST /api/v1/me/swarms/{id}/project`, `GET /api/v1/me/swarms/{id}/replay` |
| **Benches & Invites** (`#benches`) | Owned and invited bench cards, `16 GiB` storage & `524k`-inode meters, toolchain chips, visual invite link creator/copy/revoke (`/#benches/_anvil/join/<id>/<code>`), and 1-click bench switching (`⌘K` switcher or card button). | `GET /api/v1/me/benches`<br>`POST /api/v1/me/invites`<br>`DELETE /api/v1/me/invites/{id}` |
| **My tools** (`#capabilities`) | Tabbed personal utilities: **Router API Keys** (model search, `Select all / Clear`, one-time reveal, create/update/revoke), **Personal Memory** (idle blur-lock preserving unsaved edits across tab switches, load/save drafts), **CLI & SSH** (device login + dynamic release links), and **Account & Security**. | `GET /api/v1/me/capabilities`<br>`POST /api/v1/me/capabilities/router-keys`<br>`PATCH/DELETE /api/v1/me/capabilities/router-keys/{key_id}`<br>`GET/PUT /api/v1/me/capabilities/memory`<br>`POST /api/v1/me/signout` |

### First visit and bench membership

A member’s first visit provisions their personal bench. While provisioning, the shell checks progress every 1.5 seconds and opens chat on a ready native board. Switching to another bench opens that bench’s chat. Each tab remembers its last channel for each bench and checks that selection against current access.

**Share bench** opens **Benches & Invites**. The creator copies the link once. The app reads the invitation from the URL fragment, clears the fragment and waits for **Join bench** before posting `join_path` to `POST /me/benches/join`. Redeeming a link adds a collaborator. Expiry, the use limit and link revocation prevent future joins. The owner can separately remove an existing collaborator with `DELETE /me/benches/collaborators/{principal}`. The owner’s inventory includes their collaborators by principal and username.

The visible shell refreshes membership on focus and every 15 seconds. When access ends, it returns to an authorized bench or channel. Requests are authorized individually, independent of this refresh.

### Channel invitations

On refresh, the shell waits for the signed-in account’s current grants. Account recovery seeds the tab’s navigation hints when enabled. Each browser tab remembers the last full bench and the last direct channel per bench for that account. Only a current full grant can restore a runtime. To restore a shared shortcut, the invitation ID, target bench and channel must match a current incoming grant. Chat requests that single channel before showing its draft. A missing, expired or denied shortcut falls back to the previous accessible channel. Sign-out and session invalidation clear these tab selections.

On an owned channel, choose **Invite** and enter a registered username, access level and duration. The request to `POST /me/invites` includes `channel_id`, `recipient`, optional `channel_access` and either `ttl_seconds` (60–2592000) or `channel_expiry` (a future timestamp or `never`). The provisioner resolves one enabled account, records a grant immediately and returns no link. Reissuing updates the previous grant for that recipient and channel. The owner can revoke it with `DELETE /me/invites/{invite_id}`. The separate bench link flow still grants bench membership.

The sidebar and collapsed channel selector read `channel_invites` from `GET /me/benches`. Choosing a shared channel keeps the visitor's own bench selected for other tools. Chat requests the exact channel using an explicit `bench_id`. The grant includes channel history, events, posts, members, project results and files. Guests with posting rights can send messages. Guests with agent rights can join with a personal coordinator and copy eligible agents from home. The grant excludes runtime access, bench state, channel enumeration, replay export and project mutations. Expiry or revocation denies subsequent requests. The bridge rechecks an open event stream every three seconds and closes it on denied or unavailable access. Existing bench memberships are independent.

## Operator Console (Admin-Only)

The verified session role controls visibility. Bench ownership grants no platform privileges. Expand Administration to open Users & access, Approvals, Benches & resources or System health. The pending count opens Approvals directly. Select Administration to reopen the last page. Every admin request still requires server authorization.

| View | Capabilities | Backend route(s) |
| --- | --- | --- |
| **Users & access** | Searchable table with collapsed row drawers, one-screen **`+ Create user`** modal (`username`, `email`, initial grants, password-setup email dispatch—closing the CLI-only gap), role/grant/disable editor (0 services allowed when disabled), dirty-checked inline Save, and typed-username `<dialog>` Delete. | `GET /api/v1/admin/users`<br>`POST /api/v1/admin/users`<br>`PATCH /api/v1/admin/users/{principal}`<br>`DELETE /api/v1/admin/users/{principal}` |
| **Approvals** | Dedicated operator approval queue (separated from personal Router API Keys) with live nav badge count and `Approve` / `Decline` actions. | `GET /api/v1/admin/approvals`<br>`POST /api/v1/admin/approvals/{id}` |
| **Benches & resources** | Live table of every guest bench (phase, runtime adapter, port, disk/inodes, image staleness, memory attached, WS count), confirmed **Start / Stop / Revoke / Upgrade** (`--upgrade-existing`), and global `max_sandboxes` + `/data` free-space bars. | `GET /api/v1/admin/fleet`<br>`POST /api/v1/admin/sandboxes/{id}/action` |
| **System health** | Live status for Cloudflare Tunnel connectors, Caddy TLS leaf expiry, Connect gateway certificate with a four-hour restart warning, Authelia, `bench-proxy`, `bench-provisioner`, `bench-egress`, `bench-api`, and latest verified backup drill. | `GET /api/v1/admin/health` |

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
    "toolchains": ["node", "python", "rust", "zig", "pixi", "chrome", "uv", "gh"],
    "ui": {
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

### Channel directory picker

The owner opens **Browse** in New channel or Projects. GET `/me/swarms?directory=/` lists the virtual workspace. POST `/me/swarms` with `{"action":"mkdir","directory":"/","name":"Club projects"}` creates and enters a parent. Creating a channel with `{"id":"launch","parentDirectory":"/Club projects"}` places its files in `workspaces/Club projects/launch` under the project root. The same parent selection works through the project directory action until the first folder, draft or upload. Creating a parent is immediate even if the channel form is canceled.

The picker never accepts an arbitrary host or browser path. It excludes links and marked channel roots. Each component starts with an ASCII letter or digit, uses up to 64 letters, digits, spaces, dots, underscores or hyphens, and has no trailing spaces. The full parent path is limited to 1,024 characters. Leave the parent unset to retain the per-channel default.

### Repository planning

For the active GitHub folder, **Plan from repo** fills the composer. The owner can edit the request before sending. **New project** offers the coordinator and the owner's available PRD Lead. The board uses the usual message and thread endpoints. The daemon appends `:repo` to review reply IDs and adds the commit and line references to the post body. The PRD action uses the original answer sequence. In Projects, expandable **Reviewed files** shows the saved commit and line ranges even after a folder switch. For a stale answer, show the error and ask for a fresh review.

### Project folders

Use the owner-only project POST even after the channel root is fixed. `add-folder` takes a single component in `name`. `clone-github` takes `repository`, optional `name` and an explicit `private: true` to use the host helper when `privateGithub` is enabled. Public is the default. Both select the folder on success. `select-folder` takes the exact registered name or an empty string for the default. Drafting and importing serialize folder changes.

The panel polls the project GET while `cloning` contains the destination name. A failed clone sets `folderError` and leaves the selection unchanged. The response lists `folders` with names and optional GitHub slugs, `activeFolder` for new drafts and `workspaceFolder` per PRD. A missing selection means the default. Members can see these names and project results.

### Host measurements and isolated restore evidence

The API always checks proxy and provisioner directly. Set `api --health-dir /var/lib/anvil-bench/health` to include six external observations on both admin pages. Omit the flag to retain partial coverage. The API needs read access only. Use a trusted parent directory, a separate collector writable only under `live/`, and a separate operator-controlled drill writer. Publish complete files by atomic rename. Never give the API access to egress sockets, service accounts, CA keys or backup repositories.

* Every 30 seconds replace `live/probes.json` with a UTC RFC 3339 `checked_at` and a `probes` object keyed by the six names below. Each observation contains integer `latency_ms` and `value`. Use -1 for a failed measurement. Reports more than 90 seconds old, future timestamps, missing measurements and invalid inputs fail closed. System health reports failures individually. Fleet hides edge metrics when connector count or either expiry is unknown.
* `cloudflare_tunnel` counts ready connectors, not upstream connections. `caddy_leaf_cert` and `connect_gateway_cert` carry Unix expiry seconds from verified live TLS peers. Check the origin serving sign-in and the Connect gateway tunnel, respectively. The API recomputes the seven-day leaf warning and four-hour gateway restart window on every request.
* `authelia`, `bench-egress` and `bench-api` use 1 for ready and 0 for failed readiness. Probe the authentication health endpoint, private egress listener and signed API boundary without user credentials.
* Remove `drill.json` before starting an isolated drill. Write it only after a disposable mounted-tree restic snapshot restores to a separate destination, passes checksum verification and supports application readback and writes. Set `scope` to `isolated-restic-volume-v1`, `snapshot_id` to the restic ID (8 or 64 lowercase hexadecimal characters) and `snapshot_at` and `verified_at` to ordered UTC RFC 3339 timestamps. After seven days the drill becomes degraded. This exercises sample data only. Live backup scheduling, retention and full-host recovery require separate evidence.

Each input is a regular JSON file up to 8 KiB. Only fixed labels, measurement values, timestamps and the validated snapshot ID cross into the admin responses.
