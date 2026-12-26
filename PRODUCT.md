# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

React 19 + Vite + TypeScript, compiled into deterministic static assets (`web/dist/`) and embedded into the single `anvil-bench` Go binary via `embed.FS` (zero Node runtime required in production; aligns with `anvil-state-rs/apps/web`).

## Users

- **Primary — Invited Developer (`member`):** An engineer or researcher working multi-hour sessions on a laptop or workstation who signs in once via Anvil Connect, boots and uses a persistent `16 GiB` stateful engineering bench, collaborates by switching into teammates' benches or sharing invite links, manages `anvil-state-rs` PRDs and task waves, and coordinates persistent bot swarms over a live Agent Message Board.
- **Secondary — Solo / Small-Team Fleet Operator (`admin`):** The self-hoster operating Anvil Bench on private Linux hardware who creates and manages customer accounts, assigns service/bench grants, approves scoped inference router API keys, monitors `16 GiB` sandbox storage and fleet health, triggers lifecycle actions (Start, Stop, Revoke, Upgrade), and tracks Cloudflare/Caddy/Authelia/Connect certificate and backup health without SSH detours.

## Product Purpose

Anvil Bench delivers a complete, self-hosted, multi-user AI engineering bench behind one authenticated edge—replacing fragmented portals, raw URL memorization (`/_anvil/*`), blind meta-refresh provisioning pages, raw JSON proxy errors, and runtime-trapped dashboards with one cohesive Operate-mode product shell. Success means a new customer moves from Operator Console user creation to an active stateful bench with live `anvil-state-rs` PRDs and persistent bot coordination in under 60 seconds with zero SSH or raw URL detours, and operators can swap the underlying agent runtime (Pi Roam today, Hermes or another persistent-agent runtime tomorrow) without rebuilding the product UI.

## Positioning

A single permanent Operate shell (`https://bench.example.test`) owns identity context, bench switching, visual invites, live SSE provisioning, `anvil-state-rs` PRD/task waves, the persistent-bot Agent Message Board, personal capabilities, and fleet operations, while mounting the active agent runtime under the consolidated single-origin path (`https://bench.example.test/_runtime/`) over a thin Runtime UI Adapter Contract (`postMessage` + theme sync + chrome-stripped plugin). No runtime fork is required and swapping Pi Roam for Hermes preserves the entire product interface intact.

## Operating Context

- Self-hosted single-origin HTTPS deployment behind Cloudflare Tunnel (or direct ACME), Caddy, Authelia, and Anvil Connect (`acai1` HMAC identity verification + Ed25519 `ari1` per-sandbox assertions).
- Default post-login landing opens the user's Active Bench immediately when `ready`, or transitions cleanly through Live SSE Provisioning / Benches Home when cold, stopped, or upgrading.
- Five core Operate-mode workspaces: (1) Active Bench (embedded runtime viewport + toggleable State/Swarm drawer + live SSE provisioning), (2) State & Swarm Control Room (`anvil-rs` PRDs/waves + live Agent Message Board + Persistent Bot Roster), (3) Benches & Invites (owned + invited benches, `16 GiB` storage/inode meters, visual invite links), (4) Capabilities (Router API Keys, Personal Hindsight Memory review, CLI/SSH access, Account security), and (5) Admin-only Operator Console (Create User, Users & Grants, Router Approvals, Fleet & Storage, Edge & Cert Health).
- Long multi-hour daily engineering sessions across desktop (`1280×800`+) and mobile (`390×844`) viewports.

## Capabilities and Constraints

- **Single-origin framing & Service-Worker defense:** Both Operate shell and embedded runtime run on `https://bench.example.test`. Every external request traverses Caddy → Anvil Connect (`ingress.sock`, minting `acai1`) → Connect's loopback `origin_proxy`, which routes `/_anvil*`, `/_pi-roam*`, `/chord*`, and `/_runtime*` to `bench-proxy` (`frame-ancestors 'self'`, stripping `Service-Worker-Allowed` and `Set-Cookie` on upstream responses) and `/api/v1*`, `/assets/anvil-bench-*`, and `/*` to `bench-api` (`frame-src 'self'; frame-ancestors 'none'`). Because same-origin iframes share `document`/storage scope when `allow-same-origin` is enabled, `HttpOnly; SameSite=Lax` cookies, CSRF tokens on mutating `/api/v1/*`, omitted `allow-top-navigation`, trusted root-owned runtime plugins, and server-side role checks enforce the remaining authorization boundary. Same-origin `__Host-roam-target` (`hrt1`) is natively readable by both services alongside explicit `?bench_id=` scoping.
- **Zero external CDNs & strict CSP:** All fonts, icons, and assets self-hosted in `web/dist/`; no inline un-nonced scripts or third-party analytics; `Cache-Control: no-store` on `/api/v1/*`.
- **Zero browser secrets:** No `acai1` keys, Ed25519 keys, router/memory keys, or tunnel credentials ever reach client code.
- **Server-enforced authorization:** Every `/api/v1/admin/*` route enforces `role === "admin"` server-side (`HTTP 403` otherwise); CSRF enforced on all mutating routes.
- **Runtime UI Adapter Contract:** Pi Roam `1.11.0` integrates via a thin root-owned plugin (`anvil.bench-shell`) using official `HostKeepsSignIn`, `TitleBarView`, Elanor CSS custom-property overrides, and origin-pinned `postMessage` (`anvil:theme`, `anvil:open-conversation`, `anvil:focus-worktree`, `runtime:ready`, `runtime:active-context`, `runtime:connection`); future Hermes runtime implements the same contract.
- **Undecided / open:** Visual world selection (currently in progress via Impeccable world workshop) and exact light/dark pairing once the visual world is locked.

## Brand Commitments

- Product name: **Anvil Bench** (member of the Anvil family alongside Anvil Connect, Anvil Serving, Anvil State RS, and Anvil Review).
- Voice: Direct, calm, engineering-grade, plain-language diagnostics (zero raw snake_case errors, zero marketing hype, zero gamification).
- No pre-pinned visual world—the user explicitly requested exploring a brand-new visual world rather than defaulting to Anvil Connect's incumbent dark cyan/amber palette.

## Evidence on Hand

- Architecture & contracts in `docs/design/01`–`14` and `contracts/{bench-manifest.schema.json,sso-contract.v1.json,control-api.v1.json,swarm-board.v1.json}`.
- Five parsed draft PRDs in `prds/` (`bench-foundation`, `bench-edge-and-egress`, `bench-runtime-and-storage`, `bench-state-and-swarm`, `bench-web-mvp`).
- Verified Pi Roam `1.11.0` chrome/plugin extension contracts (`HostKeepsSignIn`, `TitleBarView`, Elanor semantic CSS tokens).
- No customer testimonials, pricing tiers, or live production telemetry benchmarks exist yet—do not fabricate any; label demonstration data in prototypes as synthetic.

## Product Principles

1. **Shell owns the workflow; runtimes own the session.** Never trap navigation, bench switching, PRDs, or swarm coordination inside a single runtime's chrome.
2. **Zero dead ends, zero raw plumbing.** Every error, provisioning phase, cross-site invite link, and sign-out state must present plain language and a clear next action.
3. **Earned familiarity and calm density.** Operate-mode screens prioritize clarity, keyboard speed (`Cmd+K`, `Cmd+Enter`), and multi-hour legibility over decorative spectacle.
4. **Explicit custody and safe irreversibility.** Always make clear whose bench is active, protect unsaved edits across tab switches, and gate destructive actions (Delete User, Archive Bot, Revoke Session) behind clear confirmation and undo/restore where possible.

## Accessibility & Inclusion

- Target WCAG 2.2 AA across desktop (`1280×800`) and mobile (`390×844`) viewports with `0px` horizontal overflow.
- Uniform `44px` minimum interactive targets, unmistakable keyboard focus rings, scoped `aria-label`s on repeated row actions, semantic landmark headings, `aria-live="polite"` regions for SSE provisioning and Swarm Board updates, and full `prefers-reduced-motion` support.
