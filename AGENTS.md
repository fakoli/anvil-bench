# AGENTS.md — Anvil Bench

`anvil-bench` is a standalone, public-source product repository in the Anvil family for a complete, end-to-end self-hosted multi-tenant AI developer workbench platform—spanning edge ingress (**Cloudflare Tunnels** optional / direct ACME, **Caddy**), identity & authority (**Authelia**, **Anvil Connect**), a single compiled Go control-plane binary deployed as **four OS-isolated UIDs/services** (`bench-proxy`, `bench-egress`, `bench-api` embedding `web/dist/`, `bench-provisioner`), stateful OpenShell runtimes, and direct **`anvil-state-rs`** + **`pi-anvil-swarm`** persistent bot & **Agent Message Board** capabilities.

## Working Conventions

Before building or changing UI, read DESIGN.md. It is the shared source for
Bench layout, chat, collaboration, agent settings and review interactions.
Keep UI rules there with their reasons and cover observable behavior in
`web/src` tests. Run `npm --prefix web test` for UI changes. For chat recovery,
also run `BENCH_TEST_CHROME=google-chrome go test ./internal/api -run TestBrowserChatResume -count=1`
with Chrome installed and the current web bundle built. Use disposable data.

- **Public-safe hygiene (strict):** Treat every tracked file as public from commit 1. Never commit real operator names, emails, private org names, real hostnames, tailnet names, non-synthetic IPs, personal home paths, principal hashes, or literal credentials. Use synthetic placeholders everywhere:
  - Public origins: `https://bench.example.test`, `https://auth.example.test`, `https://portal.example.test`
  - Router / tailnet host: `router.example.ts.net`, `100.64.0.10`
  - Fleet node names: `primary-node`, `companion-node`
  - Example accounts: `operator`, `alice`, `bob`, `human:<64-hex-principal>`
  - Loopback URLs: always `127.0.0.1`, never `localhost` URLs
- **Single Go binary, four isolated UIDs:** Compile `cmd/anvil-bench` once and deploy `proxy`, `egress`, `api`, and `provisioner` as **four separate systemd units under four distinct OS users** (`bench-proxy` with `IPAddressDeny=any`, dedicated `bench-egress` with `InaccessiblePaths`, unprivileged `bench-api` with per-resource HMAC key only, minimal `root` `bench-provisioner` dropping to UID `1000`). Never collapse them into one root daemon.
- **External engine boundaries:** Consume upstream model serving & Hindsight memory engines from [`anvil-serving`](https://github.com/fakoli/anvil-serving) and the `anvil-rs` Rust binary from [`anvil-state-rs`](https://github.com/fakoli/anvil-state-rs) over versioned contracts (with [`anvil-review`](https://github.com/fakoli/anvil-review) gating PRs).
- **Pluggable runtime & sandbox seams:** Keep core Go control plane independent of `PiRoamRuntime` (`/chord`, `pi.sign-in`) inside `adapters/pi-roam/` and abstract OpenShell v1 behind `internal/sandbox.SandboxBackend`.
- **Security invariants:** Never place Anvil Connect's `acai1` HMAC secret, shared multi-resource `gateway.env`, raw router keys, raw memory keys, Cloudflare tokens, or Ed25519 private keys inside guest containers or browser bundles. Fail closed on authentication, replay saturation (`ErrReplayCacheFull` → `503`), SSRF checks, and revocation cutoffs. Always use crash-consistent backups (`fsfreeze` + XFS reflink or mounted-tree `restic`/`borg`—never raw-copy live mounted `.ext4` files).
- **Anvil State RS PRD discipline:** Manage project PRDs strictly through `anvil-rs` (`prds/*.md`, `anvil-rs prd parse`/`show`/`list`). Never run `anvil-rs prd approve` without explicit human owner authorization. Keep every task at `<= 8` files across `<= 2` scopes.
- **Docs & contracts stay in sync:** Update `docs/design/` and `contracts/` together whenever a schema, wire format, port allocation, security boundary, UI surface, or adapter interface changes.

## Repository Layout

| Path | Responsibility |
| --- | --- |
| `README.md` | Landing page, E2E diagram, PRD status table, and index. |
| `contracts/` | Machine-readable JSON Schemas (`bench-manifest`, `sso-contract`, `control-api`, `swarm-board`). |
| `prds/` | Anvil State RS PRDs for the platform, channel projects and production readiness. Task dependencies are local to one PRD. Use PRD dependencies for build order and the roadmap’s per-authority reports for live prerequisites. |
| `docs/design/01`–`10` | Trust model, SSO/routing, provisioning, runtime/storage/toolchains, egress, adapter boundary, inventory, edge/auth stack, frontend/API, and gap register. |
| `docs/design/11-anvil-state-and-swarm-integration.md` | Direct `anvil-state-rs` + `pi-anvil-swarm` persistent bots & Agent Message Board architecture. |
| `docs/design/12-contracts-and-data-model.md` | Canonical ER diagram, SQLite WAL schema, `owners.json`, and swarm/wire models. |
| `docs/design/13-project-structure-and-architecture.md` | Single-Go-binary 4-UID matrix, directory tree, and post-audit decisions. |
| `docs/design/14-v1-mvp-roadmap.md` | Phase 0–5 roadmap, First-Customer MVP release gate, and v1.1/v2 backlog. |
