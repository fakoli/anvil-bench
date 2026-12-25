# AGENTS.md — Anvil Bench

`anvil-bench` is a standalone, public-source product repository in the Anvil family for a complete, end-to-end self-hosted multi-tenant AI developer workbench platform—spanning edge ingress (**Cloudflare Tunnels**, **Caddy**), identity & authority (**Authelia**, **Anvil Connect**), a dedicated production frontend & control API (**`web/`**, **`bench-api`**), host control-plane daemons, and stateful OpenShell runtimes.

## Working Conventions

- **Public-safe hygiene (strict):** Treat every tracked file as public from commit 1. Never commit real operator names, emails, private org names, real hostnames, tailnet names, non-synthetic IPs, personal home paths, principal hashes, or literal credentials. Use synthetic placeholders everywhere:
  - Public origins: `https://bench.example.test`, `https://auth.example.test`, `https://portal.example.test`
  - Router / tailnet host: `router.example.ts.net`, `100.64.0.10`
  - Fleet node names: `primary-node`, `companion-node`
  - Example accounts: `operator`, `alice`, `bob`, `human:<64-hex-principal>`
  - Loopback URLs: always `127.0.0.1`, never `localhost` URLs
- **Cohesive end-to-end product scope:** Anvil Bench owns and packages the complete E2E workbench stack (edge, identity, frontend, control plane, runtimes). Upstream model serving and Hindsight memory engines remain owned by [`anvil-serving`](https://github.com/fakoli/anvil-serving) and [`anvil-state-python`](https://github.com/fakoli/anvil-state-python) and are consumed over versioned contracts (with [`anvil-review`](https://github.com/fakoli/anvil-review) gating PRs).
- **Pluggable runtime boundary:** Keep the control plane (`bench-proxy`, `bench-provisioner`, `bench-egress-proxy`, `bench-api`, `web/`, ext4 volume custody, OpenShell policy lifecycle) independent of the agent runtime. Ship `PiRoamRuntime` first behind the adapter contract in [`docs/design/06-runtime-adapter-boundary.md`](docs/design/06-runtime-adapter-boundary.md).
- **Stdlib-first host services & interactive onboarding:** Keep host control-plane daemons (`bench-proxy`, `bench-provisioner`, `bench-egress-proxy`) stdlib-first (Node stdlib / Python stdlib). Prefer interactive CLI onboarding (`anvil-bench init` with `--yes`, `--dry-run`, `--json`) over copy-paste shell scripts.
- **Security invariants:** Never place Anvil Connect's `acai1` HMAC secret, raw router keys, raw memory keys, Cloudflare tokens, or Ed25519 private keys inside guest containers or browser bundles. Drop root privileges for OpenShell, `systemctl --user`, and router-key CLI commands. Fail closed on authentication, peer verification, SSRF checks, and revocation cutoffs.
- **Docs stay in sync:** Update the corresponding spec under `docs/design/` whenever a contract, schema, port allocation, security boundary, UI surface, or adapter interface changes.

## Documentation Layout

| Path | Responsibility |
| --- | --- |
| `README.md` | Landing page, E2E five-layer diagram, product boundaries, and design index. |
| `docs/design/01-overview-and-trust-model.md` | Five-layer product model, dual-track isolation, trust boundaries, and security invariants. |
| `docs/design/02-identity-sso-and-routing.md` | Two-hop `acai1` → `ari1` SSO, single-origin switching, invites, and live revocation. |
| `docs/design/03-provisioning-and-lifecycle.md` | Grant reconciler, on-demand Unix socket UX, state transitions, and safety guardrails. |
| `docs/design/04-runtime-storage-and-toolchains.md` | Digest-pinned layers, `16 GiB` stateful ext4 volumes, XDG layout, and toolchains. |
| `docs/design/05-egress-and-capabilities.md` | Split L7/L4 egress, SSRF-hardened proxy, and immutable guest capabilities. |
| `docs/design/06-runtime-adapter-boundary.md` | Control-plane vs. runtime adapter contract for Pi Roam and future runtimes. |
| `docs/design/07-component-inventory-and-migration.md` | Full E2E lab-to-product inventory and consolidation layout. |
| `docs/design/08-edge-ingress-and-identity-stack.md` | Cloudflare Tunnels, Caddy, Authelia, and Anvil Connect E2E architecture. |
| `docs/design/09-frontend-and-control-api.md` | Dedicated `web/` production frontend and `bench-api` control contract. |
| `docs/design/10-production-gaps-and-roadmap.md` | Concrete E2E production gap register (`G01`–`G10`) and milestones (`M1`–`M4`). |
