# AGENTS.md — Anvil Bench

`anvil-bench` is a standalone, public-source product repository in the Anvil family for self-hosted, stateful, zero-trust multi-tenant AI developer workbenches.

## Working Conventions

- **Public-safe hygiene (strict):** Treat every tracked file as public from commit 1. Never commit real operator names, emails, private org names, real hostnames, tailnet names, non-synthetic IPs, personal home paths, principal hashes, or literal credentials. Use synthetic placeholders everywhere:
  - Public origin: `https://bench.example.test` (`bench.example.test`)
  - Router / tailnet host: `router.example.ts.net`, `100.64.0.10`
  - Fleet node names: `primary-node`, `companion-node`
  - Example accounts: `operator`, `alice`, `bob`, `human:<64-hex-principal>`
  - Loopback URLs: always `127.0.0.1`, never `localhost` URLs
- **External product boundaries:** Integrate with [`anvil-serving`](https://github.com/fakoli/anvil-serving) (Anvil Connect, Anvil Router, Anvil Memory), [`anvil-state-python`](https://github.com/fakoli/anvil-state-python) (`anvil-rs` MCP), and [`anvil-review`](https://github.com/fakoli/anvil-review) over versioned contracts. Do not absorb identity, inference routing, or memory engines into this repository.
- **Pluggable runtime boundary:** Keep the control plane (`bench-proxy`, `bench-provisioner`, `bench-egress-proxy`, ext4 volume custody, OpenShell policy lifecycle) independent of the agent runtime. Ship `PiRoamRuntime` first behind the adapter contract documented in [`docs/design/06-runtime-adapter-boundary.md`](docs/design/06-runtime-adapter-boundary.md) so future runtimes (such as Hermes) plug in without duplicating SSO, storage, egress, or revocation logic.
- **Stdlib-first host services:** Keep host control-plane daemons (`bench-proxy`, `bench-provisioner`, `bench-egress-proxy`) free of unnecessary third-party runtime dependencies (Node stdlib and Python stdlib). Prefer interactive CLI onboarding (`anvil-bench init` with `--yes`, `--dry-run`, `--json`) over copy-paste shell scripts.
- **Security invariants:** Never place Anvil Connect's `acai1` HMAC secret, raw router keys, raw memory keys, or Ed25519 private keys inside guest containers. Always drop root privileges when invoking OpenShell, `systemctl --user`, or router-key CLI commands. Fail closed on authentication, peer verification, SSRF checks, and revocation cutoffs.
- **Docs stay in sync:** Update the corresponding specification under `docs/design/` whenever a contract, schema, port allocation, security boundary, or adapter interface changes.

## Documentation Layout

| Path | Responsibility |
| --- | --- |
| `README.md` | Landing page, system diagram, Anvil family boundaries, and design index. |
| `docs/design/01-overview-and-trust-model.md` | Product scope, dual-track model, and security invariants. |
| `docs/design/02-identity-sso-and-routing.md` | Two-hop `acai1` -> `ari1` SSO, single-origin switching, invites, and revocation. |
| `docs/design/03-provisioning-and-lifecycle.md` | Grant reconciler, on-demand Unix socket UX, state transitions, and guardrails. |
| `docs/design/04-runtime-storage-and-toolchains.md` | Digest-pinned layers, `16 GiB` stateful ext4 volumes, XDG layout, and toolchains. |
| `docs/design/05-egress-and-capabilities.md` | Split L7/L4 egress, SSRF-hardened proxy, and immutable guest capabilities. |
| `docs/design/06-runtime-adapter-boundary.md` | Control-plane vs. runtime adapter contract for Pi Roam and future runtimes. |
| `docs/design/07-component-inventory-and-migration.md` | Sanitized reference map of staged components and four-phase consolidation plan. |
