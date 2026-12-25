# 07 — Component Inventory and Migration

Every core layer of Anvil Bench already operates live across `fakoli/anvil-serving` and the Fleet Ops Staging repository (`modern/...`). This document maps every working lab artifact into the unified `anvil-bench` product layout. See [10 — Production Gaps and Roadmap](10-production-gaps-and-roadmap.md) for the exact gaps remaining to reach turnkey end-to-end production.

## Full E2E Lab-to-Product Reference Map

| Layer / Domain | Working lab source | Target in `anvil-bench` | Role |
| --- | --- | --- | --- |
| **Cloudflare Tunnels & DNS** | `fakoli/anvil-serving`: `anvil_serving/connect/edge.py`, `connect/examples/edge-cloudflare.json`<br>Fleet Ops Staging: `modern/playbooks/connect-tunnel-watchdog.yml`, `modern/roles/connect_tunnel_watchdog/` | `deploy/cloudflare/`<br>`src/anvil_bench/edge/` | Declarative CNAME + named-tunnel ingress reconciliation, verified CA origin TLS, orphan retirement, watchdog. |
| **Caddy Edge Proxy** | `fakoli/anvil-serving`: `anvil_serving/connect/render.py`<br>Fleet Ops Staging: `modern/playbooks/connect-edge-leaf.yml`, `modern/playbooks/connect-install.yml` | `deploy/caddy/`<br>`src/anvil_bench/edge/` | Hardened static JSON renderer (`admin.disabled: true`, secret-free logs, 23-header scrub, `h2c`/WS split, `provided`/`acme` TLS). |
| **Authelia IdP** | `fakoli/anvil-serving`: `anvil_serving/connect/{render,users,user_backup,user_delete,user_schedule}.py`<br>Fleet Ops Staging: `modern/playbooks/connect-{branding,identity,deletion-recovery}.yml`, `modern/scripts/provision-connect-identity.py` | `deploy/authelia/`<br>`src/anvil_bench/identity/` | Authelia `4.39` OIDC, passkeys/TOTP, opaque subject mapping, CRLF password-setup templates, branding, daily backups. |
| **Anvil Connect Core & Packaging** | `fakoli/anvil-serving`: `connect/cmd/anvil-connect/`, `connect/internal/{runtime,httpedge,session,store,tunnelgate,control,administration}/`, `connect/packaging/{build_bundle,install}.py`, `anvil_serving/connect/{config,manage,extend,recovery,application_roles,user_memory,user_memory_key,standalone}.py`<br>Fleet Ops Staging: `modern/playbooks/connect-{bootstrap,isolation,gateway-handoff,manager-upgrade}.yml` | `deploy/connect/`<br>*(pinned release bundle consumed cleanly)* | Go gateway, outbound origin connector (`wstunnel` + inner mTLS), `bbolt` store, `acai1` signed-identity, grant/memory management. |
| **Frontend Baseline → New Build** | `fakoli/anvil-serving`: `connect/internal/httpedge/portal/{home.html,home.js}`, `connect/internal/httpedge/{portal,access_administration,router_keys,memory}.go`<br>Fleet Ops Staging: `modern/services/pi-roam-proxy/proxy.mjs` (`buildProvisioningHtml`, `buildSwitchHtml`) | `web/` *(new build)*<br>`services/bench-api/` *(new)* | Replaces fragmented portal/meta-refresh/CLI UX with unified launcher, SSE progress, switcher/invites, user creation, and fleet ops. |
| **Authenticating Proxy** | Fleet Ops Staging: `modern/services/pi-roam-proxy/{proxy.mjs,roam-proxy.service}`, `modern/playbooks/roam-proxy.yml`, `modern/tests/test_pi_roam_proxy.mjs` | `services/bench-proxy/`<br>`tests/proxy/` | Unprivileged `acai1` → `ari1` Ed25519 proxy, `__Host-roam-target` switcher, `control.sock` WS revocation, `provision.sock` client. |
| **Automatic Provisioner** | Fleet Ops Staging: `modern/services/pi-roam-provisioner/{provisioner.py,anvil-pi-roam-provisioner.service}`, `modern/playbooks/pi-roam-provisioner.yml`, `modern/tests/test_pi_roam_provisioner.py` | `services/bench-provisioner/`<br>`tests/provisioner/` | 60s Connect grant reconciler, on-demand Unix socket, `16 GiB` ext4 volume custody, privilege drop, `--upgrade-existing`. |
| **SSRF Egress Proxy** | Fleet Ops Staging: `modern/services/pi-roam-egress-proxy/{egress-proxy.mjs,anvil-guest-egress-proxy.service}`, `modern/playbooks/pi-roam-egress-proxy.yml`, `modern/tests/test_pi_roam_egress_proxy.py` | `services/bench-egress-proxy/`<br>`tests/egress/` | Same-host peer-allowlisted, ports `80`/`443`, public-unicast DNS-validated HTTP/HTTPS egress proxy. |
| **Runtime Identity Plugin** | Fleet Ops Staging: `modern/services/pi-roam-plugin/{package.json,plugin.json,plugin.ts,server.ts,README.md}`, `modern/tests/test_pi_roam_plugin.mjs` | `adapters/pi-roam/plugin/`<br>`tests/adapters/pi_roam/` | Root-owned `anvil.connect` Ed25519 verifier, owner auto sign-in, collaborator invite redeem, `admin_only` enforcement. |
| **Guest Images & Policy** | Fleet Ops Staging: `modern/config/pi-roam/{pins.json,package.json,package-lock.json,sso-contract.json}`, `modern/config/pi-roam-guest/{Dockerfile.toolchain,Dockerfile,policy.yaml,pi.json,models.json,mcp.json}`, `modern/playbooks/{guest-pi-roam-image.yml,guest-pi-roam.yml}`, `modern/tests/{test_pi_roam_pins.py,test_guest_pi_roam.py,qualify_guest_pi_roam.py}` | `contracts/`<br>`adapters/pi-roam/guest/`<br>`deploy/openshell/`<br>`tests/qualification/` | Pinned versions, SSO contract, two-layer digest-pinned toolchain/runtime images, OpenShell policy, immutable `/etc/pi/`, qualification suite. |
| **Track A Operator Runtime** | Fleet Ops Staging: `modern/services/pi-roam-admin/{install.py,anvil-pi-roam-admin.service,hindsight-admin-mcp.mjs}`, `modern/playbooks/pi-roam-admin.yml`, `modern/tests/{test_pi_roam_admin.py,verify_pi_roam_admin_live.py}` | `adapters/pi-roam/operator/`<br>`tests/adapters/pi_roam/` | Host-native isolated Node `v26.15.1` operator bench, Tailscale Serve `:8461`, and fleet `pi-env` deployment. |

## External Engine Contracts

These backend engines remain owned upstream and are consumed over versioned contracts:

| Upstream repo | Consumed contract |
| --- | --- |
| [`fakoli/anvil-serving`](https://github.com/fakoli/anvil-serving) | Inference router (`llm.primary`, scoped keys via `router keys create`), personal Hindsight `memory.user` banks, and pinned Anvil Connect release bundle. |
| [`fakoli/anvil-state-python`](https://github.com/fakoli/anvil-state-python) | `anvil-rs` CLI/MCP server bundled read-only inside bench images. |
| [`fakoli/anvil-review`](https://github.com/fakoli/anvil-review) | Adversarial PR review gating during development and consolidation. |

## Target Repository Layout

```text
anvil-bench/
├── contracts/                  # Versioned pins.json, sso-contract.json, API schemas
├── web/                        # New standalone production frontend (builds to web/dist/)
├── src/anvil_bench/            # Unified manifest, interactive `anvil-bench init` CLI, edge/identity renderers
├── services/
│   ├── bench-api/              # Authenticated control API (acai1, SSE progress, users, fleet, health)
│   ├── bench-proxy/            # Unprivileged acai1 -> ari1 proxy (Node stdlib)
│   ├── bench-provisioner/      # Grant reconciler + volume lifecycle (Python stdlib)
│   └── bench-egress-proxy/     # SSRF-hardened egress proxy (Node stdlib)
├── adapters/
│   └── pi-roam/                # PiRoamRuntime (plugin, guest images, operator bench)
├── deploy/
│   ├── cloudflare/             # Tunnel & DNS publishing templates + watchdog
│   ├── caddy/                  # Hardened Caddy JSON + leaf TLS templates
│   ├── authelia/               # Authelia 4.39 templates, branding, backup units
│   ├── connect/                # Pinned Anvil Connect deployment manifests & systemd units
│   └── openshell/              # Guest OpenShell policy & gateway units
├── tests/                      # Unit, contract, SSRF, UI, and two-user qualification suites
└── docs/design/                # Architecture, frontend/API specs, and production gap register
```

## Milestone Alignment

Execution follows the four milestones (**M1**–**M4**) and gap IDs (`G01`–`G10`) tracked in [10 — Production Gaps and Roadmap](10-production-gaps-and-roadmap.md).
