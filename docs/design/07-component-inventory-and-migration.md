# 07 — Component Inventory and Migration

The core components of Anvil Bench are already implemented and operating live in a separate fleet-operations staging repository (`modern/...`). This document maps every staged artifact and external Anvil contract into the consolidated `anvil-bench` layout.

## Staged Component Reference Map

| Domain | Staged source (Fleet Ops Staging) | Target in `anvil-bench` | Role |
| --- | --- | --- | --- |
| Authenticating proxy | `modern/services/pi-roam-proxy/proxy.mjs`<br>`modern/services/pi-roam-proxy/roam-proxy.service`<br>`modern/playbooks/roam-proxy.yml`<br>`modern/tests/test_pi_roam_proxy.mjs` | `services/bench-proxy/`<br>`tests/proxy/` | Unprivileged `acai1` → `ari1` Ed25519 proxy, `__Host-roam-target` switcher, `control.sock` WS revocation, `provision.sock` client. |
| Automatic provisioner | `modern/services/pi-roam-provisioner/provisioner.py`<br>`modern/services/pi-roam-provisioner/anvil-pi-roam-provisioner.service`<br>`modern/playbooks/pi-roam-provisioner.yml`<br>`modern/tests/test_pi_roam_provisioner.py` | `services/bench-provisioner/`<br>`tests/provisioner/` | 60s Connect grant reconciler, on-demand Unix socket, `16 GiB` ext4 volume custody, privilege drop, `--upgrade-existing`. |
| SSRF egress proxy | `modern/services/pi-roam-egress-proxy/egress-proxy.mjs`<br>`modern/services/pi-roam-egress-proxy/anvil-guest-egress-proxy.service`<br>`modern/playbooks/pi-roam-egress-proxy.yml`<br>`modern/tests/test_pi_roam_egress_proxy.py` | `services/bench-egress-proxy/`<br>`tests/egress/` | Same-host peer-allowlisted, ports `80`/`443`, public-unicast DNS-validated HTTP/HTTPS egress proxy. |
| Runtime identity plugin | `modern/services/pi-roam-plugin/{package.json,plugin.json,plugin.ts,server.ts,README.md}`<br>`modern/tests/test_pi_roam_plugin.mjs` | `adapters/pi-roam/plugin/`<br>`tests/adapters/pi_roam/` | Root-owned `anvil.connect` Ed25519 verifier, owner auto sign-in, collaborator invite redeem, `admin_only` enforcement. |
| Guest images & policy | `modern/config/pi-roam/{pins.json,package.json,package-lock.json,sso-contract.json}`<br>`modern/config/pi-roam-guest/{Dockerfile.toolchain,Dockerfile,policy.yaml,pi.json,models.json,mcp.json}`<br>`modern/playbooks/{guest-pi-roam-image.yml,guest-pi-roam.yml}`<br>`modern/tests/{test_pi_roam_pins.py,test_guest_pi_roam.py,qualify_guest_pi_roam.py}` | `contracts/`<br>`adapters/pi-roam/guest/`<br>`deploy/`<br>`tests/qualification/` | Pinned versions, SSO contract, two-layer digest-pinned toolchain/runtime images, OpenShell policy, immutable `/etc/pi/`, qualification suite. |
| Track A operator runtime | `modern/services/pi-roam-admin/{install.py,anvil-pi-roam-admin.service,hindsight-admin-mcp.mjs}`<br>`modern/playbooks/pi-roam-admin.yml`<br>`modern/tests/{test_pi_roam_admin.py,verify_pi_roam_admin_live.py}` | `adapters/pi-roam/operator/`<br>`tests/adapters/pi_roam/` | Host-native isolated Node `v26.15.1` operator bench, Tailscale Serve `:8461`, and fleet `pi-env` deployment. |

## External Anvil Contracts

These dependencies remain owned by their upstream repositories and are consumed by contract only:

| Upstream repo | Consumed contract |
| --- | --- |
| [`fakoli/anvil-serving`](https://github.com/fakoli/anvil-serving) | Anvil Connect `acai1` signed-identity header, `application_roles.roster`, governed `users memory` / `users memory-key` enrollment, and Anvil Router scoped key creation (`llm.primary`, `/v1/models`, `/v1/chat/completions`, `/v1/responses`). |
| [`fakoli/anvil-state-python`](https://github.com/fakoli/anvil-state-python) | `anvil-rs` CLI/MCP server bundled read-only inside bench images. |
| [`fakoli/anvil-review`](https://github.com/fakoli/anvil-review) | Adversarial PR review gating during development and consolidation. |

## Planned Target Repository Layout

```text
anvil-bench/
├── contracts/                  # Versioned pins.json, sso-contract.json, schemas
├── src/anvil_bench/            # Control-plane package + interactive `anvil-bench init` CLI
├── services/
│   ├── bench-proxy/            # Unprivileged acai1 -> ari1 proxy (Node stdlib)
│   ├── bench-provisioner/      # Grant reconciler + volume lifecycle (Python stdlib)
│   └── bench-egress-proxy/     # SSRF-hardened egress proxy (Node stdlib)
├── adapters/
│   └── pi-roam/                # PiRoamRuntime (plugin, guest images, operator bench)
├── deploy/                     # Generic systemd units, OpenShell policy, deployment templates
├── tests/                      # Unit, contract, SSRF, and two-user qualification suites
└── docs/design/                # Architecture and contract specifications
```

## Four-Phase Consolidation Plan

| Phase | Scope | Exit gate |
| --- | --- | --- |
| **1 — Repository & Design** *(current)* | Establish public `fakoli/anvil-bench`, public-safe hygiene conventions, and design docs `01`–`07`. | Clean public-safe repo live on GitHub. |
| **2 — Control Plane & CLI** | Import `bench-proxy`, `bench-provisioner`, `bench-egress-proxy`, shared JSON contracts, unit tests, and an interactive `anvil-bench init` CLI (`--yes`, `--dry-run`, `--json`) replacing ad-hoc setup scripts. | All offline unit tests and contract validation green in CI; zero private references. |
| **3 — Runtime Adapter & Images** | Package `PiRoamRuntime` (`adapters/pi-roam/`) behind the formal adapter contract, parameterize host/origin/toolchain configuration, and ship the two-user qualification suite. | Clean image build + offline qualification pass against synthetic test config. |
| **4 — Fleet Cutover** | Point private fleet-ops playbooks at versioned `anvil-bench` releases, keeping real topology, domains, keys, and principals strictly in private operator storage. | Converged live deployment, byte-verified parity, and zero disruption to running user volumes. |
