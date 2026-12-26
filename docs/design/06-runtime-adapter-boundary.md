# 06 — Runtime Adapter Boundary

Anvil Bench is structured around a clean boundary between **Anvil Bench Core** (control plane) and **Bench Runtime Adapters** so additional agent runtimes—such as Hermes or future browser/terminal environments—can run on the same identity, storage, egress, and lifecycle stack.

## Control Plane vs. Runtime Adapter

```mermaid
flowchart TB
    subgraph Core["Anvil Bench Core (runtime-agnostic)"]
        Grant["Connect Grant Reconciler\n& On-Demand Socket"]
        Proxy["bench-proxy\n(acai1 -> ari1, __Host-roam-target,\ncontrol.sock revocation)"]
        Egress["bench-egress-proxy\n(SSRF-hardened :18469)"]
        Storage["Volume Custody\n(16 GiB ext4, owners.json)"]
        OS["OpenShell Lifecycle\n(policy.yaml, L7 providers, limits)"]
    end

    subgraph Adapters["Bench Runtime Adapters"]
        PiRoam["PiRoamRuntime (v1)\n@earendil-works/pi-roam 1.11.0"]
        Hermes["Future: HermesRuntime\nWhole-process Hermes gateway"]
        Custom["Future: Custom Runtime"]
    end

    Core --> PiRoam
    Core -.-> Hermes
    Core -.-> Custom
```

## Adapter Contract

Every runtime adapter implements the same small surface so the core control plane never branches on runtime internals:

| Surface | Responsibility | `PiRoamRuntime` (v1) | Future `HermesRuntime` |
| --- | --- | --- | --- |
| Image builder | Produce digest-pinned base + toolchain layers and content-hashed per-bench identity layer. | `Dockerfile.toolchain` + `Dockerfile` (Pi Roam `1.11.0`, Node `v26.15.1`, Rust/Zig/Pixi/Chrome). | Pinned Hermes image + shared toolchain layer. |
| Transport & readiness | Declare container target port, startup command, health probe, and WebSocket path prefix. | Port `8799`, `/opt/pi-roam/entrypoint.sh pi-roam server --port 8799`, WS `/chord`. | Runtime gateway port, readiness endpoint, runtime WS path. |
| Identity verifier | Root-owned in-container verifier validating Ed25519 `ari1` against `/etc/pi/roam-proxy.pub` and `/etc/pi/sandbox.json`. | `anvil.connect` plugin registered in `SignInProviders`. | Runtime-native auth middleware accepting `X-Anvil-Roam-Identity`. |
| Capability emitter | Emit immutable model, MCP, and policy config referencing `$ANVIL_ROUTER_KEY` / `$ANVIL_MEMORY_KEY`. | `/etc/pi/{pi,models,mcp}.json` + required plugins. | Hermes home/config + MCP registrations. |
| Switching & invites *(optional)* | Declare whether single-origin `/_anvil/switch` and `/_anvil/join` redeem routes are supported. | Enabled for guests (`pi.sign-in` clear + `/_pi-roam/sign-in/anvil-connect/redeem`); disabled for `admin_only`. | Optional; owner-only by default. |
| UI shell & reskinning (`RuntimeUIAdapter`) | Advertise `runtime.ui` capabilities on `GET /api/v1/me/bench`, frame under `frame-ancestors https://bench.example.test`, hide duplicate sign-out/chrome, map CSS variables to `DESIGN.md`, and handle the 6-message `postMessage` bridge. | Zero-fork root-owned `anvil.bench-shell` plugin (`HostKeepsSignIn`, `TitleBarView`, Elanor token override sheet). | `hermes-bench-bridge` (`?embed=1` / `hostOwnsAuth: true`, mapped CSS tokens, same 6 `postMessage` envelopes). |
| Track A pairing *(optional)* | Bind a designated operator `admin` principal to a host-native instance instead of a guest container. | Supported (`127.0.0.1:8799`, `admin_only: true`, Tailscale Serve `:8461` + fleet `pi-env`). | Optional. |

See [15 — Unified Web UI and Runtime-Agnostic Shell](15-web-ui-and-runtime-shell-design.md) for the complete frontend shell, `postMessage` protocol, and zero-fork Pi Roam reskinning specification.

## Design Rule for Future Additions

A new runtime adapter must satisfy all security invariants in [01 — Overview and Trust Model](01-overview-and-trust-model.md) without weakening OpenShell policy enforcement, injecting raw host secrets into containers, or bypassing `bench-proxy` / `bench-provisioner` / `bench-egress-proxy`.
