# 05 — Egress and Built-in Capabilities

Guest benches need public HTTP/HTTPS internet access to install packages, clone repositories, and drive headless Chrome, while inference and personal memory stay strictly confined to credential-injecting Layer 7 OpenShell paths.

## Split Egress Architecture

```mermaid
flowchart LR
    subgraph Guest["Guest Bench Container (OpenShell)"]
        Node["/opt/node/bin/node\n(Pi Roam + MCP)"]
        Tools["User CLI / git / cargo / uv / Chrome\n(HTTP_PROXY + NODE_USE_ENV_PROXY=1)"]
    end

    subgraph Policy["OpenShell Network Policy"]
        L7["anvil_router (:443)\nprotocol: rest\nenforcement: enforce"]
        L4["guest_egress_proxy (:18469)\n& core_dev_registries (80/443)\ntls: skip"]
    end

    Node -->|"NO_PROXY bypasses :18469"| L7
    L7 -->|"Injects $ANVIL_ROUTER_KEY\n/v1/models, /v1/chat/completions,\n/v1/responses"| Router["Anvil Router\n(router.example.ts.net:443)"]
    L7 -->|"Injects $ANVIL_MEMORY_KEY\n/v1/memory, /v1/memory/mcp"| Memory["Personal Hindsight Memory\n(router.example.ts.net:443)"]
    Tools -->|"CONNECT / HTTP proxy"| L4
    L4 --> Proxy["bench-egress-proxy\n(100.64.0.10:18469)"]
    Proxy -->|"Public unicast IPv4/IPv6\nports 80/443 only"| Net["Public Internet"]
```

### Why `tls: skip` Is Required on OpenShell `0.1.6-guest.1`

Endpoints without `tls: skip` pass through OpenShell's HTTP origin parser (`peek_tunnel_protocol()`), which rejects plaintext HTTP proxy `CONNECT` and absolute-URL requests with `request_authority_mismatch`. Setting `tls: skip` (with `protocol` omitted) routes `guest_egress_proxy` and `core_dev_registries` through raw L4 TCP relay while remaining Policy-DNS eligible.

The `anvil_router` endpoint keeps `protocol: rest`, `enforcement: enforce`, and `binaries: ["/opt/node/bin/node"]` untouched so arbitrary guest tools can never call inference or memory directly or inspect injected credentials.

## SSRF-Hardened Host Egress Proxy (`bench-egress-proxy`)

Runs as an unprivileged system daemon (`anvil-guest-egress-proxy.service`, user `roam-proxy`) using Node stdlib only, bound to the host's tailnet interface (`100.64.0.10:18469`):

| Guard | Enforcement |
| --- | --- |
| Same-host peer check | Fail-closed `ALLOWED_PEER_IPS` allowlist; empty configuration refuses to serve. |
| Port restriction | Only ports `80` and `443` allowed for both HTTP forwarding and `CONNECT` tunnels. |
| Public unicast IP filter | Blocks RFC1918 private ranges, loopback (`127.0.0.0/8`, `::1`), link-local and cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT/Tailscale (`100.64.0.0/10`), ULA (`fc00::/7`), ORCHIDv2 (`2001:20::/28`), multicast/unspecified/reserved ranges, and IPv4-mapped IPv6 bypasses (`::ffff:0:0/96`). |
| DNS validation & direct dialing | Resolves all A/AAAA records, rejects the request if *any* record is non-public, and dials the validated IP directly (eliminating DNS-rebinding TOCTOU). |
| IPv6 `Host` formatting | Brackets literal IPv6 addresses only in outgoing `Host` headers (never bracketing AAAA-only DNS hostnames). |

### Guest Proxy Environment

```text
HTTP_PROXY=http://router.example.ts.net:18469
HTTPS_PROXY=http://router.example.ts.net:18469
ALL_PROXY=http://router.example.ts.net:18469
NODE_USE_ENV_PROXY=1
NO_PROXY=127.0.0.1,localhost,router.example.ts.net
```

`NODE_USE_ENV_PROXY=1` enables native Node `v26.15.1` `fetch()` proxying while `NO_PROXY` keeps `router.example.ts.net` on OpenShell's credential-injecting L7 path.

## Immutable Guest Capabilities (`/etc/pi/`)

All policy files and required plugins under `/etc/pi/` are root-owned (`0:0`, `0755` directories, `0644` files) so UID `1000` cannot relax restrictions:

| Capability | Setting / Location | Role |
| --- | --- | --- |
| Device policy | `/etc/pi/pi.json` | Sets `ownFolder: false`, restricts plugins to `/etc/pi/plugins`, blocks `pi.radius`, `pi.ssh`, `pi.html-widgets`, and arbitrary model providers (`pi.providers.model-provider: none`). |
| Model routing | `/etc/pi/models.json` | References `$ANVIL_ROUTER_KEY` (resolved by OpenShell L7 injection); zero raw credentials on disk. |
| Personal memory MCP | `/etc/pi/mcp.json` (`memory_user`) | References `$ANVIL_MEMORY_KEY` scoped strictly to the user's personal Hindsight bank; foreign/fleet banks denied (`403`/`422`). |
| State engine MCP | `/etc/pi/mcp.json` (`anvil-rs`) | Runs `/opt/anvil-rs/bin/anvil-rs mcp --harness pi` with `cwd: /sandbox/data`. |
| Required plugins | `/etc/pi/plugins/` | Ships `anvil.connect` (Ed25519 SSO), `anvil.pi-swarm`, and `anvil.workbench`. |
| Bundled CLIs & skills | `/opt/{anvil-rs,anvil-context,impeccable}/bin` | Read-only root-owned tools on `PATH` plus Impeccable skill bundle symlinked into `~/.agents/skills/impeccable`. |
