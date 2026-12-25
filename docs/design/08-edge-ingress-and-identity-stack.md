# 08 — Edge Ingress and Zero-Trust Identity Stack

Anvil Bench delivers public HTTPS access, authentication, authorization, and origin tunneling as one cohesive, self-hosted end-to-end edge stack—combining **Cloudflare Named Tunnels**, **Caddy**, **Authelia**, and **Anvil Connect**. Rather than treating these as ad-hoc external integrations, Anvil Bench packages, renders, verifies, and monitors them as the front two layers of the product.

## End-to-End Request and Tunnel Path

```mermaid
flowchart LR
    Browser["Browser / CLI SDK"] -->|"HTTPS"| CF["Cloudflare DNS\n& Named Tunnel (cloudflared)"]
    CF -->|"TLS 1.3 + verified CA leaf\n127.0.0.1:19443"| Caddy["Caddy Edge\n(23-header scrub, h2c / WS split)"]
    Caddy -->|"auth.example.test"| Authelia["Authelia 4.39\n(OIDC, WebAuthn, TOTP)"]
    Caddy -->|"ingress.sock"| Connect["Anvil Connect Gateway\n(bbolt store, acai1 signer)"]
    Connect -->|"Reverse port + inner mTLS"| Wstunnel["Pinned wstunnel (WSS)"]
    Wstunnel --> Connector["Outbound Origin Connector\n(45s lease, local envelope)"]
    Connector --> Origins["Loopback Origins\n(web/ + bench-api + bench-proxy)"]
    Authelia -.->|"OIDC discovery & tokens"| Connect
```

## 1. Cloudflare Named Tunnels and Declarative DNS

The public edge runs a single remotely managed Cloudflare Named Tunnel (`cloudflared`) under its own dedicated system service identity, reading its tunnel token from a protected `0600` environment file outside any tracked repository.

| Contract | Design behavior |
| --- | --- |
| Declarative publishing | `edge-status` and `edge-apply --confirm` derive required DNS CNAMEs and tunnel ingress rules directly from the deployment manifest, merging only the diff while preserving unrelated host rules. |
| Verified local origin TLS | Tunnel ingress rules target `https://127.0.0.1:19443` with `caPool`, `noTLSVerify: false`, and explicit `originServerName`. |
| Safe catch-all & orphan retirement | Unmatched traffic always falls through to `http_status:404`. Removed hosts continue routing until explicitly retired via `edge-apply --retire-orphans --confirm`. |
| Client IP partitioning | `Cf-Connecting-Ip` is trusted strictly for anonymous rate-limit partitioning—and **only** when the edge TCP peer is loopback (`127.0.0.1`). It never authorizes requests. |
| Tunnel health watchdog | A host watchdog verifies active connector reporting and recovers wedged tunnel state without disturbing running benches. |

## 2. Caddy Edge Reverse Proxy

Caddy terminates internal edge TLS (behind Cloudflare Tunnel) or public ACME TLS, enforces strict request sanitization, and splits ordinary HTTP/2 traffic from WebSocket upgrades before handing off to Anvil Connect over an owned Unix socket (`ingress.sock`).

| Control | Design behavior |
| --- | --- |
| Hardened static config | Rendered deterministically with `admin.disabled: true`, finite `grace_period: 15s` (for long-lived WebSocket tunnels), and `TimeoutStopSec: 20s`. |
| Secret-free logging | Filtered JSON logging explicitly deletes `request>headers`, `request>uri`, `headers`, and `resp_headers` so bearer tokens, cookies, and OIDC callbacks never reach disk logs. |
| 23-header anti-spoof scrub | Deletes client-supplied `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Anvil-Connect-*`, `X-Auth-Request-*`, `Remote-*`, `Cf-Access-Jwt-Assertion`, `X-Goog-Authenticated-*`, `X-Amzn-Oidc-*`, and `Tailscale-User-Login` before setting `X-Forwarded-For` to `{http.request.remote.host}`. |
| Protocol split | Ordinary requests forward over `h2c` to `ingress.sock`; WebSocket upgrade requests (case-insensitive `Connection: upgrade` + `Upgrade: websocket`) route over HTTP/1.1 transport while Connect validates the handshake. |
| Loopback origin mux | `anvil_connect_origin_proxy` routes loopback origin paths and deletes `X-Anvil-Connect-Identity` unless the target route explicitly declares `preserve_identity: true`. |
| TLS modes | Supports `provided` (internal CA leaf certificate on `127.0.0.1:19443` with automatic redirects and unrelated ACME disabled) and `acme` (direct public `:443`). |

## 3. Authelia Identity Provider

Authelia `4.39` handles human **authentication** (who you are), keeping identity verification strictly separated from Anvil Connect **authorization** (which benches and resources you can access).

| Component | Design behavior |
| --- | --- |
| Account & subject storage | File-backed local accounts paired with SQLite `oidc_identifiers` mapping usernames to opaque UUID OIDC subjects (`sub`). Authorization binds strictly to the opaque `issuer`/`subject` principal, never mutable usernames. |
| Strong factors | Supports WebAuthn passkeys and TOTP 2FA, with independent enrollment and reset workflows. |
| Notification templates | Renders pinned CRLF `IdentityVerificationJWT.{html,txt}` templates covering both first-time password setup and later password recovery cleanly without misleading invite-only copy. |
| Custom branding & backups | Applies product branding outside upstream binaries and schedules daily retained account/factor backups. |
| Authn vs. authz boundary | Disabling a user in Authelia prevents new logins, but Connect browser sessions persist until revoked or expired—so suspension always disables/revokes in Anvil Connect simultaneously. |

## 4. Anvil Connect Gateway and Outbound Origin Connector

A single Go binary (`anvil-connect`) operates three distinct roles behind isolated Linux service identities (`service_identities`) and explicit systemd ceilings (`service_limits`: `MemoryMax`, `TasksMax`):

| Identity class | Provisioning | Authority |
| --- | --- | --- |
| Human (browser) | Authelia OIDC (`state`, `nonce`, PKCE, RFC 9207 `iss` validation) + explicit Connect grant | Opaque `Secure; HttpOnly` host-only cookie (`60s`–`86400s`, default `8h`), capped at `1,024` global / `32` per human. |
| API caller | Owner-issued expiring key (SHA-256 hash stored only; `1m`–`30d`, default `24h`) | Exact resource/method access via `Authorization: Bearer` or `X-Api-Key`. |
| Installation (connector) | Locally generated keypair, 10-minute invitation, independent fingerprint approval | Declared origin envelope and 45-second renewable leases over inner mTLS bound to installation ID, resource, generation, and authority epoch. |

Key operational invariants:

- **Per-request signed identity (`acai1`):** For browser apps declaring `native_auth: "signed-identity"`, Connect mints a 30-second HMAC-SHA256 assertion bound to method, host, `target_sha256`, `epoch`, `pg`, `sg`, and single-use `jti`. Downstream handoff to `bench-proxy` and `anvil.connect` is detailed in [02 — Identity, SSO, and Routing](02-identity-sso-and-routing.md).
- **Authority store (`bbolt`):** Mode `0600` inside a `0700` owned directory; verifies inode identity, ownership, and link count on open. Authority reset bumps `epoch`, invalidating all historical credentials and sessions.
- **Anonymous login rate limits:** Per-client pending sign-in pool (`8` per browser cookie, `16` per client, `8` burst + `1 / 15s`, `128` global for 10 min), evicting oldest from the largest client holder rather than locking out other users.
- **Safe stale-socket recovery:** On Linux gateway startup after acquiring exclusive `bbolt` ownership, single-link `ECONNREFUSED` leftovers of `admin.sock` / `ingress.sock` with verified custody move into a fresh `refused-sockets-*` directory; live listeners or custody drift fail closed.
- **Managed startup order:** `Authelia -> Caddy -> Anvil Connect` so OIDC discovery succeeds on first boot.
- **Current certificate caveat:** Gateway internal service certificates currently require a supervised process restart before 24-hour expiry (tracked in [10 — Production Gaps and Roadmap](10-production-gaps-and-roadmap.md), `G04`).

## Working Lab References

| Layer | Repository | Source path(s) |
| --- | --- | --- |
| Cloudflare Tunnel & DNS | `fakoli/anvil-serving` | `anvil_serving/connect/edge.py`, `connect/examples/edge-cloudflare.json` |
| Tunnel watchdog | Fleet Ops Staging | `modern/playbooks/connect-tunnel-watchdog.yml`, `modern/roles/connect_tunnel_watchdog/` |
| Caddy edge renderer | `fakoli/anvil-serving` | `anvil_serving/connect/render.py` |
| Edge leaf TLS & install | Fleet Ops Staging | `modern/playbooks/connect-edge-leaf.yml`, `modern/playbooks/connect-install.yml` |
| Authelia accounts & backup | `fakoli/anvil-serving` | `anvil_serving/connect/render.py`, `anvil_serving/connect/users.py`, `anvil_serving/connect/user_backup.py` |
| Authelia branding & identity | Fleet Ops Staging | `modern/playbooks/connect-branding.yml`, `modern/playbooks/connect-identity.yml`, `modern/scripts/provision-connect-identity.py` |
| Anvil Connect Go core | `fakoli/anvil-serving` | `connect/cmd/anvil-connect/`, `connect/internal/{runtime,httpedge,session,store,tunnelgate,control,administration}/` |
| Connect Python manager & bundle | `fakoli/anvil-serving` | `anvil_serving/connect/{config,manage,extend,recovery,standalone}.py`, `connect/packaging/{build_bundle,install}.py` |
| Connect fleet playbooks | Fleet Ops Staging | `modern/playbooks/connect-{bootstrap,isolation,gateway-handoff,manager-upgrade,deletion-recovery}.yml` |
