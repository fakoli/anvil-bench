# Project: Anvil Bench Edge Ingress, Asymmetric SSO Proxy, and Host-Local SSRF Egress

**Depends on PRDs:** bench-foundation

## Summary

Implement Anvil Bench's complete edge ingress, zero-trust authenticating proxy (`anvil-bench proxy`), and host-local SSRF-hardened internet egress proxy (`anvil-bench egress`). Keep Caddy for Anvil Connect's two-UID `SO_PEERCRED` edge boundary and `h2c` normalization, enable `local_tunnel` by default to remove the four-hop Cloudflare boomerang, support optional direct ACME `:443` alongside Cloudflare Named Tunnels (tokens supplied exclusively via systemd `LoadCredential`), disable the 44-domain direct `tls: skip` allowlist completely, and route guest egress over a Unix-socket forwarder (UDS) + in-container loopback relay with zero `tailscaled` dependency.

## Problem Statement & Why Now

The live lab setup currently bounces all 17 tunnel connections through Cloudflare Edge twice because `local_tunnel` is disabled, exposes proxy keys to `egress-proxy` because both services share `User=roam-proxy`, and forces same-host guest containers through `tailscaled` / MagicDNS to reach local router, memory, and egress services. Fixing these boundaries structurally in Anvil Bench v1 makes the platform self-contained, removes Tailscale as a single point of failure, and hardens tenant isolation before first customers arrive.

## Target Users & Journeys

- **Invited Guest User:** Signs in through Cloudflare Tunnel (or direct ACME `:443`), Caddy, Authelia, and Anvil Connect, switches seamlessly across shared benches via `__Host-roam-target`, and accesses public HTTP/HTTPS registries from inside their bench without reaching private LAN or host services.
- **Operator:** Publishes or retires public hosts cleanly, observes active tunnel/leaf-cert health, and revokes active WebSocket sessions instantaneously without dropping unrelated tenants.

## Goals

- Forward authenticated Connect traffic through `anvil-bench proxy` using `acai1` verification, Ed25519 `ari1` re-signing, single-origin `__Host-roam-target` routing, and live `control.sock` WebSocket revocation.
- Route guest public HTTP/HTTPS egress through `anvil-bench egress` under its own dedicated OS UID on a host-local bridge or Unix socket with zero `tailscaled` dependency.
- Render hardened Caddy JSON preserving `GatewayUID != EdgeUID` `SO_PEERCRED`, 23-header anti-spoof scrubbing, `h2c`/WebSocket split, and secret-free filtered logs.
- Support both optional Cloudflare Named Tunnels (`local_tunnel: true`, active connector verification, orphan retirement) and direct ACME `:443` (disabling `Cf-Connecting-Ip` loopback trust).
- Prevent direct L4 `tls: skip` bypasses from skipping egress-proxy logging and SSRF policy checks.

## Non-Goals

- Rewriting `wstunnel` in Go (scheduled post-MVP in v1.1 across all shared Connect services).
- Replacing Caddy or Authelia inside v1.0.
- Allowing guest access to RFC1918, loopback, link-local metadata, CGNAT, or host Tailscale addresses.

## Success Metrics & KPIs

- Colocated request path eliminates the four-hop Cloudflare boomerang via `local_tunnel: true`.
- 100% of SSRF matrix probes (RFC1918, loopback, `169.254.169.254`, CGNAT, ULA, ORCHIDv2, IPv4-mapped IPv6, disallowed ports, unauthorized peer IP) return denied responses.
- Live `control.sock` revocation closes targeted WebSocket connections in under 1 second without restarting the proxy.

## Requirements

- R001: `anvil-bench proxy` verifies and strips `X-Anvil-Connect-Identity` (`acai1`), preserves public `Host`, mints 30-second Ed25519 `X-Anvil-Roam-Identity` (`ari1`), handles `/_anvil/mine`, `/_anvil/switch/<id>`, `/_anvil/join/<id>/<token>`, blocks direct `/_pi-roam/invite/` and `/_p4/`, strips upstream `Set-Cookie`, and triggers on-demand provisioning via `provision.sock` with HTTP `202` responses.
- R002: `anvil-bench proxy` enforces `admin_only: true` strictly (`sub === owner_principal && role === "admin"`, invites disabled), persists active revocations in SQLite via `internal/db`, terminates matching live WebSockets via `control.sock`, and reloads `routes.json` on `SIGHUP`.
- R003: `anvil-bench egress` runs on its own dedicated `bench-egress` UID defaulting to a Unix-socket forwarder (UDS) paired with an in-container loopback-to-UDS relay (optional `host-bridge` supported; zero `tailscaled` dependency), sets `allow_direct_registries: false` so 100% of guest public HTTP/HTTPS traffic traverses `anvil-bench egress`, validates non-empty `ALLOWED_PEER_IPS` when in bridge mode (fail-closed), restricts destinations to ports `80` and `443`, validates every resolved A/AAAA record as public unicast, dials the validated IP literal directly, and brackets only literal IPv6 `Host` headers.
- R004: `internal/edge` renders hardened Caddy JSON (`admin.disabled: true`, `grace_period: 15s`, filtered JSON logs deleting sensitive headers/URIs, 23-header anti-spoof scrub, `h2c` vs HTTP/1.1 WebSocket split, `origin_proxy` `preserve_identity` gating) supporting both `cloudflare` (`provided` TLS on `127.0.0.1:19443`) and `direct-acme` (`:443`).
- R005: Cloudflare publishing derives DNS CNAMEs and ingress rules from the unified manifest with verified `caPool` and `noTLSVerify: false`, supplies `cloudflared` tunnel tokens exclusively via systemd `LoadCredential` (`token_credential_name`, zero token exposure in `/proc/<pid>/cmdline` or env vars), preserves unrelated rules, keeps `http_status:404` catch-all last, supports `--retire-orphans`, and enables `local_tunnel: true` on colocated Connect deployments.
- R006: `internal/health` reports live readiness for Cloudflare tunnel connectors, Caddy leaf cert expiry, Connect 24-hour gateway cert restart window, Authelia, `bench-proxy`, `bench-egress`, and `bench-provisioner`.

## Architecture & Technical Constraints

- Keep `anvil-bench proxy` bound to loopback `127.0.0.1:18470` with `IPAddressDeny=any` / `IPAddressAllow=localhost`.
- Never allow `bench-egress` to read `/etc/anvil-bench/proxy` or connect to `control.sock` or `provision.sock`.
- Default `egress.transport` to `"unix-socket"` with an in-container loopback-to-UDS relay (avoiding bridge subnet allocation); keep `"host-bridge"` as an explicit opt-in transport.
- Default `egress.allow_direct_registries` to `false` (disabling the 44-domain direct `tls: skip` allowlist completely).
- Supply `cloudflared` tunnel tokens exclusively through systemd `LoadCredential` (`token_credential_name`); never pass tunnel tokens in CLI flags or environment variables.
- In `direct-acme` mode, set `trust_cf_connecting_ip_on_loopback` to `false` so spoofed headers cannot poison anonymous rate-limit buckets.
- Always keep `http.Handle` WebSocket upgrades restricted to the adapter-declared path prefix (e.g., `/chord`).

## Edge Cases & Failure Modes

- Empty `ALLOWED_PEER_IPS` refuses to start `anvil-bench egress`.
- DNS hostname resolving to one public IP and one private IP fails closed (never dials the public IP).
- Restarting `anvil-bench proxy` reloads persisted revocations from SQLite so revoked principals stay blocked across restarts.
- Missing or malformed `routes.json` returns fail-closed `403`/`404` without falling back to another user's bench.

## Acceptance Criteria

- When `anvil-bench proxy` receives valid, forged, replayed, wrong-host, and uninvited requests, then valid owner/collaborator requests receive Ed25519 `ari1` assertions while every invalid request returns `401`/`403`.
- When `control.sock` issues a targeted `revoke` for a live WebSocket, then only matching connections close immediately and reconnects fail until TTL expiry even after a proxy restart.
- When `anvil-bench egress` receives requests targeting private IPv4, metadata `169.254.169.254`, CGNAT `100.64.0.10`, ORCHIDv2 `2001:20::1`, IPv4-mapped IPv6 `::ffff:127.0.0.1`, port `22`, or an AAAA-only hostname, then every disallowed target is denied and valid public hostnames dial without bracketing DNS names in `Host`.
- When `internal/edge` renders Caddy JSON in `cloudflare` and `direct-acme` modes, then all 23 spoofed headers are deleted, sensitive log fields are filtered, and `direct-acme` disables `Cf-Connecting-Ip` loopback trust.
- When `edge` computes a Cloudflare diff for added and removed hosts, then unrelated host rules are preserved and `http_status:404` remains the final catch-all.

## Risks

- Enabling `local_tunnel` on an existing shared host affects all co-hosted Connect resources; require manifest backup and post-apply checks across sibling routes.
- Direct ACME `:443` exposes the host IP to L3/L4 traffic; document Cloudflare Tunnel as recommended for residential or lab deployments.
- Disabling the 44-domain direct `tls: skip` allowlist requires confirming all CLI tools honor `HTTP_PROXY`/`HTTPS_PROXY`/`NODE_USE_ENV_PROXY=1`.

## Rollout, Observability & Rollback

- Expose proxy, egress, tunnel, and certificate-expiry metrics through `internal/health` for the Operator Console.
- Emit structured JSON logs with destination-port and deny-reason fields (never raw tokens, cookies, or query strings).
- Rollback restores the prior Caddy/Connect manifest backup and leaves user volumes untouched.

## Decisions

- D001: Disable the 44-domain direct `tls: skip` allowlist entirely (`allow_direct_registries: false`) so 100% of guest public HTTP/HTTPS traffic traverses `anvil-bench egress` under uniform SSRF enforcement and logging.
- D002: Default guest-to-`bench-egress` transport is a Unix-socket forwarder (UDS) paired with an in-container loopback-to-UDS relay (avoiding host bridge subnet allocation and `tailscaled`), with `host-bridge` remaining an optional transport.
- D003: `anvil-bench edge` supplies `cloudflared` tunnel tokens exclusively via systemd `LoadCredential` (`0600` root-owned credential file; zero token exposure in `/proc/<pid>/cmdline` or environment variables).

## Features

### F001: Asymmetric SSO Authenticating Proxy

Deliver `anvil-bench proxy` handling `acai1` → `ari1` conversion, single-origin switching, invites, `admin_only` enforcement, and persisted live WebSocket revocation.

**Requirements:** R001, R002

### F002: Host-Local SSRF-Hardened Egress Proxy

Deliver `anvil-bench egress` isolated on its own UID with zero `tailscaled` dependency and strict public-unicast DNS-validated dialing.

**Requirements:** R003

### F003: Edge Rendering, Optional Cloudflare Publishing, and Health Probes

Deliver Caddy rendering, declarative Cloudflare Tunnel publishing with `local_tunnel: true`, direct ACME mode, and live edge/cert health probes.

**Requirements:** R004, R005, R006

## Tasks

### T201: Implement `anvil-bench proxy` core HTTP/WS handler and `acai1` to `ari1` signing

**Feature:** F001
**Priority:** critical
**Likely files:** internal/proxy/proxy.go, internal/proxy/switch.go, internal/proxy/proxy_test.go
**Dependencies:** None

Build the reverse proxy handler enforcing `internal/crypto` `acai1` verification, stripping `X-Anvil-Connect-Identity`, minting Ed25519 `ari1`, handling `/_anvil/{mine,switch,join}`, blocking direct invite/legacy prefixes, stripping upstream `Set-Cookie`, enforcing `admin_only`, and returning HTTP `202` via `provision.sock`.

**Acceptance criteria:**
- When a verified owner hits `/`, `/_anvil/mine`, or `/_anvil/switch/<id>`, then `bench-proxy` mints a valid `ari1` assertion bound to the target `sandbox_id` and preserves public `Host`.
- When an uninvited caller targets an `admin_only` route, sends a forged/replayed `acai1`, or upgrades a non-allowed WebSocket path, then the proxy rejects the request with `401`/`403`.

**Verification:**
- `go test ./internal/proxy/...` (covers 1, 2)

### T202: Implement `control.sock` live revocation and persisted reload

**Feature:** F001
**Priority:** critical
**Likely files:** internal/proxy/control.go, internal/proxy/control_test.go
**Dependencies:** T201

Add the `0600` Unix control socket supporting targeted `revoke` (`sub` / `sandbox_id`) and `reload`, persisting revocations into SQLite so restarts never silently clear active blocks, and handling `SIGHUP` route reloads.

**Acceptance criteria:**
- When `revoke` is sent for an active WebSocket's `sub` or `sandbox_id`, then matching sockets close immediately while unrelated sockets remain open.
- When `bench-proxy` restarts before TTL expiry, then persisted revocations continue blocking reconnects.

**Verification:**
- `go test ./internal/proxy/...` (covers 1, 2)

### T203: Implement `anvil-bench egress` host-local SSRF-hardened proxy

**Feature:** F002
**Priority:** critical
**Likely files:** internal/egress/proxy.go, internal/egress/filter.go, internal/egress/egress_test.go
**Dependencies:** None

Build the HTTP and `CONNECT` egress proxy defaulting to Unix-socket (UDS) transport with an in-container loopback-to-UDS relay (optional `host-bridge` supported; zero `tailscaled` dependency), enforcing `allow_direct_registries: false`, failing closed on empty `ALLOWED_PEER_IPS` in bridge mode, allowing only ports `80`/`443`, validating every resolved A/AAAA IP as public unicast, dialing the validated IP directly, and bracketing only literal IPv6 `Host` headers.

**Acceptance criteria:**
- When a permitted peer fetches a public HTTP/HTTPS target, then DNS validates all records and dials the validated IP with a properly formatted `Host` header (never bracketing DNS hostnames).
- When `ALLOWED_PEER_IPS` is empty, peer IP is unauthorized, port is not `80`/`443`, or any DNS record resolves to private/metadata/loopback/CGNAT/ULA/ORCHIDv2/IPv4-mapped IPv6, then the proxy fails closed.

**Verification:**
- `go test ./internal/egress/...` (covers 1, 2)

### T204: Implement hardened Caddy JSON renderer and edge TLS modes

**Feature:** F003
**Priority:** high
**Likely files:** internal/edge/caddy.go, internal/edge/caddy_test.go, deploy/caddy/README.md
**Dependencies:** None

Render deterministic Caddy JSON with `admin.disabled: true`, `grace_period: 15s`, filtered secret-free JSON logs, 23-header anti-spoof scrub, `h2c` vs HTTP/1.1 WebSocket split, `origin_proxy` path mux, and both `cloudflare` (`provided` TLS) and `direct-acme` (`:443`) modes.

**Acceptance criteria:**
- When Caddy JSON is rendered for both `cloudflare` and `direct-acme`, then `admin.disabled` is `true`, `grace_period` is `15s`, all 23 spoofed headers are deleted, and log filter strips headers and URIs.
- When `direct-acme` mode is rendered, then `trust_cf_connecting_ip_on_loopback` is forced `false` and invalid TLS config fails closed.

**Verification:**
- `go test ./internal/edge/...` (covers 1, 2)

### T205: Implement declarative Cloudflare Tunnel planner and `local_tunnel` config

**Feature:** F003
**Priority:** high
**Likely files:** internal/edge/cloudflare.go, internal/edge/local_tunnel.go, internal/edge/cloudflare_test.go, deploy/cloudflare/README.md
**Dependencies:** T204

Derive DNS CNAMEs and tunnel ingress rules from the unified manifest (`caPool`, `noTLSVerify: false`, `originServerName`, systemd `LoadCredential` via `token_credential_name`, preserving unrelated rules, `http_status:404` catch-all last, `--retire-orphans`), and emit colocated Connect configs with `local_tunnel: true`.

**Acceptance criteria:**
- When a host is added or removed against a fixture Cloudflare state, then unrelated ingress rules are preserved, `http_status:404` stays last, and removed hosts retire only with `--retire-orphans`.
- When a host falls outside the declared zone or `noTLSVerify` would be enabled, then planning fails closed.

**Verification:**
- `go test ./internal/edge/...` (covers 1, 2)

### T206: Implement edge, certificate, and daemon health probes

**Feature:** F003
**Priority:** medium
**Likely files:** internal/health/probes.go, internal/health/probes_test.go
**Dependencies:** T201, T203

Implement bounded read-only health probes reporting tunnel connectors, Caddy TLS leaf expiry, Connect gateway 24-hour cert restart window, Authelia readiness, and `bench-proxy`/`bench-egress`/`bench-provisioner` liveness.

**Acceptance criteria:**
- When fixture cert/daemon endpoints report healthy and expiring states, then `probes` returns exact seconds-to-expiry and structured status flags.
- When a probe hangs past its timeout or returns malformed data, then it reports unhealthy without blocking sibling probes.

**Verification:**
- `go test ./internal/health/...` (covers 1, 2)
