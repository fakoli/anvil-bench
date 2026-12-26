# Hardened Caddy Edge Configuration

Anvil Bench renders a static, deterministic Caddy v2 JSON configuration from `internal/edge/caddy.go` rather than maintaining hand-edited Caddyfiles. Running Caddy under its own dedicated `edge` OS user preserves Anvil Connect's `GatewayUID != EdgeUID` `SO_PEERCRED` boundary and `h2c` header normalization.

## Security Controls

- **Disabled admin API:** `admin.disabled` is always `true` so no local process can mutate routes or TLS state at runtime.
- **Finite graceful shutdown:** `apps.http.grace_period` defaults to `"15s"` so long-lived WebSocket tunnels drain cleanly within systemd's `TimeoutStopSec=20s`.
- **Secret-free JSON access logs:** Uses Caddy's `filter` log encoder wrapping `json` to delete `headers`, `request>headers`, `resp_headers`, `request>uri`, `uri`, and explicit sensitive header fields (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-Api-Key`, `X-Anvil-Connect-Identity`, `X-Anvil-Roam-Identity`).
- **Protocol split (`h2c` vs. HTTP/1.1 WebSocket):** Ordinary HTTP requests forward to Anvil Connect's `ingress.sock` over `h2c` (`["h2c", "2"]`). WebSocket upgrades (`Connection: upgrade` and `Upgrade: websocket`, case-insensitive) use HTTP/1.1 (`["1.1"]`) and are strictly restricted to the adapter-declared path prefix (default `/chord` and `/chord/*`).
- **Loopback `origin_proxy` identity gating:** `anvil_connect_origin_proxy` binds strictly to loopback (`127.0.0.1` or `::1`) and deletes `X-Anvil-Connect-Identity` by default (`preserve_identity: false`) unless a route explicitly opts in with `preserve_identity: true`.

## Edge TLS Modes

| Mode | Default Listen | TLS Strategy | `trust_cf_connecting_ip_on_loopback` |
| --- | --- | --- | --- |
| `cloudflare` | `127.0.0.1:19443` | Static `provided` leaf cert/key (`load_files`); `automatic_https` disabled. | Optional (loopback peer only) |
| `direct-acme` | `:443` | Automated ACME (`tls.automation.policies`) for declared hosts. | **Forced `false`** (fails closed on `true`; `Cf-Connecting-Ip` stripped) |

In `cloudflare` mode, `tls.cert_file` and `tls.key_file` must be non-empty absolute paths without parent traversal, and the edge listen address must bind a loopback IP. In `direct-acme` mode, `tls.cert_file` and `tls.key_file` must be empty and the listen port must be `443`.

## Exact 23-Header Anti-Spoof Scrub List

Every inbound edge request passes through the anti-spoof scrub handler before any upstream forwarding. Caddy deletes all 23 client-supplied headers below and then sets `X-Forwarded-For` to `{http.request.remote.host}`:

1. `Cf-Access-Jwt-Assertion`
2. `Forwarded`
3. `Remote-Email`
4. `Remote-Groups`
5. `Remote-Name`
6. `Remote-User`
7. `Tailscale-User-Login`
8. `X-Amzn-Oidc-Data`
9. `X-Amzn-Oidc-Identity`
10. `X-Anvil-Connect-Identity`
11. `X-Anvil-Connect-User`
12. `X-Anvil-Roam-Identity`
13. `X-Auth-Request-Email`
14. `X-Auth-Request-Groups`
15. `X-Auth-Request-Preferred-Username`
16. `X-Auth-Request-User`
17. `X-Forwarded-For`
18. `X-Forwarded-Host`
19. `X-Forwarded-Port`
20. `X-Forwarded-Proto`
21. `X-Goog-Authenticated-User-Email`
22. `X-Goog-Authenticated-User-Id`
23. `X-Real-IP`

In `direct-acme` mode, a follow-up `headers` handler additionally deletes `Cf-Connecting-Ip` so direct internet clients cannot spoof rate-limit buckets.

## Example Origins and Loopback Targets

- Public workbench origin: `https://bench.example.test`
- Authelia OIDC origin: `https://auth.example.test` (upstream `127.0.0.1:9091`)
- Anvil Connect Unix ingress socket: `/run/anvil-connect/ingress.sock`
- Loopback `origin_proxy` targets: `127.0.0.1:18468` (`bench-api`) and `127.0.0.1:18470` (`bench-proxy`)
