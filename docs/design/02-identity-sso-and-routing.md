# 02 — Identity, SSO, and Routing

Anvil Bench uses a two-hop asymmetric SSO chain so Anvil Connect's HMAC signing secret never crosses into guest containers.

## Two-Hop SSO Sequence

```mermaid
sequenceDiagram
    participant B as Browser
    participant C as Anvil Connect
    participant P as bench-proxy (host)
    participant G as Guest Bench (anvil.connect plugin)

    B->>C: HTTPS request to https://bench.example.test/
    C->>C: Verify session + active grant (member|admin)
    C->>P: Forward + X-Anvil-Connect-Identity: acai1.<b64>.<hmac>
    P->>P: Verify HMAC, host, method, target_sha256, TTL<=30s, single-use jti
    P->>P: Strip X-Anvil-Connect-Identity
    P->>P: Resolve target bench (owner or __Host-roam-target)
    P->>G: Forward (Host: bench.example.test) + X-Anvil-Roam-Identity: ari1.<b64>.<ed25519>
    G->>G: Verify Ed25519 with /etc/pi/roam-proxy.pub, sandbox_id, TTL, jti
    G->>B: Signed-in session (or 403 makes:"none" if uninvited)
```

### Hop 1 — Connect to `bench-proxy` (`acai1`)

Anvil Connect emits `X-Anvil-Connect-Identity` using format `acai1.<base64url-json>.<base64url-hmac-sha256-43>` (`max_ttl_seconds: 30`, `max_header_bytes: 2048`). `bench-proxy` verifies:

- Exact `Host` header (`bench.example.test`) and safe request target URL (rejecting `//`, `\`, `\0`, traversal encodings).
- Constant-time HMAC-SHA256 signature verification against the host-only `connect-identity.key`.
- Exact claim match on `v` (`1`), `iss` (`anvil-connect`), `kid`, `resource`, `host`, `method`, and `target_sha256`.
- Valid `role` (`member` or `admin`), timestamps (`iat <= now < exp <= iat + 30`, `exp <= session_exp`), `pg >= 1`, `sg >= 1`, hex-length bounds (`epoch` 64, `sid` 32, `jti` 32).
- Single-use replay cache over `jti` until `exp` (bounded at `50,000` entries).

`bench-proxy` unconditionally strips `X-Anvil-Connect-Identity` before forwarding upstream.

### Hop 2 — `bench-proxy` to Bench Runtime (`ari1`)

For the resolved target bench, `bench-proxy` signs `X-Anvil-Roam-Identity` using Ed25519 (`ari1.<base64url-json>.<base64url-ed25519-sig>`, `30s` TTL) and preserves `Host: bench.example.test` so upstream Content Security Policy headers match the public origin rather than loopback `127.0.0.1:8799`.

```json
{
  "v": 1,
  "sandbox_id": "alice",
  "sub": "human:<64-hex-principal>",
  "username": "alice",
  "role": "member",
  "iat": 1766680000,
  "exp": 1766680030,
  "jti": "0123456789abcdef0123456789abcdef"
}
```

### Runtime Verification (`anvil.connect` Plugin)

Each bench mounts or bakes a root-owned plugin directory (`/etc/pi/plugins/anvil-connect`) alongside non-secret `/etc/pi/sandbox.json` and the SPKI public key `/etc/pi/roam-proxy.pub`:

```json
{
  "sandbox_id": "alice",
  "owner_principal": "human:<64-hex-principal>",
  "owner_username": "alice",
  "public_origin": "https://bench.example.test"
}
```

The plugin registers provider `anvil-connect` (`/_pi-roam/sign-in/anvil-connect/`), verifies the Ed25519 signature, `sandbox_id` binding, clock bounds, and single-use `jti`, auto-signs in `owner_principal`, admits previously redeemed collaborators holding a live role, and returns `HTTP 403` (`makes: "none"`) for uninvited callers.

On Track A, `sandbox.json` sets `"admin_only": true`. Both `bench-proxy` and `anvil.connect` then enforce `sub === owner_principal && role === "admin"` strictly, reject cross-user `/_anvil/switch` requests, and disable `/_anvil/join` and `/redeem` invites with `HTTP 403`.

## Single-Origin Switching and Collaboration

Because all benches share `https://bench.example.test/`, cross-bench navigation uses a host-HMAC-signed cookie named `__Host-roam-target` (`HttpOnly; Secure; SameSite=Lax; Path=/`, format `hrt1.<base64url-json>.<hmac-sha256>`), bound to `sub`, `epoch`, `pg`, `target_sandbox_id`, and `exp`.

| Route | Behavior |
| --- | --- |
| `GET /_anvil/mine` | Clears `__Host-roam-target`, removes `pi.sign-in` from `localStorage`, and redirects to `/_pi-roam/sign-in/anvil-connect/` on the caller's own bench. |
| `GET /_anvil/switch/<sandbox_id>` | Sets `__Host-roam-target` for `<sandbox_id>`, clears `pi.sign-in`, and initiates SSO against the target bench (succeeds only for owner or redeemed collaborator; `403` otherwise). |
| `GET /_anvil/join/<sandbox_id>/<token>` | Sets `__Host-roam-target`, clears `pi.sign-in`, and redirects to `/_pi-roam/sign-in/anvil-connect/redeem?token=<token>` so an invited Connect user redeems the invite through `anvil-connect`. |
| Direct `/_pi-roam/invite/` and `/_p4/` | Blocked with `HTTP 403` at `bench-proxy` (unrelayed/legacy invite paths). |

Upstream `Set-Cookie` headers are stripped by `bench-proxy` so a guest container cannot overwrite or poison `__Host-roam-target` on the shared origin. `__Host-roam-target` itself is stripped from the `Cookie` header forwarded upstream.

## Live Revocation and Reload

`bench-proxy` listens on a private Unix control socket (`/run/roam-proxy/control.sock`, `0600`). Supported commands:

- `{"action":"revoke","filter":{"sub":"human:..."},"ttl_seconds":300}` — immediately terminates matching active `/chord` WebSockets and rejects reconnects in memory for `ttl_seconds`.
- `{"action":"revoke","filter":{"sandbox_id":"alice"},"ttl_seconds":300}` — terminates all active `/chord` WebSockets targeting that bench.
- `{"action":"reload"}` (or `SIGHUP`) — atomically reloads `/etc/roam-proxy/routes.json` and any persisted revocation file without dropping unrelated connections.

When revoking a user, always remove the route from `routes.json` and issue `control.sock` revocation before sending `SIGHUP` (do not rely on a plain `restart`, which clears in-memory revocations).

## Related Designs and Working Lab References

- Upstream edge, Authelia OIDC, and `acai1` origin handoff: [08 — Edge Ingress and Zero-Trust Identity Stack](08-edge-ingress-and-identity-stack.md).
- Visual switcher, invite UI, and operator revocation controls replacing raw `/_anvil/*` paths: [09 — Dedicated Frontend and Control API](09-frontend-and-control-api.md).

| Component | Repository | Source path(s) |
| --- | --- | --- |
| `bench-proxy` implementation | Fleet Ops Staging | `modern/services/pi-roam-proxy/proxy.mjs`, `modern/tests/test_pi_roam_proxy.mjs` |
| `anvil.connect` runtime plugin | Fleet Ops Staging | `modern/services/pi-roam-plugin/server.ts`, `modern/tests/test_pi_roam_plugin.mjs` |
| SSO wire contract | Fleet Ops Staging | `modern/config/pi-roam/sso-contract.json` |
| Connect `acai1` issuer | `fakoli/anvil-serving` | `connect/internal/browseridentity/`, `connect/internal/httpedge/` |
