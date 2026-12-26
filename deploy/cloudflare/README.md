# Cloudflare Named Tunnel & Colocated `local_tunnel` Configuration

Anvil Bench derives Cloudflare DNS CNAME records, Named Tunnel ingress rules, hardened `cloudflared` systemd credential wiring, and colocated Anvil Connect `local_tunnel` configuration directly from the unified deployment manifest (`internal/edge/cloudflare.go` and `internal/edge/local_tunnel.go`).

## Declarative Tunnel & DNS Planning

- **Zone boundary enforcement (fail closed):** Every managed host derived from `public_origin`, `identity.auth_origin` (in `bundled-connect` mode), and optional extra hosts must fall strictly inside `edge.cloudflare.zone_name` (for example, `bench.example.test` and `auth.example.test` inside `example.test`). Hosts outside the declared zone fail closed.
- **Verified local origin TLS:** Every managed ingress rule targets the loopback Caddy listener (`https://127.0.0.1:19443`) with `originRequest.caPool` set to an absolute CA bundle path, `originRequest.noTLSVerify` strictly `false`, and an explicit `originRequest.originServerName`. Any attempt to enable `noTLSVerify: true` fails closed.
- **Non-destructive diffing:** Unrelated existing tunnel ingress rules and DNS records are preserved untouched.
- **Catch-all ordering:** `http_status:404` is always emitted as the final catch-all ingress rule.
- **Safe orphan retirement (`--retire-orphans`):** Previously managed hosts removed from the manifest remain routed and are reported in `retained_orphans` by default. They are removed from tunnel ingress and DNS only when `RetireOrphans` (`--retire-orphans`) is explicitly enabled.

## Systemd `LoadCredential` Wiring

Anvil Bench never passes Cloudflare tunnel tokens in CLI flags (`--token`), `ExecStart`, or environment variables (`TUNNEL_TOKEN` / `EnvironmentFile`). Instead, `RenderCloudflaredSystemdUnit` wires systemd's `LoadCredential` directive to a root-owned `0600` credential file and passes `--token-file %d/<token_credential_name>` to `cloudflared`:

```ini
[Service]
Type=simple
User=cloudflared
Group=cloudflared
LoadCredential=cloudflare-tunnel-token:/etc/anvil-bench/edge/cloudflare-tunnel-token
ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate run --token-file %d/cloudflare-tunnel-token
```

- **Raw token guard:** `ValidateTokenCredentialName` rejects raw token-shaped values (JWTs, base64-encoded tunnel blobs starting with `eyJ`, long hex strings, or padding characters) so a secret can never be committed as `token_credential_name`.
- **Host file permissions:** Provision `/etc/anvil-bench/edge/cloudflare-tunnel-token` owned by `root:root` with mode `0600` outside any tracked repository.

## Colocated Anvil Connect (`local_tunnel: true`)

`BuildColocatedConnectConfig` emits the colocated Anvil Connect edge configuration with `local_tunnel: true` enabled by default so same-host traffic avoids bouncing out through Cloudflare Edge twice:

| Edge Mode | Default `local_tunnel` | `trust_cf_connecting_ip_on_loopback` |
| --- | --- | --- |
| `cloudflare` | `true` | Configurable (loopback peer only) |
| `direct-acme` | `true` | **Forced `false`** (fails closed on `true`) |

## Example Public-Safe Values

- Public workbench origin: `https://bench.example.test`
- Authelia OIDC origin: `https://auth.example.test`
- Cloudflare zone: `example.test`
- Local Caddy HTTPS origin: `https://127.0.0.1:19443`
- Local CA bundle path: `/etc/anvil-bench/edge/ca.crt`
- Systemd credential name: `cloudflare-tunnel-token`
- Systemd credential file (`0600`, `root:root`): `/etc/anvil-bench/edge/cloudflare-tunnel-token`
- Anvil Connect Unix ingress socket: `/run/anvil-connect/ingress.sock`
