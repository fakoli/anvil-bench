# 03 — Provisioning and Lifecycle

Granting or revoking access in Anvil Connect (via either the Connect Web UI or CLI) drives the full bench lifecycle automatically without manual per-user playbooks.

## Dual-Trigger Provisioning

`bench-provisioner` runs as a root-owned host daemon (`anvil-pi-roam-provisioner.service`) with two complementary triggers:

| Trigger | Latency | Behavior |
| --- | --- | --- |
| Background reconciler | `60s` interval | Polls Anvil Connect's authoritative grant roster (`application_roles.roster`), reconciles active grants against `/etc/roam-proxy/routes.json`, enrolls personal memory keys when ready, and cuts off revoked grants. |
| On-demand Unix socket | Immediate first visit | Listens on `/run/pi-roam-provisioner/provision.sock` (`0660 root:roam-proxy`). When a verified same-site caller hits `GET /`, `GET /_anvil/mine`, or `GET /_pi-roam/sign-in/anvil-connect/` with no owned route, `bench-proxy` sends `{"action":"ensure","sub":"human:..."}`. The provisioner re-verifies the principal against Connect's roster (never trusting socket callers blindly), queues single-flight provisioning, and `bench-proxy` returns `HTTP 202` with a strict-CSP auto-refreshing setup page (`3s` refresh) or JSON `{"status":"provisioning","retry_after":3}`. |

Ungranted principals fail closed (`404`). Cross-site requests and WebSocket upgrades never trigger on-demand provisioning.

## Privilege Separation

`bench-provisioner` retains `root` strictly for loop-backed ext4 creation/mounting, systemd mount units, and `0600 root:root` secret custody. Subprocesses that call OpenShell, `systemctl --user`, or `anvil-serving router keys create` execute with dropped privileges as the unprivileged host runtime user (`uid`/`gid` `1000`).

## Lifecycle State Transitions

| Event | Immediate effect | Within 60s reconciler (or first visit) | Data impact |
| --- | --- | --- | --- |
| New `member` or `admin` grant | Authoritative Connect store records resource + role. | Creates `16 GiB` ext4 volume (if absent), builds per-bench offline identity layer, mints scoped router key, auto-enrolls personal Hindsight bank + key (retried if deferred), creates OpenShell workspace/providers/sandbox, starts loopback forward unit, registers route, sends `SIGHUP` to `bench-proxy`. | Fresh `16 GiB` persistent volume created and recorded in `owners.json`. |
| Grant removed (`No access`) or account disabled | Connect bumps user `generation` and invalidates active sessions (`401`/`403` at edge). | Sends `control.sock` `revoke` for `sub` and `sandbox_id` (300s TTL), disables/stops forward unit and stops OpenShell sandbox, removes route, reloads `bench-proxy` via `SIGHUP`. | Volume, `owners.json` entry, keys, and Hindsight bank are preserved. |
| Grant re-enabled | Connect allows sign-in again. | Starts existing forward unit and OpenShell sandbox, re-registers route, reloads `bench-proxy`. | All files and user-installed software remain intact. |
| Guest `member` ↔ `admin` | Connect invalidates active session; next `ari1` carries updated `role`. | Guest remains inside its own isolated sandbox; never gains access to Track A host-native operator bench. | None. |
| Pinned host-native operator `admin` → `member` | Connect invalidates active session. | Cuts active `/chord` sessions, removes `admin_only: true` route (leaving Track A `:8461` running), and provisions/routes an isolated guest sandbox on the following pass or first visit. | Track A untouched; guest gets its own volume. |
| Pinned host-native operator `member` → `admin` | Connect invalidates active session. | Cuts guest `/chord` sessions, stops guest sandbox, restores `admin_only: true` route to `127.0.0.1:8799`. | Guest volume preserved. |
| Base image or `policy.yaml` update | No automatic interruption. | 60s reconciler deliberately skips restarting running sandboxes; run `--upgrade-existing` explicitly during a planned window. | Recreates container from new image while keeping `/sandbox/data` intact. |

## Safety Guardrails and Ceilings

| Guardrail | Default | Purpose |
| --- | --- | --- |
| Single-flight lock | `/etc/anvil-pi-roam-guests/.provision.lock` | Serializes concurrent socket and reconciler mutations. |
| Durable ownership registry | `/etc/anvil-pi-roam-guests/owners.json` + volume receipts | Prevents revoked `sandbox_id` values from ever being reassigned to a different principal. |
| Guest sandbox cap | `max_sandboxes = 16` | Bounds total host CPU/RAM footprint (Track A host-native route does not count against this cap). |
| Storage free-space floor | `24 GiB` minimum free on `/data` | Refuses new ext4 image allocation before exhausting host disk. |
| Loopback port pool | `18473`–`18999` | Deterministic allocation excluding reserved ports (`8799`, `8461`, `17670`, `17671`, `18469`, `18470`, `18471`, `18472`, `30345`). |
| Workspace name cap | `<= 19` chars | Uses `guest-<sandbox_id>` when short; hashes longer IDs deterministically to `g-<sha256[:12]>` to satisfy OpenShell `0.1.6-guest.1`. |
| Credential rotation tracking | `provider-state/<sandbox_id>.json` (SHA-256 digests only) | Detects rotated router or memory keys and updates OpenShell providers without storing raw secrets in state files. |

## Memory Auto-Enrollment

When `auto_enroll_memory` is enabled and no local user memory key file exists yet, the provisioner invokes Anvil Connect's governed enrollment commands (`users memory` and `users memory-key`). If enrollment is temporarily deferred (for example, before a user's first OIDC login completes), sandbox provisioning still succeeds with inference enabled, and subsequent 60-second reconcile passes retry memory enrollment and attach the `anvil-pi-roam-memory` provider automatically.

## Related Designs and Working Lab References

- Real-time SSE provisioning stages and UI-driven user/fleet actions: [09 — Dedicated Frontend and Control API](09-frontend-and-control-api.md).
- Onboarding polish (`G03`, `G10`) and unified installer (`G01`): [10 — Production Gaps and Roadmap](10-production-gaps-and-roadmap.md).

| Component | Repository | Source path(s) |
| --- | --- | --- |
| `bench-provisioner` daemon | Fleet Ops Staging | `modern/services/pi-roam-provisioner/provisioner.py`, `modern/playbooks/pi-roam-provisioner.yml` |
| Provisioner unit tests | Fleet Ops Staging | `modern/tests/test_pi_roam_provisioner.py` |
| Connect grant roster & memory CLI | `fakoli/anvil-serving` | `anvil_serving/connect/application_roles.py`, `user_memory.py`, `user_memory_key.py` |
