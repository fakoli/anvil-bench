# 14 — v1 Foundational to First-Customer MVP Roadmap

## Developer preview and release checklist

The [channel guide](../guide.md) describes the current product. The original phase map below is a design baseline. It does not establish production readiness.

In an isolated Chrome trial, two test identities used separate channel daemons and the Go control plane. They switched benches, shared a single channel, brought a specialist, posted both ways and revoked access. Two approved example projects completed four final tasks across isolated and shared modes. An eight-point task required splitting and fresh approval. A later five-task draft remained unapproved. These exercises used test provisioning and a local model.

Before opening a deployment to production users, collect evidence for these remaining journeys.

- [ ] Enroll real accounts through SSO, verify mail, sign-out, credential lifecycle and revocation on real guests. Keep a second personal bench per identity as a future product decision.
- [ ] Build the guest image with project dependencies and test policy, storage quotas, model access and the embedded desktop on a fresh machine.
- [ ] Verify backup and restoration with linked worktrees, grant expiry, service restarts, fleet upgrades and rollback.
- [ ] Exercise an operator-supplied checkout and a vision-capable local route with a real image. Remote publication remains a separate owner action.
- [ ] Observe overlapping eligible tasks from Chrome on isolated branches. Shared mode deliberately serializes work.
- [ ] Check status claims against Anvil events and verify that downstream tests import the delivered module. The model can report work prematurely or generate a second implementation.

## Production readiness PRDs

All five PRDs are approved for planning. Host recovery depends on 1A–1C, and release qualification depends on host recovery. The targets below still require live verification. Implementation and offline tests for 1A–1C can run in parallel. Live tests run in order. For each mode, run T1012 → T1107 → T1209 → T1306. Use a different disposable pair for each authority. Keep the authority and subjects from T1012 when starting with fresh guest storage. Never transfer identities between authorities.

### Evidence required for each run

- T1012 defines a versioned report shared by the later live checks. Record the build and image digests, mode, stable logical authority ID, two pseudonymous subject and owner bindings, provider versions, policy, configuration version, model route, context and concurrency limits. Include step times, outcomes, prerequisite report IDs and a redacted reference to private evidence. Keep the bindings private. A rebuilt authority must prove continuity with its original identity. For each mode, track three separate denial cases alongside the pair. Before the host snapshot, record a valid invitation, a distinct unexpired grant and a separate enabled test subject with a Bench grant. Record the issuing authority, pseudonymous subject, object ID, initial state, expiry where relevant and journal sequence for each. Record the corresponding change or expiry and observed denial after capture.
- T1209 and T1306 record the snapshot ID, cutoff, time of declared loss, last recovered durable transaction and timestamp, excluded later writes and completion of authenticated write and readback. Measure data loss from the last recovered durable transaction to declared loss. Measure downtime from declared loss through the first successful write and readback for each required bench, using the last completion for a host. Both checks and T1407 reject missing measurements, unset limits and results exceeding the owner’s limits.
- Each live verifier must check every acceptance criterion of its PRD and reject missing steps. Record packaging time, start and completion in UTC. A run must follow packaging of the exact candidate and finish by the verdict. Reports expire after seven days. The shared validator rejects missing limits, expired evidence, clock inversions or changes to the candidate and its declared inputs. Recheck age at the verdict. T1407 requires two complete ordered chains for the same release, one for each mode. Tests for the verifiers must include incomplete and mismatched reports.

| Order | PRD | What proves it works | Release criteria |
| --- | --- | --- | --- |
| 1A | [Real SSO](../../prds/bench-production-sso.md) | Enroll, sign in, recover access and sign out on both a fresh bundled installation and an existing shared authority. Revoke access during a live session. | WebAuthn or member TOTP, verified recovery, immediate denial and stream closure within 5 seconds |
| 1B | [Guest provisioning](../../prds/bench-guest-provisioning.md) | Open a real desktop, run a project and retain the same files across restarts, upgrade and rollback. | 4 simultaneous cold starts within 60 seconds each. Projects on after checks pass |
| 1C | [Single-bench backup and restore](../../prds/bench-backup-restore.md) | Restore one member from a scheduled backup, save work and reopen it after restart while a second member keeps working. | At most 1 hour lost, restored in 30 minutes. Owner-held recovery credentials |
| 2 | [Full-host recovery](../../prds/bench-host-recovery.md) | Rebuild without the original host, reconcile current access, then create and use a new backup. Repeat for both identity setups. | At most 1 hour lost, recovered in 4 hours including the operator desktop. Reconnect inference and external memory |
| 3 | [Release qualification](../../prds/bench-release-qualification.md) | Verify the pinned build, collaboration, vision, real worker overlap, downstream tests, operational alerts and rollback. | 4 members over 24 hours, 99.5% availability, real images on `llm.primary`, 4 isolated workers or 1 shared |

### How to accept the work

1. Recheck task scores after edits and obtain approval for any new revision in Anvil. Split anything above five Fibonacci points and review the revised tasks before starting.
2. Run offline checks first. Live work requires a separately authorized staging environment and test records. Keep actual account details, credentials, host names and evidence outside the public repository.
3. For each recovery drill record the selected snapshot, the last durable change recovered and elapsed time from declared loss to a successful authenticated write and readback. Compare those measurements with the agreed limits. A checksum or a green health indicator alone cannot pass the drill.
4. Review the evidence for the exact candidate before changing its release status. Approval of a PRD does not authorize production cutover.

## Original phase plan

## Phase-to-PRD Map

```mermaid
flowchart LR
    P0["Phase 0: Foundation\nPRD: bench-foundation"] --> P1["Phase 1: Edge & Egress\nPRD: bench-edge-and-egress"]
    P1 --> P2["Phase 2: Runtime & Storage\nPRD: bench-runtime-and-storage"]
    P2 --> P3["Phase 3: State & Swarm Board\nPRD: bench-state-and-swarm"]
    P3 --> P4["Phase 4: Web Frontend & API\nPRD: bench-web-mvp"]
    P4 --> P5["Phase 5: First-Customer MVP\nRelease Gate"]
```

| Phase | PRD | Primary deliverables | Exit milestone |
| --- | --- | --- | --- |
| **0 — Foundation** | [`bench-foundation`](../../prds/bench-foundation.md) | Go module, `cmd/anvil-bench` CLI, `contracts/` schema validator, interactive `anvil-bench init` TUI (`--yes`, `--dry-run`, `--json`), canonical `acai1`/`ari1`/`hrt1` crypto package, 4-UID systemd hardening templates, SQLite WAL DB + `PrincipalAlias`. | Empty-host `anvil-bench init --dry-run` validates cleanly; canonical crypto & schema unit tests green. |
| **1 — Edge & Host-Local Egress** | [`bench-edge-and-egress`](../../prds/bench-edge-and-egress.md) | `anvil-bench proxy`, `anvil-bench egress` (dedicated UID, `InaccessiblePaths`, host-local bridge/UDS removing `tailscaled`, public-unicast DNS SSRF filter), Caddy renderer (`SO_PEERCRED` + `h2c` + 23-header scrub), optional Cloudflare Tunnel (`local_tunnel` enabled) & direct ACME `:443`, Connect/Authelia integration. | Unauthenticated requests fail closed (`401`); SSRF suite blocks private/metadata/tailnet/IPv4-mapped IPv6; zero `tailscaled` dependency on guest egress. |
| **2 — Stateful Runtimes & Storage** | [`bench-runtime-and-storage`](../../prds/bench-runtime-and-storage.md) | `SandboxBackend` + OpenShell v1 driver, `anvil-bench provisioner` (60s roster + `provision.sock`, privilege drop, `owners.json`, `--upgrade-existing`), `16 GiB / 524,288`-inode ext4 manager + crash-consistent backup/restore (`fsfreeze` + XFS reflink / mounted `restic`), `PiRoamRuntime` two-layer images (Rust/Zig/Pixi/Chrome/`uv`/`gh`), `anvil.connect` plugin, Track A operator pairing. | Fresh guest boots with all pinned toolchains, persists `npm`/`uv`/`cargo` installs across restart + `--upgrade-existing`, and passes backup restore drill. |
| **3 — Anvil State RS & Persistent Bot Swarm** | [`bench-state-and-swarm`](../../prds/bench-state-and-swarm.md) | Bundled `anvil-rs` CLI + 12 MCP tools + persistent `$ANVIL_RS_HOME` on `/sandbox/data`, `anvil.swarm.{role,board,policy}` Chord Kinds, `@earendil-works/pi-durable` persistent bot worker extension + git worktrees + budget guardrails (`pause`/`fallback-local`), `anvil.state` role inheritance (`@prd-lead`, `@implementer`, `@verifier`, `@monitor`), durable `@mention` wakeups + `board.jsonl` replay, `internal/swarmbridge`. | Live persistent bot swarm claims an `anvil-rs` task in an isolated worktree, coordinates exclusively via `@mention` posts on `anvil.swarm.board`, enforces token caps, and survives restart. |
| **4 — Dedicated Frontend & MVP Launch** | [`bench-web-mvp`](../../prds/bench-web-mvp.md) | `anvil-bench api` (`127.0.0.1:18468`, per-resource HMAC key, CSRF, SSE streams), standalone `web/` production build embedded via `embed.FS` (Launcher, SSE setup, Switcher/Invites, **State/PRD & Agent Message Board UI**, Operator Console with Create User & Fleet Ops), full 2-user qualification + browser check. | Desktop (`1280×800`) + mobile (`390×844`) live verification green, strict CSP, zero overflow, `anvil-review` `Approve`. |

## First-Customer MVP Release Gate Checklist

Before onboarding external or paying first customers on **Anvil Bench v1.0**:

- [ ] **Turnkey install:** Fresh Linux `amd64` host bootstraps from one `anvil-bench init` command (no ad-hoc multi-playbook stitching or Tailscale requirement for guest data paths).
- [ ] **Zero known privilege leaks:** Per-resource `0600` HMAC keys (no shared `gateway.env`), `bench-egress` on its own isolated UID with `InaccessiblePaths`, `bench-proxy` locked to `IPAddressDeny=any`, and canonical fail-closed `acai1`/`ari1`/`hrt1` verification.
- [ ] **UI-first onboarding:** Operator creates a new customer account directly in the Operator Console (`POST /api/v1/admin/users`), customer completes password/passkey setup, watches live SSE provisioning steps, and opens a ready `16 GiB` stateful bench with Rust, Zig, Pixi, Headless Chrome, `uv`, `gh`, Node, Python, C/C++, and SSRF-safe internet.
- [ ] **Collaboration & switching:** Owner shares an invite link via the Switcher/Invite Hub, guest collaborates with `roam:member` isolation, and revocation terminates live `/chord` WebSockets immediately without deleting the user's `16 GiB` volume.
- [ ] **Anvil State + Persistent Bot Swarm:** Customer manages PRDs/tasks via `anvil-rs`, launches `@prd-lead`/`@impl-1`/`@verifier` persistent bots with role budgets, watches live `@mention` handoffs on the Agent Message Board, and inspects full transcript tabs.
- [ ] **Crash-consistent backup & restore:** Automated timer creates verified `fsfreeze`/reflink or mounted-tree `restic` snapshots for active `16 GiB` volumes, `control.db`, and Connect/Authelia state, proven by an isolated restore drill.
- [ ] **Verification & review:** Two-user isolation + SSRF qualification suite passing, desktop/mobile browser checks green, CI green, and independent `anvil-review` `Approve`.

## Post-MVP Backlog (v1.1 / v2)

Deferred cleanly outside the v1.0 critical path:

| Target | Item | Rationale |
| --- | --- | --- |
| **v1.1** | Replace `wstunnel` (`v10.7.1`) across Anvil Connect with pure Go `coder/websocket` + per-resource stream mux + `GetClientCertificate` live rotation | Removes 18 Rust processes, daily 23-hour gateway restarts, and `linux/amd64` lock-in across all shared fleet services. |
| **v1.1** | Automated zero-downtime Caddy leaf cert renewal & Connect gateway cert telemetry | Eliminates separate renewal playbooks and surfaced restart windows. |
| **v2.0** | `Firecracker` / `Kata` `SandboxBackend` driver + host UDS credential proxy | Needed before serving hostile untrusted internet tenants running unsandboxed Headless Chrome (`--no-sandbox`) on shared Linux kernels. |
| **v2.0** | Pluggable external OIDC (Pocket ID / enterprise) or native Go auth migrating via `principal_aliases` | Retires Authelia `users.yml` / SQLite schema-29 dual-authority glue without breaking existing `human:<64-hex>` principals or memory banks. |
| **v2.0** | Multi-node worker scheduler (`G08`) | Scales beyond single-host `max_sandboxes = 16` behind one edge/Connect control plane. |
