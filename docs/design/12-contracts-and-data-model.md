# 12 — Contracts and Canonical Data Model

This document defines the canonical entity relationships, persistent SQLite/JSON schemas, and versioned wire contracts for Anvil Bench v1. Machine-readable JSON Schemas live under [`contracts/`](../../contracts/).

## Entity-Relationship Model

```mermaid
erDiagram
    PRINCIPAL ||--o{ PRINCIPAL_ALIAS : "maps legacy OIDC iss/sub"
    PRINCIPAL ||--o{ GRANT : "holds"
    PRINCIPAL ||--o| BENCH : "owns"
    PRINCIPAL ||--o{ ROUTER_KEY : "owns"
    PRINCIPAL ||--o{ ROUTER_APPROVAL : "requests"
    PRINCIPAL ||--o| MEMORY_DRAFT : "saves"
    BENCH ||--o{ INVITE : "issues"
    BENCH ||--o{ BENCH_COLLABORATOR : "enrolls"
    PRINCIPAL ||--o{ BENCH_COLLABORATOR : "joins"
    BENCH ||--|| VOLUME_RECEIPT : "mounts"
    VOLUME_RECEIPT ||--o{ BACKUP_SNAPSHOT : "snapshots"
    BENCH ||--o| SESSION_ROUTE : "routes"
    PRINCIPAL ||--o{ REVOCATION : "invalidates"
    BENCH ||--o{ AUDIT_EVENT : "emits"
    BENCH ||--o{ ANVIL_STATE_PROJECT : "hosts"
    ANVIL_STATE_PROJECT ||--o{ SWARM_BOARD : "coordinates"
    SWARM_POLICY ||--o{ SWARM_BOARD : "governs"
    ROLE_SPEC ||--o{ SWARM_MEMBER : "configures"
    SWARM_BOARD ||--o{ SWARM_MEMBER : "enrolls"
    SWARM_BOARD ||--o{ BOARD_POST : "records"
```

## Control-Plane Databases (Single-Writer `SQLite WAL` per UID)

Each privileged service owns its own single-writer SQLite WAL database (`0600` in a `0700` owned directory). Unsafe WAL mounts (`virtiofs`, `nfs`, `cifs`, `9p`, `fuse.sshfs`, `fuse.s3fs`, `fuse.gcsfuse`, `fuse.rclone`, `glusterfs`, `ceph`, `lustre`, `afs`, `ocfs2`, `gfs2`, `vboxsf`, `prl_fs`) are rejected before writable startup.

- **`bench-provisioner` (`root`):** `/var/lib/anvil-bench/provisioner/control.db` (`SchemaVersion = 3`, sole writer; `bench-api` communicates over scoped `0660 root:bench-api` `/run/anvil-bench/api-bridge/admin.sock`).
- **`bench-proxy` (`bench-proxy`):** `/var/lib/anvil-bench/proxy/revocations.db` (standalone FK-free revocation journal supporting nullable `sub` and `sandbox_id`).
- **`anvil.swarm` (guest UID `1000`):** `/sandbox/data/d/anvil-swarm/swarm.db` (Node `node:sqlite` WAL store for persistent boards, posts, members, policy, latches, and wake dedup keys).

| Table | Key fields | Invariants |
| --- | --- | --- |
| `principals` | `principal_id` (PK, `human:<64-hex>`), `username`, `email`, `role`, `protected`, `password_setup_requested`, `disabled`, `created_at` | Immutable opaque principal identity; usernames are display/routing labels only. |
| `principal_aliases` | `issuer`, `subject` (PK composite), `principal_id` (FK), `active` | Decouples internal `principal_id` from external IdP `iss`/`sub` so future Authelia → native auth or Pocket ID migration never breaks grants, volumes, or memory banks. |
| `grants` | `principal_id` (FK), `service`, `role`, `granted_at` | Tracks service/bench grants persisted alongside Connect state. |
| `channel_invites` | `invite_id` (PK), unique (`sandbox_id`, `channel_id`, `principal_id`), `channel_access`, `created_at`, `expires_at` | Named grants in Unix seconds, filtered on expiry and deleted on revocation. The provisioner owns writes. No link or collaborator row. |
| `invites` | `invite_id` (PK), `sandbox_id`, `token_sha256`, `label`, `created_at`, `expires_at`, `max_uses`, `uses`, `revoked_at` | Stores SHA-256 token digests only (never raw invite tokens). |
| `bench_collaborators` | `sandbox_id`, `principal_id`, `role`, `redeemed_at` | Authoritative redeemed collaborator list synced to `routes.json`. |
| `router_keys` | `key_id` (PK), `owner_principal`, `prefix`, `key_sha256`, `allowed_models_json`, `revoked_at` | Stores SHA-256 digests only; plaintext returned once on creation. |
| `router_approvals` | `approval_id` (PK), `principal_id`, `requested_models_json`, `status`, `decided_by`, `decided_at` | Operator Console approval queue separated from personal Router API Keys. |
| `memory_drafts` | `owner_principal` (PK), `content`, `updated_at` | Server-backed personal memory review drafts. |
| `benches` | `sandbox_id` (PK, `1..48`, `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$`), `owner_principal` (UNIQUE FK), `track` (`operator`\|`guest`), `workspace_name`, `port`, `phase`, `image_digest`, `memory_attached`, `memory_bank_id`, `updated_at` | `sandbox_id` is permanently bound to `owner_principal` (never reassigned after revocation); leading alphanumeric rejects `"."` and `".."`. `workspace_name` enforces `<= 19` chars (`g-<sha256[:12]>` when hashed). |
| `volume_receipts` | `sandbox_id` (PK FK), `volume_name`, `fs_uuid` (UNIQUE), `image_path`, `mount_target`, `size_bytes`, `inode_limit`, `owner_principal` | Defaults to `17179869184` bytes (`16 GiB`) and `524288` inodes; `root_owner=1000:1000`, `nosuid,nodev` enforced on mount. |
| `backup_snapshots` | `snapshot_id` (PK), `sandbox_id` (FK), `method` (`xfs-reflink`\|`restic`\|`borg`), `created_at`, `verified_at`, `size_bytes`, `checksum`, `status` | Records only crash-consistent snapshots (`fsfreeze` + reflink or mounted-tree backup; raw mounted `.ext4` copies forbidden). |
| `revocations` | `id` (PK), `sub` (nullable), `sandbox_id` (nullable), `expires_at`, `reason` | Stored in `bench-proxy`'s standalone FK-free `revocations.db` (`CHECK (sub IS NOT NULL OR sandbox_id IS NOT NULL)`). |
| `audit_events` | `seq` (PK autoincrement), `at` (UTC RFC3339 `Z`), `actor`, `action`, `sandbox_id` (no FK), `outcome`, `detail_json` | Secret-scrubbed append-only audit stream (redacting `acai1`, `ari1`, `hrt1`, `csrf1`, `__Host-anvil-csrf`, `passphrase`, join tokens, URL userinfo). |

### Durable Ownership Mirror (`owners.json`)

Maintained atomically (`0600 root:root`) alongside `volume_receipts` as a self-describing recovery record in case `control.db` is rebuilt:

```json
{
  "schema": "anvil-bench-owners/v1",
  "owners": {
    "alice": "human:<64-hex-principal>"
  }
}
```

## Persistent Bot Swarm & Anvil State Data Model

Mirrors `contracts/swarm-board.v1.json` (stored in Chord SQLite per bench and surfaced via `bench-api`):

| Entity | Required fields | Constraints |
| --- | --- | --- |
| `RoleSpec` | `roleId`, `title`, `source`, `instructions`, `tools`, `workspaceMode`, `model`, `budget`, `wakeOn`, `memoryScope` | `workspaceMode`: `inherit` \| `branch` \| `share`. `memoryScope`: `swarm` \| `project`. `instructions` max `64,000` chars. |
| `RoleBudget` | `allowedProviders`, `maxTokens`, `onLimit` | `maxTokens >= 0` (`0` = inherit policy). `onLimit`: `pause` \| `fallback-local`. |
| `PolicyConfig` | `defaultModel`, `allowedProviders`, `meteredProviders`, `requireOptInForMetered`, `maxWorkers`, `defaultOnLimit` | `maxWorkers` in `1..64` (default `4`). `requireOptInForMetered` defaults to `true`. |
| `SwarmMember` | `name`, `roleId`, `roleTitle`, `roleSource`, `conversation`, `workspaceMode`, `worktreePath`, `model`, `budget`, `tokensUsed`, `paused`, `fallbackActive`, `archived`, `joinedAt` | `name` 1–32 chars; `conversation` links directly to `pi.sessions` transcript tab. |
| `BoardPost` | `seq`, `at`, `from`, `kind`, `body`, `mentions`, `requestId` | Append-only (`seq` monotonic from `1`); `kind`: `message` \| `brief` \| `decision` \| `review` \| `budget` \| `system`; idempotent on `requestId`. |
| `AnvilStateLink` | `projectId`, `prdId`, `revision`, `openDecisions`, `readyTasks`, `activeClaims`, `lastEventSeq` | Read-projected from `$ANVIL_RS_HOME` via `anvil-rs web` API v2. |

## Machine-Readable Contract Schemas

| Schema file | Purpose |
| --- | --- |
| [`contracts/bench-manifest.schema.json`](../../contracts/bench-manifest.schema.json) | Unified deployment manifest (`cloudflare` / `direct-acme`, Caddy, Connect/Authelia, storage ceilings, egress bridge, backup policy, AI engines). |
| [`contracts/sso-contract.v1.json`](../../contracts/sso-contract.v1.json) | Wire contract for `acai1`, Ed25519 `ari1`, `__Host-roam-target` (`hrt1`), proxy routes, and `/etc/pi/sandbox.json`. |
| [`contracts/control-api.v1.json`](../../contracts/control-api.v1.json) | Request/response schemas for `bench-api` user, state, swarm board, admin, and health endpoints. |
| [`contracts/swarm-board.v1.json`](../../contracts/swarm-board.v1.json) | Canonical schema for `RoleSpec`, `RoleBudget`, `PolicyConfig`, `SwarmMember`, `BoardPost`, `SwarmBoard`, and `AnvilStateLink`. |

## Wire Security Invariants

- **`acai1` verification standard:** One shared Go verifier package (`internal/crypto`) eliminates the 5 drifting lab implementations—enforcing exact constant-time HMAC-SHA256, `<= 30s` TTL, canonical target SHA-256, consistent clock-skew policy (`±5s` max), and **fail-closed bounded JTI replay protection** (returning `503` on saturation—never silent FIFO eviction or unbounded maps).
- **`ari1` Ed25519 assertion:** `30s` TTL bound strictly to `sandbox_id`, `sub`, `username`, `role`, and single-use `jti`; guest verifies using read-only `/etc/pi/roam-proxy.pub`.
- **`__Host-roam-target` (`hrt1`):** `HttpOnly; Secure; SameSite=Lax; Path=/`, bound to `sub`, `epoch`, `pg`, `target_sandbox_id`, and `exp`. Stripped before upstream forwarding; upstream `Set-Cookie` headers stripped on responses.
- **Canonical timestamps & JSON:** UTC RFC 3339 timestamps ending in `Z`; reject unknown fields on mutating API requests (`DisallowUnknownFields`).

### Control store upgrade

Schema v4 adds a checked `channel_access` column. Existing invitations retain posting and agent access, their original identity and their expiry. Indefinite grants use the last RFC 3339 second internally and expose `until_revoked` to clients.

Schema v3 adds the channel invite table and recipient index. The provisioner upgrades v2 on open using the idempotent schema inside its immediate transaction. The v1 rebuild also reapplies the current schema. Back up the control store before upgrading. Older binaries refuse a newer schema. Rollback requires restoring a compatible snapshot.
