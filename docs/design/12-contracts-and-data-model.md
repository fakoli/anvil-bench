# 12 — Contracts and Canonical Data Model

This document defines the canonical entity relationships, persistent SQLite/JSON schemas, and versioned wire contracts for Anvil Bench v1. Machine-readable JSON Schemas live under [`contracts/`](../../contracts/).

## Entity-Relationship Model

```mermaid
erDiagram
    PRINCIPAL ||--o{ PRINCIPAL_ALIAS : "maps legacy OIDC iss/sub"
    PRINCIPAL ||--o{ GRANT : "holds"
    PRINCIPAL ||--o| BENCH : "owns"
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

## Control-Plane Database (`SQLite WAL`)

Stored under `/var/lib/anvil-bench/state/control.db` (`0600` in a `0700` owned directory). Unsafe WAL mounts (`virtiofs`, `nfs`, `cifs`, `9p`) are rejected before writable startup.

| Table | Key fields | Invariants |
| --- | --- | --- |
| `principals` | `principal_id` (PK, `human:<64-hex>`), `username`, `disabled`, `created_at` | Immutable opaque principal identity; usernames are display/routing labels only. |
| `principal_aliases` | `issuer`, `subject` (PK composite), `principal_id` (FK), `active` | Decouples internal `principal_id` from external IdP `iss`/`sub` so future Authelia → native auth or Pocket ID migration never breaks grants, volumes, or memory banks. |
| `benches` | `sandbox_id` (PK), `owner_principal` (UNIQUE FK), `track` (`operator`\|`guest`), `workspace_name`, `port`, `phase`, `image_digest`, `memory_attached`, `updated_at` | `sandbox_id` is permanently bound to `owner_principal` (never reassigned after revocation). `workspace_name` enforces `<= 19` chars (`g-<sha256[:12]>` when hashed). |
| `volume_receipts` | `sandbox_id` (PK FK), `volume_name`, `fs_uuid` (UNIQUE), `image_path`, `mount_target`, `size_bytes`, `inode_limit`, `owner_principal` | Defaults to `17179869184` bytes (`16 GiB`) and `524288` inodes; `nosuid,nodev` enforced on mount. |
| `backup_snapshots` | `snapshot_id` (PK), `sandbox_id` (FK), `method` (`xfs-reflink`\|`restic`\|`borg`), `created_at`, `verified_at`, `size_bytes`, `checksum`, `status` | Records only crash-consistent snapshots (`fsfreeze` + reflink or mounted-tree backup; raw mounted `.ext4` copies forbidden). |
| `revocations` | `id` (PK), `sub`, `sandbox_id`, `expires_at`, `reason` | Persisted so restarts of `bench-proxy` do not silently drop active revocation TTLs. |
| `audit_events` | `seq` (PK autoincrement), `at` (UTC RFC3339 `Z`), `actor`, `action`, `sandbox_id`, `outcome`, `detail_json` | Secret-scrubbed append-only audit stream powering the Operator Console. |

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
