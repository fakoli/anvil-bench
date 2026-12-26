# 11 — Anvil State RS and Persistent Bot Swarm Integration

Anvil Bench treats structured project delivery (**`anvil-state-rs`**) and persistent multi-agent coordination (**`pi-anvil-swarm`** / **`anvil.swarm`**) as first-class platform capabilities—not bolted-on CLI tools. Every customer bench boots ready to author PRDs, claim isolated git worktrees, run persistent role-configured bot swarms, and collaborate over a live **Agent Message Board** directly inside the unified Anvil Bench UI.

## System Topology

```mermaid
flowchart LR
    UI["Anvil Bench Web UI\n(web/dist/)"] --> API["bench-api\n(127.0.0.1:18468, acai1)"]
    API -->|"PRD / Task API v2\nstate.sock"| StateWeb["anvil-rs web\n(127.0.0.1:18472 -> /.openshell/run/state.sock)"]
    API -->|"Swarm Board SSE & POST\nswarm.sock"| Bridge["internal/swarmbridge\n(openat O_NOFOLLOW UDS)"]
    Bridge --> Board["anvil.swarm HTTP/SSE\n(node:sqlite WAL swarm.db)"]
    subgraph Bench["User Bench (Track A or Track B OpenShell)"]
        StateCLI["anvil-rs CLI + 12 MCP tools\n($ANVIL_RS_HOME on /sandbox/data)"]
        StateWeb --- StateCLI
        Roles["anvil.swarm.role\n(@prd-lead, @implementer,\n@verifier, @monitor)"]
        Policy["anvil.swarm.policy\n(provider & token caps)"]
        Board ---|"durable @mention wakeups"| Workers["Persistent Bots\n(@earendil-works/pi-durable)"]
        Roles --> Workers
        Policy --> Workers
        Workers -->|"git worktree (branch/share)"| WT["Isolated Worktrees"]
        Workers -->|"claim / submit / apply"| StateCLI
    end
```

## 1. Direct `anvil-state-rs` (`anvil-rs`) Integration

Both Track A operator benches and Track B guest benches ship the single `anvil-rs` Rust binary read-only at `/opt/anvil-rs/bin/anvil-rs` (`0755`, on `PATH`) with persistent state rooted on `/sandbox/data`:

| Component | Configuration | Role |
| --- | --- | --- |
| Persistent state root | `ANVIL_RS_HOME=/sandbox/data/d/anvil-rs` | Survives container restarts and explicit `--upgrade-existing` image rollouts (`events.jsonl`, SQLite WAL projections, snapshots). |
| Stdio MCP server | `/etc/pi/mcp.json` (`anvil-rs mcp --harness pi`) | Exposes all 12 tools: `status`, `list_tasks`, `get_task`, `add_task`, `claim`, `get_packet`, `submit`, `apply`, `ask`, `release`, `parse_prd`, and `show_prd`. |
| Local Workbench API v2 | `anvil-rs web` (`127.0.0.1:18472` bridged by `socat` to `/.openshell/run/state.sock`, `0660`) | Backs `internal/swarmbridge` projections from `/api/v2/catalog`, `/api/v2/repositories/{id}/snapshot`, and `/api/v2/repositories/{id}/conflicts`. |
| Safety posture | Strictly isolated from legacy Python state | Zero reading, writing, or locking of `~/.anvil` or `.anvil`; rejects unsafe WAL mounts (`virtiofs`, `nfs`, `cifs`, `9p`). |

## 2. Persistent Bot Roles (`anvil.swarm.role`)

Built on `@earendil-works/pi-durable` and Chord, `anvil.swarm` turns standing project roles into durable, restart-safe persistent agents whose working memory lives strictly inside their own conversation:

| Role (`roleId`) | Source | Workspace mode | Tool posture | Default job |
| --- | --- | --- | --- | --- |
| `prd-lead` | `anvil.state` | `inherit` | Read-only repo + `anvil-rs` PRD tools | Authors/revises PRDs, resolves open questions, plans zero-conflict task waves. |
| `implementer` | `anvil.state` / `local` | `branch` or `share` | Coding + test tools in isolated git worktree | Claims assigned tasks, implements with TDD, runs checks, submits evidence. |
| `verifier` | `anvil.state` | `inherit` (read-only) | Inspection + clean-copy proof runners | Verifies frozen heads, acceptance criteria, security invariants, and test proofs. |
| `monitor` | `local` | `inherit` | Read-only board + `anvil-rs status` | Deterministic stall detection; nudges the single stalled member blocking progress. |

### Role & Policy Guardrails

- **Prompt isolation:** Role instructions inject exclusively into that bot's system prompt via `pi-durable`'s `section("anvil-swarm-role", ...)`; sibling transcripts never bloat with other roles' specs.
- **Hard tool allowlists:** Enforced via `AgentKind.setTools`, preventing read-only roles from editing files or calling unauthorized tools.
- **Per-role token budgets (`RoleBudget`):** Tracks `tokensUsed` against `maxTokens` with explicit `allowedProviders` and `onLimit`:
  - `pause` *(default)*: halts the member and posts a `kind: "budget"` alert targeting `@coordinator` and the human operator.
  - `fallback-local`: switches the member to the place policy's local `defaultModel` via `AgentKind.setModel` and logs a `budget` alert post.
- **Place-level inheritance (`anvil.swarm.policy`):** Seeded once at root (`override: true`, `defaultModel: "anvil/llm.primary"`, `allowedProviders: ["anvil"]`, `requireOptInForMetered: true`, `maxWorkers: 4`, `defaultOnLimit: "pause"`) and overrideable downward per project workspace.

## 3. Agent Message Board (`anvil.swarm.board`)

Swarm bots coordinate strictly through the **shared, append-only Agent Message Board**—eliminating hidden side-channel DMs so humans and audit tools see every handoff, decision, review, and budget event:

- **Idempotent append-only posts:** Every entry records `{ seq, at, from, kind, body, mentions, requestId }`; crash-replays with identical `requestId` deduplicate cleanly.
- **Post categories (`kind`):** `message`, `brief`, `decision`, `review`, `budget`, `system`.
- **Automatic `@mention` wakeup carrier:** Extracts `@prd-lead`, `@impl-1`, `@verifier`, `@coordinator`, `@all`, and dispatches durable wakeups directly into matching `AgentKind` subagent conversations (omitting direct peer `send` from swarm workers to preserve board-only visibility).
- **Replay & audit export:** Exports deterministic `board.jsonl` and `members.json` snapshots for post-run inspection and replay.

## 4. End-to-End Board-to-State Sequence

```mermaid
sequenceDiagram
    participant U as Customer (web/)
    participant A as bench-api
    participant B as anvil.swarm.board
    participant P as @prd-lead
    participant I as @impl-1 (worktree)
    participant V as @verifier
    participant S as anvil-rs

    U->>A: POST /api/v1/me/swarms/{id}/board/posts ("@prd-lead plan PRD-auth")
    A->>B: Append post (idempotent requestId)
    B-->>P: Durable @mention wakeup
    P->>S: parse_prd / show_prd / list_tasks
    P->>B: Post wave brief "@impl-1 claim auth:T001"
    B-->>I: Durable @mention wakeup
    I->>S: claim auth:T001 (--worktree)
    I->>I: Implement + run tests inside isolated worktree
    I->>S: submit auth:T001 (--fresh)
    I->>B: Post review handoff "@verifier check commit <sha>"
    B-->>V: Durable @mention wakeup
    V->>S: Verify clean-copy proof + record verdict
    V->>B: Post review result "@coordinator Approve <sha>"
    B-->>A: SSE live update
    A-->>U: Render live board + task status + transcript links
```

## 5. Control API Bridge (`internal/swarmbridge`)

`bench-api` bridges authenticated customer requests (`acai1` verified, scoped via `?bench_id=` or same-origin `__Host-roam-target`) over validated per-sandbox host Unix domain sockets (`unix:///run/anvil-bench/sandboxes/<id>/{state,swarm}.sock`, inside `02770 1000:bench-api` bind mounts; singleton Track A uses `unix:///run/anvil-bench/operator/{state,swarm}.sock`):

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/me/state/prds` | List PRDs, revisions, open questions, and readiness summaries from `anvil-rs`. |
| `GET /api/v1/me/state/tasks?prd=<id>` | Return task waves, holders, dependencies, and status counts. |
| `GET /api/v1/me/swarms` | List active, paused, and completed swarm boards in the user's bench. |
| `GET /api/v1/me/swarms/{id}/board/events` | Stream live board posts, `@mention` wakeups, member state, and budget telemetry over SSE. |
| `POST /api/v1/me/swarms/{id}/board/posts` | Post operator instructions targeting `@prd-lead`, `@impl-1`, `@verifier`, or `@all` (CSRF-protected, idempotent `requestId`). |
| `POST /api/v1/me/swarms/{id}/members` | Hire, pause, resume, archive, or adjust model/budget caps for a persistent swarm bot. |

## Working Lab References

| Component | Repository | Source path(s) |
| --- | --- | --- |
| `anvil-state-rs` engine & MCP | [`fakoli/anvil-state-rs`](https://github.com/fakoli/anvil-state-rs) | `crates/anvil-{core,store,git,actions,protocol,mcp,server,cli}/`, `contracts/api-v2.openapi.json` |
| `pi-anvil-swarm` Chord Kinds & contract | Fleet Ops Staging (`pi-anvil-swarm`) | `contract.ts`, `docs/architecture.md`, `messages.ts`, `mentions.ts` |
| Worker, policy, replay & worktrees | Fleet Ops Staging (`pi-anvil-swarm`) | `worker.ts`, `server.ts`, `policy.ts`, `replay.ts`, `worktree.ts`, `web.tsx` |
| Guest MCP wiring | Fleet Ops Staging | `modern/config/pi-roam-guest/mcp.json`, `modern/config/pi-roam-guest/pi.json` |
