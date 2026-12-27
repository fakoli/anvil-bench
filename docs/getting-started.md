# Build and operate a bench

Anvil Bench is a developer preview. The repository builds a Go control plane with an embedded browser client. Running it as a service also requires a configured identity gateway, storage, runtime and model route. GitHub Pages hosts the public guide and videos only.

## Build and preview configuration

Use Linux, Git and Go 1.26 or later. Run commands from the repository root. For web development and adapter tests use Node 24 with npm. The checked-in `web/dist` is sufficient for a Go build.

```sh
go build -trimpath -o ./anvil-bench ./cmd/anvil-bench
./anvil-bench init --yes --dry-run --json
```

Check `ok`, `dry_run` and an empty `written_files` list. This validates the example configuration. It does not provision accounts, deploy a gateway or start daemons.

To inspect actual files without writing system locations, use a new local staging directory outside the repository. These commands produce a manifest and unit files, then validate the manifest.

```sh
stage=$(mktemp -d)
./anvil-bench init --yes --output-dir "$stage" --systemd-dir "$stage/systemd"
./anvil-bench validate --config "$stage/manifest.json" --json
```

For a deployment, use `./anvil-bench init --help` and the interactive wizard to replace example values. Keep generated configuration, backups and credentials out of Git. Set the public and auth origins, router URL, edge and identity modes, runtime image, persistent data root and backup target. Inspect [the manifest contract](../contracts/bench-manifest.schema.json) and validate the final manifest before installing anything.

## Deployment order

1. **Identity and ingress.** Configure separate application and authentication HTTPS origins. Choose direct ACME or [Cloudflare](../deploy/cloudflare/README.md). Route [Caddy](../deploy/caddy/README.md) through Anvil Connect with the intended identity provider. Verify the resource, signed host, allowed origins and owner mapping against [the SSO contract](../contracts/sso-contract.v1.json). Only the trusted gateway should reach the API and proxy. Browser requests obtain a session and CSRF token from `/api/v1/me/session`.
2. **Host services.** Review the [system account and unit templates](../deploy/systemd/) alongside the rendered units. Install the built binary at the path in those units. Create the declared accounts, data directories and socket permissions. Supply the referenced credentials through protected service storage. Keep the four service identities separate. Validate service and socket ownership before exposing ingress.
3. **Runtime.** Configure the operator runtime and a pinned [guest image](../adapters/pi-roam/guest/Dockerfile) using the [runtime and storage guide](design/04-runtime-storage-and-toolchains.md). The image expects external pinned artifacts. Each guest needs persistent storage, the host socket mount and policy-managed model access. The [entrypoint](../adapters/pi-roam/guest/entrypoint.sh) supervises the State bridge and chat daemon. Keep the bridges private. Keep the database in a separate private directory. Use a setgid socket directory with the dedicated bench-api group. The Linux chat guest must see the bridge UID and primary GID as distinct from its own and mapped into the guest namespace. The daemon checks peer credentials through the system Python interpreter. Verify an authenticated channel read as well as health. Health alone does not exercise the peer check.
4. **Readiness.** Start the configured services using the host service manager. Verify the provisioner can create and stop a disposable guest. Confirm the authenticated API sees that guest, the runtime opens under the intended origin and the chat event stream survives reconnection. Exercise the [acceptance checklist](#acceptance-and-backup) before inviting people.

| Unit | Responsibility |
| --- | --- |
| `anvil-bench-provisioner` | Privileged lifecycle, storage and ownership operations |
| `anvil-bench-egress` | Separate outbound relay with destination policy |
| `anvil-bench-proxy` | Runtime routing and WebSocket upgrades |
| `anvil-bench-api` | Embedded UI, verified sessions, membership, State and board requests |

The host must supply the surrounding infrastructure. The init output alone is insufficient for a production deployment. See [the release checklist](design/14-v1-mvp-roadmap.md) for outstanding integration work.

## Enable chat and channel projects

The guest starts the swarm daemon with `--chat`, a private SQLite database and a Unix socket. Chat uses the guest's local OpenAI-compatible route at `http://127.0.0.1:8000/v1/chat/completions`. Configure allowed local aliases `anvil/llm.primary` and `anvil/llm.secondary` through the managed gateway. The adapter removes the `anvil/` prefix for inference. Keep router credentials outside the guest. A route failure surfaces to the user.

Channel projects require additional dependencies. Supply these settings in the daemon’s deployment configuration. The stock image does not enable projects automatically.

| Setting | Example or default | Purpose |
| --- | --- | --- |
| `ANVIL_CHANNEL_PROJECTS` | `/sandbox/data/d/channel-projects` | Opt in with a private persistent writable root. Use a different root per daemon. |
| `ANVIL_RS_BIN` | `/opt/anvil-rs/bin/anvil-rs` | Anvil State RS CLI for PRDs, planning, claims and completion. |
| `ANVIL_SCORE_PYTHON` | `/opt/bench-score/bin/python` | Interpreter with the Anvil State Python scorer installed. Defaults to `/usr/bin/python3`. |
| `ANVIL_CHANNEL_REPOSITORIES` | `{"launch":"/sandbox/data/sources/club"}` | Optional JSON map from channel ID to a canonical absolute Git checkout root. |

Provide Git, a compatible Anvil RS build and a Python environment whose isolated interpreter can import `anvil.planning.scoring`. Verify the scorer with `"$ANVIL_SCORE_PYTHON" -I -c 'from anvil.planning.scoring import Task, score_task'` when the variable is set. Code tasks additionally require Linux user namespaces, Bubblewrap, prlimit, Node and Python. Test the installed binaries under the actual guest policy. Missing isolation is a blocking failure. Keep the daemon resource-limited and use trusted private directories.

On the first draft, the controller imports only the configured checkout’s committed HEAD. Without a checkout it creates an empty local repository. The source must not contain reserved top-level paths `bench-projects`, `.anvil-rs` or `.state-home`. Later changes to that source are not automatically synchronized. A project uses `project/plan-N` and stores output under `bench-projects/plan-N/deliverables`. Workers produce text or small standalone Python or CommonJS modules with tests. The runner does not provide general shell access to the repository.

## Acceptance and backup

- Sign in as the operator. Open **Operator Console → Users → Create user**. Use a disposable identity with the member role and a bench grant. Verify first sign-in provisions an independent bench.
- Follow [the channel exercise](guide.md). Confirm two browser sessions exchange messages. Check the recipient can enter only the granted scope, then revoke access and verify the switcher refreshes.
- On a disposable repository with owner approval, check an unresolved draft, scoring, revision review, manual Start, task tests, worker history and local Git changes. Inspect the actual deliverables before integration.
- Run `./anvil-bench backup --help` to select the configured snapshot method and verification target. Use a mounted-tree backup or a frozen snapshot. Never copy a live mounted volume image. Preserve the control database, ownership receipts, guest data, agent database, channel metadata, Git history and linked worktrees together.
- Rehearse `./anvil-bench restore --help` options in an isolated target. Verify ownership, paths, project status, history and file digests before reopening a bench. Worktrees may refer to absolute paths. Preserve their original layout. Keep the previous deployment and verified backup until the restored system passes acceptance.

## Contributor checks

Run `go vet ./...` and `go test -race ./...`. For web changes run the following and commit the matching embedded bundle.

```sh
npm --prefix web ci --no-audit --no-fund
npm --prefix web test
npm --prefix web run build
```

Run `node --test adapters/pi-roam/swarm/*.test.ts` for the daemon. Tests needing external executables can skip when unavailable. Set `ANVIL_TEST_SANDBOX=1` on a compatible Linux host to run both isolated test runners. The [CI workflow](../.github/workflows/ci.yml) lists the shell, plugin and Python qualification checks. Preview the public site with `python3 -m http.server 8080 --bind 127.0.0.1 --directory docs` and open [the local page](http://127.0.0.1:8080/).
