# 04 — Runtime, Storage, and Toolchains

Guest benches are built as deterministic, digest-pinned container images paired with loop-backed persistent `ext4` volumes so environments behave like stateful developer machines across restarts and explicit image upgrades.

## Three-Layer Image Stack

| Layer | Build network | Contents |
| --- | --- | --- |
| **Layer 1 — Toolchain** (`Dockerfile.toolchain`) | Online (cached + SHA-256 verified) | Digest-pinned `ubuntu:26.04`, base dev tools, Chrome runtime shared libs + fonts, **Rust `1.101.0`**, **Zig `0.17.1`**, **Pixi `v0.87.0`**, and **Headless Chrome `159.0.8154.112`**. |
| **Layer 2 — Bench Runtime** (`Dockerfile`) | Strictly `--network=none` | Host-staged `libatomic.so.1`, Node `v26.15.1` (`/opt/node`), offline `@earendil-works/pi-roam@1.11.0` (`/opt/pi-roam`), `uv`/`uvx` `0.12.10`, `gh` `2.100.0`, bundled Anvil tools (`anvil-rs`, `anvil-context`, `impeccable`), immutable root-owned `/etc/pi/`, `PI_ROAM_MODEL_CATALOG=disabled`, non-root UID/GID `1000`. |
| **Layer 3 — Per-Bench Identity** (built by `bench-provisioner`) | Strictly `--network=none` | Non-secret `/etc/pi/sandbox.json` and `/etc/pi/roam-proxy.pub` only, stamped with content-hashed label `fakoli.anvil.sandbox-layer-sha256` incorporating base image ID, sandbox config, public key, and `policy.yaml`. |

### Pinned Component Versions

| Component | Version | Notes |
| --- | --- | --- |
| Base OS | `ubuntu:26.04` (digest-pinned) | Reproducible foundation layer. |
| Node.js (bench runtime) | `v26.15.1` | Isolated from host Node `v24.20.0`; requires `libatomic.so.1`. |
| Pi Roam & `pi-env` | `1.11.0` | Installed offline from integrity-pinned `package-lock.json`; `PI_ROAM_MODEL_CATALOG=disabled` prevents startup fetches (empty string falls back to upstream). |
| Rust | `1.101.0` | `rustc`, `cargo`, `rustfmt`, `clippy` under `/opt/rust/bin`. |
| Zig | `0.17.1` | Installed under `/opt/zig/zig`. |
| Pixi | `v0.87.0` | Installed under `/opt/pixi/bin/pixi`. |
| Headless Chrome | `159.0.8154.112` | Chrome for Testing + `ldd` zero-missing-libs check; wrapper enforces `--no-sandbox --no-zygote --disable-dev-shm-usage --disable-gpu` for OpenShell compatibility. |
| `uv` / `uvx` | `0.12.10` | Python tool and virtualenv management under `/opt/uv/bin/`. |
| GitHub CLI (`gh`) | `2.100.0` | Installed under `/opt/gh/bin/gh`. |
| System dev tools | Ubuntu 26.04 packages | `git`, `curl`, `wget`, `openssh-client`, `build-essential`, `pkg-config`, `cmake`, `python3` (+ `venv`/`pip`/`dev`), `sqlite3`, `jq`, `ripgrep`, `fd`, `fzf`, `tree`, `tmux`, `vim-tiny`, `nano`, `less`, `file`, `procps`, `zip`/`unzip`/`xz-utils`/`zstd`/`patch`/`diffutils`/`rsync`. |

## Stateful Storage Layout

Each guest bench mounts a dedicated loop-backed `ext4` image at `/sandbox/data` (`subpath=data`, `rw,nosuid,nodev`) sized at **`16 GiB` (`17,179,869,184` bytes)** and **`524,288` inodes**, plus a `256 MiB` `noexec` tmpfs at `/tmp`.

Because Linux caps `AF_UNIX` socket paths at `108` bytes, XDG directories use short paths under `/sandbox/data`:

```text
/sandbox/data/
├── h/              # HOME (~/.local, ~/.cargo, ~/.rustup, ~/.pixi, ~/.agents/skills)
├── cfg/            # XDG_CONFIG_HOME
├── d/              # XDG_DATA_HOME (Pi Roam socket: 42 bytes)
│   ├── go/         # GOPATH
│   └── uv/         # UV_TOOL_DIR, UV_PYTHON_INSTALL_DIR
├── s/              # XDG_STATE_HOME
├── c/              # XDG_CACHE_HOME (including ZIG_GLOBAL_CACHE_DIR)
├── r/              # XDG_RUNTIME_DIR
├── npm-global/     # NPM_CONFIG_PREFIX
└── workspace/      # Default project directory (executable; /tmp is noexec)
```

### Persistent User-Space Software Environment

Because `/usr` and `/etc/pi` stay root-owned and immutable, language package managers redirect user installs and caches onto `/sandbox/data` so installed tools survive both container restarts and explicit `--upgrade-existing` image rollouts:

| Variable | Value |
| --- | --- |
| `HOME` | `/sandbox/data/h` |
| `NPM_CONFIG_PREFIX` | `/sandbox/data/npm-global` |
| `UV_TOOL_DIR` | `/sandbox/data/d/uv/tools` |
| `UV_TOOL_BIN_DIR` | `/sandbox/data/h/.local/bin` |
| `UV_PYTHON_INSTALL_DIR` | `/sandbox/data/d/uv/python` |
| `PIP_USER` / `PYTHONUSERBASE` | `1` / `/sandbox/data/h/.local` |
| `PIXI_HOME` | `/sandbox/data/h/.pixi` |
| `CARGO_HOME` / `RUSTUP_HOME` | `/sandbox/data/h/.cargo` / `/sandbox/data/h/.rustup` |
| `ZIG_GLOBAL_CACHE_DIR` | `/sandbox/data/c/zig` |
| `GOPATH` | `/sandbox/data/d/go` |
| `CHROME_BIN` | `/opt/chrome/bin/google-chrome` |
| `PUPPETEER_EXECUTABLE_PATH` | `/opt/chrome/bin/google-chrome` |
| `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` | `/opt/chrome/bin/google-chrome` |

> **Note:** `/tmp` is mounted `noexec`. Compilers (`rustc`, `zig`, `gcc`) should write runnable binaries under `/sandbox/data` (for example `/sandbox/data/workspace`).

## Resource Limits and Baseline Footprint

| Metric | Limit | Measured Wave 0 baseline |
| --- | --- | --- |
| CPU | `2` cores | — |
| Memory / Swap | `4 GiB` / `0` swap | `347 MiB` idle RSS (`~1.28 GiB` peak) |
| Supervisor PIDs | `256` | `14` active PIDs |
| Startup readiness | — | `3s` to HTTP `200` |
| `AF_UNIX` server socket | `<= 108` bytes | `42` bytes (`/sandbox/data/d/pi/pis/default/server.sock`) |
| Persistent volume | `16 GiB` / `524,288` inodes | `ext4` loop image (`nosuid,nodev`) |
| `/tmp` tmpfs | `256 MiB` (`noexec`) | Bounded scratch |
