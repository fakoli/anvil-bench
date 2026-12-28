# syntax=docker/dockerfile:1.7
# Layer 2 — PiRoamRuntime Offline Bench Runtime Image (`--network=none`)
#
# Build contract:
# - MUST be built from the repository root context (`.`) with
#   `docker build --network=none` using pre-staged offline artifacts in
#   `adapters/pi-roam/guest/offline-stage/` and verified 64-hex SHA-256 digests
#   supplied via `--build-arg`. No synthetic placeholder digests are shipped;
#   missing, malformed, multiline, or repeated-digit digests fail closed.
# - Example invocation:
#     docker build --network=none -f adapters/pi-roam/guest/Dockerfile \
#       --build-arg TOOLCHAIN_IMAGE_DIGEST=sha256:<64-hex-layer1-digest> \
#       --build-arg LIBATOMIC_SHA256=<64-hex-libatomic-sha256> \
#       --build-arg NODE_SHA256=<64-hex-node-v26.15.1-sha256> \
#       --build-arg PI_ROAM_SHA256=<64-hex-pi-roam-1.11.0-sha256> \
#       --build-arg UV_SHA256=<64-hex-uv-0.12.10-sha256> \
#       --build-arg GH_SHA256=<64-hex-gh-2.100.0-sha256> \
#       --build-arg ANVIL_RS_SHA256=<64-hex-anvil-rs-0.1.0-sha256> \
#       -t anvil-bench-runtime:v1 .
# - Zero network fetches (`curl`, `wget`, `apt-get`, online `npm install`) are
#   permitted in this layer.
# - `PI_ROAM_MODEL_CATALOG=disabled` is mandatory (never `""`, which causes
#   `pi-roam 1.11.0` to fall back to upstream catalog fetches).
# - `/etc/pi/` is root-owned and immutable (`0555` dirs, `0444` files) and MUST
#   NOT contain raw router keys, memory keys, HMAC secrets, or Ed25519 private keys.
# - Outbound internet traffic flows strictly through the in-container loopback-to-UDS
#   egress relay (`127.0.0.1:18469` -> `/.openshell/egress.sock`, matching
#   `policy.yaml`) with `allow_direct_registries: false`.
# - Local `anvil-rs web` (`127.0.0.1:18472`) is bridged over `socat` to
#   `/.openshell/run/state.sock` (`0660`, group-accessible via `02770` setgid parent)
#   and `anvil.swarm` serves `/api/v1/swarms*` over `/.openshell/run/swarm.sock` (`0660`).

ARG TOOLCHAIN_IMAGE_REPO="anvil-bench-toolchain"
ARG TOOLCHAIN_IMAGE_DIGEST=""
FROM ${TOOLCHAIN_IMAGE_REPO}@${TOOLCHAIN_IMAGE_DIGEST}

# Pinned Layer 2 versions and required offline-staged SHA-256 build arguments
ARG NODE_VERSION=v26.15.1
ARG NODE_SHA256=""
ARG LIBATOMIC_SHA256=""

ARG PI_ROAM_VERSION=1.11.0
ARG PI_ROAM_SHA256=""

ARG UV_VERSION=0.12.10
ARG UV_SHA256=""

ARG GH_VERSION=2.100.0
ARG GH_SHA256=""

ARG ANVIL_RS_VERSION=0.1.0
ARG ANVIL_RS_SHA256=""

# Install pre-staged offline artifacts (all validated fail-closed + verified with sha256sum --strict -c -)
RUN --mount=type=bind,source=adapters/pi-roam/guest/offline-stage,target=/stage,readonly \
    set -eux; \
    command -v socat >/dev/null 2>&1; \
    validate_sha256() { \
        name="$1"; \
        val="$2"; \
        [ "${#val}" -eq 64 ]; \
        case "${val}" in *[!0-9a-f]*) echo "${name} must be a single-line lowercase 64-hex SHA-256 digest" >&2; exit 1 ;; esac; \
        if printf '%s\n' "${val}" | grep -Eq '^(.)\1{63}$'; then \
            echo "${name} must not be a repeated-digit placeholder" >&2; \
            exit 1; \
        fi; \
    }; \
    : "${LIBATOMIC_SHA256:?Must supply verified 64-hex LIBATOMIC_SHA256 via --build-arg}"; \
    : "${NODE_SHA256:?Must supply verified 64-hex NODE_SHA256 via --build-arg}"; \
    : "${PI_ROAM_SHA256:?Must supply verified 64-hex PI_ROAM_SHA256 via --build-arg}"; \
    : "${UV_SHA256:?Must supply verified 64-hex UV_SHA256 via --build-arg}"; \
    : "${GH_SHA256:?Must supply verified 64-hex GH_SHA256 via --build-arg}"; \
    : "${ANVIL_RS_SHA256:?Must supply verified 64-hex ANVIL_RS_SHA256 via --build-arg}"; \
    validate_sha256 LIBATOMIC_SHA256 "${LIBATOMIC_SHA256}"; \
    validate_sha256 NODE_SHA256 "${NODE_SHA256}"; \
    validate_sha256 PI_ROAM_SHA256 "${PI_ROAM_SHA256}"; \
    validate_sha256 UV_SHA256 "${UV_SHA256}"; \
    validate_sha256 GH_SHA256 "${GH_SHA256}"; \
    validate_sha256 ANVIL_RS_SHA256 "${ANVIL_RS_SHA256}"; \
    echo "${LIBATOMIC_SHA256}  /stage/libatomic.so.1" | sha256sum --strict -c -; \
    install -m 0644 /stage/libatomic.so.1 /usr/local/lib/libatomic.so.1; \
    ldconfig; \
    echo "${NODE_SHA256}  /stage/node-${NODE_VERSION}-linux-x64.tar.xz" | sha256sum --strict -c -; \
    mkdir -p /opt/node; \
    tar -xJf "/stage/node-${NODE_VERSION}-linux-x64.tar.xz" -C /opt/node --strip-components=1; \
    test "$(/opt/node/bin/node --version)" = "${NODE_VERSION}"; \
    echo "${PI_ROAM_SHA256}  /stage/pi-roam-${PI_ROAM_VERSION}-offline.tar.gz" | sha256sum --strict -c -; \
    mkdir -p /opt/pi-roam; \
    tar -xzf "/stage/pi-roam-${PI_ROAM_VERSION}-offline.tar.gz" -C /opt/pi-roam --strip-components=1; \
    echo "${UV_SHA256}  /stage/uv-${UV_VERSION}-x86_64-unknown-linux-gnu.tar.gz" | sha256sum --strict -c -; \
    mkdir -p /opt/uv/bin; \
    tar -xzf "/stage/uv-${UV_VERSION}-x86_64-unknown-linux-gnu.tar.gz" -C /opt/uv/bin --strip-components=1; \
    chmod 0755 /opt/uv/bin/uv /opt/uv/bin/uvx; \
    echo "${GH_SHA256}  /stage/gh_${GH_VERSION}_linux_amd64.tar.gz" | sha256sum --strict -c -; \
    mkdir -p /opt/gh; \
    tar -xzf "/stage/gh_${GH_VERSION}_linux_amd64.tar.gz" -C /opt/gh --strip-components=1; \
    chmod 0755 /opt/gh/bin/gh; \
    echo "${ANVIL_RS_SHA256}  /stage/anvil-rs-${ANVIL_RS_VERSION}-x86_64-unknown-linux-gnu.tar.gz" | sha256sum --strict -c -; \
    mkdir -p /opt/anvil-rs/bin /tmp/anvil-rs-stage; \
    tar -xzf "/stage/anvil-rs-${ANVIL_RS_VERSION}-x86_64-unknown-linux-gnu.tar.gz" -C /tmp/anvil-rs-stage; \
    anvil_bin="$(find /tmp/anvil-rs-stage -maxdepth 3 -type f -name anvil-rs | head -n 1)"; \
    test -n "${anvil_bin}"; \
    install -m 0755 "${anvil_bin}" /opt/anvil-rs/bin/anvil-rs; \
    rm -rf /tmp/anvil-rs-stage; \
    test -x /opt/anvil-rs/bin/anvil-rs

# Immutable root-owned /etc/pi/ configuration and required runtime plugins (zero secrets)
RUN mkdir -p /etc/pi /etc/pi/plugins /etc/pi/plugins/anvil.connect /etc/pi/plugins/anvil.swarm /etc/pi/plugins/anvil.bench-shell /etc/pi/plugins/anvil.bench-shell/dist
COPY --chown=root:root --chmod=0444 adapters/pi-roam/guest/pi.json /etc/pi/pi.json
COPY --chown=root:root --chmod=0444 adapters/pi-roam/guest/models.json /etc/pi/models.json
COPY --chown=root:root --chmod=0444 adapters/pi-roam/guest/mcp.json /etc/pi/mcp.json
COPY --chown=root:root --chmod=0444 \
    adapters/pi-roam/plugin/package.json \
    adapters/pi-roam/plugin/plugin.json \
    adapters/pi-roam/plugin/plugin.ts \
    adapters/pi-roam/plugin/server.ts \
    /etc/pi/plugins/anvil.connect/
COPY --chown=root:root --chmod=0444 \
    adapters/pi-roam/swarm/package.json \
    adapters/pi-roam/swarm/plugin.json \
    adapters/pi-roam/swarm/plugin.ts \
    adapters/pi-roam/swarm/chat.ts \
    adapters/pi-roam/swarm/channel-files.ts \
    adapters/pi-roam/swarm/projects.ts \
    adapters/pi-roam/swarm/project-workspace.ts \
    adapters/pi-roam/swarm/repository-review.ts \
    adapters/pi-roam/swarm/repository-worker.ts \
    adapters/pi-roam/swarm/agent-prompt.ts \
    adapters/pi-roam/swarm/workbench.ts \
    adapters/pi-roam/swarm/work-tools.ts \
    adapters/pi-roam/swarm/project-score.py \
    adapters/pi-roam/swarm/contract.ts \
    adapters/pi-roam/swarm/chat-lexer.mjs \
    adapters/pi-roam/swarm/mentions.ts \
    adapters/pi-roam/swarm/policy.ts \
    adapters/pi-roam/swarm/replay.ts \
    adapters/pi-roam/swarm/roles.ts \
    adapters/pi-roam/swarm/server.ts \
    adapters/pi-roam/swarm/sqlite-store.ts \
    adapters/pi-roam/swarm/http-server.ts \
    adapters/pi-roam/swarm/wake.ts \
    adapters/pi-roam/swarm/worker.ts \
    adapters/pi-roam/swarm/worktree.ts \
    /etc/pi/plugins/anvil.swarm/
COPY --chown=root:root --chmod=0444 \
    plugins/anvil-bench-shell/plugin.json \
    plugins/anvil-bench-shell/theme.css \
    /etc/pi/plugins/anvil.bench-shell/
COPY --chown=root:root --chmod=0444 \
    plugins/anvil-bench-shell/dist/web.js \
    /etc/pi/plugins/anvil.bench-shell/dist/web.js
RUN chown -R root:root /etc/pi \
    && chmod 0555 /etc/pi /etc/pi/plugins /etc/pi/plugins/anvil.connect /etc/pi/plugins/anvil.swarm /etc/pi/plugins/anvil.bench-shell /etc/pi/plugins/anvil.bench-shell/dist \
    && chmod 0444 /etc/pi/pi.json /etc/pi/models.json /etc/pi/mcp.json \
        /etc/pi/plugins/anvil.connect/package.json \
        /etc/pi/plugins/anvil.connect/plugin.json \
        /etc/pi/plugins/anvil.connect/plugin.ts \
        /etc/pi/plugins/anvil.connect/server.ts \
        /etc/pi/plugins/anvil.swarm/package.json \
        /etc/pi/plugins/anvil.swarm/plugin.json \
        /etc/pi/plugins/anvil.swarm/plugin.ts \
        /etc/pi/plugins/anvil.swarm/chat.ts \
        /etc/pi/plugins/anvil.swarm/channel-files.ts \
        /etc/pi/plugins/anvil.swarm/projects.ts \
        /etc/pi/plugins/anvil.swarm/project-workspace.ts \
        /etc/pi/plugins/anvil.swarm/repository-review.ts \
        /etc/pi/plugins/anvil.swarm/repository-worker.ts \
        /etc/pi/plugins/anvil.swarm/agent-prompt.ts \
        /etc/pi/plugins/anvil.swarm/workbench.ts \
        /etc/pi/plugins/anvil.swarm/work-tools.ts \
        /etc/pi/plugins/anvil.swarm/project-score.py \
        /etc/pi/plugins/anvil.swarm/contract.ts \
        /etc/pi/plugins/anvil.swarm/chat-lexer.mjs \
        /etc/pi/plugins/anvil.swarm/mentions.ts \
        /etc/pi/plugins/anvil.swarm/policy.ts \
        /etc/pi/plugins/anvil.swarm/replay.ts \
        /etc/pi/plugins/anvil.swarm/roles.ts \
        /etc/pi/plugins/anvil.swarm/server.ts \
        /etc/pi/plugins/anvil.swarm/sqlite-store.ts \
        /etc/pi/plugins/anvil.swarm/http-server.ts \
        /etc/pi/plugins/anvil.swarm/wake.ts \
        /etc/pi/plugins/anvil.swarm/worker.ts \
        /etc/pi/plugins/anvil.swarm/worktree.ts \
        /etc/pi/plugins/anvil.bench-shell/plugin.json \
        /etc/pi/plugins/anvil.bench-shell/theme.css \
        /etc/pi/plugins/anvil.bench-shell/dist/web.js

# Canonical supervising entrypoint (egress UDS relay + anvil-rs web + state.sock bridge + anvil.swarm + wait -n)
COPY --chown=root:root --chmod=0555 adapters/pi-roam/guest/entrypoint.sh /opt/pi-roam/entrypoint.sh

# Ensure non-root runtime user UID/GID 1000 exists with passwd pw_dir=/sandbox/data/h
RUN set -eux; \
    getent group 1000 >/dev/null 2>&1 || groupadd -g 1000 sandbox; \
    if existing_user="$(getent passwd 1000 | cut -d: -f1)" && [ -n "${existing_user}" ]; then \
        usermod -g 1000 -d /sandbox/data/h -s /bin/bash "${existing_user}"; \
    else \
        useradd -M -d /sandbox/data/h -u 1000 -g 1000 -s /bin/bash sandbox; \
    fi; \
    test "$(getent passwd 1000 | cut -d: -f4)" = "1000"; \
    test "$(getent passwd 1000 | cut -d: -f6)" = "/sandbox/data/h"; \
    mkdir -p /sandbox/data/h /sandbox/data/workspace; \
    chown -R 1000:1000 /sandbox

# Mandatory Pi Roam runtime flag (NEVER empty string "")
ENV PI_ROAM_MODEL_CATALOG=disabled

# Short XDG paths under /sandbox/data (keeps AF_UNIX socket paths <= 108 bytes)
ENV HOME=/sandbox/data/h \
    XDG_CONFIG_HOME=/sandbox/data/cfg \
    XDG_DATA_HOME=/sandbox/data/d \
    XDG_STATE_HOME=/sandbox/data/s \
    XDG_CACHE_HOME=/sandbox/data/c \
    XDG_RUNTIME_DIR=/sandbox/data/r

# Persistent user-space toolchain and package manager caches on /sandbox/data
ENV CARGO_HOME=/sandbox/data/h/.cargo \
    RUSTUP_HOME=/sandbox/data/h/.rustup \
    UV_CACHE_DIR=/sandbox/data/c/uv \
    UV_TOOL_DIR=/sandbox/data/d/uv/tools \
    UV_TOOL_BIN_DIR=/sandbox/data/h/.local/bin \
    UV_PYTHON_INSTALL_DIR=/sandbox/data/d/uv/python \
    NPM_CONFIG_PREFIX=/sandbox/data/npm-global \
    NPM_CONFIG_CACHE=/sandbox/data/c/npm \
    PIP_USER=1 \
    PYTHONUSERBASE=/sandbox/data/h/.local \
    PIXI_HOME=/sandbox/data/h/.pixi \
    ZIG_GLOBAL_CACHE_DIR=/sandbox/data/c/zig \
    GOPATH=/sandbox/data/d/go

# Persistent anvil-rs state, state.sock & swarm.sock UDS endpoints, and L7 memory endpoint URL (zero secrets)
ENV ANVIL_RS_HOME=/sandbox/data/d/anvil-rs \
    ANVIL_STATE_SOCKET=/.openshell/run/state.sock \
    ANVIL_SWARM_SOCKET=/.openshell/run/swarm.sock \
    ANVIL_SWARM_DB=/sandbox/data/d/anvil-swarm/swarm.db \
    ANVIL_MEMORY_BASE_URL=http://127.0.0.1:8888/v1/memory/mcp

# In-container loopback-to-UDS egress relay (pinned to 127.0.0.1:18469 matching policy.yaml; allow_direct_registries: false)
ENV ANVIL_EGRESS_SOCKET=/.openshell/egress.sock \
    ANVIL_EGRESS_LISTEN=127.0.0.1:18469 \
    ANVIL_ALLOW_DIRECT_REGISTRIES=false \
    HTTP_PROXY=http://127.0.0.1:18469 \
    HTTPS_PROXY=http://127.0.0.1:18469 \
    ALL_PROXY=http://127.0.0.1:18469 \
    NODE_USE_ENV_PROXY=1 \
    NO_PROXY=127.0.0.1,::1

ENV PATH="/sandbox/data/npm-global/bin:/sandbox/data/h/.local/bin:/sandbox/data/h/.cargo/bin:/sandbox/data/h/.pixi/bin:/sandbox/data/d/go/bin:/opt/node/bin:/opt/pi-roam/node_modules/.bin:/opt/rust/bin:/opt/zig:/opt/pixi/bin:/opt/uv/bin:/opt/gh/bin:/opt/chrome/bin:/opt/anvil-rs/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

USER 1000:1000
WORKDIR /sandbox/data/workspace

ENTRYPOINT ["/opt/pi-roam/entrypoint.sh"]
CMD ["pi-roam", "server", "--port", "8799"]
