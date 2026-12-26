# syntax=docker/dockerfile:1.7
# Layer 2 — PiRoamRuntime Offline Bench Runtime Image (`--network=none`)
#
# Build contract:
# - MUST be built with `docker build --network=none` using pre-staged offline
#   artifacts in `offline-stage/` and verified 64-hex SHA-256 digests supplied
#   via `--build-arg`. No synthetic placeholder digests are shipped; missing,
#   malformed, or repeated-digit digests fail closed.
# - Example invocation:
#     docker build --network=none -f adapters/pi-roam/guest/Dockerfile \
#       --build-arg TOOLCHAIN_IMAGE_DIGEST=sha256:<64-hex-layer1-digest> \
#       --build-arg LIBATOMIC_SHA256=<64-hex-libatomic-sha256> \
#       --build-arg NODE_SHA256=<64-hex-node-v26.15.1-sha256> \
#       --build-arg PI_ROAM_SHA256=<64-hex-pi-roam-1.11.0-sha256> \
#       --build-arg UV_SHA256=<64-hex-uv-0.12.10-sha256> \
#       --build-arg GH_SHA256=<64-hex-gh-2.100.0-sha256> \
#       -t anvil-bench-runtime:v1 adapters/pi-roam/guest
# - Zero network fetches (`curl`, `wget`, `apt-get`, online `npm install`) are
#   permitted in this layer.
# - `PI_ROAM_MODEL_CATALOG=disabled` is mandatory (never `""`, which causes
#   `pi-roam 1.11.0` to fall back to upstream catalog fetches).
# - `/etc/pi/` is root-owned and immutable (`0555` dirs, `0444` files) and MUST
#   NOT contain raw router keys, memory keys, HMAC secrets, or Ed25519 private keys.
# - Outbound internet traffic flows strictly through the in-container loopback-to-UDS
#   egress relay (`127.0.0.1:${ANVIL_EGRESS_PORT}` -> `/run/anvil-bench/egress.sock`)
#   with `allow_direct_registries: false`.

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

# Build-time-only egress relay port baked consistently into ENV and entrypoint.sh
ARG ANVIL_EGRESS_PORT=18469

# Install pre-staged offline artifacts (all validated fail-closed + verified with sha256sum -c -)
RUN --mount=type=bind,source=offline-stage,target=/stage,readonly \
    set -eux; \
    validate_sha256() { \
        name="$1"; \
        val="$2"; \
        if [ -z "${val}" ]; then \
            echo "Must supply verified 64-hex ${name} via --build-arg" >&2; \
            exit 1; \
        fi; \
        if ! printf '%s\n' "${val}" | grep -Eq '^[0-9a-f]{64}$'; then \
            echo "${name} must be a lowercase 64-hex SHA-256 digest" >&2; \
            exit 1; \
        fi; \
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
    validate_sha256 LIBATOMIC_SHA256 "${LIBATOMIC_SHA256}"; \
    validate_sha256 NODE_SHA256 "${NODE_SHA256}"; \
    validate_sha256 PI_ROAM_SHA256 "${PI_ROAM_SHA256}"; \
    validate_sha256 UV_SHA256 "${UV_SHA256}"; \
    validate_sha256 GH_SHA256 "${GH_SHA256}"; \
    echo "${LIBATOMIC_SHA256}  /stage/libatomic.so.1" | sha256sum -c -; \
    install -m 0644 /stage/libatomic.so.1 /usr/local/lib/libatomic.so.1; \
    ldconfig; \
    echo "${NODE_SHA256}  /stage/node-${NODE_VERSION}-linux-x64.tar.xz" | sha256sum -c -; \
    mkdir -p /opt/node; \
    tar -xJf "/stage/node-${NODE_VERSION}-linux-x64.tar.xz" -C /opt/node --strip-components=1; \
    test "$(/opt/node/bin/node --version)" = "${NODE_VERSION}"; \
    echo "${PI_ROAM_SHA256}  /stage/pi-roam-${PI_ROAM_VERSION}-offline.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/pi-roam; \
    tar -xzf "/stage/pi-roam-${PI_ROAM_VERSION}-offline.tar.gz" -C /opt/pi-roam --strip-components=1; \
    echo "${UV_SHA256}  /stage/uv-${UV_VERSION}-x86_64-unknown-linux-gnu.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/uv/bin; \
    tar -xzf "/stage/uv-${UV_VERSION}-x86_64-unknown-linux-gnu.tar.gz" -C /opt/uv/bin --strip-components=1; \
    chmod 0755 /opt/uv/bin/uv /opt/uv/bin/uvx; \
    echo "${GH_SHA256}  /stage/gh_${GH_VERSION}_linux_amd64.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/gh; \
    tar -xzf "/stage/gh_${GH_VERSION}_linux_amd64.tar.gz" -C /opt/gh --strip-components=1; \
    chmod 0755 /opt/gh/bin/gh

# Immutable root-owned /etc/pi/ configuration (env placeholders only, zero secrets)
RUN mkdir -p /etc/pi /etc/pi/plugins
COPY --chown=root:root --chmod=0444 pi.json /etc/pi/pi.json
COPY --chown=root:root --chmod=0444 models.json /etc/pi/models.json
COPY --chown=root:root --chmod=0444 mcp.json /etc/pi/mcp.json
RUN chown -R root:root /etc/pi \
    && chmod 0555 /etc/pi /etc/pi/plugins \
    && chmod 0444 /etc/pi/pi.json /etc/pi/models.json /etc/pi/mcp.json

# In-container loopback-to-UDS egress relay + entrypoint
# Bakes build-time ANVIL_EGRESS_PORT into entrypoint.sh so listen port matches proxy ENV.
RUN printf '%s\n' \
    '#!/usr/bin/env bash' \
    'set -euo pipefail' \
    '' \
    'mkdir -p \' \
    '    /sandbox/data/h/.local/bin \' \
    '    /sandbox/data/cfg \' \
    '    /sandbox/data/d \' \
    '    /sandbox/data/s \' \
    '    /sandbox/data/c \' \
    '    /sandbox/data/r \' \
    '    /sandbox/data/npm-global \' \
    '    /sandbox/data/workspace' \
    '' \
    'if [ -S "${ANVIL_EGRESS_SOCKET}" ]; then' \
    "    socat \"TCP-LISTEN:${ANVIL_EGRESS_PORT},bind=127.0.0.1,reuseaddr,fork\" \\" \
    '        "UNIX-CONNECT:${ANVIL_EGRESS_SOCKET}" &' \
    'fi' \
    '' \
    'exec "$@"' \
    > /opt/pi-roam/entrypoint.sh \
    && chown root:root /opt/pi-roam/entrypoint.sh \
    && chmod 0555 /opt/pi-roam/entrypoint.sh

# Ensure non-root runtime user UID/GID 1000 exists and owns mount point
RUN if ! id -u 1000 >/dev/null 2>&1; then \
        groupadd -g 1000 sandbox && useradd -m -u 1000 -g 1000 -s /bin/bash sandbox; \
    fi \
    && mkdir -p /sandbox/data/workspace \
    && chown -R 1000:1000 /sandbox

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

# In-container loopback-to-UDS egress relay (port baked from build-time ARG ANVIL_EGRESS_PORT; allow_direct_registries: false)
ENV ANVIL_EGRESS_SOCKET=/run/anvil-bench/egress.sock \
    ANVIL_EGRESS_LISTEN=127.0.0.1:${ANVIL_EGRESS_PORT} \
    ANVIL_ALLOW_DIRECT_REGISTRIES=false \
    HTTP_PROXY=http://127.0.0.1:${ANVIL_EGRESS_PORT} \
    HTTPS_PROXY=http://127.0.0.1:${ANVIL_EGRESS_PORT} \
    ALL_PROXY=http://127.0.0.1:${ANVIL_EGRESS_PORT} \
    NODE_USE_ENV_PROXY=1 \
    NO_PROXY=127.0.0.1,::1

ENV PATH="/sandbox/data/npm-global/bin:/sandbox/data/h/.local/bin:/sandbox/data/h/.cargo/bin:/sandbox/data/h/.pixi/bin:/sandbox/data/d/go/bin:/opt/node/bin:/opt/pi-roam/node_modules/.bin:/opt/rust/bin:/opt/zig:/opt/pixi/bin:/opt/uv/bin:/opt/gh/bin:/opt/chrome/bin:/opt/anvil-rs/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

USER 1000:1000
WORKDIR /sandbox/data/workspace

ENTRYPOINT ["/opt/pi-roam/entrypoint.sh"]
CMD ["pi-roam", "server", "--port", "8799"]
