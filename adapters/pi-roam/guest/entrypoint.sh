#!/usr/bin/env bash
set -euo pipefail

# PiRoamRuntime guest bench entrypoint (R001 / T401 / R008 / T711 / R005 / T805).
#
# Invariants:
# - Exports ANVIL_RS_HOME=/sandbox/data/d/anvil-rs (created 0700 under /sandbox/data,
#   refusing symlinks on every path component).
# - Enforces PI_ROAM_MODEL_CATALOG=disabled (never empty string).
# - Starts loopback-only `anvil-rs web` strictly on 127.0.0.1 (default port 18472)
#   with bounded startup health check (http://127.0.0.1:<port>/api/v2/healthz) and
#   bridges it via `socat` to `/.openshell/run/state.sock` (`0660`, group-accessible
#   via the `02770` setgid bind mount) when the runtime socket directory is present.
# - Starts the `anvil.swarm` persistent SQLite UDS daemon on `/.openshell/run/swarm.sock`
#   (`0660`) backed by `/sandbox/data/d/anvil-swarm/swarm.db` when the runtime socket
#   directory is present, validating socket/DB paths fail-closed and verifying `--healthcheck`.
# - Starts the in-container loopback-to-UDS egress relay on 127.0.0.1:18469 ->
#   `/.openshell/egress.sock` when the host-mounted egress socket is present and
#   not a symlink.
# - Supervises all child processes with `wait -n` and clean SIGTERM/SIGINT teardown
#   so any sidecar crash exits the container promptly instead of silently zombieing.
# - Never reads, writes, or locks legacy Python state directories.

export PI_ROAM_MODEL_CATALOG="disabled"

# Prevent inherited overrides from weakening loopback-only or state-dir isolation.
unset ANVIL_WEB_ALLOW_NON_LOOPBACK \
    ANVIL_WEB_AUTH_MODE \
    ANVIL_WEB_BROWSE_ROOT \
    ANVIL_WEB_PUBLIC_PORT \
    ANVIL_RS_STATE_DIR \
    ANVIL_SWARM_HOST \
    ANVIL_SWARM_PORT \
    ANVIL_SWARM_DB_PATH

if [[ -n "${ANVIL_RS_WEB_HOST:-}" && "${ANVIL_RS_WEB_HOST}" != "127.0.0.1" ]]; then
    echo "error: ANVIL_RS_WEB_HOST must be 127.0.0.1 (got '${ANVIL_RS_WEB_HOST}')" >&2
    exit 1
fi
readonly ANVIL_RS_WEB_HOST="127.0.0.1"

ANVIL_RS_WEB_PORT="${ANVIL_RS_WEB_PORT:-18472}"
if [[ ! "${ANVIL_RS_WEB_PORT}" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: ANVIL_RS_WEB_PORT must be a numeric TCP port in 1024..65535 (got '${ANVIL_RS_WEB_PORT}')" >&2
    exit 1
fi
if (( ANVIL_RS_WEB_PORT < 1024 || ANVIL_RS_WEB_PORT > 65535 )); then
    echo "error: ANVIL_RS_WEB_PORT out of range 1024..65535 (got '${ANVIL_RS_WEB_PORT}')" >&2
    exit 1
fi
if (( ANVIL_RS_WEB_PORT == 18469 )); then
    echo "error: ANVIL_RS_WEB_PORT collides with egress relay port 18469" >&2
    exit 1
fi
export ANVIL_RS_WEB_PORT

ANVIL_RS_WEB_HEALTH_ATTEMPTS="${ANVIL_RS_WEB_HEALTH_ATTEMPTS:-30}"
if [[ ! "${ANVIL_RS_WEB_HEALTH_ATTEMPTS}" =~ ^[1-9][0-9]*$ ]] || (( ANVIL_RS_WEB_HEALTH_ATTEMPTS < 1 || ANVIL_RS_WEB_HEALTH_ATTEMPTS > 300 )); then
    echo "error: ANVIL_RS_WEB_HEALTH_ATTEMPTS must be an integer in 1..300 (got '${ANVIL_RS_WEB_HEALTH_ATTEMPTS}')" >&2
    exit 1
fi

ANVIL_SWARM_HEALTH_ATTEMPTS="${ANVIL_SWARM_HEALTH_ATTEMPTS:-30}"
if [[ ! "${ANVIL_SWARM_HEALTH_ATTEMPTS}" =~ ^[1-9][0-9]*$ ]] || (( ANVIL_SWARM_HEALTH_ATTEMPTS < 1 || ANVIL_SWARM_HEALTH_ATTEMPTS > 300 )); then
    echo "error: ANVIL_SWARM_HEALTH_ATTEMPTS must be an integer in 1..300 (got '${ANVIL_SWARM_HEALTH_ATTEMPTS}')" >&2
    exit 1
fi

SANDBOX_DATA_ROOT="${ANVIL_BENCH_DATA_ROOT:-/sandbox/data}"
while [[ "${SANDBOX_DATA_ROOT}" == */ ]]; do
    SANDBOX_DATA_ROOT="${SANDBOX_DATA_ROOT%/}"
done
if [[ -z "${SANDBOX_DATA_ROOT}" || "${SANDBOX_DATA_ROOT}" != /* ]]; then
    echo "error: SANDBOX_DATA_ROOT must be a non-root absolute path" >&2
    exit 1
fi
if [[ "/${SANDBOX_DATA_ROOT}/" == *"/../"* ]]; then
    echo "error: SANDBOX_DATA_ROOT must not contain '..' segments" >&2
    exit 1
fi
if [[ -L "${SANDBOX_DATA_ROOT}" ]]; then
    echo "error: refusing symlink for SANDBOX_DATA_ROOT (${SANDBOX_DATA_ROOT})" >&2
    exit 1
fi
if [[ -e "${SANDBOX_DATA_ROOT}" && ! -d "${SANDBOX_DATA_ROOT}" ]]; then
    echo "error: SANDBOX_DATA_ROOT is not a directory (${SANDBOX_DATA_ROOT})" >&2
    exit 1
fi

ensure_safe_dir() {
    local target="$1"
    local mode="${2:-}"
    if [[ -L "${target}" ]]; then
        echo "error: refusing symlink at '${target}'" >&2
        exit 1
    fi
    if [[ -e "${target}" && ! -d "${target}" ]]; then
        echo "error: refusing non-directory at '${target}'" >&2
        exit 1
    fi
    if [[ ! -d "${target}" ]]; then
        if [[ -n "${mode}" ]]; then
            mkdir -m "${mode}" "${target}"
        else
            mkdir "${target}"
        fi
    fi
    if [[ -L "${target}" || ! -d "${target}" ]]; then
        echo "error: path failed post-create directory check '${target}'" >&2
        exit 1
    fi
    if [[ -n "${mode}" ]]; then
        chmod "${mode}" "${target}"
    fi
}

if [[ ! -d "${SANDBOX_DATA_ROOT}" ]]; then
    mkdir -p "${SANDBOX_DATA_ROOT}"
fi
if [[ -L "${SANDBOX_DATA_ROOT}" || ! -d "${SANDBOX_DATA_ROOT}" ]]; then
    echo "error: SANDBOX_DATA_ROOT failed directory verification (${SANDBOX_DATA_ROOT})" >&2
    exit 1
fi

for rel_dir in \
    "h" \
    "h/.local" \
    "h/.local/bin" \
    "cfg" \
    "d" \
    "s" \
    "c" \
    "r" \
    "npm-global" \
    "workspace"; do
    ensure_safe_dir "${SANDBOX_DATA_ROOT}/${rel_dir}"
done

if [[ "${SANDBOX_DATA_ROOT}" == "/sandbox/data" ]]; then
    EXPECTED_ANVIL_RS_HOME="/sandbox/data/d/anvil-rs"
else
    EXPECTED_ANVIL_RS_HOME="${SANDBOX_DATA_ROOT}/d/anvil-rs"
fi

if [[ -n "${ANVIL_RS_HOME:-}" && "${ANVIL_RS_HOME}" != "${EXPECTED_ANVIL_RS_HOME}" ]]; then
    echo "error: ANVIL_RS_HOME must be '${EXPECTED_ANVIL_RS_HOME}' (got '${ANVIL_RS_HOME}')" >&2
    exit 1
fi
ANVIL_RS_HOME="${EXPECTED_ANVIL_RS_HOME}"
export ANVIL_RS_HOME

ensure_safe_dir "${ANVIL_RS_HOME}" "0700"

resolved_root="$(cd "${SANDBOX_DATA_ROOT}" && pwd -P)"
resolved_anvil_home="$(cd "${ANVIL_RS_HOME}" && pwd -P)"
if [[ "${resolved_anvil_home}" != "${resolved_root}/d/anvil-rs" ]]; then
    echo "error: ANVIL_RS_HOME resolved outside sandbox data root" >&2
    exit 1
fi

if (( $# == 0 )); then
    echo "error: entrypoint requires a command to execute" >&2
    exit 2
fi

ANVIL_RS_BIN="${ANVIL_RS_BIN:-/opt/anvil-rs/bin/anvil-rs}"
if [[ ! -f "${ANVIL_RS_BIN}" || ! -x "${ANVIL_RS_BIN}" ]]; then
    echo "error: anvil-rs binary not executable at '${ANVIL_RS_BIN}'" >&2
    exit 1
fi

refuse_symlink_ancestors() {
    local dir="$1"
    local cur=""
    local IFS='/'
    read -r -a parts <<< "${dir#/}"
    for part in "${parts[@]}"; do
        [[ -z "${part}" ]] && continue
        cur="${cur}/${part}"
        if [[ -L "${cur}" ]]; then
            echo "error: refusing symlink ancestor '${cur}' for '${dir}'" >&2
            exit 1
        fi
    done
}

ANVIL_STATE_SOCKET="${ANVIL_STATE_SOCKET:-/.openshell/run/state.sock}"
if [[ ! "${ANVIL_STATE_SOCKET}" =~ ^/[A-Za-z0-9._/-]+$ || "/${ANVIL_STATE_SOCKET}/" == *"/../"* || "${ANVIL_STATE_SOCKET}" == *"//"* || "${ANVIL_STATE_SOCKET}" == */ ]]; then
    echo "error: invalid ANVIL_STATE_SOCKET path (${ANVIL_STATE_SOCKET})" >&2
    exit 1
fi
if (( ${#ANVIL_STATE_SOCKET} > 104 )); then
    echo "error: ANVIL_STATE_SOCKET path exceeds 104-byte AF_UNIX limit (${ANVIL_STATE_SOCKET})" >&2
    exit 1
fi
if [[ -L "${ANVIL_STATE_SOCKET}" ]]; then
    echo "error: refusing symlink for ANVIL_STATE_SOCKET (${ANVIL_STATE_SOCKET})" >&2
    exit 1
fi
STATE_SOCKET_DIR="$(dirname "${ANVIL_STATE_SOCKET}")"
refuse_symlink_ancestors "${STATE_SOCKET_DIR}"
if [[ -e "${STATE_SOCKET_DIR}" && ! -d "${STATE_SOCKET_DIR}" ]]; then
    echo "error: ANVIL_STATE_SOCKET parent is not a directory (${STATE_SOCKET_DIR})" >&2
    exit 1
fi
if [[ -e "${ANVIL_STATE_SOCKET}" && ! -S "${ANVIL_STATE_SOCKET}" ]]; then
    echo "error: refusing non-socket at ANVIL_STATE_SOCKET (${ANVIL_STATE_SOCKET})" >&2
    exit 1
fi

ANVIL_SWARM_SOCKET="${ANVIL_SWARM_SOCKET:-/.openshell/run/swarm.sock}"
if [[ ! "${ANVIL_SWARM_SOCKET}" =~ ^/[A-Za-z0-9._/-]+$ || "/${ANVIL_SWARM_SOCKET}/" == *"/../"* || "${ANVIL_SWARM_SOCKET}" == *"//"* || "${ANVIL_SWARM_SOCKET}" == */ ]]; then
    echo "error: invalid ANVIL_SWARM_SOCKET path (${ANVIL_SWARM_SOCKET})" >&2
    exit 1
fi
if (( ${#ANVIL_SWARM_SOCKET} > 104 )); then
    echo "error: ANVIL_SWARM_SOCKET path exceeds 104-byte AF_UNIX limit (${ANVIL_SWARM_SOCKET})" >&2
    exit 1
fi
if [[ "${ANVIL_SWARM_SOCKET}" == "${ANVIL_STATE_SOCKET}" ]]; then
    echo "error: ANVIL_SWARM_SOCKET must not collide with ANVIL_STATE_SOCKET (${ANVIL_SWARM_SOCKET})" >&2
    exit 1
fi
if [[ -L "${ANVIL_SWARM_SOCKET}" ]]; then
    echo "error: refusing symlink for ANVIL_SWARM_SOCKET (${ANVIL_SWARM_SOCKET})" >&2
    exit 1
fi
SWARM_SOCKET_DIR="$(dirname "${ANVIL_SWARM_SOCKET}")"
refuse_symlink_ancestors "${SWARM_SOCKET_DIR}"
if [[ -e "${SWARM_SOCKET_DIR}" && ! -d "${SWARM_SOCKET_DIR}" ]]; then
    echo "error: ANVIL_SWARM_SOCKET parent is not a directory (${SWARM_SOCKET_DIR})" >&2
    exit 1
fi
if [[ -e "${ANVIL_SWARM_SOCKET}" && ! -S "${ANVIL_SWARM_SOCKET}" ]]; then
    echo "error: refusing non-socket at ANVIL_SWARM_SOCKET (${ANVIL_SWARM_SOCKET})" >&2
    exit 1
fi

ANVIL_SWARM_DB="${ANVIL_SWARM_DB:-${SANDBOX_DATA_ROOT}/d/anvil-swarm/swarm.db}"
if [[ ! "${ANVIL_SWARM_DB}" =~ ^/[A-Za-z0-9._/-]+$ || "/${ANVIL_SWARM_DB}/" == *"/../"* || "${ANVIL_SWARM_DB}" == *"//"* || "${ANVIL_SWARM_DB}" == */ ]]; then
    echo "error: invalid ANVIL_SWARM_DB path (${ANVIL_SWARM_DB})" >&2
    exit 1
fi
if [[ -L "${ANVIL_SWARM_DB}" ]]; then
    echo "error: refusing symlink for ANVIL_SWARM_DB (${ANVIL_SWARM_DB})" >&2
    exit 1
fi
if [[ -d "${ANVIL_SWARM_DB}" ]]; then
    echo "error: ANVIL_SWARM_DB must not be a directory (${ANVIL_SWARM_DB})" >&2
    exit 1
fi
SWARM_DB_DIR="$(dirname "${ANVIL_SWARM_DB}")"
refuse_symlink_ancestors "${SWARM_DB_DIR}"
if [[ -e "${SWARM_DB_DIR}" && ! -d "${SWARM_DB_DIR}" ]]; then
    echo "error: ANVIL_SWARM_DB parent is not a directory (${SWARM_DB_DIR})" >&2
    exit 1
fi

ANVIL_SWARM_PLUGIN_ENTRY="${ANVIL_SWARM_PLUGIN_ENTRY:-/etc/pi/plugins/anvil.swarm/plugin.ts}"
ANVIL_NODE_BIN="${ANVIL_NODE_BIN:-node}"
ANVIL_SWARM_DB_PATH="${ANVIL_SWARM_DB}"
export ANVIL_SWARM_SOCKET ANVIL_SWARM_DB ANVIL_SWARM_DB_PATH

EGRESS_PID=""
ANVIL_WEB_PID=""
STATE_BRIDGE_PID=""
STATE_SOCKET_CREATED=0
SWARM_PID=""
SWARM_SOCKET_CREATED=0
MAIN_PID=""
CLEANED_UP=0

pid_is_alive() {
    local pid="$1"
    if [[ -z "${pid}" ]] || ! kill -0 "${pid}" 2>/dev/null; then
        return 1
    fi
    if [[ -r "/proc/${pid}/stat" ]]; then
        local stat_line state
        stat_line="$(<"/proc/${pid}/stat")" || return 1
        state="${stat_line##*) }"
        state="${state%% *}"
        if [[ "${state}" == "Z" || "${state}" == "X" ]]; then
            return 1
        fi
    fi
    return 0
}

stop_pid() {
    local pid="$1"
    local sig="${2:-TERM}"
    if pid_is_alive "${pid}"; then
        kill "-${sig}" "${pid}" 2>/dev/null || true
    fi
}

wait_for_exit() {
    local pid="$1"
    local tries=0
    while pid_is_alive "${pid}" && (( tries < 25 )); do
        sleep 0.1
        tries=$(( tries + 1 ))
    done
    if pid_is_alive "${pid}"; then
        kill -KILL "${pid}" 2>/dev/null || true
    fi
    if [[ -n "${pid}" ]]; then
        wait "${pid}" 2>/dev/null || true
    fi
}

cleanup() {
    if (( CLEANED_UP == 1 )); then
        return
    fi
    CLEANED_UP=1
    stop_pid "${MAIN_PID}" "TERM"
    stop_pid "${SWARM_PID}" "TERM"
    stop_pid "${STATE_BRIDGE_PID}" "TERM"
    stop_pid "${ANVIL_WEB_PID}" "TERM"
    stop_pid "${EGRESS_PID}" "TERM"
    wait_for_exit "${MAIN_PID}"
    wait_for_exit "${SWARM_PID}"
    wait_for_exit "${STATE_BRIDGE_PID}"
    wait_for_exit "${ANVIL_WEB_PID}"
    wait_for_exit "${EGRESS_PID}"
    if (( SWARM_SOCKET_CREATED == 1 )) && [[ ! -L "${ANVIL_SWARM_SOCKET}" && -S "${ANVIL_SWARM_SOCKET}" ]]; then
        rm -f -- "${ANVIL_SWARM_SOCKET}" 2>/dev/null || true
    fi
    if (( STATE_SOCKET_CREATED == 1 )) && [[ ! -L "${ANVIL_STATE_SOCKET}" && -S "${ANVIL_STATE_SOCKET}" ]]; then
        rm -f -- "${ANVIL_STATE_SOCKET}" 2>/dev/null || true
    fi
}

on_signal() {
    local sig="$1"
    cleanup
    if [[ "${sig}" == "INT" ]]; then
        exit 130
    fi
    exit 143
}

trap 'on_signal TERM' SIGTERM
trap 'on_signal INT' SIGINT
trap cleanup EXIT

egress_relay_listening() {
    local proc_tcp="${1:-/proc/net/tcp}"
    if [[ -r "${proc_tcp}" ]]; then
        grep -Eq '^[[:space:]]*[0-9]+:[[:space:]]+(0100007F|7F000001):4825[[:space:]]+[0-9A-F]{8}:[0-9A-F]{4}[[:space:]]+0A([[:space:]]|$)' "${proc_tcp}"
        return $?
    fi
    if command -v ss >/dev/null 2>&1; then
        local ss_out=""
        if ss_out="$(ss -H -ltn 'sport = :18469' 2>/dev/null)"; then
            grep -Eq '^LISTEN[[:space:]]+[0-9]+[[:space:]]+[0-9]+[[:space:]]+127\.0\.0\.1:18469([[:space:]]|$)' <<< "${ss_out}"
            return $?
        fi
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import socket, sys
try:
    with socket.create_connection(("127.0.0.1", 18469), timeout=0.5):
        sys.exit(0)
except OSError:
    sys.exit(1)' >/dev/null 2>&1
        return $?
    fi
    return 1
}

ANVIL_EGRESS_SOCKET="${ANVIL_EGRESS_SOCKET:-/.openshell/egress.sock}"
if [[ ! "${ANVIL_EGRESS_SOCKET}" =~ ^/[A-Za-z0-9._/-]+$ || "/${ANVIL_EGRESS_SOCKET}/" == *"/../"* ]]; then
    echo "error: invalid ANVIL_EGRESS_SOCKET path (${ANVIL_EGRESS_SOCKET})" >&2
    exit 1
fi
if [[ -L "${ANVIL_EGRESS_SOCKET}" ]]; then
    echo "error: refusing symlink for ANVIL_EGRESS_SOCKET (${ANVIL_EGRESS_SOCKET})" >&2
    exit 1
fi
if [[ -S "${ANVIL_EGRESS_SOCKET}" ]]; then
    if ! command -v socat >/dev/null 2>&1; then
        echo "error: socat is required when ANVIL_EGRESS_SOCKET is present" >&2
        exit 1
    fi
    socat "TCP-LISTEN:18469,bind=127.0.0.1,reuseaddr,fork" \
        "UNIX-CONNECT:${ANVIL_EGRESS_SOCKET}" &
    EGRESS_PID=$!

    egress_ready=0
    for (( attempt = 1; attempt <= 20; attempt++ )); do
        if ! pid_is_alive "${EGRESS_PID}"; then
            echo "error: egress relay (socat) exited prematurely; failed to bind 127.0.0.1:18469" >&2
            exit 1
        fi
        if egress_relay_listening; then
            egress_ready=1
            break
        fi
        sleep 0.05
    done
    if (( egress_ready != 1 )) || ! pid_is_alive "${EGRESS_PID}"; then
        echo "error: egress relay (socat) failed readiness check on 127.0.0.1:18469" >&2
        exit 1
    fi
fi

readonly ANVIL_RS_WEB_URL="http://127.0.0.1:${ANVIL_RS_WEB_PORT}"
readonly ANVIL_RS_WEB_HEALTH_URL="${ANVIL_RS_WEB_URL}/api/v2/healthz"
export ANVIL_RS_WEB_URL

"${ANVIL_RS_BIN}" web \
    --cwd "${SANDBOX_DATA_ROOT}/workspace" \
    --host "${ANVIL_RS_WEB_HOST}" \
    --port "${ANVIL_RS_WEB_PORT}" &
ANVIL_WEB_PID=$!

probe_anvil_web_health() {
    if command -v curl >/dev/null 2>&1; then
        curl --noproxy '*' -fsS --connect-timeout 1 --max-time 1 "${ANVIL_RS_WEB_HEALTH_URL}" >/dev/null 2>&1
    else
        env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
            "${ANVIL_RS_BIN}" web healthcheck \
            --host "${ANVIL_RS_WEB_HOST}" \
            --port "${ANVIL_RS_WEB_PORT}" \
            --timeout-ms 1000 >/dev/null 2>&1
    fi
}

healthy=0
for (( attempt = 1; attempt <= ANVIL_RS_WEB_HEALTH_ATTEMPTS; attempt++ )); do
    if [[ -n "${EGRESS_PID}" ]] && ! pid_is_alive "${EGRESS_PID}"; then
        echo "error: egress relay (socat) exited prematurely during startup" >&2
        exit 1
    fi
    if ! pid_is_alive "${ANVIL_WEB_PID}"; then
        echo "error: anvil-rs web exited prematurely before passing health check" >&2
        exit 1
    fi
    if probe_anvil_web_health; then
        healthy=1
        break
    fi
    sleep 0.2
done

if (( healthy != 1 )); then
    echo "error: anvil-rs web failed startup health check at ${ANVIL_RS_WEB_HEALTH_URL}" >&2
    exit 1
fi

if [[ -d "${STATE_SOCKET_DIR}" ]]; then
    if ! command -v socat >/dev/null 2>&1; then
        echo "error: socat is required when ANVIL_STATE_SOCKET directory is present" >&2
        exit 1
    fi
    if [[ -L "${ANVIL_STATE_SOCKET}" ]]; then
        echo "error: refusing symlink for ANVIL_STATE_SOCKET (${ANVIL_STATE_SOCKET})" >&2
        exit 1
    fi
    if [[ -e "${ANVIL_STATE_SOCKET}" && ! -S "${ANVIL_STATE_SOCKET}" ]]; then
        echo "error: refusing non-socket at ANVIL_STATE_SOCKET (${ANVIL_STATE_SOCKET})" >&2
        exit 1
    fi
    if [[ -S "${ANVIL_STATE_SOCKET}" ]]; then
        rm -f -- "${ANVIL_STATE_SOCKET}"
    fi
    (
        umask 0007
        exec socat "UNIX-LISTEN:${ANVIL_STATE_SOCKET},mode=0660,reuseaddr,fork" \
            "TCP:127.0.0.1:${ANVIL_RS_WEB_PORT}"
    ) &
    STATE_BRIDGE_PID=$!
    STATE_SOCKET_CREATED=1

    state_bridge_ready=0
    for (( attempt = 1; attempt <= 20; attempt++ )); do
        if ! pid_is_alive "${STATE_BRIDGE_PID}"; then
            echo "error: state.sock bridge (socat) exited prematurely; failed to bind ${ANVIL_STATE_SOCKET}" >&2
            exit 1
        fi
        if [[ -S "${ANVIL_STATE_SOCKET}" && ! -L "${ANVIL_STATE_SOCKET}" ]]; then
            state_bridge_ready=1
            break
        fi
        sleep 0.05
    done
    if (( state_bridge_ready != 1 )) || ! pid_is_alive "${STATE_BRIDGE_PID}"; then
        echo "error: state.sock bridge (socat) failed readiness check on ${ANVIL_STATE_SOCKET}" >&2
        exit 1
    fi
fi

if [[ -d "${SWARM_SOCKET_DIR}" ]]; then
    if ! command -v "${ANVIL_NODE_BIN}" >/dev/null 2>&1; then
        echo "error: node binary not executable at '${ANVIL_NODE_BIN}'" >&2
        exit 1
    fi
    if [[ -L "${ANVIL_SWARM_PLUGIN_ENTRY}" || ! -f "${ANVIL_SWARM_PLUGIN_ENTRY}" || ! -r "${ANVIL_SWARM_PLUGIN_ENTRY}" ]]; then
        echo "error: anvil.swarm plugin entry not readable regular file at '${ANVIL_SWARM_PLUGIN_ENTRY}'" >&2
        exit 1
    fi
    if [[ -L "${ANVIL_SWARM_SOCKET}" ]]; then
        echo "error: refusing symlink for ANVIL_SWARM_SOCKET (${ANVIL_SWARM_SOCKET})" >&2
        exit 1
    fi
    if [[ -e "${ANVIL_SWARM_SOCKET}" && ! -S "${ANVIL_SWARM_SOCKET}" ]]; then
        echo "error: refusing non-socket at ANVIL_SWARM_SOCKET (${ANVIL_SWARM_SOCKET})" >&2
        exit 1
    fi
    if [[ "${SWARM_DB_DIR}" == "${SANDBOX_DATA_ROOT}/d/anvil-swarm" ]]; then
        ensure_safe_dir "${SWARM_DB_DIR}" "0700"
    fi
    pre_swarm_sock_id=""
    if [[ -S "${ANVIL_SWARM_SOCKET}" && ! -L "${ANVIL_SWARM_SOCKET}" ]]; then
        pre_swarm_sock_id="$(stat -c '%d:%i' -- "${ANVIL_SWARM_SOCKET}" 2>/dev/null || true)"
    fi
    (
        umask 0007
        exec "${ANVIL_NODE_BIN}" "${ANVIL_SWARM_PLUGIN_ENTRY}" --chat \
            --socket "${ANVIL_SWARM_SOCKET}" \
            --db "${ANVIL_SWARM_DB}"
    ) &
    SWARM_PID=$!

    swarm_ready=0
    for (( attempt = 1; attempt <= ANVIL_SWARM_HEALTH_ATTEMPTS; attempt++ )); do
        if [[ -n "${EGRESS_PID}" ]] && ! pid_is_alive "${EGRESS_PID}"; then
            echo "error: egress relay (socat) exited prematurely during anvil.swarm startup" >&2
            exit 1
        fi
        if ! pid_is_alive "${ANVIL_WEB_PID}"; then
            echo "error: anvil-rs web exited prematurely during anvil.swarm startup" >&2
            exit 1
        fi
        if [[ -n "${STATE_BRIDGE_PID}" ]] && ! pid_is_alive "${STATE_BRIDGE_PID}"; then
            echo "error: state.sock bridge (socat) exited prematurely during anvil.swarm startup" >&2
            exit 1
        fi
        if ! pid_is_alive "${SWARM_PID}"; then
            echo "error: anvil.swarm daemon exited prematurely before passing health check" >&2
            exit 1
        fi
        if [[ -S "${ANVIL_SWARM_SOCKET}" && ! -L "${ANVIL_SWARM_SOCKET}" ]]; then
            cur_swarm_sock_id="$(stat -c '%d:%i' -- "${ANVIL_SWARM_SOCKET}" 2>/dev/null || true)"
            if [[ -n "${cur_swarm_sock_id}" && "${cur_swarm_sock_id}" != "${pre_swarm_sock_id}" ]]; then
                SWARM_SOCKET_CREATED=1
                if "${ANVIL_NODE_BIN}" "${ANVIL_SWARM_PLUGIN_ENTRY}" \
                    --healthcheck \
                    --socket "${ANVIL_SWARM_SOCKET}" \
                    --timeout-ms 1000 >/dev/null 2>&1; then
                    swarm_ready=1
                    break
                fi
            fi
        fi
        sleep 0.1
    done
    if (( swarm_ready != 1 )) || ! pid_is_alive "${SWARM_PID}"; then
        echo "error: anvil.swarm daemon failed startup health check on ${ANVIL_SWARM_SOCKET}" >&2
        exit 1
    fi
fi

if [[ -n "${EGRESS_PID}" ]] && ! pid_is_alive "${EGRESS_PID}"; then
    echo "error: egress relay (socat) exited before launching command" >&2
    exit 1
fi
if ! pid_is_alive "${ANVIL_WEB_PID}"; then
    echo "error: anvil-rs web exited before launching command" >&2
    exit 1
fi
if [[ -n "${STATE_BRIDGE_PID}" ]] && ! pid_is_alive "${STATE_BRIDGE_PID}"; then
    echo "error: state.sock bridge (socat) exited before launching command" >&2
    exit 1
fi
if [[ -n "${SWARM_PID}" ]] && ! pid_is_alive "${SWARM_PID}"; then
    echo "error: anvil.swarm daemon exited before launching command" >&2
    exit 1
fi

"$@" &
MAIN_PID=$!

SUPERVISED_PIDS=("${MAIN_PID}" "${ANVIL_WEB_PID}")
if [[ -n "${EGRESS_PID}" ]]; then
    SUPERVISED_PIDS+=("${EGRESS_PID}")
fi
if [[ -n "${STATE_BRIDGE_PID}" ]]; then
    SUPERVISED_PIDS+=("${STATE_BRIDGE_PID}")
fi
if [[ -n "${SWARM_PID}" ]]; then
    SUPERVISED_PIDS+=("${SWARM_PID}")
fi

exit_rc=0
exited_pid=""
wait -n -p exited_pid "${SUPERVISED_PIDS[@]}" || exit_rc=$?

if [[ "${exited_pid}" == "${MAIN_PID}" ]]; then
    MAIN_PID=""
    exit "${exit_rc}"
fi

if [[ "${exited_pid}" == "${ANVIL_WEB_PID}" ]]; then
    echo "error: supervised anvil-rs web process exited unexpectedly (code=${exit_rc})" >&2
    ANVIL_WEB_PID=""
elif [[ -n "${EGRESS_PID}" && "${exited_pid}" == "${EGRESS_PID}" ]]; then
    echo "error: supervised egress relay exited unexpectedly (code=${exit_rc})" >&2
    EGRESS_PID=""
elif [[ -n "${STATE_BRIDGE_PID}" && "${exited_pid}" == "${STATE_BRIDGE_PID}" ]]; then
    echo "error: supervised state.sock bridge exited unexpectedly (code=${exit_rc})" >&2
    STATE_BRIDGE_PID=""
elif [[ -n "${SWARM_PID}" && "${exited_pid}" == "${SWARM_PID}" ]]; then
    echo "error: supervised anvil.swarm daemon exited unexpectedly (code=${exit_rc})" >&2
    SWARM_PID=""
else
    echo "error: supervised child process (pid=${exited_pid:-unknown}) exited unexpectedly (code=${exit_rc})" >&2
fi

if (( exit_rc == 0 )); then
    exit_rc=1
fi
exit "${exit_rc}"
