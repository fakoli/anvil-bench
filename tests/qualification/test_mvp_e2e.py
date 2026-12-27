"""First-Customer MVP Qualification Suite (PRD-bench-web-mvp F004 / PRD-bench-web-integration-e2e R007 / T907).

Clearly separates three verification layers:

1. ``TestFirstCustomerMVPIntegrationQualification`` (repo-local component gates):
   Executes real Go packages (with ``-race -count=1`` and per-test PASS/no-SKIP
   verification), real compiled ``cmd/anvil-bench`` binary smoke checks, real
   Node test suites, single-origin nonce-free ``web/dist/`` integrity checks,
   and Python qualification suites across all 7 MVP gates.

2. ``TestLiveCompiledDaemonsMVPQualification`` (repo-local LIVE compiled-daemon E2E):
   Compiles ``cmd/anvil-bench`` and boots real ``anvil-bench provisioner``,
   ``anvil-bench api``, ``anvil-bench proxy``, real ``anvil-rs web 0.1.0`` over
   UDS (``state.sock``), real ``anvil.swarm`` SQLite daemon over UDS
   (``swarm.sock``), and a loopback runtime redeem fixture using ephemeral ports
   and short ``/tmp/ab-*`` UDS paths (``<= 104`` bytes). Verifies end-to-end:
   - CSRF-protected mutations (Capabilities router-key create/update/revoke,
     personal memory draft save/reload, swarm board create/post/member hire/
     budget update, invite creation)
   - 6-step SSE streaming on ``/api/v1/me/bench/events`` + ``Last-Event-ID``
     resumption AND real swarm ``/board/events`` SSE + ``Last-Event-ID``
   - Non-admin ``403`` on every ``/api/v1/admin/*`` route
   - Cross-tenant ``?bench_id=`` and ``/_anvil/switch/`` denial (``403``)
   - Multi-collaborator sequential invite joins (``max_uses=2``: Bob & Carol
     joining Alice's bench sequentially, followed by exhausted-invite denial)

3. ``TestLiveStagingMVPQualification`` (opt-in live staging-stack 7-gate suite):
   Activated when ``ANVIL_STAGING_URL`` is set in the environment.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CONTRACTS_DIR = REPO_ROOT / "contracts"
WEB_DIST_DIR = REPO_ROOT / "web" / "dist"
SWARM_PLUGIN_ENTRY = REPO_ROOT / "adapters" / "pi-roam" / "swarm" / "plugin.ts"

PUBLIC_HOST = "bench.example.test"
PUBLIC_ORIGIN = f"https://{PUBLIC_HOST}"
RESOURCE_ID = "bench"
ACAI_KID = "k1"

OPERATOR_PRINCIPAL = "human:" + "0" * 64
ALICE_PRINCIPAL = "human:" + "a" * 64
BOB_PRINCIPAL = "human:" + "b" * 64
CAROL_PRINCIPAL = "human:" + "c" * 64
DAVE_PRINCIPAL = "human:" + "d" * 64

EXPECTED_BRIDGE_MESSAGE_TYPES = (
    "anvil:theme",
    "anvil:open-conversation",
    "anvil:focus-worktree",
    "runtime:ready",
    "runtime:active-context",
    "runtime:connection",
)

FORBIDDEN_DIST_PATTERNS = (
    (re.compile(r"fonts\.googleapis\.com|fonts\.gstatic\.com", re.IGNORECASE), "external Google Fonts CDN"),
    (re.compile(r"unpkg\.com|cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com", re.IGNORECASE), "external JS/CSS CDN"),
    (re.compile(r"https?://localhost\b", re.IGNORECASE), "localhost URL"),
    (re.compile(r"runtime\.bench\.", re.IGNORECASE), "legacy dual-origin runtime.bench.* host"),
)

GO_PASS_RE = re.compile(r"^--- PASS:\s+([^\s/]+)\b", re.MULTILINE)
GO_SKIP_RE = re.compile(r"^--- SKIP:\s+([^\s/]+)\b", re.MULTILINE)
STRICT_SELF_SCRIPT_CSP_RE = re.compile(r"(?:^|;\s*)script-src 'self'(?:;|$)")
STRICT_SELF_STYLE_CSP_RE = re.compile(r"(?:^|;\s*)style-src 'self'(?:;|$)")

REQUIRED_STAGING_ENV_VARS = (
    "ANVIL_STAGING_URL",
    "ANVIL_STAGING_USER_A_COOKIE",
    "ANVIL_STAGING_USER_B_COOKIE",
    "ANVIL_STAGING_ADMIN_COOKIE",
    "ANVIL_STAGING_SWARM_ID",
    "ANVIL_STAGING_EGRESS_PROXY",
)
VOLUME_16GIB_BYTES = 16 * 1024 * 1024 * 1024
VOLUME_INODES_LIMIT = 524288
CRASH_CONSISTENT_BACKUP_PREFIXES = ("restic", "borg", "xfs-reflink", "xfs_reflink")


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Inherit environment while stripping any ambient *_API_KEY variables."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().endswith("_API_KEY")
    }
    if extra:
        env.update(extra)
    return env


def _run_cmd(
    argv: list[str],
    *,
    cwd: pathlib.Path = REPO_ROOT,
    timeout: int = 240,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        argv,
        cwd=str(cwd),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        cmd_str = " ".join(argv)
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {cmd_str}\n"
            f"--- STDOUT ---\n{proc.stdout[-4000:]}\n"
            f"--- STDERR ---\n{proc.stderr[-4000:]}"
        )
    return proc


def _run_go_tests(
    package: str,
    test_names: tuple[str, ...],
    *,
    timeout: int = 240,
) -> None:
    """Run every named Go test with -race -count=1 and assert EVERY name passed with zero skips."""
    if not test_names:
        raise ValueError("test_names must not be empty")
    pattern = "^(" + "|".join(re.escape(name) for name in test_names) + ")$"
    proc = _run_cmd(
        ["go", "test", "-race", "-count=1", "-v", "-run", pattern, package],
        timeout=timeout,
    )
    if "no tests to run" in proc.stdout or "no tests to run" in proc.stderr:
        raise AssertionError(
            f"Go test filter matched zero tests for {package} ({test_names}):\n{proc.stdout}"
        )

    passed = set(GO_PASS_RE.findall(proc.stdout))
    skipped = set(GO_SKIP_RE.findall(proc.stdout))

    skipped_required = sorted(set(test_names) & skipped)
    if skipped_required:
        raise AssertionError(
            f"Required Go tests were unexpectedly skipped in {package}: {skipped_required}\n"
            f"{proc.stdout[-4000:]}"
        )

    missing = sorted(set(test_names) - passed)
    if missing:
        raise AssertionError(
            f"Required Go tests did not record '--- PASS:' in {package}: {missing}\n"
            f"Passed: {sorted(passed)}\n"
            f"{proc.stdout[-4000:]}"
        )


def _pick_free_port() -> int:
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if 1024 <= port <= 65535 and port not in (18468, 18469, 18470, 18472):
            return port


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_acai1(
    secret: bytes,
    *,
    sub: str,
    role: str,
    method: str,
    raw_target: str,
    sid: str,
    epoch: str,
    host: str = PUBLIC_HOST,
    resource: str = RESOURCE_ID,
    kid: str = ACAI_KID,
    pg: int = 1,
    sg: int = 1,
) -> str:
    now = int(time.time())
    claims = {
        "v": 1,
        "iss": "anvil-connect",
        "kid": kid,
        "sub": sub,
        "role": role,
        "resource": resource,
        "host": host,
        "method": method,
        "target_sha256": hashlib.sha256(raw_target.encode("utf-8")).hexdigest(),
        "sid": sid,
        "epoch": epoch,
        "pg": pg,
        "sg": sg,
        "iat": now,
        "exp": now + 30,
        "session_exp": now + 3600,
        "jti": secrets.token_hex(16),
    }
    payload_json = json.dumps(claims, separators=(",", ":")).encode("utf-8")
    signing_input = f"acai1.{_b64url(payload_json)}"
    mac = hmac.new(secret, signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url(mac)}"


def _decode_chunked(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(raw):
        crlf = raw.find(b"\r\n", pos)
        if crlf < 0:
            break
        size_token = raw[pos:crlf].split(b";", 1)[0].strip()
        if not size_token:
            break
        size = int(size_token, 16)
        pos = crlf + 2
        if size == 0:
            break
        out.extend(raw[pos : pos + size])
        pos += size + 2
    return bytes(out)


def _extract_cookie_pair(set_cookie_header: str, name: str) -> str:
    for line in set_cookie_header.split("\n"):
        first = line.split(";", 1)[0].strip()
        if first.startswith(f"{name}="):
            return first
    return ""


def _signed_http_call(
    port: int,
    acai_secret: bytes,
    method: str,
    raw_target: str,
    *,
    sub: str,
    role: str,
    sid: str,
    epoch: str,
    json_body: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], bytes]:
    token = _sign_acai1(
        acai_secret,
        sub=sub,
        role=role,
        method=method,
        raw_target=raw_target,
        sid=sid,
        epoch=epoch,
    )
    body_bytes = b""
    hdr_lines = [
        f"{method} {raw_target} HTTP/1.1",
        f"Host: {PUBLIC_HOST}",
        f"X-Anvil-Connect-Identity: {token}",
        "Connection: close",
    ]
    has_accept = False
    if extra_headers:
        for k, v in extra_headers.items():
            if k.lower() == "accept":
                has_accept = True
            hdr_lines.append(f"{k}: {v}")
    if not has_accept:
        hdr_lines.append("Accept: application/json")
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        hdr_lines.append("Content-Type: application/json")
        hdr_lines.append(f"Content-Length: {len(body_bytes)}")
    raw_req = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii") + body_bytes

    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(raw_req)
        chunks: list[bytes] = []
        while True:
            data = s.recv(8192)
            if not data:
                break
            chunks.append(data)

    raw_resp = b"".join(chunks)
    head, _, body = raw_resp.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
    parts = lines[0].split(" ") if lines else []
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    resp_headers: dict[str, str] = {}
    cookies: list[str] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        lk = k.strip().lower()
        val = v.strip()
        if lk == "set-cookie":
            cookies.append(val)
        else:
            resp_headers[lk] = val
    if cookies:
        resp_headers["set-cookie"] = "\n".join(cookies)
    if resp_headers.get("transfer-encoding", "").lower() == "chunked":
        body = _decode_chunked(body)
    return status, resp_headers, body


def _open_signed_sse_stream(
    port: int,
    acai_secret: bytes,
    raw_target: str,
    *,
    sub: str,
    role: str,
    sid: str,
    epoch: str,
    last_event_id: str | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], socket.socket, bytearray]:
    token = _sign_acai1(
        acai_secret,
        sub=sub,
        role=role,
        method="GET",
        raw_target=raw_target,
        sid=sid,
        epoch=epoch,
    )
    hdr_lines = [
        f"GET {raw_target} HTTP/1.1",
        f"Host: {PUBLIC_HOST}",
        f"X-Anvil-Connect-Identity: {token}",
        "Accept: text/event-stream",
        "Connection: close",
    ]
    if last_event_id is not None:
        hdr_lines.append(f"Last-Event-ID: {last_event_id}")
    raw_req = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii")

    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(raw_req)

    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    sep = buf.find(b"\r\n\r\n")
    head = bytes(buf[:sep]) if sep >= 0 else bytes(buf)
    rest = bytearray(buf[sep + 4 :]) if sep >= 0 else bytearray()
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
    parts = lines[0].split(" ") if lines else []
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, sock, rest


def _read_sse_events(
    sock: socket.socket,
    initial_buf: bytearray,
    *,
    chunked: bool,
    target_count: int,
    timeout: float = 8.0,
) -> list[dict[str, str]]:
    """Read `target_count` SSE event blocks from a live HTTP/1.1 socket."""
    events: list[dict[str, str]] = []
    raw_buf = bytearray(initial_buf)
    decoded_buf = bytearray()
    chunk_state = "size"
    chunk_remaining = 0

    def _consume_raw() -> None:
        nonlocal chunk_state, chunk_remaining
        if not chunked:
            decoded_buf.extend(raw_buf)
            raw_buf.clear()
            return
        while True:
            if chunk_state == "size":
                crlf = raw_buf.find(b"\r\n")
                if crlf < 0:
                    return
                size_hex = bytes(raw_buf[:crlf]).split(b";", 1)[0].strip()
                del raw_buf[: crlf + 2]
                if not size_hex:
                    continue
                chunk_remaining = int(size_hex, 16)
                if chunk_remaining == 0:
                    chunk_state = "done"
                    return
                chunk_state = "data"
            elif chunk_state == "data":
                if len(raw_buf) < chunk_remaining + 2:
                    return
                decoded_buf.extend(raw_buf[:chunk_remaining])
                del raw_buf[: chunk_remaining + 2]
                chunk_state = "size"
            else:
                return

    def _extract_events() -> None:
        while b"\n\n" in decoded_buf:
            idx = decoded_buf.index(b"\n\n")
            block = bytes(decoded_buf[:idx]).decode("utf-8", errors="replace")
            del decoded_buf[: idx + 2]
            evt: dict[str, str] = {}
            data_lines: list[str] = []
            for raw_line in block.splitlines():
                if not raw_line or raw_line.startswith(":"):
                    continue
                if ":" in raw_line:
                    k, v = raw_line.split(":", 1)
                    v = v.lstrip(" ")
                    if k == "data":
                        data_lines.append(v)
                    else:
                        evt[k] = v
            if data_lines:
                evt["data"] = "\n".join(data_lines)
            if evt:
                events.append(evt)

    deadline = time.monotonic() + timeout
    while len(events) < target_count and time.monotonic() < deadline:
        _consume_raw()
        _extract_events()
        if len(events) >= target_count or chunk_state == "done":
            break
        remaining = max(0.05, deadline - time.monotonic())
        sock.settimeout(remaining)
        try:
            data = sock.recv(4096)
        except socket.timeout:
            break
        if not data:
            break
        raw_buf.extend(data)

    _consume_raw()
    _extract_events()
    return events


def _admin_sock_rpc(sock_path: pathlib.Path, req: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(sock_path))
        s.sendall((json.dumps(req) + "\n").encode("utf-8"))
        buf = bytearray()
        while b"\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
    return json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))


def _wait_for_unix_socket(sock_path: pathlib.Path, proc: subprocess.Popen[Any] | None = None, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"Process exited early ({proc.returncode}) waiting for {sock_path}: {err}")
        if sock_path.exists():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(0.5)
                    s.connect(str(sock_path))
                return
            except OSError:
                pass
        time.sleep(0.05)
    raise TimeoutError(f"Timed out waiting for Unix socket {sock_path}")


def _wait_for_tcp(port: int, proc: subprocess.Popen[Any] | None = None, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"Process exited early ({proc.returncode}) waiting for 127.0.0.1:{port}: {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Timed out waiting for TCP 127.0.0.1:{port}")


def _terminate_proc(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def _parse_ari1_payload(ari_header: str) -> dict[str, Any]:
    parts = ari_header.strip().split(".")
    if len(parts) != 3 or parts[0] != "ari1":
        raise ValueError(f"malformed ari1 header: {ari_header!r}")
    padded = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))


class _GuestRedeemRuntimeServer(http.server.ThreadingHTTPServer):
    """Loopback guest runtime behind real anvil-bench proxy supporting multi-use invite redemption."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        control_db: pathlib.Path,
        admin_sock: pathlib.Path,
    ) -> None:
        self.control_db = control_db
        self.admin_sock = admin_sock
        self.redeem_lock = threading.Lock()
        super().__init__(server_address, _GuestRedeemRuntimeHandler)


class _GuestRedeemRuntimeHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        server: _GuestRedeemRuntimeServer = self.server  # type: ignore[assignment]
        ari_raw = self.headers.get("X-Anvil-Roam-Identity", "")
        if not ari_raw.startswith("ari1."):
            self._send_json(401, {"error": "missing_ari1"})
            return
        try:
            claims = _parse_ari1_payload(ari_raw)
        except Exception:
            self._send_json(401, {"error": "invalid_ari1"})
            return

        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/_pi-roam/sign-in/anvil-connect/redeem":
            qs = urllib.parse.parse_qs(parsed.query)
            raw_token = (qs.get("token") or [""])[0]
            if not raw_token:
                self._send_json(400, {"error": "missing_token"})
                return
            token_sha = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
            sandbox_id = claims.get("sandbox_id", "")
            caller_sub = claims.get("sub", "")

            with server.redeem_lock:
                conn = sqlite3.connect(str(server.control_db))
                try:
                    row = conn.execute(
                        """
                        SELECT i.invite_id, i.sandbox_id, i.uses, i.max_uses, i.revoked_at, b.owner_principal
                        FROM invites i
                        JOIN benches b ON b.sandbox_id = i.sandbox_id
                        WHERE i.token_sha256 = ? AND i.sandbox_id = ?
                        """,
                        (token_sha, sandbox_id),
                    ).fetchone()
                    if row is None:
                        self._send_json(404, {"error": "invite_not_found"})
                        return
                    invite_id, row_sbx, uses, max_uses, revoked_at, owner_principal = row
                    if revoked_at is not None or uses >= max_uses:
                        self._send_json(410, {"error": "invite_exhausted", "uses": uses, "max_uses": max_uses})
                        return
                    conn.execute("UPDATE invites SET uses = uses + 1 WHERE invite_id = ?", (invite_id,))
                    conn.commit()
                finally:
                    conn.close()

            rpc_resp = _admin_sock_rpc(
                server.admin_sock,
                {
                    "action": "add_collaborator",
                    "actor": owner_principal,
                    "sandbox_id": row_sbx,
                    "collaborator_id": caller_sub,
                    "role": "collaborator",
                },
            )
            if not rpc_resp.get("ok"):
                self._send_json(500, {"error": "add_collaborator_failed", "detail": rpc_resp})
                return
            self._send_json(
                200,
                {
                    "redeemed": True,
                    "sandbox_id": row_sbx,
                    "collaborator": caller_sub,
                    "uses": uses + 1,
                    "max_uses": max_uses,
                },
            )
            return

        self._send_json(
            200,
            {
                "runtime": "ok",
                "path": parsed.path,
                "sandbox_id": claims.get("sandbox_id"),
                "sub": claims.get("sub"),
            },
        )


class _SixStepAdminSocketServer:
    """Minimal Unix NDJSON admin.sock server emitting canonical 6-step provisioning events for live SSE E2E."""

    STAGES: tuple[tuple[int, str, str], ...] = (
        (1, "allocating_sandbox", "Allocating isolated sandbox"),
        (2, "creating_volume", "Preparing 16 GiB persistent volume"),
        (3, "mounting_toolchains", "Mounting runtime image and toolchains"),
        (4, "attaching_capabilities", "Attaching inference and memory policy"),
        (5, "starting_sandbox", "Starting isolated runtime"),
        (6, "ready", "Bench ready"),
    )

    def __init__(self, sock_path: pathlib.Path, principal: str, sandbox_id: str) -> None:
        self.sock_path = sock_path
        self.principal = principal
        self.sandbox_id = sandbox_id
        self._stop = threading.Event()
        if sock_path.exists():
            sock_path.unlink()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        os.chmod(sock_path, 0o660)
        self._sock.listen(16)
        self._sock.settimeout(0.25)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=3.0)
        try:
            if self.sock_path.exists():
                self.sock_path.unlink()
        except OSError:
            pass

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            buf = bytearray()
            while b"\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            req = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
            action = req.get("action")
            if action == "check_revocation":
                resp = {"ok": True, "action": action, "revoked": False}
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                return
            if action == "get_user":
                resp = {
                    "ok": True,
                    "action": action,
                    "user": {"principal_id": self.principal, "username": "alice", "role": "admin", "grants": ["bench"]},
                }
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                return
            if action == "subscribe_events":
                last_raw = str(req.get("last_event_id") or "").strip()
                after_step = int(last_raw) if last_raw.isdigit() else 0
                for step, stage, msg in self.STAGES:
                    if step <= after_step:
                        continue
                    frame = {
                        "ok": True,
                        "action": "subscribe_events",
                        "progress": {
                            "id": str(step),
                            "principal_id": self.principal,
                            "event": "provisioning_progress",
                            "sandbox_id": self.sandbox_id,
                            "stage": stage,
                            "step": step,
                            "total_steps": 6,
                            "message": msg,
                            "at": "2026-12-26T12:00:00Z",
                        },
                    }
                    conn.sendall((json.dumps(frame) + "\n").encode("utf-8"))
                return
            conn.sendall((json.dumps({"ok": True, "action": action}) + "\n").encode("utf-8"))
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class TestFirstCustomerMVPIntegrationQualification(unittest.TestCase):
    """Repo-local component & integration qualification across all 7 MVP gates."""

    def test_compiled_single_go_binary_smoke(self) -> None:
        """Build real cmd/anvil-bench binary (embedding web/dist/) and verify CLI dispatch."""
        with tempfile.TemporaryDirectory(prefix="anvil-bench-bin-") as tmpdir:
            bin_path = pathlib.Path(tmpdir) / "anvil-bench"
            _run_cmd(["go", "build", "-o", str(bin_path), "./cmd/anvil-bench"])
            self.assertTrue(bin_path.is_file(), "Expected compiled anvil-bench binary")

            proc = subprocess.run(
                [str(bin_path), "--help"],
                cwd=str(REPO_ROOT),
                env=_clean_env(),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            combined = proc.stdout + "\n" + proc.stderr
            self.assertEqual(proc.returncode, 0, f"anvil-bench --help failed: {combined}")
            for subcmd in ("proxy", "egress", "api", "provisioner", "init"):
                self.assertIn(subcmd, combined, f"Expected subcommand {subcmd!r} in CLI help")

    def test_gate1_two_user_isolation_csrf_and_admin_403(self) -> None:
        """Gate 1: alice vs bob cross-tenant 403 across proxy, swarmbridge, api; non-admin 403; CSRF 403."""
        _run_go_tests(
            "./internal/proxy",
            (
                "TestProxyOwnerRequestSignsARI1PreservesHostAndStripsHeaders",
                "TestProxyACAI1ValidationAndReplayCacheFull503",
                "TestProxySwitchMineJoinAndBlockedPrefixes",
                "TestProxyAdminOnlyStrictEnforcement",
                "TestCrossSiteSwitchAndJoinConfirmationInterstitials",
                "TestErrorRecoveryPagesAndJSONPreservation",
            ),
        )
        _run_go_tests(
            "./internal/swarmbridge",
            (
                "TestUnauthenticatedCallerRejected",
                "TestCrossTenantBenchForbiddenZeroLeak",
                "TestHeaderSpoofingAndHopByHopStripping",
                "TestPathTraversalRejection",
            ),
        )
        _run_go_tests(
            "./internal/api",
            (
                "TestACAI1VerificationAndReplaySaturation",
                "TestMemberEndpointsAndSwarmBridgeWiring",
                "TestCSRFEnforcementAcrossAllMutations",
                "TestNonAdminBlockedOnEveryAdminRoute",
                "TestAdminEndpointsStrictJSONAndSafetyGuards",
                "TestEmbeddedWebDistSPAFallbackAndNonceCSP",
                "TestControlAPIContractParity",
            ),
        )

    def test_gate2_ssrf_denial_matrix(self) -> None:
        """Gate 2: RFC1918, loopback, link-local, metadata 169.254.169.254, mixed DNS, IPv6-mapped IPv4 denied."""
        _run_go_tests(
            "./internal/egress",
            (
                "TestIsPublicUnicastIP",
                "TestFilterDNSValidationFailClosed",
                "TestProxySSRFMatrixAndSmuggling",
                "TestProxyDoesNotFollowRedirectsToMetadata",
                "TestProxyHostBridgePeerAllowlist",
                "TestStructuredJSONLogsNeverLeakSecrets",
            ),
        )
        _run_go_tests(
            "./internal/swarmbridge",
            ("TestSSRFNonLoopbackUpstreamFailClosed",),
        )

    def test_gate3_live_websocket_chord_revocation_and_invalidation(self) -> None:
        """Gate 3: Live /chord WebSocket revocation & SQLite-persisted invalidation survive proxy restart."""
        _run_go_tests(
            "./internal/proxy",
            (
                "TestProxyWebSocketRestrictionAndTargetedLiveRevocation",
                "TestProxyPersistedSQLiteRevocationSurvivesRestart",
                "TestControlRevokeClosesOnlyMatchingLiveWebSocketsAndPersists",
                "TestControlRevocationSurvivesProxyRestartUntilTTLExpiry",
                "TestControlRevokeFailsClosedOnStoreError",
            ),
        )

    def test_gate4_16gib_volume_persistence_across_restart_and_upgrade_component_gate(self) -> None:
        """Gate 4 (component): 16 GiB / 524,288-inode geometry & custody across restart, revoke, and upgrade."""
        _run_go_tests(
            "./internal/storage",
            (
                "TestConstantsMatchContract",
                "TestEnsureVolumeCreateAndIdempotentReconcile",
                "TestEnsureVolumePreservesOtherOwnersInMirror",
                "TestEnsureVolumeOwnershipConflictAndPathBindingFailClosed",
                "TestEnsureVolumeReconcileVerifiesSizeAndInodeGeometry",
                "TestEnsureVolumeMountOptionsAndExistingMountIdentityHardening",
            ),
        )
        _run_go_tests(
            "./internal/provisioner",
            (
                "TestNonDestructiveRevocationPreservesVolumeAndOwners",
                "TestBackgroundReconcileNeverAutoUpgradesVsExplicitUpgradeExisting",
                "TestUpgradeExistingDeferredMemoryClearsMemoryAttachedAndRetries",
                "TestPrivilegeDropEnforcesUID1000AndFailsClosedOnRoot",
                "TestSixStepSSEProgressBrokerEmissionAndReplay",
            ),
        )

    def test_gate5_live_anvil_rs_and_persistent_bot_swarm_board(self) -> None:
        """Gate 5: anvil-rs wiring, #seq board, idempotent request_id, @mention wakeups, budgets, replay."""
        state_proc = _run_cmd(
            [sys.executable, "-m", "unittest", "-v", "tests/qualification/test_state_wiring.py"],
        )
        state_output = state_proc.stdout + "\n" + state_proc.stderr
        self.assertIn("OK", state_output)
        if shutil.which("anvil-rs"):
            self.assertNotIn(
                "skipped",
                state_output.lower(),
                f"anvil-rs is installed on PATH, so zero state-wiring tests may skip:\n{state_output}",
            )

        swarm_proc = _run_cmd(["npm", "--prefix", "adapters/pi-roam/swarm", "test"])
        self.assertIn("fail 0", swarm_proc.stdout)
        self.assertIn("skipped 0", swarm_proc.stdout)
        _run_go_tests(
            "./internal/swarmbridge",
            (
                "TestAuthorizedStateAndSwarmProxy",
                "TestIdempotentBoardPostForwardingAndValidation",
                "TestSSEStreamingResumptionAndCleanCancelZeroLeak",
                "TestTruncatedReplayExportAbortsDownstream",
            ),
        )

    def test_gate6_origin_pinned_postmessage_bridge(self) -> None:
        """Gate 6: anvil.bench-shell plugin drops foreign origins and validates all 6 RuntimeBridgeMessage types."""
        contract_path = CONTRACTS_DIR / "control-api.v1.json"
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
        bridge_enum = contract["$defs"]["RuntimeBridgeMessage"]["properties"]["type"]["enum"]
        self.assertEqual(tuple(bridge_enum), EXPECTED_BRIDGE_MESSAGE_TYPES)

        plugin_proc = _run_cmd(["npm", "--prefix", "plugins/anvil-bench-shell", "test"])
        self.assertIn("fail 0", plugin_proc.stdout)
        self.assertIn("skipped 0", plugin_proc.stdout)

    def test_gate7_crash_consistent_backup_restore_and_live_ext4_rejection_component_gate(self) -> None:
        """Gate 7 (component): Crash-consistent restic/borg/XFS-reflink backup/restore & live .ext4 copy block."""
        _run_go_tests(
            "./internal/storage",
            (
                "TestBackupVolumeDefaultResticAndRestoreVerify",
                "TestBackupVolumeImmutableDigestSurvivesLiveMutationAfterCapture",
                "TestBackupVolumeXFSReflinkOrderingAndRestoreVerify",
                "TestBackupVolumeXFSReflinkGuaranteedUnfreezeOnCopyErrorAndCancellation",
                "TestBackupVolumeBorgBackupAndRestoreVerify",
                "TestBackupVolumeRawLiveMountedExt4CopyForbiddenFailClosed",
                "TestRestoreAndVerifyRejectsChecksumMismatchWithoutLeavingPartialTarget",
                "TestRestoreAndVerifyRefusesUnsafeAndLiveMountTargets",
            ),
        )

    def test_embedded_web_dist_bundle_integrity_and_csp_hygiene(self) -> None:
        """Verify built web/dist/ enforces single-origin nonce-free CSP hygiene with zero external CDNs."""
        index_html = WEB_DIST_DIR / "index.html"
        assets_dir = WEB_DIST_DIR / "assets"
        self.assertTrue(index_html.is_file(), f"Missing built {index_html}")
        self.assertTrue(assets_dir.is_dir(), f"Missing built {assets_dir}")

        html_text = index_html.read_text(encoding="utf-8")
        # Single-origin nonce-free contract (PRD 9 / R001 / R003 / R006 / R007)
        self.assertNotIn("__ANVIL_CSP_NONCE__", html_text)
        self.assertNotIn("csp-nonce", html_text)
        self.assertNotIn("runtime.bench.", html_text)
        self.assertIn("__ANVIL_RUNTIME_ORIGIN__", html_text)

        script_tags = re.findall(r"<script\b[^>]*>", html_text, flags=re.IGNORECASE)
        self.assertGreater(len(script_tags), 0, "Expected built module <script> in web/dist/index.html")
        for tag in script_tags:
            self.assertRegex(tag, r'\bsrc="', f"Inline <script> forbidden by strict CSP: {tag}")

        js_files = sorted(assets_dir.glob("*.js"))
        css_files = sorted(assets_dir.glob("*.css"))
        self.assertGreater(len(js_files), 0, "Expected built JS bundle in web/dist/assets/")
        self.assertGreater(len(css_files), 0, "Expected built CSS bundle in web/dist/assets/")

        for asset_path in [index_html, *css_files, *js_files]:
            content = asset_path.read_text(encoding="utf-8")
            for pattern, desc in FORBIDDEN_DIST_PATTERNS:
                self.assertIsNone(
                    pattern.search(content),
                    f"Forbidden {desc} detected in {asset_path.relative_to(REPO_ROOT)}",
                )

        # Verify strict nonce-free script-src 'self' / style-src 'self' CSP matcher
        valid_csp = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "frame-src 'self'; frame-ancestors 'none'"
        )
        self.assertRegex(valid_csp, STRICT_SELF_SCRIPT_CSP_RE)
        self.assertRegex(valid_csp, STRICT_SELF_STYLE_CSP_RE)
        for invalid_csp in (
            "default-src 'self'; script-src 'self' 'unsafe-inline'",
            "default-src 'self'; script-src 'self' 'nonce-abc123'",
            "default-src 'self'; script-src *",
        ):
            self.assertNotRegex(invalid_csp, STRICT_SELF_SCRIPT_CSP_RE)


class TestLiveCompiledDaemonsMVPQualification(unittest.TestCase):
    """Live E2E suite exercising REAL compiled anvil-bench daemons (provisioner + api + proxy),
    real UDS swarmbridge, real anvil.swarm SQLite daemon, and real anvil-rs web 0.1.0.
    """

    def setUp(self) -> None:
        self._procs: list[subprocess.Popen[Any]] = []
        self._servers: list[Any] = []
        self.short_tmp = pathlib.Path(tempfile.mkdtemp(prefix="ab-e2e-", dir="/tmp"))
        self.work_tmp = pathlib.Path(tempfile.mkdtemp(prefix="anvil-bench-e2e-"))
        self.addCleanup(self._cleanup_all)

        for tool in ("go", "openssl", "anvil-rs", "socat", "node"):
            if shutil.which(tool) is None:
                if os.environ.get("ANVIL_REQUIRE_LIVE_UDS") == "1":
                    self.fail(f"ANVIL_REQUIRE_LIVE_UDS=1 but required tool {tool!r} is missing")
                self.skipTest(f"required live E2E tool {tool!r} not installed")

        # Compile real cmd/anvil-bench binary
        self.bench_bin = self.work_tmp / "anvil-bench"
        _run_cmd(["go", "build", "-o", str(self.bench_bin), "./cmd/anvil-bench"])

        # Prepare manifest and ephemeral keys
        self.data_dir = self.work_tmp / "data"
        self.data_dir.mkdir(mode=0o700)
        backup_dir = self.work_tmp / "backups"
        backup_dir.mkdir(mode=0o700)
        self.manifest_path = self.work_tmp / "manifest.json"
        egress_sock = self.short_tmp / "egress.sock"

        _run_cmd(
            [
                str(self.bench_bin),
                "init",
                "--yes",
                "--config",
                str(self.manifest_path),
                "--output-dir",
                str(self.work_tmp / "init-out"),
                "--data-root",
                str(self.data_dir),
                "--backup-target",
                str(backup_dir),
                "--default-model",
                "anvil/llm.primary",
            ]
        )
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        manifest["public_origin"] = PUBLIC_ORIGIN
        manifest["egress"]["transport"] = "unix-socket"
        manifest["egress"]["bind_addr"] = str(egress_sock)
        manifest["ai_engines"]["auto_enroll_memory"] = False
        manifest["identity"]["admin_host_principal"] = OPERATOR_PRINCIPAL
        self.manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        self.acai_secret = secrets.token_bytes(32)
        cookie_secret = secrets.token_bytes(32)

        self.api_key_file = self.work_tmp / "bench-api-identity.env"
        self.api_key_file.write_text(f"BENCH_API_HMAC_KEY={self.acai_secret.hex()}\n", encoding="utf-8")
        self.api_key_file.chmod(0o600)

        proxy_key_dir = self.work_tmp / "proxy-keys"
        proxy_key_dir.mkdir(mode=0o700)
        (proxy_key_dir / "connect-identity.key").write_text(self.acai_secret.hex() + "\n", encoding="utf-8")
        (proxy_key_dir / "connect-identity.key").chmod(0o600)
        (proxy_key_dir / "cookie.key").write_text(cookie_secret.hex() + "\n", encoding="utf-8")
        (proxy_key_dir / "cookie.key").chmod(0o600)
        ed_key = proxy_key_dir / "ed25519.key"
        _run_cmd(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(ed_key)])
        ed_key.chmod(0o600)

        self.prov_sock = self.short_tmp / "prov.sock"
        self.admin_sock = self.short_tmp / "admin.sock"
        self.ctl_sock = self.short_tmp / "ctl.sock"
        self.routes_path = self.data_dir / "routes.json"
        self.routes_path.write_text(json.dumps({"schema": "anvil-bench-routes/v1", "routes": []}) + "\n", encoding="utf-8")
        self.routes_path.chmod(0o640)

        sbx_root = self.short_tmp / "sandboxes"
        alice_sbx_dir = sbx_root / "sbx-alice"
        alice_sbx_dir.mkdir(parents=True, mode=0o770)
        empty_bin = self.work_tmp / "empty-bin"
        empty_bin.mkdir(mode=0o700)

        # Start real anvil-bench provisioner
        prov_proc = subprocess.Popen(
            [
                str(self.bench_bin),
                "provisioner",
                "--config",
                str(self.manifest_path),
                "--socket",
                str(self.prov_sock),
                "--admin-socket",
                str(self.admin_sock),
                "--control-socket",
                str(self.ctl_sock),
                "--routes",
                str(self.routes_path),
                "--sandboxes-dir",
                str(sbx_root),
            ],
            cwd=str(REPO_ROOT),
            env=_clean_env({"PATH": str(empty_bin)}),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self._procs.append(prov_proc)
        _wait_for_unix_socket(self.admin_sock, prov_proc)

        # Start guest runtime redeem fixture
        self.control_db = self.data_dir / "provisioner" / "control.db"
        self.runtime_srv = _GuestRedeemRuntimeServer(
            ("127.0.0.1", 0),
            control_db=self.control_db,
            admin_sock=self.admin_sock,
        )
        self._servers.append(self.runtime_srv)
        rt_port = self.runtime_srv.server_address[1]
        threading.Thread(target=self.runtime_srv.serve_forever, daemon=True).start()

        # Seed control.db (alice admin + bob, carol, dave members) & routes.json
        now = "2026-12-26T12:00:00Z"
        conn = sqlite3.connect(str(self.control_db))
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.executemany(
                """
                INSERT INTO principals (principal_id, username, email, role, protected, password_setup_requested, disabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (OPERATOR_PRINCIPAL, "operator", "operator@example.test", "admin", 1, 0, 0, now),
                    (ALICE_PRINCIPAL, "alice", "alice@example.test", "admin", 0, 0, 0, now),
                    (BOB_PRINCIPAL, "bob", "bob@example.test", "member", 0, 0, 0, now),
                    (CAROL_PRINCIPAL, "carol", "carol@example.test", "member", 0, 0, 0, now),
                    (DAVE_PRINCIPAL, "dave", "dave@example.test", "member", 0, 0, 0, now),
                ],
            )
            conn.executemany(
                "INSERT INTO grants (principal_id, service, role, granted_at) VALUES (?, ?, ?, ?)",
                [
                    (ALICE_PRINCIPAL, "bench", "admin", now),
                    (BOB_PRINCIPAL, "bench", "member", now),
                    (CAROL_PRINCIPAL, "bench", "member", now),
                    (DAVE_PRINCIPAL, "bench", "member", now),
                ],
            )
            conn.executemany(
                """
                INSERT INTO benches (sandbox_id, owner_principal, track, workspace_name, port, phase, image_digest, memory_attached, memory_bank_id, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    ("sbx-alice", ALICE_PRINCIPAL, "guest", "guest-alice", rt_port, "running", "sha256:" + "1" * 64, 1, "bank-alice-personal", now),
                    ("sbx-bob", BOB_PRINCIPAL, "guest", "guest-bob", rt_port, "running", "sha256:" + "2" * 64, 1, "bank-bob-personal", now),
                    ("sbx-carol", CAROL_PRINCIPAL, "guest", "guest-carol", rt_port, "running", "sha256:" + "3" * 64, 0, None, now),
                ],
            )
            conn.commit()
        finally:
            conn.close()

        self.routes_path.write_text(
            json.dumps(
                {
                    "schema": "anvil-bench-routes/v1",
                    "routes": [
                        {
                            "sandbox_id": "sbx-alice",
                            "owner_principal": ALICE_PRINCIPAL,
                            "owner_username": "alice",
                            "upstream": f"http://127.0.0.1:{rt_port}",
                            "admin_only": False,
                            "collaborators": [],
                        },
                        {
                            "sandbox_id": "sbx-bob",
                            "owner_principal": BOB_PRINCIPAL,
                            "owner_username": "bob",
                            "upstream": f"http://127.0.0.1:{rt_port}",
                            "admin_only": False,
                            "collaborators": [],
                        },
                        {
                            "sandbox_id": "sbx-carol",
                            "owner_principal": CAROL_PRINCIPAL,
                            "owner_username": "carol",
                            "upstream": f"http://127.0.0.1:{rt_port}",
                            "admin_only": False,
                            "collaborators": [],
                        },
                    ],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        self.routes_path.chmod(0o640)

        # Start real anvil-bench proxy
        self.proxy_port = _pick_free_port()
        proxy_state_dir = self.data_dir / "proxy-state"
        proxy_state_dir.mkdir(mode=0o700)
        proxy_proc = subprocess.Popen(
            [
                str(self.bench_bin),
                "proxy",
                "--config",
                str(self.manifest_path),
                "--listen",
                f"127.0.0.1:{self.proxy_port}",
                "--control-socket",
                str(self.ctl_sock),
                "--provision-socket",
                str(self.prov_sock),
                "--routes",
                str(self.routes_path),
                "--state-dir",
                str(proxy_state_dir),
                "--key-dir",
                str(proxy_key_dir),
            ],
            cwd=str(REPO_ROOT),
            env=_clean_env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self._procs.append(proxy_proc)
        _wait_for_tcp(self.proxy_port, proxy_proc)

        # Start real anvil-rs web 0.1.0 + socat -> sandboxes/sbx-alice/state.sock
        state_repo = self.work_tmp / "state-repo"
        state_repo.mkdir()
        _run_cmd(["git", "init", "-q"], cwd=state_repo)
        _run_cmd(["git", "config", "user.email", "alice@example.test"], cwd=state_repo)
        _run_cmd(["git", "config", "user.name", "alice"], cwd=state_repo)
        (state_repo / "README.md").write_text("# E2E State Repo\n", encoding="utf-8")
        _run_cmd(["git", "add", "README.md"], cwd=state_repo)
        _run_cmd(["git", "commit", "-q", "-m", "init"], cwd=state_repo)

        anvil_env = _clean_env({"ANVIL_RS_HOME": str(self.work_tmp / "anvil-rs-home")})
        subprocess.run(["anvil-rs", "--cwd", str(state_repo), "init", "--json"], env=anvil_env, check=True, capture_output=True)
        (state_repo / "prds").mkdir()
        (state_repo / "prds" / "e2e-live.md").write_text(
            textwrap.dedent(
                """\
                # Project: Live E2E Gate

                ## Summary

                Live anvil-rs PRD verified through compiled anvil-bench api over UDS.

                ## Goals

                - Serve real PRDs and tasks over state.sock.

                ## Requirements

                - R001: Expose snapshot over UDS.

                ## Features

                ### F001: Live State

                **Requirements:** R001

                ## Tasks

                ### T001: Verify live state endpoint

                **Feature:** F001
                **Priority:** high
                **Likely files:** README.md
                **Dependencies:** None

                Verify /api/v1/me/state/prds and /api/v1/me/state/tasks.

                **Acceptance criteria:**
                - When queried through bench-api, then T001 is returned.

                **Verification:**
                - `true` (covers 1)
                """
            ),
            encoding="utf-8",
        )
        subprocess.run(
            ["anvil-rs", "--cwd", str(state_repo), "prd", "parse", "--id", "e2e-live", "--file", "prds/e2e-live.md", "--json"],
            env=anvil_env,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["anvil-rs", "--cwd", str(state_repo), "add", "--check", "python3 -m unittest", "--file", "README.md", "--json", "Live E2E state task"],
            env=anvil_env,
            check=True,
            capture_output=True,
        )

        rs_port = _pick_free_port()
        state_sock = alice_sbx_dir / "state.sock"
        self.assertLessEqual(len(str(state_sock).encode("utf-8")), 104)
        rs_proc = subprocess.Popen(
            ["anvil-rs", "web", "--cwd", str(state_repo), "--host", "127.0.0.1", "--port", str(rs_port), "--public-port", "18472"],
            env=anvil_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self._procs.append(rs_proc)
        _wait_for_tcp(rs_port, rs_proc)

        socat_proc = subprocess.Popen(
            ["socat", f"UNIX-LISTEN:{state_sock},mode=0660,reuseaddr,fork", f"TCP:127.0.0.1:{rs_port}"],
            env=_clean_env(),
            umask=0o007,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self._procs.append(socat_proc)
        _wait_for_unix_socket(state_sock, socat_proc)

        # Start real anvil.swarm SQLite UDS daemon at sandboxes/sbx-alice/swarm.sock
        swarm_sock = alice_sbx_dir / "swarm.sock"
        self.assertLessEqual(len(str(swarm_sock).encode("utf-8")), 104)
        swarm_proc = subprocess.Popen(
            ["node", str(SWARM_PLUGIN_ENTRY), "--db", str(self.data_dir / "swarm-alice.db"), "--socket", str(swarm_sock)],
            cwd=str(REPO_ROOT),
            env=_clean_env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self._procs.append(swarm_proc)
        _wait_for_unix_socket(swarm_sock, swarm_proc)

        # Start real anvil-bench api
        self.api_port = _pick_free_port()
        api_proc = subprocess.Popen(
            [
                str(self.bench_bin),
                "api",
                "--config",
                str(self.manifest_path),
                "--listen",
                f"127.0.0.1:{self.api_port}",
                "--proxy-health-addr",
                f"127.0.0.1:{self.proxy_port}",
                "--admin-socket",
                str(self.admin_sock),
                "--identity-key-file",
                str(self.api_key_file),
                "--socket-root",
                str(self.short_tmp),
            ],
            cwd=str(REPO_ROOT),
            env=_clean_env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self._procs.append(api_proc)
        _wait_for_tcp(self.api_port, api_proc)

    def _cleanup_all(self) -> None:
        for srv in reversed(self._servers):
            try:
                if hasattr(srv, "shutdown"):
                    srv.shutdown()
                if hasattr(srv, "server_close"):
                    srv.server_close()
                elif hasattr(srv, "close"):
                    srv.close()
            except Exception:
                pass
        self._servers = []
        for proc in reversed(self._procs):
            _terminate_proc(proc)
        self._procs = []
        for path in (self.work_tmp, self.short_tmp):
            if path.exists():
                shutil.rmtree(path, ignore_errors=True)

    def _session_for(self, sub: str, role: str, sid: str, epoch: str) -> tuple[str, str]:
        status, hdrs, body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "GET",
            "/api/v1/me/session",
            sub=sub,
            role=role,
            sid=sid,
            epoch=epoch,
        )
        self.assertEqual(status, 200, f"GET /api/v1/me/session failed ({status}): {body!r}")
        csrf_token = json.loads(body.decode("utf-8"))["csrf_token"]
        csrf_cookie = _extract_cookie_pair(hdrs.get("set-cookie", ""), "__Host-anvil-csrf")
        self.assertTrue(csrf_token and csrf_cookie)
        return csrf_token, csrf_cookie

    def test_live_compiled_daemons_csrf_mutations_sse_isolation_and_multi_collaborator_joins(self) -> None:
        """Full live E2E against real compiled anvil-bench daemons, anvil-rs web 0.1.0, and anvil.swarm."""
        alice_sid, alice_epoch = "a" * 32, "1" * 64
        bob_sid, bob_epoch = "b" * 32, "2" * 64
        carol_sid, carol_epoch = "c" * 32, "3" * 64
        dave_sid, dave_epoch = "d" * 32, "4" * 64

        alice_csrf, alice_cookie = self._session_for(ALICE_PRINCIPAL, "admin", alice_sid, alice_epoch)
        alice_mut_hdrs = {
            "Origin": PUBLIC_ORIGIN,
            "X-Anvil-CSRF-Token": alice_csrf,
            "Cookie": alice_cookie,
        }

        # 1. Fail-closed CSRF enforcement on mutation without token
        no_csrf_code, _, _ = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "POST",
            "/api/v1/me/capabilities/router-keys",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={"label": "NoCSRF", "allowed_models": ["anvil/llm.primary"]},
        )
        self.assertEqual(no_csrf_code, 403, "Missing CSRF token must fail closed with 403")

        # 2. Capabilities router-key create -> update -> revoke (real bench-api -> admin.sock -> control.db)
        rk_create_code, _, rk_create_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "POST",
            "/api/v1/me/capabilities/router-keys",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={"label": "E2E-CLI", "allowed_models": ["anvil/llm.primary"]},
            extra_headers=alice_mut_hdrs,
        )
        self.assertIn(rk_create_code, (200, 201), f"router-key create failed: {rk_create_body!r}")
        rk_created = json.loads(rk_create_body.decode("utf-8"))
        key_id = rk_created["key"]["key_id"]
        self.assertTrue(rk_created.get("plaintext_key"))

        rk_patch_code, _, rk_patch_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "PATCH",
            f"/api/v1/me/capabilities/router-keys/{key_id}",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={"allowed_models": ["anvil/llm.primary", "anvil/llm.fast"]},
            extra_headers=alice_mut_hdrs,
        )
        self.assertEqual(rk_patch_code, 200, f"router-key patch failed: {rk_patch_body!r}")
        self.assertEqual(
            json.loads(rk_patch_body.decode("utf-8"))["allowed_models"],
            ["anvil/llm.primary", "anvil/llm.fast"],
        )

        rk_del_code, _, rk_del_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "DELETE",
            f"/api/v1/me/capabilities/router-keys/{key_id}",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            extra_headers=alice_mut_hdrs,
        )
        self.assertEqual(rk_del_code, 200, f"router-key revoke failed: {rk_del_body!r}")
        self.assertEqual(json.loads(rk_del_body.decode("utf-8"))["status"], "revoked")

        # 3. Capabilities personal memory draft save -> reload
        draft_text = "# Alice Personal Memory\n- Prefer deterministic Go/Python E2E gates.\n"
        mem_put_code, _, mem_put_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "PUT",
            "/api/v1/me/capabilities/memory",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={"bank_id": "bank-alice-personal", "content": draft_text},
            extra_headers=alice_mut_hdrs,
        )
        self.assertEqual(mem_put_code, 200, f"memory PUT failed: {mem_put_body!r}")

        mem_get_code, _, mem_get_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "GET",
            "/api/v1/me/capabilities/memory",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
        )
        self.assertEqual(mem_get_code, 200)
        mem_loaded = json.loads(mem_get_body.decode("utf-8"))
        self.assertEqual(mem_loaded["content"], draft_text)
        self.assertTrue(mem_loaded["enrolled"])

        # 4. Real anvil-rs web 0.1.0 over UDS (state.sock) through bench-api + swarmbridge
        prds_code, _, prds_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "GET",
            "/api/v1/me/state/prds",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
        )
        self.assertEqual(prds_code, 200, f"state/prds failed: {prds_body!r}")
        prds_json = json.loads(prds_body.decode("utf-8"))
        self.assertGreaterEqual(len(prds_json.get("prds", [])), 1)

        tasks_code, _, tasks_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "GET",
            "/api/v1/me/state/tasks",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
        )
        self.assertEqual(tasks_code, 200, f"state/tasks failed: {tasks_body!r}")
        self.assertIn("Live E2E state task", tasks_body.decode("utf-8"))

        # 5. Real anvil.swarm SQLite UDS mutations (create board, hire bot, update_budget, idempotent post, SSE + Last-Event-ID)
        sw_create_code, _, sw_create_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "POST",
            "/api/v1/me/swarms",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={"id": "swarm-e2e-live", "goal": "Live E2E swarm coordination"},
            extra_headers=alice_mut_hdrs,
        )
        self.assertIn(sw_create_code, (200, 201), f"swarm create failed: {sw_create_body!r}")

        hire_code, _, hire_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "POST",
            "/api/v1/me/swarms/swarm-e2e-live/members",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={
                "action": "hire",
                "name": "verifier",
                "roleId": "verifier",
                "workspaceMode": "inherit",
                "model": "anvil/llm.primary",
            },
            extra_headers=alice_mut_hdrs,
        )
        self.assertIn(hire_code, (200, 201), f"swarm hire failed: {hire_body!r}")

        budget_code, _, budget_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "POST",
            "/api/v1/me/swarms/swarm-e2e-live/members",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={
                "action": "update_budget",
                "name": "verifier",
                "budget": {"maxTokens": 300000, "onLimit": "pause"},
            },
            extra_headers=alice_mut_hdrs,
        )
        self.assertEqual(budget_code, 200, f"swarm update_budget failed: {budget_body!r}")
        self.assertEqual(json.loads(budget_body.decode("utf-8"))["member"]["budget"]["maxTokens"], 300000)

        p1_code, _, p1_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "POST",
            "/api/v1/me/swarms/swarm-e2e-live/board/posts",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={"body": "@verifier first live post", "kind": "message", "request_id": "req-e2e-1"},
            extra_headers=alice_mut_hdrs,
        )
        self.assertIn(p1_code, (200, 201), f"board post 1 failed: {p1_body!r}")
        p1_json = json.loads(p1_body.decode("utf-8"))
        p1_seq = p1_json["seq"] if isinstance(p1_json.get("seq"), int) else p1_json["post"]["seq"]

        # Duplicate request_id returns identical monotonic seq
        p1_dup_code, _, p1_dup_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "POST",
            "/api/v1/me/swarms/swarm-e2e-live/board/posts",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={"body": "@verifier first live post", "kind": "message", "request_id": "req-e2e-1"},
            extra_headers=alice_mut_hdrs,
        )
        self.assertIn(p1_dup_code, (200, 201))
        p1_dup_json = json.loads(p1_dup_body.decode("utf-8"))
        p1_dup_seq = p1_dup_json["seq"] if isinstance(p1_dup_json.get("seq"), int) else p1_dup_json["post"]["seq"]
        self.assertEqual(p1_dup_seq, p1_seq)

        # Open real swarm /board/events SSE stream, post #2, verify live delivery + Last-Event-ID resumption
        sse_status, sse_hdrs, sse_sock, sse_buf = _open_signed_sse_stream(
            self.api_port,
            self.acai_secret,
            "/api/v1/me/swarms/swarm-e2e-live/board/events",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
        )
        try:
            self.assertEqual(sse_status, 200)
            self.assertIn("text/event-stream", sse_hdrs.get("content-type", ""))
            p2_code, _, p2_body = _signed_http_call(
                self.api_port,
                self.acai_secret,
                "POST",
                "/api/v1/me/swarms/swarm-e2e-live/board/posts",
                sub=ALICE_PRINCIPAL,
                role="admin",
                sid=alice_sid,
                epoch=alice_epoch,
                json_body={"body": "@verifier second SSE live post", "kind": "review", "request_id": "req-e2e-2"},
                extra_headers=alice_mut_hdrs,
            )
            self.assertIn(p2_code, (200, 201), f"board post 2 failed: {p2_body!r}")
            live_events = _read_sse_events(
                sse_sock,
                sse_buf,
                chunked=sse_hdrs.get("transfer-encoding", "").lower() == "chunked",
                target_count=1,
                timeout=5.0,
            )
            self.assertGreaterEqual(len(live_events), 1, "Expected live swarm SSE event")
            last_swarm_event_id = live_events[-1].get("id", "")
            self.assertTrue(last_swarm_event_id, f"Swarm SSE event missing id: {live_events}")
        finally:
            sse_sock.close()

        # Post #3 while disconnected, then reconnect with Last-Event-ID and confirm replay catches post #3
        p3_code, _, p3_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "POST",
            "/api/v1/me/swarms/swarm-e2e-live/board/posts",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={"body": "@verifier resumed after Last-Event-ID", "kind": "decision", "request_id": "req-e2e-3"},
            extra_headers=alice_mut_hdrs,
        )
        self.assertIn(p3_code, (200, 201), f"board post 3 failed: {p3_body!r}")
        res_status, res_hdrs, res_sock, res_buf = _open_signed_sse_stream(
            self.api_port,
            self.acai_secret,
            "/api/v1/me/swarms/swarm-e2e-live/board/events",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            last_event_id=last_swarm_event_id,
        )
        try:
            self.assertEqual(res_status, 200)
            resumed = _read_sse_events(
                res_sock,
                res_buf,
                chunked=res_hdrs.get("transfer-encoding", "").lower() == "chunked",
                target_count=1,
                timeout=5.0,
            )
            self.assertGreaterEqual(len(resumed), 1, "Expected Last-Event-ID replay event from swarm SSE")
            self.assertIn("resumed after Last-Event-ID", resumed[-1].get("data", ""))
        finally:
            res_sock.close()

        # 6. Non-admin 403 on EVERY /api/v1/admin/* route (and admin 200 on live probes)
        for admin_path in (
            "/api/v1/admin/users",
            "/api/v1/admin/approvals",
            "/api/v1/admin/fleet",
            "/api/v1/admin/health",
        ):
            bob_adm_code, _, _ = _signed_http_call(
                self.api_port,
                self.acai_secret,
                "GET",
                admin_path,
                sub=BOB_PRINCIPAL,
                role="member",
                sid=bob_sid,
                epoch=bob_epoch,
            )
            self.assertEqual(bob_adm_code, 403, f"Non-admin Bob on {admin_path} must return 403")

        adm_health_code, _, adm_health_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "GET",
            "/api/v1/admin/health",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
        )
        self.assertEqual(adm_health_code, 200, f"Admin health failed: {adm_health_body!r}")
        self.assertEqual(json.loads(adm_health_body.decode("utf-8"))["status"], "healthy")

        # 7. Cross-tenant ?bench_id= and /_anvil/switch/ denial (403) BEFORE invite join
        for sub, sid, epoch in (
            (BOB_PRINCIPAL, bob_sid, bob_epoch),
            (CAROL_PRINCIPAL, carol_sid, carol_epoch),
        ):
            for path in (
                "/api/v1/me/bench?bench_id=sbx-alice",
                "/api/v1/me/swarms?bench_id=sbx-alice",
                "/api/v1/me/state/prds?bench_id=sbx-alice",
            ):
                code, _, _ = _signed_http_call(
                    self.api_port, self.acai_secret, "GET", path, sub=sub, role="member", sid=sid, epoch=epoch
                )
                self.assertEqual(code, 403, f"Cross-tenant {path} for {sub} must fail closed with 403")

            sw_code, _, _ = _signed_http_call(
                self.proxy_port,
                self.acai_secret,
                "GET",
                "/_anvil/switch/sbx-alice",
                sub=sub,
                role="member",
                sid=sid,
                epoch=epoch,
            )
            self.assertEqual(sw_code, 403, f"Uninvited /_anvil/switch/sbx-alice for {sub} must return 403")

        # 8. Multi-collaborator sequential invite joins (max_uses=2: Bob then Carol, then Dave rejected)
        inv_code, _, inv_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "POST",
            "/api/v1/me/invites",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid=alice_sid,
            epoch=alice_epoch,
            json_body={"label": "Multi-collab pairing", "max_uses": 2, "ttl_seconds": 3600},
            extra_headers=alice_mut_hdrs,
        )
        self.assertIn(inv_code, (200, 201), f"create invite failed: {inv_body!r}")
        invite = json.loads(inv_body.decode("utf-8"))
        join_path = invite["join_path"]
        self.assertTrue(join_path.startswith("/_anvil/join/sbx-alice/"), f"Unexpected join_path: {join_path!r}")
        raw_invite_token = join_path.rsplit("/", 1)[-1]

        def _redeem_through_real_proxy(sub: str, sid: str, epoch: str) -> tuple[int, dict[str, Any], str]:
            # Step A: GET /_anvil/join/sbx-alice/<token> on real bench-proxy -> sets __Host-roam-target
            j_code, j_hdrs, j_body = _signed_http_call(
                self.proxy_port,
                self.acai_secret,
                "GET",
                join_path,
                sub=sub,
                role="member",
                sid=sid,
                epoch=epoch,
                extra_headers={"Accept": "text/html", "Sec-Fetch-Site": "same-origin"},
            )
            self.assertEqual(j_code, 200, f"/_anvil/join failed ({j_code}): {j_body!r}")
            target_cookie = _extract_cookie_pair(j_hdrs.get("set-cookie", ""), "__Host-roam-target")
            self.assertTrue(target_cookie, "Expected __Host-roam-target cookie from /_anvil/join")

            # Step B: Follow redeem path on real bench-proxy with __Host-roam-target cookie
            redeem_target = f"/_pi-roam/sign-in/anvil-connect/redeem?token={urllib.parse.quote(raw_invite_token, safe='')}&return_to=%2F%23active"
            r_code, _, r_body = _signed_http_call(
                self.proxy_port,
                self.acai_secret,
                "GET",
                redeem_target,
                sub=sub,
                role="member",
                sid=sid,
                epoch=epoch,
                extra_headers={"Cookie": target_cookie},
            )
            return r_code, json.loads(r_body.decode("utf-8")), target_cookie

        # Collaborator 1: Bob joins Alice's bench
        bob_r_code, bob_r_data, bob_target_cookie = _redeem_through_real_proxy(BOB_PRINCIPAL, bob_sid, bob_epoch)
        self.assertEqual(bob_r_code, 200, f"Bob invite redeem failed: {bob_r_data}")
        self.assertEqual(bob_r_data["uses"], 1)

        bob_sw_code, _, _ = _signed_http_call(
            self.proxy_port,
            self.acai_secret,
            "GET",
            "/_anvil/switch/sbx-alice",
            sub=BOB_PRINCIPAL,
            role="member",
            sid=bob_sid,
            epoch=bob_epoch,
            extra_headers={"Accept": "text/html", "Sec-Fetch-Site": "same-origin"},
        )
        self.assertEqual(bob_sw_code, 200, "Bob switch to sbx-alice must succeed after redeem")
        bob_rt_code, _, bob_rt_body = _signed_http_call(
            self.proxy_port,
            self.acai_secret,
            "GET",
            "/_runtime/",
            sub=BOB_PRINCIPAL,
            role="member",
            sid=bob_sid,
            epoch=bob_epoch,
            extra_headers={"Cookie": bob_target_cookie},
        )
        self.assertEqual(bob_rt_code, 200, f"Bob /_runtime/ on sbx-alice failed: {bob_rt_body!r}")
        bob_api_code, _, bob_api_body = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "GET",
            "/api/v1/me/bench?bench_id=sbx-alice",
            sub=BOB_PRINCIPAL,
            role="member",
            sid=bob_sid,
            epoch=bob_epoch,
        )
        self.assertEqual(bob_api_code, 200, f"Bob ?bench_id=sbx-alice failed: {bob_api_body!r}")

        # Collaborator 2: Carol joins sequentially using the SAME invite link (while Bob is already in Collaborators)
        carol_r_code, carol_r_data, carol_target_cookie = _redeem_through_real_proxy(CAROL_PRINCIPAL, carol_sid, carol_epoch)
        self.assertEqual(carol_r_code, 200, f"Carol sequential invite redeem failed: {carol_r_data}")
        self.assertEqual(carol_r_data["uses"], 2)

        carol_sw_code, _, _ = _signed_http_call(
            self.proxy_port,
            self.acai_secret,
            "GET",
            "/_anvil/switch/sbx-alice",
            sub=CAROL_PRINCIPAL,
            role="member",
            sid=carol_sid,
            epoch=carol_epoch,
            extra_headers={"Accept": "text/html", "Sec-Fetch-Site": "same-origin"},
        )
        self.assertEqual(carol_sw_code, 200, "Carol switch to sbx-alice must succeed after sequential redeem")
        carol_rt_code, _, _ = _signed_http_call(
            self.proxy_port,
            self.acai_secret,
            "GET",
            "/_runtime/",
            sub=CAROL_PRINCIPAL,
            role="member",
            sid=carol_sid,
            epoch=carol_epoch,
            extra_headers={"Cookie": carol_target_cookie},
        )
        self.assertEqual(carol_rt_code, 200)
        carol_api_code, _, _ = _signed_http_call(
            self.api_port,
            self.acai_secret,
            "GET",
            "/api/v1/me/bench?bench_id=sbx-alice",
            sub=CAROL_PRINCIPAL,
            role="member",
            sid=carol_sid,
            epoch=carol_epoch,
        )
        self.assertEqual(carol_api_code, 200, "Carol ?bench_id=sbx-alice must succeed after sequential redeem")

        # Exhausted max_uses=2 invite denies Dave (3rd caller) and Dave remains blocked (403)
        dave_r_code, dave_r_data, _ = _redeem_through_real_proxy(DAVE_PRINCIPAL, dave_sid, dave_epoch)
        self.assertEqual(dave_r_code, 410, f"Exhausted invite should return 410, got {dave_r_code}: {dave_r_data}")
        dave_sw_code, _, _ = _signed_http_call(
            self.proxy_port,
            self.acai_secret,
            "GET",
            "/_anvil/switch/sbx-alice",
            sub=DAVE_PRINCIPAL,
            role="member",
            sid=dave_sid,
            epoch=dave_epoch,
        )
        self.assertEqual(dave_sw_code, 403, "Dave must remain denied on /_anvil/switch/sbx-alice")

    def test_live_compiled_api_six_step_bench_events_sse_and_last_event_id(self) -> None:
        """Verify 6-step /api/v1/me/bench/events SSE + Last-Event-ID resumption through real compiled anvil-bench api."""
        sse_admin_sock = self.short_tmp / "sse-adm.sock"
        sse_server = _SixStepAdminSocketServer(sse_admin_sock, ALICE_PRINCIPAL, "sbx-alice")
        self._servers.append(sse_server)

        sse_api_port = _pick_free_port()
        sse_api_proc = subprocess.Popen(
            [
                str(self.bench_bin),
                "api",
                "--config",
                str(self.manifest_path),
                "--listen",
                f"127.0.0.1:{sse_api_port}",
                "--proxy-health-addr",
                f"127.0.0.1:{self.proxy_port}",
                "--admin-socket",
                str(sse_admin_sock),
                "--identity-key-file",
                str(self.api_key_file),
                "--socket-root",
                str(self.short_tmp),
            ],
            cwd=str(REPO_ROOT),
            env=_clean_env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self._procs.append(sse_api_proc)
        _wait_for_tcp(sse_api_port, sse_api_proc)

        # 1. Full 6-step provisioning SSE stream
        status, hdrs, sock, buf = _open_signed_sse_stream(
            sse_api_port,
            self.acai_secret,
            "/api/v1/me/bench/events",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid="e" * 32,
            epoch="5" * 64,
        )
        try:
            self.assertEqual(status, 200)
            self.assertIn("text/event-stream", hdrs.get("content-type", ""))
            events = _read_sse_events(
                sock,
                buf,
                chunked=hdrs.get("transfer-encoding", "").lower() == "chunked",
                target_count=6,
                timeout=8.0,
            )
        finally:
            sock.close()

        self.assertEqual(len(events), 6, f"Expected all 6 provisioning SSE steps, got {events}")
        parsed_steps = [json.loads(e["data"]) for e in events]
        self.assertEqual([s["step"] for s in parsed_steps], [1, 2, 3, 4, 5, 6])
        self.assertEqual(
            [s["stage"] for s in parsed_steps],
            [
                "allocating_sandbox",
                "creating_volume",
                "mounting_toolchains",
                "attaching_capabilities",
                "starting_sandbox",
                "ready",
            ],
        )
        self.assertEqual([e.get("id") for e in events], ["1", "2", "3", "4", "5", "6"])

        # 2. Resume from Last-Event-ID: 3 -> receives ONLY steps 4, 5, 6
        r_status, r_hdrs, r_sock, r_buf = _open_signed_sse_stream(
            sse_api_port,
            self.acai_secret,
            "/api/v1/me/bench/events",
            sub=ALICE_PRINCIPAL,
            role="admin",
            sid="e" * 32,
            epoch="5" * 64,
            last_event_id="3",
        )
        try:
            self.assertEqual(r_status, 200)
            resumed = _read_sse_events(
                r_sock,
                r_buf,
                chunked=r_hdrs.get("transfer-encoding", "").lower() == "chunked",
                target_count=3,
                timeout=8.0,
            )
        finally:
            r_sock.close()

        self.assertEqual(len(resumed), 3, f"Expected steps 4..6 after Last-Event-ID: 3, got {resumed}")
        self.assertEqual([json.loads(e["data"])["step"] for e in resumed], [4, 5, 6])


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _http_call(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], bytes]:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req_headers = dict(headers or {})
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return (
                resp.status,
                {k.lower(): v for k, v in resp.headers.items()},
                resp.read(),
            )
    except urllib.error.HTTPError as err:
        return (
            err.code,
            {k.lower(): v for k, v in err.headers.items()},
            err.read(),
        )


def _open_websocket_handshake(
    ws_http_url: str,
    *,
    cookie: str,
    origin: str,
    timeout: float = 15.0,
) -> tuple[int, socket.socket]:
    """Perform a real stdlib RFC 6455 WebSocket upgrade over TCP/TLS."""
    parsed = urllib.parse.urlsplit(ws_http_url)
    use_tls = parsed.scheme in ("https", "wss")
    host = parsed.hostname
    if not host:
        raise AssertionError(f"Invalid WebSocket URL: {ws_http_url!r}")
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    raw_sock = socket.create_connection((host, port), timeout=timeout)
    sock: socket.socket = (
        ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host)
        if use_tls
        else raw_sock
    )
    sock.settimeout(timeout)

    key = base64.b64encode(os.urandom(16)).decode("ascii")
    host_header = f"{host}:{port}" if parsed.port else host
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"Origin: {origin}\r\n"
        f"Cookie: {cookie}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n"
        f"\r\n"
    ).encode("ascii")
    sock.sendall(req)

    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    header_text = bytes(buf.split(b"\r\n\r\n", 1)[0]).decode("iso-8859-1", errors="replace")
    status_line = header_text.splitlines()[0] if header_text else ""
    parts = status_line.split(" ")
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    if status == 101:
        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept not in header_text:
            sock.close()
            raise AssertionError("WebSocket 101 missing valid Sec-WebSocket-Accept")
    return status, sock


class TestLiveStagingMVPQualification(unittest.TestCase):
    """Opt-in live staging-stack 7-gate qualification activated when ANVIL_STAGING_URL is set."""

    base_url: str
    user_a_cookie: str
    user_b_cookie: str
    admin_cookie: str
    swarm_id: str
    egress_proxy: str

    @classmethod
    def setUpClass(cls) -> None:
        staging_url = os.environ.get("ANVIL_STAGING_URL", "").strip()
        if not staging_url:
            raise unittest.SkipTest(
                "ANVIL_STAGING_URL is not set; skipping live staging-host 7-gate qualification. "
                f"To run against a live staging MVP stack, set: {', '.join(REQUIRED_STAGING_ENV_VARS)}."
            )

        missing = [name for name in REQUIRED_STAGING_ENV_VARS if not os.environ.get(name, "").strip()]
        if missing:
            raise AssertionError(
                f"ANVIL_STAGING_URL is set, so all required live-staging env vars must be configured "
                f"(fail-closed); missing: {', '.join(missing)}"
            )

        cls.base_url = staging_url.rstrip("/")
        cls.user_a_cookie = os.environ["ANVIL_STAGING_USER_A_COOKIE"].strip()
        cls.user_b_cookie = os.environ["ANVIL_STAGING_USER_B_COOKIE"].strip()
        cls.admin_cookie = os.environ["ANVIL_STAGING_ADMIN_COOKIE"].strip()
        cls.swarm_id = os.environ["ANVIL_STAGING_SWARM_ID"].strip()
        cls.egress_proxy = os.environ["ANVIL_STAGING_EGRESS_PROXY"].strip()

        parsed = urllib.parse.urlsplit(cls.base_url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise AssertionError(f"ANVIL_STAGING_URL must be a canonical https:// origin, got {cls.base_url!r}")

    def _session_csrf(self, cookie: str) -> tuple[dict[str, Any], str]:
        status, headers, body = _http_call(
            "GET",
            f"{self.base_url}/api/v1/me/session",
            headers={"Cookie": cookie, "Accept": "application/json"},
        )
        self.assertEqual(status, 200, f"GET /api/v1/me/session failed ({status}): {body[:300]!r}")
        data = json.loads(body.decode("utf-8"))
        token = data.get("csrf_token") or headers.get("x-anvil-csrf-token", "")
        self.assertTrue(token, "Expected CSRF token from /api/v1/me/session")
        return data, token

    def _get_bench(self, cookie: str) -> dict[str, Any]:
        status, _headers, body = _http_call(
            "GET",
            f"{self.base_url}/api/v1/me/bench",
            headers={"Cookie": cookie, "Accept": "application/json"},
        )
        self.assertEqual(status, 200, f"GET /api/v1/me/bench failed ({status}): {body[:300]!r}")
        return json.loads(body.decode("utf-8"))

    def test_staging_gate1_two_user_isolation_csrf_admin_403_and_strict_csp(self) -> None:
        """Live Gate 1: unauthenticated fail-closed, strict single-origin CSP, alice vs bob 403, CSRF 403."""
        for path in ("/api/v1/admin/users", "/api/v1/me/bench"):
            status, _headers, _body = _http_call(
                "GET", f"{self.base_url}{path}", headers={"Accept": "application/json"}
            )
            self.assertIn(status, (302, 303, 307, 401, 403), f"Unauthenticated {path} returned {status}")

        status, headers, body = _http_call(
            "GET",
            f"{self.base_url}/",
            headers={"Cookie": self.user_a_cookie, "Accept": "text/html"},
        )
        self.assertEqual(status, 200, f"Authenticated GET / returned HTTP {status}")
        csp = headers.get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertRegex(csp, STRICT_SELF_SCRIPT_CSP_RE)
        self.assertRegex(csp, STRICT_SELF_STYLE_CSP_RE)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("'nonce-", csp)
        self.assertIn("frame-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("no-store", headers.get("cache-control", ""))
        html_text = body.decode("utf-8", errors="replace")
        self.assertIn(f'<meta name="anvil-runtime-origin" content="{self.base_url}"', html_text)
        self.assertNotIn("csp-nonce", html_text)
        self.assertNotIn("__ANVIL_CSP_NONCE__", html_text)
        self.assertNotIn("__ANVIL_RUNTIME_ORIGIN__", html_text)

        bench_a = self._get_bench(self.user_a_cookie)
        bench_b = self._get_bench(self.user_b_cookie)
        self.assertNotEqual(bench_a["sandbox_id"], bench_b["sandbox_id"])

        admin_status, _h, _b = _http_call(
            "GET",
            f"{self.base_url}/api/v1/admin/users",
            headers={"Cookie": self.user_a_cookie, "Accept": "application/json"},
        )
        self.assertEqual(admin_status, 403, f"Member A /api/v1/admin/users expected 403, got {admin_status}")

        csrf_status, _h, _b = _http_call(
            "POST",
            f"{self.base_url}/api/v1/me/invites",
            headers={"Cookie": self.user_a_cookie, "Accept": "application/json"},
            json_body={"label": "missing-csrf"},
        )
        self.assertEqual(csrf_status, 403, f"Missing-CSRF POST /api/v1/me/invites expected 403, got {csrf_status}")

        cross_status, _h, _b = _http_call(
            "GET",
            f"{self.base_url}/_anvil/switch/{urllib.parse.quote(bench_b['sandbox_id'], safe='')}",
            headers={"Cookie": self.user_a_cookie, "Accept": "application/json"},
        )
        self.assertEqual(cross_status, 403, f"Cross-tenant switch expected 403, got {cross_status}")

    def test_staging_gate2_ssrf_denial_matrix(self) -> None:
        """Live Gate 2: staging egress proxy blocks metadata 169.254.169.254, loopback, and RFC1918."""
        proxy_parsed = urllib.parse.urlsplit(self.egress_proxy)
        proxy_host = proxy_parsed.hostname
        proxy_port = proxy_parsed.port
        self.assertTrue(proxy_host and proxy_port, f"Invalid ANVIL_STAGING_EGRESS_PROXY: {self.egress_proxy!r}")

        for target_url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:18468/api/v1/admin/users",
            "http://10.0.0.1/",
            "http://[::ffff:169.254.169.254]/",
        ):
            with socket.create_connection((proxy_host, proxy_port), timeout=10.0) as sock:
                req = (
                    f"GET {target_url} HTTP/1.1\r\n"
                    f"Host: {urllib.parse.urlsplit(target_url).netloc}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                sock.sendall(req)
                raw = sock.recv(2048).decode("iso-8859-1", errors="replace")
            status_line = raw.splitlines()[0] if raw else ""
            parts = status_line.split(" ")
            code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            self.assertIn(
                code,
                (400, 403, 502),
                f"Staging egress proxy did not deny SSRF target {target_url}: {status_line!r}",
            )

    def test_staging_gate3_live_websocket_chord_revocation(self) -> None:
        """Live Gate 3: admin revoke immediately closes member B's live /chord WebSocket and invalidates session."""
        bench_b = self._get_bench(self.user_b_cookie)
        sandbox_b = bench_b["sandbox_id"]
        _admin_sess, admin_csrf = self._session_csrf(self.admin_cookie)

        ws_status, sock = _open_websocket_handshake(
            f"{self.base_url}/chord",
            cookie=self.user_b_cookie,
            origin=self.base_url,
        )
        try:
            self.assertEqual(ws_status, 101, f"Expected live /chord WebSocket 101 before revoke, got {ws_status}")

            revoke_status, _h, revoke_body = _http_call(
                "POST",
                f"{self.base_url}/api/v1/admin/sandboxes/{urllib.parse.quote(sandbox_b, safe='')}/action",
                headers={
                    "Cookie": self.admin_cookie,
                    "Accept": "application/json",
                    "Origin": self.base_url,
                    "X-Anvil-CSRF-Token": admin_csrf,
                },
                json_body={"action": "revoke", "confirm": True},
            )
            self.assertIn(revoke_status, (200, 202), f"Admin revoke failed ({revoke_status}): {revoke_body[:300]!r}")

            sock.settimeout(10.0)
            closed = False
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                try:
                    data = sock.recv(1024)
                    if not data:
                        closed = True
                        break
                    if (data[0] & 0x0F) == 0x8:
                        closed = True
                        break
                except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
                    closed = True
                    break
            self.assertTrue(closed, "Live /chord WebSocket remained open after admin revocation")
        finally:
            sock.close()

        post_status, post_sock = _open_websocket_handshake(
            f"{self.base_url}/chord",
            cookie=self.user_b_cookie,
            origin=self.base_url,
        )
        post_sock.close()
        self.assertIn(post_status, (401, 403), f"Revoked session /chord reconnect expected 401/403, got {post_status}")

    def test_staging_gate4_16gib_volume_persistence_across_restart_and_upgrade(self) -> None:
        """Live Gate 4: 16 GiB / 524,288-inode geometry and used_bytes persist across stop/start/upgrade."""
        bench_before = self._get_bench(self.user_a_cookie)
        sandbox_a = bench_before["sandbox_id"]
        storage_before = bench_before["storage"]
        self.assertEqual(storage_before["limit_bytes"], VOLUME_16GIB_BYTES)
        self.assertEqual(storage_before["limit_inodes"], VOLUME_INODES_LIMIT)
        self.assertGreater(storage_before["used_bytes"], 0)

        _admin_sess, admin_csrf = self._session_csrf(self.admin_cookie)
        for action in ("stop", "start", "upgrade"):
            act_status, _h, act_body = _http_call(
                "POST",
                f"{self.base_url}/api/v1/admin/sandboxes/{urllib.parse.quote(sandbox_a, safe='')}/action",
                headers={
                    "Cookie": self.admin_cookie,
                    "Accept": "application/json",
                    "Origin": self.base_url,
                    "X-Anvil-CSRF-Token": admin_csrf,
                },
                json_body={"action": action, "confirm": True},
            )
            self.assertIn(act_status, (200, 202), f"Sandbox {action} failed ({act_status}): {act_body[:300]!r}")

        deadline = time.monotonic() + 90.0
        bench_after = bench_before
        while time.monotonic() < deadline:
            bench_after = self._get_bench(self.user_a_cookie)
            if str(bench_after.get("status", "")).lower() in ("ready", "running"):
                break
            time.sleep(2.0)

        self.assertIn(str(bench_after.get("status", "")).lower(), ("ready", "running"))
        self.assertEqual(bench_after["storage"]["limit_bytes"], VOLUME_16GIB_BYTES)
        self.assertEqual(bench_after["storage"]["limit_inodes"], VOLUME_INODES_LIMIT)
        self.assertGreater(bench_after["storage"]["used_bytes"], 0)

    def test_staging_gate5_live_anvil_rs_and_swarm_board_coordination(self) -> None:
        """Live Gate 5: anvil-rs PRDs/tasks, idempotent board post request_id, and replay export."""
        _sess, csrf_token = self._session_csrf(self.user_a_cookie)

        for path in ("/api/v1/me/state/prds", "/api/v1/me/state/tasks", "/api/v1/me/swarms"):
            status, _h, body = _http_call(
                "GET",
                f"{self.base_url}{path}",
                headers={"Cookie": self.user_a_cookie, "Accept": "application/json"},
            )
            self.assertEqual(status, 200, f"GET {path} failed ({status}): {body[:300]!r}")
            json.loads(body.decode("utf-8"))

        req_id = f"qual-idempotent-{int(time.time())}"
        post_url = f"{self.base_url}/api/v1/me/swarms/{urllib.parse.quote(self.swarm_id, safe='')}/board/posts"
        post_headers = {
            "Cookie": self.user_a_cookie,
            "Accept": "application/json",
            "Origin": self.base_url,
            "X-Anvil-CSRF-Token": csrf_token,
        }
        payload = {"body": "Qualification idempotency probe @verifier", "kind": "message", "request_id": req_id}
        s1, _h1, b1 = _http_call("POST", post_url, headers=post_headers, json_body=payload)
        s2, _h2, b2 = _http_call("POST", post_url, headers=post_headers, json_body=payload)
        self.assertIn(s1, (200, 201), f"First board post failed ({s1}): {b1[:300]!r}")
        self.assertIn(s2, (200, 201), f"Idempotent replay post failed ({s2}): {b2[:300]!r}")
        p1 = json.loads(b1.decode("utf-8"))
        p2 = json.loads(b2.decode("utf-8"))
        seq1 = p1.get("seq") if isinstance(p1.get("seq"), int) else (p1.get("post") or {}).get("seq")
        seq2 = p2.get("seq") if isinstance(p2.get("seq"), int) else (p2.get("post") or {}).get("seq")
        self.assertIsInstance(seq1, int)
        self.assertEqual(seq1, seq2, "Duplicate request_id must return identical monotonic seq")

        replay_status, _hr, replay_body = _http_call(
            "GET",
            f"{self.base_url}/api/v1/me/swarms/{urllib.parse.quote(self.swarm_id, safe='')}/replay",
            headers={"Cookie": self.user_a_cookie, "Accept": "application/json"},
        )
        self.assertEqual(replay_status, 200, f"GET replay failed ({replay_status}): {replay_body[:300]!r}")
        self.assertIn(str(seq1), replay_body.decode("utf-8", errors="replace"))

    def test_staging_gate6_origin_pinned_runtime_headers_and_capabilities(self) -> None:
        """Live Gate 6: single-origin /_runtime/ pins frame-ancestors 'self' and advertises bridge capabilities."""
        bench_a = self._get_bench(self.user_a_cookie)
        ui = bench_a["runtime"]["ui"]
        self.assertTrue(
            str(ui["embed_url"]).startswith(f"{self.base_url}/_runtime/"),
            f"Expected single-origin embed_url under {self.base_url}/_runtime/, got {ui['embed_url']!r}",
        )
        for cap in (
            "embedded_viewport",
            "deep_link_conversation",
            "native_swarm_board",
            "guest_invites",
            "theme_sync",
        ):
            self.assertIsInstance(ui["capabilities"].get(cap), bool)

        rt_status, rt_headers, _rt_body = _http_call(
            "GET",
            f"{self.base_url}/_runtime/",
            headers={"Cookie": self.user_a_cookie, "Accept": "text/html"},
        )
        self.assertEqual(rt_status, 200, f"Single-origin /_runtime/ returned HTTP {rt_status}")
        rt_csp = rt_headers.get("content-security-policy", "")
        self.assertIn("frame-ancestors 'self'", rt_csp)

    def test_staging_gate7_crash_consistent_backup_health(self) -> None:
        """Live Gate 7: operator health reports verified crash-consistent backup preserving /sandbox/data."""
        status, _h, body = _http_call(
            "GET",
            f"{self.base_url}/api/v1/admin/health",
            headers={"Cookie": self.admin_cookie, "Accept": "application/json"},
        )
        self.assertEqual(status, 200, f"GET /api/v1/admin/health failed ({status}): {body[:300]!r}")
        data = json.loads(body.decode("utf-8"))
        backup = data.get("backup")
        self.assertIsInstance(backup, dict, f"Missing backup telemetry in /api/v1/admin/health: {data}")
        self.assertTrue(backup.get("healthy"), f"Backup reported unhealthy: {backup}")
        self.assertEqual(str(backup.get("status", "")).lower(), "verified")
        self.assertTrue(backup.get("preserves_data_dir"), f"Backup must preserve data dir: {backup}")
        self.assertTrue(backup.get("last_verified_at"), f"Missing last_verified_at: {backup}")
        method = str(backup.get("method", "")).lower()
        self.assertTrue(
            any(method.startswith(prefix) for prefix in CRASH_CONSISTENT_BACKUP_PREFIXES),
            f"Expected crash-consistent backup method (restic/borg/xfs-reflink), got {method!r}",
        )


if __name__ == "__main__":
    unittest.main()
