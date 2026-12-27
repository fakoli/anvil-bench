"""Headless Chrome CDP Viewport & Strict Single-Origin CSP Qualification Suite (PRD-bench-web-integration-e2e R007 / T907).

Drives real headless Chrome over Chrome DevTools Protocol (CDP) against REAL
compiled `anvil-bench` Go daemons (`anvil-bench provisioner` + `anvil-bench api`
+ `anvil-bench proxy`), real SQLite `control.db` + `revocations.db`, real
`anvil-rs web 0.1.0` over UDS (`state.sock`), real `anvil.swarm` SQLite daemon
over UDS (`swarm.sock`), and a loopback runtime fixture serving the REAL compiled
`plugins/anvil-bench-shell/dist/web.js` + `theme.css` behind single-origin
`https://bench.example.test/_runtime/`.

Verifies across ALL 5 workspaces (`#active`, `#swarm`, `#benches`,
`#capabilities`, `#admin` + all 4 Operator Console tabs) AND open `<dialog>`
modals (Create Invite, Hire Bot, Edit Budget) at BOTH desktop (`1280x800`) and
mobile (`390x844`) viewports in BOTH Vellum Drafting (`light`) and Blueprint
Night (`dark`):
- HTTP 200 on HTML document, embedded assets, `/_runtime/`, `dist/web.js`, and `theme.css`
- Strict nonce-free single-origin CSP (`script-src 'self'; style-src 'self'; frame-src 'self'; frame-ancestors 'none'`; zero `<meta name="csp-nonce">`, zero `'unsafe-inline'`)
- Compiled `anvil.bench-shell/dist/web.js` + `theme.css` loads inside the `/_runtime/` iframe with `data-anvil-runtime="true"` and delivers live `postMessage` telemetry
- 0 browser console errors, 0 uncaught JS exceptions, 0 unexpected network failures
- 0px horizontal overflow (`scrollWidth <= clientWidth`) on every workspace and open `<dialog>`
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
import select
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import tempfile
import textwrap
import threading
import time
import unittest
import urllib.parse
import urllib.request
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WEB_DIST_DIR = REPO_ROOT / "web" / "dist"
BENCH_SHELL_DIR = REPO_ROOT / "plugins" / "anvil-bench-shell"
SWARM_PLUGIN_ENTRY = REPO_ROOT / "adapters" / "pi-roam" / "swarm" / "plugin.ts"

PUBLIC_HOST = "bench.example.test"
PUBLIC_ORIGIN = f"https://{PUBLIC_HOST}"
RESOURCE_ID = "bench"
ACAI_KID = "k1"

CHROME_CANDIDATES: tuple[str, ...] = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
)

VIEWPORTS: tuple[tuple[str, int, int, bool], ...] = (
    ("desktop", 1280, 800, False),
    ("mobile", 390, 844, True),
)
THEMES: tuple[str, ...] = ("light", "dark")
WORKSPACES: tuple[tuple[str, str], ...] = (
    ("active", "Active Bench"),
    ("swarm", "State & Swarm Control Room"),
    ("benches", "Benches & Invites"),
    ("capabilities", "Capabilities"),
    ("admin", "Operator Console"),
)
ADMIN_TABS: tuple[tuple[str, str], ...] = (
    ("Users & Grants", "bob@example.test"),
    ("Router Approvals", "anvil/llm.coder"),
    ("Fleet & Storage", "sbx-bob"),
    ("Edge & Health", "bench-proxy"),
)

OPERATOR_PRINCIPAL = "human:" + "0" * 64
ALICE_PRINCIPAL = "human:" + "a" * 64
BOB_PRINCIPAL = "human:" + "b" * 64
CAROL_PRINCIPAL = "human:" + "c" * 64
ALICE_SID = "1" * 32
ALICE_EPOCH = "2" * 64


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Inherit environment while stripping ambient *_API_KEY variables."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().endswith("_API_KEY")
    }
    if extra:
        env.update(extra)
    return env


def _discover_chrome_binary() -> str:
    """Resolve headless Chrome/Chromium binary via CHROME_BIN or PATH; fail loudly if absent."""
    override = os.environ.get("CHROME_BIN", "").strip()
    if override:
        if os.path.isfile(override) and os.access(override, os.X_OK):
            return override
        raise AssertionError(f"CHROME_BIN is set to non-executable path: {override!r}")
    for candidate in CHROME_CANDIDATES:
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
    raise AssertionError(
        f"No headless Chrome/Chromium binary found on PATH (searched {CHROME_CANDIDATES}; "
        f"set CHROME_BIN to override)."
    )


def _require_tool(name: str, *, min_node_major: int = 0) -> str:
    path = shutil.which(name)
    if path is None:
        raise AssertionError(f"Required qualification tool {name!r} not found on PATH")
    if name == "node" and min_node_major > 0:
        ver = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=5, check=False)
        m = re.match(r"^v(\d+)\.", ver.stdout.strip())
        major = int(m.group(1)) if m else 0
        if ver.returncode != 0 or major < min_node_major:
            raise AssertionError(f"node >= {min_node_major} required (found {ver.stdout.strip()!r})")
    return path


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
    host: str = PUBLIC_HOST,
    resource: str = RESOURCE_ID,
    kid: str = ACAI_KID,
    sid: str = ALICE_SID,
    epoch: str = ALICE_EPOCH,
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


def _uds_http_get(sock_path: pathlib.Path, path: str, host: str = "127.0.0.1") -> tuple[int, bytes]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(3.0)
        s.connect(str(sock_path))
        req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        s.sendall(req.encode("ascii"))
        chunks: list[bytes] = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
    parts = status_line.split(" ")
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return code, body


def _direct_api_request(
    api_port: int,
    acai_secret: bytes,
    method: str,
    raw_target: str,
    *,
    sub: str = ALICE_PRINCIPAL,
    role: str = "admin",
    json_body: dict[str, Any] | None = None,
    csrf_token: str | None = None,
    cookie_header: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    token = _sign_acai1(acai_secret, sub=sub, role=role, method=method, raw_target=raw_target)
    body_bytes = b""
    headers = [
        f"{method} {raw_target} HTTP/1.1",
        f"Host: {PUBLIC_HOST}",
        f"X-Anvil-Connect-Identity: {token}",
        "Accept: application/json",
        "Connection: close",
    ]
    if csrf_token:
        headers.append(f"X-Anvil-CSRF-Token: {csrf_token}")
        headers.append(f"Origin: {PUBLIC_ORIGIN}")
    if cookie_header:
        headers.append(f"Cookie: {cookie_header}")
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        headers.append("Content-Type: application/json")
        headers.append(f"Content-Length: {len(body_bytes)}")
    raw_req = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body_bytes

    with socket.create_connection(("127.0.0.1", api_port), timeout=10.0) as s:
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


def _decode_chunked(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(raw):
        crlf = raw.find(b"\r\n", pos)
        if crlf < 0:
            break
        size_token = raw[pos:crlf].split(b";", 1)[0].strip()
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


class _RuntimeFixtureServer(http.server.ThreadingHTTPServer):
    """Tiny loopback runtime fixture served behind real anvil-bench proxy at /_runtime/."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int]) -> None:
        self.web_js = (BENCH_SHELL_DIR / "dist" / "web.js").read_bytes()
        self.theme_css = (BENCH_SHELL_DIR / "theme.css").read_bytes()
        self.saw_ari1_header = False
        super().__init__(server_address, _RuntimeFixtureHandler)


class _RuntimeFixtureHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        server: _RuntimeFixtureServer = self.server  # type: ignore[assignment]
        ari = self.headers.get("X-Anvil-Roam-Identity", "")
        if ari.startswith("ari1."):
            server.saw_ari1_header = True
        path = urllib.parse.urlsplit(self.path).path

        if path in ("/", "/index.html"):
            html_body = (
                "<!doctype html>\n"
                '<html lang="en" data-theme="light">\n'
                "<head>\n"
                '  <meta charset="utf-8">\n'
                '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
                "  <title>Pi Roam Qualification Runtime</title>\n"
                '  <script type="module" src="/_runtime/boot.js"></script>\n'
                "</head>\n"
                "<body>\n"
                '  <main id="runtime-root" data-anvil-runtime="true">'
                "<h1>Anvil Bench Runtime Fixture</h1>"
                "</main>\n"
                "</body>\n"
                "</html>\n"
            ).encode("utf-8")
            self._send(200, "text/html; charset=utf-8", html_body)
            return

        if path == "/boot.js":
            boot_js = (
                'import { createBenchShellPlugin } from "/_pi-roam/plugins/anvil-bench-shell/dist/web.js";\n'
                "const plugin = createBenchShellPlugin({ window, document });\n"
                "plugin.mount();\n"
                'plugin.sendConnection("connected");\n'
                'plugin.sendActiveContext({ title: "Qualification Session", conversationKey: "conv-qual-1" });\n'
                "window.__anvilBenchShellPlugin = plugin;\n"
                'document.documentElement.dataset.anvilShellLoaded = "true";\n'
            ).encode("utf-8")
            self._send(200, "application/javascript; charset=utf-8", boot_js)
            return

        if path == "/_pi-roam/plugins/anvil-bench-shell/dist/web.js":
            self._send(200, "application/javascript; charset=utf-8", server.web_js)
            return

        if path == "/_pi-roam/plugins/anvil-bench-shell/theme.css":
            self._send(200, "text/css; charset=utf-8", server.theme_css)
            return

        self._send(404, "text/plain; charset=utf-8", b"not found")


class _SingleOriginHTTPSFrontRouter:
    """Ephemeral loopback HTTP CONNECT + TLS front router simulating Caddy + Anvil Connect.

    Chrome connects via `--proxy-server=http://127.0.0.1:<port>` using real
    `https://bench.example.test` (port 443) so single-origin CSP (`frame-src 'self'`),
    `__Host-` Secure cookies, and `postMessage` origin pinning execute identically
    to production without needing root privileges or port 443.
    """

    def __init__(
        self,
        *,
        cert_file: pathlib.Path,
        key_file: pathlib.Path,
        acai_secret: bytes,
        api_port: int,
        proxy_port: int,
        caller_sub: str = ALICE_PRINCIPAL,
        caller_role: str = "admin",
    ) -> None:
        self.acai_secret = acai_secret
        self.api_port = api_port
        self.proxy_port = proxy_port
        self.caller_sub = caller_sub
        self.caller_role = caller_role
        self.blocked_external_targets: list[str] = []

        self._ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ssl_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(64)
        self._sock.settimeout(0.25)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=3.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(client,), daemon=True)
            t.start()

    def _handle_client(self, raw_client: socket.socket) -> None:
        try:
            raw_client.settimeout(5.0)
            req_buf = bytearray()
            while b"\r\n\r\n" not in req_buf:
                chunk = raw_client.recv(4096)
                if not chunk:
                    return
                req_buf.extend(chunk)
                if len(req_buf) > 16384:
                    return
            first_line = req_buf.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
            parts = first_line.split(" ")
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                raw_client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
                return
            target = parts[1].strip().lower()
            if target != f"{PUBLIC_HOST}:443":
                self.blocked_external_targets.append(target)
                raw_client.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                return

            raw_client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            tls_conn = self._ssl_ctx.wrap_socket(raw_client, server_side=True)
            try:
                self._proxy_one_http_request(tls_conn)
            finally:
                try:
                    tls_conn.close()
                except OSError:
                    pass
        except OSError:
            pass
        finally:
            try:
                raw_client.close()
            except OSError:
                pass

    def _proxy_one_http_request(self, tls_conn: ssl.SSLSocket) -> None:
        tls_conn.settimeout(10.0)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = tls_conn.recv(8192)
            if not chunk:
                return
            buf.extend(chunk)
            if len(buf) > 65536:
                return

        sep = buf.index(b"\r\n\r\n")
        head_bytes = bytes(buf[:sep])
        body_buf = bytearray(buf[sep + 4 :])

        lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
        if not lines:
            return
        req_parts = lines[0].split(" ")
        if len(req_parts) < 3:
            return
        method, raw_target = req_parts[0].upper(), req_parts[1]

        content_length = 0
        fwd_headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            lk = k.strip().lower()
            val = v.strip()
            if lk == "content-length" and val.isdigit():
                content_length = int(val)
            if lk in ("connection", "proxy-connection", "keep-alive", "x-anvil-connect-identity", "host"):
                continue
            fwd_headers.append((k.strip(), val))

        while len(body_buf) < content_length:
            chunk = tls_conn.recv(min(8192, content_length - len(body_buf)))
            if not chunk:
                break
            body_buf.extend(chunk)
        body = bytes(body_buf[:content_length])

        path_only = urllib.parse.urlsplit(raw_target).path.lower()
        is_proxy_route = (
            path_only == "/_runtime"
            or path_only.startswith("/_runtime/")
            or path_only == "/_anvil"
            or path_only.startswith("/_anvil/")
            or path_only == "/_pi-roam"
            or path_only.startswith("/_pi-roam/")
            or path_only == "/chord"
            or path_only.startswith("/chord/")
        )
        upstream_port = self.proxy_port if is_proxy_route else self.api_port

        acai_token = _sign_acai1(
            self.acai_secret,
            sub=self.caller_sub,
            role=self.caller_role,
            method=method,
            raw_target=raw_target,
        )

        out_lines = [
            f"{method} {raw_target} HTTP/1.1",
            f"Host: {PUBLIC_HOST}",
            f"X-Anvil-Connect-Identity: {acai_token}",
            "Connection: close",
        ]
        for k, v in fwd_headers:
            out_lines.append(f"{k}: {v}")
        out_req = ("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1") + body

        with socket.create_connection(("127.0.0.1", upstream_port), timeout=10.0) as up:
            up.sendall(out_req)
            up.settimeout(0.5)
            # Read response headers first so we can ensure Connection: close.
            resp_buf = bytearray()
            while b"\r\n\r\n" not in resp_buf and not self._stop.is_set():
                try:
                    chunk = up.recv(8192)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                resp_buf.extend(chunk)
                if len(resp_buf) > 65536:
                    break
            if b"\r\n\r\n" not in resp_buf:
                return
            r_sep = resp_buf.index(b"\r\n\r\n")
            r_head = bytes(resp_buf[:r_sep]).decode("iso-8859-1", errors="replace").split("\r\n")
            r_rest = bytes(resp_buf[r_sep + 4 :])

            out_resp_lines = [r_head[0]]
            for line in r_head[1:]:
                if ":" in line and line.split(":", 1)[0].strip().lower() in ("connection", "keep-alive"):
                    continue
                out_resp_lines.append(line)
            out_resp_lines.append("Connection: close")
            tls_conn.sendall(("\r\n".join(out_resp_lines) + "\r\n\r\n").encode("iso-8859-1"))
            if r_rest:
                tls_conn.sendall(r_rest)

            # Stream remaining body (including SSE chunks) until upstream closes or shutdown.
            while not self._stop.is_set():
                try:
                    chunk = up.recv(8192)
                except socket.timeout:
                    # Check whether Chrome closed the TLS socket (e.g. navigated away from SSE).
                    readable, _, _ = select.select([tls_conn], [], [], 0)
                    if readable:
                        try:
                            peek = tls_conn.recv(1)
                            if not peek:
                                break
                        except OSError:
                            break
                    continue
                if not chunk:
                    break
                tls_conn.sendall(chunk)


class _CDPWebSocket:
    """Minimal stdlib RFC 6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, timeout: float = 20.0) -> None:
        parsed = urllib.parse.urlsplit(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        self._timeout = timeout
        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._buf = bytearray()
        self._next_id = 0

        self.console_errors: list[str] = []
        self.exceptions: list[str] = []
        self.responses: list[dict[str, Any]] = []
        self.loading_failures: list[dict[str, Any]] = []

        self._handshake(host, port, path)

    def _handshake(self, host: str, port: int, path: str) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        ).encode("ascii")
        self._sock.sendall(req)

        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP WebSocket closed during handshake")
            self._buf.extend(chunk)

        sep = self._buf.index(b"\r\n\r\n")
        header_bytes = bytes(self._buf[:sep])
        del self._buf[: sep + 4]

        header_text = header_bytes.decode("iso-8859-1")
        status_line = header_text.splitlines()[0]
        if "101" not in status_line:
            raise RuntimeError(f"CDP WebSocket handshake rejected: {status_line}")

        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept not in header_text:
            raise RuntimeError("CDP WebSocket Sec-WebSocket-Accept mismatch")

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise EOFError("CDP WebSocket closed unexpectedly")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        header = bytearray()
        header.append(0x80 | opcode)
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> str:
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))

            if opcode == 0x8:
                raise EOFError("CDP WebSocket closed by browser")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8")

    def _handle_event(self, msg: dict[str, Any]) -> None:
        method = msg.get("method", "")
        params = msg.get("params", {})

        if method == "Runtime.consoleAPICalled":
            if params.get("type") == "error":
                args = params.get("args", [])
                text = " ".join(str(a.get("value", a.get("description", ""))) for a in args)
                self.console_errors.append(text.strip() or "<console error>")
            return

        if method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails", {})
            desc = details.get("exception", {}).get("description") or details.get("text") or "uncaught exception"
            self.exceptions.append(str(desc))
            return

        if method == "Log.entryAdded":
            entry = params.get("entry", {})
            if entry.get("level") == "error":
                self.console_errors.append(f"[{entry.get('source', 'log')}] {entry.get('text', '')}")
            return

        if method == "Network.responseReceived":
            resp = params.get("response", {})
            self.responses.append(
                {
                    "url": resp.get("url", ""),
                    "status": resp.get("status", 0),
                    "headers": {k.lower(): v for k, v in (resp.get("headers") or {}).items()},
                    "type": params.get("type", ""),
                }
            )
            return

        if method == "Network.loadingFailed":
            if not params.get("canceled"):
                self.loading_failures.append(params)

    def _send_raw_command(self, method: str, params: dict[str, Any] | None = None) -> int:
        self._next_id += 1
        cmd_id = self._next_id
        payload = {"id": cmd_id, "method": method}
        if params:
            payload["params"] = params
        self._send_frame(0x1, json.dumps(payload).encode("utf-8"))
        return cmd_id

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        cmd_id = self._send_raw_command(method, params)
        while True:
            raw = self._recv_message()
            msg = json.loads(raw)
            if "method" in msg:
                self._handle_event(msg)
                continue
            if msg.get("id") == cmd_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error: {msg['error']}")
                return msg.get("result", {})

    def drain_events(self, duration: float = 0.15) -> None:
        deadline = time.monotonic() + duration
        self._sock.settimeout(self._timeout)
        while True:
            if not self._buf:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                readable, _, _ = select.select([self._sock], [], [], remaining)
                if not readable:
                    break
            raw = self._recv_message()
            msg = json.loads(raw)
            if "method" in msg:
                self._handle_event(msg)
            if time.monotonic() >= deadline and not self._buf:
                break

    def eval_js(self, expression: str) -> Any:
        result = self.call(
            "Runtime.evaluate",
            {
                "expression": expression,
                "returnByValue": True,
                "awaitPromise": True,
            },
        )
        if "exceptionDetails" in result:
            raise RuntimeError(f"JS evaluation failed: {result['exceptionDetails']}")
        return result.get("result", {}).get("value")

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


def _wait_for_cdp_port(user_data_dir: pathlib.Path, proc: subprocess.Popen[bytes], timeout: float = 15.0) -> int:
    port_file = user_data_dir / "DevToolsActivePort"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"Chrome exited early (rc={proc.returncode}): {stderr}")
        if port_file.is_file():
            lines = port_file.read_text(encoding="utf-8").splitlines()
            if lines and lines[0].strip().isdigit():
                return int(lines[0].strip())
        time.sleep(0.05)
    raise TimeoutError("Timed out waiting for Chrome DevToolsActivePort")


def _open_page_ws_url(cdp_port: int) -> str:
    req = urllib.request.Request(f"http://127.0.0.1:{cdp_port}/json/list")
    with urllib.request.urlopen(req, timeout=5) as resp:
        targets = json.loads(resp.read().decode("utf-8"))
    for target in targets:
        if target.get("type") == "page" and target.get("webSocketDebuggerUrl"):
            return str(target["webSocketDebuggerUrl"])
    raise RuntimeError(f"No Chrome page target found in {targets}")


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


def _seed_control_db(db_path: pathlib.Path, runtime_port: int) -> None:
    now = "2026-12-26T12:00:00Z"
    conn = sqlite3.connect(str(db_path))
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
                (CAROL_PRINCIPAL, "carol", "carol@example.test", "member", 0, 1, 1, now),
            ],
        )
        conn.executemany(
            "INSERT INTO grants (principal_id, service, role, granted_at) VALUES (?, ?, ?, ?)",
            [
                (ALICE_PRINCIPAL, "bench", "admin", now),
                (ALICE_PRINCIPAL, "router:inference", "member", now),
                (ALICE_PRINCIPAL, "memory:personal", "member", now),
                (BOB_PRINCIPAL, "bench", "member", now),
                (BOB_PRINCIPAL, "router:inference", "member", now),
            ],
        )
        conn.executemany(
            """
            INSERT INTO benches (sandbox_id, owner_principal, track, workspace_name, port, phase, image_digest, memory_attached, memory_bank_id, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("sbx-alice", ALICE_PRINCIPAL, "guest", "guest-alice", runtime_port, "running", "sha256:" + "1" * 64, 1, "bank-alice-personal", now),
                ("sbx-bob", BOB_PRINCIPAL, "guest", "guest-bob", runtime_port, "running", "sha256:" + "2" * 64, 1, "bank-bob-personal", now),
            ],
        )
        conn.execute(
            "INSERT INTO bench_collaborators (sandbox_id, principal_id, role, redeemed_at) VALUES (?, ?, ?, ?)",
            ("sbx-bob", ALICE_PRINCIPAL, "collaborator", now),
        )
        conn.execute(
            """
            INSERT INTO router_approvals (approval_id, principal_id, requested_models_json, status, requested_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("appr-bob-01", BOB_PRINCIPAL, json.dumps(["anvil/llm.primary", "anvil/llm.coder"]), "pending", now),
        )
        conn.execute(
            """
            INSERT INTO backup_snapshots (snapshot_id, sandbox_id, method, created_at, verified_at, size_bytes, checksum, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("snap-qual-001", "sbx-alice", "restic", now, now, 1048576, "a" * 64, "verified"),
        )
        conn.commit()
    finally:
        conn.close()


class TestUIViewportsAndStrictCSP(unittest.TestCase):
    """Drives real headless Chrome against real compiled anvil-bench daemons across desktop & mobile in both themes."""

    short_tmp: pathlib.Path
    work_tmp: pathlib.Path
    chrome_dir: pathlib.Path
    procs: list[subprocess.Popen[Any]]
    runtime_server: _RuntimeFixtureServer | None
    runtime_thread: threading.Thread | None
    front_router: _SingleOriginHTTPSFrontRouter | None
    cdp: _CDPWebSocket | None

    @classmethod
    def setUpClass(cls) -> None:
        cls.procs = []
        cls.runtime_server = None
        cls.runtime_thread = None
        cls.front_router = None
        cls.cdp = None
        cls.short_tmp = pathlib.Path(tempfile.mkdtemp(prefix="ab-vp-", dir="/tmp"))
        cls.work_tmp = pathlib.Path(tempfile.mkdtemp(prefix="anvil-bench-vp-"))
        cls.chrome_dir = pathlib.Path(tempfile.mkdtemp(prefix="anvil-bench-cdp-"))

        try:
            if not WEB_DIST_DIR.is_dir() or not (WEB_DIST_DIR / "index.html").is_file():
                raise AssertionError(
                    f"Built frontend artifact missing at {WEB_DIST_DIR / 'index.html'}; "
                    "run `npm --prefix web run build` first."
                )
            for fname in ("plugin.json", "theme.css", "dist/web.js"):
                if not (BENCH_SHELL_DIR / fname).is_file():
                    raise AssertionError(f"Compiled anvil.bench-shell artifact missing: {BENCH_SHELL_DIR / fname}")

            chrome_bin = _discover_chrome_binary()
            go_bin = _require_tool("go")
            openssl_bin = _require_tool("openssl")
            anvil_rs_bin = _require_tool("anvil-rs")
            socat_bin = _require_tool("socat")
            node_bin = _require_tool("node", min_node_major=24)

            # 1. Compile the real anvil-bench binary (embedding web/dist/).
            bench_bin = cls.work_tmp / "anvil-bench"
            build_proc = subprocess.run(
                [go_bin, "build", "-o", str(bench_bin), "./cmd/anvil-bench"],
                cwd=str(REPO_ROOT),
                env=_clean_env(),
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            if build_proc.returncode != 0:
                raise AssertionError(f"go build ./cmd/anvil-bench failed:\n{build_proc.stderr}")

            # 2. Generate ephemeral manifest, HMAC/cookie/Ed25519 keys, and self-signed TLS cert.
            data_dir = cls.work_tmp / "data"
            data_dir.mkdir(mode=0o700)
            backup_dir = cls.work_tmp / "backups"
            backup_dir.mkdir(mode=0o700)
            manifest_path = cls.work_tmp / "manifest.json"
            egress_sock = cls.short_tmp / "egress.sock"

            init_proc = subprocess.run(
                [
                    str(bench_bin),
                    "init",
                    "--yes",
                    "--config",
                    str(manifest_path),
                    "--output-dir",
                    str(cls.work_tmp / "init-out"),
                    "--data-root",
                    str(data_dir),
                    "--backup-target",
                    str(backup_dir),
                    "--default-model",
                    "anvil/llm.primary",
                ],
                cwd=str(REPO_ROOT),
                env=_clean_env(),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if init_proc.returncode != 0:
                raise AssertionError(f"anvil-bench init failed:\n{init_proc.stderr}")

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["public_origin"] = PUBLIC_ORIGIN
            manifest["egress"]["transport"] = "unix-socket"
            manifest["egress"]["bind_addr"] = str(egress_sock)
            manifest["ai_engines"]["auto_enroll_memory"] = False
            manifest["identity"]["admin_host_principal"] = OPERATOR_PRINCIPAL
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

            acai_secret = secrets.token_bytes(32)
            cookie_secret = secrets.token_bytes(32)

            api_key_file = cls.work_tmp / "bench-api-identity.env"
            api_key_file.write_text(f"BENCH_API_HMAC_KEY={acai_secret.hex()}\n", encoding="utf-8")
            api_key_file.chmod(0o600)

            proxy_key_dir = cls.work_tmp / "proxy-keys"
            proxy_key_dir.mkdir(mode=0o700)
            (proxy_key_dir / "connect-identity.key").write_text(acai_secret.hex() + "\n", encoding="utf-8")
            (proxy_key_dir / "connect-identity.key").chmod(0o600)
            (proxy_key_dir / "cookie.key").write_text(cookie_secret.hex() + "\n", encoding="utf-8")
            (proxy_key_dir / "cookie.key").chmod(0o600)

            ed_key = proxy_key_dir / "ed25519.key"
            subprocess.run(
                [openssl_bin, "genpkey", "-algorithm", "ED25519", "-out", str(ed_key)],
                check=True,
                capture_output=True,
                timeout=15,
            )
            ed_key.chmod(0o600)

            tls_cert = cls.work_tmp / "bench.crt"
            tls_key = cls.work_tmp / "bench.key"
            subprocess.run(
                [
                    openssl_bin,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(tls_key),
                    "-out",
                    str(tls_cert),
                    "-days",
                    "1",
                    "-subj",
                    f"/CN={PUBLIC_HOST}",
                    "-addext",
                    f"subjectAltName=DNS:{PUBLIC_HOST}",
                ],
                check=True,
                capture_output=True,
                timeout=20,
            )

            # 3. Start loopback runtime fixture serving compiled plugins/anvil-bench-shell.
            cls.runtime_server = _RuntimeFixtureServer(("127.0.0.1", 0))
            rt_port = cls.runtime_server.server_address[1]
            cls.runtime_thread = threading.Thread(target=cls.runtime_server.serve_forever, daemon=True)
            cls.runtime_thread.start()

            routes_path = data_dir / "routes.json"
            routes_path.write_text(
                json.dumps({"schema": "anvil-bench-routes/v1", "routes": []}) + "\n",
                encoding="utf-8",
            )
            routes_path.chmod(0o640)

            # 4. Start real anvil-bench provisioner (restricted empty PATH so host openshell is untouched).
            prov_sock = cls.short_tmp / "prov.sock"
            admin_sock = cls.short_tmp / "admin.sock"
            ctl_sock = cls.short_tmp / "ctl.sock"
            sbx_root = cls.short_tmp / "sandboxes"
            alice_sbx_dir = sbx_root / "sbx-alice"
            alice_sbx_dir.mkdir(parents=True, mode=0o770)
            empty_bin_dir = cls.work_tmp / "empty-bin"
            empty_bin_dir.mkdir(mode=0o700)

            prov_proc = subprocess.Popen(
                [
                    str(bench_bin),
                    "provisioner",
                    "--config",
                    str(manifest_path),
                    "--socket",
                    str(prov_sock),
                    "--admin-socket",
                    str(admin_sock),
                    "--control-socket",
                    str(ctl_sock),
                    "--routes",
                    str(routes_path),
                    "--sandboxes-dir",
                    str(sbx_root),
                ],
                cwd=str(REPO_ROOT),
                env=_clean_env({"PATH": str(empty_bin_dir)}),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            cls.procs.append(prov_proc)
            _wait_for_unix_socket(admin_sock, prov_proc)

            # Seed control.db after provisioner applies schema v2, then write routes.json.
            control_db = data_dir / "provisioner" / "control.db"
            _seed_control_db(control_db, rt_port)
            routes_path.write_text(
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
                                "collaborators": [ALICE_PRINCIPAL],
                            },
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            routes_path.chmod(0o640)

            # 5. Start real anvil-bench proxy.
            proxy_port = _pick_free_port()
            proxy_state_dir = data_dir / "proxy-state"
            proxy_state_dir.mkdir(mode=0o700)
            proxy_proc = subprocess.Popen(
                [
                    str(bench_bin),
                    "proxy",
                    "--config",
                    str(manifest_path),
                    "--listen",
                    f"127.0.0.1:{proxy_port}",
                    "--control-socket",
                    str(ctl_sock),
                    "--provision-socket",
                    str(prov_sock),
                    "--routes",
                    str(routes_path),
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
            cls.procs.append(proxy_proc)
            _wait_for_tcp(proxy_port, proxy_proc)

            # 6. Start real anvil-rs web 0.1.0 bridged via socat to sandboxes/sbx-alice/state.sock.
            state_repo = cls.work_tmp / "state-repo"
            state_repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=state_repo, check=True)
            subprocess.run(["git", "config", "user.email", "alice@example.test"], cwd=state_repo, check=True)
            subprocess.run(["git", "config", "user.name", "alice"], cwd=state_repo, check=True)
            (state_repo / "README.md").write_text("# Viewport Qualification Repo\n", encoding="utf-8")
            subprocess.run(["git", "add", "README.md"], cwd=state_repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=state_repo, check=True)

            anvil_home = cls.work_tmp / "anvil-rs-home"
            anvil_env = _clean_env({"ANVIL_RS_HOME": str(anvil_home)})
            subprocess.run([anvil_rs_bin, "--cwd", str(state_repo), "init", "--json"], env=anvil_env, check=True, capture_output=True)
            (state_repo / "prds").mkdir()
            (state_repo / "prds" / "qual-ui.md").write_text(
                textwrap.dedent(
                    """\
                    # Project: UI Viewport Qualification

                    ## Summary

                    Real anvil-rs PRD served over state.sock for Chrome CDP viewport qualification.

                    ## Goals

                    - Render live StatePanel tasks and PRDs in Chrome.

                    ## Requirements

                    - R001: Expose PRD and task snapshot over UDS.

                    ## Features

                    ### F001: Live State Panel

                    **Requirements:** R001

                    ## Tasks

                    ### T001: Verify live StatePanel rendering

                    **Feature:** F001
                    **Priority:** critical
                    **Likely files:** README.md
                    **Dependencies:** None

                    Confirm real anvil-rs v2 snapshot renders cleanly.

                    **Acceptance criteria:**
                    - When Chrome opens #swarm, then T001 appears in StatePanel.

                    **Verification:**
                    - `true` (covers 1)
                    """
                ),
                encoding="utf-8",
            )
            subprocess.run(
                [anvil_rs_bin, "--cwd", str(state_repo), "prd", "parse", "--id", "qual-ui", "--file", "prds/qual-ui.md", "--json"],
                env=anvil_env,
                check=True,
                capture_output=True,
            )
            add_proc = subprocess.run(
                [anvil_rs_bin, "--cwd", str(state_repo), "add", "--check", "python3 -m unittest", "--file", "README.md", "--json", "Verify live StatePanel rendering"],
                env=anvil_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if add_proc.returncode != 0:
                raise AssertionError(f"anvil-rs add failed ({add_proc.returncode}): {add_proc.stdout} {add_proc.stderr}")

            rs_port = _pick_free_port()
            state_sock = alice_sbx_dir / "state.sock"
            if len(str(state_sock).encode("utf-8")) > 104:
                raise AssertionError(f"state.sock path exceeds 104 bytes: {state_sock}")
            rs_proc = subprocess.Popen(
                [
                    anvil_rs_bin,
                    "web",
                    "--cwd",
                    str(state_repo),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(rs_port),
                    "--public-port",
                    "18472",
                ],
                env=anvil_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            cls.procs.append(rs_proc)
            _wait_for_tcp(rs_port, rs_proc)

            socat_proc = subprocess.Popen(
                [socat_bin, f"UNIX-LISTEN:{state_sock},mode=0660,reuseaddr,fork", f"TCP:127.0.0.1:{rs_port}"],
                env=_clean_env(),
                umask=0o007,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            cls.procs.append(socat_proc)
            _wait_for_unix_socket(state_sock, socat_proc)

            # 7. Start real anvil.swarm SQLite UDS daemon at sandboxes/sbx-alice/swarm.sock.
            swarm_sock = alice_sbx_dir / "swarm.sock"
            swarm_db = data_dir / "swarm-alice.db"
            if len(str(swarm_sock).encode("utf-8")) > 104:
                raise AssertionError(f"swarm.sock path exceeds 104 bytes: {swarm_sock}")
            swarm_proc = subprocess.Popen(
                [node_bin, str(SWARM_PLUGIN_ENTRY), "--db", str(swarm_db), "--socket", str(swarm_sock)],
                cwd=str(REPO_ROOT),
                env=_clean_env(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            cls.procs.append(swarm_proc)
            _wait_for_unix_socket(swarm_sock, swarm_proc)
            sw_code, _ = _uds_http_get(swarm_sock, "/healthz")
            if sw_code != 200:
                raise AssertionError(f"anvil.swarm /healthz returned {sw_code}")

            # 8. Start real anvil-bench api (serving embedded web/dist/ + Control API + swarmbridge).
            api_port = _pick_free_port()
            api_proc = subprocess.Popen(
                [
                    str(bench_bin),
                    "api",
                    "--config",
                    str(manifest_path),
                    "--listen",
                    f"127.0.0.1:{api_port}",
                    "--proxy-health-addr",
                    f"127.0.0.1:{proxy_port}",
                    "--admin-socket",
                    str(admin_sock),
                    "--identity-key-file",
                    str(api_key_file),
                    "--socket-root",
                    str(cls.short_tmp),
                ],
                cwd=str(REPO_ROOT),
                env=_clean_env(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            cls.procs.append(api_proc)
            _wait_for_tcp(api_port, api_proc)

            # Seed live swarm board, bot member, board post, invite, and router key through REAL bench-api.
            s_code, s_hdrs, s_body = _direct_api_request(api_port, acai_secret, "GET", "/api/v1/me/session")
            if s_code != 200:
                raise AssertionError(f"GET /api/v1/me/session failed ({s_code}): {s_body!r}")
            csrf_token = json.loads(s_body.decode("utf-8"))["csrf_token"]
            csrf_cookie = _extract_cookie_pair(s_hdrs.get("set-cookie", ""), "__Host-anvil-csrf")

            for path, payload in (
                (
                    "/api/v1/me/swarms",
                    {"id": "swarm-qual-ui", "goal": "Verify real Go API + swarm + StatePanel in Chrome"},
                ),
                (
                    "/api/v1/me/swarms/swarm-qual-ui/members",
                    {
                        "action": "hire",
                        "name": "prd-lead",
                        "roleId": "prd-lead",
                        "workspaceMode": "inherit",
                        "model": "anvil/llm.primary",
                    },
                ),
                (
                    "/api/v1/me/swarms/swarm-qual-ui/board/posts",
                    {
                        "body": "@prd-lead live swarm post rendered through real Go bench-api and swarmbridge.",
                        "kind": "message",
                        "request_id": "req-vp-seed-1",
                    },
                ),
                (
                    "/api/v1/me/invites",
                    {"label": "Pairing session with @bob", "max_uses": 3, "ttl_seconds": 3600},
                ),
                (
                    "/api/v1/me/capabilities/router-keys",
                    {"label": "CLI-Tooling", "allowed_models": ["anvil/llm.primary"]},
                ),
            ):
                code, _, body = _direct_api_request(
                    api_port,
                    acai_secret,
                    "POST",
                    path,
                    json_body=payload,
                    csrf_token=csrf_token,
                    cookie_header=csrf_cookie,
                )
                if code not in (200, 201):
                    raise AssertionError(f"Seed POST {path} failed ({code}): {body!r}")

            # 9. Start single-origin HTTPS CONNECT+TLS front router for https://bench.example.test.
            cls.front_router = _SingleOriginHTTPSFrontRouter(
                cert_file=tls_cert,
                key_file=tls_key,
                acai_secret=acai_secret,
                api_port=api_port,
                proxy_port=proxy_port,
                caller_sub=ALICE_PRINCIPAL,
                caller_role="admin",
            )

            # 10. Launch real headless Chrome wired to https://bench.example.test via CONNECT proxy.
            chrome_proc = subprocess.Popen(
                [
                    chrome_bin,
                    "--headless",
                    "--no-sandbox",
                    "--disable-gpu",
                    "--disable-dev-shm-usage",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--ignore-certificate-errors",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-sync",
                    "--metrics-recording-only",
                    f"--proxy-server=http://127.0.0.1:{cls.front_router.port}",
                    "--proxy-bypass-list=127.0.0.1;<-loopback>",
                    "--remote-debugging-port=0",
                    f"--user-data-dir={cls.chrome_dir}",
                    "about:blank",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            cls.procs.append(chrome_proc)

            cdp_port = _wait_for_cdp_port(cls.chrome_dir, chrome_proc)
            ws_url = _open_page_ws_url(cdp_port)
            cls.cdp = _CDPWebSocket(ws_url)
            cls.cdp.call("Page.enable")
            cls.cdp.call("Runtime.enable")
            cls.cdp.call("Log.enable")
            cls.cdp.call("Network.enable")

            cls.cdp.call("Page.navigate", {"url": f"{PUBLIC_ORIGIN}/#active"})
            cls._wait_until(
                "Boolean(document.querySelector('[data-testid=\"app-shell\"]') && !document.body.innerText.includes('Loading bench'))",
                timeout=15.0,
                label="initial shell bootstrap",
            )
            # Wait for the single-origin /_runtime/ iframe & compiled anvil.bench-shell plugin to mount.
            cls._wait_until(
                """(() => {
                  const iframe = document.querySelector('iframe[data-anvil-runtime="true"]');
                  if (!iframe) return false;
                  try {
                    return iframe.contentDocument?.documentElement?.dataset?.anvilShellLoaded === 'true';
                  } catch {
                    return false;
                  }
                })()""",
                timeout=15.0,
                label="anvil.bench-shell mount inside /_runtime/ iframe",
            )
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.cdp is not None:
            cls.cdp.close()
            cls.cdp = None
        if cls.front_router is not None:
            cls.front_router.close()
            cls.front_router = None
        if cls.runtime_server is not None:
            try:
                cls.runtime_server.shutdown()
                cls.runtime_server.server_close()
            except Exception:
                pass
            cls.runtime_server = None
        for proc in reversed(cls.procs):
            _terminate_proc(proc)
        cls.procs = []
        for path in (cls.chrome_dir, cls.work_tmp, cls.short_tmp):
            if path.exists():
                shutil.rmtree(path, ignore_errors=True)

    @classmethod
    def _wait_until(cls, js_predicate: str, *, timeout: float = 10.0, label: str = "condition") -> None:
        assert cls.cdp is not None
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            cls.cdp.drain_events(0.05)
            if cls.cdp.eval_js(js_predicate):
                return
            time.sleep(0.05)
        snippet = cls.cdp.eval_js("document.body ? document.body.innerText.slice(0, 500) : ''")
        recent_resps = [(r["status"], r["url"]) for r in cls.cdp.responses[-25:]]
        raise AssertionError(
            f"Timed out waiting for {label}; body snippet={snippet!r}; "
            f"console_errors={cls.cdp.console_errors!r}; exceptions={cls.cdp.exceptions!r}; "
            f"recent_resps={recent_resps!r}"
        )

    def _set_viewport(self, width: int, height: int, mobile: bool) -> None:
        assert self.cdp is not None
        self.cdp.call(
            "Emulation.setDeviceMetricsOverride",
            {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": mobile},
        )
        self.cdp.drain_events(0.05)

    def _set_theme(self, target_theme: str) -> None:
        assert self.cdp is not None
        current = self.cdp.eval_js("document.documentElement.dataset.theme")
        if current == target_theme:
            return
        clicked = self.cdp.eval_js(
            """(() => {
              const btn = Array.from(document.querySelectorAll('button')).find(
                (b) => /Switch to (Blueprint Night|Vellum Drafting daylight) theme/i.test(b.getAttribute('aria-label') || '')
              );
              if (!btn) return false;
              btn.click();
              return true;
            })()"""
        )
        self.assertTrue(clicked, f"Theme toggle button not found when switching to {target_theme}")
        self._wait_until(
            f"document.documentElement.dataset.theme === {json.dumps(target_theme)}",
            label=f"data-theme={target_theme}",
        )

    def _navigate_workspace(self, workspace_id: str) -> None:
        assert self.cdp is not None
        self.cdp.eval_js(
            f"""(() => {{
              window.location.hash = {json.dumps('#' + workspace_id)};
              window.dispatchEvent(new HashChangeEvent('hashchange'));
            }})()"""
        )
        if workspace_id == "active":
            self._wait_until(
                f"""(() => {{
                  const f = document.querySelector('iframe[data-anvil-runtime="true"]');
                  return Boolean(f && (f.getAttribute('src') || '').startsWith({json.dumps(PUBLIC_ORIGIN + '/_runtime/')}));
                }})()""",
                label="active workspace single-origin /_runtime/ iframe ready",
            )
        elif workspace_id == "swarm":
            self._wait_until(
                "document.body.innerText.includes('State & Swarm Control Room') && document.body.innerText.includes('prd-lead')",
                label="swarm workspace ready",
            )
        elif workspace_id == "benches":
            self._wait_until(
                "document.body.innerText.includes('Benches & Invites') && document.body.innerText.includes('sbx-alice')",
                label="benches workspace ready",
            )
        elif workspace_id == "capabilities":
            self._wait_until(
                "document.body.innerText.includes('Capabilities') && document.body.innerText.includes('Router API Keys')",
                label="capabilities workspace ready",
            )
        elif workspace_id == "admin":
            self._wait_until(
                "Boolean(document.querySelector('[data-testid=\"operator-console\"]'))",
                label="admin operator console ready",
            )

    def _click_admin_tab(self, tab_label: str, expected_text: str) -> None:
        assert self.cdp is not None
        clicked = self.cdp.eval_js(
            f"""(() => {{
              const tabs = Array.from(document.querySelectorAll('[data-testid="operator-console"] [role="tab"]'));
              const match = tabs.find((el) => (el.textContent || '').includes({json.dumps(tab_label)}));
              if (!match) return false;
              match.click();
              return true;
            }})()"""
        )
        self.assertTrue(clicked, f"Operator Console tab not found: {tab_label}")
        self._wait_until(
            f"document.body.innerText.includes({json.dumps(expected_text)}) && !document.body.innerText.includes('Loading ') && !document.body.innerText.includes('Running health probes')",
            label=f"admin tab {tab_label}",
        )

    def _assert_zero_horizontal_overflow(self, context_label: str) -> None:
        assert self.cdp is not None
        self.cdp.drain_events(0.08)
        metrics = self.cdp.eval_js(
            """(() => {
              const doc = document.documentElement;
              const scrollW = doc.scrollWidth;
              const clientW = doc.clientWidth;
              const offenders = [];
              const containers = document.querySelectorAll(
                '.shell, .topbar, .main, .workspace, .ws-head, .ws-body, .card, .title-block, .operator-console, dialog[open]'
              );
              for (const el of containers) {
                const style = window.getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden') continue;
                const r = el.getBoundingClientRect();
                if (r.width > 0 && (r.right > clientW + 1 || r.left < -1)) {
                  offenders.push({
                    tag: el.tagName.toLowerCase(),
                    cls: typeof el.className === 'string' ? el.className : '',
                    left: Math.round(r.left),
                    right: Math.round(r.right),
                    width: Math.round(r.width),
                    clientW,
                  });
                  if (offenders.length >= 8) break;
                }
              }
              return { scrollW, clientW, offenders };
            })()"""
        )
        self.assertLessEqual(
            metrics["scrollW"],
            metrics["clientW"],
            f"Document horizontal overflow in {context_label}: "
            f"scrollWidth={metrics['scrollW']} > clientWidth={metrics['clientW']}; "
            f"offenders={metrics['offenders']}",
        )
        self.assertEqual(
            metrics["offenders"],
            [],
            f"Container/dialog overflow beyond viewport in {context_label}: {metrics['offenders']}",
        )

    def _verify_dialog_modal(self, trigger_js: str, label: str) -> None:
        assert self.cdp is not None
        opened = self.cdp.eval_js(trigger_js)
        self.assertTrue(opened, f"Failed to trigger modal: {label}")
        self._wait_until("Boolean(document.querySelector('dialog[open]'))", label=f"open dialog {label}")
        self._assert_zero_horizontal_overflow(f"dialog[{label}]")
        # Close modal cleanly via Cancel/Close button or dialog.close()
        self.cdp.eval_js(
            """(() => {
              const dlg = document.querySelector('dialog[open]');
              if (!dlg) return;
              const cancelBtn = Array.from(dlg.querySelectorAll('button')).find(
                (b) => /cancel|close/i.test((b.textContent || '') + ' ' + (b.getAttribute('aria-label') || ''))
              );
              if (cancelBtn) cancelBtn.click();
              else dlg.close();
            })()"""
        )
        self._wait_until("!document.querySelector('dialog[open]')", label=f"close dialog {label}")

    def test_single_origin_nonce_free_csp_and_compiled_bench_shell_plugin(self) -> None:
        """Verify strict nonce-free single-origin CSP, zero csp-nonce meta, and compiled anvil.bench-shell in /_runtime/."""
        assert self.cdp is not None
        assert self.runtime_server is not None
        assert self.front_router is not None
        self._navigate_workspace("active")
        self._wait_until(
            """(() => {
              const iframe = document.querySelector('iframe[data-anvil-runtime="true"]');
              if (!iframe) return false;
              try {
                return iframe.contentDocument?.documentElement?.dataset?.anvilShellLoaded === 'true';
              } catch {
                return false;
              }
            })()""",
            timeout=10.0,
            label="anvil.bench-shell mount on #active",
        )
        self.cdp.drain_events(0.15)

        doc_responses = [
            r for r in self.cdp.responses
            if r["url"].rstrip("/") == PUBLIC_ORIGIN and r["type"] == "Document"
        ]
        self.assertGreater(len(doc_responses), 0, f"Expected main HTML document response for {PUBLIC_ORIGIN}")
        doc = doc_responses[0]
        self.assertEqual(doc["status"], 200)
        self.assertIn("no-store", doc["headers"].get("cache-control", ""))

        csp = doc["headers"].get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self';", csp)
        self.assertIn("style-src 'self';", csp)
        self.assertIn("frame-src 'self';", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("'nonce-", csp)
        self.assertNotIn("unsafe-inline", csp)

        # ZERO <meta name="csp-nonce"> and single-origin <meta name="anvil-runtime-origin">
        dom_meta = self.cdp.eval_js(
            """(() => ({
              cspNonceMeta: Boolean(document.querySelector('meta[name="csp-nonce"]')),
              runtimeOrigin: document.querySelector('meta[name="anvil-runtime-origin"]')?.getAttribute('content') || '',
              iframeSrc: document.querySelector('iframe[data-anvil-runtime="true"]')?.getAttribute('src') || '',
            }))()"""
        )
        self.assertFalse(dom_meta["cspNonceMeta"], "DOM must not expose <meta name='csp-nonce'>")
        self.assertEqual(dom_meta["runtimeOrigin"], PUBLIC_ORIGIN)
        self.assertTrue(
            dom_meta["iframeSrc"].startswith(f"{PUBLIC_ORIGIN}/_runtime/"),
            f"Expected single-origin /_runtime/ iframe src, got {dom_meta['iframeSrc']!r}",
        )

        # Verify compiled anvil.bench-shell dist/web.js and theme.css loaded with HTTP 200 through bench-proxy
        urls_by_status = {r["url"]: r["status"] for r in self.cdp.responses}
        self.assertEqual(
            urls_by_status.get(f"{PUBLIC_ORIGIN}/_pi-roam/plugins/anvil-bench-shell/dist/web.js"),
            200,
            f"Expected HTTP 200 for compiled anvil.bench-shell dist/web.js; saw {sorted(urls_by_status)}",
        )
        self.assertEqual(
            urls_by_status.get(f"{PUBLIC_ORIGIN}/_pi-roam/plugins/anvil-bench-shell/theme.css"),
            200,
            f"Expected HTTP 200 for anvil.bench-shell theme.css; saw {sorted(urls_by_status)}",
        )
        self.assertTrue(
            self.runtime_server.saw_ari1_header,
            "Expected real bench-proxy to mint X-Anvil-Roam-Identity (ari1) to runtime upstream",
        )

        # Inspect compiled anvil.bench-shell plugin state inside /_runtime/ iframe and live postMessage receipt
        iframe_state = self.cdp.eval_js(
            """(() => {
              const iframe = document.querySelector('iframe[data-anvil-runtime="true"]');
              const win = iframe?.contentWindow;
              const doc = iframe?.contentDocument;
              const link = doc?.getElementById('anvil-bench-shell-theme-stylesheet');
              return {
                pluginId: win?.__anvilBenchShellPlugin?.id || '',
                themeHref: link?.getAttribute('href') || '',
                shellBodyText: document.body.innerText,
              };
            })()"""
        )
        self.assertEqual(iframe_state["pluginId"], "anvil.bench-shell")
        self.assertEqual(iframe_state["themeHref"], "/_pi-roam/plugins/anvil-bench-shell/theme.css")
        self.assertIn("conv-qual-1", iframe_state["shellBodyText"])

        # Zero external origins loaded by the page anywhere (CONNECT proxy blocks all non-bench.example.test targets)
        for resp in self.cdp.responses:
            url = resp["url"]
            self.assertTrue(
                url.startswith(PUBLIC_ORIGIN) or url.startswith("data:"),
                f"Unexpected external origin loaded: {url}",
            )

    def test_all_workspaces_admin_tabs_and_modals_across_viewports_and_themes(self) -> None:
        """Verify all 5 workspaces, 4 admin tabs, and open <dialog> modals at 1280x800 & 390x844 in light & dark."""
        assert self.cdp is not None
        for vp_name, width, height, mobile in VIEWPORTS:
            self._set_viewport(width, height, mobile)
            for theme in THEMES:
                self._set_theme(theme)
                for ws_id, _ws_label in WORKSPACES:
                    self._navigate_workspace(ws_id)
                    if ws_id == "admin":
                        for tab_label, expected_text in ADMIN_TABS:
                            self._click_admin_tab(tab_label, expected_text)
                            self._assert_zero_horizontal_overflow(
                                f"{vp_name} ({width}x{height}) theme={theme} #admin[{tab_label}]"
                            )
                    elif ws_id == "benches":
                        self._assert_zero_horizontal_overflow(
                            f"{vp_name} ({width}x{height}) theme={theme} #benches"
                        )
                        self._verify_dialog_modal(
                            """(() => {
                              const btn = Array.from(document.querySelectorAll('button')).find(
                                (b) => (b.textContent || '').includes('Create invite link')
                              );
                              if (!btn) return false;
                              btn.click();
                              return true;
                            })()""",
                            f"{vp_name} theme={theme} Create Invite",
                        )
                    elif ws_id == "swarm":
                        self._assert_zero_horizontal_overflow(
                            f"{vp_name} ({width}x{height}) theme={theme} #swarm"
                        )
                        self._verify_dialog_modal(
                            """(() => {
                              const btn = Array.from(document.querySelectorAll('button')).find(
                                (b) => (b.textContent || '').includes('+ Hire role')
                              );
                              if (!btn) return false;
                              btn.click();
                              return true;
                            })()""",
                            f"{vp_name} theme={theme} Hire Bot",
                        )
                        if mobile:
                            # Switch to the mobile Roster tab so the member's Edit budget button is visible.
                            self.cdp.eval_js(
                                """(() => {
                                  const tab = Array.from(document.querySelectorAll('.swarm-pane-tab[role="tab"]')).find(
                                    (el) => /roster/i.test(el.textContent || '')
                                  );
                                  if (tab) tab.click();
                                })()"""
                            )
                            self.cdp.drain_events(0.05)
                        self._verify_dialog_modal(
                            """(() => {
                              const btn = Array.from(document.querySelectorAll('button')).find(
                                (b) => (b.getAttribute('aria-label') || '').startsWith('Edit budget for @')
                              );
                              if (!btn) return false;
                              btn.click();
                              return true;
                            })()""",
                            f"{vp_name} theme={theme} Edit Budget",
                        )
                    else:
                        self._assert_zero_horizontal_overflow(
                            f"{vp_name} ({width}x{height}) theme={theme} #{ws_id}"
                        )

        self.cdp.drain_events(0.15)
        self.assertEqual(
            self.cdp.console_errors,
            [],
            f"Browser console errors detected: {self.cdp.console_errors}",
        )
        self.assertEqual(
            self.cdp.exceptions,
            [],
            f"Uncaught JS exceptions detected: {self.cdp.exceptions}",
        )
        non_sse_failures = [
            f for f in self.cdp.loading_failures
            if f.get("errorText") != "net::ERR_ABORTED"
        ]
        self.assertEqual(
            non_sse_failures,
            [],
            f"Unexpected network loading failures: {non_sse_failures}",
        )


if __name__ == "__main__":
    unittest.main()
