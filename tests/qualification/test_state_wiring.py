"""Qualification tests for direct anvil-rs bench wiring (PRD-bench-state-and-swarm R001 / T401)."""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import textwrap
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
GUEST_DIR = REPO_ROOT / "adapters" / "pi-roam" / "guest"
MCP_JSON = GUEST_DIR / "mcp.json"
ENTRYPOINT_SH = GUEST_DIR / "entrypoint.sh"
DOCKERFILE_RUNTIME = GUEST_DIR / "Dockerfile"

EXPECTED_ANVIL_RS_BIN = "/opt/anvil-rs/bin/anvil-rs"
EXPECTED_ANVIL_RS_HOME = "/sandbox/data/d/anvil-rs"
EXPECTED_MCP_TOOLS = (
    "add_task",
    "apply",
    "ask",
    "claim",
    "get_packet",
    "get_task",
    "list_tasks",
    "parse_prd",
    "release",
    "show_prd",
    "status",
    "submit",
)

PLACEHOLDER_RE = re.compile(r"^\$\{[A-Z][A-Z0-9_]*\}$")
FORBIDDEN_PATTERNS = (
    (re.compile(r"\.ts\.net\b", re.IGNORECASE), "hardcoded tailnet hostname"),
    (re.compile(r"https?://localhost\b", re.IGNORECASE), "localhost URL"),
    (re.compile(r"BEGIN [A-Z0-9 ]*PRIVATE KEY"), "literal private key"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,})\b"), "literal API token"),
    (re.compile(r"~/\.anvil\b|(?<!\w)\.anvil(?:/|\b)"), "legacy .anvil path reference"),
)


def _strip_shell_comments(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


def _pick_free_port() -> int:
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if 1024 <= port <= 65535 and port != 18469:
            return port


def _write_fake_anvil_rs(
    path: pathlib.Path,
    *,
    healthy: bool = True,
    pid_file: pathlib.Path | None = None,
    args_file: pathlib.Path | None = None,
) -> None:
    """Create a minimal executable stub mimicking `anvil-rs web` for deterministic tests."""
    pid_file_literal = repr(str(pid_file)) if pid_file is not None else "None"
    args_file_literal = repr(str(args_file)) if args_file is not None else "None"
    script = textwrap.dedent(
        f"""\
        #!/usr/bin/env python3
        import http.server
        import json
        import os
        import signal
        import sys

        pid_file = {pid_file_literal}
        args_file = {args_file_literal}
        healthy = {healthy!r}

        if len(sys.argv) < 2 or sys.argv[1] != "web":
            sys.exit(2)

        if len(sys.argv) >= 3 and sys.argv[2] == "healthcheck":
            sys.exit(0 if healthy else 1)

        if pid_file:
            with open(pid_file, "w", encoding="utf-8") as fh:
                fh.write(str(os.getpid()))
        if args_file:
            with open(args_file, "w", encoding="utf-8") as fh:
                json.dump(
                    {{
                        "argv": sys.argv[1:],
                        "env": {{
                            "ANVIL_RS_HOME": os.environ.get("ANVIL_RS_HOME"),
                            "PI_ROAM_MODEL_CATALOG": os.environ.get("PI_ROAM_MODEL_CATALOG"),
                            "ANVIL_WEB_ALLOW_NON_LOOPBACK": os.environ.get("ANVIL_WEB_ALLOW_NON_LOOPBACK"),
                        }},
                    }},
                    fh,
                )

        host = "127.0.0.1"
        port = 18472
        i = 2
        while i < len(sys.argv):
            if sys.argv[i] == "--host" and i + 1 < len(sys.argv):
                host = sys.argv[i + 1]
                i += 2
            elif sys.argv[i] == "--port" and i + 1 < len(sys.argv):
                port = int(sys.argv[i + 1])
                i += 2
            else:
                i += 1

        if host != "127.0.0.1":
            sys.stderr.write(f"refusing non-loopback host {{host}}\\n")
            sys.exit(3)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/v2/healthz" and healthy:
                    body = b'{{"status":"ok"}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(503)
                    self.end_headers()

            def log_message(self, fmt, *args):
                return

        class ReuseServer(http.server.HTTPServer):
            allow_reuse_address = True

        server = ReuseServer((host, port), Handler)

        def _stop(signum, frame):
            sys.exit(0)

        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        server.serve_forever()
        """
    )
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _clean_base_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
    }
    return env


class TestStateWiringStaticContract(unittest.TestCase):
    """Static verification of mcp.json and entrypoint.sh against R001/T401."""

    def test_files_exist_and_entrypoint_is_executable_with_valid_bash_syntax(self) -> None:
        self.assertTrue(MCP_JSON.is_file(), f"missing {MCP_JSON}")
        self.assertTrue(ENTRYPOINT_SH.is_file(), f"missing {ENTRYPOINT_SH}")

        mode = stat.S_IMODE(ENTRYPOINT_SH.stat().st_mode)
        self.assertIn(
            mode,
            (0o755, 0o775),
            f"entrypoint.sh must be executable 0755 (or 0775 under umask 0002); got {oct(mode)}",
        )
        self.assertEqual(mode & 0o002, 0, f"entrypoint.sh must not be world-writable (got {oct(mode)})")
        self.assertTrue(os.access(ENTRYPOINT_SH, os.X_OK), "entrypoint.sh must be executable")

        proc = subprocess.run(
            ["bash", "-n", str(ENTRYPOINT_SH)],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"bash -n failed on entrypoint.sh: {proc.stderr}",
        )

    def test_mcp_json_registers_anvil_rs_with_all_12_tools_and_placeholders_only(self) -> None:
        cfg = json.loads(MCP_JSON.read_text(encoding="utf-8"))
        servers = cfg.get("mcpServers")
        self.assertIsInstance(servers, dict)

        # Preserve existing memory_user server with placeholder-only external endpoint/key
        memory = servers["memory_user"]
        self.assertEqual(memory["transport"], "streamable-http")
        self.assertRegex(memory["url"], PLACEHOLDER_RE)
        self.assertEqual(memory["headers"]["Authorization"], "Bearer ${ANVIL_MEMORY_KEY}")

        # Verify anvil-rs stdio MCP server wiring
        anvil = servers["anvil-rs"]
        self.assertEqual(anvil["transport"], "stdio")
        self.assertEqual(anvil["command"], EXPECTED_ANVIL_RS_BIN)
        self.assertEqual(anvil["args"][:1], ["mcp"])
        self.assertEqual(anvil["cwd"], "/sandbox/data/workspace")
        self.assertEqual(anvil["env"]["ANVIL_RS_HOME"], EXPECTED_ANVIL_RS_HOME)

        tools = anvil.get("tools")
        self.assertIsInstance(tools, list)
        self.assertEqual(len(tools), 12, f"expected exactly 12 MCP tools, got {len(tools)}")
        self.assertEqual(
            sorted(tools),
            sorted(EXPECTED_MCP_TOOLS),
            "registered MCP tools must match the 12 canonical anvil-rs tools",
        )
        self.assertEqual(len(set(tools)), 12, "duplicate tool names in mcp.json")

    def test_dockerfile_exposes_anvil_rs_bin_on_path(self) -> None:
        dockerfile_text = DOCKERFILE_RUNTIME.read_text(encoding="utf-8")
        self.assertIn("/opt/anvil-rs/bin", dockerfile_text)

    def test_entrypoint_static_invariants(self) -> None:
        text = ENTRYPOINT_SH.read_text(encoding="utf-8")
        non_comment = _strip_shell_comments(text)

        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("set -euo pipefail", non_comment)
        self.assertIn(EXPECTED_ANVIL_RS_BIN, non_comment)
        self.assertIn(EXPECTED_ANVIL_RS_HOME, non_comment)
        self.assertIn('PI_ROAM_MODEL_CATALOG="disabled"', non_comment)
        self.assertIn('ANVIL_RS_WEB_HOST="127.0.0.1"', non_comment)
        self.assertIn("127.0.0.1:${ANVIL_RS_WEB_PORT}", non_comment)
        self.assertIn("/api/v2/healthz", non_comment)
        self.assertIn("TCP-LISTEN:18469,bind=127.0.0.1,reuseaddr,fork", non_comment)
        self.assertIn("UNIX-CONNECT:${ANVIL_EGRESS_SOCKET}", non_comment)
        self.assertIn("trap 'on_signal TERM' SIGTERM", non_comment)
        self.assertIn("trap 'on_signal INT' SIGINT", non_comment)
        self.assertNotIn("0.0.0.0", non_comment)
        self.assertNotIn("exec \"$@\"", non_comment)

    def test_zero_secrets_tailnet_localhost_or_legacy_anvil_references(self) -> None:
        for path in (MCP_JSON, ENTRYPOINT_SH):
            text = path.read_text(encoding="utf-8")
            for pattern, label in FORBIDDEN_PATTERNS:
                self.assertIsNone(
                    pattern.search(text),
                    f"{path.name} contains forbidden {label}",
                )


class TestStateWiringRuntimeBehavior(unittest.TestCase):
    """Runtime execution tests for entrypoint.sh safety, health checks, and signal traps."""

    def test_creates_anvil_rs_home_0700_runs_loopback_web_and_cleans_up_on_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            data_root = tmp_path / "sandbox-data"
            fake_bin = tmp_path / "anvil-rs"
            pid_file = tmp_path / "web.pid"
            args_file = tmp_path / "web.args.json"
            probe_out = tmp_path / "child.env.json"
            _write_fake_anvil_rs(fake_bin, healthy=True, pid_file=pid_file, args_file=args_file)

            port = _pick_free_port()
            env = _clean_base_env()
            env.update(
                {
                    "ANVIL_BENCH_DATA_ROOT": str(data_root),
                    "ANVIL_RS_BIN": str(fake_bin),
                    "ANVIL_RS_WEB_PORT": str(port),
                    "ANVIL_EGRESS_SOCKET": str(tmp_path / "missing-egress.sock"),
                    "ANVIL_WEB_ALLOW_NON_LOOPBACK": "true",
                    "PI_ROAM_MODEL_CATALOG": "",
                }
            )
            child_cmd = [
                "python3",
                "-c",
                (
                    "import json, os, sys; "
                    "open(sys.argv[1], 'w').write(json.dumps({"
                    "'ANVIL_RS_HOME': os.environ.get('ANVIL_RS_HOME'), "
                    "'PI_ROAM_MODEL_CATALOG': os.environ.get('PI_ROAM_MODEL_CATALOG'), "
                    "'ANVIL_RS_WEB_PORT': os.environ.get('ANVIL_RS_WEB_PORT'), "
                    "'ANVIL_RS_WEB_URL': os.environ.get('ANVIL_RS_WEB_URL')"
                    "}))"
                ),
                str(probe_out),
            ]
            proc = subprocess.run(
                [str(ENTRYPOINT_SH), *child_cmd],
                env=env,
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}")

            anvil_home = data_root / "d" / "anvil-rs"
            self.assertTrue(anvil_home.is_dir())
            self.assertFalse(anvil_home.is_symlink())
            self.assertEqual(stat.S_IMODE(anvil_home.stat().st_mode), 0o700)

            child_env = json.loads(probe_out.read_text(encoding="utf-8"))
            self.assertEqual(child_env["ANVIL_RS_HOME"], str(anvil_home))
            self.assertEqual(child_env["PI_ROAM_MODEL_CATALOG"], "disabled")
            self.assertEqual(child_env["ANVIL_RS_WEB_PORT"], str(port))
            self.assertEqual(child_env["ANVIL_RS_WEB_URL"], f"http://127.0.0.1:{port}")

            web_meta = json.loads(args_file.read_text(encoding="utf-8"))
            self.assertEqual(
                web_meta["argv"],
                ["web", "--cwd", str(data_root / "workspace"), "--host", "127.0.0.1", "--port", str(port)],
            )
            self.assertEqual(web_meta["env"]["ANVIL_RS_HOME"], str(anvil_home))
            self.assertEqual(web_meta["env"]["PI_ROAM_MODEL_CATALOG"], "disabled")
            self.assertIsNone(web_meta["env"]["ANVIL_WEB_ALLOW_NON_LOOPBACK"])

            # Verify zero legacy .anvil directories created anywhere under data_root
            legacy_paths = list(data_root.rglob(".anvil"))
            self.assertEqual(legacy_paths, [], f"unexpected legacy state dirs: {legacy_paths}")

            # Verify background anvil-rs web child was cleanly stopped on exit
            web_pid = int(pid_file.read_text(encoding="utf-8").strip())
            self.assertFalse(_pid_exists(web_pid), f"anvil-rs web PID {web_pid} leaked after exit")

            # F003 regression: healthcheck subcommand must not overwrite server pid/args metadata
            hc_proc = subprocess.run(
                [str(fake_bin), "web", "healthcheck", "--host", "127.0.0.1", "--port", str(port)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(hc_proc.returncode, 0)
            self.assertEqual(int(pid_file.read_text(encoding="utf-8").strip()), web_pid)
            self.assertEqual(json.loads(args_file.read_text(encoding="utf-8")), web_meta)

    def test_refuses_symlinks_for_anvil_rs_home_parent_root_and_egress_socket(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            outside = tmp_path / "outside"
            outside.mkdir()
            fake_bin = tmp_path / "anvil-rs"
            _write_fake_anvil_rs(fake_bin, healthy=True)

            # Case 1: ANVIL_RS_HOME itself is a symlink
            root1 = tmp_path / "case1"
            (root1 / "d").mkdir(parents=True)
            (root1 / "d" / "anvil-rs").symlink_to(outside)
            env1 = _clean_base_env()
            env1.update(
                {
                    "ANVIL_BENCH_DATA_ROOT": str(root1),
                    "ANVIL_RS_BIN": str(fake_bin),
                    "ANVIL_RS_WEB_PORT": str(_pick_free_port()),
                    "ANVIL_EGRESS_SOCKET": str(tmp_path / "none.sock"),
                }
            )
            p1 = subprocess.run([str(ENTRYPOINT_SH), "true"], env=env1, capture_output=True, text=True)
            self.assertNotEqual(p1.returncode, 0)
            self.assertIn("symlink", p1.stderr.lower())

            # Case 2: Parent `d` directory is a symlink
            root2 = tmp_path / "case2"
            root2.mkdir()
            (root2 / "d").symlink_to(outside)
            env2 = dict(env1, ANVIL_BENCH_DATA_ROOT=str(root2))
            p2 = subprocess.run([str(ENTRYPOINT_SH), "true"], env=env2, capture_output=True, text=True)
            self.assertNotEqual(p2.returncode, 0)
            self.assertIn("symlink", p2.stderr.lower())

            # Case 3: Data root itself is a symlink
            root3 = tmp_path / "case3-link"
            root3.symlink_to(outside)
            env3 = dict(env1, ANVIL_BENCH_DATA_ROOT=str(root3))
            p3 = subprocess.run([str(ENTRYPOINT_SH), "true"], env=env3, capture_output=True, text=True)
            self.assertNotEqual(p3.returncode, 0)
            self.assertIn("symlink", p3.stderr.lower())

            # Case 4: ANVIL_EGRESS_SOCKET is a symlink
            root4 = tmp_path / "case4"
            bad_sock = tmp_path / "egress-link.sock"
            bad_sock.symlink_to(outside)
            env4 = dict(env1, ANVIL_BENCH_DATA_ROOT=str(root4), ANVIL_EGRESS_SOCKET=str(bad_sock))
            p4 = subprocess.run([str(ENTRYPOINT_SH), "true"], env=env4, capture_output=True, text=True)
            self.assertNotEqual(p4.returncode, 0)
            self.assertIn("symlink", p4.stderr.lower())

    def test_rejects_invalid_ports_hosts_and_mismatched_anvil_rs_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fake_bin = tmp_path / "anvil-rs"
            _write_fake_anvil_rs(fake_bin, healthy=True)

            base_env = _clean_base_env()
            base_env.update(
                {
                    "ANVIL_BENCH_DATA_ROOT": str(tmp_path / "data"),
                    "ANVIL_RS_BIN": str(fake_bin),
                    "ANVIL_EGRESS_SOCKET": str(tmp_path / "none.sock"),
                }
            )

            for bad_port in ("0", "80", "1023", "65536", "018472", "abc", "18469", "18472;id"):
                env = dict(base_env, ANVIL_RS_WEB_PORT=bad_port)
                proc = subprocess.run([str(ENTRYPOINT_SH), "true"], env=env, capture_output=True, text=True)
                self.assertNotEqual(proc.returncode, 0, f"port {bad_port!r} must be rejected")

            for bad_host in ("0.0.0.0", "::", "localhost", "10.0.0.1"):
                env = dict(base_env, ANVIL_RS_WEB_PORT=str(_pick_free_port()), ANVIL_RS_WEB_HOST=bad_host)
                proc = subprocess.run([str(ENTRYPOINT_SH), "true"], env=env, capture_output=True, text=True)
                self.assertNotEqual(proc.returncode, 0, f"host {bad_host!r} must be rejected")

            bad_home_env = dict(
                base_env,
                ANVIL_RS_WEB_PORT=str(_pick_free_port()),
                ANVIL_RS_HOME=str(tmp_path / "elsewhere"),
            )
            proc = subprocess.run([str(ENTRYPOINT_SH), "true"], env=bad_home_env, capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0, "mismatched ANVIL_RS_HOME must fail closed")

            for bad_root in ("/", "///", "relative/path", f"{tmp_path}/../escape"):
                env = dict(base_env, ANVIL_RS_WEB_PORT=str(_pick_free_port()), ANVIL_BENCH_DATA_ROOT=bad_root)
                proc = subprocess.run([str(ENTRYPOINT_SH), "true"], env=env, capture_output=True, text=True)
                self.assertNotEqual(proc.returncode, 0, f"data root {bad_root!r} must be rejected")

            for bad_sock in ("/run/anvil-bench/egress.sock,fork", "/run/../etc/passwd", "relative.sock"):
                env = dict(base_env, ANVIL_RS_WEB_PORT=str(_pick_free_port()), ANVIL_EGRESS_SOCKET=bad_sock)
                proc = subprocess.run([str(ENTRYPOINT_SH), "true"], env=env, capture_output=True, text=True)
                self.assertNotEqual(proc.returncode, 0, f"egress socket {bad_sock!r} must be rejected")

    def test_fails_closed_when_health_check_times_out_and_cleans_up_web_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fake_bin = tmp_path / "anvil-rs"
            pid_file = tmp_path / "unhealthy.pid"
            _write_fake_anvil_rs(fake_bin, healthy=False, pid_file=pid_file)

            env = _clean_base_env()
            env.update(
                {
                    "ANVIL_BENCH_DATA_ROOT": str(tmp_path / "data"),
                    "ANVIL_RS_BIN": str(fake_bin),
                    "ANVIL_RS_WEB_PORT": str(_pick_free_port()),
                    "ANVIL_RS_WEB_HEALTH_ATTEMPTS": "2",
                    "ANVIL_EGRESS_SOCKET": str(tmp_path / "none.sock"),
                }
            )
            proc = subprocess.run(
                [str(ENTRYPOINT_SH), "true"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("health check", proc.stderr.lower())

            web_pid = int(pid_file.read_text(encoding="utf-8").strip())
            self.assertFalse(_pid_exists(web_pid), f"unhealthy anvil-rs web PID {web_pid} leaked")

    def test_sigterm_and_sigint_cleanly_stop_child_processes(self) -> None:
        for sig, expected_rc in ((signal.SIGTERM, 143), (signal.SIGINT, 130)):
            with self.subTest(signal=sig.name), tempfile.TemporaryDirectory() as tmp:
                tmp_path = pathlib.Path(tmp)
                fake_bin = tmp_path / "anvil-rs"
                web_pid_file = tmp_path / "web.pid"
                child_pid_file = tmp_path / "child.pid"
                graceful_file = tmp_path / "child.graceful"
                _write_fake_anvil_rs(fake_bin, healthy=True, pid_file=web_pid_file)

                env = _clean_base_env()
                env.update(
                    {
                        "ANVIL_BENCH_DATA_ROOT": str(tmp_path / "data"),
                        "ANVIL_RS_BIN": str(fake_bin),
                        "ANVIL_RS_WEB_PORT": str(_pick_free_port()),
                        "ANVIL_EGRESS_SOCKET": str(tmp_path / "none.sock"),
                    }
                )
                child_cmd = [
                    "python3",
                    "-c",
                    (
                        "import os, signal, sys, time\n"
                        "def _on_term(s, f):\n"
                        "    with open(sys.argv[2], 'w', encoding='utf-8') as fh:\n"
                        "        fh.write('graceful-term')\n"
                        "    sys.exit(0)\n"
                        "signal.signal(signal.SIGTERM, _on_term)\n"
                        "with open(sys.argv[1], 'w', encoding='utf-8') as fh:\n"
                        "    fh.write(str(os.getpid()))\n"
                        "time.sleep(60)\n"
                    ),
                    str(child_pid_file),
                    str(graceful_file),
                ]
                proc = subprocess.Popen(
                    [str(ENTRYPOINT_SH), *child_cmd],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline:
                        if web_pid_file.is_file() and child_pid_file.is_file():
                            break
                        if proc.poll() is not None:
                            out, err = proc.communicate()
                            self.fail(f"entrypoint exited prematurely ({proc.returncode}): {err}")
                        time.sleep(0.05)
                    self.assertTrue(web_pid_file.is_file(), "anvil-rs web did not start")
                    self.assertTrue(child_pid_file.is_file(), "main child did not start")

                    web_pid = int(web_pid_file.read_text(encoding="utf-8").strip())
                    child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())

                    t0 = time.monotonic()
                    proc.send_signal(sig)
                    _, err = proc.communicate(timeout=10)
                    elapsed = time.monotonic() - t0
                    self.assertEqual(proc.returncode, expected_rc, f"stderr: {err}")
                    self.assertTrue(
                        graceful_file.is_file() and graceful_file.read_text(encoding="utf-8") == "graceful-term",
                        f"main child was not gracefully stopped via SIGTERM on {sig.name}",
                    )
                    self.assertLess(
                        elapsed,
                        2.0,
                        f"shutdown on {sig.name} stalled ({elapsed:.2f}s); expected graceful SIGTERM without SIGKILL timeout",
                    )
                    self.assertFalse(_pid_exists(web_pid), f"anvil-rs web PID {web_pid} still alive after {sig.name}")
                    self.assertFalse(_pid_exists(child_pid), f"child PID {child_pid} still alive after {sig.name}")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)

    def test_egress_relay_startup_failure_and_timeout_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            fake_bin = tmp_path / "anvil-rs"
            _write_fake_anvil_rs(fake_bin, healthy=True)

            egress_sock_path = tmp_path / "egress.sock"
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
                srv.bind(str(egress_sock_path))
                srv.listen(1)

                # Case 1: socat exits immediately (e.g., EADDRINUSE / bind permission error)
                bin_fail = tmp_path / "bin-fail"
                bin_fail.mkdir()
                fake_socat_fail = bin_fail / "socat"
                fake_socat_fail.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
                fake_socat_fail.chmod(0o755)

                env_fail = _clean_base_env()
                env_fail["PATH"] = f"{bin_fail}:{env_fail['PATH']}"
                env_fail.update(
                    {
                        "ANVIL_BENCH_DATA_ROOT": str(tmp_path / "data-fail"),
                        "ANVIL_RS_BIN": str(fake_bin),
                        "ANVIL_RS_WEB_PORT": str(_pick_free_port()),
                        "ANVIL_EGRESS_SOCKET": str(egress_sock_path),
                    }
                )
                p_fail = subprocess.run(
                    [str(ENTRYPOINT_SH), "true"],
                    env=env_fail,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(p_fail.returncode, 0, "immediate socat exit must fail closed")
                self.assertIn("egress relay", p_fail.stderr.lower())

                # Case 2: socat hangs without binding 127.0.0.1:18469 (if /proc/net/tcp readable & 18469 free)
                proc_tcp = pathlib.Path("/proc/net/tcp")
                if proc_tcp.is_file() and not re.search(
                    r"^\s*\d+:\s+(?:0100007F|7F000001):4825\s+[0-9A-F]{8}:[0-9A-F]{4}\s+0A(?:\s|$)",
                    proc_tcp.read_text(encoding="utf-8"),
                    re.MULTILINE,
                ):
                    bin_hang = tmp_path / "bin-hang"
                    bin_hang.mkdir()
                    socat_pid_file = tmp_path / "hang-socat.pid"
                    fake_socat_hang = bin_hang / "socat"
                    fake_socat_hang.write_text(
                        f"#!/usr/bin/env bash\necho $$ > '{socat_pid_file}'\nexec sleep 60\n",
                        encoding="utf-8",
                    )
                    fake_socat_hang.chmod(0o755)

                    env_hang = _clean_base_env()
                    env_hang["PATH"] = f"{bin_hang}:{env_hang['PATH']}"
                    env_hang.update(
                        {
                            "ANVIL_BENCH_DATA_ROOT": str(tmp_path / "data-hang"),
                            "ANVIL_RS_BIN": str(fake_bin),
                            "ANVIL_RS_WEB_PORT": str(_pick_free_port()),
                            "ANVIL_EGRESS_SOCKET": str(egress_sock_path),
                        }
                    )
                    p_hang = subprocess.run(
                        [str(ENTRYPOINT_SH), "true"],
                        env=env_hang,
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertNotEqual(p_hang.returncode, 0, "hung socat not binding 127.0.0.1:18469 must fail closed")
                    self.assertIn("egress relay", p_hang.stderr.lower())
                    if socat_pid_file.is_file():
                        hung_pid = int(socat_pid_file.read_text(encoding="utf-8").strip())
                        self.assertFalse(_pid_exists(hung_pid), f"hung socat PID {hung_pid} leaked")

    def test_egress_relay_listening_fails_closed_when_proc_net_tcp_unreadable(self) -> None:
        """F001 r2 regression: unreadable /proc/net/tcp must probe positively and fail closed."""
        text = ENTRYPOINT_SH.read_text(encoding="utf-8")
        match = re.search(
            r"(?ms)^egress_relay_listening\(\)\s*\{.*?^\}",
            text,
        )
        self.assertIsNotNone(match, "egress_relay_listening() not found in entrypoint.sh")
        fn_body = match.group(0)

        bash_bin = shutil.which("bash")
        self.assertIsNotNone(bash_bin)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            missing_proc_tcp = tmp_path / "no-such-proc-tcp"

            def _run_probe(proc_arg: str, path_env: str) -> subprocess.CompletedProcess[str]:
                script = f"set -euo pipefail\n{fn_body}\negress_relay_listening \"$1\"\n"
                return subprocess.run(
                    [bash_bin, "-c", script, "_", proc_arg],
                    env={"PATH": path_env, "LC_ALL": "C"},
                    capture_output=True,
                    text=True,
                    timeout=5,
                )

            # 1. Unreadable /proc/net/tcp with no ss and no python3 -> strict fail closed (rc=1)
            empty_bin = tmp_path / "empty-bin"
            empty_bin.mkdir()
            res_none = _run_probe(str(missing_proc_tcp), str(empty_bin))
            self.assertNotEqual(res_none.returncode, 0, "must fail closed when no probe tool is available")

            # 2. Unreadable /proc/net/tcp with ss confirming LISTEN on 127.0.0.1:18469 -> rc=0
            ss_ok_bin = tmp_path / "ss-ok-bin"
            ss_ok_bin.mkdir()
            (ss_ok_bin / "ss").write_text(
                f"#!{bash_bin}\nprintf 'LISTEN 0 128 127.0.0.1:18469 0.0.0.0:*\\n'\n",
                encoding="utf-8",
            )
            (ss_ok_bin / "ss").chmod(0o755)
            grep_bin = shutil.which("grep")
            self.assertIsNotNone(grep_bin)
            (ss_ok_bin / "grep").symlink_to(grep_bin)

            res_ss_ok = _run_probe(str(missing_proc_tcp), str(ss_ok_bin))
            self.assertEqual(res_ss_ok.returncode, 0, f"ss positive probe failed: {res_ss_ok.stderr}")

            # 3. Unreadable /proc/net/tcp with ss returning no listener -> fail closed (rc=1)
            ss_empty_bin = tmp_path / "ss-empty-bin"
            ss_empty_bin.mkdir()
            (ss_empty_bin / "ss").write_text(f"#!{bash_bin}\nexit 0\n", encoding="utf-8")
            (ss_empty_bin / "ss").chmod(0o755)
            (ss_empty_bin / "grep").symlink_to(grep_bin)

            res_ss_empty = _run_probe(str(missing_proc_tcp), str(ss_empty_bin))
            self.assertNotEqual(res_ss_empty.returncode, 0, "ss empty output must fail closed")

            # 4. Unreadable /proc/net/tcp + ss failing (e.g., seccomp) -> python3 TCP fallback
            ss_fail_bin = tmp_path / "ss-fail-bin"
            ss_fail_bin.mkdir()
            (ss_fail_bin / "ss").write_text(f"#!{bash_bin}\nexit 1\n", encoding="utf-8")
            (ss_fail_bin / "ss").chmod(0o755)
            py3_bin = shutil.which("python3")
            self.assertIsNotNone(py3_bin)
            (ss_fail_bin / "python3").symlink_to(py3_bin)

            proc_tcp = pathlib.Path("/proc/net/tcp")
            port_18469_free = proc_tcp.is_file() and not re.search(
                r"^\s*\d+:\s+(?:0100007F|7F000001):4825\s+[0-9A-F]{8}:[0-9A-F]{4}\s+0A(?:\s|$)",
                proc_tcp.read_text(encoding="utf-8"),
                re.MULTILINE,
            )
            if port_18469_free:
                # 4a. No listener on 127.0.0.1:18469 -> fail closed
                res_py_fail = _run_probe(str(missing_proc_tcp), str(ss_fail_bin))
                self.assertNotEqual(res_py_fail.returncode, 0, "python3 TCP fallback must fail closed when unbound")

                # 4b. Active listener on 127.0.0.1:18469 -> positive confirmation (rc=0)
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    srv.bind(("127.0.0.1", 18469))
                    srv.listen(1)
                    res_py_ok = _run_probe(str(missing_proc_tcp), str(ss_fail_bin))
                    self.assertEqual(res_py_ok.returncode, 0, f"python3 TCP fallback failed: {res_py_ok.stderr}")

    def test_real_anvil_rs_binary_mcp_tools_and_entrypoint_if_installed(self) -> None:
        anvil_bin = shutil.which("anvil-rs")
        if anvil_bin is None:
            self.skipTest("anvil-rs binary not installed on test host")

        # 1. Verify live MCP tools/list matches the 12 tools declared in mcp.json
        mcp_proc = subprocess.Popen(
            [anvil_bin, "mcp", "--harness", "pi"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        reqs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "qualification", "version": "1.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        try:
            out, err = mcp_proc.communicate("\n".join(json.dumps(r) for r in reqs) + "\n", timeout=10)
        finally:
            if mcp_proc.poll() is None:
                mcp_proc.kill()
                mcp_proc.wait(timeout=5)
        listed_tools: list[str] = []
        for line in out.splitlines():
            if not line.strip():
                continue
            msg = json.loads(line)
            if msg.get("id") == 2:
                listed_tools = sorted(t["name"] for t in msg["result"]["tools"])
        self.assertEqual(
            listed_tools,
            sorted(EXPECTED_MCP_TOOLS),
            f"live anvil-rs mcp tools mismatch (stderr={err})",
        )

        # 2. Verify entrypoint.sh boots real `anvil-rs web` on 127.0.0.1 and passes healthcheck
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            data_root = tmp_path / "sandbox-data"
            port = _pick_free_port()
            env = _clean_base_env()
            env.update(
                {
                    "ANVIL_BENCH_DATA_ROOT": str(data_root),
                    "ANVIL_RS_BIN": anvil_bin,
                    "ANVIL_RS_WEB_PORT": str(port),
                    "ANVIL_EGRESS_SOCKET": str(tmp_path / "none.sock"),
                }
            )
            probe_cmd = [
                "python3",
                "-c",
                (
                    "import json, urllib.request, sys; "
                    "r = urllib.request.urlopen(sys.argv[1], timeout=3); "
                    "data = json.loads(r.read().decode()); "
                    "assert r.status == 200 and data.get('status') == 'ok', data"
                ),
                f"http://127.0.0.1:{port}/api/v2/healthz",
            ]
            proc = subprocess.run(
                [str(ENTRYPOINT_SH), *probe_cmd],
                env=env,
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, f"real anvil-rs web entrypoint failed: {proc.stderr}")
            self.assertTrue((data_root / "d" / "anvil-rs").is_dir())
            self.assertEqual(stat.S_IMODE((data_root / "d" / "anvil-rs").stat().st_mode), 0o700)


if __name__ == "__main__":
    unittest.main()
