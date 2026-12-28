"""Static and runtime qualification tests for PiRoamRuntime guest images (T304 / T711)."""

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
PLUGIN_DIR = REPO_ROOT / "adapters" / "pi-roam" / "plugin"
SWARM_PLUGIN_DIR = REPO_ROOT / "adapters" / "pi-roam" / "swarm"
BENCH_SHELL_PLUGIN_DIR = REPO_ROOT / "plugins" / "anvil-bench-shell"

DOCKERFILE_TOOLCHAIN = GUEST_DIR / "Dockerfile.toolchain"
DOCKERFILE_RUNTIME = GUEST_DIR / "Dockerfile"
ENTRYPOINT_SH = GUEST_DIR / "entrypoint.sh"
POLICY_YAML = GUEST_DIR / "policy.yaml"
PI_JSON = GUEST_DIR / "pi.json"
MODELS_JSON = GUEST_DIR / "models.json"
MCP_JSON = GUEST_DIR / "mcp.json"

ALL_GUEST_FILES = (
    DOCKERFILE_TOOLCHAIN,
    DOCKERFILE_RUNTIME,
    ENTRYPOINT_SH,
    POLICY_YAML,
    PI_JSON,
    MODELS_JSON,
    MCP_JSON,
)

ANVIL_CONNECT_PLUGIN_FILES = (
    "package.json",
    "plugin.json",
    "plugin.ts",
    "server.ts",
)

ANVIL_SWARM_PLUGIN_FILES = (
    "package.json",
    "plugin.json",
    "plugin.ts",
    "contract.ts",
    "chat-lexer.mjs",
    "mentions.ts",
    "policy.ts",
    "replay.ts",
    "roles.ts",
    "server.ts",
    "sqlite-store.ts",
    "http-server.ts",
    "wake.ts",
    "worker.ts",
    "worktree.ts",
)

ANVIL_BENCH_SHELL_PLUGIN_FILES = (
    "plugin.json",
    "theme.css",
    "dist/web.js",
)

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
REPEATED_HEX_64_RE = re.compile(r"(?<![0-9a-f])([0-9a-f])\1{63}(?![0-9a-f])")
VALID_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

VALID_DOCKERFILE_INSTRUCTIONS = frozenset(
    {
        "ADD",
        "ARG",
        "CMD",
        "COPY",
        "ENTRYPOINT",
        "ENV",
        "EXPOSE",
        "FROM",
        "HEALTHCHECK",
        "LABEL",
        "MAINTAINER",
        "ONBUILD",
        "RUN",
        "SHELL",
        "STOPSIGNAL",
        "USER",
        "VOLUME",
        "WORKDIR",
    }
)


def _extract_args(text: str) -> dict[str, str]:
    args: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"^\s*ARG\s+([A-Z0-9_]+)=(.*)\s*$", line)
        if m:
            raw = m.group(2).strip()
            if (raw.startswith('"') and raw.endswith('"')) or (
                raw.startswith("'") and raw.endswith("'")
            ):
                raw = raw[1:-1]
            args[m.group(1)] = raw
    return args


def _strip_comments(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


def _validate_dockerfile_syntax(path: pathlib.Path) -> list[str]:
    """Check that every top-level Dockerfile statement starts with a valid instruction
    and that no shell lines leak outside a RUN/heredoc block."""
    errors: list[str] = []
    in_continuation = False
    heredoc_delim: str | None = None

    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()

        if heredoc_delim is not None:
            if stripped == heredoc_delim:
                heredoc_delim = None
                in_continuation = False
            continue

        if not stripped or stripped.startswith("#"):
            continue

        if not in_continuation:
            token = stripped.split(None, 1)[0].upper()
            if token not in VALID_DOCKERFILE_INSTRUCTIONS:
                errors.append(
                    f"{path.name}:{lineno}: unexpected top-level token {token!r} (outside RUN/instruction)"
                )

        # Detect BuildKit or shell heredoc opener (e.g. <<'EOF' or <<-EOF)
        heredoc_match = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", stripped)
        if heredoc_match:
            heredoc_delim = heredoc_match.group(1)
            in_continuation = False
            continue

        in_continuation = stripped.endswith("\\")

    if heredoc_delim is not None:
        errors.append(f"{path.name}: unterminated heredoc {heredoc_delim!r}")
    if in_continuation:
        errors.append(f"{path.name}: dangling trailing line continuation")
    return errors


def _extract_copy_sources(text: str) -> list[str]:
    """Extract source paths from COPY instructions (handling line continuations and flags)."""
    logical_lines: list[str] = []
    buf = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            logical_lines.append(buf)
            buf = ""
    if buf:
        logical_lines.append(buf)

    sources: list[str] = []
    for line in logical_lines:
        parts = line.split()
        if not parts or parts[0].upper() != "COPY":
            continue
        args = [p for p in parts[1:] if not p.startswith("--")]
        if len(args) >= 2:
            sources.extend(args[:-1])
    return sources


def _validate_runtime_dockerfile_contract(text: str) -> list[str]:
    """Fail-closed static contract validator for Layer 2 guest Dockerfile."""
    errors: list[str] = []
    non_comment = _strip_comments(text)
    args = _extract_args(text)

    if REPEATED_HEX_64_RE.search(text):
        errors.append("Dockerfile must not contain synthetic repeated-hex placeholder digests")

    if not re.search(r"(?m)^ENV\s+PI_ROAM_MODEL_CATALOG=disabled\s*$", non_comment):
        errors.append("Dockerfile must set ENV PI_ROAM_MODEL_CATALOG=disabled")
    if re.search(r'PI_ROAM_MODEL_CATALOG=(""|\'\'|\s*$)', non_comment):
        errors.append("PI_ROAM_MODEL_CATALOG must never be empty")

    required_sha_args = (
        "LIBATOMIC_SHA256",
        "NODE_SHA256",
        "PI_ROAM_SHA256",
        "UV_SHA256",
        "GH_SHA256",
        "ANVIL_RS_SHA256",
    )
    for key in required_sha_args:
        if key not in args:
            errors.append(f"missing required ARG {key}")
            continue
        val = args[key]
        if val != "":
            if not VALID_SHA256_RE.match(val) or REPEATED_HEX_64_RE.match(val):
                errors.append(f"invalid or placeholder default digest for {key}: {val!r}")
            else:
                errors.append(f"{key} must default to empty string (supplied via --build-arg)")
        if f': "${{{key}:?' not in non_comment:
            errors.append(f"{key} must fail closed when unset")
        if f"validate_sha256 {key}" not in non_comment:
            errors.append(f"{key} must be validated by validate_sha256")
        if f'echo "${{{key}}}' not in non_comment:
            errors.append(f"{key} must be verified with sha256sum --strict -c -")

    if re.search(r">\s*/opt/pi-roam/entrypoint\.sh\b", non_comment):
        errors.append("Dockerfile must copy real entrypoint.sh, never overwrite it with inline stub")
    if not re.search(
        r"COPY\s+--chown=root:root\s+--chmod=0555\s+adapters/pi-roam/guest/entrypoint\.sh\s+/opt/pi-roam/entrypoint\.sh",
        non_comment,
    ):
        errors.append("Dockerfile must COPY canonical adapters/pi-roam/guest/entrypoint.sh to /opt/pi-roam/entrypoint.sh")

    if "ANVIL_EGRESS_SOCKET=/.openshell/egress.sock" not in non_comment:
        errors.append("Dockerfile must set ANVIL_EGRESS_SOCKET=/.openshell/egress.sock")

    return errors


def _require_tool_or_skip(
    test_case: unittest.TestCase,
    name: str,
    *,
    min_node_major: int = 24,
) -> str:
    require_live = os.environ.get("ANVIL_REQUIRE_LIVE_UDS") == "1"
    path = shutil.which(name)
    if path is None:
        msg = f"{name} not installed on test host"
        if require_live:
            test_case.fail(f"ANVIL_REQUIRE_LIVE_UDS=1 but {msg}")
        test_case.skipTest(msg)
    if name == "node":
        ver = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=5)
        m = re.match(r"^v(\d+)\.", ver.stdout.strip())
        major = int(m.group(1)) if m else 0
        if ver.returncode != 0 or major < min_node_major:
            msg = f"node >= {min_node_major} required (found {ver.stdout.strip()!r})"
            if require_live:
                test_case.fail(f"ANVIL_REQUIRE_LIVE_UDS=1 but {msg}")
            test_case.skipTest(msg)
    return path


def _pick_free_port() -> int:
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if 1024 <= port <= 65535 and port != 18469:
            return port


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _write_fake_anvil_rs(path: pathlib.Path, *, pid_file: pathlib.Path | None = None) -> None:
    pid_file_literal = repr(str(pid_file)) if pid_file is not None else "None"
    script = textwrap.dedent(
        f"""\
        #!/usr/bin/env python3
        import http.server
        import os
        import signal
        import sys

        pid_file = {pid_file_literal}
        if len(sys.argv) < 2 or sys.argv[1] != "web":
            sys.exit(2)
        if len(sys.argv) >= 3 and sys.argv[2] == "healthcheck":
            sys.exit(0)
        if pid_file:
            with open(pid_file, "w", encoding="utf-8") as fh:
                fh.write(str(os.getpid()))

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

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/v2/healthz":
                    body = b'{{"status":"ok"}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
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


class TestGuestImagesContract(unittest.TestCase):
    """Validates R005/T304 and R008/T711 invariants for PiRoamRuntime guest artifacts."""

    def test_all_guest_files_exist(self) -> None:
        for path in ALL_GUEST_FILES:
            self.assertTrue(path.is_file(), f"missing guest artifact: {path}")
        for filename in ANVIL_CONNECT_PLUGIN_FILES:
            self.assertTrue(
                (PLUGIN_DIR / filename).is_file(),
                f"missing anvil.connect plugin runtime file: {PLUGIN_DIR / filename}",
            )
        for filename in ANVIL_SWARM_PLUGIN_FILES:
            self.assertTrue(
                (SWARM_PLUGIN_DIR / filename).is_file(),
                f"missing anvil.swarm plugin runtime file: {SWARM_PLUGIN_DIR / filename}",
            )
        for filename in ANVIL_BENCH_SHELL_PLUGIN_FILES:
            self.assertTrue(
                (BENCH_SHELL_PLUGIN_DIR / filename).is_file(),
                f"missing anvil.bench-shell plugin runtime file: {BENCH_SHELL_PLUGIN_DIR / filename}",
            )

    def test_dockerfiles_have_valid_instruction_syntax(self) -> None:
        for dockerfile in (DOCKERFILE_TOOLCHAIN, DOCKERFILE_RUNTIME):
            errors = _validate_dockerfile_syntax(dockerfile)
            self.assertEqual(errors, [], f"Dockerfile syntax errors: {errors}")

    def test_dockerfile_copy_sources_exist_from_repo_root(self) -> None:
        text = DOCKERFILE_RUNTIME.read_text(encoding="utf-8")
        sources = _extract_copy_sources(text)
        self.assertGreater(len(sources), 0, "Dockerfile must contain COPY instructions")
        for src in sources:
            resolved = REPO_ROOT / src
            self.assertTrue(
                resolved.exists(),
                f"Dockerfile COPY source {src!r} does not exist relative to repo root {REPO_ROOT}",
            )

    def test_no_synthetic_repeated_hex_placeholder_digests(self) -> None:
        for dockerfile in (DOCKERFILE_TOOLCHAIN, DOCKERFILE_RUNTIME):
            text = dockerfile.read_text(encoding="utf-8")
            self.assertIsNone(
                REPEATED_HEX_64_RE.search(text),
                f"{dockerfile.name} must not contain synthetic repeated-hex placeholder digests",
            )

    def test_sha256_validator_rejects_multiline_and_placeholder_inputs(self) -> None:
        """Execute the exact POSIX sh SHA-256 guard logic against valid and adversarial inputs."""
        guard_script = (
            'set -eu; '
            'val="$1"; '
            '[ "${#val}" -eq 64 ]; '
            'case "${val}" in *[!0-9a-f]*) exit 1 ;; esac; '
            'if printf \'%s\\n\' "${val}" | grep -Eq \'^(.)\\1{63}$\'; then exit 1; fi'
        )
        valid_hex = "a1b2c3d4" * 8
        cases = (
            (valid_hex, 0, "valid lowercase 64-hex digest must pass"),
            (f"{valid_hex}\n{valid_hex}  /tmp/evil", 1, "multiline bypass payload must be rejected"),
            (f"{valid_hex}\n", 1, "trailing newline payload must be rejected"),
            ("0" * 64, 1, "repeated-digit placeholder must be rejected"),
            ("A1B2C3D4" * 8, 1, "uppercase hex must be rejected"),
            ("a1b2c3d4", 1, "short digest must be rejected"),
            ("", 1, "empty digest must be rejected"),
        )
        for payload, expected_rc, msg in cases:
            proc = subprocess.run(
                ["/bin/sh", "-c", guard_script, "_", payload],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, expected_rc, msg)

    def test_layer1_toolchain_digest_and_versions(self) -> None:
        text = DOCKERFILE_TOOLCHAIN.read_text(encoding="utf-8")
        non_comment = _strip_comments(text)

        # Base image digest must be a required ARG before FROM (no synthetic default)
        arg_pos = non_comment.find('ARG UBUNTU_BASE_DIGEST=""')
        from_pos = non_comment.find("FROM ubuntu:26.04@${UBUNTU_BASE_DIGEST}")
        self.assertNotEqual(arg_pos, -1, 'Layer 1 must declare ARG UBUNTU_BASE_DIGEST=""')
        self.assertNotEqual(from_pos, -1, "Layer 1 must use FROM ubuntu:26.04@${UBUNTU_BASE_DIGEST}")
        self.assertLess(arg_pos, from_pos, "ARG UBUNTU_BASE_DIGEST must precede FROM")
        self.assertIn("--build-arg UBUNTU_BASE_DIGEST=", text)

        args = _extract_args(text)
        self.assertEqual(args.get("UBUNTU_BASE_DIGEST"), "")

        expected_versions = {
            "RUST_VERSION": "1.101.0",
            "ZIG_VERSION": "0.17.1",
            "PIXI_VERSION": "v0.87.0",
            "CHROME_VERSION": "159.0.8154.112",
        }
        for key, expected in expected_versions.items():
            self.assertEqual(args.get(key), expected, f"{key} must be {expected}")

        required_checksums = (
            "RUST_SHA256",
            "ZIG_SHA256",
            "PIXI_SHA256",
            "CHROME_SHA256",
        )
        for key in required_checksums:
            self.assertIn(key, args, f"Layer 1 missing required ARG {key}")
            self.assertEqual(
                args[key],
                "",
                f"{key} must default to empty string (supplied via --build-arg)",
            )
            self.assertIn(f': "${{{key}:?', non_comment, f"{key} must fail closed when unset")
            self.assertIn(f'echo "${{{key}}}', non_comment, f"{key} must be verified with sha256sum --strict -c -")

        # Exact-length, single-line hex, and non-placeholder guards
        self.assertEqual(non_comment.count('[ "${#val}" -eq 64 ]'), 4)
        self.assertEqual(non_comment.count('case "${val}" in *[!0-9a-f]*)'), 4)
        self.assertIn(r"^(.)\1{63}$", non_comment)

        # Every curl download must have a corresponding sha256sum --strict -c - check
        curl_count = len(re.findall(r"\bcurl\s+-fsSL\b", non_comment))
        sha_check_count = len(re.findall(r"\bsha256sum\s+--strict\s+-c\s+-", non_comment))
        self.assertEqual(curl_count, 4, "expected 4 toolchain archive downloads")
        self.assertEqual(
            sha_check_count,
            curl_count,
            "every downloaded archive must be verified via sha256sum --strict -c -",
        )

        # Chrome ldd check must NOT use negated `! ldd` (errexit exemption) and must fail closed
        self.assertNotRegex(
            non_comment,
            r"!\s+ldd\b",
            "Chrome ldd check must not negate ldd under set -e",
        )
        self.assertIn('ldd_out="$(ldd /opt/chrome/chrome-linux64/chrome)"', non_comment)
        self.assertIn("exit 1;", non_comment)

        # Headless Chrome wrapper flags + v2 Firecracker hardening note
        for flag in (
            "--no-sandbox",
            "--no-zygote",
            "--disable-dev-shm-usage",
            "--disable-gpu",
        ):
            self.assertIn(flag, text, f"Chrome wrapper missing {flag}")
        self.assertIn("Firecracker", text, "Chrome wrapper must document v2 Firecracker hardening")

        # C/C++/Python/CLI tools and socat (for Layer 2 egress + state.sock relays)
        for pkg in ("build-essential", "cmake", "python3", "git", "jq", "ripgrep", "socat"):
            self.assertIn(pkg, non_comment, f"Layer 1 missing base tool {pkg}")

    def test_layer2_runtime_offline_and_env_contract(self) -> None:
        text = DOCKERFILE_RUNTIME.read_text(encoding="utf-8")
        non_comment = _strip_comments(text)

        self.assertEqual(_validate_runtime_dockerfile_contract(text), [])

        # Base image digest must be a required ARG before FROM (no synthetic default)
        arg_pos = non_comment.find('ARG TOOLCHAIN_IMAGE_DIGEST=""')
        from_pos = non_comment.find("FROM ${TOOLCHAIN_IMAGE_REPO}@${TOOLCHAIN_IMAGE_DIGEST}")
        self.assertNotEqual(arg_pos, -1, 'Layer 2 must declare ARG TOOLCHAIN_IMAGE_DIGEST=""')
        self.assertNotEqual(from_pos, -1, "Layer 2 must use FROM ${TOOLCHAIN_IMAGE_REPO}@${TOOLCHAIN_IMAGE_DIGEST}")
        self.assertLess(arg_pos, from_pos)
        self.assertIn("--build-arg TOOLCHAIN_IMAGE_DIGEST=", text)
        self.assertIn("--build-arg ANVIL_RS_SHA256=", text)
        self.assertIn("-t anvil-bench-runtime:v1 .", text)

        # Documented --network=none build layer and zero online fetch commands
        self.assertIn("--network=none", text, "Layer 2 must document --network=none build")
        for forbidden_cmd in ("curl ", "wget ", "apt-get "):
            self.assertNotIn(
                forbidden_cmd,
                non_comment,
                f"Layer 2 offline build must not invoke {forbidden_cmd.strip()}",
            )

        args = _extract_args(text)
        expected_versions = {
            "NODE_VERSION": "v26.15.1",
            "PI_ROAM_VERSION": "1.11.0",
            "UV_VERSION": "0.12.10",
            "GH_VERSION": "2.100.0",
            "ANVIL_RS_VERSION": "0.1.0",
        }
        for key, expected in expected_versions.items():
            self.assertEqual(args.get(key), expected, f"{key} must be {expected}")

        # Exact-length, single-line hex, non-placeholder, and no unreachable empty check
        self.assertIn('[ "${#val}" -eq 64 ]', non_comment)
        self.assertIn('case "${val}" in *[!0-9a-f]*)', non_comment)
        self.assertIn(r"^(.)\1{63}$", non_comment)
        self.assertNotIn('[ -z "${val}" ]', non_comment)
        self.assertIn("command -v socat >/dev/null 2>&1", non_comment)

        self.assertEqual(
            len(re.findall(r"\bsha256sum\s+--strict\s+-c\s+-", non_comment)),
            6,
            "all 6 Layer 2 staged artifacts (libatomic, node, pi-roam, uv, gh, anvil-rs) must be verified with sha256sum --strict -c -",
        )
        self.assertIn(
            'test "$(/opt/node/bin/node --version)" = "${NODE_VERSION}"',
            non_comment,
            "Layer 2 build must verify node --version succeeds and matches NODE_VERSION",
        )
        self.assertIn("install -m 0755 \"${anvil_bin}\" /opt/anvil-rs/bin/anvil-rs", non_comment)
        self.assertIn("test -x /opt/anvil-rs/bin/anvil-rs", non_comment)
        self.assertIn("/opt/anvil-rs/bin", non_comment)

        # Real canonical entrypoint.sh must be copied (never overwritten by inline stub)
        self.assertIn(
            "COPY --chown=root:root --chmod=0555 adapters/pi-roam/guest/entrypoint.sh /opt/pi-roam/entrypoint.sh",
            non_comment,
        )
        self.assertNotIn("> /opt/pi-roam/entrypoint.sh", non_comment)
        self.assertIn('ENTRYPOINT ["/opt/pi-roam/entrypoint.sh"]', non_comment)

        # anvil.connect, anvil.swarm, and compiled anvil.bench-shell plugins copied into
        # /etc/pi/plugins/ with root-owned immutable perms (zero .tsx / .test.ts source files)
        for plugin_file in ANVIL_CONNECT_PLUGIN_FILES:
            self.assertIn(f"adapters/pi-roam/plugin/{plugin_file}", non_comment)
        for swarm_file in ANVIL_SWARM_PLUGIN_FILES:
            self.assertIn(f"adapters/pi-roam/swarm/{swarm_file}", non_comment)
            self.assertIn(f"/etc/pi/plugins/anvil.swarm/{swarm_file}", non_comment)
        for shell_file in ANVIL_BENCH_SHELL_PLUGIN_FILES:
            self.assertIn(f"plugins/anvil-bench-shell/{shell_file}", non_comment)
            self.assertIn(f"/etc/pi/plugins/anvil.bench-shell/{shell_file}", non_comment)
        self.assertNotIn("plugins/anvil-bench-shell/web.tsx", non_comment)
        self.assertNotIn("plugins/anvil-bench-shell/web.test.ts", non_comment)
        self.assertIn("/etc/pi/plugins/anvil.connect/", non_comment)
        self.assertIn("/etc/pi/plugins/anvil.swarm/", non_comment)
        self.assertIn("/etc/pi/plugins/anvil.bench-shell/", non_comment)
        self.assertIn("/etc/pi/plugins/anvil.bench-shell/dist/web.js", non_comment)
        self.assertIn("chown -R root:root /etc/pi", non_comment)
        self.assertIn(
            "chmod 0555 /etc/pi /etc/pi/plugins /etc/pi/plugins/anvil.connect /etc/pi/plugins/anvil.swarm /etc/pi/plugins/anvil.bench-shell /etc/pi/plugins/anvil.bench-shell/dist",
            non_comment,
        )
        self.assertIn("chmod 0444 /etc/pi/pi.json /etc/pi/models.json /etc/pi/mcp.json", non_comment)
        self.assertIn("/etc/pi/plugins/anvil.bench-shell/plugin.json", non_comment)
        self.assertIn("/etc/pi/plugins/anvil.bench-shell/theme.css", non_comment)
        self.assertIn("/etc/pi/plugins/anvil.bench-shell/dist/web.js", non_comment)

        # UID 1000 passwd pw_dir must be /sandbox/data/h in both existing-user and new-user branches
        self.assertIn("usermod -g 1000 -d /sandbox/data/h", non_comment)
        self.assertIn("useradd -M -d /sandbox/data/h -u 1000 -g 1000", non_comment)
        self.assertIn('test "$(getent passwd 1000 | cut -d: -f4)" = "1000"', non_comment)
        self.assertIn('test "$(getent passwd 1000 | cut -d: -f6)" = "/sandbox/data/h"', non_comment)
        self.assertRegex(non_comment, r"(?m)^USER\s+1000:1000\s*$")
        self.assertRegex(non_comment, r"(?m)^WORKDIR\s+/sandbox/data/workspace\s*$")

        # Short XDG paths and persistent /sandbox/data env vars
        required_envs = (
            "HOME=/sandbox/data/h",
            "XDG_CONFIG_HOME=/sandbox/data/cfg",
            "XDG_DATA_HOME=/sandbox/data/d",
            "XDG_STATE_HOME=/sandbox/data/s",
            "XDG_CACHE_HOME=/sandbox/data/c",
            "XDG_RUNTIME_DIR=/sandbox/data/r",
            "CARGO_HOME=/sandbox/data/h/.cargo",
            "RUSTUP_HOME=/sandbox/data/h/.rustup",
            "UV_CACHE_DIR=/sandbox/data/c/uv",
            "NPM_CONFIG_CACHE=/sandbox/data/c/npm",
            "NPM_CONFIG_PREFIX=/sandbox/data/npm-global",
            "PIXI_HOME=/sandbox/data/h/.pixi",
            "ZIG_GLOBAL_CACHE_DIR=/sandbox/data/c/zig",
            "GOPATH=/sandbox/data/d/go",
            "ANVIL_RS_HOME=/sandbox/data/d/anvil-rs",
            "ANVIL_STATE_SOCKET=/.openshell/run/state.sock",
            "ANVIL_SWARM_SOCKET=/.openshell/run/swarm.sock",
            "ANVIL_SWARM_DB=/sandbox/data/d/anvil-swarm/swarm.db",
            "ANVIL_MEMORY_BASE_URL=http://127.0.0.1:8888/v1/memory/mcp",
        )
        for env_pair in required_envs:
            self.assertIn(env_pair, non_comment, f"missing persistent env {env_pair}")

        # Egress relay env pinned to 127.0.0.1:18469 -> /.openshell/egress.sock matching policy.yaml
        self.assertNotIn("ANVIL_EGRESS_PORT", non_comment)
        for proxy_setting in (
            "ANVIL_EGRESS_SOCKET=/.openshell/egress.sock",
            "ANVIL_EGRESS_LISTEN=127.0.0.1:18469",
            "ANVIL_ALLOW_DIRECT_REGISTRIES=false",
            "HTTP_PROXY=http://127.0.0.1:18469",
            "HTTPS_PROXY=http://127.0.0.1:18469",
            "ALL_PROXY=http://127.0.0.1:18469",
            "NODE_USE_ENV_PROXY=1",
            "NO_PROXY=127.0.0.1,::1",
        ):
            self.assertIn(proxy_setting, non_comment, f"missing egress env {proxy_setting}")

    def test_runtime_dockerfile_validator_fails_closed_on_mutations(self) -> None:
        """Fail closed when PI_ROAM_MODEL_CATALOG is unset/empty or digests are placeholder/invalid."""
        base = DOCKERFILE_RUNTIME.read_text(encoding="utf-8")
        self.assertEqual(_validate_runtime_dockerfile_contract(base), [])

        # 1. Unset PI_ROAM_MODEL_CATALOG
        mutated_unset = base.replace("ENV PI_ROAM_MODEL_CATALOG=disabled\n", "")
        self.assertTrue(
            _validate_runtime_dockerfile_contract(mutated_unset),
            "unset PI_ROAM_MODEL_CATALOG must fail closed",
        )

        # 2. Empty PI_ROAM_MODEL_CATALOG=""
        mutated_empty = base.replace(
            "ENV PI_ROAM_MODEL_CATALOG=disabled",
            'ENV PI_ROAM_MODEL_CATALOG=""',
        )
        self.assertTrue(
            _validate_runtime_dockerfile_contract(mutated_empty),
            "empty PI_ROAM_MODEL_CATALOG must fail closed",
        )

        # 3. Repeated-digit placeholder digest
        mutated_placeholder = base.replace(
            'ARG ANVIL_RS_SHA256=""',
            f'ARG ANVIL_RS_SHA256="{"0" * 64}"',
        )
        self.assertTrue(
            _validate_runtime_dockerfile_contract(mutated_placeholder),
            "placeholder repeated-hex digest must fail closed",
        )

        # 4. Invalid short/uppercase digest
        mutated_invalid = base.replace(
            'ARG NODE_SHA256=""',
            'ARG NODE_SHA256="DEADBEEF"',
        )
        self.assertTrue(
            _validate_runtime_dockerfile_contract(mutated_invalid),
            "malformed uppercase/short digest must fail closed",
        )

        # 5. Missing ANVIL_RS_SHA256 ARG
        mutated_missing_anvil = base.replace('ARG ANVIL_RS_SHA256=""\n', "")
        self.assertTrue(
            _validate_runtime_dockerfile_contract(mutated_missing_anvil),
            "missing ANVIL_RS_SHA256 must fail closed",
        )

        # 6. Reintroduced inline entrypoint stub overwrite
        mutated_stub = base + "\nRUN printf '#!/bin/sh\\n' > /opt/pi-roam/entrypoint.sh\n"
        self.assertTrue(
            _validate_runtime_dockerfile_contract(mutated_stub),
            "inline stub overwriting /opt/pi-roam/entrypoint.sh must fail closed",
        )

    def test_policy_yaml_enforcement_and_ssrf_denies(self) -> None:
        text = POLICY_YAML.read_text(encoding="utf-8")
        non_comment = _strip_comments(text)

        self.assertIn("allow_direct_registries: false", non_comment)
        self.assertIn("default_action: deny", non_comment)
        # Never point L7 inference/memory at bench-proxy port 18470
        self.assertNotIn("port: 18470", non_comment)

        # Separate L7 endpoints aligned with internal/provisioner/provisioner.go
        router_match = re.search(
            r"anvil-router:\n(.*?)(?=anvil-pi-roam-memory:)", non_comment, re.DOTALL
        )
        memory_match = re.search(
            r"anvil-pi-roam-memory:\n(.*?)(?=guest_egress_proxy:)", non_comment, re.DOTALL
        )
        egress_match = re.search(
            r"guest_egress_proxy:\n(.*)\Z", non_comment, re.DOTALL
        )
        self.assertIsNotNone(router_match, "policy.yaml must define anvil-router endpoint")
        self.assertIsNotNone(memory_match, "policy.yaml must define anvil-pi-roam-memory endpoint")
        self.assertIsNotNone(egress_match, "policy.yaml must define guest_egress_proxy endpoint")

        router_block = router_match.group(1)
        memory_block = memory_match.group(1)
        egress_block = egress_match.group(1)

        # anvil-router invariants (127.0.0.1:8000, rest, enforce, node binary, ANVIL_ROUTER_KEY only)
        self.assertIn('host: "127.0.0.1"', router_block)
        self.assertIn("port: 8000", router_block)
        self.assertIn("protocol: rest", router_block)
        self.assertIn("enforcement: enforce", router_block)
        self.assertIn('"/opt/node/bin/node"', router_block)
        self.assertIn("- name: inference", router_block)
        for path in ("/v1/models", "/v1/chat/completions", "/v1/responses"):
            self.assertIn(f'"{path}"', router_block)
        self.assertIn('Authorization: "Bearer ${ANVIL_ROUTER_KEY}"', router_block)
        self.assertNotIn("${ANVIL_MEMORY_KEY}", router_block)

        # anvil-pi-roam-memory invariants (127.0.0.1:8888, rest, enforce, node binary, ANVIL_MEMORY_KEY only)
        self.assertIn('host: "127.0.0.1"', memory_block)
        self.assertIn("port: 8888", memory_block)
        self.assertIn("protocol: rest", memory_block)
        self.assertIn("enforcement: enforce", memory_block)
        self.assertIn('"/opt/node/bin/node"', memory_block)
        self.assertIn("- name: memory_user", memory_block)
        for path in ("/v1/memory", "/v1/memory/mcp"):
            self.assertIn(f'"{path}"', memory_block)
        self.assertIn('Authorization: "Bearer ${ANVIL_MEMORY_KEY}"', memory_block)
        self.assertNotIn("${ANVIL_ROUTER_KEY}", memory_block)

        # guest_egress_proxy invariants (127.0.0.1:18469, tls: skip, /.openshell/egress.sock)
        self.assertIn('host: "127.0.0.1"', egress_block)
        self.assertIn("port: 18469", egress_block)
        self.assertIn("tls: skip", egress_block)
        self.assertIn('uds_target: "/.openshell/egress.sock"', egress_block)

        # Strict deny on RFC1918, metadata/link-local, CGNAT, ULA, IPv4-mapped IPv6
        for cidr in (
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "169.254.169.254/32",
            "fe80::/10",
            "100.64.0.0/10",
            "fc00::/7",
            "::ffff:0:0/96",
        ):
            self.assertIn(cidr, non_comment, f"policy.yaml must deny {cidr}")

    def test_pi_models_and_mcp_json_contract(self) -> None:
        pi_cfg = json.loads(PI_JSON.read_text(encoding="utf-8"))
        self.assertFalse(pi_cfg.get("ownFolder"))
        self.assertEqual(pi_cfg.get("modelCatalog"), "disabled")
        self.assertEqual(pi_cfg["plugins"]["allowDir"], "/etc/pi/plugins")
        self.assertEqual(
            pi_cfg["plugins"]["required"],
            ["anvil.connect", "anvil.swarm", "anvil.bench-shell"],
        )
        shell_manifest = json.loads((BENCH_SHELL_PLUGIN_DIR / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(shell_manifest.get("id"), "anvil.bench-shell")
        self.assertEqual(shell_manifest.get("web"), "./dist/web.js")
        self.assertIn("./theme.css", shell_manifest.get("styles", []))
        self.assertEqual(pi_cfg["providers"]["pi.providers.model-provider"], "none")
        self.assertEqual(pi_cfg["workspace"]["root"], "/sandbox/data/workspace")
        for disabled_plugin in ("pi.radius", "pi.ssh", "pi.html-widgets"):
            self.assertIn(disabled_plugin, pi_cfg["plugins"]["disabled"])

        models_cfg = json.loads(MODELS_JSON.read_text(encoding="utf-8"))
        self.assertRegex(models_cfg["defaultModel"], PLACEHOLDER_RE)
        router = models_cfg["providers"]["anvil-router"]
        self.assertEqual(router["type"], "openai-compatible")
        self.assertEqual(router["baseUrl"], "http://127.0.0.1:8000/v1")
        self.assertEqual(router["apiKey"], "${ANVIL_ROUTER_KEY}")

        mcp_cfg = json.loads(MCP_JSON.read_text(encoding="utf-8"))
        memory = mcp_cfg["mcpServers"]["memory_user"]
        self.assertEqual(memory["transport"], "streamable-http")
        self.assertRegex(memory["url"], PLACEHOLDER_RE)
        self.assertEqual(memory["headers"]["Authorization"], "Bearer ${ANVIL_MEMORY_KEY}")

        anvil_rs = mcp_cfg["mcpServers"]["anvil-rs"]
        self.assertEqual(anvil_rs["transport"], "stdio")
        self.assertEqual(anvil_rs["command"], "/opt/anvil-rs/bin/anvil-rs")
        self.assertEqual(anvil_rs["cwd"], "/sandbox/data/workspace")
        self.assertEqual(anvil_rs["env"]["ANVIL_RS_HOME"], "/sandbox/data/d/anvil-rs")
        self.assertEqual(sorted(anvil_rs["tools"]), sorted(EXPECTED_MCP_TOOLS))

    def test_entrypoint_static_uds_and_supervision_contract(self) -> None:
        text = ENTRYPOINT_SH.read_text(encoding="utf-8")
        non_comment = _strip_comments(text)

        self.assertTrue(os.access(ENTRYPOINT_SH, os.X_OK), "entrypoint.sh must be executable")
        proc = subprocess.run(["bash", "-n", str(ENTRYPOINT_SH)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"bash -n failed: {proc.stderr}")

        self.assertIn('ANVIL_EGRESS_SOCKET="${ANVIL_EGRESS_SOCKET:-/.openshell/egress.sock}"', non_comment)
        self.assertIn('ANVIL_STATE_SOCKET="${ANVIL_STATE_SOCKET:-/.openshell/run/state.sock}"', non_comment)
        self.assertIn('ANVIL_SWARM_SOCKET="${ANVIL_SWARM_SOCKET:-/.openshell/run/swarm.sock}"', non_comment)
        self.assertIn('ANVIL_SWARM_DB="${ANVIL_SWARM_DB:-${SANDBOX_DATA_ROOT}/d/anvil-swarm/swarm.db}"', non_comment)
        self.assertIn('ANVIL_SWARM_DB_PATH="${ANVIL_SWARM_DB}"', non_comment)
        self.assertIn('ANVIL_SWARM_PLUGIN_ENTRY="${ANVIL_SWARM_PLUGIN_ENTRY:-/etc/pi/plugins/anvil.swarm/plugin.ts}"', non_comment)
        self.assertIn("--healthcheck", non_comment)
        self.assertIn("umask 0007", non_comment)
        self.assertIn('UNIX-LISTEN:${ANVIL_STATE_SOCKET},mode=0660,reuseaddr,fork', non_comment)
        self.assertIn('TCP:127.0.0.1:${ANVIL_RS_WEB_PORT}', non_comment)
        self.assertIn("wait -n", non_comment)
        self.assertIn("trap 'on_signal TERM' SIGTERM", non_comment)
        self.assertIn("trap 'on_signal INT' SIGINT", non_comment)

    def test_entrypoint_bridges_state_sock_0660_and_rejects_symlinks_and_non_sockets(self) -> None:
        _require_tool_or_skip(self, "socat")
        _require_tool_or_skip(self, "node", min_node_major=24)

        short_tmp = pathlib.Path(tempfile.mkdtemp(prefix="ab-t711-", dir="/tmp"))
        try:
            data_root = short_tmp / "data"
            run_dir = short_tmp / "run"
            run_dir.mkdir(mode=0o770)
            fake_bin = short_tmp / "anvil-rs"
            web_pid_file = short_tmp / "web.pid"
            _write_fake_anvil_rs(fake_bin, pid_file=web_pid_file)

            state_sock = run_dir / "state.sock"
            swarm_sock = run_dir / "swarm.sock"
            swarm_db = data_root / "d" / "anvil-swarm" / "swarm.db"
            # Pre-create stale sockets to verify safe unlink before bind
            stale_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stale_srv.bind(str(state_sock))
            stale_srv.close()
            self.assertTrue(stat.S_ISSOCK(state_sock.lstat().st_mode))

            probe_result = short_tmp / "uds-probe.json"
            port = _pick_free_port()
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "LC_ALL": "C",
                "ANVIL_BENCH_DATA_ROOT": str(data_root),
                "ANVIL_RS_BIN": str(fake_bin),
                "ANVIL_RS_WEB_PORT": str(port),
                "ANVIL_EGRESS_SOCKET": str(short_tmp / "missing-egress.sock"),
                "ANVIL_STATE_SOCKET": str(state_sock),
                "ANVIL_SWARM_SOCKET": str(swarm_sock),
                "ANVIL_SWARM_DB": str(swarm_db),
                "ANVIL_SWARM_PLUGIN_ENTRY": str(SWARM_PLUGIN_DIR / "plugin.ts"),
            }
            probe_cmd = [
                "python3",
                "-c",
                (
                    "import json, os, socket, stat, sys\n"
                    "state_sock, swarm_sock, out_path = sys.argv[1], sys.argv[2], sys.argv[3]\n"
                    "def probe(sock_path, req_path):\n"
                    "    st = os.lstat(sock_path)\n"
                    "    mode = stat.S_IMODE(st.st_mode)\n"
                    "    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:\n"
                    "        s.settimeout(3.0)\n"
                    "        s.connect(sock_path)\n"
                    "        req = f'GET {req_path} HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n'\n"
                    "        s.sendall(req.encode('ascii'))\n"
                    "        chunks = []\n"
                    "        while True:\n"
                    "            data = s.recv(4096)\n"
                    "            if not data:\n"
                    "                break\n"
                    "            chunks.append(data)\n"
                    "    resp = b''.join(chunks).decode('utf-8', 'replace')\n"
                    "    return {'is_sock': stat.S_ISSOCK(st.st_mode), 'mode': mode, 'resp': resp}\n"
                    "res = {\n"
                    "    'state': probe(state_sock, '/api/v2/healthz'),\n"
                    "    'swarm': probe(swarm_sock, '/healthz'),\n"
                    "}\n"
                    "with open(out_path, 'w', encoding='utf-8') as fh:\n"
                    "    json.dump(res, fh)\n"
                ),
                str(state_sock),
                str(swarm_sock),
                str(probe_result),
            ]
            proc = subprocess.run(
                [str(ENTRYPOINT_SH), *probe_cmd],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}")
            res = json.loads(probe_result.read_text(encoding="utf-8"))
            self.assertTrue(res["state"]["is_sock"], "state.sock must be a Unix domain socket")
            self.assertEqual(res["state"]["mode"], 0o660, f"state.sock must be 0660, got {oct(res['state']['mode'])}")
            self.assertIn("200 OK", res["state"]["resp"])
            self.assertIn('{"status":"ok"}', res["state"]["resp"])
            self.assertTrue(res["swarm"]["is_sock"], "swarm.sock must be a Unix domain socket")
            self.assertEqual(res["swarm"]["mode"], 0o660, f"swarm.sock must be 0660, got {oct(res['swarm']['mode'])}")
            self.assertIn("200 OK", res["swarm"]["resp"])
            self.assertIn('"status":"ok"', res["swarm"]["resp"].replace(" ", ""))
            self.assertFalse(state_sock.exists(), "state.sock must be cleaned up on exit")
            self.assertFalse(swarm_sock.exists(), "swarm.sock must be cleaned up on exit")
            self.assertTrue(swarm_db.is_file(), "swarm.db must be created under data_root/d/anvil-swarm/")
            web_pid = int(web_pid_file.read_text(encoding="utf-8").strip())
            self.assertFalse(_pid_exists(web_pid), "anvil-rs web PID leaked after exit")

            # Negative 1: symlink at ANVIL_STATE_SOCKET or ANVIL_SWARM_SOCKET fails closed
            outside = short_tmp / "outside.txt"
            outside.write_text("keep", encoding="utf-8")
            sym_sock = run_dir / "sym.sock"
            sym_sock.symlink_to(outside)
            for key in ("ANVIL_STATE_SOCKET", "ANVIL_SWARM_SOCKET"):
                p_sym = subprocess.run(
                    [str(ENTRYPOINT_SH), "true"],
                    env=dict(env, ANVIL_RS_WEB_PORT=str(_pick_free_port()), **{key: str(sym_sock)}),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(p_sym.returncode, 0, f"symlink {key} must fail closed")
                self.assertTrue(outside.is_file(), f"symlink target must not be unlinked for {key}")

            # Negative 2: symlink parent or ancestor dir fails closed for both sockets
            sym_dir = short_tmp / "sym-dir"
            sym_dir.symlink_to(run_dir)
            nested_under_run = run_dir / "nested"
            nested_under_run.mkdir(mode=0o770)
            for key, name in (("ANVIL_STATE_SOCKET", "state.sock"), ("ANVIL_SWARM_SOCKET", "swarm.sock")):
                for bad_sock in (sym_dir / name, sym_dir / "nested" / name):
                    p_sdir = subprocess.run(
                        [str(ENTRYPOINT_SH), "true"],
                        env=dict(env, ANVIL_RS_WEB_PORT=str(_pick_free_port()), **{key: str(bad_sock)}),
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertNotEqual(
                        p_sdir.returncode,
                        0,
                        f"symlink ancestor for {key} ({bad_sock}) must fail closed",
                    )

            # Negative 3: regular file at ANVIL_STATE_SOCKET or ANVIL_SWARM_SOCKET fails closed without deleting it
            reg_file = run_dir / "not-a-sock"
            reg_file.write_text("do-not-delete", encoding="utf-8")
            for key in ("ANVIL_STATE_SOCKET", "ANVIL_SWARM_SOCKET"):
                p_reg = subprocess.run(
                    [str(ENTRYPOINT_SH), "true"],
                    env=dict(env, ANVIL_RS_WEB_PORT=str(_pick_free_port()), **{key: str(reg_file)}),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(p_reg.returncode, 0, f"non-socket {key} must fail closed")
                self.assertEqual(reg_file.read_text(encoding="utf-8"), "do-not-delete")

            # Negative 4: >104-byte socket path fails closed for both sockets
            long_sock = "/" + ("a" * 105)
            for key in ("ANVIL_STATE_SOCKET", "ANVIL_SWARM_SOCKET"):
                p_long = subprocess.run(
                    [str(ENTRYPOINT_SH), "true"],
                    env=dict(env, ANVIL_RS_WEB_PORT=str(_pick_free_port()), **{key: long_sock}),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(p_long.returncode, 0, f"overlong {key} must fail closed")

            # Negative 5: colliding state.sock and swarm.sock paths fail closed
            p_collide = subprocess.run(
                [str(ENTRYPOINT_SH), "true"],
                env=dict(env, ANVIL_RS_WEB_PORT=str(_pick_free_port()), ANVIL_SWARM_SOCKET=str(state_sock)),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(p_collide.returncode, 0, "colliding state/swarm socket paths must fail closed")

            # Negative 6: pre-existing LIVE listener at ANVIL_SWARM_SOCKET fails closed and is NOT unlinked (F-002)
            live_foreign_sock = run_dir / "live-foreign.sock"
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as foreign_srv:
                foreign_srv.bind(str(live_foreign_sock))
                foreign_srv.listen(1)
                foreign_ino = live_foreign_sock.lstat().st_ino
                p_live = subprocess.run(
                    [str(ENTRYPOINT_SH), "true"],
                    env=dict(
                        env,
                        ANVIL_RS_WEB_PORT=str(_pick_free_port()),
                        ANVIL_SWARM_SOCKET=str(live_foreign_sock),
                    ),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(p_live.returncode, 0, "live foreign listener at ANVIL_SWARM_SOCKET must fail closed")
                self.assertTrue(
                    live_foreign_sock.exists() and stat.S_ISSOCK(live_foreign_sock.lstat().st_mode),
                    "cleanup() must NOT unlink a pre-existing foreign live listener socket",
                )
                self.assertEqual(
                    live_foreign_sock.lstat().st_ino,
                    foreign_ino,
                    "foreign live listener socket inode must remain intact",
                )
        finally:
            shutil.rmtree(short_tmp, ignore_errors=True)

    def test_entrypoint_supervises_background_children_with_wait_n(self) -> None:
        if shutil.which("socat") is None:
            self.skipTest("socat not installed on test host")

        short_tmp = pathlib.Path(tempfile.mkdtemp(prefix="ab-sup-", dir="/tmp"))
        try:
            data_root = short_tmp / "data"
            run_dir = short_tmp / "run"
            run_dir.mkdir(mode=0o770)
            fake_bin = short_tmp / "anvil-rs"
            web_pid_file = short_tmp / "web.pid"
            main_pid_file = short_tmp / "main.pid"
            _write_fake_anvil_rs(fake_bin, pid_file=web_pid_file)

            state_sock = run_dir / "state.sock"
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "LC_ALL": "C",
                "ANVIL_BENCH_DATA_ROOT": str(data_root),
                "ANVIL_RS_BIN": str(fake_bin),
                "ANVIL_RS_WEB_PORT": str(_pick_free_port()),
                "ANVIL_EGRESS_SOCKET": str(short_tmp / "missing-egress.sock"),
                "ANVIL_STATE_SOCKET": str(state_sock),
            }
            main_cmd = [
                "python3",
                "-c",
                (
                    "import os, sys, time\n"
                    "with open(sys.argv[1], 'w', encoding='utf-8') as fh:\n"
                    "    fh.write(str(os.getpid()))\n"
                    "time.sleep(60)\n"
                ),
                str(main_pid_file),
            ]
            proc = subprocess.Popen(
                [str(ENTRYPOINT_SH), *main_cmd],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if web_pid_file.is_file() and main_pid_file.is_file() and state_sock.exists():
                        break
                    if proc.poll() is not None:
                        _, err = proc.communicate()
                        self.fail(f"entrypoint exited before children started ({proc.returncode}): {err}")
                    time.sleep(0.05)
                self.assertTrue(web_pid_file.is_file(), "anvil-rs web did not start")
                self.assertTrue(main_pid_file.is_file(), "main command did not start")

                web_pid = int(web_pid_file.read_text(encoding="utf-8").strip())
                main_pid = int(main_pid_file.read_text(encoding="utf-8").strip())

                t0 = time.monotonic()
                os.kill(web_pid, signal.SIGKILL)
                _, err = proc.communicate(timeout=10)
                elapsed = time.monotonic() - t0

                self.assertNotEqual(proc.returncode, 0, "sidecar crash must exit container non-zero")
                self.assertLess(
                    elapsed,
                    4.0,
                    f"entrypoint did not wake promptly via wait -n after sidecar crash ({elapsed:.2f}s)",
                )
                self.assertIn("anvil-rs web", err.lower())
                self.assertFalse(_pid_exists(main_pid), f"main PID {main_pid} leaked after sidecar crash")
                self.assertFalse(state_sock.exists(), "state.sock must be cleaned up after sidecar crash")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
        finally:
            shutil.rmtree(short_tmp, ignore_errors=True)

    def test_zero_secrets_tailnet_localhost_or_legacy_anvil_paths(self) -> None:
        forbidden_patterns = (
            (re.compile(r"\.ts\.net\b", re.IGNORECASE), "hardcoded tailnet hostname"),
            (re.compile(r"https?://localhost\b", re.IGNORECASE), "localhost URL"),
            (re.compile(r"BEGIN [A-Z0-9 ]*PRIVATE KEY"), "literal private key"),
            (re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,})\b"), "literal API token"),
            (re.compile(r"~/\.anvil\b|(?<!\w)\.anvil(?:/|\b)"), "legacy .anvil path reference"),
        )
        for path in ALL_GUEST_FILES:
            text = path.read_text(encoding="utf-8")
            non_comment = _strip_comments(text)
            for pattern, label in forbidden_patterns:
                self.assertIsNone(
                    pattern.search(non_comment),
                    f"{path.name} contains forbidden {label}",
                )


if __name__ == "__main__":
    unittest.main()
