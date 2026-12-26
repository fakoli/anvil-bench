"""Static qualification tests for PiRoamRuntime two-layer guest images (T304)."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
GUEST_DIR = REPO_ROOT / "adapters" / "pi-roam" / "guest"

DOCKERFILE_TOOLCHAIN = GUEST_DIR / "Dockerfile.toolchain"
DOCKERFILE_RUNTIME = GUEST_DIR / "Dockerfile"
POLICY_YAML = GUEST_DIR / "policy.yaml"
PI_JSON = GUEST_DIR / "pi.json"
MODELS_JSON = GUEST_DIR / "models.json"
MCP_JSON = GUEST_DIR / "mcp.json"

ALL_GUEST_FILES = (
    DOCKERFILE_TOOLCHAIN,
    DOCKERFILE_RUNTIME,
    POLICY_YAML,
    PI_JSON,
    MODELS_JSON,
    MCP_JSON,
)

PLACEHOLDER_RE = re.compile(r"^\$\{[A-Z][A-Z0-9_]*\}$")
REPEATED_HEX_64_RE = re.compile(r"(?<![0-9a-f])([0-9a-f])\1{63}(?![0-9a-f])")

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


class TestGuestImagesContract(unittest.TestCase):
    """Validates R005/T304 static invariants for PiRoamRuntime guest artifacts."""

    def test_all_guest_files_exist(self) -> None:
        for path in ALL_GUEST_FILES:
            self.assertTrue(path.is_file(), f"missing guest artifact: {path}")

    def test_dockerfiles_have_valid_instruction_syntax(self) -> None:
        for dockerfile in (DOCKERFILE_TOOLCHAIN, DOCKERFILE_RUNTIME):
            errors = _validate_dockerfile_syntax(dockerfile)
            self.assertEqual(errors, [], f"Dockerfile syntax errors: {errors}")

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
        self.assertEqual(non_comment.count("case \"${val}\" in *[!0-9a-f]*)"), 4)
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

        # C/C++/Python/CLI tools
        for pkg in ("build-essential", "cmake", "python3", "git", "jq", "ripgrep"):
            self.assertIn(pkg, non_comment, f"Layer 1 missing base tool {pkg}")

    def test_layer2_runtime_offline_and_env_contract(self) -> None:
        text = DOCKERFILE_RUNTIME.read_text(encoding="utf-8")
        non_comment = _strip_comments(text)

        # Base image digest must be a required ARG before FROM (no synthetic default)
        arg_pos = non_comment.find('ARG TOOLCHAIN_IMAGE_DIGEST=""')
        from_pos = non_comment.find("FROM ${TOOLCHAIN_IMAGE_REPO}@${TOOLCHAIN_IMAGE_DIGEST}")
        self.assertNotEqual(arg_pos, -1, 'Layer 2 must declare ARG TOOLCHAIN_IMAGE_DIGEST=""')
        self.assertNotEqual(from_pos, -1, "Layer 2 must use FROM ${TOOLCHAIN_IMAGE_REPO}@${TOOLCHAIN_IMAGE_DIGEST}")
        self.assertLess(arg_pos, from_pos)
        self.assertIn("--build-arg TOOLCHAIN_IMAGE_DIGEST=", text)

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
        }
        for key, expected in expected_versions.items():
            self.assertEqual(args.get(key), expected, f"{key} must be {expected}")

        for key in (
            "LIBATOMIC_SHA256",
            "NODE_SHA256",
            "PI_ROAM_SHA256",
            "UV_SHA256",
            "GH_SHA256",
        ):
            self.assertIn(key, args, f"Layer 2 missing required ARG {key}")
            self.assertEqual(
                args[key],
                "",
                f"Layer 2 {key} must default to empty string (supplied via --build-arg)",
            )
            self.assertIn(f': "${{{key}:?', non_comment)
            self.assertIn(f"validate_sha256 {key}", non_comment)
            self.assertIn(f'echo "${{{key}}}', non_comment)

        # Exact-length, single-line hex, non-placeholder, and no unreachable empty check
        self.assertIn('[ "${#val}" -eq 64 ]', non_comment)
        self.assertIn('case "${val}" in *[!0-9a-f]*)', non_comment)
        self.assertIn(r"^(.)\1{63}$", non_comment)
        self.assertNotIn('[ -z "${val}" ]', non_comment)

        self.assertEqual(
            len(re.findall(r"\bsha256sum\s+--strict\s+-c\s+-", non_comment)),
            5,
            "all 5 Layer 2 staged artifacts (including libatomic.so.1) must be verified with sha256sum --strict -c -",
        )
        self.assertIn(
            'test "$(/opt/node/bin/node --version)" = "${NODE_VERSION}"',
            non_comment,
            "Layer 2 build must verify node --version succeeds and matches NODE_VERSION",
        )

        # Mandatory PI_ROAM_MODEL_CATALOG=disabled (NEVER empty string)
        self.assertRegex(
            non_comment,
            r"(?m)^ENV\s+PI_ROAM_MODEL_CATALOG=disabled\s*$",
            "Dockerfile must set ENV PI_ROAM_MODEL_CATALOG=disabled",
        )
        self.assertNotRegex(
            non_comment,
            r'PI_ROAM_MODEL_CATALOG=(""|\'\'|\s*$)',
            "PI_ROAM_MODEL_CATALOG must never be empty",
        )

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
        )
        for env_pair in required_envs:
            self.assertIn(env_pair, non_comment, f"missing persistent env {env_pair}")

        # Egress relay port pinned to 18469 matching policy.yaml (no divergent ARG/ENV override)
        self.assertNotIn("ANVIL_EGRESS_PORT", non_comment)
        for proxy_setting in (
            "ANVIL_EGRESS_SOCKET=/run/anvil-bench/egress.sock",
            "ANVIL_EGRESS_LISTEN=127.0.0.1:18469",
            "ANVIL_ALLOW_DIRECT_REGISTRIES=false",
            "HTTP_PROXY=http://127.0.0.1:18469",
            "HTTPS_PROXY=http://127.0.0.1:18469",
            "ALL_PROXY=http://127.0.0.1:18469",
            "NODE_USE_ENV_PROXY=1",
        ):
            self.assertIn(proxy_setting, non_comment, f"missing egress env {proxy_setting}")
        self.assertIn("TCP-LISTEN:18469,bind=127.0.0.1", non_comment)
        self.assertIn("UNIX-CONNECT:${ANVIL_EGRESS_SOCKET}", non_comment)

        # Immutable /etc/pi/ ownership & permissions and non-root runtime user
        self.assertIn("chown -R root:root /etc/pi", non_comment)
        self.assertIn("chmod 0555 /etc/pi /etc/pi/plugins", non_comment)
        self.assertIn("chmod 0444 /etc/pi/pi.json /etc/pi/models.json /etc/pi/mcp.json", non_comment)
        self.assertRegex(non_comment, r"(?m)^USER\s+1000:1000\s*$")

    def test_policy_yaml_enforcement_and_ssrf_denies(self) -> None:
        text = POLICY_YAML.read_text(encoding="utf-8")
        non_comment = _strip_comments(text)

        self.assertIn("allow_direct_registries: false", non_comment)
        self.assertIn("default_action: deny", non_comment)

        # anvil_router block invariants
        self.assertIn("anvil_router:", non_comment)
        self.assertRegex(
            non_comment,
            r"anvil_router:\s*\n(?:[ \t]+.*\n)*?[ \t]+host:\s*\"127\.0\.0\.1\"",
            "anvil_router must target host-local 127.0.0.1",
        )
        self.assertRegex(
            non_comment,
            r"anvil_router:\s*\n(?:[ \t]+.*\n)*?[ \t]+protocol:\s*rest\b",
            "anvil_router must set protocol: rest",
        )
        self.assertRegex(
            non_comment,
            r"anvil_router:\s*\n(?:[ \t]+.*\n)*?[ \t]+enforcement:\s*enforce\b",
            "anvil_router must set enforcement: enforce",
        )
        self.assertIn('"/opt/node/bin/node"', non_comment)

        # Inference and personal memory credentials must be strictly separated by route
        inference_match = re.search(
            r"- name: inference\n(.*?)(?=- name: memory_user)", non_comment, re.DOTALL
        )
        memory_match = re.search(
            r"- name: memory_user\n(.*?)(?=guest_egress_proxy:)", non_comment, re.DOTALL
        )
        self.assertIsNotNone(inference_match, "policy.yaml must define inference route")
        self.assertIsNotNone(memory_match, "policy.yaml must define memory_user route")
        inference_block = inference_match.group(1)
        memory_block = memory_match.group(1)

        self.assertIn("${ANVIL_ROUTER_KEY}", inference_block)
        self.assertNotIn("${ANVIL_MEMORY_KEY}", inference_block)
        self.assertIn("${ANVIL_MEMORY_KEY}", memory_block)
        self.assertNotIn("${ANVIL_ROUTER_KEY}", memory_block)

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

    def test_pi_models_and_mcp_json_placeholders_only(self) -> None:
        pi_cfg = json.loads(PI_JSON.read_text(encoding="utf-8"))
        self.assertFalse(pi_cfg.get("ownFolder"))
        self.assertEqual(pi_cfg.get("modelCatalog"), "disabled")
        self.assertEqual(pi_cfg["plugins"]["allowDir"], "/etc/pi/plugins")
        self.assertEqual(pi_cfg["providers"]["pi.providers.model-provider"], "none")
        for disabled_plugin in ("pi.radius", "pi.ssh", "pi.html-widgets"):
            self.assertIn(disabled_plugin, pi_cfg["plugins"]["disabled"])

        models_cfg = json.loads(MODELS_JSON.read_text(encoding="utf-8"))
        self.assertRegex(models_cfg["defaultModel"], PLACEHOLDER_RE)
        router = models_cfg["providers"]["anvil-router"]
        self.assertRegex(router["baseUrl"], PLACEHOLDER_RE)
        self.assertEqual(router["apiKey"], "${ANVIL_ROUTER_KEY}")

        mcp_cfg = json.loads(MCP_JSON.read_text(encoding="utf-8"))
        memory = mcp_cfg["mcpServers"]["memory_user"]
        self.assertRegex(memory["url"], PLACEHOLDER_RE)
        self.assertEqual(memory["headers"]["Authorization"], "Bearer ${ANVIL_MEMORY_KEY}")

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
