"""First-Customer MVP Qualification Suite (PRD-bench-web-mvp F004 / R008 / T508).

Clearly separates two verification tiers:

1. ``TestFirstCustomerMVPIntegrationQualification`` (repo-local, always runs):
   Executes real Go packages (with ``-race -count=1`` and per-test PASS/no-SKIP
   verification), real compiled ``cmd/anvil-bench`` binary smoke checks, real
   Node test suites, and Python qualification suites across all 7 MVP gates:
   - Gate 1: Two-user isolation (alice vs bob cross-tenant 403 across proxy,
     swarmbridge, and api; non-admin 403 on /api/v1/admin/*; CSRF 403).
   - Gate 2: SSRF denial matrix (RFC1918, loopback, link-local, 169.254.169.254
     metadata, mixed public+private DNS, IPv6-mapped IPv4 via egress & swarmbridge).
   - Gate 3: Live WebSocket /chord revocation & persistent SQLite invalidation.
   - Gate 4: 16 GiB / 524,288-inode volume geometry & custody across restart and
     upgrade (repo-local Go storage/provisioner tests use in-process SystemOps
     test doubles because root/XFS/OpenShell host privileges are not assumed
     during local CI; live host verification runs in Tier 2).
   - Gate 5: anvil-rs bench wiring + persistent bot swarm board coordination
     (#seq, idempotent request_id, @mention wakeups, pause/fallback-local
     budget alerts, deterministic board.jsonl/members.json replay).
   - Gate 6: Origin-pinned postMessage bridge (plugins/anvil-bench-shell
     dropping foreign origins & verifying all 6 RuntimeBridgeMessage types).
   - Gate 7: Crash-consistent backup/restore drill & fail-closed live .ext4
     copy rejection (repo-local Go storage tests use in-process BackupSystemOps
     test doubles; live backup host verification runs in Tier 2).

2. ``TestLiveStagingMVPQualification`` (opt-in live staging-stack 7-gate suite):
   Activated when ``ANVIL_STAGING_URL`` is set in the environment. When unset,
   skips cleanly with an explicit list of required staging environment variables.
   When ``ANVIL_STAGING_URL`` IS set, fails closed if any required staging env
   var is missing or if ANY of the 7 live staging gates fails:
   - ``ANVIL_STAGING_URL`` (https://bench.example.test)
   - ``ANVIL_STAGING_RUNTIME_URL`` (https://runtime.bench.example.test)
   - ``ANVIL_STAGING_USER_A_COOKIE`` (authenticated member A Cookie header)
   - ``ANVIL_STAGING_USER_B_COOKIE`` (authenticated member B Cookie header)
   - ``ANVIL_STAGING_ADMIN_COOKIE`` (authenticated admin Cookie header)
   - ``ANVIL_STAGING_SWARM_ID`` (active swarm board ID in member A's bench)
   - ``ANVIL_STAGING_EGRESS_PROXY`` (http://host:port staging egress proxy)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CONTRACTS_DIR = REPO_ROOT / "contracts"
WEB_DIST_DIR = REPO_ROOT / "web" / "dist"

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
)

GO_PASS_RE = re.compile(r"^--- PASS:\s+([^\s/]+)\b", re.MULTILINE)
GO_SKIP_RE = re.compile(r"^--- SKIP:\s+([^\s/]+)\b", re.MULTILINE)
CSP_SCRIPT_NONCE_RE = re.compile(r"script-src 'self' 'nonce-[A-Za-z0-9+/_-]+=*'")

REQUIRED_STAGING_ENV_VARS = (
    "ANVIL_STAGING_URL",
    "ANVIL_STAGING_RUNTIME_URL",
    "ANVIL_STAGING_USER_A_COOKIE",
    "ANVIL_STAGING_USER_B_COOKIE",
    "ANVIL_STAGING_ADMIN_COOKIE",
    "ANVIL_STAGING_SWARM_ID",
    "ANVIL_STAGING_EGRESS_PROXY",
)
VOLUME_16GIB_BYTES = 16 * 1024 * 1024 * 1024
VOLUME_INODES_LIMIT = 524288
CRASH_CONSISTENT_BACKUP_PREFIXES = ("restic", "borg", "xfs-reflink", "xfs_reflink")


def _clean_env() -> dict[str, str]:
    """Inherit environment while stripping any ambient *_API_KEY variables."""
    return {
        k: v
        for k, v in os.environ.items()
        if not k.upper().endswith("_API_KEY")
    }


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
        """Verify built web/dist/ HTML, CSS, and JS assets carry CSP/runtime placeholders and zero external CDNs."""
        index_html = WEB_DIST_DIR / "index.html"
        assets_dir = WEB_DIST_DIR / "assets"
        self.assertTrue(index_html.is_file(), f"Missing built {index_html}")
        self.assertTrue(assets_dir.is_dir(), f"Missing built {assets_dir}")

        html_text = index_html.read_text(encoding="utf-8")
        self.assertIn("__ANVIL_CSP_NONCE__", html_text)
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

        # Verify CSP_SCRIPT_NONCE_RE accepts Go base64.RawStdEncoding (+, /), padded (=),
        # and URL-safe (-, _) nonces while rejecting empty or missing nonces.
        for valid_csp in (
            "default-src 'self'; script-src 'self' 'nonce-ab+cd/EF01234567890123'",
            "default-src 'self'; script-src 'self' 'nonce-ab+cd/EF012345678901=='",
            "default-src 'self'; script-src 'self' 'nonce-ab-cd_EF01234567890123'",
        ):
            self.assertRegex(valid_csp, CSP_SCRIPT_NONCE_RE)
        for invalid_csp in (
            "default-src 'self'; script-src 'self' 'nonce-'",
            "default-src 'self'; script-src 'self'",
            "default-src 'self'; script-src 'self' 'unsafe-inline'",
        ):
            self.assertNotRegex(invalid_csp, CSP_SCRIPT_NONCE_RE)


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
    runtime_url: str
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
        cls.runtime_url = os.environ["ANVIL_STAGING_RUNTIME_URL"].strip().rstrip("/")
        cls.user_a_cookie = os.environ["ANVIL_STAGING_USER_A_COOKIE"].strip()
        cls.user_b_cookie = os.environ["ANVIL_STAGING_USER_B_COOKIE"].strip()
        cls.admin_cookie = os.environ["ANVIL_STAGING_ADMIN_COOKIE"].strip()
        cls.swarm_id = os.environ["ANVIL_STAGING_SWARM_ID"].strip()
        cls.egress_proxy = os.environ["ANVIL_STAGING_EGRESS_PROXY"].strip()

        for label, url in (("ANVIL_STAGING_URL", cls.base_url), ("ANVIL_STAGING_RUNTIME_URL", cls.runtime_url)):
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme != "https" or not parsed.netloc:
                raise AssertionError(f"{label} must be a canonical https:// origin, got {url!r}")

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
        """Live Gate 1: unauthenticated fail-closed, strict CSP + runtime meta, alice vs bob 403, CSRF 403."""
        # Unauthenticated admin & member routes must fail closed.
        for path in ("/api/v1/admin/users", "/api/v1/me/bench"):
            status, _headers, _body = _http_call(
                "GET", f"{self.base_url}{path}", headers={"Accept": "application/json"}
            )
            self.assertIn(status, (302, 303, 307, 401, 403), f"Unauthenticated {path} returned {status}")

        # Authenticated HTML document MUST return 200 with strict nonce CSP and server-injected runtime meta.
        status, headers, body = _http_call(
            "GET",
            f"{self.base_url}/",
            headers={"Cookie": self.user_a_cookie, "Accept": "text/html"},
        )
        self.assertEqual(status, 200, f"Authenticated GET / returned HTTP {status}")
        csp = headers.get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertRegex(csp, CSP_SCRIPT_NONCE_RE)
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn(f"frame-src {self.runtime_url}", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("no-store", headers.get("cache-control", ""))
        html_text = body.decode("utf-8", errors="replace")
        self.assertIn(f'<meta name="anvil-runtime-origin" content="{self.runtime_url}"', html_text)
        self.assertNotIn("__ANVIL_CSP_NONCE__", html_text)
        self.assertNotIn("__ANVIL_RUNTIME_ORIGIN__", html_text)

        # Two isolated member benches; member A cannot access admin or switch to member B's uninvited bench.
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
            f"{self.runtime_url}/chord",
            cookie=self.user_b_cookie,
            origin=self.runtime_url,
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

            # Live WebSocket MUST be closed by bench-proxy after revocation.
            sock.settimeout(10.0)
            closed = False
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                try:
                    data = sock.recv(1024)
                    if not data:
                        closed = True
                        break
                    # Check for RFC 6455 Close control frame (opcode 0x8).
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
            f"{self.runtime_url}/chord",
            cookie=self.user_b_cookie,
            origin=self.runtime_url,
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
            if str(bench_after.get("status", "")).lower() == "ready":
                break
            time.sleep(2.0)

        self.assertEqual(str(bench_after.get("status", "")).lower(), "ready")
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
        seq1 = json.loads(b1.decode("utf-8")).get("seq")
        seq2 = json.loads(b2.decode("utf-8")).get("seq")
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
        """Live Gate 6: runtime origin pins frame-ancestors to staging shell and advertises bridge capabilities."""
        bench_a = self._get_bench(self.user_a_cookie)
        ui = bench_a["runtime"]["ui"]
        self.assertTrue(
            str(ui["embed_url"]).startswith(self.runtime_url),
            f"Expected embed_url under {self.runtime_url}, got {ui['embed_url']!r}",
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
            f"{self.runtime_url}/",
            headers={"Cookie": self.user_a_cookie, "Accept": "text/html"},
        )
        self.assertEqual(rt_status, 200, f"Runtime origin GET / returned HTTP {rt_status}")
        rt_csp = rt_headers.get("content-security-policy", "")
        self.assertIn(f"frame-ancestors {self.base_url}", rt_csp)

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
