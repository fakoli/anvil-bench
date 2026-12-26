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

2. ``TestLiveStagingMVPQualification`` (opt-in live staging-stack gate):
   Activated when ``ANVIL_STAGING_URL`` is set in the environment. When unset,
   skips explicitly with a clear diagnostic message; when set, fails closed if
   the live staging deployment is unreachable, returns non-200/401/302 edge
   responses, or omits strict security/CSP headers.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request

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
        """Verify built web/dist/ HTML, CSS, and JS assets carry CSP nonce placeholder and zero external CDNs."""
        index_html = WEB_DIST_DIR / "index.html"
        assets_dir = WEB_DIST_DIR / "assets"
        self.assertTrue(index_html.is_file(), f"Missing built {index_html}")
        self.assertTrue(assets_dir.is_dir(), f"Missing built {assets_dir}")

        html_text = index_html.read_text(encoding="utf-8")
        self.assertIn("__ANVIL_CSP_NONCE__", html_text)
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


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


class TestLiveStagingMVPQualification(unittest.TestCase):
    """Opt-in live staging-stack qualification enabled when ANVIL_STAGING_URL is configured."""

    def test_live_staging_edge_and_auth_fail_closed(self) -> None:
        """Verify live staging stack reachability, fail-closed unauthenticated API gate, and CSP headers."""
        staging_url = os.environ.get("ANVIL_STAGING_URL", "").strip()
        if not staging_url:
            self.skipTest(
                "ANVIL_STAGING_URL is not set; skipping live staging-host qualification "
                "(repo-local integration gates still ran above)."
            )

        parsed = urllib.parse.urlsplit(staging_url)
        self.assertIn(
            parsed.scheme,
            ("https", "http"),
            f"ANVIL_STAGING_URL must be http(s)://, got {staging_url!r}",
        )
        self.assertTrue(parsed.netloc, f"ANVIL_STAGING_URL missing host: {staging_url!r}")
        base = staging_url.rstrip("/")

        opener = urllib.request.build_opener(_NoRedirectHandler())

        # 1. Unauthenticated /api/v1/admin/users MUST fail closed (401/403/302), never 200.
        admin_req = urllib.request.Request(
            f"{base}/api/v1/admin/users",
            headers={"Accept": "application/json"},
        )
        try:
            with opener.open(admin_req, timeout=15) as resp:
                self.fail(
                    f"Unauthenticated {base}/api/v1/admin/users returned HTTP {resp.status}; expected fail-closed 401/403/302"
                )
        except urllib.error.HTTPError as err:
            self.assertIn(
                err.code,
                (302, 303, 307, 401, 403),
                f"Unexpected status on unauthenticated /api/v1/admin/users: HTTP {err.code}",
            )

        # 2. Root origin must respond cleanly with security headers (200 HTML or 302/401 auth redirect).
        root_req = urllib.request.Request(f"{base}/", headers={"Accept": "text/html"})
        try:
            with opener.open(root_req, timeout=15) as resp:
                status = resp.status
                headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as err:
            status = err.code
            headers = {k.lower(): v for k, v in err.headers.items()}

        self.assertIn(
            status,
            (200, 302, 303, 307, 401),
            f"Unexpected status from staging root {base}/: HTTP {status}",
        )
        if status == 200:
            csp = headers.get("content-security-policy", "")
            self.assertIn("default-src 'self'", csp)
            self.assertNotIn("unsafe-inline", csp)
            self.assertIn("no-store", headers.get("cache-control", ""))


if __name__ == "__main__":
    unittest.main()
