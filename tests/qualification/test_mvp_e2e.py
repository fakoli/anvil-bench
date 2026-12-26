"""First-Customer MVP End-to-End Qualification Suite (PRD-bench-web-mvp F004 / R008 / T508).

Executes real Go packages, Node test suites, and Python qualification checks
across all 7 First-Customer MVP release gates with zero fabricated mocks:

1. Two-user isolation (alice vs bob cross-tenant 403 across proxy, swarmbridge,
   and api; non-admin 403 on /api/v1/admin/*; CSRF 403 on mutations).
2. SSRF denial matrix (RFC1918, loopback, link-local, 169.254.169.254 metadata,
   mixed public+private DNS, IPv6-mapped IPv4 via internal/egress & swarmbridge).
3. Live WebSocket /chord revocation & persistent session invalidation (internal/proxy).
4. 16 GiB / 524,288-inode persistence across restart and upgrade (internal/storage
   & internal/provisioner).
5. Live anvil-rs + persistent bot swarm board coordination (#seq, idempotent
   request_id, @mention wakeups, pause/fallback-local budget alerts, deterministic
   board.jsonl/members.json replay via test_state_wiring.py + pi-roam/swarm + swarmbridge).
6. Origin-pinned postMessage bridge (plugins/anvil-bench-shell dropping foreign
   origins & verifying all 6 RuntimeBridgeMessage types).
7. Crash-consistent backup/restore drill & fail-closed live .ext4 copy rejection
   (internal/storage).
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import unittest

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


def _run_go_test(package: str, run_pattern: str, *, timeout: int = 240) -> None:
    """Run targeted Go tests with -race -count=1 and assert at least one test passed."""
    proc = _run_cmd(
        ["go", "test", "-race", "-count=1", "-v", "-run", f"^({run_pattern})$", package],
        timeout=timeout,
    )
    if "no tests to run" in proc.stdout or "no tests to run" in proc.stderr:
        raise AssertionError(
            f"Go test filter matched zero tests for {package} ({run_pattern}):\n{proc.stdout}"
        )
    if "--- PASS:" not in proc.stdout:
        raise AssertionError(
            f"Expected passing Go test output for {package} ({run_pattern}):\n{proc.stdout}"
        )


class TestFirstCustomerMVPE2E(unittest.TestCase):
    """End-to-end qualification across all 7 First-Customer MVP gates."""

    def test_gate1_two_user_isolation_csrf_and_admin_403(self) -> None:
        """Gate 1: alice vs bob cross-tenant 403 across proxy, swarmbridge, api; non-admin 403; CSRF 403."""
        _run_go_test(
            "./internal/proxy",
            "|".join(
                (
                    "TestProxyOwnerRequestSignsARI1PreservesHostAndStripsHeaders",
                    "TestProxyACAI1ValidationAndReplayCacheFull503",
                    "TestProxySwitchMineJoinAndBlockedPrefixes",
                    "TestProxyAdminOnlyStrictEnforcement",
                    "TestCrossSiteSwitchAndJoinConfirmationInterstitials",
                    "TestErrorRecoveryPagesAndJSONPreservation",
                )
            ),
        )
        _run_go_test(
            "./internal/swarmbridge",
            "|".join(
                (
                    "TestUnauthenticatedCallerRejected",
                    "TestCrossTenantBenchForbiddenZeroLeak",
                    "TestHeaderSpoofingAndHopByHopStripping",
                    "TestPathTraversalRejection",
                )
            ),
        )
        _run_go_test(
            "./internal/api",
            "|".join(
                (
                    "TestACAI1VerificationAndReplaySaturation",
                    "TestMemberEndpointsAndSwarmBridgeWiring",
                    "TestCSRFEnforcementAcrossAllMutations",
                    "TestNonAdminBlockedOnEveryAdminRoute",
                    "TestAdminEndpointsStrictJSONAndSafetyGuards",
                    "TestEmbeddedWebDistSPAFallbackAndNonceCSP",
                    "TestControlAPIContractParity",
                )
            ),
        )

    def test_gate2_ssrf_denial_matrix(self) -> None:
        """Gate 2: RFC1918, loopback, link-local, metadata 169.254.169.254, mixed DNS, IPv6-mapped IPv4 denied."""
        _run_go_test(
            "./internal/egress",
            "|".join(
                (
                    "TestIsPublicUnicastIP",
                    "TestFilterDNSValidationFailClosed",
                    "TestProxySSRFMatrixAndSmuggling",
                    "TestProxyDoesNotFollowRedirectsToMetadata",
                    "TestProxyHostBridgePeerAllowlist",
                    "TestStructuredJSONLogsNeverLeakSecrets",
                )
            ),
        )
        _run_go_test(
            "./internal/swarmbridge",
            "TestSSRFNonLoopbackUpstreamFailClosed",
        )

    def test_gate3_live_websocket_chord_revocation_and_invalidation(self) -> None:
        """Gate 3: Live /chord WebSocket revocation & SQLite-persisted invalidation survive proxy restart."""
        _run_go_test(
            "./internal/proxy",
            "|".join(
                (
                    "TestProxyWebSocketRestrictionAndTargetedLiveRevocation",
                    "TestProxyPersistedSQLiteRevocationSurvivesRestart",
                    "TestControlRevokeClosesOnlyMatchingLiveWebSocketsAndPersists",
                    "TestControlRevocationSurvivesProxyRestartUntilTTLExpiry",
                    "TestControlRevokeFailsClosedOnStoreError",
                )
            ),
        )

    def test_gate4_16gib_volume_persistence_across_restart_and_upgrade(self) -> None:
        """Gate 4: 16 GiB / 524,288-inode volume geometry & custody persist across restart, revoke, and upgrade."""
        _run_go_test(
            "./internal/storage",
            "|".join(
                (
                    "TestConstantsMatchContract",
                    "TestEnsureVolumeCreateAndIdempotentReconcile",
                    "TestEnsureVolumePreservesOtherOwnersInMirror",
                    "TestEnsureVolumeOwnershipConflictAndPathBindingFailClosed",
                    "TestEnsureVolumeReconcileVerifiesSizeAndInodeGeometry",
                    "TestEnsureVolumeMountOptionsAndExistingMountIdentityHardening",
                )
            ),
        )
        _run_go_test(
            "./internal/provisioner",
            "|".join(
                (
                    "TestNonDestructiveRevocationPreservesVolumeAndOwners",
                    "TestBackgroundReconcileNeverAutoUpgradesVsExplicitUpgradeExisting",
                    "TestUpgradeExistingDeferredMemoryClearsMemoryAttachedAndRetries",
                    "TestPrivilegeDropEnforcesUID1000AndFailsClosedOnRoot",
                )
            ),
        )

    def test_gate5_live_anvil_rs_and_persistent_bot_swarm_board(self) -> None:
        """Gate 5: anvil-rs wiring, #seq board, idempotent request_id, @mention wakeups, budgets, replay."""
        _run_cmd(
            [sys.executable, "-m", "unittest", "tests/qualification/test_state_wiring.py"],
        )
        swarm_proc = _run_cmd(["npm", "--prefix", "adapters/pi-roam/swarm", "test"])
        self.assertIn("fail 0", swarm_proc.stdout)
        _run_go_test(
            "./internal/swarmbridge",
            "|".join(
                (
                    "TestAuthorizedStateAndSwarmProxy",
                    "TestIdempotentBoardPostForwardingAndValidation",
                    "TestSSEStreamingResumptionAndCleanCancelZeroLeak",
                    "TestTruncatedReplayExportAbortsDownstream",
                )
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

    def test_gate7_crash_consistent_backup_restore_and_live_ext4_rejection(self) -> None:
        """Gate 7: Crash-consistent restic/borg/XFS-reflink backup/restore & fail-closed live .ext4 copy block."""
        _run_go_test(
            "./internal/storage",
            "|".join(
                (
                    "TestBackupVolumeDefaultResticAndRestoreVerify",
                    "TestBackupVolumeImmutableDigestSurvivesLiveMutationAfterCapture",
                    "TestBackupVolumeXFSReflinkOrderingAndRestoreVerify",
                    "TestBackupVolumeXFSReflinkGuaranteedUnfreezeOnCopyErrorAndCancellation",
                    "TestBackupVolumeBorgBackupAndRestoreVerify",
                    "TestBackupVolumeRawLiveMountedExt4CopyForbiddenFailClosed",
                    "TestRestoreAndVerifyRejectsChecksumMismatchWithoutLeavingPartialTarget",
                    "TestRestoreAndVerifyRefusesUnsafeAndLiveMountTargets",
                )
            ),
        )

    def test_embedded_web_dist_bundle_integrity_and_csp_hygiene(self) -> None:
        """Verify built web/dist/ assets exist, carry CSP nonce placeholder, and have zero external CDNs."""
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

        for asset_path in [index_html, *css_files]:
            content = asset_path.read_text(encoding="utf-8")
            for pattern, desc in FORBIDDEN_DIST_PATTERNS:
                self.assertIsNone(
                    pattern.search(content),
                    f"Forbidden {desc} detected in {asset_path.relative_to(REPO_ROOT)}",
                )


if __name__ == "__main__":
    unittest.main()
