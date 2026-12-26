"""Unit tests for opt-in Track A host-native operator bench pairing (T306)."""

from __future__ import annotations

import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

OPERATOR_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = OPERATOR_DIR.parents[2]
INSTALL_PY = OPERATOR_DIR / "install.py"
SERVICE_UNIT_PATH = OPERATOR_DIR / "anvil-bench-operator.service"
SSO_CONTRACT_PATH = REPO_ROOT / "contracts" / "sso-contract.v1.json"

if str(OPERATOR_DIR) not in sys.path:
    sys.path.insert(0, str(OPERATOR_DIR))

import install as operator_install  # noqa: E402

VALID_OPERATOR_PRINCIPAL = "human:" + ("a1b2c3d4" * 8)
OTHER_ADMIN_PRINCIPAL = "human:" + ("f0e1d2c3" * 8)
VALID_ORIGIN = "https://bench.example.test"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(INSTALL_PY), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestTrackAOperatorInstall(unittest.TestCase):
    """Validates R006, D003, and T306 invariants for Track A operator pairing."""

    def test_dry_run_json_renders_config_and_writes_zero_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = pathlib.Path(tmpdir) / "nonexistent-operator-dir"
            proc = _run_cli(
                "--dry-run",
                "--json",
                "--admin-host-principal",
                VALID_OPERATOR_PRINCIPAL,
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--username",
                "operator",
                "--public-origin",
                VALID_ORIGIN,
                "--output-dir",
                str(target_dir),
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertFalse(
                target_dir.exists(),
                "--dry-run must write ZERO files and must not create output_dir",
            )

            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["dry_run"])
            self.assertEqual(payload["written_files"], [])

            sandbox = payload["sandbox"]
            self.assertEqual(
                set(sandbox.keys()),
                {
                    "sandbox_id",
                    "owner_principal",
                    "owner_username",
                    "public_origin",
                    "admin_only",
                },
            )
            self.assertEqual(sandbox["sandbox_id"], "operator")
            self.assertEqual(sandbox["owner_principal"], VALID_OPERATOR_PRINCIPAL)
            self.assertEqual(sandbox["owner_username"], "operator")
            self.assertEqual(sandbox["public_origin"], VALID_ORIGIN)
            self.assertIs(sandbox["admin_only"], True)

            pairing = payload["pairing"]
            self.assertEqual(pairing["track"], "track-a")
            self.assertIs(pairing["opt_in"], True)
            self.assertIs(pairing["admin_only"], True)
            self.assertIs(pairing["invites_disabled"], True)
            self.assertIs(pairing["counts_against_max_sandboxes"], False)
            self.assertIs(pairing["excluded_from_max_sandboxes"], True)

            runtime = pairing["runtime"]
            self.assertEqual(runtime["node_version"], "v26.15.1")
            self.assertEqual(
                runtime["node_bin"], "/opt/anvil-bench/node-v26.15.1/bin/node"
            )
            self.assertEqual(runtime["host_default_node_version"], "v24.20.0")
            self.assertIs(runtime["host_default_node_untouched"], True)
            self.assertEqual(runtime["pi_roam_model_catalog"], "disabled")
            self.assertEqual(runtime["listen_address"], "127.0.0.1:8799")
            self.assertEqual(runtime["listen_host"], "127.0.0.1")
            self.assertEqual(runtime["listen_port"], 8799)

            unit = payload["service_unit"]
            self.assertIn("PI_ROAM_MODEL_CATALOG=disabled", unit)
            self.assertIn("127.0.0.1", unit)
            self.assertIn("8799", unit)
            self.assertIn("node-v26.15.1/bin/node", unit)
            self.assertIn(
                f"Environment=ANVIL_CONNECT_SANDBOX_CONFIG_PATH={target_dir}/sandbox.json",
                unit,
            )
            self.assertIn(
                "Environment=ANVIL_CONNECT_PUBKEY_PATH=/etc/pi/roam-proxy.pub",
                unit,
            )
            self.assertNotIn("ANVIL_BENCH_SANDBOX_CONFIG", unit)
            self.assertNotIn("ANVIL_BENCH_PUBLIC_KEY", unit)

    def test_sandbox_json_matches_sso_contract_schema(self) -> None:
        contract = json.loads(SSO_CONTRACT_PATH.read_text(encoding="utf-8"))
        schema = contract["sandbox_config_schema"]
        required = set(schema["required"])
        allowed = set(schema["properties"].keys())
        principal_pattern = re.compile(schema["properties"]["owner_principal"]["pattern"])

        sandbox = operator_install.render_sandbox_config(
            principal=VALID_OPERATOR_PRINCIPAL,
            username="operator",
            public_origin=VALID_ORIGIN,
        )
        self.assertTrue(required.issubset(sandbox.keys()))
        self.assertTrue(set(sandbox.keys()).issubset(allowed))
        self.assertIs(schema["additionalProperties"], False)
        self.assertTrue(principal_pattern.match(sandbox["owner_principal"]))
        origin_pattern = re.compile(schema["properties"]["public_origin"]["pattern"])
        self.assertTrue(origin_pattern.fullmatch(sandbox["public_origin"]))
        for valid in ("https://bench.example.test", "https://a", "https://a-1.b2.example.test"):
            self.assertTrue(origin_pattern.fullmatch(valid), valid)
        for invalid in (
            "https://-",
            "https://a..b",
            "https://.bench.example.test",
            "https://bench.example.test.",
            "https://-bench.example.test",
            "https://bench-.example.test",
            "https://Bench.example.test",
            "https://bench.example.test/",
            "https://bench.example.test:8443",
            "http://bench.example.test",
            "https://" + "a" * 64 + ".example.test",
        ):
            self.assertIsNone(origin_pattern.fullmatch(invalid), invalid)
        self.assertIs(sandbox["admin_only"], True)

    def test_fail_closed_on_missing_or_invalid_principal(self) -> None:
        cases = [
            [],  # unset principal
            ["--principal", ""],
            ["--principal", "operator"],
            ["--principal", "human:short"],
            ["--principal", "human:" + ("A" * 64)],  # uppercase rejected
            ["--principal", "bot:" + ("a" * 64)],  # wrong prefix
            ["--principal", "human:" + ("a" * 63) + "g"],  # non-hex
            ["--principal", "human:" + ("a" * 64) + "\n"],  # trailing newline rejected
        ]
        for extra_args in cases:
            with self.subTest(args=extra_args):
                proc = _run_cli("--dry-run", "--json", *extra_args)
                self.assertNotEqual(proc.returncode, 0)
                err_payload = json.loads(proc.stderr)
                self.assertFalse(err_payload["ok"])

    def test_fail_closed_on_non_owner_or_member_role(self) -> None:
        # Non-owner principal when admin_host_principal is configured
        proc_non_owner = _run_cli(
            "--dry-run",
            "--json",
            "--admin-host-principal",
            VALID_OPERATOR_PRINCIPAL,
            "--principal",
            OTHER_ADMIN_PRINCIPAL,
            "--role",
            "admin",
        )
        self.assertNotEqual(proc_non_owner.returncode, 0)
        self.assertIn("non-owner", proc_non_owner.stderr)

        # Owner principal with member role must be denied fail-closed
        proc_member = _run_cli(
            "--dry-run",
            "--json",
            "--admin-host-principal",
            VALID_OPERATOR_PRINCIPAL,
            "--principal",
            VALID_OPERATOR_PRINCIPAL,
            "--role",
            "member",
        )
        self.assertNotEqual(proc_member.returncode, 0)
        self.assertIn("admin", proc_member.stderr)

        # Arbitrary invalid role
        proc_other = _run_cli(
            "--dry-run",
            "--json",
            "--admin-host-principal",
            VALID_OPERATOR_PRINCIPAL,
            "--principal",
            VALID_OPERATOR_PRINCIPAL,
            "--role",
            "guest",
        )
        self.assertNotEqual(proc_other.returncode, 0)

        # Matching owner + admin role succeeds
        proc_ok = _run_cli(
            "--dry-run",
            "--json",
            "--admin-host-principal",
            VALID_OPERATOR_PRINCIPAL,
            "--principal",
            VALID_OPERATOR_PRINCIPAL,
            "--role",
            "admin",
        )
        self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stderr)

    def test_rejects_localhost_and_non_https_origins(self) -> None:
        bad_origins = [
            "https://localhost",
            "https://localhost:8799",
            "https://bench.localhost",
            "http://bench.example.test",
            "https://user:pass@bench.example.test",
            "https://bench.example.test/path",
            "https://bench.example.test?foo=bar",
            "https://bench.example.test#frag",
            "https://[::1",  # malformed IPv6 URL -> clean JSON error (F3/F7)
            "https://[not:ipv6]",  # invalid IPv6 literal rejected by ipaddress (r2 F2)
            "not-a-url",
        ]
        for origin in bad_origins:
            with self.subTest(origin=origin):
                proc = _run_cli(
                    "--dry-run",
                    "--json",
                    "--admin-host-principal",
                    VALID_OPERATOR_PRINCIPAL,
                    "--principal",
                    VALID_OPERATOR_PRINCIPAL,
                    "--public-origin",
                    origin,
                )
                self.assertNotEqual(proc.returncode, 0)
                err_payload = json.loads(proc.stderr)
                self.assertFalse(err_payload["ok"])

        # F3: :443 default port stripped; non-default ports and IPv6 brackets preserved
        self.assertEqual(
            operator_install.validate_public_origin("https://bench.example.test:443"),
            "https://bench.example.test",
        )
        self.assertEqual(
            operator_install.validate_public_origin("https://bench.example.test:8443"),
            "https://bench.example.test:8443",
        )
        self.assertEqual(
            operator_install.validate_public_origin("https://[2001:db8::1]"),
            "https://[2001:db8::1]",
        )
        self.assertEqual(
            operator_install.validate_public_origin("https://[2001:db8::1]:443"),
            "https://[2001:db8::1]",
        )
        self.assertEqual(
            operator_install.validate_public_origin(
                "https://[2001:0db8:0000:0000:0000:0000:0000:0001]"
            ),
            "https://[2001:db8::1]",
        )
        self.assertEqual(
            operator_install.validate_public_origin("https://[2001:db8::1]:8443"),
            "https://[2001:db8::1]:8443",
        )

    def test_rejects_relative_and_traversal_output_dirs(self) -> None:
        bad_dirs = [
            "relative/operator",
            "./operator",
            "/tmp/anvil/../operator",
            "/",
            "//",
            "/tmp//operator",
            "/tmp/dir with space",
            "/tmp/dir%specifier",
        ]
        for bad_dir in bad_dirs:
            with self.subTest(output_dir=bad_dir):
                proc = _run_cli(
                    "--dry-run",
                    "--json",
                    "--admin-host-principal",
                    VALID_OPERATOR_PRINCIPAL,
                    "--principal",
                    VALID_OPERATOR_PRINCIPAL,
                    "--output-dir",
                    bad_dir,
                )
                self.assertNotEqual(proc.returncode, 0)
                err_payload = json.loads(proc.stderr)
                self.assertFalse(err_payload["ok"])

    def test_protects_host_default_node_v24_20_0(self) -> None:
        forbidden_bins = [
            "/usr/bin/node",
            "/usr/local/bin/node",
            "/bin/node",
            "/opt/node-v24.20.0/bin/node",
            "/opt/anvil-bench/node-v26.15.1/../node",
            "relative/node",
            "/opt/anvil-bench/node-v26.15.1/bin/node;id",
        ]
        for node_bin in forbidden_bins:
            with self.subTest(node_bin=node_bin):
                proc = _run_cli(
                    "--dry-run",
                    "--json",
                    "--admin-host-principal",
                    VALID_OPERATOR_PRINCIPAL,
                    "--principal",
                    VALID_OPERATOR_PRINCIPAL,
                    "--node-bin",
                    node_bin,
                )
                self.assertNotEqual(proc.returncode, 0)

        # Custom isolated Node v26.15.1 path is accepted
        custom_node = "/opt/custom-anvil/node-v26.15.1/bin/node"
        proc_ok = _run_cli(
            "--dry-run",
            "--json",
            "--admin-host-principal",
            VALID_OPERATOR_PRINCIPAL,
            "--principal",
            VALID_OPERATOR_PRINCIPAL,
            "--node-bin",
            custom_node,
        )
        self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stderr)
        payload = json.loads(proc_ok.stdout)
        self.assertEqual(payload["pairing"]["runtime"]["node_bin"], custom_node)
        self.assertIn(f"ExecStart={custom_node} ", payload["service_unit"])

    def test_install_no_overwrite_without_force_and_overwrite_with_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = pathlib.Path(tmpdir) / "operator"

            # First install writes all 3 files
            proc1 = _run_cli(
                "--json",
                "--admin-host-principal",
                VALID_OPERATOR_PRINCIPAL,
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--username",
                "operator",
                "--public-origin",
                VALID_ORIGIN,
                "--output-dir",
                str(out_dir),
            )
            self.assertEqual(proc1.returncode, 0, msg=proc1.stderr)
            sandbox_path = out_dir / "sandbox.json"
            pairing_path = out_dir / "pairing.json"
            service_path = out_dir / "anvil-bench-operator.service"
            self.assertTrue(sandbox_path.is_file())
            self.assertTrue(pairing_path.is_file())
            self.assertTrue(service_path.is_file())
            # r2 F1: non-secret operator dir and configs are readable by User=anvil-operator
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(sandbox_path.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(pairing_path.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(service_path.stat().st_mode), 0o644)

            sandbox_data = json.loads(sandbox_path.read_text(encoding="utf-8"))
            self.assertIs(sandbox_data["admin_only"], True)
            self.assertEqual(sandbox_data["owner_username"], "operator")

            # Second install without --force MUST fail closed and leave files untouched
            proc2 = _run_cli(
                "--json",
                "--admin-host-principal",
                VALID_OPERATOR_PRINCIPAL,
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--username",
                "operator2",
                "--public-origin",
                VALID_ORIGIN,
                "--output-dir",
                str(out_dir),
            )
            self.assertNotEqual(proc2.returncode, 0)
            self.assertIn("--force", proc2.stderr)
            self.assertEqual(
                json.loads(sandbox_path.read_text(encoding="utf-8"))["owner_username"],
                "operator",
            )

            # Third install WITH --force updates atomically
            proc3 = _run_cli(
                "--json",
                "--force",
                "--admin-host-principal",
                VALID_OPERATOR_PRINCIPAL,
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--username",
                "operator2",
                "--public-origin",
                VALID_ORIGIN,
                "--output-dir",
                str(out_dir),
            )
            self.assertEqual(proc3.returncode, 0, msg=proc3.stderr)
            self.assertEqual(
                json.loads(sandbox_path.read_text(encoding="utf-8"))["owner_username"],
                "operator2",
            )

    def test_refuses_symlink_output_dir_and_symlink_targets_even_with_force(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = pathlib.Path(tmpdir)
            real_dir = tmp / "real"
            real_dir.mkdir()
            link_dir = tmp / "link-dir"
            os.symlink(real_dir, link_dir)

            # Symlinked output directory refused even with --force
            proc_dir = _run_cli(
                "--json",
                "--force",
                "--admin-host-principal",
                VALID_OPERATOR_PRINCIPAL,
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--output-dir",
                str(link_dir),
            )
            self.assertNotEqual(proc_dir.returncode, 0)
            self.assertIn("symlink", proc_dir.stderr.lower())
            self.assertEqual(list(real_dir.iterdir()), [])

            # Nested path beneath symlinked parent refused even with --force
            proc_nested = _run_cli(
                "--json",
                "--force",
                "--admin-host-principal",
                VALID_OPERATOR_PRINCIPAL,
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--output-dir",
                str(link_dir / "nested-child"),
            )
            self.assertNotEqual(proc_nested.returncode, 0)
            self.assertIn("symlink", proc_nested.stderr.lower())
            self.assertEqual(list(real_dir.iterdir()), [])

            # Existing leaf beneath symlinked intermediate directory refused (F5)
            existing_child = real_dir / "existing-child"
            existing_child.mkdir()
            proc_existing_nested = _run_cli(
                "--json",
                "--force",
                "--admin-host-principal",
                VALID_OPERATOR_PRINCIPAL,
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--output-dir",
                str(link_dir / "existing-child"),
            )
            self.assertNotEqual(proc_existing_nested.returncode, 0)
            self.assertIn("symlink", proc_existing_nested.stderr.lower())
            self.assertEqual(list(existing_child.iterdir()), [])

            # Symlinked target file (dangling or pointing elsewhere) refused even with --force
            victim = tmp / "victim.txt"
            victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
            target_dir = tmp / "target"
            target_dir.mkdir()
            os.symlink(victim, target_dir / "sandbox.json")

            proc_file = _run_cli(
                "--json",
                "--force",
                "--admin-host-principal",
                VALID_OPERATOR_PRINCIPAL,
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--output-dir",
                str(target_dir),
            )
            self.assertNotEqual(proc_file.returncode, 0)
            self.assertIn("symlink", proc_file.stderr.lower())
            self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE")
            # Pre-flight check prevents partial writes of sibling files
            self.assertFalse((target_dir / "pairing.json").exists())
            self.assertFalse((target_dir / "anvil-bench-operator.service").exists())

    def test_non_force_write_failure_leaves_no_partial_or_temp_files_and_returns_json_error(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = pathlib.Path(tmpdir) / "operator"
            # Fail on the 2nd fsync (after sandbox.json staged) to verify all-or-nothing
            # staging: neither sandbox.json nor any temp file may remain on disk (r2 F4).
            real_fsync = os.fsync
            calls = {"count": 0}

            def fail_second_fsync(fd: int) -> None:
                calls["count"] += 1
                if calls["count"] == 2:
                    raise OSError("simulated I/O error on second file")
                real_fsync(fd)

            with mock.patch.object(
                operator_install.os, "fsync", side_effect=fail_second_fsync
            ):
                code, payload = operator_install.run_install(
                    [
                        "--json",
                        "--admin-host-principal",
                        VALID_OPERATOR_PRINCIPAL,
                        "--principal",
                        VALID_OPERATOR_PRINCIPAL,
                        "--output-dir",
                        str(out_dir),
                    ]
                )
            self.assertNotEqual(code, 0)
            self.assertFalse(payload["ok"])
            self.assertIn("simulated I/O error on second file", payload["error"])
            self.assertEqual(list(out_dir.iterdir()), [])

    def test_systemd_unit_hardening_and_zero_secrets(self) -> None:
        unit_text = SERVICE_UNIT_PATH.read_text(encoding="utf-8")
        non_comment_lines = [
            line.strip()
            for line in unit_text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        active = "\n".join(non_comment_lines)

        required_directives = [
            "User=anvil-operator",
            "Group=anvil-operator",
            "Environment=HOME=/var/lib/anvil-bench/operator",
            "Environment=PI_ROAM_MODEL_CATALOG=disabled",
            "Environment=PI_ROAM_HOST=127.0.0.1",
            "Environment=PI_ROAM_PORT=8799",
            "Environment=ANVIL_CONNECT_SANDBOX_CONFIG_PATH=/etc/anvil-bench/operator/sandbox.json",
            "Environment=ANVIL_CONNECT_PUBKEY_PATH=/etc/pi/roam-proxy.pub",
            "Environment=ANVIL_EGRESS_SOCKET=/run/anvil-bench/egress/egress.sock",
            "Environment=ANVIL_STATE_SOCKET=/run/anvil-bench/operator/state.sock",
            "Environment=ANVIL_SWARM_SOCKET=/run/anvil-bench/operator/swarm.sock",
            "ExecStart=/opt/anvil-bench/node-v26.15.1/bin/node /opt/anvil-bench/pi-roam-1.11.0/bin/pi-roam server --host 127.0.0.1 --port 8799",
            "StateDirectory=anvil-bench/operator",
            "RuntimeDirectory=anvil-bench/operator",
            "NoNewPrivileges=true",
            "ProtectSystem=strict",
            "IPAddressDeny=any",
            "IPAddressAllow=localhost",
            "UMask=0077",
            "WantedBy=multi-user.target",
        ]
        for directive in required_directives:
            self.assertIn(directive, active, f"missing directive: {directive}")

        # Must never set PI_ROAM_MODEL_CATALOG to empty string (multiline-aware)
        self.assertNotRegex(active, r"(?m)^Environment=PI_ROAM_MODEL_CATALOG=\s*$")
        self.assertNotIn("User=root", active)
        self.assertNotIn("WantedBy=default.target", active)
        self.assertNotIn("ANVIL_BENCH_SANDBOX_CONFIG", unit_text)
        self.assertNotIn("ANVIL_BENCH_PUBLIC_KEY", unit_text)

        # Must never load gateway.env or embed literal secrets
        self.assertNotIn("gateway.env", active)
        self.assertNotIn("EnvironmentFile=", active)
        self.assertNotIn("acai1.", unit_text)
        self.assertNotIn("ari1.", unit_text)
        self.assertNotIn("BEGIN PRIVATE KEY", unit_text)
        self.assertNotIn("localhost:", unit_text)
        self.assertNotIn("http://localhost", unit_text)
        self.assertNotIn("https://localhost", unit_text)

    def test_fail_closed_when_config_and_admin_host_principal_both_omitted(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = pathlib.Path(tmpdir) / "must-not-be-created"
            proc = _run_cli(
                "--json",
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--output-dir",
                str(out_dir),
            )
            self.assertNotEqual(proc.returncode, 0)
            err_payload = json.loads(proc.stderr)
            self.assertFalse(err_payload["ok"])
            self.assertIn("--config", err_payload["error"])
            self.assertIn("--admin-host-principal", err_payload["error"])
            self.assertFalse(
                out_dir.exists(),
                "installer must fail closed before creating output_dir or writing files",
            )

        # Direct API call without admin_host_principal must also fail closed
        with self.assertRaises(operator_install.OperatorInstallError):
            operator_install.evaluate_track_a_pairing(
                VALID_OPERATOR_PRINCIPAL, role="admin"
            )

        # Empty or invalid --admin-host-principal must fail closed
        for bad_admin in (
            "",
            "operator",
            "human:short",
            "human:" + ("A" * 64),
            "bot:" + ("a" * 64),
            "human:" + ("a" * 64) + "\n",
        ):
            with self.subTest(admin_host_principal=bad_admin):
                proc_bad = _run_cli(
                    "--dry-run",
                    "--json",
                    "--admin-host-principal",
                    bad_admin,
                    "--principal",
                    VALID_OPERATOR_PRINCIPAL,
                )
                self.assertNotEqual(proc_bad.returncode, 0)
                self.assertFalse(json.loads(proc_bad.stderr)["ok"])

    def test_config_manifest_loads_and_validates_admin_host_principal(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = pathlib.Path(tmpdir)
            out_dir = tmp / "operator"

            # Valid manifest with identity.admin_host_principal succeeds
            manifest_ok = tmp / "manifest.json"
            manifest_ok.write_text(
                json.dumps(
                    {
                        "schema": "anvil-bench-manifest/v1",
                        "identity": {
                            "admin_host_principal": VALID_OPERATOR_PRINCIPAL,
                        },
                    }
                ),
                encoding="utf-8",
            )
            proc_ok = _run_cli(
                "--json",
                "--config",
                str(manifest_ok),
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--output-dir",
                str(out_dir),
            )
            self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stderr)
            self.assertTrue((out_dir / "sandbox.json").is_file())

            # Mismatch between --config and --admin-host-principal fails closed
            proc_mismatch = _run_cli(
                "--dry-run",
                "--json",
                "--config",
                str(manifest_ok),
                "--admin-host-principal",
                OTHER_ADMIN_PRINCIPAL,
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
            )
            self.assertNotEqual(proc_mismatch.returncode, 0)
            self.assertFalse(json.loads(proc_mismatch.stderr)["ok"])

            # Manifest missing identity.admin_host_principal fails closed before writing files
            manifest_missing = tmp / "manifest-missing.json"
            manifest_missing.write_text(
                json.dumps({"schema": "anvil-bench-manifest/v1", "identity": {}}),
                encoding="utf-8",
            )
            no_write_dir = tmp / "no-write"
            proc_missing = _run_cli(
                "--json",
                "--config",
                str(manifest_missing),
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--output-dir",
                str(no_write_dir),
            )
            self.assertNotEqual(proc_missing.returncode, 0)
            self.assertFalse(no_write_dir.exists())

            # Manifest with invalid principal format fails closed
            manifest_invalid = tmp / "manifest-invalid.json"
            manifest_invalid.write_text(
                json.dumps(
                    {
                        "schema": "anvil-bench-manifest/v1",
                        "identity": {"admin_host_principal": "human:not-64-hex"},
                    }
                ),
                encoding="utf-8",
            )
            proc_invalid = _run_cli(
                "--dry-run",
                "--json",
                "--config",
                str(manifest_invalid),
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
            )
            self.assertNotEqual(proc_invalid.returncode, 0)

            # Symlinked --config path refused fail-closed
            manifest_link = tmp / "manifest-link.json"
            os.symlink(manifest_ok, manifest_link)
            proc_link = _run_cli(
                "--dry-run",
                "--json",
                "--config",
                str(manifest_link),
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
            )
            self.assertNotEqual(proc_link.returncode, 0)
            self.assertIn("symlink", proc_link.stderr.lower())

    def test_rendered_service_unit_has_writable_dirs_home_egress_and_uds_wiring(
        self,
    ) -> None:
        proc = _run_cli(
            "--dry-run",
            "--json",
            "--admin-host-principal",
            VALID_OPERATOR_PRINCIPAL,
            "--principal",
            VALID_OPERATOR_PRINCIPAL,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        unit = payload["service_unit"]

        for expected in (
            "StateDirectory=anvil-bench/operator",
            "RuntimeDirectory=anvil-bench/operator",
            "Environment=HOME=/var/lib/anvil-bench/operator",
            "Environment=ANVIL_EGRESS_SOCKET=/run/anvil-bench/egress/egress.sock",
            "Environment=ANVIL_STATE_SOCKET=/run/anvil-bench/operator/state.sock",
            "Environment=ANVIL_SWARM_SOCKET=/run/anvil-bench/operator/swarm.sock",
            "ProtectSystem=strict",
        ):
            self.assertIn(expected, unit, f"rendered unit missing: {expected}")

        runtime = payload["pairing"]["runtime"]
        self.assertEqual(runtime["state_dir"], "/var/lib/anvil-bench/operator")
        self.assertEqual(runtime["runtime_dir"], "/run/anvil-bench/operator")
        self.assertEqual(runtime["egress_socket"], "/run/anvil-bench/egress/egress.sock")
        self.assertEqual(runtime["state_socket"], "/run/anvil-bench/operator/state.sock")
        self.assertEqual(runtime["swarm_socket"], "/run/anvil-bench/operator/swarm.sock")


if __name__ == "__main__":
    unittest.main()
