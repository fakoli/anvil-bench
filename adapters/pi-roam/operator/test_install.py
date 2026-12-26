"""Unit tests for opt-in Track A host-native operator bench pairing (T306)."""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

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
        self.assertEqual(
            sandbox["public_origin"], schema["properties"]["public_origin"]["const"]
        )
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
            "not-a-url",
        ]
        for origin in bad_origins:
            with self.subTest(origin=origin):
                proc = _run_cli(
                    "--dry-run",
                    "--json",
                    "--principal",
                    VALID_OPERATOR_PRINCIPAL,
                    "--public-origin",
                    origin,
                )
                self.assertNotEqual(proc.returncode, 0)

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

            sandbox_data = json.loads(sandbox_path.read_text(encoding="utf-8"))
            self.assertIs(sandbox_data["admin_only"], True)
            self.assertEqual(sandbox_data["owner_username"], "operator")

            # Second install without --force MUST fail closed and leave files untouched
            proc2 = _run_cli(
                "--json",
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
                "--principal",
                VALID_OPERATOR_PRINCIPAL,
                "--output-dir",
                str(link_dir / "nested-child"),
            )
            self.assertNotEqual(proc_nested.returncode, 0)
            self.assertIn("symlink", proc_nested.stderr.lower())
            self.assertEqual(list(real_dir.iterdir()), [])

            # Symlinked target file (dangling or pointing elsewhere) refused even with --force
            victim = tmp / "victim.txt"
            victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
            target_dir = tmp / "target"
            target_dir.mkdir()
            os.symlink(victim, target_dir / "sandbox.json")

            proc_file = _run_cli(
                "--json",
                "--force",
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

    def test_systemd_unit_hardening_and_zero_secrets(self) -> None:
        unit_text = SERVICE_UNIT_PATH.read_text(encoding="utf-8")
        non_comment_lines = [
            line.strip()
            for line in unit_text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        active = "\n".join(non_comment_lines)

        required_directives = [
            "Environment=PI_ROAM_MODEL_CATALOG=disabled",
            "Environment=PI_ROAM_HOST=127.0.0.1",
            "Environment=PI_ROAM_PORT=8799",
            "ExecStart=/opt/anvil-bench/node-v26.15.1/bin/node /opt/anvil-bench/pi-roam-1.11.0/bin/pi-roam server --host 127.0.0.1 --port 8799",
            "NoNewPrivileges=true",
            "ProtectSystem=strict",
            "IPAddressDeny=any",
            "IPAddressAllow=localhost",
            "UMask=0077",
        ]
        for directive in required_directives:
            self.assertIn(directive, active, f"missing directive: {directive}")

        # Must never set PI_ROAM_MODEL_CATALOG to empty string
        self.assertNotRegex(active, r"PI_ROAM_MODEL_CATALOG=\s*$")

        # Must never load gateway.env or embed literal secrets
        self.assertNotIn("gateway.env", active)
        self.assertNotIn("EnvironmentFile=", active)
        self.assertNotIn("acai1.", unit_text)
        self.assertNotIn("ari1.", unit_text)
        self.assertNotIn("BEGIN PRIVATE KEY", unit_text)
        self.assertNotIn("localhost:", unit_text)
        self.assertNotIn("http://localhost", unit_text)
        self.assertNotIn("https://localhost", unit_text)


if __name__ == "__main__":
    unittest.main()
