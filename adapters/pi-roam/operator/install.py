#!/usr/bin/env python3
"""Opt-in Track A host-native operator bench pairing installer (T306).

Packages the opt-in Track A isolated Node v26.15.1 operator bench setup:
- Strictly requires a valid ``identity.admin_host_principal`` matching
  ``^human:[0-9a-f]{64}$`` and ``role == "admin"`` (fail-closed otherwise).
- Renders ``sandbox.json`` matching ``contracts/sso-contract.v1.json`` with
  ``"admin_only": true`` and a validated ``https://`` public origin (rejecting
  ``localhost``).
- Configures an isolated Node ``v26.15.1`` binary path (leaving host default
  Node ``v24.20.0`` untouched), ``PI_ROAM_MODEL_CATALOG=disabled`` (never ``""``),
  loopback bind ``127.0.0.1:8799``, and marks Track A excluded from guest
  ``max_sandboxes`` capacity.
- Uses symlink-safe atomic writes, refuses to overwrite existing files without
  ``--force``, emits zero literal secrets, and writes zero files on ``--dry-run``.
"""

from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import os
import pathlib
import re
import secrets
import stat
import sys
import urllib.parse
from typing import Any

ISOLATED_NODE_VERSION = "v26.15.1"
HOST_DEFAULT_NODE_VERSION = "v24.20.0"
DEFAULT_NODE_BIN = "/opt/anvil-bench/node-v26.15.1/bin/node"
DEFAULT_PI_ROAM_BIN = "/opt/anvil-bench/pi-roam-1.11.0/bin/pi-roam"
DEFAULT_LISTEN_HOST = "127.0.0.1"
DEFAULT_LISTEN_PORT = 8799
DEFAULT_LISTEN_ADDR = f"{DEFAULT_LISTEN_HOST}:{DEFAULT_LISTEN_PORT}"
DEFAULT_SANDBOX_ID = "operator"
DEFAULT_USERNAME = "operator"
DEFAULT_PUBLIC_ORIGIN = "https://bench.example.test"
DEFAULT_OUTPUT_DIR = "/etc/anvil-bench/operator"
DEFAULT_STATE_DIR = "/var/lib/anvil-bench/operator"
DEFAULT_RUNTIME_DIR = "/run/anvil-bench/operator"
DEFAULT_EGRESS_SOCKET = "/run/anvil-bench/egress/egress.sock"
DEFAULT_STATE_SOCKET = "/run/anvil-bench/operator/state.sock"
DEFAULT_SWARM_SOCKET = "/run/anvil-bench/operator/swarm.sock"
MAX_CONFIG_BYTES = 1024 * 1024
PI_ROAM_MODEL_CATALOG = "disabled"
TRACK_NAME = "track-a"
COUNTS_AGAINST_MAX_SANDBOXES = False
EXCLUDED_FROM_MAX_SANDBOXES = True

SANDBOX_FILENAME = "sandbox.json"
SERVICE_FILENAME = "anvil-bench-operator.service"
PAIRING_FILENAME = "pairing.json"

PRINCIPAL_RE = re.compile(r"^human:[0-9a-f]{64}\Z")
SANDBOX_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+$")

FORBIDDEN_HOST_NODE_PATHS = frozenset(
    {
        "/bin/node",
        "/sbin/node",
        "/usr/bin/node",
        "/usr/sbin/node",
        "/usr/local/bin/node",
        "/usr/local/sbin/node",
    }
)

SERVICE_TEMPLATE_PATH = pathlib.Path(__file__).resolve().with_name(SERVICE_FILENAME)


class OperatorInstallError(ValueError):
    """Fail-closed validation or installation error."""


def load_admin_host_principal_from_config(config_path: str) -> str:
    """Load and validate identity.admin_host_principal from a bench manifest JSON file.

    Opens the manifest with O_NOFOLLOW to refuse symlink traversal and enforces
    a strict regular-file and size bound before parsing.
    """
    if not isinstance(config_path, str) or not config_path or not config_path.strip():
        raise OperatorInstallError(
            "Track A pairing denied: --config must be a non-empty file path"
        )
    if "\0" in config_path:
        raise OperatorInstallError(
            "Track A pairing denied: --config path must not contain NUL bytes"
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(config_path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise OperatorInstallError(
                f"Track A pairing denied: refusing symlink --config path: {config_path}"
            ) from exc
        raise OperatorInstallError(
            f"Track A pairing denied: failed to open --config {config_path}: {exc}"
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OperatorInstallError(
                f"Track A pairing denied: --config must be a regular file: {config_path}"
            )
        if st.st_size > MAX_CONFIG_BYTES:
            raise OperatorInstallError(
                f"Track A pairing denied: --config exceeds maximum size ({MAX_CONFIG_BYTES} bytes)"
            )
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise OperatorInstallError(
            f"Track A pairing denied: failed to read --config {config_path}: {exc}"
        ) from exc
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) > MAX_CONFIG_BYTES:
        raise OperatorInstallError(
            f"Track A pairing denied: --config exceeds maximum size ({MAX_CONFIG_BYTES} bytes)"
        )

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OperatorInstallError(
            f"Track A pairing denied: --config is not valid UTF-8 JSON: {exc}"
        ) from exc

    if not isinstance(data, dict):
        raise OperatorInstallError(
            "Track A pairing denied: --config must contain a JSON object"
        )

    identity = data.get("identity")
    if not isinstance(identity, dict):
        raise OperatorInstallError(
            "Track A pairing denied: --config is missing 'identity' object "
            "(Track A is opt-in and requires identity.admin_host_principal)"
        )

    principal = identity.get("admin_host_principal")
    if not isinstance(principal, str) or not PRINCIPAL_RE.fullmatch(principal):
        raise OperatorInstallError(
            "Track A pairing denied: identity.admin_host_principal in --config is unset or invalid "
            "(expected ^human:[0-9a-f]{64}$)"
        )
    return principal


def resolve_admin_host_principal(
    *,
    config_path: str | None = None,
    admin_host_principal: str | None = None,
) -> str:
    """Resolve and validate the required opt-in admin_host_principal fail-closed.

    Requires either ``--config`` (manifest with valid ``identity.admin_host_principal``)
    or an explicit non-empty ``--admin-host-principal`` matching ``^human:[0-9a-f]{64}$``.
    When both are provided, they must match exactly.
    """
    if config_path is None and admin_host_principal is None:
        raise OperatorInstallError(
            "Track A pairing denied: either --config or explicit non-empty "
            "--admin-host-principal is required (Track A is opt-in)"
        )

    config_principal: str | None = None
    if config_path is not None:
        config_principal = load_admin_host_principal_from_config(config_path)

    flag_principal: str | None = None
    if admin_host_principal is not None:
        if (
            not isinstance(admin_host_principal, str)
            or not admin_host_principal
            or not PRINCIPAL_RE.fullmatch(admin_host_principal)
        ):
            raise OperatorInstallError(
                "Track A pairing denied: --admin-host-principal is unset or invalid "
                "(expected ^human:[0-9a-f]{64}$)"
            )
        flag_principal = admin_host_principal

    if config_principal is not None and flag_principal is not None:
        if flag_principal != config_principal:
            raise OperatorInstallError(
                "Track A pairing denied: --admin-host-principal does not match "
                "identity.admin_host_principal in --config"
            )
        return config_principal

    resolved = config_principal if config_principal is not None else flag_principal
    assert resolved is not None
    return resolved


def evaluate_track_a_pairing(
    principal: str | None,
    *,
    role: str = "admin",
    admin_host_principal: str | None = None,
) -> str:
    """Enforce opt-in Track A host-native operator pairing fail-closed.

    Denies unset or malformed ``identity.admin_host_principal``, non-owner
    principals, and any role other than exact ``"admin"``.
    """
    if (
        not isinstance(admin_host_principal, str)
        or not admin_host_principal
        or not PRINCIPAL_RE.fullmatch(admin_host_principal)
    ):
        raise OperatorInstallError(
            "Track A pairing denied: identity.admin_host_principal is unset or invalid "
            "(expected ^human:[0-9a-f]{64}$)"
        )

    if not isinstance(principal, str) or not principal:
        raise OperatorInstallError(
            "Track A pairing denied: principal is unset "
            "(Track A is opt-in and requires identity.admin_host_principal)"
        )

    if not PRINCIPAL_RE.fullmatch(principal):
        raise OperatorInstallError(
            "Track A pairing denied: principal does not match ^human:[0-9a-f]{64}$"
        )

    if principal != admin_host_principal:
        raise OperatorInstallError(
            "Track A pairing denied: principal does not match configured "
            "identity.admin_host_principal (non-owner denied)"
        )

    if not isinstance(role, str) or role != "admin":
        raise OperatorInstallError(
            f"Track A pairing denied: role {role!r} is not 'admin'"
        )

    return principal


def validate_username(username: str) -> str:
    """Validate owner_username against contracts/sso-contract.v1.json."""
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        raise OperatorInstallError(
            "invalid owner_username: must be 1..64 safe ASCII identifier characters"
        )
    return username


def validate_sandbox_id(sandbox_id: str) -> str:
    """Validate sandbox_id against contracts/sso-contract.v1.json."""
    if not isinstance(sandbox_id, str) or not SANDBOX_ID_RE.match(sandbox_id):
        raise OperatorInstallError(
            "invalid sandbox_id: must be 1..48 lowercase ASCII identifier characters"
        )
    return sandbox_id


def validate_public_origin(origin: str) -> str:
    """Validate public_origin: must be https://, aligned with plugin/server.ts, and never localhost."""
    if not isinstance(origin, str) or not origin or origin != origin.strip():
        raise OperatorInstallError("public_origin must be a non-empty https:// URL")

    try:
        parsed = urllib.parse.urlsplit(origin)
    except ValueError as exc:
        raise OperatorInstallError(f"public_origin is not a valid URL: {exc}") from exc

    if parsed.scheme != "https":
        raise OperatorInstallError(
            f"public_origin must use https:// scheme, got {parsed.scheme!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise OperatorInstallError("public_origin must not contain userinfo credentials")
    if parsed.query or parsed.fragment:
        raise OperatorInstallError("public_origin must not contain query or fragment")
    if parsed.path not in ("", "/"):
        raise OperatorInstallError("public_origin must not contain a path component")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise OperatorInstallError("public_origin must include a valid hostname")
    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise OperatorInstallError("public_origin must not use localhost")

    try:
        port = parsed.port
    except ValueError as exc:
        raise OperatorInstallError(f"public_origin has invalid port: {exc}") from exc

    if port is not None and not (1 <= port <= 65535):
        raise OperatorInstallError(f"public_origin port out of range: {port}")

    if ":" in hostname:
        try:
            ipv6 = ipaddress.IPv6Address(hostname)
        except ValueError as exc:
            raise OperatorInstallError(
                f"public_origin has invalid IPv6 host: {exc}"
            ) from exc
        host_part = f"[{ipv6.compressed}]"
    else:
        host_part = hostname
    netloc = host_part if port is None or port == 443 else f"{host_part}:{port}"
    return f"https://{netloc}"


def validate_isolated_node_bin(node_bin: str) -> str:
    """Validate isolated Node v26.15.1 binary path without touching host Node v24.20.0."""
    if not isinstance(node_bin, str) or not node_bin:
        raise OperatorInstallError("node_bin must be a non-empty absolute path")
    if not SAFE_PATH_RE.match(node_bin):
        raise OperatorInstallError(
            "node_bin must be a clean absolute path without whitespace or shell metacharacters"
        )

    parts = pathlib.PurePosixPath(node_bin).parts
    if ".." in parts:
        raise OperatorInstallError("node_bin must not contain '..' traversal segments")

    normalized = str(pathlib.PurePosixPath(node_bin))
    if normalized in FORBIDDEN_HOST_NODE_PATHS:
        raise OperatorInstallError(
            f"node_bin {normalized!r} points to host default Node path; "
            f"must use an isolated Node {ISOLATED_NODE_VERSION} prefix "
            f"to leave host Node {HOST_DEFAULT_NODE_VERSION} untouched"
        )
    if HOST_DEFAULT_NODE_VERSION.lstrip("v") in normalized:
        raise OperatorInstallError(
            f"node_bin must not target host default Node {HOST_DEFAULT_NODE_VERSION}"
        )
    if pathlib.PurePosixPath(normalized).name != "node":
        raise OperatorInstallError("node_bin must point to a 'node' executable")
    return normalized


def validate_pi_roam_bin(pi_roam_bin: str) -> str:
    """Validate isolated pi-roam binary path."""
    if not isinstance(pi_roam_bin, str) or not pi_roam_bin:
        raise OperatorInstallError("pi_roam_bin must be a non-empty absolute path")
    if not SAFE_PATH_RE.match(pi_roam_bin):
        raise OperatorInstallError(
            "pi_roam_bin must be a clean absolute path without whitespace or shell metacharacters"
        )
    if ".." in pathlib.PurePosixPath(pi_roam_bin).parts:
        raise OperatorInstallError("pi_roam_bin must not contain '..' traversal segments")
    return str(pathlib.PurePosixPath(pi_roam_bin))


def render_sandbox_config(
    *,
    principal: str,
    username: str,
    public_origin: str,
    sandbox_id: str = DEFAULT_SANDBOX_ID,
) -> dict[str, Any]:
    """Render sandbox.json matching contracts/sso-contract.v1.json exactly."""
    return {
        "sandbox_id": sandbox_id,
        "owner_principal": principal,
        "owner_username": username,
        "public_origin": public_origin,
        "admin_only": True,
    }


def render_pairing_metadata(
    *,
    principal: str,
    username: str,
    public_origin: str,
    sandbox_id: str,
    node_bin: str,
    pi_roam_bin: str,
    output_dir: pathlib.Path,
) -> dict[str, Any]:
    """Render Track A operator pairing metadata (zero secrets)."""
    return {
        "schema": "anvil-bench-track-a-pairing/v1",
        "track": TRACK_NAME,
        "opt_in": True,
        "admin_only": True,
        "invites_disabled": True,
        "counts_against_max_sandboxes": COUNTS_AGAINST_MAX_SANDBOXES,
        "excluded_from_max_sandboxes": EXCLUDED_FROM_MAX_SANDBOXES,
        "identity": {
            "admin_host_principal": principal,
            "required_role": "admin",
            "owner_username": username,
            "sandbox_id": sandbox_id,
            "public_origin": public_origin,
        },
        "runtime": {
            "node_version": ISOLATED_NODE_VERSION,
            "node_bin": node_bin,
            "host_default_node_version": HOST_DEFAULT_NODE_VERSION,
            "host_default_node_untouched": True,
            "pi_roam_bin": pi_roam_bin,
            "pi_roam_model_catalog": PI_ROAM_MODEL_CATALOG,
            "listen_host": DEFAULT_LISTEN_HOST,
            "listen_port": DEFAULT_LISTEN_PORT,
            "listen_address": DEFAULT_LISTEN_ADDR,
            "upstream_url": f"http://{DEFAULT_LISTEN_ADDR}",
            "state_dir": DEFAULT_STATE_DIR,
            "runtime_dir": DEFAULT_RUNTIME_DIR,
            "egress_socket": DEFAULT_EGRESS_SOCKET,
            "state_socket": DEFAULT_STATE_SOCKET,
            "swarm_socket": DEFAULT_SWARM_SOCKET,
        },
        "paths": {
            "output_dir": str(output_dir),
            "sandbox_json": str(output_dir / SANDBOX_FILENAME),
            "service_unit": str(output_dir / SERVICE_FILENAME),
            "pairing_json": str(output_dir / PAIRING_FILENAME),
        },
    }


def _prefix_for_binary(binary_path: str) -> str:
    """Return the installation prefix for a .../bin/<exe> path."""
    p = pathlib.PurePosixPath(binary_path)
    if p.parent.name == "bin" and str(p.parent.parent) != "/":
        return str(p.parent.parent)
    return str(p.parent)


def render_service_unit(
    *,
    node_bin: str,
    pi_roam_bin: str,
    output_dir: pathlib.Path,
    public_origin: str,
) -> str:
    """Render the hardened systemd service unit from the packaged template."""
    template = SERVICE_TEMPLATE_PATH.read_text(encoding="utf-8")
    node_bin_dir = str(pathlib.PurePosixPath(node_bin).parent)
    pi_roam_bin_dir = str(pathlib.PurePosixPath(pi_roam_bin).parent)
    node_prefix = _prefix_for_binary(node_bin)
    pi_roam_prefix = _prefix_for_binary(pi_roam_bin)
    out_dir_str = str(output_dir)

    read_only_parts = [out_dir_str]
    for candidate in (node_prefix, pi_roam_prefix):
        if candidate not in read_only_parts:
            read_only_parts.append(candidate)

    replacements = {
        "Environment=PATH=/opt/anvil-bench/node-v26.15.1/bin:/opt/anvil-bench/pi-roam-1.11.0/bin:/usr/bin:/bin": (
            f"Environment=PATH={node_bin_dir}:{pi_roam_bin_dir}:/usr/bin:/bin"
        ),
        "Environment=ANVIL_CONNECT_SANDBOX_CONFIG_PATH=/etc/anvil-bench/operator/sandbox.json": (
            f"Environment=ANVIL_CONNECT_SANDBOX_CONFIG_PATH={out_dir_str}/{SANDBOX_FILENAME}"
        ),
        "Environment=ANVIL_BENCH_PUBLIC_ORIGIN=https://bench.example.test": (
            f"Environment=ANVIL_BENCH_PUBLIC_ORIGIN={public_origin}"
        ),
        (
            "ExecStart=/opt/anvil-bench/node-v26.15.1/bin/node "
            "/opt/anvil-bench/pi-roam-1.11.0/bin/pi-roam server --host 127.0.0.1 --port 8799"
        ): (
            f"ExecStart={node_bin} {pi_roam_bin} server "
            f"--host {DEFAULT_LISTEN_HOST} --port {DEFAULT_LISTEN_PORT}"
        ),
        "ReadOnlyPaths=/etc/anvil-bench/operator /opt/anvil-bench/node-v26.15.1 /opt/anvil-bench/pi-roam-1.11.0": (
            f"ReadOnlyPaths={' '.join(read_only_parts)}"
        ),
    }

    rendered = template
    for old, new in replacements.items():
        if old not in rendered:
            raise OperatorInstallError(
                f"service template is missing expected directive: {old}"
            )
        rendered = rendered.replace(old, new, 1)

    return rendered


def validate_output_dir(output_dir: str) -> pathlib.Path:
    """Validate output_dir is a clean absolute path with no traversal or systemd specifiers."""
    if not isinstance(output_dir, str) or not output_dir or output_dir != output_dir.strip():
        raise OperatorInstallError("output_dir must be a non-empty absolute path")
    if any(ch in output_dir for ch in ("\n", "\r", "\0", " ", "\t", "%")):
        raise OperatorInstallError(
            "output_dir must not contain whitespace, control characters, or '%' specifiers"
        )
    if "//" in output_dir:
        raise OperatorInstallError(
            f"output_dir must not contain '//' path segments, got {output_dir!r}"
        )
    posix_path = pathlib.PurePosixPath(output_dir)
    if not posix_path.is_absolute():
        raise OperatorInstallError(
            f"output_dir must be an absolute path (required for systemd ReadOnlyPaths=), got {output_dir!r}"
        )
    if ".." in posix_path.parts:
        raise OperatorInstallError("output_dir must not contain '..' traversal segments")
    if len(posix_path.parts) <= 1:
        raise OperatorInstallError("output_dir must not be '/'")
    return pathlib.Path(str(posix_path))


def _write_all(fd: int, data: bytes) -> None:
    """Write all bytes to a file descriptor, handling short writes."""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write returned 0 bytes")
        view = view[written:]


def _ensure_safe_output_dir(output_dir: pathlib.Path) -> int:
    """Walk from '/' with dir_fd + O_NOFOLLOW, creating missing dirs safely."""
    if not output_dir.is_absolute():
        raise OperatorInstallError(f"output_dir must be absolute: {output_dir}")

    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in output_dir.parts[1:]:
            try:
                next_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=cur_fd,
                )
            except FileNotFoundError:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
                next_fd = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=cur_fd,
                )
                os.fchmod(next_fd, 0o755)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    try:
                        st = os.lstat(part, dir_fd=cur_fd)
                    except OSError:
                        st = None
                    if exc.errno == errno.ELOOP or (
                        st is not None and stat.S_ISLNK(st.st_mode)
                    ):
                        raise OperatorInstallError(
                            f"refusing to traverse symlink component {part!r} in output_dir: {output_dir}"
                        ) from exc
                    raise OperatorInstallError(
                        f"output_dir component {part!r} is not a directory: {output_dir}"
                    ) from exc
                raise OperatorInstallError(
                    f"failed to safely open output directory {output_dir}: {exc}"
                ) from exc
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _write_files_safely(
    output_dir: pathlib.Path,
    files: dict[str, tuple[str, int]],
    *,
    force: bool,
) -> list[str]:
    """Write all files symlink-safely via staged temp files; refuse overwrite unless force=True."""
    dir_fd = _ensure_safe_output_dir(output_dir)
    written: list[str] = []
    try:
        # Pre-flight check every target before writing any file so partial
        # writes cannot occur when one target already exists or is a symlink.
        for filename in files:
            try:
                st = os.lstat(filename, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise OperatorInstallError(
                    f"refusing to write through symlink target: {output_dir / filename}"
                )
            if not stat.S_ISREG(st.st_mode):
                raise OperatorInstallError(
                    f"refusing to overwrite non-regular file: {output_dir / filename}"
                )
            if not force:
                raise OperatorInstallError(
                    f"refusing to overwrite existing file without --force: "
                    f"{output_dir / filename}"
                )

        staged: list[tuple[str, str]] = []
        try:
            # Stage, chmod, and fsync ALL temp files before publishing ANY target
            # so a failure on a later file never leaves earlier targets published.
            for filename, (content, mode) in files.items():
                data = content.encode("utf-8")
                tmp_name = f".{filename}.tmp.{secrets.token_hex(8)}"
                fd = os.open(
                    tmp_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    mode,
                    dir_fd=dir_fd,
                )
                staged.append((filename, tmp_name))
                try:
                    _write_all(fd, data)
                    os.fchmod(fd, mode)
                    os.fsync(fd)
                finally:
                    os.close(fd)

            # Publish all staged files after every temp file is durably written.
            published_non_force: list[str] = []
            try:
                for idx, (filename, tmp_name) in enumerate(staged):
                    if not force:
                        try:
                            os.link(
                                tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd
                            )
                        except FileExistsError as exc:
                            raise OperatorInstallError(
                                f"refusing to overwrite existing file without --force: "
                                f"{output_dir / filename}"
                            ) from exc
                        published_non_force.append(filename)
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    else:
                        try:
                            st = os.lstat(filename, dir_fd=dir_fd)
                        except FileNotFoundError:
                            st = None
                        if st is not None and stat.S_ISLNK(st.st_mode):
                            raise OperatorInstallError(
                                f"refusing to replace symlink target: {output_dir / filename}"
                            )
                        os.replace(
                            tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd
                        )
                    staged[idx] = (filename, "")
                    written.append(str(output_dir / filename))
            except Exception:
                for pub_name in published_non_force:
                    try:
                        os.unlink(pub_name, dir_fd=dir_fd)
                    except OSError:
                        pass
                raise
        finally:
            for _filename, tmp_name in staged:
                if tmp_name:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
    finally:
        os.close(dir_fd)

    return written


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="install.py",
        description=(
            "Opt-in Track A host-native operator bench pairing installer "
            "(isolated Node v26.15.1, admin_only: true, 127.0.0.1:8799)."
        ),
    )
    parser.add_argument(
        "--config",
        default=None,
        help=(
            "Path to bench manifest JSON file containing identity.admin_host_principal "
            "(required unless --admin-host-principal is explicitly provided)."
        ),
    )
    parser.add_argument(
        "--principal",
        default=None,
        help="Operator principal (must match ^human:[0-9a-f]{64}$).",
    )
    parser.add_argument(
        "--admin-host-principal",
        default=None,
        help=(
            "Explicit identity.admin_host_principal opt-in value matching "
            "^human:[0-9a-f]{64}$ (required unless --config is provided)."
        ),
    )
    parser.add_argument(
        "--role",
        default="admin",
        help="Caller role (Track A strictly requires 'admin'; 'member' is denied).",
    )
    parser.add_argument(
        "--username",
        default=DEFAULT_USERNAME,
        help=f"Operator username (default: {DEFAULT_USERNAME}).",
    )
    parser.add_argument(
        "--sandbox-id",
        default=DEFAULT_SANDBOX_ID,
        help=f"Track A sandbox_id (default: {DEFAULT_SANDBOX_ID}).",
    )
    parser.add_argument(
        "--public-origin",
        default=DEFAULT_PUBLIC_ORIGIN,
        help=f"Public https:// origin (default: {DEFAULT_PUBLIC_ORIGIN}; localhost forbidden).",
    )
    parser.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_DIR,
        help=f"Target directory for rendered files (default: {DEFAULT_OUTPUT_DIR}).",
    )
    parser.add_argument(
        "--node-bin",
        default=DEFAULT_NODE_BIN,
        help=(
            f"Isolated Node {ISOLATED_NODE_VERSION} binary path "
            f"(default: {DEFAULT_NODE_BIN}; leaves host Node {HOST_DEFAULT_NODE_VERSION} untouched)."
        ),
    )
    parser.add_argument(
        "--pi-roam-bin",
        default=DEFAULT_PI_ROAM_BIN,
        help=f"Isolated pi-roam binary path (default: {DEFAULT_PI_ROAM_BIN}).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Render config and unit in memory without writing any files.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing regular files (symlinks are still refused).",
    )
    return parser


def _run_install_args(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    """Execute the installer logic from parsed CLI args and return (exit_code, payload)."""
    try:
        resolved_admin_principal = resolve_admin_host_principal(
            config_path=args.config,
            admin_host_principal=args.admin_host_principal,
        )
        principal = evaluate_track_a_pairing(
            args.principal,
            role=args.role,
            admin_host_principal=resolved_admin_principal,
        )
        username = validate_username(args.username)
        sandbox_id = validate_sandbox_id(args.sandbox_id)
        public_origin = validate_public_origin(args.public_origin)
        node_bin = validate_isolated_node_bin(args.node_bin)
        pi_roam_bin = validate_pi_roam_bin(args.pi_roam_bin)
        output_dir = validate_output_dir(args.output_dir)

        sandbox_config = render_sandbox_config(
            principal=principal,
            username=username,
            public_origin=public_origin,
            sandbox_id=sandbox_id,
        )
        pairing_metadata = render_pairing_metadata(
            principal=principal,
            username=username,
            public_origin=public_origin,
            sandbox_id=sandbox_id,
            node_bin=node_bin,
            pi_roam_bin=pi_roam_bin,
            output_dir=output_dir,
        )
        service_unit = render_service_unit(
            node_bin=node_bin,
            pi_roam_bin=pi_roam_bin,
            output_dir=output_dir,
            public_origin=public_origin,
        )

        files_to_write: dict[str, tuple[str, int]] = {
            SANDBOX_FILENAME: (json.dumps(sandbox_config, indent=2) + "\n", 0o644),
            PAIRING_FILENAME: (json.dumps(pairing_metadata, indent=2) + "\n", 0o644),
            SERVICE_FILENAME: (service_unit, 0o644),
        }

        written_files: list[str] = []
        if not args.dry_run:
            written_files = _write_files_safely(
                output_dir, files_to_write, force=args.force
            )

        payload: dict[str, Any] = {
            "ok": True,
            "dry_run": bool(args.dry_run),
            "written_files": written_files,
            "sandbox": sandbox_config,
            "pairing": pairing_metadata,
            "service_unit": service_unit,
        }
        return 0, payload
    except (ValueError, OSError) as exc:
        return 1, {
            "ok": False,
            "dry_run": bool(args.dry_run),
            "error": str(exc),
        }


def run_install(argv: list[str] | None = None) -> tuple[int, dict[str, Any]]:
    """Parse CLI args once and execute the installer, returning (exit_code, payload)."""
    args = build_parser().parse_args(argv)
    return _run_install_args(args)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    code, payload = _run_install_args(args)

    if args.json:
        stream = sys.stdout if code == 0 else sys.stderr
        print(json.dumps(payload, indent=2), file=stream)
    elif code == 0:
        mode = "DRY-RUN (0 files written)" if payload["dry_run"] else "INSTALLED"
        print(
            f"[anvil-bench-operator] {mode}: sandbox_id={payload['sandbox']['sandbox_id']} "
            f"admin_only={payload['sandbox']['admin_only']} "
            f"listen={DEFAULT_LISTEN_ADDR} "
            f"node={payload['pairing']['runtime']['node_bin']} "
            f"PI_ROAM_MODEL_CATALOG={PI_ROAM_MODEL_CATALOG} "
            f"counts_against_max_sandboxes={COUNTS_AGAINST_MAX_SANDBOXES}"
        )
        for path in payload["written_files"]:
            print(f"  wrote {path}")
    else:
        print(f"error: {payload['error']}", file=sys.stderr)

    return code


if __name__ == "__main__":
    raise SystemExit(main())
