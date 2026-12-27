#!/usr/bin/env python3
"""Deterministic release packager for Anvil Bench.

Builds ./cmd/anvil-bench (or packages a pre-built --binary), stages canonical
deployment assets (deploy/systemd/*, deploy/caddy/*, deploy/cloudflare/*,
contracts/*) after verifying strict public-safe hygiene, produces a
reproducible .tar.gz archive, and writes SHA256SUMS.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
TARGET_IDENT_RE = re.compile(r"^[a-z0-9_]{2,16}$")

# Patterns are assembled from fragments so this script never matches itself.
HYGIENE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("personal path", re.compile(r"/ho" + r"me/[A-Za-z0-9_.-]+")),
    ("workspace path", re.compile(r"/da" + r"ta/work" + r"spaces/")),
    ("private org", re.compile(r"(?i)fakoli" + r"-lab")),
    ("tailnet host", re.compile(r"(?i)\b[a-z0-9-]+\.ts" + r"\.net\b")),
    (
        "tailnet ip",
        re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
    ),
    ("localhost url", re.compile(r"(?i)(?:https?|wss?)://local" + r"host\b")),
    (
        "credential",
        re.compile(
            r"(?:gh[pousr]_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{32,}|AKIA[0-9A-Z]{16}"
            r"|-----BEGIN [A-Z ]*PRIVATE " + r"KEY-----|xox[baprs]-[A-Za-z0-9-]{10,})"
        ),
    ),
)

SYNTHETIC_RE = re.compile(
    r"(?i)\b(?:[a-z0-9-]+\.)*example\.ts" + r"\.net\b|\b100\.64\.0\.(?:10\b|0/10)"
)

STAGED_ASSET_DIRS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("deploy/systemd", (".service", ".timer", ".sysusers", ".tmpfiles")),
    ("deploy/caddy", (".md", ".caddy", ".Caddyfile", ".json")),
    ("deploy/cloudflare", (".md", ".yml", ".yaml", ".json")),
    ("contracts", (".json",)),
)


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _scan_text_hygiene(rel_path: str, raw: bytes) -> list[str]:
    if b"\x00" in raw:
        return []
    text = raw.decode("utf-8", errors="replace")
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        cleaned = SYNTHETIC_RE.sub("", line)
        for rule_name, pattern in HYGIENE_RULES:
            if pattern.search(cleaned):
                findings.append(f"{rel_path}:{lineno}: {rule_name}")
    return findings


def _detect_go_platform() -> tuple[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().endswith("_API_KEY")
    }
    proc = subprocess.run(
        ["go", "env", "GOOS", "GOARCH"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if len(lines) != 2:
        raise RuntimeError(f"unexpected `go env GOOS GOARCH` output: {proc.stdout!r}")
    return lines[0], lines[1]


def _build_binary(dest: pathlib.Path, goos: str, goarch: str) -> None:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().endswith("_API_KEY")
    }
    env["CGO_ENABLED"] = "0"
    env["GOOS"] = goos
    env["GOARCH"] = goarch
    subprocess.run(
        [
            "go",
            "build",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags=-s -w",
            "-o",
            str(dest),
            "./cmd/anvil-bench",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
    )
    os.chmod(dest, 0o755)


def _collect_asset_files(repo_root: pathlib.Path) -> list[tuple[pathlib.Path, str]]:
    collected: list[tuple[pathlib.Path, str]] = []
    for rel_dir, allowed_exts in STAGED_ASSET_DIRS:
        abs_dir = repo_root / rel_dir
        if not abs_dir.is_dir():
            raise FileNotFoundError(f"missing required release asset directory: {rel_dir}")
        found_in_dir = 0
        for child in sorted(abs_dir.iterdir(), key=lambda p: p.name):
            if child.is_symlink():
                raise ValueError(f"refusing symlinked release asset: {child.relative_to(repo_root)}")
            if not child.is_file():
                continue
            if child.suffix == ".go":
                continue
            if allowed_exts and child.suffix not in allowed_exts and child.name != "Caddyfile":
                continue
            rel = child.relative_to(repo_root).as_posix()
            collected.append((child, rel))
            found_in_dir += 1
        if found_in_dir == 0:
            raise FileNotFoundError(f"no release assets found in {rel_dir}")
    collected.sort(key=lambda item: item[1])
    return collected


def _write_reproducible_tarball(
    archive_path: pathlib.Path,
    prefix: str,
    entries: list[tuple[pathlib.Path, str, int]],
    mtime: int,
) -> None:
    tmp_path = archive_path.with_name(f".{archive_path.name}.tmp-{os.getpid()}")
    try:
        with tmp_path.open("wb") as raw_out:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=mtime) as gz_out:
                with tarfile.open(fileobj=gz_out, mode="w", format=tarfile.GNU_FORMAT) as tf:
                    dirs_added: set[str] = set()

                    def ensure_dir(rel_dir: str) -> None:
                        parts = pathlib.PurePosixPath(rel_dir).parts
                        cur = ""
                        for part in parts:
                            cur = f"{cur}/{part}" if cur else part
                            if cur in dirs_added:
                                continue
                            ti = tarfile.TarInfo(name=cur)
                            ti.type = tarfile.DIRTYPE
                            ti.mode = 0o755
                            ti.uid = 0
                            ti.gid = 0
                            ti.uname = "root"
                            ti.gname = "root"
                            ti.mtime = mtime
                            tf.addfile(ti)
                            dirs_added.add(cur)

                    ensure_dir(prefix)
                    for src_path, rel_path, mode in sorted(entries, key=lambda e: e[1]):
                        arc_name = f"{prefix}/{rel_path}"
                        parent = pathlib.PurePosixPath(arc_name).parent.as_posix()
                        ensure_dir(parent)
                        with src_path.open("rb") as fh:
                            ti = tarfile.TarInfo(name=arc_name)
                            ti.type = tarfile.REGTYPE
                            ti.size = os.fstat(fh.fileno()).st_size
                            ti.mode = mode
                            ti.uid = 0
                            ti.gid = 0
                            ti.uname = "root"
                            ti.gname = "root"
                            ti.mtime = mtime
                            tf.addfile(ti, fh)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, archive_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def package_release(
    *,
    version: str,
    output_dir: pathlib.Path,
    binary: pathlib.Path | None,
    goos: str | None,
    goarch: str | None,
    source_date_epoch: int,
    repo_root: pathlib.Path = REPO_ROOT,
) -> dict[str, Any]:
    if not VERSION_RE.match(version):
        raise ValueError(f"invalid release version {version!r}")

    if goos is None or goarch is None:
        det_os, det_arch = _detect_go_platform()
        goos = goos or det_os
        goarch = goarch or det_arch

    if not TARGET_IDENT_RE.match(goos) or not TARGET_IDENT_RE.match(goarch):
        raise ValueError(f"invalid target platform {goos!r}/{goarch!r}")

    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    asset_files = _collect_asset_files(repo_root)
    hygiene_findings: list[str] = []
    for src_path, rel_path in asset_files:
        hygiene_findings.extend(_scan_text_hygiene(rel_path, src_path.read_bytes()))
    if hygiene_findings:
        joined = "\n  - ".join(hygiene_findings)
        raise ValueError(f"public-safe hygiene check failed:\n  - {joined}")

    prefix = f"anvil-bench-{version}-{goos}-{goarch}"
    archive_name = f"{prefix}.tar.gz"
    archive_path = output_dir / archive_name

    with tempfile.TemporaryDirectory(prefix="ab-release-") as tmp:
        tmp_root = pathlib.Path(tmp)
        staged_bin = tmp_root / "anvil-bench"
        if binary is not None:
            bin_src = binary.resolve()
            if binary.is_symlink() or not bin_src.is_file():
                raise ValueError(f"--binary must be a regular non-symlink file: {binary}")
            shutil.copyfile(bin_src, staged_bin)
            os.chmod(staged_bin, 0o755)
        else:
            _build_binary(staged_bin, goos, goarch)

        entries: list[tuple[pathlib.Path, str, int]] = [
            (staged_bin, "bin/anvil-bench", 0o755),
        ]
        for src_path, rel_path in asset_files:
            entries.append((src_path, rel_path, 0o644))

        _write_reproducible_tarball(archive_path, prefix, entries, source_date_epoch)

    archive_sha = _sha256_file(archive_path)
    sums_path = output_dir / "SHA256SUMS"
    sums_tmp = output_dir / f".SHA256SUMS.tmp-{os.getpid()}"
    sums_content = f"{archive_sha}  {archive_name}\n"
    try:
        sums_tmp.write_text(sums_content, encoding="utf-8")
        os.chmod(sums_tmp, 0o644)
        os.replace(sums_tmp, sums_path)
    finally:
        if sums_tmp.exists():
            sums_tmp.unlink(missing_ok=True)

    return {
        "ok": True,
        "version": version,
        "goos": goos,
        "goarch": goarch,
        "source_date_epoch": source_date_epoch,
        "archive": str(archive_path),
        "archive_name": archive_name,
        "sha256": archive_sha,
        "sha256sums": str(sums_path),
        "files": [rel for _, rel, _ in sorted(entries, key=lambda e: e[1])],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build and package a deterministic, public-safe Anvil Bench release tarball and SHA256SUMS."
    )
    parser.add_argument("--version", default="0.1.0-dev", help="Release version tag (default: 0.1.0-dev)")
    parser.add_argument("--output-dir", default="dist/release", help="Output directory for tarball and SHA256SUMS")
    parser.add_argument("--binary", default="", help="Optional pre-built anvil-bench binary to package instead of invoking go build")
    parser.add_argument("--goos", default="", help="Target GOOS (defaults to `go env GOOS`)")
    parser.add_argument("--goarch", default="", help="Target GOARCH (defaults to `go env GOARCH`)")
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        default=int(os.environ.get("SOURCE_DATE_EPOCH", "1700000000")),
        help="Deterministic Unix timestamp for archive headers (default: SOURCE_DATE_EPOCH or 1700000000)",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")

    args = parser.parse_args(argv)
    try:
        result = package_release(
            version=args.version,
            output_dir=pathlib.Path(args.output_dir),
            binary=pathlib.Path(args.binary) if args.binary else None,
            goos=args.goos or None,
            goarch=args.goarch or None,
            source_date_epoch=args.source_date_epoch,
        )
    except Exception as exc:  # noqa: BLE001
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        else:
            print(f"package_release.py: error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"Packaged {result['archive_name']} ({len(result['files'])} files)")
        print(f"  Archive:    {result['archive']}")
        print(f"  SHA256SUMS: {result['sha256sums']}")
        print(f"  SHA256:     {result['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
