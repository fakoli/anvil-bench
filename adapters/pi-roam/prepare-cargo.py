#!/usr/bin/env python3
"""Seed a Bench registry from locked, cached crates.io packages without running repository code."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import tomllib


def index_path(name):
    name = name.lower()
    if len(name) <= 2:
        return Path(str(len(name)), name)
    if len(name) == 3:
        return Path("3", name[0], name)
    return Path(name[:2], name[2:4], name)


def copy_entry(target, data):
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as temp:
        temp.write(data)
    os.replace(temp.name, target)


def prepare(lock, cargo_home, root):
    registry = "index.crates.io-1949cf8c6b5b557f"
    source = cargo_home / "registry"
    output = root / ".bench-cargo" / "registry"
    packages = tomllib.loads(lock.read_text())["package"]
    count = 0
    for package in packages:
        if "source" not in package:
            continue
        name, version = package["name"], package["version"]
        if (package["source"] != "registry+https://github.com/rust-lang/crates.io-index"
                or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name)
                or not re.fullmatch(r"[a-zA-Z0-9.+-]{1,120}", version)):
            raise ValueError("Only locked crates.io dependencies are supported")
        archive = Path("cache", registry, f"{name}-{version}.crate")
        index = Path("index", registry, ".cache", index_path(name))
        data = (source / archive).read_bytes()
        checksum = hashlib.sha256(data).hexdigest()
        metadata = (source / index).read_bytes()
        records = [json.loads(record) for record in metadata.split(b"\0") if record.startswith(b"{")]
        if checksum != package.get("checksum") or not any(
            row["vers"] == version and row["cksum"] == checksum for row in records
        ):
            raise ValueError(f"Checksum mismatch for {name} {version}")
        copy_entry(output / archive, data)
        copy_entry(output / index, metadata)
        count += 1
    copy_entry(output / "index" / registry / "config.json", b'{"dl":"https://static.crates.io/crates"}')
    print(f"Prepared {count} locked crates for offline tests.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lock", type=Path)
    parser.add_argument("projects_root", type=Path)
    parser.add_argument("--cargo-home", type=Path, default=Path(os.environ.get("CARGO_HOME", "~/.cargo")).expanduser())
    args = parser.parse_args()
    prepare(args.lock, args.cargo_home, args.projects_root)
