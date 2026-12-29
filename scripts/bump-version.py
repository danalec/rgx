#!/usr/bin/env python3
"""bump-version.py -- set all published workspace crates and installers to one version.

Updates `[package].version` on published manifests, workspace crate version
requirements across manifests, `Cargo.lock`, and the `rgx-v<version>` default
tag in `install.sh` and `install.ps1`. Packages marked `publish = false` keep
their existing package version (`0.0.0`).

Usage:
    python3 scripts/bump-version.py 0.7.0
    python3 scripts/bump-version.py --check 0.7.0
"""

from __future__ import annotations

import argparse
import io
import os
import re
import subprocess
import sys
from pathlib import Path

PACKAGE_VERSION = re.compile(r'^(version\s*=\s*)"([^"]+)"', re.MULTILINE)

DEPENDENCY = re.compile(
    r'^(?P<head>\s*(?P<name>[A-Za-z0-9_-]+)\s*=\s*\{[^}]*?version\s*=\s*)"(?P<version>[^"]+)"',
    re.MULTILINE,
)

INSTALLER_TAG = {
    "install.sh": [
        re.compile(r'(?m)^(version=")rgx-v[0-9]+\.[0-9]+\.[0-9]+(")$'),
    ],
    "install.ps1": [
        re.compile(
            r"(?m)^(\s*\[string\]\$Version\s*=\s*')rgx-v[0-9]+\.[0-9]+\.[0-9]+('.*)$"
        ),
    ],
}


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def manifests(root: Path) -> list[Path]:
    """Return all Cargo.toml manifests in the repo, skipping target/ and nested git checkouts."""
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        rel = here.relative_to(root).as_posix()
        if rel == ".":
            rel = ""
        if rel and (here / ".git").exists():
            # A checkout of its own: the tree is not this one.
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in ("target", ".git")]
        if "Cargo.toml" in filenames:
            out.append(here / "Cargo.toml")
    return sorted(out)


def read(manifest: Path) -> str:
    with io.open(manifest, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


def is_published(manifest: Path) -> bool:
    return not re.search(r"^publish\s*=\s*false", read(manifest), re.MULTILINE)


def package_name(manifest: Path) -> str | None:
    m = re.search(r'^\s*name\s*=\s*"([^"]+)"', read(manifest), re.MULTILINE)
    return m.group(1) if m else None


def our_packages(root: Path) -> set[str]:
    names: set[str] = set()
    for manifest in manifests(root):
        name = package_name(manifest)
        if name and is_published(manifest):
            names.add(name)
    return names


def rewrite(
    text: str, version: str, ours: set[str], packages: bool = True
) -> tuple[str, int, int]:
    packages_changed = 0
    dependencies = 0

    def package(m: re.Match[str]) -> str:
        nonlocal packages_changed
        packages_changed += 1
        return f'{m.group(1)}"{version}"'

    def dependency(m: re.Match[str]) -> str:
        nonlocal dependencies
        if m.group("name") not in ours:
            return m.group(0)
        dependencies += 1
        return f'{m.group("head")}"{version}"'

    out = text
    if packages:
        out = PACKAGE_VERSION.sub(package, out, count=1)
    out = DEPENDENCY.sub(dependency, out)
    return out, packages_changed, dependencies


def rewrite_installer(path: Path, version: str, write: bool) -> bool:
    if not path.is_file():
        return False
    patterns = INSTALLER_TAG.get(path.name)
    if not patterns:
        return False
    text = read(path)
    out = text
    count = 0

    def with_tag(m: re.Match[str]) -> str:
        tail = m.group(2) if m.lastindex and m.lastindex >= 2 else ""
        return m.group(1) + "rgx-v" + version + tail

    for pattern in patterns:
        out, hits = pattern.subn(with_tag, out)
        count += hits
    if count == 0 or out == text:
        return False
    if write:
        with io.open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(out)
        print(f"  changed {path.name} (installer tag -> rgx-v{version})")
    else:
        print(f"  would change {path.name} (installer tag -> rgx-v{version})")
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("version", help="the version every crate of ours carries")
    ap.add_argument(
        "--check",
        action="store_true",
        help="say what would change, and change nothing",
    )
    args = ap.parse_args()

    version = args.version
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        print(
            f"bump-version: {version} is not a version of three numbers",
            file=sys.stderr,
        )
        return 2

    root = repo_root()
    ours = our_packages(root)
    changed: list[str] = []
    manifests_changed = 0
    for manifest in manifests(root):
        published = is_published(manifest)
        text = read(manifest)
        out, packages, dependencies = rewrite(
            text, version, ours, packages=published
        )
        if out == text:
            continue
        rel = manifest.relative_to(root).as_posix()
        changed.append(rel)
        manifests_changed += 1
        if args.check:
            print(f"  would change {rel} ({packages} package, {dependencies} requirement)")
            continue
        with io.open(manifest, "w", encoding="utf-8", newline="") as handle:
            handle.write(out)
        print(f"  changed {rel} ({packages} package, {dependencies} requirement)")

    # The installers name the release they install, and that name is the
    # tree's version -- the same one the manifests carry.
    for name in sorted(INSTALLER_TAG):
        installer = root / name
        if rewrite_installer(installer, version, write=not args.check):
            changed.append(name)

    if not changed:
        print("bump-version: nothing to change")
        return 0
    if args.check:
        print(f"bump-version: {len(changed)} file(s) would change")
        return 0

    if manifests_changed:
        # The lockfile is cargo's own record of the tree, and the tree just
        # changed: `cargo update --workspace` rewrites the members' entries
        # and leaves every other dependency alone.
        lock = subprocess.run(
            ["cargo", "update", "--workspace", "--offline"],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        if lock.returncode != 0:
            print("bump-version: the lockfile could not be refreshed", file=sys.stderr)
            print(lock.stderr.strip()[:800], file=sys.stderr)
            return 1
    print(f"bump-version: {len(changed)} file(s) at {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
