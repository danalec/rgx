#!/usr/bin/env python3
"""Stage 2 release sync: update local digests/manifests and push downstream channels."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

REPO = "danalec/rgx"
BASE_URL = f"https://github.com/{REPO}/releases/download"

UNIX_ASSETS = {
    "gnu": "{tag}-x86_64-linux-gnu.tar.gz",
    "musl": "{tag}-x86_64-linux-musl.tar.gz",
    "avx2": "{tag}-avx2-linux.tar.gz",
    "znver4": "{tag}-znver4-linux.tar.gz",
    "arm64-gnu": "{tag}-aarch64-linux.tar.gz",
    "arm64-musl": "{tag}-aarch64-linux-musl.tar.gz",
    "macos-arm64": "{tag}-aarch64-macos.tar.gz",
    "macos-x64": "{tag}-x86_64-macos.tar.gz",
    "freebsd": "{tag}-x86_64-freebsd.tar.gz",
}

WIN_ASSETS = {
    "x64": "{tag}-x86_64-windows.zip",
    "avx2": "{tag}-avx2-windows.zip",
    "znver4": "{tag}-znver4-windows.zip",
    "arm64": "{tag}-aarch64-windows.zip",
}

MSI_ASSETS = {
    "x64": "rgx-{ver}-x86_64.msi",
    "arm64": "rgx-{ver}-aarch64.msi",
}

MSI_PRODUCT_SPECS = {
    "x64": ("3F8C2A14-9D5E-4B67-A812-6E4F9C0B3D25", "rgx-machine"),
    "arm64": ("7A4E91C3-2B8F-4D56-9E03-8C1A5F7E2B49", "rgx-machine-aarch64"),
}

HOMEBREW_ASSETS = [
    "{tag}-aarch64-macos.tar.gz",
    "{tag}-x86_64-macos.tar.gz",
    "{tag}-aarch64-linux.tar.gz",
    "{tag}-x86_64-linux-gnu.tar.gz",
]

FLAKE_ASSETS = [
    "{tag}-x86_64-linux-gnu.tar.gz",
    "{tag}-aarch64-linux.tar.gz",
    "{tag}-aarch64-macos.tar.gz",
    "{tag}-avx2-linux.tar.gz",
    "{tag}-znver4-linux.tar.gz",
    "{tag}-x86_64-linux-musl.tar.gz",
    "{tag}-aarch64-linux-musl.tar.gz",
]

AUR_PACKAGES = {
    "rgx-search-bin": "{tag}-x86_64-linux-gnu.tar.gz",
    "rgx-search-avx2-bin": "{tag}-avx2-linux.tar.gz",
    "rgx-search-znver4-bin": "{tag}-znver4-linux.tar.gz",
}

AUR_PROVIDES = {
    "rgx-search-bin": ("rgx",),
    "rgx-search-avx2-bin": ("rgx", "rgx-search-bin"),
    "rgx-search-znver4-bin": ("rgx", "rgx-search-bin"),
}

AUR_COMPAT_PKG = "rgx-ripgrep-compat"


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def read_cargo_version(root: Path) -> str:
    text = (root / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
    if not m:
        raise RuntimeError("could not find version in Cargo.toml")
    return m.group(1)


def digests_for(path: Path) -> tuple[str, str, str]:
    raw = hashlib.sha256(path.read_bytes()).digest()
    hex_lower = raw.hex()
    sri = "sha256-" + base64.b64encode(raw).decode("ascii")
    return hex_lower.upper(), hex_lower, sri


def load_asset_digests(dist: Path, tag: str, ver: str) -> dict[str, tuple[str, str, str]]:
    names = set()
    for tpl in list(UNIX_ASSETS.values()) + list(WIN_ASSETS.values()) + list(MSI_ASSETS.values()):
        names.add(tpl.format(tag=tag, ver=ver))
    out: dict[str, tuple[str, str, str]] = {}
    for name in sorted(names):
        p = dist / name
        if not p.is_file():
            raise FileNotFoundError(f"missing release asset: {p}")
        out[name] = digests_for(p)
    return out


def sub_checked(pattern: str, repl: str, text: str, label: str, flags: int = 0) -> str:
    new_text, count = re.subn(pattern, repl, text, flags=flags)
    if count != 1:
        raise RuntimeError(f"expected 1 match for {label}, matched {count}")
    return new_text


def render_install_sh(text: str, tag: str, digests: dict[str, tuple[str, str, str]]) -> str:
    text = sub_checked(r'(?m)^version="rgx-v[^"]+"$', f'version="{tag}"', text, "install.sh version")
    for chan, tpl in UNIX_ASSETS.items():
        upper, _, _ = digests[tpl.format(tag=tag)]
        pat = rf'(?m)^(\s*{re.escape(chan)}\)\s*echo\s+")([A-F0-9]{{64}})("\s*;;)$'
        text = sub_checked(pat, rf"\g<1>{upper}\g<3>", text, f"install.sh {chan}")
    return text


def render_install_ps1(text: str, tag: str, digests: dict[str, tuple[str, str, str]]) -> str:
    text = sub_checked(
        r"(?m)^(\s*\[string\]\$Version\s*=\s*')rgx-v[^']+('.*)$",
        rf"\g<1>{tag}\g<2>",
        text,
        "install.ps1 version",
    )
    for chan, tpl in WIN_ASSETS.items():
        upper, _, _ = digests[tpl.format(tag=tag)]
        pat = rf"(?m)^(\s*'{re.escape(chan)}'\s*\{{\s*')([A-F0-9]{{64}})('\s*\}})$"
        text = sub_checked(pat, rf"\g<1>{upper}\g<3>", text, f"install.ps1 {chan}")
    return text


def render_formula(text: str, tag: str, ver: str, digests: dict[str, tuple[str, str, str]]) -> str:
    text = sub_checked(r'(?m)^(\s*version\s+)"[^"]+"$', rf'\g<1>"{ver}"', text, "Formula version")
    for tpl in HOMEBREW_ASSETS:
        fname = tpl.format(tag=tag)
        _, lower, _ = digests[fname]
        suffix = fname[len(tag) :]
        url_pat = (
            rf'(?m)^(\s*url\s+)"https://github\.com/{re.escape(REPO)}/releases/download/rgx-v[^/]+/rgx-v[^"]+{re.escape(suffix)}"'
            r'(\n\s*sha256\s+)"[0-9a-f]{64}"$'
        )
        new_url = f"{BASE_URL}/{tag}/{fname}"
        text = sub_checked(url_pat, rf'\g<1>"{new_url}"\g<2>"{lower}"', text, f"Formula {suffix}")
    return text


def render_flake(text: str, tag: str, ver: str, digests: dict[str, tuple[str, str, str]]) -> str:
    text = sub_checked(r'(?m)^(\s*version\s*=\s*)"[^"]+";$', rf'\g<1>"{ver}";', text, "flake.nix version")
    for tpl in FLAKE_ASSETS:
        fname = tpl.format(tag=tag)
        _, _, sri = digests[fname]
        suffix = fname[len(tag) :]
        pat = (
            rf'(?m)(file\s*=\s*"rgx-v\$\{{version\}}{re.escape(suffix)}";\n\s*hash\s*=\s*)"sha256-[^"]+";'
        )
        text = sub_checked(pat, rf'\g<1>"{sri}";', text, f"flake.nix {suffix}")
    return text


def msi_product_code(ver: str, arch: str) -> str:
    # Matches packaging/msi/msi-product-code.ps1 (.NET [guid] reads raw SHA-1 bytes as bytes_le).
    ns_str, prefix = MSI_PRODUCT_SPECS[arch]
    raw = uuid.UUID(ns_str).bytes + f"{prefix}/{ver}".encode("utf-8")
    h = bytearray(hashlib.sha1(raw).digest()[:16])
    h[6] = (h[6] & 0x0F) | 0x50
    h[8] = (h[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes_le=bytes(h))).upper()


def render_winget(
    ver_text: str,
    loc_text: str,
    inst_text: str,
    tag: str,
    ver: str,
    digests: dict[str, tuple[str, str, str]],
    release_date: str | None = None,
) -> tuple[str, str, str]:
    ver_text = sub_checked(r"(?m)^(PackageVersion:\s*).*$", rf"\g<1>{ver}", ver_text, "winget version PackageVersion")
    loc_text = sub_checked(r"(?m)^(PackageVersion:\s*).*$", rf"\g<1>{ver}", loc_text, "winget locale PackageVersion")
    loc_text = sub_checked(
        r"(?m)^(ReleaseNotesUrl:\s*).*$",
        rf"\g<1>https://github.com/{REPO}/releases/tag/{tag}",
        loc_text,
        "winget ReleaseNotesUrl",
    )

    inst_text = sub_checked(r"(?m)^(PackageVersion:\s*).*$", rf"\g<1>{ver}", inst_text, "winget installer PackageVersion")
    if release_date:
        inst_text = sub_checked(r"(?m)^(ReleaseDate:\s*).*$", rf"\g<1>{release_date}", inst_text, "winget ReleaseDate")

    for arch, tpl in MSI_ASSETS.items():
        fname = tpl.format(tag=tag, ver=ver)
        upper, _, _ = digests[fname]
        product_code = msi_product_code(ver, arch)
        url = f"{BASE_URL}/{tag}/{fname}"
        pat = (
            rf"(?m)^(\s*-\s*Architecture:\s*{arch}\n"
            r"\s*InstallerUrl:\s*)[^\n]+\n"
            r"(\s*InstallerSha256:\s*)[A-F0-9]{64}\n"
            r"(\s*ProductCode:\s*)'\{[A-F0-9-]{36}\}'$"
        )
        inst_text = sub_checked(
            pat,
            rf"\g<1>{url}\n\g<2>{upper}\n\g<3>'{{{product_code}}}'",
            inst_text,
            f"winget {arch}",
        )
    return ver_text, loc_text, inst_text


def update_file(path: Path, new_content: str, check: bool, stale: list[str], label: str) -> None:
    if not new_content.endswith("\n"):
        new_content += "\n"
    cur = path.read_bytes().decode("utf-8")
    if cur != new_content:
        if check:
            stale.append(label)
        else:
            path.write_bytes(new_content.encode("utf-8"))
            print(f">> updated {label}")
    else:
        print(f">> ok {label}")


def gh_release_date(tag: str) -> str:
    p = subprocess.run(
        ["gh", "release", "view", tag, "--repo", REPO, "--json", "publishedAt"],
        capture_output=True,
        text=True,
    )
    if p.returncode == 0:
        data = json.loads(p.stdout)
        published = data.get("publishedAt") or ""
        if len(published) >= 10:
            return published[:10]
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")


def render_aur_compat(pb_text: str, si_text: str, ver: str, pkgrel: int = 1) -> tuple[str, str]:
    pb_text = sub_checked(r"(?m)^pkgver=.*$", f"pkgver={ver}", pb_text, "aur compat PKGBUILD pkgver")
    pb_text = sub_checked(r"(?m)^pkgrel=.*$", f"pkgrel={pkgrel}", pb_text, "aur compat PKGBUILD pkgrel")
    si_text = sub_checked(r"(?m)^\tpkgver = .*$", f"\tpkgver = {ver}", si_text, "aur compat .SRCINFO pkgver")
    si_text = sub_checked(r"(?m)^\tpkgrel = .*$", f"\tpkgrel = {pkgrel}", si_text, "aur compat .SRCINFO pkgrel")
    return pb_text, si_text


def ensure_aur_provides(pb_text: str, si_text: str, provides: tuple[str, ...]) -> tuple[str, str]:
    prov_pb = "provides=(" + " ".join(f"'{p}'" for p in provides) + ")"
    if re.search(r"(?m)^provides=.*$", pb_text):
        pb_text = sub_checked(r"(?m)^provides=.*$", prov_pb, pb_text, "AUR PKGBUILD provides")
    else:
        pb_text = sub_checked(r"(?m)^conflicts=\(", f"{prov_pb}\nconflicts=(", pb_text, "AUR PKGBUILD insert provides")

    si_text = re.sub(r"(?m)^\tprovides = .*\n", "", si_text)
    prov_si = "".join(f"\tprovides = {p}\n" for p in provides)
    si_text, count = re.subn(r"(?m)^\tconflicts =", f"{prov_si}\tconflicts =", si_text, count=1)
    if count != 1:
        raise RuntimeError(f"expected AUR .SRCINFO conflicts line, matched {count}")
    return pb_text, si_text


def push_aur(
    tag: str,
    ver: str,
    digests: dict[str, tuple[str, str, str]],
    root: Path,
    pkgrel: int = 1,
) -> None:
    with tempfile.TemporaryDirectory(prefix="rgx-aur-") as tmp:
        for pkg, tpl in AUR_PACKAGES.items():
            fname = tpl.format(tag=tag)
            _, lower, _ = digests[fname]
            repo_dir = Path(tmp) / pkg
            remote = f"ssh://aur@aur.archlinux.org/{pkg}.git"
            subprocess.run(["git", "clone", remote, str(repo_dir)], check=True)
            pb_path = repo_dir / "PKGBUILD"
            si_path = repo_dir / ".SRCINFO"
            pb = pb_path.read_text(encoding="utf-8")
            pb = sub_checked(r"(?m)^pkgver=.*$", f"pkgver={ver}", pb, f"{pkg} PKGBUILD pkgver")
            pb = sub_checked(r"(?m)^pkgrel=.*$", f"pkgrel={pkgrel}", pb, f"{pkg} PKGBUILD pkgrel")
            pb = sub_checked(r"(?m)^sha256sums=\('[0-9a-f]{64}'\)$", f"sha256sums=('{lower}')", pb, f"{pkg} PKGBUILD sha256sums")

            si = si_path.read_text(encoding="utf-8")
            si = sub_checked(r"(?m)^\tpkgver = .*$", f"\tpkgver = {ver}", si, f"{pkg} .SRCINFO pkgver")
            si = sub_checked(r"(?m)^\tpkgrel = .*$", f"\tpkgrel = {pkgrel}", si, f"{pkg} .SRCINFO pkgrel")
            si = sub_checked(
                r"(?m)^\tsource = rgx-v[^:]+::.*$",
                f"\tsource = {fname}::{BASE_URL}/{tag}/{fname}",
                si,
                f"{pkg} .SRCINFO source",
            )
            si = sub_checked(r"(?m)^\tsha256sums = [0-9a-f]{64}$", f"\tsha256sums = {lower}", si, f"{pkg} .SRCINFO sha256sums")

            pb, si = ensure_aur_provides(pb, si, AUR_PROVIDES[pkg])
            pb_path.write_bytes(pb.encode("utf-8"))
            si_path.write_bytes(si.encode("utf-8"))

            st = subprocess.run(["git", "-C", str(repo_dir), "status", "--porcelain"], capture_output=True, text=True, check=True)
            if not st.stdout.strip():
                print(f">> aur {pkg} already at {ver}-{pkgrel}")
                continue
            subprocess.run(["git", "-C", str(repo_dir), "add", "PKGBUILD", ".SRCINFO"], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo_dir),
                    "-c",
                    "user.name=Dan Alec Yamaguchi",
                    "-c",
                    "user.email=danalec@gmail.com",
                    "commit",
                    "-m",
                    f"{pkg} {ver}-{pkgrel}",
                ],
                check=True,
            )
            subprocess.run(["git", "-C", str(repo_dir), "push", "origin", "HEAD:master"], check=True)
            print(f">> pushed aur {pkg} {ver}-{pkgrel}")

        compat_dir = Path(tmp) / AUR_COMPAT_PKG
        compat_remote = f"ssh://aur@aur.archlinux.org/{AUR_COMPAT_PKG}.git"
        subprocess.run(["git", "clone", compat_remote, str(compat_dir)], check=True)
        tpl_dir = root / "packaging" / "aur" / AUR_COMPAT_PKG
        compat_pb, compat_si = render_aur_compat(
            (tpl_dir / "PKGBUILD").read_text(encoding="utf-8"),
            (tpl_dir / ".SRCINFO").read_text(encoding="utf-8"),
            ver,
            pkgrel=1,
        )
        (compat_dir / "PKGBUILD").write_bytes(compat_pb.encode("utf-8"))
        (compat_dir / ".SRCINFO").write_bytes(compat_si.encode("utf-8"))
        st = subprocess.run(["git", "-C", str(compat_dir), "status", "--porcelain"], capture_output=True, text=True, check=True)
        if not st.stdout.strip():
            print(f">> aur {AUR_COMPAT_PKG} already at {ver}-1")
        else:
            subprocess.run(["git", "-C", str(compat_dir), "add", "PKGBUILD", ".SRCINFO"], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(compat_dir),
                    "-c",
                    "user.name=Dan Alec Yamaguchi",
                    "-c",
                    "user.email=danalec@gmail.com",
                    "commit",
                    "-m",
                    f"{AUR_COMPAT_PKG} {ver}-1",
                ],
                check=True,
            )
            subprocess.run(["git", "-C", str(compat_dir), "push", "origin", "HEAD:master"], check=True)
            print(f">> pushed aur {AUR_COMPAT_PKG} {ver}-1")


def gh_api(endpoint: str, payload: dict | None = None, method: str | None = None) -> dict:
    cmd = ["gh", "api", endpoint]
    if method:
        cmd.extend(["--method", method])
    inp = None
    if payload is not None:
        cmd.extend(["--input", "-"])
        inp = json.dumps(payload)
    p = subprocess.run(cmd, input=inp, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"gh api {endpoint} failed: {p.stderr}")
    return json.loads(p.stdout)


def update_winget_pr(pr_num: int, ver: str, winget_files: dict[str, Path]) -> None:
    subprocess.run(["gh", "repo", "sync", "danalec/winget-pkgs", "--branch", "master", "--force"], check=True)
    pr = gh_api(f"repos/microsoft/winget-pkgs/pulls/{pr_num}")
    head_ref = pr["head"]["ref"]
    head_repo = pr["head"]["repo"]["full_name"]
    master_ref = gh_api(f"repos/{head_repo}/git/ref/heads/master")
    master_sha = master_ref["object"]["sha"]
    master_commit = gh_api(f"repos/{head_repo}/git/commits/{master_sha}")
    base_tree = master_commit["tree"]["sha"]

    tree_items = []
    for name, path in winget_files.items():
        blob = gh_api(
            f"repos/{head_repo}/git/blobs",
            {"content": base64.b64encode(path.read_bytes()).decode("ascii"), "encoding": "base64"},
            method="POST",
        )
        tree_items.append(
            {
                "path": f"manifests/d/danalec/rgx/{ver}/{name}",
                "mode": "100644",
                "type": "blob",
                "sha": blob["sha"],
            }
        )

    new_tree = gh_api(
        f"repos/{head_repo}/git/trees",
        {"base_tree": base_tree, "tree": tree_items},
        method="POST",
    )
    msg = f"New package: danalec.rgx version {ver}"
    new_commit = gh_api(
        f"repos/{head_repo}/git/commits",
        {"message": msg, "tree": new_tree["sha"], "parents": [master_sha]},
        method="POST",
    )
    gh_api(
        f"repos/{head_repo}/git/refs/heads/{head_ref}",
        {"sha": new_commit["sha"], "force": True},
        method="PATCH",
    )
    gh_api(f"repos/microsoft/winget-pkgs/pulls/{pr_num}", {"title": msg}, method="PATCH")
    print(f">> updated winget PR #{pr_num} ({head_repo}:{head_ref}) -> {new_commit['sha']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage 2 release sync for rgx.")
    parser.add_argument("--version", default="")
    parser.add_argument("--from-dir", default="")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--push-homebrew", action="store_true")
    parser.add_argument("--push-aur", action="store_true")
    parser.add_argument("--aur-pkgrel", type=int, default=1)
    parser.add_argument("--update-winget-pr", type=int, default=0)
    args = parser.parse_args()

    root = repo_root()
    ver = args.version or read_cargo_version(root)
    tag = f"rgx-v{ver}"

    with tempfile.TemporaryDirectory(prefix="rgx-stage2-") as tmp:
        if args.from_dir:
            dist = Path(args.from_dir)
        else:
            dist = Path(tmp)
            print(f">> downloading {tag} assets from GitHub...")
            subprocess.run(
                [
                    "gh",
                    "release",
                    "download",
                    tag,
                    "--repo",
                    REPO,
                    "--dir",
                    str(dist),
                    "--pattern",
                    f"{tag}-*.tar.gz",
                    "--pattern",
                    f"{tag}-*.zip",
                    "--pattern",
                    f"rgx-{ver}-*.msi",
                ],
                check=True,
            )

        digests = load_asset_digests(dist, tag, ver)
        release_date = None if args.check else gh_release_date(tag)

        sh_path = root / "install.sh"
        ps1_path = root / "install.ps1"
        rb_path = root / "Formula" / "rgx.rb"
        flake_path = root / "flake.nix"
        wg_ver_path = root / ".winget" / "danalec.rgx.yaml"
        wg_loc_path = root / ".winget" / "danalec.rgx.locale.en-US.yaml"
        wg_inst_path = root / ".winget" / "danalec.rgx.installer.yaml"
        aur_compat_pb = root / "packaging" / "aur" / AUR_COMPAT_PKG / "PKGBUILD"
        aur_compat_si = root / "packaging" / "aur" / AUR_COMPAT_PKG / ".SRCINFO"

        new_sh = render_install_sh(sh_path.read_text(encoding="utf-8"), tag, digests)
        new_ps1 = render_install_ps1(ps1_path.read_text(encoding="utf-8"), tag, digests)
        new_rb = render_formula(rb_path.read_text(encoding="utf-8"), tag, ver, digests)
        new_flake = render_flake(flake_path.read_text(encoding="utf-8"), tag, ver, digests)
        new_wg_ver, new_wg_loc, new_wg_inst = render_winget(
            wg_ver_path.read_text(encoding="utf-8"),
            wg_loc_path.read_text(encoding="utf-8"),
            wg_inst_path.read_text(encoding="utf-8"),
            tag,
            ver,
            digests,
            release_date=release_date,
        )
        new_compat_pb, new_compat_si = render_aur_compat(
            aur_compat_pb.read_text(encoding="utf-8"),
            aur_compat_si.read_text(encoding="utf-8"),
            ver,
            pkgrel=1,
        )

        stale: list[str] = []
        update_file(sh_path, new_sh, args.check, stale, "install.sh")
        update_file(ps1_path, new_ps1, args.check, stale, "install.ps1")
        update_file(rb_path, new_rb, args.check, stale, "Formula/rgx.rb")
        update_file(flake_path, new_flake, args.check, stale, "flake.nix")
        update_file(wg_ver_path, new_wg_ver, args.check, stale, ".winget/danalec.rgx.yaml")
        update_file(wg_loc_path, new_wg_loc, args.check, stale, ".winget/danalec.rgx.locale.en-US.yaml")
        update_file(wg_inst_path, new_wg_inst, args.check, stale, ".winget/danalec.rgx.installer.yaml")
        update_file(aur_compat_pb, new_compat_pb, args.check, stale, f"packaging/aur/{AUR_COMPAT_PKG}/PKGBUILD")
        update_file(aur_compat_si, new_compat_si, args.check, stale, f"packaging/aur/{AUR_COMPAT_PKG}/.SRCINFO")

        if args.check:
            if stale:
                print(f"ERROR: stale Stage 2 files for {tag}: {', '.join(stale)}", file=sys.stderr)
                return 1
            print(f">> all local release manifests match {tag}")
            return 0

        if args.push_homebrew:
            subprocess.run(["bash", str(root / "scripts" / "publish-homebrew.sh"), "--version", ver], check=True)
        if args.push_aur:
            push_aur(tag, ver, digests, root, pkgrel=args.aur_pkgrel)
        if args.update_winget_pr:
            update_winget_pr(
                args.update_winget_pr,
                ver,
                {
                    "danalec.rgx.yaml": wg_ver_path,
                    "danalec.rgx.locale.en-US.yaml": wg_loc_path,
                    "danalec.rgx.installer.yaml": wg_inst_path,
                },
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
