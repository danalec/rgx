#!/usr/bin/env bash
# install.sh -- install rgx on Linux and FreeBSD.
#
# The Unix counterpart of install.ps1.
#
#   curl -fsSL https://raw.githubusercontent.com/danalec/rgx/main/install.sh | bash
#   bash install.sh --channel musl
#   bash install.sh --channel freebsd --install-dir /usr/local/bin
#   bash install.sh --dry-run
#
# Downloads the rgx release tarball, verifies its SHA256, unpacks rgx into
# the install directory and prepends it to the user's PATH.
#
# THE TWIN. install.ps1 is the same installer written in PowerShell, and the
# two are held to the same behaviour: the same options, the same answers,
# the same exit code. An option neither of them knows is refused with the
# same words and the same code on both platforms, and
# scripts/check-twins.sh runs both of them and compares the bytes.
#
# The options are therefore read from the arguments and not from a
# parameter block -- the same choice rgy's installer makes, and for the
# same reason: a parameter block hands an argument the script does not know
# to PowerShell's own binder, which prints the whole parameter declaration
# and exits 1, while the tree's refusal is one sentence and exit 2. A
# caller that reads the exit code cannot tell "you passed something wrong"
# from "the installer broke", and one that cannot tell them apart reads
# the second as the first.
#
# --dry-run prints the plan -- the channel, the asset, the URL, the digest
# and the install directory -- and exits without downloading anything. It is
# what the twin comparison reads, so the two installers are compared on the
# decisions they take and not only on how they refuse.
#
# THE MACHINE DECIDES. The release builds rgx for several platforms, and the
# installer may only install the build that this machine can run: an
# aarch64 machine does not run the x86-64 binary without an emulator, and
# an installer that hands it one installs something that will not start.
# So the platform and the architecture are checked before anything is
# downloaded, and a machine this installer cannot serve is told so, in one
# sentence, instead of being handed the wrong build.
#
# The digest is PINNED HERE, one per channel, exactly as install.ps1 pins
# the two Windows zips. That is the whole point of a pin: the installer
# carries the digest of the artifact it is allowed to install, so a
# tampered or substituted download is refused before anything is
# unpacked.
#
# The pins are release data, and the release owns them: scripts/release-all.sh
# rewrites them from the artifacts it has just built, and refuses to finish
# if the rewrite did not move. A hand-maintained table is a table that is
# wrong on the day after the release -- which is exactly how install.ps1's
# two pins came to be rewritten by the release flow in the first place.
#
# The pins are rewritten by a `sed` over the shape of the lines below, and
# that shape is part of the contract with the release flow: a line the
# rewrite does not match is a pin that stays at the previous release, and
# the installer refuses its own release at every user's machine. The
# channels are the seven artifacts the release carries for unix: the glibc
# build, the static musl build, four instruction-set tuned ones (x86-64-v2,
# AVX2 / x86-64-v3, x86-64-v4 and Zen 4), and the FreeBSD build. Each tuned
# build needs a CPU with those instructions; the generic one runs anywhere.
# FreeBSD has one artifact and no glibc/musl choice, so its name is the
# default there -- and `gnu` is the default everywhere else.
set -u

# --- the machine -----------------------------------------------------------
#
# The platform decides the default channel, and the architecture decides
# whether this installer can serve the machine at all.
os="$(uname -s 2>/dev/null || echo unknown)"
machine="$(uname -m 2>/dev/null || echo unknown)"

case "$os" in
    Linux)   default_channel="gnu" ;;
    FreeBSD) default_channel="freebsd" ;;
    *)       default_channel="" ;;
esac

# --- the defaults ----------------------------------------------------------
channel="$default_channel"
install_dir="$HOME/.local/bin"
base_url="https://github.com/danalec/rgx/releases/download"
version="rgx-v0.1.12"
skip_checksum=0
dry_run=0

# The digest of each channel's asset.
#
# The digests are uppercase hex, like the ones in install.ps1, and they are
# rewritten in place by scripts/release-all.sh -- so the shape of these
# lines is part of the contract, not a formatting choice.
declare -A EXPECTED=(
    [gnu]="7C0834FBBDCE5C8E24E35E2C75E1C1FF06832C7B19784561B3803E558E7E8E09"
    [musl]="27E5ABB652AF74E15F9DEFD49EFD28B31608AD19339881F9F308C0A3FAC59F01"
    [v2]="984874B2091864BE8658D5FA82F3F30389D70C7A2DEAAD6E2E21903DC2C15B64"
    [avx2]="B0E3F9D447BFEC258EB8A2BA68CA686963E3C09DB5D99076B4855B30FBC3B309"
    [v4]="92CF8708D32F61F8505FD6346450391774C005AD6D483F794C5A95E4A143FFE5"
    [znver4]="BB381EDBC935F28D4D9A55FA9FBE2DDDA6842D2D21243ABB3CF1D180E2C885B3"
    [freebsd]="587409EF7BF64DC05C1B236193E3713DB7C55F1EBFE849E55D7EAE178BF2074E"
)

# --- the option vocabulary -------------------------------------------------
#
# One option, two spellings: the long one is this twin's and the
# capitalised one is PowerShell's, and a caller who writes either gets the
# same answer on either platform. The name is matched with the dashes and
# the case off, so --dry-run, -DryRun and --dryrun are one option.
#
# The refusals are the same on both platforms -- the same sentence, on the
# same stream, with the same exit code -- and they are what the twin
# comparison checks first.
rgx_refuse() {
    printf '%s\n' "$1" >&2
    exit 2
}

rgx_option_key() {
    # the name with the dashes and the case off. The dash goes last in the
    # `tr` set, where it is a literal and not a range.
    printf '%s' "$1" | tr 'A-Z' 'a-z' | tr -d '_-'
}

while [ $# -gt 0 ]; do
    written="$1"
    name="$written"
    value=""
    have_value=0
    # -Name:value carries the value with it.
    case "$written" in
        *:*)
            name="${written%%:*}"
            value="${written#*:}"
            have_value=1
            ;;
    esac
    case "$(rgx_option_key "$name")" in
        channel)
            if [ "$have_value" -eq 0 ]; then
                [ $# -ge 2 ] || rgx_refuse "option $written needs a value"
                value="$2"
                shift
            fi
            channel="$value"
            ;;
        installdir)
            if [ "$have_value" -eq 0 ]; then
                [ $# -ge 2 ] || rgx_refuse "option $written needs a value"
                value="$2"
                shift
            fi
            install_dir="$value"
            ;;
        baseurl)
            if [ "$have_value" -eq 0 ]; then
                [ $# -ge 2 ] || rgx_refuse "option $written needs a value"
                value="$2"
                shift
            fi
            base_url="$value"
            ;;
        version)
            if [ "$have_value" -eq 0 ]; then
                [ $# -ge 2 ] || rgx_refuse "option $written needs a value"
                value="$2"
                shift
            fi
            version="$value"
            ;;
        skipchecksum)
            # A switch takes no value. --skip-checksum:false is a name the
            # installer does not know, and saying so is better than guessing
            # what the caller meant.
            [ "$have_value" -eq 0 ] || rgx_refuse "unknown option: $written"
            skip_checksum=1
            ;;
        dryrun)
            [ "$have_value" -eq 0 ] || rgx_refuse "unknown option: $written"
            dry_run=1
            ;;
        *)
            rgx_refuse "unknown option: $written"
            ;;
    esac
    shift
done

# --- the machine, again ----------------------------------------------------
#
# A machine this installer cannot serve is told so before anything is
# downloaded, and the sentence says what to do instead. The alternative --
# installing the build that does not run here -- is what this check exists
# to prevent.
case "$os" in
    Linux|FreeBSD) ;;
    Darwin)
        {
            echo "rgx ships a macOS build, and this installer does not fetch it yet."
            echo "install it with: brew tap danalec/rgx && brew install rgx"
        } >&2
        exit 1
        ;;
    *)
        echo "this installer serves Linux and FreeBSD, and this machine is $os." >&2
        exit 1
        ;;
esac

case "$machine" in
    x86_64|amd64) ;;
    *)
        {
            echo "every channel of this installer is an x86-64 build, and this machine is $machine."
            echo "the release carries an aarch64 build of rgx; this installer does not fetch it yet."
        } >&2
        exit 1
        ;;
esac

# The asset is named AFTER the arguments are parsed: the version is one of
# them, and a name built before the parse names the version this file was
# written with -- not the one the caller asked for. The digest is the only
# thing the release rewrites, so the map above keeps the shape the rewrite
# expects.
case "$channel" in
    gnu)     asset="$version-x86_64-linux-gnu.tar.gz" ;;
    musl)    asset="$version-x86_64-linux-musl.tar.gz" ;;
    v2)      asset="$version-v2-linux.tar.gz" ;;
    avx2)    asset="$version-avx2-linux.tar.gz" ;;
    v4)      asset="$version-v4-linux.tar.gz" ;;
    znver4)  asset="$version-znver4-linux.tar.gz" ;;
    freebsd) asset="$version-x86_64-freebsd.tar.gz" ;;
    *) echo "unknown channel: $channel (gnu, musl, v2, avx2, v4, znver4, freebsd)" >&2; exit 2 ;;
esac
expected="${EXPECTED[$channel]}"

url="$base_url/$version/$asset"

# --- the plan --------------------------------------------------------------
#
# The plan is what the installer decided, before it touches the machine: the
# channel, the asset, the URL, the digest and where the files go. It is
# printed by --dry-run, and it is the part of the install that the Windows
# twin is compared against -- so the two can be held to the same decisions
# and not only to the same refusals.
#
# The keys are the same on both platforms and the values are the platform's
# own: the asset names a different file on each side, and that is the
# difference between two installers for two platforms, not a divergence.
echo "rgx install plan"
echo "channel: $channel"
echo "version: $version"
echo "asset: $asset"
echo "url: $url"
echo "digest: $expected"
echo "install-dir: $install_dir"
echo "skip-checksum: $skip_checksum"

if [ "$dry_run" -eq 1 ]; then
    exit 0
fi

command -v curl > /dev/null 2>&1 || { echo "curl not found" >&2; exit 1; }
command -v tar > /dev/null 2>&1 || { echo "tar not found" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading $url ..."
curl -fsSL -o "$tmp/$asset" "$url" || { echo "the download failed" >&2; exit 1; }

if [ "$skip_checksum" -eq 0 ]; then
    # The digest tool is the platform's, and FreeBSD does not carry
    # `sha256sum`: the base system has `sha256`, whose `-q` is the hex and
    # nothing else. A machine with neither is a machine that cannot verify,
    # and the installer says so instead of comparing against nothing.
    if command -v sha256sum > /dev/null 2>&1; then
        actual=$(sha256sum "$tmp/$asset" | awk '{print toupper($1)}')
    elif command -v sha256 > /dev/null 2>&1; then
        actual=$(sha256 -q "$tmp/$asset" | awk '{print toupper($1)}')
    elif command -v shasum > /dev/null 2>&1; then
        actual=$(shasum -a 256 "$tmp/$asset" | awk '{print toupper($1)}')
    else
        echo "no sha256 tool on this machine: neither sha256sum, sha256 nor shasum" >&2
        exit 1
    fi
    if [ "$actual" != "$expected" ]; then
        echo "SHA256 mismatch for $asset" >&2
        echo " expected $expected" >&2
        echo " got      $actual" >&2
        exit 1
    fi
    echo "SHA256 verified."
else
    echo "SHA256 verification skipped."
fi

stage="$tmp/stage"
mkdir -p "$stage"
tar -xzf "$tmp/$asset" -C "$stage"
# The tarball holds the binary under a directory named after the release;
# a build that put it at the root works too. The binary is looked for in
# both places, because an installer that finds neither installs nothing and
# says nothing.
if [ ! -f "$stage/rgx" ]; then
    found=$(find "$stage" -name rgx -type f | head -1)
    [ -n "$found" ] || { echo "no rgx binary in $asset" >&2; exit 1; }
    stage=$(dirname "$found")
fi

mkdir -p "$install_dir"
cp "$stage/rgx" "$install_dir/rgx"
chmod +x "$install_dir/rgx"
for doc in README.md COPYING LICENSE-APACHE NOTICE; do
    [ -f "$stage/$doc" ] && cp "$stage/$doc" "$install_dir"
done

# user PATH (idempotent prepend)
#
# The PATH of a shell is set by a file it reads at startup, and which file
# that is depends on the shell: zsh reads .zshrc, bash reads .bashrc, and a
# shell with neither falls back to .profile.
#
# The file is chosen by the shell that is running, and not by the first of
# them that happens to exist: a bash user with a leftover .zshrc got the
# entry in a file bash never reads, and the installer claimed the PATH was
# set for a shell that did not have it.
case "${SHELL:-}" in
    */zsh|*/zsh-*|*/zsh[0-9]*) profile="$HOME/.zshrc" ;;
    */bash|*/bash-*)           profile="$HOME/.bashrc" ;;
    *)                         profile="$HOME/.profile" ;;
esac

if ! grep -qF "$install_dir" "$profile" 2>/dev/null; then
    printf '\n# rgx\nexport PATH="%s:$PATH"\n' "$install_dir" >> "$profile"
    echo "Added $install_dir to $profile (open a new terminal to pick it up)."
else
    echo "$install_dir is already on the PATH in $profile."
fi

installed=$("$install_dir/rgx" --version 2>/dev/null || echo "rgx")
echo "Installed: $installed -> $install_dir"
