#!/usr/bin/env bash
# install.sh -- install rgx on Linux, macOS, and FreeBSD with automatic
# OS, architecture, libc, and x86_64 SIMD tier detection.
#
# The Unix counterpart of install.ps1.
#
#   curl -fsSL https://raw.githubusercontent.com/danalec/rgx/main/install.sh | bash
#   bash install.sh --channel portable
#   bash install.sh --channel avx2
#   bash install.sh --channel znver4
#   bash install.sh --channel musl
#   bash install.sh --dry-run
#
# Downloads the matching rgx release tarball for this machine, verifies its
# SHA256, smoke-tests the binary (falling back automatically to the portable
# build if a tuned SIMD binary refuses to run), installs rgx + licence docs,
# and prepends the install directory to the shell's PATH.
#
# Compatible with Bash 3.2+ (including macOS default /bin/bash).
set -u

# --- option helpers ---------------------------------------------------------
rgx_refuse() {
    printf '%s\n' "$1" >&2
    exit 2
}

rgx_option_key() {
    # lowercase with leading dashes and separators removed
    printf '%s' "$1" | tr 'A-Z' 'a-z' | tr -d '_-'
}

# --- defaults ---------------------------------------------------------------
os="$(uname -s 2>/dev/null || echo unknown)"
machine="$(uname -m 2>/dev/null || echo unknown)"

channel="auto"
install_dir="$HOME/.local/bin"
base_url="https://github.com/danalec/rgx/releases/download"
version="rgx-v0.10.0"
skip_checksum=0
dry_run=0

while [ $# -gt 0 ]; do
    written="$1"
    name="$written"
    value=""
    have_value=0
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

# --- pinned digests (Bash 3.2 safe; rewritten by scripts/rewrite-digests.sh) --
rgx_expected_digest() {
    case "$1" in
        gnu)         echo "B466D14D59D837C5FA708A8D5635F063FDEB9B95A97B8FDFB54585D8D3241CDC" ;;
        musl)        echo "8566262FF390D996B4773063115AD9502E84A251C28B457355839B479ABC4694" ;;
        avx2)        echo "D23D7DBD2BCDD3A7741CE628CFCF257463F3C4FEFD49E35CE86B8173C87CCFAB" ;;
        znver4)      echo "B82117BFDA99499F4CBFBF9230F7F8B1FA20D11AEFE5AFD7B3639EF87F6AAA1A" ;;
        arm64-gnu)   echo "83D69F39DB8C85D8A1C709663515A4A8A471DF058033A2905F4FA261C029C675" ;;
        arm64-musl)  echo "C81C26E5B03876BEE153EA20FF0AB7F7A66A66BC90384CDA1346A37CA8E9EE27" ;;
        macos-arm64) echo "A90F4E5AD979D0E9C7C067B3D432DA68585692555A200A489F8A60C101F92F48" ;;
        macos-x64)   echo "CA840B83896BD50A41317C5F080941DD2F686CC17C9A42E5EE1A6E0A6F2824CF" ;;
        freebsd)     echo "DE36511F5DFE29B911C6A4E5DDD79207693A920C6A17893F0D986F675826EEFB" ;;
    esac
}

# --- host platform & CPU tier detection -------------------------------------
rgx_has_glibc_floor() {
    [ -f /etc/alpine-release ] && return 1
    ldd_out="$(ldd --version 2>&1 || true)"
    case "$ldd_out" in
        *musl*|*Alpine*) return 1 ;;
        *GLIBC*|*"GNU libc"*) ;;
        *) return 1 ;;
    esac
    ver="$(printf '%s\n' "$ldd_out" | head -n 1 | sed -n 's/.* \([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
    [ -n "$ver" ] || return 1
    major="${ver%%.*}"
    minor="${ver#*.}"
    minor="${minor%%.*}"
    if [ "$major" -gt 2 ] 2>/dev/null; then
        return 0
    fi
    [ "$major" -eq 2 ] 2>/dev/null && [ "$minor" -ge 31 ] 2>/dev/null
}

rgx_cpuinfo_has_all() {
    flags_line="$1"
    shift
    for req in "$@"; do
        case " $flags_line " in
            *" $req "*) ;;
            *) return 1 ;;
        esac
    done
    return 0
}

rgx_detect_linux_x86_tier() {
    hwcaps=""
    for loader in /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$(command -v ld.so 2>/dev/null || true)"; do
        [ -n "$loader" ] && [ -x "$loader" ] || continue
        out="$("$loader" --help 2>/dev/null || true)"
        case "$out" in
            *x86-64-v*) hwcaps="$out"; break ;;
        esac
    done

    vendor=""
    family=""
    flags=""
    if [ -r /proc/cpuinfo ]; then
        vendor="$(awk -F: '/^vendor_id/{gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2; exit}' /proc/cpuinfo)"
        family="$(awk -F: '/^cpu family/{gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2; exit}' /proc/cpuinfo)"
        flags="$(awk -F: '/^flags/{gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2; exit}' /proc/cpuinfo)"
    fi

    # AMD Zen 4+ check: AuthenticAMD + family >= 25 + full Zen 4 AVX-512 ISA + OS ZMM state
    if [ "$vendor" = "AuthenticAMD" ] && [ -n "$family" ] && [ "$family" -ge 25 ] 2>/dev/null; then
        if rgx_cpuinfo_has_all "$flags" avx512f avx512dq avx512cd avx512bw avx512vl avx512vbmi avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq avx512_bf16; then
            if [ -z "$hwcaps" ] || printf '%s\n' "$hwcaps" | grep -q 'x86-64-v4 (supported, searched)'; then
                echo "znver4"
                return 0
            fi
        fi
    fi

    # x86-64-v3 (AVX2): prefer loader-verified hwcaps when available (covers OS XGETBV state too)
    if [ -n "$hwcaps" ]; then
        if printf '%s\n' "$hwcaps" | grep -q 'x86-64-v3 (supported, searched)'; then
            echo "avx2"
            return 0
        fi
        echo "gnu"
        return 0
    fi

    if rgx_cpuinfo_has_all "$flags" ssse3 sse4_1 sse4_2 fma movbe f16c xsave avx bmi1 avx2 bmi2; then
        case " $flags " in
            *" abm "*|*" lzcnt "*)
                echo "avx2"
                return 0
                ;;
        esac
    fi

    echo "gnu"
}

rgx_detect_portable_channel() {
    case "$os" in
        Linux)
            case "$machine" in
                x86_64|amd64)
                    if rgx_has_glibc_floor; then echo "gnu"; else echo "musl"; fi
                    ;;
                aarch64|arm64)
                    if rgx_has_glibc_floor; then echo "arm64-gnu"; else echo "arm64-musl"; fi
                    ;;
                *) return 1 ;;
            esac
            ;;
        Darwin)
            case "$machine" in
                arm64|aarch64) echo "macos-arm64" ;;
                x86_64|amd64)
                    if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
                        echo "macos-arm64"
                    else
                        echo "macos-x64"
                    fi
                    ;;
                *) return 1 ;;
            esac
            ;;
        FreeBSD)
            case "$machine" in
                x86_64|amd64) echo "freebsd" ;;
                *) return 1 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}

rgx_detect_channel() {
    base_chan="$(rgx_detect_portable_channel)" || return 1
    if [ "$base_chan" = "gnu" ]; then
        rgx_detect_linux_x86_tier
        return 0
    fi
    echo "$base_chan"
}

case "$os" in
    Linux|Darwin|FreeBSD) ;;
    *)
        echo "this installer serves Linux, macOS, and FreeBSD, and this machine is $os." >&2
        exit 1
        ;;
esac

case "$machine" in
    x86_64|amd64|aarch64|arm64) ;;
    *)
        {
            echo "this installer supports x86_64 and arm64, and this machine is $machine."
            echo "check https://github.com/danalec/rgx/releases for additional targets (riscv64, armv7, ppc64le, s390x, android, bsd)."
        } >&2
        exit 1
        ;;
esac

if [ "$os" = "FreeBSD" ] && [ "$machine" != "x86_64" ] && [ "$machine" != "amd64" ]; then
    echo "the FreeBSD release archive targets x86_64, and this machine is $machine." >&2
    exit 1
fi

channel_lower="$(printf '%s' "$channel" | tr 'A-Z' 'a-z')"
case "$channel_lower" in
    auto)
        channel="$(rgx_detect_channel)" || {
            echo "could not determine a release channel for $os ($machine)." >&2
            exit 1
        }
        ;;
    portable)
        channel="$(rgx_detect_portable_channel)" || {
            echo "could not determine a portable channel for $os ($machine)." >&2
            exit 1
        }
        ;;
    v2)
        [ "$dry_run" -eq 1 ] || echo "notice: --channel v2 is retired; using portable baseline (gnu) with runtime SIMD dispatch." >&2
        channel="gnu"
        ;;
    v4)
        [ "$dry_run" -eq 1 ] || echo "notice: --channel v4 is retired; using avx2 (x86-64-v3)." >&2
        channel="avx2"
        ;;
    gnu|musl|avx2|znver4|arm64-gnu|arm64-musl|macos-arm64|macos-x64|freebsd)
        channel="$channel_lower"
        ;;
    *)
        rgx_refuse "unknown channel: $channel (auto, portable, gnu, musl, avx2, znver4, arm64-gnu, arm64-musl, macos-arm64, macos-x64, freebsd)"
        ;;
esac

rgx_asset_for() {
    case "$1" in
        gnu)         echo "$version-x86_64-linux-gnu.tar.gz" ;;
        musl)        echo "$version-x86_64-linux-musl.tar.gz" ;;
        avx2)        echo "$version-avx2-linux.tar.gz" ;;
        znver4)      echo "$version-znver4-linux.tar.gz" ;;
        arm64-gnu)   echo "$version-aarch64-linux.tar.gz" ;;
        arm64-musl)  echo "$version-aarch64-linux-musl.tar.gz" ;;
        macos-arm64) echo "$version-aarch64-macos.tar.gz" ;;
        macos-x64)   echo "$version-x86_64-macos.tar.gz" ;;
        freebsd)     echo "$version-x86_64-freebsd.tar.gz" ;;
    esac
}

asset="$(rgx_asset_for "$channel")"
expected="$(rgx_expected_digest "$channel")"
url="$base_url/$version/$asset"

# --- the plan ---------------------------------------------------------------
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

rgx_verify_file() {
    _file="$1"
    _expected="$2"
    if [ "$skip_checksum" -eq 0 ]; then
        if command -v sha256sum > /dev/null 2>&1; then
            _actual=$(sha256sum "$_file" | awk '{print toupper($1)}')
        elif command -v sha256 > /dev/null 2>&1; then
            _actual=$(sha256 -q "$_file" | awk '{print toupper($1)}')
        elif command -v shasum > /dev/null 2>&1; then
            _actual=$(shasum -a 256 "$_file" | awk '{print toupper($1)}')
        else
            echo "no sha256 tool on this machine: neither sha256sum, sha256 nor shasum" >&2
            return 1
        fi
        if [ "$_actual" != "$_expected" ]; then
            echo "SHA256 mismatch for $(basename "$_file")" >&2
            echo " expected $_expected" >&2
            echo " got      $_actual" >&2
            return 1
        fi
        echo "SHA256 verified."
    else
        echo "SHA256 verification skipped."
    fi
}

rgx_fetch_and_unpack() {
    _chan="$1"
    _asset="$(rgx_asset_for "$_chan")"
    _exp="$(rgx_expected_digest "$_chan")"
    _url="$base_url/$version/$_asset"
    echo "Downloading $_url ..."
    curl -fsSL -o "$tmp/$_asset" "$_url" || { echo "the download failed" >&2; return 1; }
    rgx_verify_file "$tmp/$_asset" "$_exp" || return 1

    _stage="$tmp/stage-$_chan"
    mkdir -p "$_stage"
    tar -xzf "$tmp/$_asset" -C "$_stage"
    if [ ! -f "$_stage/rgx" ]; then
        _found=$(find "$_stage" -name rgx -type f | head -1)
        [ -n "$_found" ] || { echo "no rgx binary in $_asset" >&2; return 1; }
        _stage=$(dirname "$_found")
    fi
    chmod +x "$_stage/rgx"
    stage="$_stage"
}

rgx_fetch_and_unpack "$channel" || exit 1

if ! "$stage/rgx" --version > /dev/null 2>&1; then
    if [ "$channel" = "avx2" ] || [ "$channel" = "znver4" ]; then
        echo "warning: tuned tier '$channel' could not execute here; falling back to portable (gnu)..." >&2
        channel="gnu"
        rgx_fetch_and_unpack "gnu" || exit 1
        "$stage/rgx" --version > /dev/null 2>&1 || { echo "portable rgx binary also failed smoke check" >&2; exit 1; }
    else
        echo "downloaded rgx binary failed smoke check" >&2
        exit 1
    fi
fi

mkdir -p "$install_dir"
cp "$stage/rgx" "$install_dir/rgx"
chmod +x "$install_dir/rgx"
for doc in README.md COPYING LICENSE-AGPL-3.0 LICENSE-COMMERCIAL.md NOTICE; do
    [ -f "$stage/$doc" ] && cp "$stage/$doc" "$install_dir"
done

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
echo "Installed ($channel): $installed -> $install_dir"
echo ""
echo "Try it:"
echo "  rgx \"invoice\" ~/Documents    # searches inside PDFs, Office docs, archives & text"
echo "  rgx --inspect file.pdf         # see which adapter reads a file + filterable facts"
echo "  rgx -h                         # quick usage guide"
