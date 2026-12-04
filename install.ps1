#Requires -Version 5.1
<#
.SYNOPSIS
    Install rgx on Windows.

.DESCRIPTION
    Downloads the rgx release zip (x86_64 generic, v2, avx2, v4 or znver4),
    verifies its SHA256, unpacks rgx.exe into the install directory and
    prepends it to the user PATH.

    The Unix counterpart of this script is install.sh, and the two are held
    to the same behaviour: the same options, the same answers, the same exit
    code. scripts/check-twins.sh runs both of them and compares the bytes.

.EXAMPLE
    irm https://raw.githubusercontent.com/danalec/rgx/main/install.ps1 | iex

.EXAMPLE
    .\install.ps1 --channel znver4

.EXAMPLE
    .\install.ps1 --channel avx2

.EXAMPLE
    .\install.ps1 --channel v2

.EXAMPLE
    .\install.ps1 --channel v4

.EXAMPLE
    .\install.ps1 --dry-run
#>

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# THE TWIN. The options are read from $args and not from a param block, and
# the reason is the same one rgy's installer gives: a param block hands an
# argument the script does not know to PowerShell's own binder, which
# prints the whole parameter declaration and exits 1, while the tree's
# refusal is one sentence and exit 2. A caller that reads the exit code
# cannot tell "you passed something wrong" from "the installer broke", and
# one that cannot tell them apart reads the second as the first.
#
# The refusals are written with the newline the shell writes and not with
# the one the host would: the two scripts are compared byte for byte, and a
# CRLF here is a byte the bash twin does not write.
function Write-RgxRefusal([string]$text) {
    [Console]::Error.Write("$text`n")
    exit 2
}

function Get-RgxOptionKey([string]$name) {
    # the name with the dashes and the case off: --dry-run, -DryRun and
    # --dryrun are one option.
    ($name -replace '^-{1,2}', '' -replace '[-_]', '').ToLowerInvariant()
}

# The version the installer downloads. The release owns this line: the
# shape of it is part of the contract with scripts/rewrite-digests.sh,
# which rewrites it in place when a release is cut, and a line the rewrite
# does not match is a version that stays at the previous release.
[string]$Version = 'rgx-v0.1.12'

# The defaults, before the arguments are read.
[string]$Channel = 'x64'
[string]$InstallDir = "$env:LOCALAPPDATA\Programs\rgx"
[string]$BaseUrl = 'https://github.com/danalec/rgx/releases/download'
[int]$SkipChecksum = 0
[int]$DryRun = 0

$at = 0
while ($at -lt $args.Count) {
    $written = [string]$args[$at]
    $name = $written
    $value = ""
    $haveValue = $false
    # -Name:value carries the value with it.
    if ($written -match '^(?<head>[^:]+):(?<tail>.*)$') {
        $name = $Matches["head"]
        $value = $Matches["tail"]
        $haveValue = $true
    }
    switch (Get-RgxOptionKey $name) {
        'channel' {
            if (-not $haveValue) {
                if ($at + 1 -ge $args.Count) {
                    Write-RgxRefusal "option $written needs a value"
                }
                $value = [string]$args[$at + 1]
                $at++
            }
            $Channel = $value
        }
        'installdir' {
            if (-not $haveValue) {
                if ($at + 1 -ge $args.Count) {
                    Write-RgxRefusal "option $written needs a value"
                }
                $value = [string]$args[$at + 1]
                $at++
            }
            $InstallDir = $value
        }
        'baseurl' {
            if (-not $haveValue) {
                if ($at + 1 -ge $args.Count) {
                    Write-RgxRefusal "option $written needs a value"
                }
                $value = [string]$args[$at + 1]
                $at++
            }
            $BaseUrl = $value
        }
        'version' {
            if (-not $haveValue) {
                if ($at + 1 -ge $args.Count) {
                    Write-RgxRefusal "option $written needs a value"
                }
                $value = [string]$args[$at + 1]
                $at++
            }
            $Version = $value
        }
        'skipchecksum' {
            # A switch takes no value. --skip-checksum:false is a name the
            # installer does not know, and saying so is better than guessing
            # what the caller meant.
            if ($haveValue) {
                Write-RgxRefusal "unknown option: $written"
            }
            $SkipChecksum = 1
        }
        'dryrun' {
            if ($haveValue) {
                Write-RgxRefusal "unknown option: $written"
            }
            $DryRun = 1
        }
        default {
            Write-RgxRefusal "unknown option: $written"
        }
    }
    $at++
}

# THE MACHINE DECIDES, IN TWO HALVES.
#
# The release builds rgx for several platforms, and the installer may only
# install the build that this machine can run: an arm64 machine does not run
# the x86-64 binary without an emulator, and an installer that hands it one
# installs something that will not start.
#
# The architecture half is here, before the plan, because the Unix twin
# refuses an architecture it cannot serve before it prints its own plan: the
# two have to refuse the same machines, and a plan one twin prints and the
# other does not is a divergence the twin gate reads as drift.
#
# The OS half is after the plan, and the comment there says why.
$arch = $env:PROCESSOR_ARCHITECTURE
if ($arch -and $arch -ne 'AMD64') {
    [Console]::Error.Write("every channel of this installer is an x86-64 build, and this machine is $arch.`n")
    [Console]::Error.Write("the release carries an arm64 build of rgx; this installer does not fetch it yet.`n")
    exit 1
}

$asset = switch ($Channel) {
    'x64'    { "$Version-x86_64-windows.zip" }
    'v2'     { "$Version-v2-windows.zip" }
    'avx2'   { "$Version-avx2-windows.zip" }
    'v4'     { "$Version-v4-windows.zip" }
    'znver4' { "$Version-znver4-windows.zip" }
    default  { Write-RgxRefusal "unknown channel: $Channel (x64, v2, avx2, v4, znver4)" }
}

# The digest of each channel's asset.
#
# The digests are uppercase hex, like the ones in install.sh, and they are
# rewritten in place by scripts/release-all.sh -- so the shape of these
# lines is part of the contract, not a formatting choice.
$expected = switch ($Channel) {
    'x64'    { 'A7B21B1FA72CF56ED36B6F2B0BDEBF5F17BF6ECBB13996F568269B6501A13C7C' }
    'v2'     { '4CF973CDC7C5ED0ED6234BE72F916A7F189B17A17C14D4AED4D65AC84B59D912' }
    'avx2'   { '3CDD0C1BC9E2C538D21F8F9FD512E1E3956470B1A78D4DB96DB085FEF1353CCD' }
    'v4'     { '16ABEDC97C1B9E69A8FA35698F18B870AB96117DC7FBAD8E8272489026602B9B' }
    'znver4' { 'C451C2AC9E2E68C7A9E556D66648D5993915D969B5487590668B4E7894E5D959' }
}

$url = "$BaseUrl/$Version/$asset"

# THE PLAN. What the installer decided, before it touches the machine: the
# channel, the asset, the URL, the digest and where the files go. It is
# printed by --dry-run, and it is the part of the install that the Unix twin
# is compared against -- so the two can be held to the same decisions and
# not only to the same refusals.
#
# The keys are the same on both platforms and the values are the platform's
# own: the asset names a different file on each side, and that is the
# difference between two installers for two platforms, not a divergence.
#
# The lines are written with the newline the shell writes and not with the
# one the host would: the two scripts are compared byte for byte, and a CRLF
# here is a byte the bash twin does not write.
[Console]::Out.Write("rgx install plan`n")
[Console]::Out.Write("channel: $Channel`n")
[Console]::Out.Write("version: $Version`n")
[Console]::Out.Write("asset: $asset`n")
[Console]::Out.Write("url: $url`n")
[Console]::Out.Write("digest: $expected`n")
[Console]::Out.Write("install-dir: $InstallDir`n")
[Console]::Out.Write("skip-checksum: $SkipChecksum`n")

if ($DryRun -eq 1) {
    exit 0
}

# THE OS HALF OF THE MACHINE CHECK, AND WHY IT STANDS HERE.
#
# The plan above is what scripts/check-twins.sh compares with the Unix twin's
# plan, and that comparison runs on the host the Unix twin serves -- Linux --
# where this installer's own OS check would refuse, and a refusal is not a
# plan. So the check stands after the plan instead of before it: a dry run
# downloads nothing and touches nothing, and the check is still between the
# caller and the download, which is the only thing it exists to prevent.
#
# The platform is read from the environment and not from `$IsWindows`,
# because that variable does not exist in Windows PowerShell 5.1 and
# `Set-StrictMode` turns a reference to it into an error.
if ($env:OS -ne 'Windows_NT') {
    [Console]::Error.Write("this installer serves Windows, and this machine is not Windows.`n")
    exit 1
}

$tmp = Join-Path $env:TEMP "rgx-install-$asset"
$staging = Join-Path $env:TEMP "rgx-staging-$(Get-Random)"

Write-Host "Downloading $url ..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing

if ($SkipChecksum -eq 0) {
    $actual = (Get-FileHash -Path $tmp -Algorithm SHA256).Hash
    if ($actual -ne $expected) {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        throw "SHA256 mismatch for $asset`n expected $expected`n got      $actual"
    }
    Write-Host "SHA256 verified." -ForegroundColor Green
} else {
    Write-Host "SHA256 verification skipped." -ForegroundColor Green
}

Expand-Archive -Path $tmp -DestinationPath $staging -Force

# THE ARCHIVE'S SHAPE IS NOT THE INSTALLER'S ASSUMPTION.
#
# The release packs the archive under a directory named after the release,
# so the binary is one level down. The binary is looked for wherever the
# archive put it -- at the root first, and in the tree when the archive
# nested it -- because an installer that looks in the wrong place installs
# nothing, says nothing, and does it after the download and the checksum
# have both succeeded. This is the same rule the bash twin follows, and it
# is the same words: "no rgx binary in $asset".
$binary = $null
$root = $null
foreach ($candidate in @(Join-Path $staging 'rgx.exe')) {
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        $binary = $candidate
        $root = $staging
        break
    }
}
if (-not $binary) {
    $found = Get-ChildItem -Path $staging -Filter 'rgx.exe' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $found) {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        Remove-Item $staging -Recurse -Force -ErrorAction SilentlyContinue
        throw "no rgx binary in $asset"
    }
    $binary = $found.FullName
    $root = $found.DirectoryName
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path $binary -Destination (Join-Path $InstallDir 'rgx.exe') -Force

# The licence travels with the binary. The archive carries all four texts,
# and an install that keeps the binary and drops the licence leaves the
# user with a binary whose licence is not beside it.
foreach ($doc in @('README.md', 'COPYING', 'LICENSE-APACHE', 'NOTICE')) {
    $from = Join-Path $root $doc
    if (Test-Path -LiteralPath $from -PathType Leaf) {
        Copy-Item -Path $from -Destination $InstallDir -Force
    }
}

Remove-Item $tmp -Force -ErrorAction SilentlyContinue
Remove-Item $staging -Recurse -Force -ErrorAction SilentlyContinue

# user PATH (idempotent prepend)
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $InstallDir) {
    [Environment]::SetEnvironmentVariable('Path', "$InstallDir;$userPath", 'User')
    Write-Host "Added $InstallDir to user PATH (open a new terminal to pick it up)." -ForegroundColor Yellow
}

$installed = & (Join-Path $InstallDir 'rgx.exe') --version
Write-Host "Installed: $installed -> $InstallDir" -ForegroundColor Green
