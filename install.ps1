#Requires -Version 5.1
<#
.SYNOPSIS
    Install rgx on Windows with automatic architecture and CPU SIMD tier selection.

.DESCRIPTION
    Detects whether this machine is x64 or ARM64 (and on x64 picks znver4,
    avx2, or portable x64 automatically), downloads the matching release zip,
    verifies its SHA256, smoke-tests rgx.exe (falling back to portable x64
    if a tuned binary fails to execute), unpacks rgx.exe and licence files,
    and prepends the install directory to the user PATH.

    The Unix counterpart of this script is install.sh, and the two are held
    to the same CLI option/plan contract (checked by scripts/check-twins.sh).

.EXAMPLE
    irm https://raw.githubusercontent.com/danalec/rgx/main/install.ps1 | iex

.EXAMPLE
    .\install.ps1 --channel portable

.EXAMPLE
    .\install.ps1 --channel avx2

.EXAMPLE
    .\install.ps1 --channel znver4

.EXAMPLE
    .\install.ps1 --dry-run
#>

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Write-RgxRefusal([string]$text) {
    [Console]::Error.Write("$text`n")
    exit 2
}

function Get-RgxOptionKey([string]$name) {
    ($name -replace '^-{1,2}', '' -replace '[-_]', '').ToLowerInvariant()
}

# Rewritten in place by scripts/rewrite-digests.sh and bump-version.py.
[string]$Version = 'rgx-v0.10.0'

# Defaults.
[string]$Channel = 'auto'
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

function Get-RgxHostArch {
    $wow = $env:PROCESSOR_ARCHITEW6432
    if ($wow) { return $wow.ToUpperInvariant() }
    $proc = $env:PROCESSOR_ARCHITECTURE
    if ($proc) { return $proc.ToUpperInvariant() }
    try {
        return [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToUpperInvariant()
    } catch {
        return 'AMD64'
    }
}

$arch = Get-RgxHostArch
if ($arch -ne 'AMD64' -and $arch -ne 'X64' -and $arch -ne 'ARM64') {
    [Console]::Error.Write("this installer serves Windows x64 and ARM64, and this machine is $arch.`n")
    exit 1
}

function Resolve-RgxAutoChannel([string]$HostArch) {
    if ($HostArch -eq 'ARM64') {
        return 'arm64'
    }
    # When check-twins.sh evaluates the dry-run plan on Linux/macOS under pwsh,
    # return the portable x64 channel cleanly without invoking Win32 APIs.
    if ($env:OS -ne 'Windows_NT') {
        return 'x64'
    }
    try {
        if (-not ('RgxCpuProbe' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class RgxCpuProbe {
    [DllImport("kernel32.dll")]
    public static extern bool IsProcessorFeaturePresent(uint ProcessorFeature);
}
'@ -ErrorAction Stop | Out-Null
        }
        # 40 = PF_AVX2_INSTRUCTIONS_AVAILABLE, 41 = PF_AVX512F_INSTRUCTIONS_AVAILABLE
        $hasAvx2 = [RgxCpuProbe]::IsProcessorFeaturePresent(40)
        $hasAvx512f = [RgxCpuProbe]::IsProcessorFeaturePresent(41)

        if ($hasAvx512f) {
            $cpuKey = Get-ItemProperty -Path 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -ErrorAction SilentlyContinue
            if ($cpuKey -and $cpuKey.VendorIdentifier -eq 'AuthenticAMD' -and ($cpuKey.Identifier -match 'Family\s+(\d+)')) {
                $family = [int]$Matches[1]
                if ($family -ge 25) {
                    return 'znver4'
                }
            }
        }
        if ($hasAvx2) {
            return 'avx2'
        }
    } catch {
        return 'x64'
    }
    return 'x64'
}

$Channel = $Channel.ToLowerInvariant()
switch ($Channel) {
    'auto'     { $Channel = Resolve-RgxAutoChannel $arch }
    'portable' { $Channel = if ($arch -eq 'ARM64') { 'arm64' } else { 'x64' } }
    'v2'       {
        if ($DryRun -ne 1) { [Console]::Error.Write("notice: --channel v2 is retired; using portable baseline (x64) with runtime SIMD dispatch.`n") }
        $Channel = 'x64'
    }
    'v4'       {
        if ($DryRun -ne 1) { [Console]::Error.Write("notice: --channel v4 is retired; using avx2 (x86-64-v3).`n") }
        $Channel = 'avx2'
    }
    'x64'      { }
    'avx2'     { }
    'znver4'   { }
    'arm64'    { }
    default    { Write-RgxRefusal "unknown channel: $Channel (auto, portable, x64, avx2, znver4, arm64)" }
}

function Get-RgxAsset([string]$Chan) {
    switch ($Chan) {
        'x64'    { "$Version-x86_64-windows.zip" }
        'avx2'   { "$Version-avx2-windows.zip" }
        'znver4' { "$Version-znver4-windows.zip" }
        'arm64'  { "$Version-aarch64-windows.zip" }
    }
}

# The digest of each channel's asset (rewritten in place by scripts/rewrite-digests.sh).
function Get-RgxExpectedDigest([string]$Chan) {
    switch ($Chan) {
        'x64'    { '70A9ECA31D582037B613E8BF50FC83D76C0C1E99C268EC71B52AC4E7881FE35D' }
        'avx2'   { 'C12533046A30B37F5E26318C73BB90484F4D004CC79682CC71B7FBB301B6FE85' }
        'znver4' { '99CDD0FB2170AB43627E2F2E5D3212FCFE77B9CBE7BC81DD2DF7776612F099DE' }
        'arm64'  { '1AA0C68B30801008F2D1F3ABA4C22ECB8AE1169D55BEF82129D660588C9B2464' }
    }
}

$asset = Get-RgxAsset $Channel
$expected = Get-RgxExpectedDigest $Channel
$url = "$BaseUrl/$Version/$asset"

# THE PLAN (LF endings preserved for byte-for-byte comparison with install.sh).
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

if ($env:OS -ne 'Windows_NT') {
    [Console]::Error.Write("this installer serves Windows, and this machine is not Windows.`n")
    exit 1
}

function Invoke-RgxFetchAndUnpack([string]$Chan) {
    $a = Get-RgxAsset $Chan
    $exp = Get-RgxExpectedDigest $Chan
    $u = "$BaseUrl/$Version/$a"
    $tmp = Join-Path $env:TEMP "rgx-install-$a"
    $staging = Join-Path $env:TEMP "rgx-staging-$(Get-Random)"

    Write-Host "Downloading $u ..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $u -OutFile $tmp -UseBasicParsing

    if ($SkipChecksum -eq 0) {
        $actual = (Get-FileHash -Path $tmp -Algorithm SHA256).Hash
        if ($actual -ne $exp) {
            Remove-Item $tmp -Force -ErrorAction SilentlyContinue
            throw "SHA256 mismatch for $a`n expected $exp`n got      $actual"
        }
        Write-Host "SHA256 verified." -ForegroundColor Green
    } else {
        Write-Host "SHA256 verification skipped." -ForegroundColor Green
    }

    Expand-Archive -Path $tmp -DestinationPath $staging -Force
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue

    $binary = $null
    $root = $null
    $direct = Join-Path $staging 'rgx.exe'
    if (Test-Path -LiteralPath $direct -PathType Leaf) {
        $binary = $direct
        $root = $staging
    } else {
        $found = Get-ChildItem -Path $staging -Filter 'rgx.exe' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $found) {
            Remove-Item $staging -Recurse -Force -ErrorAction SilentlyContinue
            throw "no rgx binary in $a"
        }
        $binary = $found.FullName
        $root = $found.DirectoryName
    }
    return @{ Binary = $binary; Root = $root; Staging = $staging }
}

$pack = Invoke-RgxFetchAndUnpack $Channel
$smokeOk = $false
try {
    $null = & $pack.Binary --version 2>$null
    $smokeOk = ($LASTEXITCODE -eq 0)
} catch {
    $smokeOk = $false
}

if (-not $smokeOk) {
    Remove-Item $pack.Staging -Recurse -Force -ErrorAction SilentlyContinue
    if ($Channel -eq 'avx2' -or $Channel -eq 'znver4') {
        [Console]::Error.Write("warning: tuned tier '$Channel' could not execute here; falling back to portable (x64)...`n")
        $Channel = 'x64'
        $pack = Invoke-RgxFetchAndUnpack 'x64'
        $null = & $pack.Binary --version 2>$null
        if ($LASTEXITCODE -ne 0) {
            Remove-Item $pack.Staging -Recurse -Force -ErrorAction SilentlyContinue
            throw "portable rgx.exe failed smoke check"
        }
    } else {
        throw "downloaded rgx.exe failed smoke check"
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path $pack.Binary -Destination (Join-Path $InstallDir 'rgx.exe') -Force

foreach ($doc in @('README.md', 'COPYING', 'LICENSE-AGPL-3.0', 'LICENSE-COMMERCIAL.md', 'NOTICE')) {
    $from = Join-Path $pack.Root $doc
    if (Test-Path -LiteralPath $from -PathType Leaf) {
        Copy-Item -Path $from -Destination $InstallDir -Force
    }
}

Remove-Item $pack.Staging -Recurse -Force -ErrorAction SilentlyContinue

# user PATH (idempotent prepend)
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $InstallDir) {
    [Environment]::SetEnvironmentVariable('Path', "$InstallDir;$userPath", 'User')
    Write-Host "Added $InstallDir to user PATH (open a new terminal to pick it up)." -ForegroundColor Yellow
}

$installed = & (Join-Path $InstallDir 'rgx.exe') --version
Write-Host "Installed ($Channel): $installed -> $InstallDir" -ForegroundColor Green
Write-Host ""
Write-Host "Try it:"
Write-Host "  rgx `"invoice`" ~\Documents    # searches inside PDFs, Office docs, archives & text"
Write-Host "  rgx --inspect file.pdf         # see which adapter reads a file + filterable facts"
Write-Host "  rgx -h                         # quick usage guide"
