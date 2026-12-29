# build-msi.ps1 -- build the rgx MSI from Windows release archives.
#
#   pwsh -File packaging/msi/build-msi.ps1 -Version 0.1.14 `
#       -Archive .dist/rgx-v0.1.14-x86_64-windows.zip `
#       -Avx2Archive .dist/rgx-v0.1.14-avx2-windows.zip `
#       -Znver4Archive .dist/rgx-v0.1.14-znver4-windows.zip
#   pwsh -File packaging/msi/build-msi.ps1 -Version 0.1.14 -Platform arm64 `
#       -Archive .dist/rgx-v0.1.14-aarch64-windows.zip
[cmdletbinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$Archive,
    [string]$Avx2Archive = "",
    [string]$Znver4Archive = "",
    [ValidateSet('x64', 'arm64')][string]$Platform = 'x64',
    [string]$Out = "",
    [switch]$SkipToolInstall,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$root = (Resolve-Path (Join-Path $here '..\..')).Path
$archName = if ($Platform -eq 'arm64') { 'aarch64' } else { 'x86_64' }
if (-not $Out) { $Out = Join-Path $root ".dist\rgx-$Version-$archName.msi" }

# --- 1. Version & GUIDs ----------------------------------------------------
$msiVersion = (& (Join-Path $here 'msi-version.ps1') -Version $Version | Select-Object -Last 1)
if (-not $msiVersion -or $msiVersion -notmatch '^\d+\.\d+\.\d+$') {
    throw "the version mapping failed for $Version"
}
$productCode = (& (Join-Path $here 'msi-product-code.ps1') -Version $Version -Arch $archName | Select-Object -Last 1)
if (-not $productCode -or $productCode -notmatch '^\{?[0-9A-F-]{36}\}?$') {
    throw "the ProductCode could not be derived for $Version"
}
# Distinct UpgradeCode per architecture so x64 and arm64 stay separate product lines.
$upgradeCode = if ($Platform -eq 'arm64') {
    '7A4E91C3-2B8F-4D56-9E03-8C1A5F7E2B49'
} else {
    '3F8C2A14-9D5E-4B67-A812-6E4F9C0B3D25'
}
Write-Host ">> release $Version ($Platform) -> ProductVersion $msiVersion, ProductCode $productCode"

# --- 2. WiX ----------------------------------------------------------------
if (-not $SkipToolInstall) {
    $wix = Get-Command wix -ErrorAction SilentlyContinue
    if (-not $wix) {
        Write-Host '>> installing the WiX 7 dotnet tool'
        dotnet tool install --global wix --version 7.0.1
        if ($LASTEXITCODE -ne 0) { throw 'the WiX tool could not be installed' }
        $env:PATH = "$env:USERPROFILE\.dotnet\tools;$env:PATH"
    }
}
wix eula accept wix7 2>$null | Out-Null
if ((Get-Location).Path -ne $root -or -not (Test-Path -LiteralPath (Join-Path $root '.wix\extensions\WixToolset.UI.wixext\7.0.1') -PathType Container)) {
    wix extension add WixToolset.UI.wixext/7.0.1 2>$null | Out-Null
}

# --- 3. Stage --------------------------------------------------------------
if ((Test-Path -LiteralPath $Out -PathType Leaf) -and -not $Force) {
    $digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $Out).Hash.ToLower()
    throw ("an MSI for $Version already exists at $Out (sha256 $digest); pass -Force to overwrite it.")
}
if (-not (Test-Path -LiteralPath $Archive -PathType Leaf)) {
    throw "the release archive does not exist: $Archive"
}

function Find-RgxBinary([string]$ExtractDir) {
    $found = Get-ChildItem -Path $ExtractDir -Filter 'rgx.exe' -Recurse -File | Select-Object -First 1
    if (-not $found) { throw "archive in $ExtractDir contains no rgx.exe" }
    return $found
}

$stage = Join-Path $root ".dist\stage-msi-$Version-$archName"
$extractRoot = Join-Path $root ".dist\extract-msi-$Version-$archName"
foreach ($dir in @($stage, $extractRoot)) {
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}

try {
    $baseExtract = Join-Path $extractRoot 'base'
    Write-Host ">> extracting $Archive"
    Expand-Archive -LiteralPath $Archive -DestinationPath $baseExtract -Force
    $baseExe = Find-RgxBinary $baseExtract
    $baseDir = $baseExe.DirectoryName

    Copy-Item -LiteralPath $baseExe.FullName -Destination (Join-Path $stage 'rgx.exe') -Force
    foreach ($doc in @('README.md', 'COPYING', 'NOTICE', 'LICENSE-AGPL-3.0', 'LICENSE-COMMERCIAL.md')) {
        $srcDoc = Join-Path $baseDir $doc
        if (-not (Test-Path -LiteralPath $srcDoc -PathType Leaf)) {
            $fallback = Join-Path $root $doc
            if (-not (Test-Path -LiteralPath $fallback -PathType Leaf)) {
                throw "missing required document $doc"
            }
            $srcDoc = $fallback
        }
        Copy-Item -LiteralPath $srcDoc -Destination (Join-Path $stage $doc) -Force
    }

    foreach ($name in @('rgx.exe', 'README.md', 'COPYING', 'NOTICE', 'LICENSE-AGPL-3.0', 'LICENSE-COMMERCIAL.md')) {
        if (-not (Test-Path -LiteralPath (Join-Path $stage $name) -PathType Leaf)) {
            throw "the stage is missing $name"
        }
    }

    $tiers = 0
    if ($Platform -eq 'x64' -and $Avx2Archive -and $Znver4Archive) {
        if (-not (Test-Path -LiteralPath $Avx2Archive -PathType Leaf)) { throw "missing Avx2Archive: $Avx2Archive" }
        if (-not (Test-Path -LiteralPath $Znver4Archive -PathType Leaf)) { throw "missing Znver4Archive: $Znver4Archive" }

        foreach ($pair in @(@('avx2', $Avx2Archive), @('znver4', $Znver4Archive))) {
            $tierName = $pair[0]
            $tierArchive = $pair[1]
            $tierExtract = Join-Path $extractRoot $tierName
            $tierStage = Join-Path $stage $tierName
            New-Item -ItemType Directory -Force -Path $tierStage | Out-Null
            Expand-Archive -LiteralPath $tierArchive -DestinationPath $tierExtract -Force
            $tierExe = Find-RgxBinary $tierExtract
            Copy-Item -LiteralPath $tierExe.FullName -Destination (Join-Path $tierStage 'rgx.exe') -Force
        }

        Write-Host '>> building static-CRT custom action (cputier.dll)'
        $targetDir = Join-Path $root 'target'
        $dllDir = Join-Path $targetDir 'x86_64-pc-windows-msvc\release'
        $prevRustflags = [Environment]::GetEnvironmentVariable('CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS', 'Process')
        [Environment]::SetEnvironmentVariable('CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS', '-C target-feature=+crt-static', 'Process')
        try {
            cargo build --release --locked `
                --target-dir $targetDir `
                --manifest-path (Join-Path $here 'cputier\Cargo.toml') `
                --target x86_64-pc-windows-msvc
            $cputierExit = $LASTEXITCODE
        } finally {
            [Environment]::SetEnvironmentVariable('CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS', $prevRustflags, 'Process')
        }
        if ($cputierExit -ne 0) { throw "building cputier.dll failed ($cputierExit)" }
        Copy-Item -LiteralPath (Join-Path $dllDir 'cputier.dll') -Destination (Join-Path $stage 'cputier.dll') -Force
        $tiers = 1
    }
    $what = if ($tiers -eq 1) { 'carries portable + avx2 + znver4 builds' } else { 'carries one build' }
    Write-Host ">> the package $what"

    # --- 4. wix build ------------------------------------------------------
    New-Item -ItemType Directory -Force -Path (Split-Path $Out -Parent) | Out-Null
    $wxs = Join-Path $here 'Product.wxs'
    Write-Host ">> wix build ($Platform)"
    wix build $wxs `
        -arch $Platform `
        -d "MsiVersion=$msiVersion" `
        -d "Version=$Version" `
        -d "ProductCode=$productCode" `
        -d "UpgradeCode=$upgradeCode" `
        -d "Tiers=$tiers" `
        -d "Stage=$stage" `
        -d "LicenseRtf=$(Join-Path $here 'license.rtf')" `
        -d "Resources=$(Join-Path $root 'resources')" `
        -ext WixToolset.UI.wixext `
        -out $Out
    if ($LASTEXITCODE -ne 0) { throw "wix build failed ($LASTEXITCODE)" }

    if (-not (Test-Path -LiteralPath $Out -PathType Leaf)) {
        throw "wix build produced no MSI at $Out"
    }
    Write-Host ">> built $Out ($((Get-Item $Out).Length) bytes)"

    # --- 5. validate -------------------------------------------------------
    Write-Host '>> wix msi validate'
    wix msi validate $Out
    if ($LASTEXITCODE -ne 0) { throw "the MSI failed validation ($LASTEXITCODE)" }
    Write-Host ">> rgx $Version MSI ($Platform) is ready: $Out"
} finally {
    if (Test-Path -LiteralPath $extractRoot) {
        Remove-Item -LiteralPath $extractRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
