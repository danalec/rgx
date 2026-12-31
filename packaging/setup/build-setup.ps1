# build-setup.ps1 -- build the rgx Windows setup bundle (.exe) from an MSI.
#
#   pwsh -File packaging/setup/build-setup.ps1 -Version 0.3.0
#   pwsh -File packaging/setup/build-setup.ps1 -Version 0.3.0 -Platform arm64 -Msi .dist/rgx-0.3.0-aarch64.msi
#
# Wraps the per-machine MSI (packaging/msi/Product.wxs) in a compact WiX Burn
# bootstrapper (.exe) inspired by moonlight-qt. The MSI stays intact for
# WinGet, silent/enterprise deploys, and as the embedded payload of this setup.

[cmdletbinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Msi = "",
    [ValidateSet('x64', 'arm64')][string]$Platform = 'x64',
    [string]$Out = "",
    [switch]$SkipToolInstall,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$root = (Resolve-Path (Join-Path $here '..\..')).Path
$archName = if ($Platform -eq 'arm64') { 'aarch64' } else { 'x86_64' }

# --- 1. Validate version -----------------------------------------------------
$parts = $Version -split '\.'
if ($parts.Count -lt 3 -or $parts.Count -gt 4) {
    throw "the release version must have three or four numeric fields: $Version"
}
foreach ($part in $parts) {
    if ($part -notmatch '^\d+$' -or [int]$part -gt 65535) {
        throw "invalid numeric field '$part' in version: $Version"
    }
}

if (-not $Msi) { $Msi = Join-Path $root ".dist\rgx-$Version-$archName.msi" }
if (-not $Out) { $Out = Join-Path $root ".dist\rgx-$Version-$archName-setup.exe" }

# Fixed per-platform Bundle UpgradeCodes (distinct from the MSI UpgradeCodes).
$upgradeCode = if ($Platform -eq 'arm64') {
    '9B2E6C54-1F8A-4D37-B804-5C6A2E9F1D83'
} else {
    'C4D8F2A1-6E39-4B74-9A52-1E7C3B9D4F60'
}

Write-Host ">> setup bundle $Version ($Platform) -> UpgradeCode $upgradeCode"

# --- 2. WiX ------------------------------------------------------------------
$wix = Get-Command wix -ErrorAction SilentlyContinue
if (-not $wix) {
    $dotnetTools = Join-Path $env:USERPROFILE '.dotnet\tools'
    $candidate = Join-Path $dotnetTools 'wix.exe'
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        $env:PATH = "$dotnetTools;$env:PATH"
        $wix = Get-Command wix -ErrorAction SilentlyContinue
    } elseif (-not $SkipToolInstall) {
        Write-Host '>> installing the WiX 7 dotnet tool'
        dotnet tool install --global wix --version 7.0.1
        if ($LASTEXITCODE -ne 0) { throw 'the WiX tool could not be installed' }
        $env:PATH = "$dotnetTools;$env:PATH"
        $wix = Get-Command wix -ErrorAction SilentlyContinue
    }
}
if (-not $wix) {
    throw 'the WiX tool is not on PATH; install wix 7.0.1 or omit -SkipToolInstall'
}

wix eula accept wix7 2>$null | Out-Null
foreach ($ext in @('WixToolset.BootstrapperApplications.wixext', 'WixToolset.Util.wixext')) {
    $tracked = Join-Path $root ".wix\extensions\$ext\7.0.1"
    if ((Get-Location).Path -ne $root -or -not (Test-Path -LiteralPath $tracked -PathType Container)) {
        wix extension add "$ext/7.0.1" 2>$null | Out-Null
    }
}

# --- 3. Inputs & output guard ------------------------------------------------
if ((Test-Path -LiteralPath $Out -PathType Leaf) -and -not $Force) {
    $digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $Out).Hash.ToLower()
    throw "a setup bundle already exists at $Out (sha256 $digest); pass -Force to overwrite it."
}

$themeFile = Join-Path $here 'DarkTheme.xml'
$assetsDir = Join-Path $here 'assets'
$logoPng = Join-Path $root 'resources\logo.png'
$iconFile = Join-Path $root 'resources\rgx.ico'
$wxs = Join-Path $here 'Bundle.wxs'

$requiredAssets = @(
    'btn-primary.png',
    'btn-primary-hover.png',
    'btn-primary-pressed.png',
    'btn-secondary.png',
    'btn-secondary-hover.png',
    'btn-secondary-pressed.png',
    'divider.png',
    'card-bg.png'
) | ForEach-Object { Join-Path $assetsDir $_ }

foreach ($req in (@($Msi, $themeFile, $logoPng, $iconFile, $wxs) + $requiredAssets)) {
    if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
        throw "required setup input is missing: $req"
    }
}

$msiFull = (Resolve-Path -LiteralPath $Msi).Path
$msiLeaf = Split-Path $msiFull -Leaf

# --- 4. wix build ------------------------------------------------------------
New-Item -ItemType Directory -Force -Path (Split-Path $Out -Parent) | Out-Null
Write-Host ">> wix build bundle ($Platform) wrapping $msiLeaf"
wix build $wxs `
    -arch $Platform `
    -d "Version=$Version" `
    -d "Platform=$Platform" `
    -d "UpgradeCode=$upgradeCode" `
    -d "MsiPath=$msiFull" `
    -d "MsiName=$msiLeaf" `
    -d "ThemeFile=$themeFile" `
    -d "AssetsDir=$assetsDir" `
    -d "LogoPng=$logoPng" `
    -d "IconFile=$iconFile" `
    -ext WixToolset.BootstrapperApplications.wixext/7.0.1 `
    -ext WixToolset.Util.wixext/7.0.1 `
    -out $Out
if ($LASTEXITCODE -ne 0) { throw "wix build failed ($LASTEXITCODE)" }

if (-not (Test-Path -LiteralPath $Out -PathType Leaf)) { throw "wix build produced no setup executable at $Out" }
$item = Get-Item -LiteralPath $Out
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $Out).Hash.ToLower()
Write-Host ">> built $Out ($($item.Length) bytes, sha256 $sha)"
