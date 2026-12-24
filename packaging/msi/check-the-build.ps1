# check-the-build.ps1 -- verify an installed rgx MSI directory.
#
#   pwsh -File packaging/msi/check-the-build.ps1 -Dir "C:\Program Files\rgx" -Platform x64
param(
    [Parameter(Mandatory = $true)][string]$Dir,
    [ValidateSet('x64', 'arm64')][string]$Platform = 'x64'
)

$ErrorActionPreference = 'Stop'

$exe = Join-Path $Dir 'rgx.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "the MSI did not install $exe"
}
foreach ($doc in @('README.md', 'COPYING', 'NOTICE', 'LICENSE-AGPL-3.0', 'LICENSE-COMMERCIAL.md')) {
    if (-not (Test-Path -LiteralPath (Join-Path $Dir $doc) -PathType Leaf)) {
        throw "the MSI did not install $doc"
    }
}

& $exe --version
if ($LASTEXITCODE -ne 0) { throw "installed rgx.exe --version failed ($LASTEXITCODE)" }

$sample = Join-Path $env:TEMP "rgx-msi-smoke-$PID.txt"
Set-Content -LiteralPath $sample -Value "smoke`n" -NoNewline
try {
    & $exe smoke $sample
    if ($LASTEXITCODE -ne 0) { throw "installed rgx.exe smoke search failed ($LASTEXITCODE)" }
} finally {
    Remove-Item -LiteralPath $sample -Force -ErrorAction SilentlyContinue
}

if ($Platform -eq 'x64') {
    $hasAvx2 = Test-Path -LiteralPath (Join-Path $Dir 'avx2\rgx.exe') -PathType Leaf
    $hasZnver4 = Test-Path -LiteralPath (Join-Path $Dir 'znver4\rgx.exe') -PathType Leaf
    if ($hasAvx2 -and $hasZnver4) {
        throw 'both tuned tier folders (avx2 and znver4) were installed at once'
    }
    if ($hasAvx2) {
        $from = (Get-FileHash -LiteralPath (Join-Path $Dir 'avx2\rgx.exe') -Algorithm SHA256).Hash
        $root = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        if ($from -ne $root) { throw 'installed rgx.exe does not match avx2\rgx.exe' }
        Write-Host 'verified: x64 MSI installed avx2 tier at root'
    } elseif ($hasZnver4) {
        $from = (Get-FileHash -LiteralPath (Join-Path $Dir 'znver4\rgx.exe') -Algorithm SHA256).Hash
        $root = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        if ($from -ne $root) { throw 'installed rgx.exe does not match znver4\rgx.exe' }
        Write-Host 'verified: x64 MSI installed znver4 tier at root'
    } else {
        Write-Host 'verified: x64 MSI installed portable baseline at root'
    }
} else {
    Write-Host 'verified: arm64 MSI installed rgx.exe'
}
