<#
.SYNOPSIS
    Verify vendoring rules across workspace manifests and vendored trees.
    Windows counterpart of scripts/check-vendoring.sh.
#>

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$failures = New-Object System.Collections.Generic.List[string]

function Add-Failure([string]$msg) {
    $script:failures.Add($msg) | Out-Null
    Write-Host "  FAIL: $msg" -ForegroundColor Red
}

Write-Host "checking vendoring rules in $repoRoot" -ForegroundColor Cyan

# --- 1. no upstream reference in any manifest ---------------------------------
Write-Host "`n[1/4] no upstream in manifests" -ForegroundColor Cyan
$manifests = @()
$manifests += Get-ChildItem -Path . -Filter 'Cargo.toml' -Recurse -File |
    Where-Object { $_.FullName -notmatch '[\\/]target[\\/]' }
$manifests += Get-ChildItem -Path . -Filter 'Cargo.lock' -Recurse -File |
    Where-Object { $_.FullName -notmatch '[\\/]target[\\/]' }
$manifests += Get-ChildItem -Path . -Filter 'config.toml' -Recurse -File |
    Where-Object { $_.FullName -like '*\.cargo\*' -and $_.FullName -notmatch '[\\/]target[\\/]' }

foreach ($f in $manifests) {
    $rel = Resolve-Path -Relative $f.FullName
    $lineNo = 0
    foreach ($line in Get-Content $f.FullName) {
        $lineNo++
        # drop comments: a full-line '#' and any trailing ' #'
        $code = ($line -split '#', 2)[0]
        if ($code -match '(?i)vendored from') {
            Add-Failure "$rel`:$lineNo references upstream source in manifest code: $($line.Trim())"
        }
    }
}
if ($failures.Count -eq 0) {
    Write-Host "  ok: $($manifests.Count) manifests clean" -ForegroundColor Green
}

# --- 2. no [patch] in .cargo/config.toml ----------------------------------
Write-Host "`n[2/4] no [patch] redirects" -ForegroundColor Cyan
$cfg = Join-Path $repoRoot '.cargo\config.toml'
if (Test-Path $cfg) {
    if ((Get-Content $cfg -Raw) -match '(?m)^\s*\[patch') {
        Add-Failure ".cargo/config.toml has a [patch] section; it could redirect a dependency to a local checkout"
    } else {
        Write-Host "  ok: no [patch] section" -ForegroundColor Green
    }
} else {
    Write-Host "  ok: no .cargo/config.toml" -ForegroundColor Green
}

# --- 3. vendored trees declare provenance ---------------------------------
Write-Host "`n[3/4] vendored trees declare provenance" -ForegroundColor Cyan
$vendoredRoots = @('crates\rgx-adapters-archive\src\sevenz', 'crates\rar-codec\src', 'crates\rgx-core\src\memmap2')
$checked = 0
foreach ($vroot in $vendoredRoots) {
    $dir = Join-Path $repoRoot $vroot
    if (-not (Test-Path $dir)) { continue }
    $rootName = $null
    foreach ($candidate in @('mod.rs', 'lib.rs')) {
        if (Test-Path (Join-Path $dir $candidate)) { $rootName = $candidate; break }
    }
    if ($null -eq $rootName) {
        Add-Failure "$vroot has no mod.rs or lib.rs to carry tree-level provenance"
        continue
    }
    $checked++
    $root = Join-Path $dir $rootName
    $head = (Get-Content $root -TotalCount 25) -join "`n"
    # A vendored tree must name its upstream source. The accepted
    # markers are `vendored from` (legacy trees) or `independent
    # reimplementation` (current trees); if neither is present the tree
    # has no provenance to audit.
    if ($head -notmatch '(?i)(vendored from|independent reimplementation)') {
        Add-Failure "$vroot\$rootName does not name its upstream source; add a tree-level provenance header (vendored from / independent reimplementation)"
    } else {
        $n = (Get-ChildItem -Path $dir -Filter '*.rs' -File).Count
        Write-Host "  ok: $vroot\$rootName declares provenance for $n files" -ForegroundColor Green
    }
}
if ($checked -eq 0) {
    Write-Host "  ok: no vendored trees configured yet" -ForegroundColor Green
}

# --- 4. no unexpected external crates -------------------------------------
$knownExternal = @{
    'tanukijson'    = 'author''s #![no_std] + std SIMD JSON engine'
    'bpath'         = 'author''s #![no_std] shortest-path & graph engine'
    'bpath-simd'    = 'author''s #![no_std] runtime-SIMD shortest-path & graph engine'
    'mimalloc'      = 'optional Windows-only allocator (--features mimalloc, off by default)'
    'regex'         = 'dev-dependency differential oracle for rgx-core syntax and searcher tests'
    'ignore'        = 'dev-dependency differential oracle for tests/walk_diff.rs'
    'flate2'        = 'dev-dependency for test fixtures'
    'zip'           = 'dev-dependency for test fixtures'
    'libfuzzer-sys' = 'fuzz harness only; not part of a shipped build'
}

Write-Host "`n[4/4] no unexpected external crates" -ForegroundColor Cyan

# A dependency section is any [..dependencies] table, including
# target-specific ones. Everything else is not a dependency list.
$depSection = $false
$external = New-Object System.Collections.Generic.List[object]
foreach ($f in $manifests) {
    if ($f.Name -ne 'Cargo.toml') { continue }
    $rel = Resolve-Path -Relative $f.FullName
    $section = ''
    $lineNo = 0
    foreach ($line in Get-Content $f.FullName) {
        $lineNo++
        $trimmed = $line.Trim()
        if ($trimmed -match '^\[+\s*([^\]]+?)\s*\]+$') {
            $section = $matches[1]
            $depSection = ($section -match '(^|\.)(dev-|build-)?dependencies$')
            continue
        }
        if (-not $depSection) { continue }
        $code = ($trimmed -split '#', 2)[0].Trim()
        if ($code -notmatch '^([A-Za-z0-9_-]+)\s*=') { continue }
        $name = $matches[1]
        # path = ... is an in-tree crate; workspace = true inherits one.
        if ($code -match '\bpath\s*=') { continue }
        if ($code -match '\bworkspace\s*=') { continue }
        $external.Add([pscustomobject]@{ Name = $name; Where = "$rel`:$lineNo" })
    }
}

$unexpected = New-Object System.Collections.Generic.List[object]
$seen = @{}
foreach ($d in $external) {
    if ($seen.ContainsKey($d.Name)) { continue }
    $seen[$d.Name] = $true
    if (-not $knownExternal.ContainsKey($d.Name)) {
        $unexpected.Add($d)
    }
}

if ($unexpected.Count -gt 0) {
    foreach ($d in $unexpected) {
        Add-Failure "$($d.Where): external dependency '$($d.Name)' is not in the known-remaining list; either it is in-tree (use path =) or add it with what replaces it"
    }
} else {
    Write-Host "  ok: no unlisted external crates" -ForegroundColor Green
}

# Report what is still outstanding. This is the number to drive to zero.
$remaining = ($seen.Keys | Where-Object { $knownExternal.ContainsKey($_) } | Sort-Object)
if ($remaining.Count -gt 0) {
    Write-Host "  $($remaining.Count) known external dependenc(ies) still to remove:" -ForegroundColor Yellow
    foreach ($name in $remaining) {
        Write-Host "    - $name ($($knownExternal[$name]))" -ForegroundColor Yellow
    }
} else {
    Write-Host "  zero external dependencies: the invariant holds" -ForegroundColor Green
}

# --- result ----------------------------------------------------------------
Write-Host ""
if ($failures.Count -gt 0) {
    Write-Host "vendoring check FAILED: $($failures.Count) violation(s)" -ForegroundColor Red
    exit 1
}
Write-Host "vendoring check passed" -ForegroundColor Green
exit 0
