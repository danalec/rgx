# publish-homebrew.ps1 -- publish the formula to the personal Homebrew tap.
#
#   pwsh -File scripts/publish-homebrew.ps1 [-Version 0.1.0] [-DryRun]
#
# The tap is danalec/homebrew-rgx, NOT Homebrew/homebrew-core. The latter is
# Homebrew's own source repository; a formula submitted there is a pull
# request to somebody else's project, with their review, their CI and their
# template -- a template that requires a human author and a local Mac build,
# and a bot that closes a PR which does not fill it. The rgx formula is the
# rgx project's own, so it lives in a tap the project owns and is pushed
# straight to its main branch. The sibling rgy does the same with
# danalec/homebrew-rgy.
#
#   1. check that the release the formula names actually exists, and that
#      the formula carries a real digest and not a placeholder
#   2. clone the tap (it is one formula and a README)
#   3. put the formula -- the one this repository carries, with the url,
#      the sha256 and the version the release flow just rewrote -- into it
#   4. commit and push to main
#
# No fork, no pull request, no macOS CI of somebody else's repository. The
# formula is verified against the published release before it is pushed.
#
# The formula is called rgx, the way the crate is called rgx-search: the
# two registries took different names for the same binary, and the binary
# itself is rgx on both.
#
# Requires git and gh (authenticated). The tap is created if it is not
# there yet.
param(
    [string]$Version = "",
    [string]$Formula = "rgx",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

$tapRepo = "danalec/homebrew-rgx"

$formulaFile = "Formula/$Formula.rb"
if (-not (Test-Path $formulaFile)) {
    Write-Error "no formula at $formulaFile"
    exit 1
}

# The version comes from the formula, and the formula's url and sha256
# come from the release flow: they are the release's own data, rewritten
# when the release was published.
if (-not $Version) {
    $m = Select-String -Path $formulaFile -Pattern '^\s*version "([^"]+)"' | Select-Object -First 1
    if ($m) { $Version = $m.Matches.Groups[1].Value }
}
if (-not $Version) { Write-Error "no version in $formulaFile"; exit 1 }

$url = ""
$m = Select-String -Path $formulaFile -Pattern '^\s*url "([^"]+)"' | Select-Object -First 1
if ($m) { $url = $m.Matches.Groups[1].Value }
$sha = ""
$m = Select-String -Path $formulaFile -Pattern '^\s*sha256 "([^"]+)"' | Select-Object -First 1
if ($m) { $sha = $m.Matches.Groups[1].Value }
if (-not $url) { Write-Error "no url in $formulaFile"; exit 1 }
if (-not $sha) { Write-Error "no sha256 in $formulaFile"; exit 1 }
# The formula carries placeholders until the release flow rewrites them,
# and a digest of zeros is not a digest: a formula that carries one is a
# formula that installs nothing and says nothing about why.
if ($sha -notmatch '^[0-9a-fA-F]{64}$') { Write-Error "the sha256 in $formulaFile is not a digest: $sha"; exit 1 }
if ($sha -notmatch '[1-9a-fA-F]') { Write-Error "the sha256 in $formulaFile is a placeholder: $sha"; exit 1 }

Write-Host ">> $Formula $Version"
Write-Host ">> url    $url"
Write-Host ">> sha256 $sha"

# --- 1. the release has to exist --------------------------------------------
# A formula that names a URL that answers with something other than the
# file is a formula that installs nothing. The check is here, before the
# tap is touched.
Write-Host ">> checking the release"
try {
    $head = Invoke-WebRequest -Uri $url -Method Head -UseBasicParsing
    if ($head.StatusCode -ne 200) { throw "status $($head.StatusCode)" }
} catch {
    Write-Error "the release artifact is not there yet: $url"
    Write-Error "publish the release first (scripts/release-all.sh), then run this"
    exit 1
}

# --- 2. the tap -------------------------------------------------------------
gh repo view $tapRepo *> $null
if ($LASTEXITCODE -ne 0) {
    if ($DryRun) {
        Write-Host "[dry-run] would create the tap $tapRepo"
    } else {
        Write-Host ">> creating the tap $tapRepo"
        gh repo create $tapRepo --public --description "Homebrew tap for rgx (search inside everything)"
        if ($LASTEXITCODE -ne 0) { throw "the tap could not be created" }
    }
}

$work = Join-Path ([IO.Path]::GetTempPath()) "rgx-brew-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Force -Path $work | Out-Null
$tap = "$work/tap"
Write-Host ">> cloning $tapRepo"
git clone --quiet "https://github.com/$tapRepo.git" $tap 2>$null
if ($LASTEXITCODE -ne 0) {
    # A tap created moments ago can be empty; init it on main.
    New-Item -ItemType Directory -Force -Path $tap | Out-Null
    git -C $tap init --quiet -b main
    git -C $tap remote add origin "https://github.com/$tapRepo.git"
}
New-Item -ItemType Directory -Force -Path "$tap/Formula" | Out-Null
Copy-Item $formulaFile "$tap/$formulaFile" -Force

# --- 3. the commit ----------------------------------------------------------
git -C $tap add $formulaFile
# A formula whose bytes did not change is a release that was already
# published to the tap; do not make an empty commit for it.
git -C $tap -c user.name="danalec" -c user.email="danalec@gmail.com" commit --quiet -m "$Formula $Version"
if ($LASTEXITCODE -ne 0) {
    Write-Host ">> the tap already carries this formula; nothing to publish"
    exit 0
}

if ($DryRun) {
    Write-Host "[dry-run] would push $Formula $Version to $tapRepo main"
    git -C $tap show --stat --oneline HEAD
    exit 0
}

Write-Host ">> pushing $Formula $Version to $tapRepo main"
git -C $tap push --quiet "https://github.com/$tapRepo.git" HEAD:main
if ($LASTEXITCODE -ne 0) { throw "the push failed" }

Write-Host ""
Write-Host ">> published to https://github.com/$tapRepo"
Write-Host ">> install: brew tap danalec/rgx && brew install $Formula"
