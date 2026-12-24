# SPDX-License-Identifier: AGPL-3.0-only
# publish-cratesio.ps1 -- publish every package of the workspace to crates.io,
# in the order the dependency graph asks for.
#
#   pwsh -File scripts/publish-cratesio.ps1                 # dry-run
#   pwsh -File scripts/publish-cratesio.ps1 -Publish        # do it
#   pwsh -File scripts/publish-cratesio.ps1 -AllowExisting  # skip already-live crates
#   pwsh -File scripts/publish-cratesio.ps1 -SelfTest       # offline deterministic check
#
# Thin Windows twin over `scripts/publish-plan.py` (paired with
# `scripts/publish-cratesio.sh`).
param(
    [switch]$Publish,
    [switch]$AllowExisting,
    [switch]$SelfTest,
    [int]$Attempts = 24,
    [int]$WaitSeconds = 300
)

$ErrorActionPreference = "Stop"
$script = Join-Path $PSScriptRoot "publish-plan.py"
$pyArgs = @("-I", $script)
if ($Publish) { $pyArgs += "--publish" }
if ($AllowExisting) { $pyArgs += "--allow-existing" }
if ($SelfTest) { $pyArgs += "--self-test" }
$pyArgs += @("--attempts", "$Attempts", "--wait-seconds", "$WaitSeconds")

$python = if (Get-Command python3 -ErrorAction SilentlyContinue) { "python3" } else { "python" }
& $python @pyArgs
exit $LASTEXITCODE
