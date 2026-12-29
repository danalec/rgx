# stamp-count.ps1 -- stamp passing/ignored test counts into AGENTS.md and .github/workflows/ci.yml.
# Windows counterpart of scripts/stamp-count.sh.
param(
    [Parameter(Mandatory = $true)][string]$Agents,
    [Parameter(Mandatory = $true)][string]$Workflow,
    [Parameter(Mandatory = $true)][int]$Passed,
    [Parameter(Mandatory = $true)][int]$Ignored,
    [string]$Date = '',
    [string]$Note = ''
)

$ErrorActionPreference = 'Stop'

function Die([string]$message) {
    [Console]::Error.WriteLine($message)
    exit 2
}

if (-not $Date) { $Date = (Get-Date).ToString('yyyy-MM-dd') }

if ($Note.Contains(':')) { Die 'the note cannot hold a colon: it ends the header of the clause' }
if ($Note.Contains([char]10) -or $Note.Contains([char]13)) { Die 'the note cannot hold a newline: it is one clause' }

if (-not (Test-Path -LiteralPath $Agents)) { Die "the notes file is not there: $Agents" }
if (-not (Test-Path -LiteralPath $Workflow)) { Die "the workflow file is not there: $Workflow" }

$formatted = $Passed.ToString('N0', [System.Globalization.CultureInfo]::InvariantCulture)

# Use 1:1 Latin-1 byte mapping so regex character indices match file byte offsets and preserve CRLF/LF.
$latin = [System.Text.Encoding]::GetEncoding(28591)
$utf8 = [System.Text.UTF8Encoding]::new($false)

# Replace the first match of a pattern with a literal, byte for byte.
function Replace-First([string]$path, [string]$pattern, [string]$literal) {
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $text = $latin.GetString($bytes)
    $found = [regex]::Match($text, $pattern)
    if (-not $found.Success) { return $false }
    $spliced = $latin.GetBytes($text.Substring(0, $found.Index)) +
        $utf8.GetBytes($literal) +
        $latin.GetBytes($text.Substring($found.Index + $found.Length))
    [System.IO.File]::WriteAllBytes($path, $spliced)
    return $true
}

# The count of the tests, in the notes and in the workflow.
if (-not (Replace-First $Agents '\*\*[0-9,]+ tests pass, [0-9]+ fail, [0-9]+ ignored\*\*' "**$formatted tests pass, 0 fail, $Ignored ignored**")) {
    Die 'the notes have no count of tests to stamp'
}
if (-not (Replace-First $Workflow 'the [0-9,]+ tests in the workspace' "the $formatted tests in the workspace")) {
    Die 'the workflow has no count of tests to stamp'
}

if ($Note) {
    # The header of the newest clause: from its "(" to the first ":" after
    # the date. The header can hold more than one line, so the colon that
    # ends it is looked for in the text that follows it and not in a line
    # of its own. The body of the clause is everything from that colon on,
    # and it stays.
    # The header is put together with a concatenation and not with an
    # interpolation: a note that holds a quote would end the string.
    $header = '(re-snapped ' + $Date + ', after ' + $Note + ' landed:'
    if (-not (Replace-First $Agents '\(re-snapped [0-9]{4}-[0-9]{2}-[0-9]{2}[^:]*:' $header)) {
        Die 'the notes have no clause to stamp: no (re-snapped YYYY-MM-DD'
    }
}

# The line is written with a line feed and not with the carriage return
# the shell of Windows would write: the two twins are the same job, and
# the bytes they say are the same bytes.
[Console]::Out.Write("stamped: $formatted tests pass, $Ignored ignored, on $Date`n")
