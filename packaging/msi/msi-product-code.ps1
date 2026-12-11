# msi-product-code.ps1 -- deterministic RFC 4122 UUIDv5 ProductCode per rgx release.
#
# Using a deterministic GUID per (version, architecture) ensures rebuilds of
# the same release keep the exact ProductCode while separate architectures stay
# distinct product lines with their own UpgradeCode namespaces.
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [ValidateSet('x86_64', 'aarch64')][string]$Arch = 'x86_64'
)

$namespace = [guid]'3F8C2A14-9D5E-4B67-A812-6E4F9C0B3D25'
$name = "rgx-machine/$Version"
if ($Arch -eq 'aarch64') {
    $namespace = [guid]'7A4E91C3-2B8F-4D56-9E03-8C1A5F7E2B49'
    $name = "rgx-machine-aarch64/$Version"
}

$ns = $namespace.ToByteArray()
# Network (big-endian) byte order for the UUIDv5 namespace per RFC 4122.
$network = [byte[]]@(
    $ns[3],$ns[2],$ns[1],$ns[0],
    $ns[5],$ns[4],$ns[7],$ns[6],
    $ns[8],$ns[9],$ns[10],$ns[11],$ns[12],$ns[13],$ns[14],$ns[15]
)
$bytes = [byte[]]($network + [Text.Encoding]::UTF8.GetBytes($name))
$sha = [System.Security.Cryptography.SHA1]::Create().ComputeHash($bytes)
$h = [byte[]]@($sha[0..15])
$h[6] = ($h[6] -band 0x0f) -bor 0x50   # version 5
$h[8] = ($h[8] -band 0x3f) -bor 0x80   # RFC 4122 variant
([guid]$h).ToString().ToUpper()
