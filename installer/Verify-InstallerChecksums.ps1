param(
    [string] $Directory = (Join-Path $PSScriptRoot 'dist')
)

$ErrorActionPreference = 'Stop'
$expectedNames = @(
    'AegisIP-Sentinel-win-x64-Setup.exe',
    'AegisIP-Sentinel-win-x86-Setup.exe'
)
$checksumFile = Join-Path $Directory 'SHA256SUMS.txt'

if (-not (Test-Path -LiteralPath $checksumFile -PathType Leaf)) {
    throw "Checksum manifest was not found at '$checksumFile'."
}

$installers = @(Get-ChildItem -LiteralPath $Directory -Filter '*-Setup.exe' -File)
if ($installers.Count -ne $expectedNames.Count) {
    throw "Expected exactly $($expectedNames.Count) setup executables; found $($installers.Count)."
}

foreach ($expectedName in $expectedNames) {
    if (-not ($installers.Name -contains $expectedName)) {
        throw "Expected installer '$expectedName' was not found."
    }
}

$lines = @(Get-Content -LiteralPath $checksumFile)
if ($lines.Count -ne $expectedNames.Count) {
    throw "Checksum manifest must contain exactly $($expectedNames.Count) entries."
}

$verifiedNames = @{}
foreach ($line in $lines) {
    $match = [regex]::Match($line, '^(?<hash>[0-9a-fA-F]{64})  (?<name>.+)$')
    if (-not $match.Success) {
        throw "Malformed checksum entry: '$line'."
    }

    $name = $match.Groups['name'].Value
    if ($expectedNames -notcontains $name) {
        throw "Unexpected file in checksum manifest: '$name'."
    }
    if ($verifiedNames.ContainsKey($name)) {
        throw "Duplicate checksum entry for '$name'."
    }

    $filePath = Join-Path $Directory $name
    if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        throw "File referenced by checksum manifest was not found: '$filePath'."
    }

    $actualHash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash
    if ($actualHash -ine $match.Groups['hash'].Value) {
        throw "SHA-256 mismatch for '$name'."
    }

    $verifiedNames[$name] = $true
    Write-Output "Verified SHA-256: $name"
}
