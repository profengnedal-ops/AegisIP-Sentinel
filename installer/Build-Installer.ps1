param(
    [string] $Version = '1.0.0',
    [string[]] $Architectures = @('win-x64', 'win-x86'),
    [string] $BuildDirectory,
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$buildRoot = Join-Path $PSScriptRoot 'build'
$outputRoot = Join-Path $PSScriptRoot 'dist'
if (-not [string]::IsNullOrWhiteSpace($BuildDirectory)) {
    $buildRoot = [System.IO.Path]::GetFullPath($BuildDirectory)
}
if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $outputRoot = [System.IO.Path]::GetFullPath($OutputDirectory)
}
$solution = Join-Path $repositoryRoot 'AegisIP.sln'
$innoCompiler = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue

if ($null -eq $innoCompiler) {
    $candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
    )
    $innoCompilerPath = $candidates |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
    if ($null -eq $innoCompilerPath) {
        throw 'Inno Setup 6 compiler (ISCC.exe) is required to create Setup.exe. Install Inno Setup 6, then rerun this script.'
    }
} else {
    $innoCompilerPath = $innoCompiler.Source
}

if ($Version -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') {
    throw 'Version must use numeric components, for example 1.0.0.'
}

foreach ($architecture in $Architectures) {
    if ($architecture -notin @('win-x64', 'win-x86')) {
        throw "Unsupported architecture '$architecture'. Use win-x64 or win-x86."
    }
}
if ($Architectures.Count -eq 0) {
    throw 'At least one architecture must be selected.'
}

$dotnet = Get-Command 'dotnet.exe' -ErrorAction SilentlyContinue
if ($null -eq $dotnet) {
    throw '.NET 10 SDK was not found on PATH.'
}

$sdkVersion = (& $dotnet.Source --version).Trim()
if ($LASTEXITCODE -ne 0) { throw "Unable to determine the .NET SDK version (exit code $LASTEXITCODE)." }
if ($sdkVersion -notmatch '^10\.') {
    throw ".NET 10 SDK is required; dotnet resolved to SDK '$sdkVersion'."
}

& $dotnet.Source restore $solution --locked-mode
if ($LASTEXITCODE -ne 0) { throw "Locked dependency restore failed with exit code $LASTEXITCODE." }

& $dotnet.Source test $solution --no-restore --configuration Release
if ($LASTEXITCODE -ne 0) { throw "Tests failed with exit code $LASTEXITCODE." }

New-Item -ItemType Directory -Force -Path $buildRoot, $outputRoot | Out-Null
$installerFiles = [System.Collections.Generic.List[string]]::new()
foreach ($architecture in $Architectures) {
    $architectureRoot = Join-Path $buildRoot $architecture
    $appOutput = Join-Path $architectureRoot 'app'
    $serviceOutput = Join-Path $architectureRoot 'service'
    New-Item -ItemType Directory -Force -Path $appOutput, $serviceOutput | Out-Null

    & $dotnet.Source publish (Join-Path $repositoryRoot 'src\AegisIP.App\AegisIP.App.csproj') `
        --configuration Release --runtime $architecture --self-contained true --no-restore --output $appOutput
    if ($LASTEXITCODE -ne 0) { throw "WPF publish for $architecture failed with exit code $LASTEXITCODE." }

    & $dotnet.Source publish (Join-Path $repositoryRoot 'src\AegisIP.Service\AegisIP.Service.csproj') `
        --configuration Release --runtime $architecture --self-contained true --no-restore --output $serviceOutput
    if ($LASTEXITCODE -ne 0) { throw "Service publish for $architecture failed with exit code $LASTEXITCODE." }

    $innoArchitecture = if ($architecture -eq 'win-x64') { 'x64' } else { 'x86' }
    $installerScript = Join-Path $PSScriptRoot 'AegisIP.iss'
    & $innoCompilerPath "/DAppVersion=$Version" "/DAppArch=$innoArchitecture" "/DBuildRoot=$buildRoot" "/O$outputRoot" $installerScript
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation for $architecture failed with exit code $LASTEXITCODE." }

    $installerPath = Join-Path $outputRoot "AegisIP-Sentinel-win-$innoArchitecture-Setup.exe"
    if (-not (Test-Path -LiteralPath $installerPath -PathType Leaf)) {
        throw "The installer for $architecture was not created at '$installerPath'."
    }
    $installerFiles.Add($installerPath)
}

$checksumLines = foreach ($installerPath in $installerFiles) {
    $hash = (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $([System.IO.Path]::GetFileName($installerPath))"
}
Set-Content -LiteralPath (Join-Path $outputRoot 'SHA256SUMS.txt') -Value $checksumLines -Encoding Ascii

Write-Output "Installers created in '$outputRoot'."