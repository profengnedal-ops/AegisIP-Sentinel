# [Draft / Needs Local Verification] Run only on the Hyper-V test host with licensed Windows media.
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string] $Windows10X86Iso,

    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string] $Windows10X64Iso,

    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string] $Windows11X64Iso,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $RootPath,

    [switch] $ConfirmLicensedMedia
)

$ErrorActionPreference = 'Stop'
$switchName = 'AegisIP-Isolated-Switch'
$definitions = @(
    [pscustomobject]@{
        Name = 'AegisIP-Win10-x86'
        Iso = $Windows10X86Iso
        Generation = 1
        MemoryBytes = 2GB
        DiskBytes = 64GB
        CpuCount = 2
    },
    [pscustomobject]@{
        Name = 'AegisIP-Win10-x64'
        Iso = $Windows10X64Iso
        Generation = 2
        MemoryBytes = 4GB
        DiskBytes = 80GB
        CpuCount = 2
    },
    [pscustomobject]@{
        Name = 'AegisIP-Win11-x64'
        Iso = $Windows11X64Iso
        Generation = 2
        MemoryBytes = 4GB
        DiskBytes = 80GB
        CpuCount = 2
    }
)

if (-not $ConfirmLicensedMedia) {
    throw 'Pass -ConfirmLicensedMedia only after confirming the supplied Windows ISO files are licensed for this test use.'
}

$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell session with Hyper-V management rights.'
}

Import-Module Hyper-V -ErrorAction Stop
$root = [IO.Path]::GetFullPath($RootPath)
foreach ($definition in $definitions) {
    $iso = Get-Item -LiteralPath $definition.Iso
    if ($iso.Length -eq 0) {
        throw "The supplied ISO is empty: '$($definition.Iso)'."
    }
    if (Get-VM -Name $definition.Name -ErrorAction SilentlyContinue) {
        throw "VM '$($definition.Name)' already exists; no existing VM will be modified."
    }
    $vmDirectory = Join-Path $root $definition.Name
    $vhdxPath = Join-Path $vmDirectory ($definition.Name + '.vhdx')
    if (Test-Path -LiteralPath $vmDirectory) {
        throw "The VM directory already exists: '$vmDirectory'."
    }
    if (Test-Path -LiteralPath $vhdxPath) {
        throw "The VM disk already exists: '$vhdxPath'."
    }
}

$existingSwitch = Get-VMSwitch -Name $switchName -ErrorAction SilentlyContinue
if ($existingSwitch -and $existingSwitch.SwitchType -ne 'Private') {
    throw "Switch '$switchName' exists but is not Private; refusing to reuse it."
}
if (-not $existingSwitch) {
    if (-not $PSCmdlet.ShouldProcess($switchName, 'Create a Hyper-V Private switch with no host adapter')) {
        return
    }
    New-VMSwitch -Name $switchName -SwitchType Private | Out-Null
}

$createdNames = [System.Collections.Generic.List[string]]::new()
foreach ($definition in $definitions) {
    $vmDirectory = Join-Path $root $definition.Name
    $vhdxPath = Join-Path $vmDirectory ($definition.Name + '.vhdx')
    if (-not $PSCmdlet.ShouldProcess($definition.Name, 'Create isolated VM and attach licensed Windows ISO')) {
        continue
    }

    New-Item -ItemType Directory -Path $vmDirectory | Out-Null
    New-VHD -Path $vhdxPath -Dynamic -SizeBytes $definition.DiskBytes | Out-Null
    New-VM -Name $definition.Name `
        -Generation $definition.Generation `
        -MemoryStartupBytes $definition.MemoryBytes `
        -VHDPath $vhdxPath `
        -Path $vmDirectory `
        -SwitchName $switchName | Out-Null
    Set-VMProcessor -VMName $definition.Name -Count $definition.CpuCount

    $dvdDrive = Get-VMDvdDrive -VMName $definition.Name
    if (-not $dvdDrive) {
        Add-VMDvdDrive -VMName $definition.Name | Out-Null
        $dvdDrive = Get-VMDvdDrive -VMName $definition.Name
    }
    Set-VMDvdDrive -VMDvdDrive $dvdDrive -Path $definition.Iso

    if ($definition.Generation -eq 2) {
        Set-VMFirmware -VMName $definition.Name `
            -EnableSecureBoot On `
            -SecureBootTemplate MicrosoftWindows
    }
    if ($definition.Name -eq 'AegisIP-Win11-x64') {
        Set-VMKeyProtector -VMName $definition.Name -NewLocalKeyProtector
        Enable-VMTPM -VMName $definition.Name | Out-Null
    }
    $createdNames.Add($definition.Name)
}

if ($createdNames.Count -gt 0) {
    Get-VM -Name $createdNames |
        Select-Object Name, State, Generation, @{ Name = 'Switch'; Expression = { $switchName } }
}
