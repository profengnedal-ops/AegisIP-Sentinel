# [Draft / Needs Local Verification] Run only after manually completing a clean Windows installation in each VM.
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch] $ConfirmCleanBaseline
)

$ErrorActionPreference = 'Stop'
$switchName = 'AegisIP-Isolated-Switch'
$checkpointName = 'Clean-Baseline'
$vmNames = @(
    'AegisIP-Win10-x86',
    'AegisIP-Win10-x64',
    'AegisIP-Win11-x64'
)

if (-not $ConfirmCleanBaseline) {
    throw 'Run only after Windows installation and baseline preparation are complete; pass -ConfirmCleanBaseline to acknowledge this.'
}

$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell session with Hyper-V management rights.'
}

Import-Module Hyper-V -ErrorAction Stop
$isolatedSwitch = Get-VMSwitch -Name $switchName -ErrorAction Stop
if ($isolatedSwitch.SwitchType -ne 'Private') {
    throw "Switch '$switchName' is not Private; refusing to checkpoint VMs with a non-isolated adapter."
}

$vms = foreach ($name in $vmNames) {
    $vm = Get-VM -Name $name -ErrorAction Stop
    if ($vm.State -ne 'Off') {
        throw "VM '$name' must be Off before creating the clean baseline checkpoint."
    }

    $adapters = @(Get-VMNetworkAdapter -VMName $name)
    if ($adapters.Count -eq 0 -or
        @($adapters | Where-Object { $_.SwitchName -ne $switchName }).Count -gt 0) {
        throw "Every network adapter on '$name' must use '$switchName'."
    }

    $vm
}

foreach ($vm in $vms) {
    $existing = @(Get-VMSnapshot -VMName $vm.Name -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $checkpointName })
    if ($existing.Count -gt 0) {
        continue
    }

    if ($PSCmdlet.ShouldProcess($vm.Name, "Create the '$checkpointName' checkpoint")) {
        Checkpoint-VM -VM $vm -SnapshotName $checkpointName | Out-Null
    }
}

foreach ($name in $vmNames) {
    Get-VMSnapshot -VMName $name -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $checkpointName } |
        Select-Object VMName, Name, CreationTime
}
