param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Stop', 'Install', 'Remove')]
    [string] $Action,

    [string] $ServiceExe
)

$ErrorActionPreference = 'Stop'
$serviceName = 'AegisIPSentinel'
$displayName = 'AegisIP Sentinel'
$serviceData = Join-Path $env:ProgramData 'AegisIP'

function Wait-ServiceState {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Name,
        [Parameter(Mandatory = $true)]
        [System.ServiceProcess.ServiceControllerStatus] $State
    )

    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($null -eq $service) { return $null }
        $service.Refresh()
        if ($service.Status -eq $State) { return $service }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)

    throw "Service '$Name' did not reach state '$State' within 30 seconds."
}

function Stop-ServiceIfPresent {
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($null -eq $service) { return }

    $service.Refresh()
    if ($service.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Stop-Service -Name $serviceName -Force
        [void](Wait-ServiceState -Name $serviceName -State Stopped)
    }
}

try {
    switch ($Action) {
        'Stop' {
            Stop-ServiceIfPresent
        }
        'Install' {
            if ([string]::IsNullOrWhiteSpace($ServiceExe) -or -not (Test-Path -LiteralPath $ServiceExe -PathType Leaf)) {
                throw 'The published AegisIP.Service.exe was not found.'
            }

            Stop-ServiceIfPresent
            $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            if ($null -ne $existing) {
                & sc.exe delete $serviceName | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed with exit code $LASTEXITCODE." }

                $deadline = [DateTime]::UtcNow.AddSeconds(30)
                while ((Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -and [DateTime]::UtcNow -lt $deadline) {
                    Start-Sleep -Milliseconds 500
                }
                if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
                    throw "Service '$serviceName' is still marked for deletion."
                }
            }

            $binaryPath = '"' + (Resolve-Path -LiteralPath $ServiceExe).Path + '"'
            New-Service -Name $serviceName -DisplayName $displayName -Description 'AegisIP Sentinel local network security service.' -BinaryPathName $binaryPath -StartupType Automatic | Out-Null
            & sc.exe failure $serviceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Unable to configure service recovery actions (exit code $LASTEXITCODE)." }

            $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
            if ($null -eq $service -or $service.StartName -ne 'LocalSystem') {
                throw "The service was not created with the LocalSystem identity."
            }

            Start-Service -Name $serviceName
            [void](Wait-ServiceState -Name $serviceName -State Running)
        }
        'Remove' {
            Stop-ServiceIfPresent
            if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
                & sc.exe delete $serviceName | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed with exit code $LASTEXITCODE." }
            }

            $deadline = [DateTime]::UtcNow.AddSeconds(30)
            while ((Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -and [DateTime]::UtcNow -lt $deadline) {
                Start-Sleep -Milliseconds 500
            }
            if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
                throw "Service '$serviceName' is still marked for deletion."
            }

            if (Test-Path -LiteralPath $serviceData) {
                Write-Output "Service removed. Data was retained at '$serviceData'."
            }
        }
    }
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}