[CmdletBinding()]
param(
    [string]$StatusPath = ''
)

$ErrorActionPreference = 'Stop'
$workbench = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($StatusPath)) {
    $StatusPath = Join-Path $workbench 'cases\.scratch\hyperv-enable.json'
}
$statusDirectory = Split-Path -Parent $StatusPath
New-Item -ItemType Directory -Force -Path $statusDirectory | Out-Null

function Write-Status([hashtable]$Data) {
    $Data['checkedUtc'] = (Get-Date).ToUniversalTime().ToString('o')
    $json = $Data | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($StatusPath, $json, [Text.UTF8Encoding]::new($false))
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Output 'Elevation is required. Approve the Windows UAC prompt; no reboot will be requested.'
    $arguments = @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath),
        '-StatusPath', ('"{0}"' -f $StatusPath)
    ) -join ' '
    try {
        $process = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $arguments -Wait -PassThru
        Write-Output "Elevated helper exit code: $($process.ExitCode)"
        if (Test-Path -LiteralPath $StatusPath) { Get-Content -LiteralPath $StatusPath -Raw }
        exit $process.ExitCode
    }
    catch {
        Write-Status @{ available = $false; elevated = $false; error = $_.Exception.Message; rebootRequested = $false }
        Write-Error $_
        exit 1
    }
}

try {
    $features = @('Microsoft-Hyper-V-All', 'Microsoft-Hyper-V-Management-PowerShell')
    $results = @()
    foreach ($feature in $features) {
        $result = Enable-WindowsOptionalFeature -Online -FeatureName $feature -All -NoRestart -ErrorAction Stop
        $results += [ordered]@{
            feature = $feature
            state = [string]$result.State
            restartNeeded = [bool]$result.RestartNeeded
        }
    }
    $bcdedit = (& bcdedit.exe /set hypervisorlaunchtype auto 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw "bcdedit failed: $bcdedit" }
    $restartNeeded = [bool](($results | Where-Object { $_.restartNeeded }).Count)
    Write-Status @{
        available = $null
        elevated = $true
        features = $results
        bootPolicy = 'auto'
        bcdedit = $bcdedit
        restartNeeded = $restartNeeded
        rebootRequested = $false
        nextStep = if ($restartNeeded) { 'Reboot, then run tools/Test-ReHyperV.ps1' } else { 'Run tools/Test-ReHyperV.ps1' }
    }
    Write-Output "Hyper-V features staged. Restart needed: $restartNeeded. No reboot was requested."
    exit 0
}
catch {
    Write-Status @{ available = $false; elevated = $true; error = $_.Exception.Message; rebootRequested = $false }
    Write-Error $_
    exit 1
}
