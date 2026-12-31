[CmdletBinding()]
param(
    [string]$VmName = 'RE-Win11-Lab',
    [int]$TimeoutMinutes = 35
)
$ErrorActionPreference = 'Stop'
$workbench = Split-Path -Parent $PSScriptRoot
$labDir = Join-Path $workbench "lab\hyperv\$VmName"
$credentialPath = Join-Path $labDir 'guest-credential.xml'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"{0}"' -f $PSCommandPath),'-VmName',('"{0}"' -f $VmName),'-TimeoutMinutes',$TimeoutMinutes) -join ' '
    $p = Start-Process powershell.exe -Verb RunAs -ArgumentList $arguments -Wait -PassThru
    exit $p.ExitCode
}
$credential = Import-Clixml -LiteralPath $credentialPath
$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
$attempt = 0
while ((Get-Date) -lt $deadline) {
    $attempt++
    try {
        $facts = Invoke-Command -VMName $VmName -Credential $credential -ScriptBlock {
            [ordered]@{
                hostname = $env:COMPUTERNAME
                user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                os = (Get-CimInstance Win32_OperatingSystem).Caption
                build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
                ready = $true
            }
        } -ErrorAction Stop
        $facts['attempts'] = $attempt
        $facts['capturedUtc'] = (Get-Date).ToUniversalTime().ToString('o')
        [IO.File]::WriteAllText((Join-Path $labDir 'ready.json'), ($facts | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
        $facts | ConvertTo-Json -Depth 5
        exit 0
    }
    catch {
        Write-Output "Guest not ready (attempt $attempt): $($_.Exception.Message)"
        Start-Sleep -Seconds 15
    }
}
throw "Guest did not become ready within $TimeoutMinutes minutes."
