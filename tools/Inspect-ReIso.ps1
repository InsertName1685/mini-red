[CmdletBinding()]
param(
    [string]$IsoPath = '',
    [string]$OutputPath = ''
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($IsoPath)) { $IsoPath = $env:RE_HYPERV_ISO_PATH }
if ([string]::IsNullOrWhiteSpace($IsoPath)) { throw 'Provide -IsoPath <path to Windows ISO> or set RE_HYPERV_ISO_PATH.' }
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'research\iso-info.json'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $args = @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"{0}"' -f $PSCommandPath),'-IsoPath',('"{0}"' -f $IsoPath),'-OutputPath',('"{0}"' -f $OutputPath)) -join ' '
    $p = Start-Process powershell.exe -Verb RunAs -ArgumentList $args -Wait -PassThru
    exit $p.ExitCode
}
$image = $null
try {
    $image = Mount-DiskImage -ImagePath $IsoPath -PassThru -ErrorAction Stop
    $volume = $image | Get-Volume
    $root = "$($volume.DriveLetter):\"
    $wim = Join-Path $root 'sources\install.wim'
    if (-not (Test-Path $wim)) { $wim = Join-Path $root 'sources\install.esd' }
    $images = @(Get-WindowsImage -ImagePath $wim -ErrorAction Stop | Select-Object ImageIndex,ImageName,ImageDescription,Version,Architecture)
    $result = [ordered]@{ iso = $IsoPath; wim = $wim; images = $images; capturedUtc = (Get-Date).ToUniversalTime().ToString('o') }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $OutputPath) | Out-Null
    [IO.File]::WriteAllText($OutputPath, ($result | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
    $result | ConvertTo-Json -Depth 6
}
finally {
    if ($image) { Dismount-DiskImage -ImagePath $IsoPath -ErrorAction SilentlyContinue }
}
