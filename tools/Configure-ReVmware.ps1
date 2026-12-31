[CmdletBinding()]
param(
    [string]$VmxPath = '',
    [string]$ConfigPath = ''
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($VmxPath)) { $VmxPath = $env:RE_VMWARE_VMX_PATH }
if ([string]::IsNullOrWhiteSpace($VmxPath)) { throw 'Provide -VmxPath <path to your test VM .vmx file> or set RE_VMWARE_VMX_PATH.' }
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $PSScriptRoot '..\third_party\windbg-mcp\publish\appsettings.json'
}
$vmx = (Resolve-Path -LiteralPath $VmxPath -ErrorAction Stop).Path
$config = (Resolve-Path -LiteralPath $ConfigPath -ErrorAction Stop).Path
$json = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json

Write-Host 'Configure the existing VMware guest for the local MCP server.'
Write-Host 'Secrets are written only to the local, gitignored appsettings.json and are not printed.'
$vmSecure = Read-Host 'VMware VM encryption password' -AsSecureString
$guest = Get-Credential -Message 'Guest account for VMware Tools command execution'
if ($null -eq $guest) { throw 'Guest credential entry was cancelled.' }

$vmPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($vmSecure))
try {
    $json.Vm.VmxPath = $vmx
    $json.Vm.VmPassword = $vmPassword
    $json.Vm.GuestUsername = $guest.UserName
    $json.Vm.GuestPassword = $guest.GetNetworkCredential().Password
    $json.Vm.Headless = $true
    $serialized = $json | ConvertTo-Json -Depth 12
    [IO.File]::WriteAllText($config, $serialized, [Text.UTF8Encoding]::new($false))
}
finally {
    $vmPassword = $null
    $guest = $null
    $vmSecure = $null
}

Write-Output "Configured VMX: $vmx"
Write-Output 'Credential values were not displayed. You can now run Test-ReVmGuest.py.'
