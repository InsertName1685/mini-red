[CmdletBinding()]
param(
    [string]$VmName = 'RE-Win11-Lab'
)
$ErrorActionPreference = 'Stop'
$workbench = Split-Path -Parent $PSScriptRoot
$labDir = Join-Path $workbench "lab\hyperv\$VmName"
$credential = Import-Clixml -LiteralPath (Join-Path $labDir 'guest-credential.xml')
$env:HYPERV_MCP_GUEST_USERNAME = $credential.UserName
$env:HYPERV_MCP_GUEST_PASSWORD = $credential.GetNetworkCredential().Password
$env:HYPERV_MCP_PROFILE = 'lab'
$env:HYPERV_MCP_ALLOWED_VMS = $VmName
$env:HYPERV_MCP_SHARED_SERVICE = 'false'
$env:HYPERV_MCP_TRANSFER_ROOT = Join-Path $workbench 'cases\.scratch\hyperv-transfer'
$env:HYPERV_MCP_EVIDENCE_ROOT = Join-Path $workbench 'cases\.scratch\hyperv-evidence'
$env:HYPERV_MCP_LAB_ROOT = Join-Path $workbench 'lab\hyperv\packages'
if ($env:RE_HYPERV_ISO_ROOT) { $env:HYPERV_MCP_ISO_ROOT = $env:RE_HYPERV_ISO_ROOT } else { Remove-Item Env:\HYPERV_MCP_ISO_ROOT -ErrorAction SilentlyContinue }
$env:HYPERV_MCP_TIMEOUT_SECONDS = '240'
foreach ($path in @($env:HYPERV_MCP_TRANSFER_ROOT, $env:HYPERV_MCP_EVIDENCE_ROOT, $env:HYPERV_MCP_LAB_ROOT)) {
    New-Item -ItemType Directory -Force -Path $path | Out-Null
}
$server = Join-Path $workbench '.venv\Scripts\hyperv-console-mcp.exe'
& $server --stdio
$exitCode = $LASTEXITCODE
$env:HYPERV_MCP_GUEST_PASSWORD = $null
exit $exitCode
