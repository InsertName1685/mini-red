[CmdletBinding()]
param(
    [string]$VmName,
    [switch]$IncludeSnapshots,
    [string]$OutputPath,
    [switch]$RequireHyperV
)

# Read-only host/VM inventory. This script never starts, stops, checkpoints,
# restores, or modifies a VM, and never executes a command inside a guest.
$ErrorActionPreference = 'Stop'
$result = [ordered]@{
    schema = 1
    capturedUtc = (Get-Date).ToUniversalTime().ToString('o')
    host = [ordered]@{
        computerName = $env:COMPUTERNAME
        os = [Environment]::OSVersion.VersionString
    }
    hyperV = [ordered]@{
        moduleAvailable = $false
        serviceStatus = $null
        available = $false
        host = $null
    }
    commands = [ordered]@{}
    vms = @()
    snapshots = @()
    errors = @()
}

function Add-InventoryError([string]$operation, [string]$message) {
    $result.errors += [ordered]@{ operation = $operation; message = $message }
}

foreach ($name in @('Get-VM', 'Get-VMHost', 'Get-VMSnapshot', 'hyperv-console-mcp', 'hvlab', 'windbg-mcp', 'dotnet', 'python')) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if ($command) {
        $result.commands[$name] = [ordered]@{ source = $command.Source; commandType = $command.CommandType.ToString() }
    }
    else {
        $result.commands[$name] = $null
    }
}

try {
    $service = Get-Service -Name vmms -ErrorAction Stop
    $result.hyperV.serviceStatus = $service.Status.ToString()
}
catch {
    Add-InventoryError 'Get-Service vmms' $_.Exception.Message
}

$getVm = Get-Command Get-VM -ErrorAction SilentlyContinue
$result.hyperV.moduleAvailable = [bool]$getVm
if ($getVm) {
    try {
        $hostInfo = Get-VMHost -ErrorAction Stop
        $result.hyperV.host = $hostInfo | Select-Object Name, LogicalProcessorCount, MemoryCapacity, VirtualizationFirmwareEnabled
    }
    catch {
        Add-InventoryError 'Get-VMHost' $_.Exception.Message
    }

    try {
        $vmItems = if ($VmName) { @(Get-VM -Name $VmName -ErrorAction Stop) } else { @(Get-VM -ErrorAction Stop) }
        foreach ($vm in $vmItems) {
            $network = @()
            $integration = @()
            try {
                $network = @(Get-VMNetworkAdapter -VMName $vm.Name -ErrorAction Stop |
                    Select-Object Name, SwitchName, MacAddress, IPAddresses, Status)
            }
            catch {
                Add-InventoryError "Get-VMNetworkAdapter $($vm.Name)" $_.Exception.Message
            }
            try {
                $integration = @(Get-VMIntegrationService -VMName $vm.Name -ErrorAction Stop |
                    Select-Object Name, Enabled, PrimaryStatusDescription)
            }
            catch {
                Add-InventoryError "Get-VMIntegrationService $($vm.Name)" $_.Exception.Message
            }
            $result.vms += [ordered]@{
                name = $vm.Name
                id = $vm.Id.ToString()
                state = $vm.State.ToString()
                status = $vm.Status
                generation = $vm.Generation
                version = $vm.Version
                processorCount = $vm.ProcessorCount
                memoryAssigned = $vm.MemoryAssigned
                configurationLocation = $vm.ConfigurationLocation
                networkAdapters = $network
                integrationServices = $integration
            }
            if ($IncludeSnapshots) {
                try {
                    $result.snapshots += @(Get-VMSnapshot -VMName $vm.Name -ErrorAction Stop |
                        Select-Object Name, Id, VMName, CreationTime, SnapshotType, ParentSnapshotName)
                }
                catch {
                    Add-InventoryError "Get-VMSnapshot $($vm.Name)" $_.Exception.Message
                }
            }
        }
    }
    catch {
        Add-InventoryError 'Get-VM' $_.Exception.Message
    }
}

$result.hyperV.available = [bool]($result.hyperV.moduleAvailable -and $result.hyperV.serviceStatus -eq 'Running')
$json = $result | ConvertTo-Json -Depth 12
if ($OutputPath) {
    $fullPath = [IO.Path]::GetFullPath($OutputPath)
    $parent = Split-Path -Parent $fullPath
    if (-not (Test-Path -LiteralPath $parent)) { [void](New-Item -ItemType Directory -Path $parent -Force) }
    [IO.File]::WriteAllText($fullPath, $json + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
    Write-Output "Hyper-V inventory written to $fullPath"
}
else {
    Write-Output $json
}

if ($RequireHyperV -and -not $result.hyperV.available) { exit 2 }
if ($RequireHyperV -and $result.errors.Count -gt 0) { exit 3 }
