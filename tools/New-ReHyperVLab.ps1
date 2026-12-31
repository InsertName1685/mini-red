[CmdletBinding()]
param(
    [string]$VmName = 'RE-Win11-Lab',
    [string]$IsoPath = '',
    [string]$LabRoot = '',
    [int]$MemoryMB = 4096,
    [int]$VhdSizeGB = 80,
    [string]$SwitchName = 'Default Switch',
    [int]$ImageIndex = 6,
    [switch]$ReuseExisting,
    [switch]$NoStart
)

$ErrorActionPreference = 'Stop'
$workbench = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($LabRoot)) { $LabRoot = Join-Path $workbench 'lab\hyperv' }
if ([string]::IsNullOrWhiteSpace($IsoPath)) { $IsoPath = $env:RE_HYPERV_ISO_PATH }
if ([string]::IsNullOrWhiteSpace($IsoPath) -or -not (Test-Path -LiteralPath $IsoPath)) {
    throw 'Provide -IsoPath <Windows 11 ISO path> or set RE_HYPERV_ISO_PATH environment variable.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = @(
        '-NoProfile','-ExecutionPolicy','Bypass','-File',('"{0}"' -f $PSCommandPath),
        '-VmName',('"{0}"' -f $VmName), '-IsoPath',('"{0}"' -f $IsoPath),
        '-LabRoot',('"{0}"' -f $LabRoot), '-MemoryMB',$MemoryMB, '-VhdSizeGB',$VhdSizeGB,
        '-SwitchName',('"{0}"' -f $SwitchName), '-ImageIndex',$ImageIndex
    )
    if ($ReuseExisting) { $arguments += '-ReuseExisting' }
    if ($NoStart) { $arguments += '-NoStart' }
    $p = Start-Process powershell.exe -Verb RunAs -ArgumentList ($arguments -join ' ') -Wait -PassThru
    exit $p.ExitCode
}

$vmDir = Join-Path $LabRoot $VmName
$credentialPath = Join-Path $vmDir 'guest-credential.xml'
$statusPath = Join-Path $vmDir 'lab-status.json'
New-Item -ItemType Directory -Force -Path $vmDir | Out-Null
$existing = Get-VM -Name $VmName -ErrorAction SilentlyContinue
if ($existing -and -not $ReuseExisting) { throw "VM already exists; use -ReuseExisting or choose another name: $VmName" }
if ($existing) {
    if ($existing.State -eq 'Off' -and -not $NoStart) { Start-VM -Name $VmName }
    Write-Output "Reusing existing VM: $VmName"
    exit 0
}
$iso = (Resolve-Path -LiteralPath $IsoPath -ErrorAction Stop).Path
if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) { throw "Hyper-V switch not found: $SwitchName" }

$password = ([Guid]::NewGuid().ToString('N') + 'aA1!')
$secure = ConvertTo-SecureString $password -AsPlainText -Force
$credential = [pscredential]::new('analyst', $secure)
$credential | Export-Clixml -LiteralPath $credentialPath
$computerName = (($VmName -replace '[^A-Za-z0-9-]', '').ToUpper())
if ($computerName.Length -gt 15) { $computerName = $computerName.Substring(0,15) }

# Keep FirstLogonCommands CommandLine short: oobeldr schema rejects long CommandLine strings (observed 0x80220005 at 2782 bytes).
$noAutoUpdateCmd = 'reg.exe add HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU /v NoAutoUpdate /t REG_DWORD /d 1 /f'
$noRebootCmd = 'reg.exe add HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU /v NoAutoRebootWithLoggedOnUsers /t REG_DWORD /d 1 /f'
$answerPath = Join-Path $vmDir 'autounattend.xml'
$answerIso = Join-Path $vmDir 'autounattend.iso'
$answer = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Size>100</Size><Type>EFI</Type></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Size>16</Size><Type>MSR</Type></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Extend>true</Extend><Type>Primary</Type></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall><OSImage><InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>$ImageIndex</Value></MetaData></InstallFrom><InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo></OSImage></ImageInstall>
      <UserData><AcceptEula>true</AcceptEula><FullName>RE Analyst</FullName><Organization>RE Lab</Organization><ProductKey><Key>VK7JG-NPHTM-C97JM-9MPGT-3V66T</Key><WillShowUI>Never</WillShowUI></ProductKey></UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <ComputerName>$computerName</ComputerName><TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <OOBE><HideEULAPage>true</HideEULAPage><HideOEMRegistrationScreen>true</HideOEMRegistrationScreen><HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><ProtectYourPC>3</ProtectYourPC><SkipMachineOOBE>true</SkipMachineOOBE><SkipUserOOBE>true</SkipUserOOBE></OOBE>
      <UserAccounts><LocalAccounts><LocalAccount wcm:action="add"><Name>analyst</Name><Group>Administrators</Group><Password><Value>$password</Value><PlainText>true</PlainText></Password></LocalAccount></LocalAccounts></UserAccounts>
      <AutoLogon><Enabled>true</Enabled><Username>analyst</Username><Password><Value>$password</Value><PlainText>true</PlainText></Password><LogonCount>1</LogonCount></AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add"><Order>1</Order><CommandLine>cmd.exe /c mkdir C:\Tools</CommandLine><Description>Create tools directory</Description></SynchronousCommand>
        <SynchronousCommand wcm:action="add"><Order>2</Order><CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Enable-PSRemoting -Force"</CommandLine><Description>Enable guest remoting</Description></SynchronousCommand>
        <SynchronousCommand wcm:action="add"><Order>3</Order><CommandLine>$noAutoUpdateCmd</CommandLine><Description>Disable Windows Update automatic updates</Description></SynchronousCommand>
        <SynchronousCommand wcm:action="add"><Order>4</Order><CommandLine>$noRebootCmd</CommandLine><Description>Disable Windows Update auto reboot</Description></SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
"@
$xmlCheck = [xml]$answer
foreach ($node in $xmlCheck.SelectNodes('//*[local-name()="CommandLine"]')) {
    if ($node.InnerText.Length -gt 900) { throw "CommandLine exceeds 900 chars (length $($node.InnerText.Length)): unattend oobeldr will reject it." }
}
[IO.File]::WriteAllText($answerPath, $answer, [Text.UTF8Encoding]::new($false))
$python = Join-Path $workbench '.venv\Scripts\python.exe'
$answerTool = Join-Path $workbench 'tools\New-ReAnswerIso.py'
& $python $answerTool --answer $answerPath --output $answerIso | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to create unattended answer ISO.' }

$vhdPath = Join-Path $vmDir "$VmName.vhdx"
New-VHD -Path $vhdPath -SizeBytes ([int64]$VhdSizeGB * 1GB) -Dynamic | Out-Null
New-VM -Name $VmName -Generation 2 -MemoryStartupBytes ([int64]$MemoryMB * 1MB) -Path $vmDir -NoVHD -SwitchName $SwitchName | Out-Null
Add-VMHardDiskDrive -VMName $VmName -Path $vhdPath
Set-VM -Name $VmName -AutomaticCheckpointsEnabled $false
Set-VMProcessor -VMName $VmName -Count 2
Set-VMFirmware -VMName $VmName -EnableSecureBoot On
Set-VMSecurity -VMName $VmName -VirtualizationBasedSecurityOptOut $false
Set-VMKeyProtector -VMName $VmName -NewLocalKeyProtector
Enable-VMTPM -VMName $VmName
Enable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface'
Add-VMDvdDrive -VMName $VmName -Path $iso
Add-VMDvdDrive -VMName $VmName -Path $answerIso
$bootDvd = Get-VMDvdDrive -VMName $VmName | Where-Object { $_.Path -eq $iso } | Select-Object -First 1
Set-VMFirmware -VMName $VmName -FirstBootDevice $bootDvd
if ($NoStart) {
    $stateText = 'created-stopped'
} else {
    Start-VM -Name $VmName
    $stateText = 'started'
}
$status = [ordered]@{
    schema = 1; vmName = $VmName; computerName = $computerName; state = $stateText
    iso = $iso; answerIso = $answerIso; credentialPath = $credentialPath
    vhdPath = $vhdPath; switchName = $SwitchName; imageIndex = $ImageIndex
    createdUtc = (Get-Date).ToUniversalTime().ToString('o')
    note = 'Unattended Windows setup configuration. Credential is DPAPI-protected; answer ISO contains a local-only setup credential.'
}
[IO.File]::WriteAllText($statusPath, ($status | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
Write-Output ("Created $VmName (state=$stateText).")
Write-Output "Credential file: $credentialPath"
Write-Output 'No password was printed.'
