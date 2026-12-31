# Hyper-V integration and guest debugging

This is the concrete Hyper-V setup path for the workbench. It adds host control, guest access, and debugger channels; it does not assume that a VM-control MCP is itself a debugger.

## Current readiness check

From the project root:

```powershell
.\tools\Test-ReHyperV.ps1
.\tools\Test-ReHyperV.ps1 -IncludeSnapshots -OutputPath .\cases\hyperv-inventory.json
```

The script is read-only. It checks the Hyper-V module/service, lists VMs and integration services, optionally lists checkpoints, and reports installed MCP/runtime commands. It never starts, stops, checkpoints, restores, or modifies a VM and never executes a guest command.

Use `-RequireHyperV` in automation when an unavailable Hyper-V host should produce a nonzero exit code:

```powershell
.\tools\Test-ReHyperV.ps1 -RequireHyperV
```

## Staged enablement on this host

`tools/Enable-ReHyperV.ps1` was added to perform the administrator operation without an implicit reboot. It requests UAC when necessary, enables `Microsoft-Hyper-V-All` and `Microsoft-Hyper-V-Management-PowerShell`, sets `hypervisorlaunchtype auto`, and writes `cases/.scratch/hyperv-enable.json`.

The host feature staging completed with `restartNeeded=true`; the user authorized and completed the reboot. `tools/Test-ReHyperV.ps1 -RequireHyperV` now passes with `vmms` running. `RE-Win11-Lab` was created from the local Windows 11 ISO and the live acceptance test passed. Enabling Hyper-V can change third-party hypervisor behavior; record the host/boot state in the lab manifest.

## Choose the integration

### Integrated: windbg-hyperv-mcp

Use [`windbg-hyperv-mcp`](https://github.com/y637F9QQ2x/windbg-hyperv-mcp) with [`hyperv-lpe-lab`](https://github.com/y637F9QQ2x/hyperv-lpe-lab) when you want one server for:

- Fixed Hyper-V VM lifecycle tasks.
- SSH/SCP guest commands and file transfer.
- KDNET or serial kernel debugging.
- Optional Frida, dbgsrv, and TTD channels.

Prerequisites from the upstream documentation:

- Windows Hyper-V host and a Windows guest.
- .NET 10 runtime/SDK for the selected build.
- Debugging Tools for Windows (`dbgeng.dll`, `cdb.exe`, and support files).
- Guest OpenSSH Server with key-based login and a static address on an internal switch.
- The companion lab's administrator-registered VM tasks.

Build and publish the server, then register the published executable or DLL. Do not use `dotnet run` for stdio MCP because build output can contaminate the protocol stream.

Use `config/mcp.windbg-hyperv.example.json` for a published executable or `config/mcp.windbg-hyperv.dotnet.example.json` for a published DLL. Set `WINDBG_HYPERV_MCP_CONFIG` to the machine-local lab configuration. Keep guest credentials and KDNET keys outside the repository.

Start with kernel debugging disabled in the server policy until guest execution and file transfer pass. Enable attended KDNET afterward.

### Modular: Hyper-V console + WinDbg

Use [`hyperv-console-mcp`](https://github.com/maiconzeraxd/hyperv-console-mcp) when you want VM lifecycle, checkpoints, PowerShell Direct, console screenshots/input, file transfer, serial, and KDNET/`kd.exe` in a lab-oriented server. It is upstream-labelled alpha; validate it on a disposable VM.

Use `config/mcp.hyperv-console.example.json` with `HYPERV_MCP_PROFILE=safe` initially. Set an explicit `HYPERV_MCP_ALLOWED_VMS` value. Only use the `lab` profile for an intentionally selected disposable VM.

Alternatively, combine [`hvlab-mcp`](https://github.com/immutex/hvlab-mcp) for Hyper-V control and [`glslang/windbg-mcp`](https://github.com/glslang/windbg-mcp) for live user/kernel debugging and TTD. hvlab explicitly does not implement live KD; do not treat its guest PowerShell or dump tools as a debugger.

Use:

```text
config/mcp.hvlab.example.json
config/mcp.windbg.example.json
```

Only one component should mutate a VM or own a debugger session at a time.

## Host and guest preparation

These are setup instructions, not commands run by the readiness tool.

1. Confirm Windows edition, virtualization, and Hyper-V availability. Enabling the Windows feature requires an administrator and may require a reboot:

   ```powershell
   Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
   # Optional, after deciding to change the host:
   # Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
   ```

2. Create a disposable Windows guest and an internal/private lab switch. Record the VM name, guest OS build, virtual hardware, and baseline checkpoint in `templates/vm/target.json`.

3. Configure guest OpenSSH or PowerShell Direct. For SSH, use a static guest address, key-based authentication, and record the host-key fingerprint. Do not put passwords or private keys in the case manifest.

4. Install the Windows Debugging Tools on the host. For kernel work, configure KDNET in the guest using the companion server's guide and record the endpoint profile without committing its key.

5. Install optional guest components only when needed: `frida-server`, `dbgsrv.exe`, or `TTD.exe`. Record their versions and startup/cleanup commands.

6. Create a clean checkpoint before the first target run. Use a separate experiment checkpoint for each mutation.

## OMP registration

Keep Hyper-V integration in a dynamic/VM profile rather than adding every server to the static IDA profile. Merge one selected example into the profile's `.omp/mcp.json`; do not register duplicate servers for the same VM.

Example for a published DLL:

```json
{
  "mcpServers": {
    "windbg-hyperv": {
      "command": "dotnet",
      "args": ["C:/tools/windbg-hyperv-mcp/publish/WinDbgMCP.Server.dll"],
      "env": {
        "WINDBG_HYPERV_MCP_CONFIG": "C:/tools/windbg-hyperv-mcp/lab.json"
      },
      "timeout": 120000,
      "instructions": false
    }
  }
}
```

Before starting OMP, verify the actual MCP surface without starting a VM:

```powershell
python .\tools\Test-ReMcp.py `
  --require vm_list `
  --require guest_run_command `
  --require kd_connect `
  -- dotnet C:\tools\windbg-hyperv-mcp\publish\WinDbgMCP.Server.dll
```

Tool names vary by server/version. If a required name differs, inspect the complete `tools/list` output and update the assertion rather than assuming the integration is absent.

## Automated disposable lab on this host

The project includes a reproducible unattended path for the local Windows 11 ISO:

```powershell
# One-time dependency setup from the project root
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r .\tools\requirements-lab.txt
git clone https://github.com/maiconzeraxd/hyperv-console-mcp .\third_party\hyperv-console-mcp
.\.venv\Scripts\python.exe -m pip install -e .\third_party\hyperv-console-mcp

# Create and boot a new Generation 2 VM; this does not touch the VMware disk
.\tools\New-ReHyperVLab.ps1
.\tools\Wait-ReHyperVGuest.ps1

# Verify the real MCP surface and run the live acceptance test
python .\tools\Test-ReMcp.py --require vm_list --require guest_exec --require checkpoint --require console_input --require kd_attach -- powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Start-ReHyperVMcp.ps1
python .\tools\Test-ReHyperVGuest.py
```

`New-ReHyperVLab.ps1` creates a new VHDX under `lab/hyperv/`, attaches the ISO and an unattended answer ISO, enables vTPM, and starts the VM. The answer ISO contains a generated local setup credential; `guest-credential.xml` is DPAPI-protected and `lab/` is excluded from source control. The default image is Windows 11 Pro index 6 in the supplied ISO; run `tools/Inspect-ReIso.ps1` before using different media.

`Start-ReHyperVMcp.ps1` loads that credential without printing it and starts `hyperv-console-mcp` with the VM allowlist, transfer/evidence roots, and lab profile. The project-local `.omp/mcp.json` registers this wrapper as `hyperv-console`.

The acceptance harness uses PowerShell Direct, synthetic console input, a hash-verified file transfer, Notepad process observation, a guest-side `cdb.exe` module-list debugging run, and checkpoint restoration. KDNET setup is a separate kernel experiment and is not silently enabled by the user-mode test.

## Guest-debug acceptance sequence

Run this with a harmless fixture before a real target:

1. Inventory the VM and verify its name/UUID and guest identity.
2. Create a named checkpoint.
3. Execute `hostname` and `whoami` through the guest channel; verify the real exit code and expected identity.
4. Copy a small file into the guest and compare SHA-256 on both sides.
5. Start a harmless user-mode process and capture a breakpoint, trace, or dump through the selected debugger.
6. For kernel work, connect through KDNET/serial and run `lm`/`vertarget` or equivalent; record the session ID.
7. Explicitly end the debugger session and verify that the guest responds through console/SSH/PowerShell Direct.
8. Export traces/dumps and their hashes.
9. Restore the checkpoint and verify that the target, debugger, hooks, and temporary files are gone.

A VM power state or successful MCP response alone does not prove that the guest executed the target or recovered after debugging.

## Hypervisor versus guest kernel debugging

Microsoft hypervisor debugging (`hvix64.exe`) and NT guest kernel debugging are different endpoints. Record `nt` versus `hv`, transport, endpoint profile, and machine identity separately. A guest name in a debugger profile is not proof that two endpoints belong to the same VM. Validate hypervisor attach/detach independently; do not apply NT process/pool assumptions to the hypervisor.

## References

- [windbg-hyperv-mcp](https://github.com/y637F9QQ2x/windbg-hyperv-mcp)
- [hyperv-lpe-lab](https://github.com/y637F9QQ2x/hyperv-lpe-lab)
- [hyperv-console-mcp](https://github.com/maiconzeraxd/hyperv-console-mcp)
- [hvlab-mcp](https://github.com/immutex/hvlab-mcp)
- [WinDbg MCP](https://github.com/glslang/windbg-mcp)
- [Microsoft WinDbg MCP documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/windbg-mcp-overview)
- [Microsoft Hyper-V PowerShell](https://learn.microsoft.com/en-us/powershell/module/hyper-v/)
