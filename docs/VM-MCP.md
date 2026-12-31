# Hypervisor, guest, and debugger MCP integration

A hypervisor MCP is not automatically a guest debugger. A usable lab has **three separate planes**:

```text
OMP / agent
   │
   ├─ VM control MCP: start, stop, checkpoint, restore, virtual hardware
   │
   ├─ Guest operations: PowerShell Direct, SSH/SCP, WinRM, Guest Additions, QEMU agent
   │
   └─ Debugger MCP/channel: x64dbg, WinDbg/DbgEng, KDNET, dbgsrv, Frida, TTD
```

The agent should be able to snapshot a VM, copy a target into it, launch it, observe it, debug it, collect artifacts, and restore the checkpoint. Select one owner for each live VM and one owner for each debugger session. The concrete operator contract is in `docs/VM-EXECUTION.md`; the project-local VMware registration is in `.omp/mcp.json` and is excluded from releases.

## Recommended routes

| Host/hypervisor | VM control + guest access | Debugger route | Assessment |
|---|---|---|---|
| **Windows + Hyper-V** | **`windbg-hyperv-mcp`** + `hyperv-lpe-lab` | Same server: KDNET, SSH/SCP, optional Frida/dbgsrv/TTD | Most direct integrated route for one Windows guest |
| **Windows + Hyper-V** | **`hyperv-console-mcp`** | Same server: PowerShell Direct, console, serial/KDNET `kd.exe` | Broad lab/console/evidence workflow; upstream labels it alpha |
| **Windows + Hyper-V** | **`hvlab-mcp`** | Pair with **`glslang/windbg-mcp`** | Modular control plane; hvlab explicitly does not yet implement live KD |
| **Windows + VMware Workstation** | **`memoryforensics1/windbg-mcp`** | Same server: vmrun, KDNET, Frida, dbgsrv, TTD | Integrated VMware route |
| **Linux + VMware** | **`winvm-mcp`** | Debugger runs inside the Windows guest over SSH (`cdb`/`livekd`) | Useful when the agent host is Linux |
| **VirtualBox** | **`mcp-virtualbox`** | Pair with WinDbg/KDNET or a guest x64dbg/dbgsrv bridge | Strong VM/guest/console control; debugger is separate |
| **VirtualBox or VMware desktop** | **`desktop-hypervisor-mcp`** | Pair with a debugger MCP | Provider-neutral lifecycle/guest abstraction, not a debugger |
| **Proxmox VE** | **`ry-ops/proxmox-mcp-server`** | QEMU guest agent/SSH plus WinDbg or guest debugger | Large API surface, read-only/dry-run/toolset controls |
| **KVM/QEMU/libvirt** | **`libvirt-mcp`** or a QMP MCP | SSH/guest agent plus WinDbg or guest debugger | libvirt uses `qemu+ssh`; no hypervisor agent required |

Primary sources: [windbg-hyperv-mcp](https://github.com/y637F9QQ2x/windbg-hyperv-mcp), [hyperv-console-mcp](https://github.com/maiconzeraxd/hyperv-console-mcp), [hvlab-mcp](https://github.com/immutex/hvlab-mcp), [glslang/windbg-mcp](https://github.com/glslang/windbg-mcp), [VMware WinDbg MCP](https://github.com/memoryforensics1/windbg-mcp), [winvm-mcp](https://github.com/Gabriel-Lacorte/winvm-mcp), [mcp-virtualbox](https://github.com/Rishaad-AWN/mcp-virtualbox), [desktop-hypervisor-mcp](https://github.com/bryanjbelanger/desktop-hypervisor-mcp), [Proxmox MCP](https://github.com/ry-ops/proxmox-mcp-server), [libvirt-mcp](https://github.com/rzippert/libvirt-mcp).

## Route A — integrated Hyper-V debugging

### Components

- `windbg-hyperv-mcp`: host-side .NET 10 server, stdio MCP.
- `hyperv-lpe-lab`: one-time administrator setup for fixed VM lifecycle tasks, guest SSH, and optional KDNET.
- Windows guest with OpenSSH Server, key-based login, and a static IPv4 address on an internal Hyper-V switch.
- Debugging Tools for Windows (`dbgeng.dll`, `cdb.exe`, and matching support files).
- Optional guest `frida-server`, `dbgsrv.exe`, and `TTD.exe`.

The server’s documented channels are:

```text
DbgEng  → KDNET/serial → guest kernel
ssh/scp → guest commands and file transfer
Frida   → guest process instrumentation
dbgsrv  → guest user-mode inspection
TTD     → guest user-mode trace recording
tasks   → fixed VM lifecycle operations
```

### Setup order

1. Install Hyper-V and create a disposable Windows guest.
2. Follow `hyperv-lpe-lab` installation and guest SSH setup. Register the lifecycle tasks for the account that runs OMP.
3. Enable KDNET only in the lab guest, following the companion guide. Record the emitted endpoint and key in a machine-local config, not in chat or source control.
4. Install Debugging Tools for Windows and .NET 10.
5. Build/test/publish `windbg-hyperv-mcp`; register the published `WinDbgMCP.Server.exe`, not `dotnet run`.
6. Create the server’s external JSON configuration and adapt `config/mcp.windbg-hyperv.example.json` into the dynamic OMP profile.
7. Start with `Policy.KernelDebug = "Disabled"` until guest execution and file transfer pass. Enable attended KD afterward.
8. Run the acceptance sequence below before analyzing a real target.

The server README explicitly warns that `dotnet run` can contaminate stdio with build output. Use the published executable.

## Route B — Hyper-V console/lab MCP

`hyperv-console-mcp` combines VM lifecycle, checkpoints, PowerShell Direct, console screenshots/input, file transfer, serial, KDNET/`kd.exe`, and a receipt-producing lab workflow. It is useful when console automation and repeatable driver-lab cycles matter.

- Requires Windows Hyper-V management, PowerShell 5.1, and Python 3.11+ for source installs.
- Use per-VM access levels (`read-only`, `control`, `lab`) through `hyperv-access`.
- The `safe` profile is the initial OMP profile; enable `lab` only for an explicitly allowlisted disposable VM.
- `lab_cycle` can checkpoint, stage a hash-verified package, run it, collect evidence, and classify outcomes including bugcheck/hang/timeout.
- The project describes itself as **alpha** and documents live validation on a specific lab VM. Treat that as bounded evidence, not universal Hyper-V compatibility.

Adapt `config/mcp.hyperv-console.example.json` and change `HYPERV_MCP_PROFILE` to `lab` only after the read-only checks pass.

## Route C — modular Hyper-V: hvlab + WinDbg

Use this when you want a small, typed VM control plane and a separate debugger:

- `hvlab-mcp` supplies Hyper-V inventory, lifecycle, checkpoints, storage, networking, PowerShell Direct guest execution, and dump inspection/analysis. Its README explicitly lists live kernel debugging and guest inspection as **not implemented**.
- `glslang/windbg-mcp` supplies live user/kernel debugging, crash dumps, TTD, typed memory/symbol tools, and optional driver/IOCTL analysis.

Use `config/mcp.hvlab.example.json` for control and `config/mcp.windbg.example.json` for the debugger. Do not let both servers mutate the same VM concurrently; the main agent owns the experiment sequence.

### Remote WinDbg over SSH

When OMP and DbgEng run on different machines, `glslang/windbg-mcp` supports HTTP with `--listen`:

```powershell
# On the Windows machine that hosts DbgEng
$env:WINDBG_MCP_LISTEN_TOKEN = "<long-random-token>"
windbg-mcp.exe --listen 127.0.0.1:8765 --tools session,inspect,crash,exec,ttd
```

```bash
# On the OMP machine
ssh -N -L 8765:127.0.0.1:8765 windows-debug-host
```

Then use `config/mcp.windbg-remote.example.json` with the same token in the OMP environment. The listener documentation recommends loopback plus SSH forwarding, per-client tokens, and explicit session cleanup. It also warns that a live target can be left halted if a debugger is killed; call `end_session` and independently check guest health.

For a one-off session, the project also documents running the MCP server as an SSH stdio command instead of maintaining an HTTP listener.

## Route D — VMware

### Windows host

`memoryforensics1/windbg-mcp` integrates `vmrun`, VM snapshots/lifecycle, guest commands/file transfer, KDNET, Frida, dbgsrv, and TTD. Adapt `config/mcp.vmware-windbg.example.json` after building/publishing the server and creating its `appsettings.json`.

### Linux host

`winvm-mcp` controls VMware through `vmrun` and SSH, while the debugger (`cdb.exe`/`livekd`) runs inside the Windows guest. This avoids requiring WinDbg on the Linux host. It is a good fit for a Linux OMP host with a Windows target VM. Adapt `config/mcp.winvm.example.json` and its external TOML configuration.

### Provider-neutral desktop control

`desktop-hypervisor-mcp` supports VirtualBox and VMware Fusion/Workstation with capability-based lifecycle, snapshots, guest execution, file transfer, screenshots, and networking. It does not replace a debugger; pair it with WinDbg or a guest x64dbg bridge.

## Route E — VirtualBox

`mcp-virtualbox` provides 54 documented tools covering VM lifecycle, snapshots, screenshots, keyboard/mouse, Guest Additions, SSH, WinRM, serial consoles, networking, and file transfer.

Use `config/mcp.virtualbox.example.json` with `VBOX_READONLY=true` for initial inventory. For debugging:

1. Use the MCP server to restore a snapshot and copy the target into the guest.
2. Start the guest debugger:
   - x64dbg plus its guest-side MCP bridge;
   - `dbgsrv.exe` plus a host WinDbg/DbgEng MCP;
   - KDNET/serial plus a host WinDbg MCP for kernel work.
3. Use SSH stdio or an SSH-forwarded loopback channel for the guest debugger where the selected server supports it.
4. Collect traces/dumps through the guest file-transfer channel and restore the snapshot.

Guest Additions execution is not automatically elevated. The project documents UAC and Windows Guest Additions quirks; verify the actual process exit code and output rather than assuming a command succeeded.

## Route F — Proxmox/KVM/QEMU

### Proxmox

`ry-ops/proxmox-mcp-server` exposes Proxmox VM/container/cluster operations, snapshots, and QEMU guest-agent execution. `config/mcp.proxmox.example.json` starts read-only with only `nodes,qemu` toolsets. Set the API token and TLS fingerprint/CA through the server’s external configuration before enabling writes.

The guest agent can execute commands and return output; it is not a kernel debugger. Add a guest x64dbg/dbgsrv/WinDbg channel for actual debugging.

### libvirt/QEMU

`libvirt-mcp` manages KVM/QEMU domains through `qemu+ssh://` and standard libvirt RPC, with lifecycle, snapshots, clones, screenshots, and destructive-operation confirmation. It does not require an agent on the hypervisor. Use SSH/guest-agent access for guest operations and a separate debugger channel. `config/mcp.libvirt.example.json` follows the upstream Docker route; adjust SSH/config bind paths and Docker networking for the host OS.

QMP-focused MCP servers are useful when you need QEMU machine control, VNC, serial, or guest-agent operations rather than libvirt’s domain abstraction. Evaluate the exact server’s transport and guest support before adding it.

## Guest x64dbg bridge pattern

For an x64dbg target inside any system VM:

```text
OMP on host
  → SSH stdio or SSH local port forward
  → guest-side x64dbg MCP/bridge
  → x64dbg plugin/debugger in the Windows guest
```

Prefer guest-side stdio over SSH when the selected x64dbg MCP supports it. Otherwise forward only a loopback TCP/HTTP bridge with authentication; a Windows named pipe needs a guest-side bridge and cannot be forwarded as a raw TCP socket. Do not expose an unauthenticated debugger listener on the VM network.

The VM-control MCP remains responsible for checkpoints and file transfer; the x64dbg MCP remains the sole owner of the live debug session.

## Target manifest and acceptance tests

Copy `templates/vm/target.json` into the case and record:

- Hypervisor, VM name/UUID or VMX path, guest OS/build/architecture.
- Guest IP and SSH host-key fingerprint, or PowerShell Direct identity.
- Control MCP, guest channel, debugger MCP, transport, and endpoint profile.
- Baseline/experiment snapshots and artifact-transfer root.
- Secret references only—never passwords, KDNET keys, or bearer tokens.
- Debugger session ID and cleanup result.

Run these tests on a harmless fixture before a real target:

| Test | Required observation |
|---|---|
| Inventory | Correct VM and guest identity, not merely a running VM state |
| Checkpoint | Create and restore a named checkpoint; verify the restored state |
| Guest execution | `hostname`/`whoami` returns the expected guest and real exit code |
| File round trip | Target and result hashes match on both sides |
| User-mode debug | Harmless process breakpoint/trace/dump with module bases and a clean detach |
| Kernel debug | `lm`/`vertarget` or equivalent through KDNET/serial; explicit `end_session` |
| Recovery | Guest console/SSH/WinRM responds after detach; no orphaned debugger or target process |
| Restore | Baseline checkpoint restored and experiment artifacts exported |

Before the live VM tests, verify the server's actual MCP surface directly:

```powershell
python .\tools\Test-ReMcp.py `
  --require vm_start `
  --require kd_connect `
  --require guest_run_command `
  --require umd_frida `
  -- dotnet .\third_party\windbg-mcp\publish\WinDbgMCP.Server.dll
```

This checks `initialize` and `tools/list` only; it does not start a VM or execute a target. A successful VM power state or MCP return value alone does not prove that the guest executed the target or recovered after debugging.

## Important Hyper-V distinction

NT kernel debugging and Microsoft hypervisor debugging are different endpoints and different targets. `glslang/windbg-mcp` documents separate profiles/roles and warns that a profile’s guest name is not proof that two endpoints belong to the same machine. Verify the pairing out of band, record `nt` versus `hv`, and do not apply NT-specific process/pool assumptions to `hvix64.exe`.

The project’s hypervisor-debugging documentation describes experimental behavior and prior guest-recovery failures. Treat hypervisor attach/detach as a separately validated experiment, not as an ordinary user-mode debugger call.
