# Running and debugging programs inside a VM

This is the execution contract for `vm-operator`. It is intentionally separate from static analysis: the agent must use guest/debugger MCP observations, not host-side guesses.

## What the current VMware route can do

The built `memoryforensics1/windbg-mcp` server exposes tools for:

- VM power, pause/resume, snapshots, and screenshots.
- Guest command execution with stdout/stderr and timeout.
- Host↔guest file transfer.
- Guest process listing and termination.
- KDNET kernel debugging.
- dbgsrv user-mode debugging.
- Frida process instrumentation.
- TTD recording and trace queries.

It does **not** provide general keyboard/mouse input. `vm_screenshot` is observation, not GUI interaction. For GUI input use a console-capable server such as `hyperv-console-mcp`/`mcp-virtualbox`, or a declared guest-side UI automation command through `guest_run_command`.

## Project-local registration

The project has a local `.omp/mcp.json` pointing at the already-built server:

```text
./third_party/windbg-mcp/publish/WinDbgMCP.Server.dll
```

This does not change global Tern/OMP configuration. The server still needs its own `appsettings.json` with a real VMX path, guest account, and debugger settings. No VM is selected by the workbench itself.

Keep `instructions: false`: the upstream server’s generated catalog/state text can include configured credentials and KDNET material. Redact those values from logs and findings.

## Required case files

Copy/complete:

```text
cases/<case>/vm/target.json
cases/<case>/vm/run.json
cases/<case>/notes/experiment.md
```

`target.json` identifies the VM/guest/debugger. `run.json` identifies the exact program, arguments, interaction, expected observation, stop condition, and cleanup state. Never store passwords, KDNET keys, or bearer tokens in either JSON file.

## Execution sequence

### 1. Preflight and checkpoint

- Confirm the VMX/VM ID and guest OS/build.
- Confirm the artifact SHA-256 matches the case manifest.
- Call the server’s state/inventory tool and inspect the actual guest identity.
- List snapshots and select/create the named baseline required by the experiment.
- Record the snapshot and debugger endpoint profile in `target.json`.

For VMware, typical tools are `vm_set_target`, `vm_start`, `vm_snapshot_list`, and `get_system_state`. Use the live tool schemas; do not infer arguments from another MCP server.

### 2. Establish guest execution

Use `guest_run_command` for a harmless identity check first:

```text
hostname
whoami
```

Require the expected hostname/account and a real command result. Then transfer the artifact with `guest_transfer_to_vm` and verify it inside the guest, for example with:

```text
certutil -hashfile C:\Cases\<case>\target.exe SHA256
```

Do not treat a successful transfer response as proof of the guest file hash.

### 3. Run and interact

Launch the declared program through `guest_run_command`, with explicit arguments, working directory, timeout, and output redirection where needed. Use `guest_list_processes` to obtain the PID and `vm_screenshot` for visual state.

Interaction channels:

| Need | Channel |
|---|---|
| CLI input/output | `guest_run_command`, redirected files, or a guest-side harness |
| File exchange | `guest_transfer_to_vm` / `guest_transfer_from_vm` |
| Process control | `guest_list_processes` / `guest_kill_process` |
| Visual observation | `vm_screenshot` |
| GUI keyboard/mouse | console-capable MCP or declared guest UI automation |
| Function/API interaction | Frida or dbgsrv after attaching |

Record every command and its actual output/exit status in the experiment record.

### 4. Debug

Choose the smallest channel that answers the question:

- **User-mode debugger:** start the guest `dbgsrv` endpoint, then use `umd_dbgsrv_connect` and `umd_dbgsrv_execute`.
- **Instrumentation:** use `umd_frida_attach`, then `umd_frida` with `eval`, `inject`, or a background session; finish with `detach`/`stop_bg` as appropriate.
- **Replay:** use `umd_ttd` to record and `umd_ttd_query` to inspect the saved trace.
- **Kernel:** use `kd_connect`, `kd_execute`, `kd_wait_for_event`/`kd_break`, and `kd_disconnect`. Guest commands require the target to be running; use `kd_continue` before guest operations if the kernel is halted.

Do not run x64dbg MCP on the host and claim it observed the guest. A guest x64dbg instance needs its own guest-side bridge or a supported remote debugger channel.

### 5. Export and clean up

1. Stop background instrumentation and detach user-mode debuggers.
2. Disconnect KDNET explicitly.
3. Transfer traces, dumps, logs, and screenshots to the case `captures/` directory.
4. Hash exported artifacts and link them to the finding ledger.
5. Stop the target process if the experiment requires it.
6. Restore the named checkpoint.
7. Verify guest responsiveness and update every `run.json.cleanup` field from observed results.

If cleanup cannot be verified, leave the case marked unresolved rather than reporting a successful experiment.

## Verified Hyper-V route on this host

The project now has a working Hyper-V route using `hyperv-console-mcp` and `tools/Start-ReHyperVMcp.ps1`:

```powershell
.\tools\New-ReHyperVLab.ps1
.\tools\Wait-ReHyperVGuest.ps1
python .\tools\Test-ReHyperVGuest.py
```

The disposable `RE-Win11-Lab` guest passed PowerShell Direct identity checks, checkpoint creation, hash-verified file transfer, synthetic console input, Notepad process observation, guest-side `cdb.exe` module debugging, checkpoint restoration, and post-restore checks that the fixture, debugger binary, and Notepad process were gone. Evidence is in `cases/.scratch/hyperv-guest-acceptance/result.json` and `cases/.scratch/hyperv-guest-acceptance/console.png`.

The VMware route remains available for its configured guest, but its encrypted VM requires local credential setup through `tools/Configure-ReVmware.ps1`. KDNET tool registration is verified; a live kernel attach is a separate experiment and is not implied by the user-mode CDB acceptance.

## Minimum live acceptance test

Before a real target, use a harmless executable and require all of these:

- Correct VM and guest identity.
- Checkpoint created and restored.
- File transferred with matching SHA-256.
- Program launched and observed by PID/output.
- One debugger event or trace recorded.
- Debugger detached/disconnected.
- Artifacts exported and hashed.
- Guest responsive after cleanup.

The Hyper-V acceptance test has passed on the disposable `RE-Win11-Lab` guest. Use the same sequence for each new VM or target build; a previous pass does not prove a different guest, artifact, or debugger configuration.
