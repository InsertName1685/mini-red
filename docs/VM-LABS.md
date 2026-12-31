# Hypervisor and system-VM labs

This document covers **system virtual machines and hypervisors**. Process VMs, CPU/API emulation, packer analysis, and VMProtect/Themida-style devirtualization belong to `investigate-binary` and its protection/unpacking reference.

| Backend | Best for | Strengths | Limits |
|---|---|---|---|
| **Hyper-V** | Windows user/kernel labs, checkpoints, private switches, KDNET | Native Windows integration, PowerShell automation, checkpoints | Requires Hyper-V-capable host; nested virtualization/GPU behavior varies |
| **VMware Workstation** | Snapshots, clones, guest configurations, kernel debugging | Mature snapshot/cloning and debugger integration | Licensing/version constraints; closed-source |
| **VirtualBox** | Disposable Windows/Linux labs and snapshot automation | Accessible, `VBoxManage`, clones and snapshots | Timing/device differences; nested virtualization/performance limits |
| **QEMU** | Custom virtual hardware, full-system emulation, gdbstub, snapshots | Open, flexible, machine/device control, record/replay | Windows virtio/driver setup and CPU tuning required |
| **PANDA** (QEMU-based) | Whole-system deterministic record/replay and dynamic plugins | Full guest-data visibility, replay logs, plugin API | Linux-host oriented; guest/build compatibility limits |
| **Windows Sandbox** | Quick disposable Windows user-mode tests | Built into Windows, disposable, `.wsb` configuration | Ephemeral and intentionally limited; not a kernel-debugging lab |

WinDbg TTD is a user-mode replay tool, not a system VM. Unicorn, Qiling, Speakeasy, and Unipacker are process/API emulation tools; route them through `investigate-binary`.

For MCP servers that connect the agent to the hypervisor, guest OS, and debugger, read `docs/VM-MCP.md`.

Sources: [Hyper-V checkpoints](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/checkpoints), [VMware Workstation documentation](https://docs.vmware.com/en/VMware-Workstation-Pro/index.html), [VirtualBox manual](https://www.virtualbox.org/manual/), [QEMU record/replay](https://www.qemu.org/docs/master/system/replay.html), [PANDA](https://github.com/panda-re/panda), [Windows Sandbox configuration](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file).

## Recommended topology

```text
host (build + static analysis + notes)
  ├─ user-mode system VM: x64dbg, Procmon, network capture
  ├─ kernel target VM: test driver, KDNET-enabled, checkpointed
  └─ analysis host/VM: IDA/REA static work only

kernel target VM
  └─ KDNET over isolated virtual switch → host WinDbg

artifact transfer
  └─ explicit one-way transfer directory; no implicit writable host shares
```

If the target has kernel drivers, use **two VMs or a host debugger plus a VM target**. Running both WinDbg and the kernel debuggee in one VM is possible but harder to recover from deadlocks and bugchecks.

## Snapshot and rollback

- Names: `<os-build>-<purpose>-<target-sha8>-<date>`.
- Keep an immutable clean base; clone per experiment or take before/after snapshots.
- Export baseline metadata with the case manifest: OS build, updates, driver inventory, network config, test certificate, debugger/tool versions, CPU and GPU settings.
- Hyper-V examples: `Checkpoint-VM -Name "RE-UserMode" -SnapshotName "clean-target"`; restore with `Restore-VMCheckpoint -Name "RE-UserMode" -SnapshotName "clean-target"`. Check names with `Get-VM` first; these commands require Hyper-V and elevation.
- VirtualBox examples: `VBoxManage snapshot "RE-UserMode" take "clean-target"`; restore `VBoxManage snapshot "RE-UserMode" restore "clean-target"`. Use `clonevm --snapshot` for forkable experiments.
- VMware: use the Workstation snapshot/clone UI or its supported command-line tooling; record the exact VMX and snapshot identifiers.
- QEMU: use qcow2 internal/external snapshots (`savevm`/`loadvm` or `-snapshot` modes) and record the disk overlay and machine configuration. Snapshots are not backups.

## Network and observability
Have three profiles:
1. **No-route:** host-only/private switch; protocol stubs/proxy as necessary.
2. **Filtered:** allow only required symbol, license, update, or telemetry endpoints; capture DNS/TLS/connect/file/registry activity.
3. **Live-like:** full endpoint behavior when the experiment requires it; record time, build, account, server responses, and constraints.

Windows Firewall and a proxy/DNS filter are useful but a privileged guest/target can bypass ordinary rules. Treat network egress and host shares as part of the system-VM configuration. Use one-way artifact transfer and verify receipts.

## Hypervisor and debugger artifacts
A hypervisor or debugger can be visible through timing, CPUID hypervisor bits, firmware/device names, registry, loaded modules, debug registers, exception/trap behavior, and files:
- Hyper-V/VMware/VirtualBox expose different CPUID, firmware, and device topology; masking CPUID is a separate experiment.
- x64dbg software breakpoints modify code bytes; hardware breakpoints set debug registers on the current thread.
- WinDbg/verifier/test-signing settings change the kernel and boot environment.
- Drivers can query processors, timing, image/module lists, handles, callbacks, and kernel structures that user-mode tools cannot fully observe.

Compare baseline and modified runs on the same system-VM configuration. Record which side effects were checked, which module/thread/time interval was covered, and whether the result was observed locally or by a server.
