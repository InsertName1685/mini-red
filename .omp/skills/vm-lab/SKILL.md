---
name: vm-lab
description: Design and operate hypervisor and system-virtual-machine labs with Hyper-V, VMware, VirtualBox, QEMU/PANDA, snapshots, networking, and Windows guest debugging.
---
# Hypervisor and system-VM labs

This skill covers **system virtual machines and hypervisors**, not process VMs, CPU emulators, or API emulators. VMProtect/Themida analysis, Unicorn, Qiling, Speakeasy, and Unipacker belong to `investigate-binary`.

## Choose a system-VM backend
| Need | Use |
|---|---|
| Windows user-mode lab with checkpoints | Hyper-V, VMware Workstation, or VirtualBox |
| Kernel/driver debugging | dedicated target VM + WinDbg/KDNET on a separate host/VM |
| Custom virtual hardware/full-system control | QEMU |
| Whole-system record/replay and dynamic plugins | PANDA/QEMU; verify guest/build compatibility |
| Quick disposable Windows user-mode test | Windows Sandbox; not a kernel-debugging lab |

WinDbg TTD is a user-mode replay tool, not a system VM; use it from `investigate-binary` when a short replayable trace answers the question.

See `docs/VM-LABS.md` for topology, snapshots, networking, and operational commands. For Hyper-V MCP registration, guest access, KDNET, and acceptance tests, read `docs/HYPERV-SETUP.md` and run `tools/Test-ReHyperV.ps1` read-only before selecting a VM. See `docs/VM-MCP.md` for the MCP control/guest/debugger planes and acceptance tests.

## Lab invariants
- Keep an immutable clean baseline snapshot and one snapshot/clone per experiment. Name them with OS build, target hash prefix, purpose, and date.
- Separate user-mode and kernel target VMs. Record OS build, updates, CPU/virtualization settings, GPU, locale, debugger, verifier, test-signing, and network configuration.
- Prefer host-only/private networking; explicitly add symbol, update, license, or telemetry endpoints when required. Capture baseline and modified network activity.
- Use explicit artifact transfer rather than writable host shares. Record what enters and leaves the guest.
- Restore the baseline after destructive experiments and verify process, driver, hook, file, registry, and network cleanup.

## Live-lab reliability (verified failure modes)
Read `docs/LIVE-LAB-RELIABILITY.md` before unattended guest execution. Highlights: single operator enforced by `tools/re_vm_lock.py`; non-interactive `tools/Invoke-ReGuest.py` (no GUI credential prompts); per-attempt MCP timeouts overriding the 180s default; retries for transient bridge errors after snapshots/during boot; guest-only `C:\lab` Defender exclusion created after a checkpoint and rolled back by restore; incremental result journaling; memory dump + host retrieval before optional screenshots; ZIP staging for large payload sets.

## Automation
Use the selected hypervisor's native snapshot/clone tooling: Hyper-V `Checkpoint-VM`/`Restore-VMCheckpoint`, VirtualBox `VBoxManage snapshot`, VMware snapshot tooling, or QEMU qcow2/internal/external snapshots. Test names, permissions, and restore behavior before relying on them.

## Interpretation limits
Hypervisors expose CPUID, firmware, device, timing, and driver artifacts. Debuggers and verifiers also change the guest. Compare baseline and modified runs on the same system-VM configuration and record which environmental side effects were checked.
