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

### Hypervisor fingerprint measurement and custom VMM source work (offline planners, maturity-aware)

Mini Red's `tools/ReHypervisorLab.py` provides offline planning tools only (pure Python, no subprocess execution; all live guest scripts and VM changes remain manually or operator-orchestrated steps under single-owner `vm:<vm>` lease):

- Check `python tools/ReHypervisorLab.py capabilities` first and quote its exact maturity labels: `implemented_offline_verified_planner` (offline-tested planner/parser/generator), `requires_lab_validation_custom_vmm` (requires live lab validation on a dedicated VM you own), and `unsupported_closed_source_hvix64` (closed-source Microsoft Hyper-V hypervisor source cannot be modified or recompiled).
- Measure fingerprints **before and after** any anti-fingerprinting change: generate guest read-only probe commands/scripts via `plan-fingerprint-audit`, execute only on your owned guest through approved guest transport, export result JSONs and run `verify-fingerprint --before <old.json> --after <new.json>` on the host. Inspect residuals: `CPUID.1:ECX` bit 31 (hypervisor present), leaf `0x40000000` vendor, leaf `0x40000001` interface such as `Hv#1`, hypervisor extension leaves `0x40000001+`, synthetic MSRs, SMBIOS/DMI/ACPI strings, GPU/NIC/disk identifiers, and bounded TSC timing. Residual cue guard: changing only vendor name strings to e.g. a bare-metal vendor while `Hv#1` interface/extended leaves or synthetic MSRs remain visible is still detected — residual cues are explicit verifier evidence.
- VMware `.vmx` settings planner (`plan-vmware-vmx-fp`, alias `vmware-vmx-fp`) produces strict `key = "value"` overrides and hash-verified backup/restore strings for **VMware guests only** with ownership, power-state, and host/checkpoint preflight planned separately. These are VM configuration options, not changes to the hypervisor kernel binary itself.
- Custom VT-x hypervisor source change and build cards (`plan-vmm-source-card`) pin source repo commit (full 40-char hex SHA), patch SHA-256 and text stats, toolchain dry-run commands, expected artifact hash/size, and nested VT-x preflight checks (`ExposeVirtualizationExtensions`, guest VBS/HVCI/Secure Boot/test-signing). Test signing is off by default and only emitted when explicitly acknowledged, paired with an inverse `testsigning` rollback command in rollback stages. Run custom VMM lifecycle manifests in strict order: lease -> verified baseline checkpoint -> read-only preflight -> explicit gated test-signing step (when approved) -> upload and SHA check -> load -> bounded test with deadline -> unload -> pull verified evidence -> restore checkpoint -> release lease last. Custom VMM code is always classified `requires_lab_validation_custom_vmm` until independently validated in lab.
- Boot safety layers are distinct: enabling `testsigning` or disabling driver signature enforcement addresses kernel-mode driver-load policy only; neither disables Windows KPP/PatchGuard nor makes kernel hooks PatchGuard-compatible. Changing UEFI Secure Boot, VBS, or HVCI changes boot security policy and must be preflight-checked read-only and paired with a reversible checkpoint rollback.

## Offline Windows base VHDX and guest test-signing runbook

Mini Red can provision a clean Windows guest VHDX from an ISO without interactive OOBE and validate custom VMM / TTD / ETW tools inside isolated `MredDisp-*` disposable Hyper-V VMs without touching protected/shared VMs (never target `RE-Win11-Lab` with disposable or driver tests):

1. Build base VHDX offline from ISO: `tools/ReGuestBaseImageLab.py build ... --execute-build` (`bcdboot /s <efi>: /f UEFI /nofirmwaresync`, `bcdedit /store` testsigning on + hypervisorlaunchtype off, VBS/HVCI off, XSD-ordered `unattend.xml` creating local admin `mredlab` and DPAPI `credential.clixml`). Output manifest records VHDX SHA-256 and verifies clean dismount. Full commands: `docs/HEADLESS-TOOLCHAINS.md` §8.3.
2. Live guest login & fingerprint check on an owned disposable VM: `ReDisposableLiveLab.py run --execute-live --allow-create-and-delete-disposable-vm --profile guest_fingerprint_probe --vhd-mode parent_vhdx_copy ...` (pass `--boot-wait-s 480`–`600` for first-boot `specialize`/`oobeSystem` — on a loaded host first boot PS Direct readiness took ~442s).
3. Test-sign a custom VMM `.sys` copy: `tools/ReCustomVmmLab.py sign-test-driver --driver ... --out <fresh_dir>` (no PFX/passwords on argv, no host `Root` trust change, `finally` removes `CurrentUser\My` cert, exports public `.testroot.cer`).
4. Load + hypercall ping in guest: `ReDisposableLiveLab.py run --profile custom_vmm ... --test-sign-cert-cer-artifact <pub.cer> --allow-guest-driver-load --ack-guest-code-integrity-prepared` (guest Root/TrustedPublisher import + CI checks + graceful own-VM reboot happen **before** `sc create`; label `guest_custom_vmm_driver_loaded_and_hypercall_ping_live` becomes `proven` only when guest ping client exit marker `0` (`'fr0g'` signature on all pings) and `cleanup_clean` are both true).
5. External host-side guest tooling inside a disposable lifecycle (guest TTD via `ReGuestTtdBridge` using `RePsDirectGuestRunner.py` on guests not in MCP saved credentials — verified live over Hyper-V PS Direct with uncompressed `.run` byte-SHA match; or `ReSyscallTrace.py` bounded `etw-logman` recording with `-ets` end-to-end + `verify`): use Python `run_lifecycle(..., external_guest_workload=callback)`. Outer lifecycle holds `vm:<vm>` lease and local VM lock; inner bridge should use `lease_mgr=None` so it reuses the outer lease instead of double-acquiring. Parse guest `manifest_sha256.json` with `utf-8-sig` (PS 5.1 UTF-8 writes BOM).
6. **Shared-host Hyper-V serialization and fast post-OOBE base**: if any other session runs Hyper-V jobs on the same host, wrap every live batch in `python -B tools/ReHostHypervGate.py wrap --owner <label> -- <cmd...>` (crash-safe byte-0 OS lock in wrapper process + atomic holder JSON under `<tempdir>`; defers on OS lock / configured case lease / `Restoring`/`Saving`/`Paused` transients — never merely idle `Running`, never holds lock while waiting). To avoid repeating 7–10 min first-boot `specialize` on every run, promote a base VHDX once via `RePromotePostOobeVhdx.py` (`Convert-VHD` standalone flatten without checkpoint overlay, offline read-only VHD verification, parent SHA unchanged) and pass that `out_vhdx` as `--parent-vhdx` with **`--vhd-mode differencing_child`** (creates a differencing child inside `private_dir` with no 11 GB parent copy; parent never attached directly and full SHA-256 verified before and after — pin it with `--parent-vhdx-sha256 <64hex>` so mismatches refuse before any action or lease; `parent_vhdx_copy` remains available as the slower copy-based fallback). Never run `icacls`/`Set-Acl` on VHD folders or ACL parents.

## Hypervisor and debugger artifacts
A hypervisor or debugger can be visible through timing, CPUID hypervisor bits, firmware/device names, registry, loaded modules, debug registers, exception/trap behavior, and files:
- Hyper-V/VMware/VirtualBox expose different CPUID, firmware, and device topology; masking CPUID is a separate experiment.
- x64dbg software breakpoints modify code bytes; hardware breakpoints set debug registers on the current thread.
- WinDbg/verifier/test-signing settings change the kernel and boot environment.
- Drivers can query processors, timing, image/module lists, handles, callbacks, and kernel structures that user-mode tools cannot fully observe.

Compare baseline and modified runs on the same system-VM configuration. Record which side effects were checked, which module/thread/time interval was covered, and whether the result was observed locally or by a server.
