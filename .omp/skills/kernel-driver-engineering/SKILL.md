---
name: kernel-driver-engineering
description: Design, implement, build, and test Windows kernel-mode drivers, KMDF/UMDF drivers, IOCTL interfaces, filter drivers, and kernel research tools.
---
# Windows kernel driver engineering

Use this when the user asks for a driver, kernel component, device interface, filter, or kernel-side observation tool. Generate real WDK project files and test in a dedicated target VM.

## 1. Choose the model and contract
Record target Windows versions/builds, x64, VM test environment, hardware or software device, IRQ/IO interface, and unload behavior.
- KMDF for PnP/power-aware device or software drivers; it supplies much of the state machine. Start from the nearest Microsoft `Windows-driver-samples` KMDF sample rather than an empty WDM file.
- UMDF where user-mode execution is sufficient and kernel access is unnecessary.
- WDM only when required by an existing device stack, NDIS/storage/filter model, or specific design constraint.
- Filesystem minifilter uses the filter manager; antivirus/minifilter callbacks use the supported minifilter model. Network/NDIS drivers use the NDIS model, not a generic KMDF skeleton.

Define the user/kernel ABI exactly: device interface or symlink, security descriptor, `IOCTL_*` codes with `CTL_CODE`, input/output lengths and structure versions, alignment, transfer method, concurrency, cancellation, timeout, and expected NTSTATUS values. Avoid raw device name exposure unless required.

## 2. Build environment
Use Visual Studio with the matching current WDK and SDK; project metadata must match what is installed. A root `Directory.Build.props` may use `WindowsTargetPlatformVersion` from the environment. Prefer `.vcxproj` imported into a solution or a CMake project using the WDK integration only when it builds in Visual Studio.

Current WDK notes:
- `Static Driver Verifier (SDV)` is retired from newer WDKs (newer than build 26017). Do not make it the only static gate.
- Use Code Analysis for Drivers (`/analyze`), SAL 2.0 annotations, Microsoft's Windows Driver CodeQL query suites, KMDF Verifier, and Driver Verifier. See `references/driver-test-matrix.md`.
- For test signing, use the lab VM's configured test-signing or the documented preproduction signing path; record whether Secure Boot and Memory Integrity/HVCI are enabled and restore VM settings after the test.
- Deploy from Visual Studio to the VM when available; capture `pnputil` and setupapi logs otherwise.

## 3. Kernel invariants
- **IRQL:** know the IRQL of every dispatch/callback. Allocate with the correct pool tag and pool type; paged memory is not valid above `APC_LEVEL`. Do not wait on dispatcher objects at `DISPATCH_LEVEL`. Use spin locks briefly and at correct IRQL.
- **User buffers:** for `METHOD_BUFFERED`, use `Irp->AssociatedIrp.SystemBuffer`, enforce both input and output lengths and integer overflow checks. For `METHOD_DIRECT`, validate `MdlAddress` and length. For `METHOD_NEITHER`, assume user pointers are untrusted, probe and capture them in the correct caller context, and catch exceptions with proper exception handling.
- **IRPs:** validate major function, device object, file context, lengths, flags, and version. Return a consistent `STATUS_INFO_LENGTH_MISMATCH`, `STATUS_INVALID_PARAMETER`, or `STATUS_ACCESS_DENIED`; never trust lengths before subtracting headers. Support cancellation and queued requests via WDF queues where appropriate.
- **Lifetime:** understand `WdfObject` parent/child lifetimes, request completion, context cleanup, timer/callback teardown, and unload ordering. Do not free memory that a pending IRP, DPC, timer, or work item can still reference.
- **IOCTL authority:** check caller identity/token when the operation changes system state. Do not trust a user-supplied handles/pointers after a blocking call; reference objects or capture values first. Limit arbitrary kernel read/write primitives to explicit ranges with validation.
- **PnP/power:** use KMDF power callbacks and `WDF_OBJECT_ATTRIBUTES` correctly; test device disable, surprise removal, sleep/resume, and restart. Do not implement manual PoStartNextPowerIrp sequencing when the framework handles it.
- **Security/integrity:** avoid writable executable kernel memory, unchecked user pointers, format strings, double frees, and buffer overflows. CodeQL driver suites specifically check these patterns.

## 4. Test matrix
Implement an x64 user-mode test client with normal, boundary, oversized, undersized, malformed, concurrent, cancelled, and repeated-open/close calls. Include a loader service or PnP install script, symbol path guidance, and WinDbg commands for the target VM. Run:
1. compile with warnings as errors and `/analyze`;
2. CodeQL driver suites;
3. KMDF Verifier + Driver Verifier on the test VM;
4. `tests` against the driver with DebugView/TraceLogging and crash dump collection;
5. load/unload and PnP/power cycles across fresh checkpoints;
6. inspect bugchecks with WinDbg and map every crash to a code path.

See `references/driver-test-matrix.md` for concrete coverage and release gates. A clean compile is not a driver result; report the VM build, signing mode, verifier state, tests run, crashes, and untested hardware.

## Headless build and hypervisor/research tooling aids
- **WDK SDK/MSBuild compatibility checks:** older `.vcxproj` files often pin an uninstalled `<WindowsTargetPlatformVersion>` or lack explicit `$(SolutionDir)`; verify `Include/<ver>/km/ntddk.h` and `Lib/<ver>/km/x64/ntoskrnl.lib` exist. When adapting a staged copy pass explicit `/p:SolutionDir=...` and `/p:WindowsTargetPlatformVersion=...` (avoid unquoted semicolons inside `/p:` switches — MSBuild splits on `;` causing MSB1006; edit staged `<DisableSpecificWarnings>` for targeted `4996` legacy warnings on isolated copies only). Verify produced `.sys` `Machine==0x8664`, Subsystem `1` (Native), never load test builds on host.
- **Custom VMM source modifications (`tools/ReCustomVmmLab.py`):** `audit-keys`, `stage-patch`/`restore-patch` (reversible CAS backups on staged copies), `build-driver` (offline MSBuild compile only), `build-ping-client` (headless VMCALL ping executable tested on host with `--self-layout-only` only, zero VMCALL instructions executed), `sign-test-driver` (test-signs a copy via non-exportable `CurrentUser\My` cert + `signtool /sha1` with no PFX/password argv, exports public `.cer` and removes cert in `finally`), `plan-scm-flow`, and `ReDisposableLiveLab.py custom_vmm` with `--test-sign-cert-cer-artifact` (guest Root/TrustedPublisher import + CI checks + own-VM reboot before `sc create`). Details in `docs/HEADLESS-TOOLCHAINS.md` and knowledge entries `custom-vmm-dual-key-source-and-vmcall-packing-contract` and `msbuild-vcxproj-sdk-override-semicolon-and-kernel-lib-traps`.
- **Prebuilt test-signed driver trust and PatchGuard:** a driver signed by a CI runner's ephemeral `WDKTestCert` root fails signature chain verification on clean guests even with `testsigning` enabled (`Get-AuthenticodeSignature` `UnknownError`); re-sign with a locally trusted test root on isolated VM harnesses. Test signing / Secure Boot state never turns off PatchGuard.

## Deliverables
Source and project files, INF/manifest where needed, user-mode harness, build and deployment instructions, test output with hashes/build IDs, and a short specification mapping each IOCTL to privilege, input validation, concurrency, and cleanup. Never claim production readiness from one VM build without stating the gap.
