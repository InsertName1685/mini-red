# Mini Red Headless Toolchains and VM / Hypervisor Capabilities

This guide lists Mini Red's **headless, CLI-callable** reverse-engineering and VM/hypervisor tools. Every command below was checked against the shipped script's real `--help` or real local execution. Agent `bash` calls and OMP skill workflows invoke these scripts directly; TTD replay and engine/ReClass bridges can also reach external MCP servers through `tools/Invoke-ReMcp.py` or shipped MCP client wrappers.

## 1. Shared conventions, receipts and honesty labels

- Run Python scripts with `-B` (and `PYTHONDONTWRITEBYTECODE=1`) so tools never leave `__pycache__`/`.pyc` artifacts next to shipped files.
- Standard output is machine-readable JSON (usually one compact JSON line or one JSON document). Do not scrape pretty help text with `.split()` on labels containing spaces.
- Exit code convention across Mini Red headless wrappers:
  - `0`: operation succeeded (`status` is `pass` or documented `verified_*` result).
  - `1`: command ran cleanly but semantic verification or preflight readiness failed (`status` = `fail`, `blocked_preflight`, or `observed_inconclusive` where documented). Read `reasons` / `primary_error` / `cleanup_clean` — **a preflight block is never reported as `pass`**.
  - `2`: invalid/missing CLI flags, unsafe paths, dangerous flags, or policy refusal. Emitted as a structured JSON error with **no Python `Traceback` on stderr**.
- Input integrity: wrappers hash source executables, drivers, archives or pcap files before and after runs. Original target/sample files must remain unchanged.
- Receipt verification: tools that emit `run_receipt.json` or `<name>_run_receipt.json` provide a `verify` or `verify-receipt` subcommand that re-checks self-hash (`receipt_sha256` / `receipt_payload_sha256`), relative-path containment inside the receipt folder (rejecting `..` escapes even if an attacker recomputes a self-hash), and every artifact's byte length and SHA-256 on disk.
- Confidence vocabulary used by capability labels:
  - `proven` — directly verified by machine checks / real compiler execution / real Hyper-V run in the stated scope.
  - `observed` — measured in a specific bounded run; generalization beyond that window is not implied.
  - `unproven_partial` — incomplete trace, missing pages, or partial artifact where scope is narrower than claim.
  - `model_failure` — simulator/emulator/ISA limitation (for example Unicorn AVX2 unsupported or `rdtsc` opaque-predicate poison), not target truth.
  - `untested` — capability not executed in that environment (never substitute `proven` from an offline simulation).

## 2. Syscall and behavior tracing: `tools/ReSyscallTrace.py` and `tools/ReOuterRunGuard.py`

`ReSyscallTrace.py` is pure offline planner + streaming verifier (never launches PowerShell, WPR, `logman`, `kd`, Procmon, TTD, HyperDbg, or Hyper-V on its own). Every plan includes exact `vm:<vm_name>` lease commands, guest-side bounded `try/finally` scripts, explicit stop conditions, rollback steps and a hash manifest template.

Modes supported by `plan --mode`:
- `etw-wpr` / `wpr`: ETW with WPR profiles (requires guest WPT `wpr.exe`).
- `etw-logman` / `logman`: inbox `logman` tracing (safe fallback on stock Windows 10/11 when WPT is absent). Exports via `tracerpt` (`--export-format csv` or `xml`).
- `kd-breakpoints` / `kd`: selective kernel-debugger breakpoints on qualified symbols (`nt!NtCreateFile`, etc.). Preferred over trace-everything on timing-sensitive (`rdtsc`) targets.
- `procmon`: Sysinternals Procmon guest command-line plan (`/AcceptEula`, `/Backingfile`, `/OpenLog`, `/SaveAs` CSV export, bounded guest `/Terminate` loop — does not rely on non-existent `/Runtime`). Verify pulled CSV with `verify`.
  ```bash
  python -B tools/ReSyscallTrace.py plan --mode procmon --experiment-id pm001 \
    --target "own benign test binary file/registry behavior" --vm-name "YOUR_OWN_TEST_VM" \
    --duration-s 45 --process-name your_test_app.exe --out procmon_plan.json
  ```
- `ttd` (VMware `windbg-vmware` MCP-oriented TTD planner):
  Explicitly labelled for **VMware guests with WinDbg TTD runtime** (the `windbg-vmware` MCP `umd_ttd` / `umd_ttd_query` transport targets VMware). Hyper-V users who want standalone non-MCP TTD recording should use `tools/ReTtdTrace.py` (see section for `ReTtdTrace.py` below).
  ```bash
  python -B tools/ReSyscallTrace.py plan --mode ttd --experiment-id ttd001 \
    --target "short user-mode repro window" --vm-name "YOUR_VMWARE_VM" \
    --ttd-operation launch --target-executable 'C:\path\to\your_test_app.exe' \
    --ttd-max-file-mb 256 --duration-s 30
  ```
  Limitations: TTD records **user mode only** (kernel portion after `syscall` entry is not recorded in user-mode trace), incurs **5x–20x+ slowdown**, produces large `.run` files that may contain process memory secrets, and **cannot detach cleanly** without closing the target process (or rolling back a VM snapshot).
- `hyperdbg-syscall` (research planning label `experimental_unvalidated_in_this_lab`):
  Emits `!syscall` / `output create` / `.script` strings for custom-hypervisor hypervisor-level syscall hooking. Read HyperDbg docs' **PatchGuard** warning: turning off test-signing/DSE alone does not disable PatchGuard. Never wipe all debugger events blindly — default planner targets only explicitly created event indices (destructive `events c all` is refused unless explicit `--allow-hyperdbg-clear-all-events` flag is given).
  ```bash
  python -B tools/ReSyscallTrace.py plan --mode hyperdbg-syscall --experiment-id hd001 \
    --target "selective syscall research planning on isolated guest" \
    --vm-name "YOUR_OWN_DISPOSABLE_VM" --hyperdbg-syscall-number 0x55 \
    --hyperdbg-target-pid 1234 --duration-s 30
  ```

Verify pulled trace exports or logs (streams hashes, CSV/XML/lines in bounded chunks, never loading multi-GB logs into memory):
```bash
python -B tools/ReSyscallTrace.py verify --artifact-dir <pulled_trace_dir> \
  --manifest <expected_manifest_sha.json> --out verification_receipt.json
```
Status meanings: `verified_complete_manifest` (all pinned hashes match, clean streams, no partial flags), `verified_partial_stream` (unpinned template hashes or partial/truncated capture — do not overclaim), `verification_failed` (exit `1`).

### Guarding outer Bash timeouts with guest self-termination (`tools/ReOuterRunGuard.py`)

Killing a host Python controller on outer Bash `timeout` interrupts its `try/finally` rollback and leaves guest child processes holding `.avhdx`/dump handles open. Pair an outer host deadline with an **in-guest self-terminating timer**:
```bash
python -B tools/ReOuterRunGuard.py plan-budget --guest-run-budget-s 120 --guest-stop-grace-s 20
python -B tools/ReOuterRunGuard.py render-guest-scripts \
  --guest-work-dir 'C:\lab\run' --program-name-or-relative-exe sample.exe \
  --guest-run-budget-s 120 --done-token 'exp_token_001' --out ./guard_scripts_out
```
Maturity label of `ReOuterRunGuard.py`: `offline_planner_and_static_ps_syntax_only_no_live_vm_execution`. See `docs/LIVE-LAB-RELIABILITY.md` section *Outer Bash timeout versus guest self-termination deadlines*.

## 3. Hypervisor configuration, fingerprint audit and custom VMM planners (`tools/ReHypervisorLab.py`)

Always run `python -B tools/ReHypervisorLab.py capabilities` first to see which capabilities are offline-verified planners versus closed-source/unsupported targets.

- **Closed-source Microsoft Hyper-V (`hvix64`/`hvax64`)** cannot be rebuilt from source. `python -B tools/ReHypervisorLab.py refuse-hvix64` returns an explicit structured refusal explaining alternatives (root-partition WinDbg debugging of host Hyper-V, Hyper-V ETW, nested VT-x custom guest VMM source builds, or VMware `.vmx` config overrides).
- **Hyper-V VM configuration dry-run** (read-only pre-state + checkpoint + apply + rollback strings, not executed by planner):
  `python -B tools/ReHypervisorLab.py plan-hyperv-config --help`
- **Hypervisor fingerprint audit (before/after measurement of VM/hypervisor clues):**
  ```bash
  python -B tools/ReHypervisorLab.py plan-fingerprint-audit \
    --experiment-id fpaudit01 --vm-name "YOUR_OWN_TEST_VM" \
    --hypervisor-environment hyperv --case your-coordination-case \
    --lease-owner operator_unique_id --out fingerprint_audit_plan.json
  ```
  Generates read-only guest PowerShell/CIM/registry hardware-string probes, optional MSVC CPUID + `__rdtsc` timing-loop C source/wrapper (compiled **inside guest**, never host), and **kd** read-only `rdmsr` strings (`rdmsr` is CPL0 privileged and causes `#GP(0)` in user mode — never emit user-mode `rdmsr` code!).
  Compare two pulled probe JSONs:
  `python -B tools/ReHypervisorLab.py verify-fingerprint --before before.json --after after.json`
  Watch out: flipping only vendor string at `0x40000000` leaves `0x40000001` interface signature (`"Hv#1"`) and extended leaves, hypervisor MSRs, `rdtsc` VM-exit latency and SMBIOS/ACPI/PCI strings unchanged — `verify-fingerprint` surfaces residuals instead of claiming bare metal.
- **Custom VMM source/build/rollback card:**
  `python -B tools/ReHypervisorLab.py plan-vmm-source-card --experiment-id vmm001 --vm-name "YOUR_OWN_DISPOSABLE_VM" --source-commit-sha <40hex> --patch-file-host-path <patch.diff> ...` (run `--help` for signing/Secure Boot/testsigning acknowledgement switches). Default `plan-custom-vmm` uses legacy example snapshot defaults — pass explicit snapshot names belonging to your own target VM, never Main's VM snapshot names.

## 4. Custom VMM source patching and offline MSVC builders (`tools/ReCustomVmmLab.py`)

Verified source-level lessons encoded by this tool (from primary inspection of `jonomango/hv` at commit `a6399508a6acd354a2bc06ebc0952366c33ac263`):
1. `hypercall_key` is declared **separately** in `hv/hypercalls.h` and `um/hv.h` (`69420`). Patching only the kernel header makes user-mode pings fail.
2. Kernel `emulate_vmcall` reads `code = RAX & 0xFF` and `key = RAX >> 8` (56-bit key max `(1<<56)-1`) and **injects `#UD` on wrong key**. Userland SEH catches `#UD` so failed ping (`exit 10`) means *hypervisor absent OR wrong key*, never proof of absence.
3. Upstream `um/main.cpp` is **not a driver loader** — it assumes HV is running, hides hypervisor physical pages, then loops on interactive keyboard `GetAsyncKeyState(VK_RETURN)`. Running `um.exe` via PS Direct unattended will hang. Load `hv.sys` via SCM (`sc.exe create/start/stop/delete`) or manual mapper; `hv/main.cpp` registers `DriverUnload` -> `hv::stop()`.

Commands (pure stdlib runtime; child processes run list-argv, bounded timeouts, shared heavy-build lock optional):

```bash
# Capability matrix and verified pitfalls
python -B tools/ReCustomVmmLab.py capabilities

# Read-only check whether kernel and usermode headers use the same key
python -B tools/ReCustomVmmLab.py audit-keys --source-root /path/to/hv/checkout --require-equal

# Compute patch + unified diff in memory without touching disk
python -B tools/ReCustomVmmLab.py patch-plan --source-root /path/to/hv/checkout \
  --mode cpuid --hide-hv-bit31 --zero-hv-leaves

# Copy tree into a FRESH staged directory (must not exist yet and must be outside source-root) and patch ONLY that copy
python -B tools/ReCustomVmmLab.py stage-patch \
  --source-root /path/to/hv/checkout --work-root /path/to/scratch \
  --staged-dir /path/to/scratch/hv_patched_stage \
  --mode both --hypercall-key 0x123456 --zero-hv-leaves

# Reversible all-or-nothing CAS restore from byte-exact original backups (preserves original CRLF/LF bytes)
python -B tools/ReCustomVmmLab.py restore-patch \
  --staged-dir /path/to/scratch/hv_patched_stage

# Compile hv.sys offline into a fresh isolated run tree via MSBuild (NEVER loads driver on host)
python -B tools/ReCustomVmmLab.py build-driver \
  --source-root /path/to/hv_patched_stage --out /path/to/scratch/driver_builds \
  --suppress-legacy-c4996
```

`build-driver` notes:
- Auto-detects the highest WDK SDK having both `Include/<ver>/km/ntddk.h` and `Lib/<ver>/km/x64/ntoskrnl.lib`.
- Copies only required driver source files plus `extern/ia32-doc/out` headers into an isolated per-run `tree_root`; modifies `<WindowsTargetPlatformVersion>` (and optionally merges warning `4996` into `<DisableSpecificWarnings>`) **only on that isolated `hv.vcxproj` copy**, never the caller's original source files (source hashes verified unchanged before/after).
- Requires produced PE `Machine == 0x8664` and `Subsystem == 1` (`IMAGE_SUBSYSTEM_NATIVE`). Uses single-threaded MSBuild `/m:1` and respects `MRED_HEAVY_BUILD_LOCK` (or `--heavy-lock-dir`) shared lock with host commit headroom checks.

Build the headless non-keyboard VMCALL ping client and test ABI layout on host **without executing VMCALL**:
```bash
python -B tools/ReCustomVmmLab.py build-ping-client \
  --from-source-root /path/to/hv/checkout --out /path/to/scratch/ping_client_builds
```
- Reads `hypercall_key` from the kernel `hv/hypercalls.h` and `hypervisor_signature` literal (`'fr0g'`) from `hv/hv.h` so client and driver use identical key/signature. (If both `--from-source-root` and `--key` are passed and differ, it refuses before building.)
- Links `ml64` wrapper (loading packet qwords into `RAX`, `RDX`, `R8`, `R9`, `R10`, `R11`, `RCX` in safe order) with MSVC `/MT` static runtime so no local CRT DLL dependency is needed inside a clean guest.
- Runs produced `.exe` on host **only** with `--self-layout-only`, which exits before any hypercall wrapper call; counter `g_vmcall_calls_attempted` must read `0` and 56-byte packet field offsets must equal `0,8,16,24,32,40,48`.
- Inside an **isolated guest** only, ping invocation is `<exe> --i-confirm-inside-guest-vm --count 2 --interval-ms 20` (exit `0` = all pings matched signature; exit `10` = clean non-crashing no-match, ambiguous cause; exit `3` = missing guest confirmation flag; exit `2` = bad count/interval bounds).

Render the guest SCM load/start/ping/stop/delete flow JSON plan (never executes on host or VM; hard-refuses `RE-Win11-Lab`):
```bash
python -B tools/ReCustomVmmLab.py plan-scm-flow \
  --vm-name "MredDisp-Example01" --service-name "MredHvLabSvc" \
  --guest-driver-path 'C:\mreddisp\lab\hv.sys' \
  --guest-ping-client-path 'C:\mreddisp\lab\mred_hv_ping_client.exe' \
  --driver-sha256 "<64 hex sha256 of uploaded hv.sys>" --ping-count 2
```

Validation status of `ReCustomVmmLab.py`:
- `proven`: key sync audits, staged patches, byte-exact CRLF CAS restores and CAS conflict refusal, live `build-ping-client` compilation + host `--self-layout-only` (`vmcall_attempts=0`), live `build-driver` MSBuild compilation of patched `hv.sys` (`Subsystem=1`).
- `untested` here: executing VMCALL ping or loading `hv.sys` into ring-0 on a guest (requires isolated nested-VT-x guest OS with test-signing/kernel-debug setup and matching kernel structure offsets).

## 5. Isolated disposable VM orchestration (`tools/ReDisposableLiveLab.py`)

Built to run VM experiments **without colliding with another operator's live VM** on a shared Hyper-V host.

Safety architecture (verified by 36 deterministic offline tests including PowerShell AST parser check and an all-step fault-injection matrix):
- Target VM names must match `^(?:MredDisp|ReMredDisp)-[A-Za-z0-9_-]{4,36}$`. `RE-Win11-Lab`, other name prefixes, `.avhdx` parent disks, and `C:\lab` / workbench `lab/` / protected project paths are hard-refused.
- Only closed static `.vhdx` parent sources are allowed for copy-parent mode; each run copies the parent into its private owned folder and creates a **differencing** child VHDX there (never mutates source parent).
- Private workspace `<work_root>/<vm_name>/` has an ownership-token file; VM `.Notes` is stamped `MRED_OWNED_DISPOSABLE:<token>` via `Set-VM`, and `AutomaticCheckpointsEnabled` is set to `$false`.
- Every `Get-VM` call in the PowerShell controller uses exact `-Name $vmName`; every later VM operation binds to the **immutable VM GUID** returned by `New-VM`. If `New-VM` times out before GUID is returned, cleanup adopts a candidate for deletion **only** if Notes token matches or all attached hard drives are inside the private owned directory — and never touches mismatched/pre-existing name-collision VMs.
- Intended VHDX paths are written into state **before** VHD creation/copy so partial files after timeouts are still tracked and deleted.
- Network isolation default strips any auto-created NICs (`Remove-VMNetworkAdapter`) before first boot and verifies `nics_remaining == 0` in readback.
- Recovery from hung/crashed guests happens **from the host**: `Stop-VM -TurnOff -Force` (accepts Hyper-V `Off`/`Stopped` states), then `Restore-VMSnapshot -VMSnapshot <snapshot object scoped to own VM>`.
- Cleanup order in `finally`:
  1. Optional guest SCM stop/delete best-effort, then host checkpoint restore if own snapshot exists.
  2. Stop/turn off own VM, remove only that VM's snapshots (bounded wait), `Remove-VM -Force`, verify `vm_present_after_cleanup=False`.
  3. Non-recursive private ledger deletion (`os.walk` without following reparse links, individual `unlink()`, deepest-first non-empty `os.rmdir()` — never `rmtree` and never deletes `work_root` or sibling files).
  4. Release `vm:<vm_name>` case-memory lease with exact token (only allowed case directory name `mini-red-coordination`, never a protected project case).
  5. Release outer local filesystem VM lock last.

Non-starvation preflight (mandatory before any live VM creation):
- Checks `GlobalMemoryStatusEx` available physical memory and **available pagefile commit** (`ullAvailPageFile`) plus free disk space.
- Requires `available_commit >= max(min_avail_commit_gb, guest_ram_gb + 1.5)` and `available_physical >= max(min_avail_phys_gb, guest_ram_gb + 1.5)` (defaults `2.5 GB` floor -> `2.5 GB` minimum for a 1 GB guest).
- Also re-checks host available commit **immediately after `start_vm`** against `post_start_min_avail_commit_gb` (`1.2 GB` default) and stops/deletes the disposable VM immediately if commit drops below floor.
- If preflight blocks, returns `status='blocked_preflight'` (exit `1`) with **`live_executed=False` and `live...` maturity labels `untested`**, and creates no VM directory or lease.

Commands:
```bash
# Pure offline planner (zero FS or VM side effects)
python -B tools/ReDisposableLiveLab.py plan --work-root F:/scratch/mred_disp --vm-name MredDisp-Example01

# Read-only host capacity/config preflight (+ optional Hyper-V module static metadata check; never calls Get-VM)
python -B tools/ReDisposableLiveLab.py preflight \
  --work-root F:/scratch/mred_disp --check-provider-metadata

# Offline simulation (default `run`; exercises full orchestration, real local file ledger cleanup and fake leases)
python -B tools/ReDisposableLiveLab.py run --work-root F:/scratch/mred_disp

# Real isolated disposable VM live validation (lifecycle_only uses fresh empty .vhdx, no guest OS logon needed)
python -B tools/ReDisposableLiveLab.py run \
  --work-root F:/scratch/mred_disp --profile lifecycle_only \
  --memory-mb 1024 --cpu-count 1 --boot-wait-s 30 \
  --execute-live --allow-create-and-delete-disposable-vm

# Verify a saved receipt's self-hash and anti-overclaim consistency rules
python -B tools/ReDisposableLiveLab.py verify-receipt <path_to_receipt.json>
```

Profiles and honest live status:
- `lifecycle_only`: **validated live on Hyper-V on this workstation** (fresh own `MredDisp-*` VM with 1 GB static RAM, `ExposeVirtualizationExtensions=True` readback true, zero NICs, baseline checkpoint created, VM started Running, stopped and host `Restore-VMSnapshot` back to baseline succeeded, snapshots/VM removed, private files deleted, zero leaked leases). Live labels `disposable_vm_hyperv_lifecycle_live`, `nested_vtx_expose_configuration_readback_live`, and `checkpoint_restore_on_owned_disposable_vm_live` are `proven` for this lifecycle scope. Because the VHD was fresh/empty, `boot_probe_no_creds.guest_windows_logon_verified` is explicitly `false` (VM running firmware/virtual CPUs is not guest Windows login).
- `guest_fingerprint_probe`: requires `--parent-vhdx` (closed static `.vhdx` with Windows OS) and `--credential-clixml` (DPAPI `Export-Clixml` credential file). Connects via PS Direct `Invoke-Command -VMName $vmName -Credential $cred` and runs read-only fingerprint probes; never writes the password into argv or JSON state.
- `custom_vmm`: additionally requires `--vmm-driver-artifact <hv.sys>` and `--ping-client-artifact <headless_client.exe>` plus explicit `--allow-guest-driver-load` and `--ack-guest-code-integrity-prepared`. Uploads via `Copy-VMFile -FileSource Host`, verifies guest driver SHA before SCM create, verifies guest `mred_sc_*_rc` numeric markers from guest stdout (transport exit `0` from `Invoke-Command` alone never counts as driver start success), treats ping exit `10` as `observed_inconclusive` (exit `1`, clean rollback), unloads/deletes service and restores pre-load checkpoint from host. **Live guest ring-0 custom VMM execution remains `untested`** unless run with a properly provisioned own disposable OS image and signing/kernel-debug setup.
- `hyperdbg`: requires `--hyperdbg-zip-artifact <official zip>` (optional pinned `--hyperdbg-expected-sha256` enforced when provided), stages archive into guest and audits `.sys` `Get-AuthenticodeSignature` status/signer subject (`__MRED_FP_JSON__` structured receipt), then restores and cleans. **Does not claim HyperDbg kernel debugger session or `!syscall` tracing by default** — interactive/kernel-debugger HyperDbg driver session remains `untested` (and official prebuilt `hyperkd.sys` often carries an untrusted CI `WDKTestCert` test root, so code-signing trust setup is mandatory before any real load).

## 6. Native MCP configuration for WinDbg TTD replay: `config/mcp.windbg-tool.example.json`

`windbg-tool` (`https://github.com/Devolutions/windbg-tool`, v0.4.0 release asset `windbg-tool-x64.zip`, publisher SHA-256 `303bd4bc81357fa258362b2d2bb4073d91e414b6d1535bd09644b16ab39f8f12`) provides both a CLI and an MCP stdio server. Requires .NET 10 runtime (`Microsoft.NETCore.App 10.x`).

Mini Red ships `config/mcp.windbg-tool.example.json`:
```json
{
  "$schema": "https://raw.githubusercontent.com/can1357/oh-my-pi/main/packages/coding-agent/src/config/mcp-schema.json",
  "mcpServers": {
    "windbg-ttd": {
      "command": "windbg-tool",
      "args": ["mcp"],
      "timeout": 120000,
      "instructions": false
    }
  }
}
```
Merge `"windbg-ttd"` into your project's or user's `mcpServers` map after pointing `"command"` at the full `windbg-tool.exe` path (or ensuring it is on PATH). Then use the replay tools:
1. `ttd_open` with `{"trace_path": "<absolute .run path>", "symbols": {"binary_paths": ["<matching exe dir>"]}}` (opens trace + cursor in one call).
2. `debug_snapshot` with `{"session_id": <id>, "cursor_id": <id>}` for compact registers/context.
3. Drill down with `ttd_disassemble`, `ttd_stack_backtrace`, `ttd_memory_strings`, `ttd_read_memory`, `ttd_memory_watchpoint` (prefer `structuredContent` in MCP tool results; `isError: true` marks tool failures).

Daemon note from upstream `docs/mcp.md`:
- Official default `windbg-tool mcp` ensures and shares a **long-lived named-pipe daemon** (`daemon ensure`) with CLI sessions. That is desirable for interactive multi-session debugging, so the MCP config example preserves it.
- For short-lived scripted/test stdio clients (such as `tools/ReTtdTrace.py` MCP probe wrappers), set child environment `WINDBG_TOOL_MCP_IN_PROCESS=1` so replay state stays inside the spawned MCP child process and terminating that child never leaves a background daemon running.
- Privacy: `.run`, `.idx` and `.ttd` trace files contain process memory and potentially credentials/secrets — keep them local, hash-tracked, and clean them after pulling evidence.

## 7. Offline documentation smoke checks

Run only pure offline checks (never `--live-vm`, never guest scripts):
```bash
python -B tools/ReCustomVmmLab.py --self-test
python -B tools/Test-ReCustomVmmLab.py
python -B tools/ReDisposableLiveLab.py --self-test
python -B tools/Test-ReDisposableLiveLab.py
python -B tools/Test-ReSyscallModes.py
python -B tools/Test-ReHypervisorAntiFP.py
python -B tools/Test-ReWorkflow.py --only test_headless_vmm_and_disposable_labs,test_prompt_rules,test_orchestration --require-all --output /path/to/scratch/trw_out
python -B tools/Test-ReGuestBaseImageLab.py
python -B tools/Test-ReGuestTtdBridge.py
python -B tools/Test-RePsDirectGuestRunner.py
python -B tools/Test-ReTtdTrace.py
python -B tools/Test-ReTsharkExtract.py
python -B tools/Test-ReFridaRun.py
python -B tools/Test-RePatchBin.py
python -B tools/Test-ReDotNetPipeline.py
python -B tools/Test-ReEngineHeadless.py
python -B tools/Test-ReDumpRebuild.py
python -B tools/Test-ReMemoryForensics.py
python -B tools/Test-ReVmDocSafety.py
```

## 8. Guest test-signing, offline base VHDX from ISO and cross-hypervisor guest TTD bridge

### 8.1 `ReCustomVmmLab.py sign-test-driver` (host-only test signing, never loads driver)
Signs a **copy** of an `.sys` with a temporary non-exportable `CodeSigningCert` in `Cert:\CurrentUser\My` via `signtool.exe sign /sha1 <thumb> /fd SHA256` — **no `.pfx`, no `/p` password on argv, no host `Root` trust change**, and `finally` deletes `Cert:\CurrentUser\My\<thumb>` and verifies removal. Exports public `.testroot.cer` and verifies PE Security Directory (`DataDirectory[4]` file offset) plus `Get-AuthenticodeSignature` signer thumbprint equality (`Status=UnknownError` on host is expected for self-signed root; `NotSigned` fails).
```bash
python -B tools/ReCustomVmmLab.py sign-test-driver --driver /path/to/hv.sys --out F:/scratch/mred_sign_run1 --subject CN=MiniRedLabTestSign
```
Labels: `driver_copy_test_signed_and_thumbprint_verified` is `proven` only when both signature checks and store cleanup pass; `guest_root_trust_import_and_ring0_driver_load` stays `untested_by_this_tool`.

### 8.2 `ReDisposableLiveLab.py` custom_vmm guest CI prep before SCM driver start
`custom_vmm` accepts `--test-sign-cert-cer-artifact <pub.cer>` and optional `--allow-guest-testsigning-change` (in addition to existing `--allow-guest-driver-load --ack-guest-code-integrity-prepared`):
1. Uploads public `.cer` to `C:\mreddisp\lab\mred_test_root.cer`, imports it **mandatorily** into guest `LocalMachine\Root` (`Trusted Root Certification Authorities` — Microsoft test-signing docs require the test CA in Root for kernel test-signed driver loading), and attempts `LocalMachine\TrustedPublisher` best-effort (with `certutil -addstore -f TrustedPublisher` fallback, recording `mred_publisher_import_ok` and `publisher_import_ok` honestly; `TrustedPublisher` aids PnP publisher prompts and is not required for kernel CI root trust).
2. When `allow_bcd_change` (`--allow-guest-testsigning-change`) is set, sets `bcdedit /set '{current}' testsigning on` AND `bcdedit /set '{current}' hypervisorlaunchtype off` on the active boot entry before reboot (re-applying both after `specialize`, which can regenerate/reset offline BCD entries to `Auto`). Verifies exact SHA-1 DER thumbprint present in `Cert:\LocalMachine\Root` (computed stdlib-side via `der_cert_sha1_thumbprint`), `testsigning` enabled, `hypervisorlaunchtype Off` on `{current}` (so guest Hyper-V `hvix64` does not launch after the following reboot and own VMX before custom VMM), Secure Boot off (`UEFISecureBootEnabled==0`), and completion marker.
3. Performs graceful own-VM reboot (`restart_own_vm_graceful` host action on owned VM only, bounded `-TurnOff` fallback on own VM only) and re-probes PS Direct before uploading `.sys` or calling `sc create`.
If any CI prep check fails, `sc create`/`sc start` are never invoked; checkpoint/VM/ledger cleanup and lease release still run. Live labels `guest_test_sign_root_import_and_code_integrity_prep_live` and `guest_custom_vmm_driver_loaded_and_hypercall_ping_live` remain `untested` until a real `--execute-live` receipt proves them (`mred_ping_client_exit=0` with `cleanup_clean`).

### 8.3 `ReGuestBaseImageLab.py` — offline Windows 10/11 base VHDX builder from ISO
Creates a clean, unattended, test-signing-ready Windows base VHDX from a local ISO using offline `DISM /Apply-Image` (no interactive OOBE install needed):
```bash
# 1. Inspect WIM/ESD indexes via temporary read-only ISO mount (dismounts ISO in finally):
python -B tools/ReGuestBaseImageLab.py inspect-iso --iso "F:/Operating System ISO/Win11_24H2_English_x64.iso"
# 2. Pure plan (zero filesystem writes, zero mounts):
python -B tools/ReGuestBaseImageLab.py plan --iso "F:/Operating System ISO/Win11_24H2_English_x64.iso" \
  --work-dir F:/scratch/mred_win11_base_01 --index 6 --expect-image-name "Windows 11 Pro"
# 3. Build (requires --execute-build, admin, existing parent dir, fresh non-existent --work-dir):
python -B tools/ReGuestBaseImageLab.py build --iso "F:/Operating System ISO/Win11_24H2_English_x64.iso" \
  --work-dir F:/scratch/mred_win11_base_01 --index 6 --expect-image-name "Windows 11 Pro" \
  --vhd-size-gb 80 --username mredlab --computer-name MredBaseLab --testsigning on --execute-build
```
What it writes into the offline VHD:
- `testsigning on` and `hypervisorlaunchtype off` via `bcdedit /store <efi>:\EFI\Microsoft\Boot\BCD` only; `bcdboot` uses `/s <efi>: /f UEFI /nofirmwaresync` so host UEFI NVRAM and host system BCD are never modified.
- Offline registry (`reg.exe` child processes only, loaded hives unloaded in `finally`): VBS/HVCI off, Defender/Ups services disabled in isolated no-NIC guest, Fast Startup off, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE\BypassNRO=1`, PowerShell `ExecutionPolicy=Bypass`.
- `unattend.xml` built with strict XSD element order (`AutoLogon` Password/Enabled/LogonCount/Username; `OOBE` without removed `SkipMachineOOBE`/`SkipUserOOBE`; `LocalAccount` Password/Group/Name; `wcm:action="add"` namespace) creating local admin `mredlab` with random 28-char password and `AutoLogon` (`LogonCount=5`), plus `FirstLogonCommands` disabling sleep and deleting cached plaintext `unattend.xml` copies after first logon.
- DPAPI-encrypted `<work_dir>/credential.clixml` (password passed only via child environment variable to `Export-Clixml`; password never in argv, scripts or logs). Output `base_image_manifest.json` records final dismounted VHDX SHA-256.

Disk safety: only mounts the VHDX this run created inside `--work-dir`; requires DiskNumber absent from pre-mount `Get-Disk` set, `IsSystem=False`, `IsBoot=False` before formatting, and re-verifies each partition drive letter's `DiskNumber` before `Format-Volume` and `DISM`. Dismounts with `Dismount-VHD -Confirm:$false` (no `-Force` parameter exists on `Dismount-VHD`) + `.Attached` polling and `Dismount-DiskImage` in `finally`; `cleanup_clean=false` flips even an otherwise green build to `fail`.

Use result with disposable VM lab (never pass `.avhdx` as parent; `ReDisposableLiveLab` copies parent into private workspace and creates its own differencing child on top):
```bash
python -B tools/ReDisposableLiveLab.py run --execute-live --allow-create-and-delete-disposable-vm \
  --work-root F:/scratch/mred_live_work --profile guest_fingerprint_probe \
  --vhd-mode parent_vhdx_copy --parent-vhdx F:/scratch/mred_win11_base_01/mred_base.vhdx \
  --credential-clixml F:/scratch/mred_win11_base_01/credential.clixml \
  --memory-mb 4096 --cpu-count 2 --boot-wait-s 300 --stage-timeout-s 420
```
Note: `--lease-case-dir` may be required by `run --execute-live` depending on CLI version (`lease_case_dir_required`); pass `--lease-case-dir` pointing to Mini Red `cases/mini-red-coordination` per tool `--help` (never point at a protected project case). First boot runs `specialize` + `oobeSystem` (takes ~7–10 min; on a loaded host even 600s can time out if CPU/disk is contended) so for fresh `mred_base.vhdx` use `--boot-wait-s 480`–`900` on a quiet host, or promote to a post-OOBE VHDX once via §8.5 `RePromotePostOobeVhdx.py` (then `--boot-wait-s 300` suffices).

### 8.4 `tools/ReGuestTtdBridge.py` — remote guest TTD record/replay orchestration over `Invoke-ReGuest.py`
For TTD recording inside an isolated Windows guest over `Invoke-ReGuest.py` (works for Hyper-V guests, unlike VMware-only `windbg-vmware` TTD transport):
- Subcommands: `plan` (pure offline, zero FS writes unless `--write-scripts` explicitly given into fresh host dir), `run-guest` (requires `--execute-guest` and `--lease-case-dir`), `verify-receipt`, `--self-test`.
- Safety: never passes `--no-lock` or `--retry-timeouts` to `Invoke-ReGuest.py`; acquires `vm:<vm>` lease in `mini-red-coordination` (or configured coordination case, never a protected project case); refuses shared VM names like `RE-Win11-Lab` unless explicit override policy configured; pushes portable TTD runtime files **individually** with per-file guest SHA-256 re-verification before starting `TTD.exe`; stops only our spawned TTD PID (`-stop <pid>`, never `-stop all` or `KiSystemCall64`); pulls `trace_package.zip` and verifies **uncompressed** `.run` SHA-256 and first16 hex inside the zip (catches inner payload corruption with valid zip SHA/size); streams binary safely.
- Disaster recovery policy: remote guest artifacts are cleaned only after a verified local trace is present (unless `keep_guest_files=True`), and **retained** on pull failure or runner timeout so the sole surviving trace is never blindly deleted. Timeout kills local runner process tree (`taskkill /PID /T /F` + `OpenProcess` liveness verification support).
- Status labels: `36/36` offline tests pass (`Test-ReGuestTtdBridge.py`, including a real subprocess fake transport server emitting pretty multi-line JSON and process-tree timeout kill tests). Live recording on a guest is **`untested`** until run on a leased guest with a saved verified receipt. Requires `Invoke-ReGuest.py` guest transport healthy and a portable TTD runtime directory (see `ReTtdTrace.py` / donor WinDbg runtime notes above). `discover_portable_ttd_runtime` pushes all `TTD*` `.exe`/`.dll` files plus optional local `dbghelp.dll`, `dbgeng.dll`, `dbgmodel.dll` when present in the runtime folder (each hash-verified inside the guest before recording).
- For guests whose credentials are NOT the MCP wrapper's saved credential (for example disposable `MredDisp-*` guests from a fresh offline base VHDX), pass `--invoke-script tools/RePsDirectGuestRunner.py` and provide the guest's DPAPI `.clixml` credential via `MRED_PSDIRECT_CRED_CLIXML` env var or `MRED_PSDIRECT_CRED_MAP` JSON map (never put passwords on argv). If an outer lifecycle already holds `vm:<vm>` (such as `ReDisposableLiveLab.run_lifecycle` `external_guest_workload`), call Python `run_guest_ttd(..., lease_mgr=None)` so the inner bridge reuses the outer lease instead of colliding with it.

### 8.5 Cross-session host Hyper-V serialization and post-OOBE base promotion

**Cross-session Hyper-V gate (`tools/ReHostHypervGate.py`)** — required whenever two sessions share one Windows host's `vmms` and VM VHD disk drive (concurrent `Restore-VMSnapshot` / `New-VM` / `Convert-VHD` cause VMMS `20790` `0x80070005` security-descriptor failures and 120s restore timeouts):
- Defaults: byte-0 lock `<tempdir>/.mred_host_hyperv_serialize.lock` (`msvcrt.locking` `LK_NBLCK`, non-inheritable fd) and atomic status JSON `<tempdir>/.mred_host_hyperv_holder.json` (`{active, owner, vm_name, pid, token, updated_epoch}`); override with `MRED_HOST_GATE_LOCK` / `MRED_HOST_GATE_HOLDER`.
- `wrap` acquires the lock **in the wrapper process itself** before spawning child, holds it across the entire child lifetime (lock released automatically by Windows even on hard kill/crash), forwards child stdout/stderr transparently (gate events go to stderr only) and exits with the child's exact exit code (`124` on lock timeout).
- Both sides MUST wrap their full live lifecycle (`Restore-VMSnapshot` through final rollback for target runs; VM create through VM removal for disposable runs) — not just guest exec.
- Wrappers defer (sleeping WITHOUT holding OS lock, so zero deadlock) on: OS lock held, live-PID `holder.json` active, a configured read-only case-memory lease (set `MRED_HOST_GATE_LEASE_CASE` / `MRED_HOST_GATE_LEASE_ROOT`; fail-closed on query error), and configured target-VM transient states (`MRED_HOST_GATE_VM_NAME`) `Restoring`/`Saving`/`Paused`/`In Service`/`Starting`/`Stopping`. **Never blocks on idle `State == Running`** (baseline running-state checkpoints leave a VM Running when idle).
```bash
# Status (read-only):
python -B tools/ReHostHypervGate.py status
# Wrap any full live VM run (holds lock in wrapper process until child exits):
python -B tools/ReHostHypervGate.py wrap --owner mini-red-fork -- python -B tools/ReDisposableLiveLab.py run ...
# Offline tests:
python -B tools/Test-ReHostHypervGate.py
```

**Post-OOBE standalone base VHDX promotion (`tools/RePromotePostOobeVhdx.py`)** — boot a fresh offline base VHDX through `specialize`/`OOBE` ONCE on a quiet host, then reuse the flattened post-OOBE `.vhdx` for fast (~1–3 min) disposable runs:
```bash
python -B tools/ReHostHypervGate.py wrap --owner mini-red-fork -- python -B tools/RePromotePostOobeVhdx.py run \
  --execute-live --allow-create-and-delete-disposable-vm --vm-name MredPromote-Base01 --confirm-vm-name MredPromote-Base01 \
  --parent-vhdx F:/scratch/mred_win11_base_01/mred_base.vhdx \
  --out-vhdx F:/scratch/postoobe_base/mred_postoobe.vhdx \
  --work-root F:/scratch/postoobe_work --credential-clixml F:/scratch/mred_win11_base_01/credential.clixml \
  --boot-wait-s 900 --receipt-out F:/scratch/promote_receipt.json
```
Safety invariants: `parent_vhdx` is copied privately (SHA-256 before == after proven), `out_vhdx` must be new and outside `--work-root`, owned VM name must match `^MredPromote-[A-Za-z0-9]{6,16}$`, VM gets no NIC and Secure Boot off, boots directly on `child.vhdx` (no `Checkpoint-VM` overlay `.avhdx`), verifies authenticated PS Direct plus live `SystemRoot=C:\Windows` / `InstallDate != 0` / `PendingInstall == 0` / local user exists, graceful guest shutdown, `Convert-VHD -VHDType Dynamic` (no `DeleteSource`, `ParentPath` verified empty), offline read-only `Mount-VHD` + SOFTWARE hive check (`reg unload` retry loop, `Dismount-VHD` verified), and only removes owned VM before deleting private VHDs. Acquires `vm:<vm>` lease in `mini-red-coordination` and releases after VM removal. Offline tests: `Test-RePromotePostOobeVhdx.py` (`15/15`).

**Fast disposable runs on an immutable shared post-OOBE parent (`ReDisposableLiveLab.py --vhd-mode differencing_child`)** — preferred over `parent_vhdx_copy` (which copies the 11.4 GB parent VHDX into `private_dir` on every run):
```bash
python -B tools/ReHostHypervGate.py wrap --owner mini-red-fork --timeout-s 1800 -- python -B tools/ReDisposableLiveLab.py run \
  --execute-live --allow-create-and-delete-disposable-vm --vm-name MredDisp-ExampleA \
  --vhd-mode differencing_child \
  --parent-vhdx F:/scratch/postoobe_base/mred_postoobe.vhdx \
  --parent-vhdx-sha256 <64-hex-pinned-sha256> ...
```
Invariants: `--parent-vhdx` is NEVER copied into `private_dir` and NEVER attached directly to a VM (`New-VHD -Path <child_in_private_dir> -ParentPath <parent> -Differencing`; `Get-VHD` verifies child `ParentPath` equals the parent, refuses if child path == parent path or parent `.Attached` is true). Full streaming SHA-256 of the parent is computed before lease/VM creation (mandatory for `differencing_child`; when `--parent-vhdx-sha256` is pinned a mismatch raises `ToolInputError` before any action or lease) and recomputed after cleanup (`facts.parent_vhdx_sha256_before/after/unchanged`, `parent_vhdx_sha256_verify_s`). Private cleanup explicitly excludes the parent path from every unlink. `LocalAccountTokenFilterPolicy=1` is written offline into the child VHD `SOFTWARE` hive (mounted/dismounted before `New-VM`; writes land in the child differencing disk only). Controller records `facts.action_elapsed_s` per action (e.g. `create_vm`, `start_vm`, `guest_ps_direct_ready_probe`, `cleanup_stop_snapshots_and_remove_vm`); offline simulation never copies the parent and never labels live `proven`. Regression tests `test_52`–`test_54` in `Test-ReDisposableLiveLab.py` (`54/54`).

**Never `os.execv` inside a lock-holding or supervising Python wrapper on Windows:** Windows `_execv` runs in `_P_NOWAIT` mode — it spawns the child and the parent immediately exits returning `0`, closing pipes and releasing `msvcrt` locks while the child is still running. Always hold the lock in a parent that blocks via `subprocess.Popen(...).wait()` or `subprocess.run(...)` (as `ReHostHypervGate.py wrap` does). Also note Hyper-V teardown overlaps are what break snapshot restores: concurrent VM `Destroying` jobs in `Msvm_ConcreteJob` and background `.avhdx` merges cause `vmms` `20790` (`0x80070005`) and restore timeouts even with zero ACL edits — single owner via `wrap` plus avoiding `Checkpoint-VM` overlays on promotion VMs prevents them.

**`logman` ETW capture lessons (`ReSyscallTrace.py` `etw-logman`):** `logman create trace ... -ets` creates AND starts the in-memory session (do not run `logman start` afterwards — it returns `0x800700B7` already exists). `logman stop <s> -ets` flushes `.etl` and removes session from kernel (calling `logman delete` afterwards returns `0x80070002`). `ReSyscallTrace.py` uses `-ets` end-to-end, writes `manifest_sha256.json` and exits `3` if ETL missing/empty, `tracerpt` failed/export empty, or session still present. Note PS 5.1 `Set-Content -Encoding UTF8` writes UTF-8 BOM (`EF BB BF`) — host parsers reading guest manifests must decode with `utf-8-sig`.

## 9. Capability CLI toolchains and PS Direct guest runner

All tools below are Python stdlib controllers (external runtimes installed or referenced explicitly), use `subprocess.Popen` with list `argv` and `shell=False`, bounded timeouts, exact spawned PID-tree termination (`taskkill /PID /T /F`), streaming SHA-256 pre/post input checks, binary log files and self-hashed `run_receipt.json` (`verify` subcommands re-check hashes, relative path containment and self-hash). Default heavy-tool locks resolve to `%TEMP%\mred_heavy_tool_step.lock` overridable via `MRED_HEAVY_LOCK_DIR` (override with portable temp paths on non-fork machines — never hardcode machine-specific drive paths). Heavy native spawns defer with `host_commit_pressure_deferred_run` when host `AvailPageFile < 2.2 GB` or `AvailPhys < 1.5 GB`.

### 9.1 `ReFridaRun.py` — headless Frida script / RPC runner
- Subcommands: `status` (alias `runtime-status`), `install-runtime`, `plan` (pure offline, zero subprocess or file writes), `run`, `verify`, `--self-test`.
- Controller never imports `frida` itself: spawns a child bridge under a selected Python with Frida (`--runtime-python` or `MRED_FRIDA_PYTHON`; `install-runtime` creates an isolated venv under `--cache-root`).
- Common run contract: explicit `--run` target attach/spawn mode, JS script path or RPC exports, `--duration-s` bound, owned-PID cleanup, `run_receipt.json` + `events.jsonl`. Run `python -B tools/ReFridaRun.py run --help` and `plan --help` for exact flags before invoking.
- **Live validation status**: `proven` on a self-compiled benign MSVC x64 fixture (`benign_loop.exe`, SHA-256 `b978ca7b...2d439`) with Frida `17.32.3` / frida-tools `14.13.2`: `NtDelayExecution` `Interceptor` attach produced RPC `gethits` integer `14` (`>0`), clean script unload and session detach, owned target and bridge PIDs dead afterwards, target SHA unchanged, `verify` pass; deliberately broken JS produced clean `status='fail'`, `load_ok=False`, clean detach with zero Python tracebacks. Protected-target/cross-arch/remote-device behavior remains `untested`. Frida 17 note: `Device.spawn` requires `program` positional even when an `argv` parameter also exists — wrapper introspects `program` parameter name before calling `spawn(program=..., argv=...)`.
- Tests: `Test-ReFridaRun.py` (33/33 pass), `--self-test` (35 checks).

### 9.2 `RePatchBin.py` — verified binary patch writer
- Subcommands: `plan` (offline read-only dry run: base SHA-256, spans, overlap and `expect_hex` checks), `apply` (atomic patch application gated on `--expect-sha256` and `--expect-after-sha256`, immutable preimage backup, automatic rollback on verify failure), `verify` (read-only self-hash, target SHA and backup integrity), `rollback` (atomic restore from verified backup, refuses concurrent/stale target edits without explicit override), `--self-test`.
- Typical flow: `python -B tools/RePatchBin.py plan ...` -> inspect `base_sha256` and `expected_after_sha256` -> `python -B tools/RePatchBin.py apply ... --expect-sha256 <base> --expect-after-sha256 <after>` -> `python -B tools/RePatchBin.py verify ...`. Run `plan --help` for exact patch-spec JSON shape.
- **Live/scale validation**: fixed 64 MiB multi-slot patches at start, irregular mid and last-11-through-EOF offsets (unsorted input indices, unsorted overlapping refusal, fixed-span by default; variable length only with explicit `--allow-length-change`), streaming hash and preimage equality verified, `PeakWorkingSet` observed `~25.6 MiB` (`<32 MiB` budget). Tests: `Test-RePatchBin.py` (32/32 pass), `--self-test` (24 checks).

### 9.3 `ReDotNetPipeline.py` — headless .NET decompile / metadata / deobfuscate wrapper
- Subcommands: `status`, `plan`, `install-ilspycmd`, `inspect` (dnlib metadata helper), `decompile` (ILSpy `-p -o` project or single-type `-t` stdout), `install-de4dot`, `deobfuscate`, `verify`.
- **Live validation**:
  - `ilspycmd` installed via `install-ilspycmd`: `ilspycmd 9.1.0.7988` validated on host .NET SDK `9.0.308` (`label=live_host_toolchain_validated`). SDK 9.0.308 rejects default unpinned latest `ilspycmd` with settings-format error — pass `--version 9.1.0.7988` (or another compatible pin) when host SDK rejects latest settings format.
  - dnlib `4.5.0` metadata-only inspection on a self-compiled `net9.0` sample DLL: exact MVID and type/method counts verified, helper DLL cache reused on verified hash (`inspect` never executes target CIL).
  - `ilspycmd` whole-project decompile and single-type `-t` stdout decompile verified on self-compiled sample (`SampleCalc`, `Square` present); binary stdout captured then BOM/encoding-decoded and written UTF-8 without `read_text` universal-newline corruption.
  - `de4dot` official GitHub releases API returned `200` with `[]` (0 non-draft releases, `/releases/latest` `404`): `de4dot_live_state='untested_official_release_absent'`. Real `install-de4dot` exits `2` with `error_code='de4dot_official_release_zip_absent'` (never fabricates a binary). Custom `--de4dot-exe` wrapper paths validated on self-built CLR fixtures only.
- Tests: `Test-ReDotNetPipeline.py` (38/38 pass), `--self-test` (15 checks).

### 9.4 `ReEngineHeadless.py` — IL2CPP adapter, ReClass layouts and MCP bridge
- Subcommands: `status`, `inspect-il2cpp-inputs`, `analyze-il2cpp`, `validate-layout`, `export-cpp` (strict `#pragma pack(push, 1)` header), `export-xml` (lossless `<mred_layout>` XML with pre-parser XXE `DOCTYPE`/`ENTITY` refusal), `compile-cpp-verify` (MSVC `cl.exe` via CRLF `.bat` under `vcvars64.bat` producing `.exe` ABI check), `read-xml` / `read-reclass-xml` (heuristic `.reclass` reader labelled `heuristic_derived_not_rtl_verified`), `mcp-call` (requires exact `--allow-tool <name>` allowlist gate before spawning server/bridge), `verify`.
- **Live validation**:
  - MSVC layout ABI proof: 4/4 layout models compiled and linked with MSVC 14.44 `cl.exe`, produced executables ran `abi_check` and matched exact `offsetof`/`sizeof` pairs; overlap model refused before `cl` (`FIELD_OVERLAP_UNSUPPORTED`) and `&` in `.bat` path refused (`label=live_host_msvc_cl_compile_verified`).
  - Il2CppDumper official `v6.7.46` zip downloaded and publisher digest verified: binary launch proven (`--help` and synthetic invalid metadata run execute real `Il2CppDumper.exe`, returning wrapper `status='fail'` and exit `1` with `System.NotSupportedException` on synthetic metadata, input SHA unchanged). Real game metadata offsets/types remain **`untested`** (`confidence_label_for_real_metadata_offsets='untested'` — never claim synthetic metadata proves real IL2CPP recovery).
- Tests: `Test-ReEngineHeadless.py` (36/36 pass), `--self-test` (14 checks).

### 9.5 `ReDumpRebuild.py` — pe-sieve / Scylla dump and intake verification
- Subcommands: `install` (verified official pe-sieve or Scylla archives), `sieve-plan` (help-text argument plan without spawning), `sieve-run` (process identity check, tree snapshots, timeouts and receipts), `sieve-check` / `verify-dumps` (verify pre-existing dump paths without launching), `scylla-plan` (explicit non-capture provenance plan), `scylla-intake` (audit untrusted external Scylla-produced dump files/folders), `verify`, `--self-test`.
- **Live validation**:
  - pe-sieve `v0.4.1.1` official `pe-sieve64.exe` SHA-256 verified (`9f3ff288...c503a3b`). Real scan of self-compiled benign process scanned 5 modules (`Total suspicious: 0`, zero implants/hooks), returned integer exit `1` (upstream help has no exit-code table — `observed_integer=1` recorded). Clean process emitted **zero new dump files**, so wrapper honestly returned `status='fail'` / `no_new_non_empty_pe_or_bin_dumps_created` and `real_IAT_rebuild_fidelity='observed_output_files_not_rebuilt_iat'` (`unproven_partial`, never claims IAT rebuild succeeded when no dump was produced). Owned child cleaned (`leftover=false`), target image SHA unchanged, receipt `verify` pass.
  - Scylla official `v0.9.8` RAR: `System32\tar.exe` extraction verified (21 files, path-safe members, `proven` for extraction), **GUI never launched**: bundled docs contain zero headless CLI switch tokens (`headless_flags_documented_in_docs=false`), so automated headless capture stays `unproven_partial`/GUI-manual origin. `scylla-intake` labels external files `provenance="untrusted_external_dump_files"` and `capture_initiated_by_this_wrapper=false`.
- Tests: `Test-ReDumpRebuild.py` (44/44 pass, includes `tracemalloc` streaming checks), `--self-test` (24 checks).

### 9.6 `ReMemoryForensics.py` — Volatility 3 streaming adapter
- Subcommands: `status`, `install` (alias `install-vol`: official Volatility 3 source zip + isolated site packages into cache), `run` (allowlisted `windows.*` plugin with `-f <input> -r json` and fixed plugin flags allowlist), `verify`, `--self-test`.
- **Live validation**: Volatility 3 `v2.28.2` installed and `vol.py -h` readiness verified (`windows.pslist` token present, `pefile`/`capstone` present). Real plugin runs against 16 KiB random non-memory bytes for `windows.pslist` and `windows.info` both exited rc `1` (`Unable to validate the plugin requirements`), `json_render_valid=false`, wrapper exit `1` with `.partial` scratch (never promoted to `render.json`), input SHA unchanged, receipt `verify` pass. **Positive real-memory-image forensic analysis is `untested`**, and zero rows are never treated as proof of absence (`forensic_interpretation_label='unproven_for_absence_of_evidence'`).
- Tests: `Test-ReMemoryForensics.py` (44/44 pass), `--self-test` (26 checks).

### 9.7 `ReTsharkExtract.py` — offline `tshark` pcap field extraction
- Subcommands: `extract`, `plan`, `verify`, `status`, `--self-test`. Always runs `tshark -n -r <pcap> -T fields ...` (never `-i` live capture) with exact field abbreviations as CSV header and display filters passed as single `argv` elements (shell metacharacters/spaces never evaluated by shell).
- **Live validation**: Wireshark `4.4.7` `tshark.exe` (`C:\Program Files\Wireshark\tshark.exe`) on a synthetic 4-packet IPv4 pcap (HTTP GET, DNS A query/response, TCP SYN/ACK, ICMP): unfiltered 10-field extract returned exact header and 4 rows (`method='GET'`, `dns.qry.name='alpha-mred.invalid'`, `udp.srcport='53001'`); display filters returned exact filtered row counts; Wireshark 4.4.7 returns `http.request.uri = '/mred-check?q=1'` (path+query combined — record query field `http.request.query` separately if needed). Unknown fields exit `2` (`unknown_fields`), invalid filter `'ip.src =='` exits `1` `error_kind='display_filter_invalid'`, corrupt/missing pcaps clean exit `1`/`2` without tracebacks. Streaming CSV->JSONL stress on 25,000 rows peaked at `~2.0 MiB` (`tracemalloc`).
- Tests: `Test-ReTsharkExtract.py` (32/32 pass).

### 9.8 `ReTtdTrace.py` — non-VMware standalone TTD record and `windbg-tool` replay / MCP
- Subcommands: `status`, `find-ttd`, `install-ttd`, `plan-launch`, `record-launch`, `record-attach`, `install-windbg-tool`, `open-trace`, `replay-command`, `mcp-probe`, `verify`, `--self-test`.
- Works with Windows TTD on Hyper-V guests or local user-mode targets (unlike `windbg-vmware` TTD transport which is VMware-only). Locates Store WinDbg TTD by streaming flat `.exe`/`.dll` files into a writable cache dir (bypassing WindowsApps ACL) and verifies `-acceptEula -help` support flags (`-launch`, `-attach`, `-out`, `-maxFile`, `-ring`, `-noUI`). Refuses `TRACE_PATH_COLLISION` on pre-existing `.run` paths and refuses `-stop all` patterns (targets only its spawned PID).
- **Live validation**: `windbg-tool` `v0.4.0` official zip downloaded with publisher digest verified (`14,711,160` bytes); `mcp-probe` (`WINDBG_TOOL_MCP_IN_PROCESS=1`) completed JSON-RPC handshake with **119 tools** (`ttd_open`, `ttd_load_trace`, `ttd_cursor_create`, `debug_snapshot`, `ttd_registers`, `session_list`, `discover`, `daemon_health` present), child reaped (`windbg-tool.exe` process count 0 after close), receipt `verify` pass. Real `record-launch` on `C:\Windows\System32\hostname.exe` (`-maxFile 64`) produced `HOSTNAME01.run` (`29,360,128` bytes, `TTDLog` magic verified, SHA-256 recorded, `verify` pass). Heavy spawns enforce host memory guard (`AvailPageFile >= 2.2 GB`, `AvailPhys >= 1.5 GB`) and shared cross-tool heavy lock (`DEFAULT_HEAVY_LOCK_DIR` from `MRED_HEAVY_LOCK_DIR` env or `%TEMP%\mred_heavy_tool_step.lock`).
- Tests: `Test-ReTtdTrace.py` (40/40 pass).

### 9.9 `RePsDirectGuestRunner.py` — drop-in `Invoke-ReGuest.py` runner over native PS Direct
Use when a Hyper-V guest's credential differs from the MCP wrapper's saved credential (for example a freshly provisioned disposable `MredDisp-*` base VHDX guest). Implements the runner CLI consumed by `ReGuestTtdBridge.py` (`--vm`, `--exec` / `--exec-file` / `--put LOCAL GUEST` / `--get GUEST LOCAL`, `--timeout`) and prints one pretty JSON object on stdout (`status`, `exitCode`, `hadErrors`, `output`).

```bash
# Direct guest exec (credential from DPAPI Export-Clixml .clixml — password only read by PowerShell Import-Clixml):
python -B tools/RePsDirectGuestRunner.py --vm MredDisp-Abcd1234 --credential-clixml F:/scratch/cred.clixml --exec "hostname" --timeout 60

# Use as ReGuestTtdBridge runner for guests outside MCP saved credentials (env supplies credential to child runner calls):
set MRED_PSDIRECT_CRED_CLIXML=F:/scratch/mred_win11_base/credential.clixml
python -B tools/ReGuestTtdBridge.py run-guest --vm MredDisp-Abcd1234 --experiment-id ttdexp01 \
  --ttd-runtime-dir F:/scratch/ttd_runtime_12 --target-executable C:\Windows\System32\hostname.exe \
  --duration-s 25 --max-file-mb 64 --out F:/scratch/ttd_out --execute-guest --lease-case-dir F:/path/to/cases/mini-red-coordination \
  --invoke-script tools/RePsDirectGuestRunner.py
```
Safety contract:
- `--no-lock` is rejected with exit `2` `no_lock_forbidden`; cross-process local per-VM lock directory in temp uses `WaitForSingleObject` on `SYNCHRONIZE` handle for live-PID ownership (stale dead-PID locks safely reclaimed) and token-checked non-recursive release.
- Allowed VMs must match `MredDisp-*` / `ReMredDisp-*` or exact `--allowed-vm-exact` / `MRED_PSDIRECT_ALLOWED_VM_EXACT`; `RE-Win11-Lab` is always refused in both Python and PowerShell before `Get-VM`.
- `--exec-file` and `--exec` run inside guest as child `powershell.exe -File` via `ProcessStartInfo` with `ReadToEndAsync` stdout/stderr, so exact guest `exit N` codes are preserved (`exitCode` in JSON even on `91` hash-mismatch refusal).
- `--put` uses `Copy-VMFile -FileSource Host -CreateFullPath` then compares guest `Get-FileHash` to host SHA-256. `--get` transfers guest file bytes via base64 over PS Direct, writes `.part_<guid>` atomically on host and verifies host SHA-256 equals guest SHA-256 before moving into place (512 MiB per-file cap).
- Offline tests: `Test-RePsDirectGuestRunner.py` (27/27 pass, including PowerShell UTF-8 BOM `--exec-file` tolerance and metadata-verified `Invoke-Command` `VMName` `-SessionOption` absence guard), `--self-test` (7 checks). `--exec-file` strips UTF-8 BOM via `read_exec_script_text` (`utf-8-sig`) and outer host controller subprocesses are bounded by Python `host_timeout = timeout_s + 40` with `taskkill /PID /T /F` on timeout plus inner guest child `WaitForExit(ms)` so hangs stay bounded while preserving exact guest `exit N` codes. (`Invoke-Command -VMName` parameter set does NOT support `-SessionOption` — never pass it; probe loops abort immediately on `ParameterBindingException` instead of retrying until deadline.)
