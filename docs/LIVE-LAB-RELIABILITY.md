# Live-lab reliability: observed failures and verified rules

These rules come from running live Hyper-V guest experiments against protected Windows executables on this project. They exist to prevent concurrent-VM corruption, credential popups, token waste, and lost evidence.

## 1. One live operator per VM (enforced)

**Observed:** When an experiment script hung and a second script started on the same VM, both scripts launched targets, added exclusions, and restored checkpoints over each other. Each script then observed the other script's state (`labExists: true`, `exclusion: C:\lab` immediately after a successful restore).

**Rules:**
- Use `tools/re_vm_lock.py` (`ReVmLock(vm, owner)`) around any multi-step VM mutation or experiment. `tools/Invoke-ReGuest.py` acquires it by default.
- Never start a second operator after a job timeout without verifying the **OS process** is gone. Killing a shell wrapper or letting a job deadline pass does not guarantee child `python.exe` / `powershell.exe` processes stopped.
- Check `Get-CimInstance Win32_Process` for the script path before starting a replacement operator.

## 2. Process-tree cleanup and bounded deadlines

**Observed:**
- `Client.close()` terminating only `powershell.exe` could leave a child MCP server (`hyperv-console-mcp.exe`) running. `Client.close()` now uses `taskkill /PID <pid> /T /F` on Windows (tested by `tools/Test-ReVmLock.py`).
- `Client.request()` defaulted to 180 seconds. A retry loop with `retry_seconds=45` could block 180s on its *first* attempt. `Client.request(..., timeout=budget)` now overrides per attempt; pass `min(remaining, 20–30)` inside retry loops (tested by `tools/Test-ReMcpTimeout.py`).

## 2b. Stdio pipe deadlock and wedged-server recovery (`Invoke-ReMcp.py`)

**Observed:** `hyperv-console-mcp` handles tool calls synchronously. When a server-side `guest_exec` blocks inside PowerShell Direct during a guest setup reboot, the MCP server stops reading stdin. A client calling `stdin.write()`/`stdin.flush()` directly then fills the 4 KB OS pipe and **blocks forever before its response timeout even starts** (observed as monitors stopping all progress output and writing no new screenshots).

**Fixed guarantees in `tools/Invoke-ReMcp.py` (`Client` + `call_tool_retry`):**
- All stdin writes and flushes run on a **background writer thread** fed by a queue; `request()` only enqueues and waits on its response queue, so a full pipe can never block the caller.
- `client.close()` tree-kills the entire process tree (`taskkill /PID ... /T /F`) and signals the writer thread to exit.
- `client.restart()` tree-kills and spawns a fresh MCP server process and re-initializes it.
- Always use **`call_tool_retry(client, tool, args, timeout=..., bridge_retry_seconds=...)`** for live Hyper-V guest calls instead of hand-written retry loops:
  - Non-bridge `isError` (`not_authorized`, `invalid_argument`, etc.) raises `McpToolError` immediately — never retried.
  - Timeouts and bridge markers retry within `bridge_retry_seconds`, even when error strings are byte-for-byte identical.
  - After **2 consecutive timeouts**, `call_tool_retry` calls `client.restart()` (up to `max_restarts` per call, only when budget allows) to break out of a wedged server-side PowerShell Direct call.

## 3. Guest credentials and PowerShell Direct bridge states

| Observation | Real meaning | Correct action |
|---|---|---|
| GUI `Windows PowerShell credential request` popup | `Invoke-Command` ran without `-Credential` (or null `-Credential`) | Cancel; use `tools/Invoke-ReGuest.py` which loads credentials via `Start-ReHyperVMcp.ps1` non-interactively |
| `bridge_error: The credential is invalid.` right after VM boot | Guest LSASS/SAM still starting; screen often shows "Please wait" spinner | Do not assume wrong password; retry `bridge_error` for up to 120–150s with ≤15s attempts; check console screenshot |
| `The Hyper-V socket target process has ended` immediately after `checkpoint create` | PowerShell Direct socket channel resets during snapshot operations | Expected transient; retry `guest_exec` for 45–60s with ≤20s attempts |
| `A remote session might have ended` after many aborted `Invoke-Command` calls | Broken/wedged PSDirect session or guest service state | Stop launching concurrent calls; power off (`vm_power action=turn_off`) → verify Off via `vm_get` → start (`vm_power action=start`) → wait ~40s |
| `vm_power` returns `accepted: false` with `state: "completed"` | Synchronous action executed and completed | Check `isError` and verify state with `vm_get`, not `accepted` |
| `vm_power` `reset`/`shutdown` returns `32768` or `accepted: false` with state unchanged | Lab backend/provider refuses graceful/reset action | Use `turn_off` (with `confirm_vm`) then `start`; verify state |

## 3a. Hyper-V UEFI `Press any key to boot from CD or DVD` automation

**Observed:** Sending `{"type": "keys", "keys": ["space"]}` or `"enter"` via `console_input` during UEFI boot did **not** dismiss the ISO prompt — UEFI fell through to PXE and `Virtual Machine Boot Summary` ("The boot loader failed"). Sending **`{"type": "text", "text": "a"}`** (TextAction character input) in a rapid loop from the moment of `vm_power start` reliably entered Windows Setup.

**UEFI boot-key race:** If `New-ReHyperVLab.ps1` starts the VM *before* your MCP client connects, UEFI's 5-second `Press any key` window expires while you are still launching MCP—leaving the VM at PXE / `Virtual Machine Boot Summary`. Use `New-ReHyperVLab.ps1 -NoStart`, initialize the MCP client **before** `vm_power start`, and send `TextAction` keys immediately on the same connection.

## 3c. Unattended install failing with `"Windows could not complete the installation"` (verified root cause)

**Observed and proven from `Windows\Panther\UnattendGC\setuperr.log` (read offline via `Mount-VHD -ReadOnly` after `Stop-VM`):**
- Error: `SMI data results dump: Source = ... FirstLogonCommands/SynchronousCommand/[Order="3"]/CommandLine`, `Description = Value is invalid`, `oobeldr.exe ... failed with exit code [0x80220005]`, `Failed to complete RunSMIPass for oobeSystem [0x8030000C]`.
- Cause: a 2,782-character `powershell.exe -EncodedCommand ...` Base64 `CommandLine` placed in `FirstLogonCommands` (schema `CommandLine` length limit exceeded). `oobeldr.exe` rejects the unattend XML at the `oobeSystem` pass (~42% progress on black `Installing xx%` screen) before running any FirstLogonCommands; showing the modal error and auto-restarting every ~7 minutes looks like boot crashes (`18514` guest reset events) and hypervisor fatal notifications on TPM/VBS VMs.
- **Rules:**
  - Keep every `FirstLogonCommands` `<CommandLine>` short (<900 chars; `New-ReHyperVLab.ps1` now enforces this with an `[xml]` check). Use quote-free `reg.exe add ...` or run longer post-install PowerShell via `guest_exec` after login.
  - **Do not guess VBS/TPM/memory settings when setup loops**—read `setuperr.log` in `Windows\Panther\UnattendGC\` and `Windows\Panther\` offline first. Default VM settings (VBS on, dynamic 4GB memory, 2 vCPU, Standard checkpoints) installed cleanly once the over-length `CommandLine` was removed.
  - Do not hard power-off, change DVD/boot devices, or send keyboard input during specialize/OOBE—interruptions corrupt `C:\$WINDOWS.~BT` setup state and cause subsequent real setup failures.

## 3d. Checkpoint timeouts and orphan snapshots (verified 2026-12-31)

`hyperv-console-mcp` 0.3.0 routes checkpoint create/restore/delete through its `hostwmi` COM `WmiBackend`. Three defects caused an observed gate failure on `RE-Win11-Lab` (4 GB guest):

- `WmiBackend.invoke` ignored its `timeout` argument, so `checkpoint_create` always used `hostwmi/jobs.py`'s hard-coded `JOB_TIMEOUT_SECONDS = 60.0`. One real checkpoint created on host at `15:04:08` committed at `15:05:08.888` (~60.9s — 0.9s over budget), raising `timeout: The operation did not finish in time` after the snapshot existed.
- On `await_job` timeout, `checkpoint_create` raised before `_rename` ran, leaving the snapshot under its auto-generated name (`<VM> - (<date> - <time>)`) and returning no `snapshot_id` — so callers that only clean up a known `snapshot_id` leaked orphan AVHDX chains.
- `WmiBackend` called handlers from `anyio` worker threads with per-thread COM connections and **no operation lock**, allowing concurrent `checkpoint` calls to break `_wait_for_new`'s `len(fresh) == 1` assumption.

Fix (applied in `third_party/hyperv-console-mcp` and shipped as reversible patch `patches/hyperv-console-mcp-checkpoint-timeouts.patch` with manifest; idempotent installer `tools/Install-RePythonDeps.ps1` / `tools/Apply-ReHypervPatch.py`, tested by `tools/Test-ReHypervPatch.py` and 288 unit tests):
- Forward `timeout` to checkpoint `await_job` calls with a >=180s floor (default 240s; `Start-ReHyperVMcp.ps1` sets `HYPERV_MCP_TIMEOUT_SECONDS=240` and test client cap is 340s, exceeding 240s job + 60s recovery).
- Serialize `WmiBackend.invoke` calls under `threading.Lock` while keeping `ComConnection` thread-local (COM apartment safety).
- On `await_job` `code="timeout"`, `_recover_created` locates, renames, and re-reads the new snapshot rather than abandoning it.
- `Test-ReHyperVGuest.py` strictly validates the initial `checkpoint_list` payload (raises on empty/malformed `body()` before creating any checkpoint). Order is strictly **restore → verify guest cleanup → delete own `snapshot_id`**. Guest cleanup verification requires non-empty `execution.output` parsing to a JSON object with **exactly** `fixture`, `cdb`, `notepad` all strictly boolean `false` (rejects `{}`, missing `output`, missing keys, or truthy values). It deletes only its own positively identified non-initial `snapshot_id` after **both** restore and guest verification succeed. On failed restore, unverified/malformed guest cleanup, unknown `snapshot_id`, or `--no-restore` (which never restores and never deletes), checkpoints are **retained** (reported with exact IDs/names); without `--no-restore`, retained test checkpoints cause `status="fail"`. Any inventory/verification exception sets `status="fail"`. Policy is unit-tested offline by `tools/Test-ReGuestCleanupPolicy.py` (run inside `vm_lock_and_timeouts` gate).
- `Test-ReMcp.py` default timeout raised 45s → 90s (gate passes 120s, outer process budget 180s) and uses `taskkill /T /F` on Windows so failed smoke tests never leave orphan server trees competing with the next test.

## 3b. Windows Update servicing reboots and clock jumps in lab guests

**Observed (guest System event logs):** Restoring an older checkpoint in a networked Windows 11 guest reset Windows Update servicing state, triggering `TrustedInstaller` servicing, `WindowsUpdateClient` driver/security-update downloads and installs (Event IDs 19, 20, 44), and **guest-initiated restarts (`User32` Event ID 1074 `TrustedInstaller.exe ... initiated the restart`) in the middle of experiments**. PowerShell Direct then fails with `A failure occurred while attempting to connect to the target virtual machine` and `remote session might have ended`. Restoring hours-old checkpoints also rolls the guest clock backward before Hyper-V time sync steps it forward, breaking NTLM/TLS session timestamps.

**Baseline hardening for a dedicated disposable lab VM (real-time Defender stays ON):**
1. Set Windows Update policy keys under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`:
   - `AU\NoAutoUpdate = 1`, `AU\AUOptions = 1`, `AU\NoAutoRebootWithLoggedOnUsers = 1`
   - `DeferQualityUpdates = 1`
2. Disable automatic maintenance: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance` → `MaintenanceDisabled = 1` (DWORD).
3. Disable *scheduled* Defender scans only: `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan` → `ScheduleDay = 0` (DWORD) — real-time protection remains enabled and `C:\lab` exclusions are still rolled back per experiment.
4. Run `w32tm /resync /force` after restoring any snapshot taken hours earlier.
5. Save a **fresh, time-current powered-off (cold) baseline checkpoint** after hardening and delete stale hours-old checkpoints; use `ReVmLock` for every operator. Also note Hyper-V host RAM pressure: keep guest static memory within available host free RAM (4 GB static worked reliably; `Set-VM -DynamicMemory:$false` if ballooning causes stalls).

## 4. Guest Windows Defender blocking sample staging

**Observed:** Transferring packed executors into the guest failed with `"file contains a virus or potentially unwanted software"` and exit code `0xC0000409` on some non-elevated wrappers.

**Fix inside the disposable guest ONLY (never on host):**
1. Record baseline `Get-MpComputerStatus` (`RealTimeProtectionEnabled`, `IsTamperProtected` — note: `TamperProtectionEnabled` is not the property name on `Get-MpComputerStatus`) and `Get-MpPreference` exclusions.
2. Create a checkpoint **before** changing Defender settings.
3. Add a narrow folder exclusion `Add-MpPreference -ExclusionPath 'C:\lab'` (works even with Tamper Protection enabled on default local-admin setups). Stage all files into `C:\lab`.
4. Verify SHA-256 of every staged file in the guest against host source hashes **before** launching.
5. Roll back via checkpoint restore (`turn_off` → `restore` → `start`) and verify `C:\lab` is absent, exclusion removed, and real-time protection enabled. Do not rely on manual un-excluding after a potentially unstable run.

## 5. Evidence collection resilience

- **Stage via one ZIP** (`ZIP_STORED` for already-packed binaries) and expand in guest: 1 transfer instead of N round trips over PSDirect.
- **Journal incrementally:** write `experiment-result.json` atomically (`.tmp` + `replace`) after *every* phase. Never write the result file only at the end.
- **Separate probes and keep them short:** run each observation as its own `guest_exec` with a ≤15–20s host timeout. Never combine process, network, file, and Defender queries into one giant script whose partial hang hides all results.
- **Dump memory before optional GUI screenshots:** `console_screenshot` can hang when a target changes display/window state. Dump memory (`rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <pid> <dumpfile> full` — built into Windows, no ProcDump needed) and retrieve `.dmp` files to the host **before** attempting screenshots or restoring snapshots.
- **Non-fatal optional probes:** wrap screenshots, local port HTTP probes, and config reads so failure of an optional probe cannot skip evidence retrieval or rollback.

## 6. MCP file-transfer roots and PowerShell error reporting

- `guest_get_file` / `guest_put_file` reject host paths outside the wrapper's configured roots (`HYPERV_MCP_TRANSFER_ROOT`, `HYPERV_MCP_EVIDENCE_ROOT`, `HYPERV_MCP_LAB_ROOT`) with `not_authorized: local_path must remain under a configured root`. **`Invoke-ReGuest.py --put` and `--get` now stage external host paths automatically** through `<TRANSFER_ROOT>/_re_guest_staging` and clean up temporary staged files—so you can pass case paths directly.
- Compress large dumps **before** `guest_get_file` (a 190 MB dump gzips to ~85 MB and transfers in ~20s instead of timing out). Open files still held by processes using `FileStream` with `FileShare.ReadWrite` and write via `GZipStream` with explicit `Dispose()`.
- `guest_exec` returns `execution.success`, `execution.exit_code`, `execution.output`, `execution.had_errors`, and `execution.error_records`. Non-terminating PowerShell errors leave `exit_code` at 0 — `Invoke-ReGuest.py` marks `status="fail"` and exits non-zero when `had_errors` is true unless `--allow-had-errors` is passed. Still wrap guest scripts in `$ErrorActionPreference='Stop'` with `try { ... } catch { Write-Output ("ERR " + $_.Exception.Message); exit 1 }` for clean error reporting.
- **Timeout & retry safety in `Invoke-ReGuest.py`:** `--timeout N` sets both `guest_exec` `timeout_seconds` (server-side) and the MCP request budget (`N+20s`). Host-side timeouts on `guest_exec` are **not retried** by default because a timed-out guest command may still be running (blind retry creates duplicate target processes/monitors—observed in Hyperion E-001 when an earlier helper hardcoded a 20s client timeout and retried); transient bridge connection errors still retry within `--retry-seconds`. Use `--retry-timeouts` only on proven idempotent scripts. Verified by `tools/Test-ReGuestHelper.py` (offline).

## 7. Reusable commands

```powershell
# Non-interactive single guest command with VM lock and bounded bridge retries (exit code reflects guest result)
python tools/Invoke-ReGuest.py --vm RE-Win11-Lab --exec "whoami" --timeout 60

# Complex multi-line PowerShell without shell quoting errors: write a .ps1 file and pass --exec-file
python tools/Invoke-ReGuest.py --vm RE-Win11-Lab --exec-file .\my_script.ps1 --timeout 120

# Copy files into / out of guest with automatic transfer-root staging (hash verified by server)
python tools/Invoke-ReGuest.py --vm RE-Win11-Lab --put "C:\anywhere\payload.zip" "C:\lab\payload.zip" --timeout 300
python tools/Invoke-ReGuest.py --vm RE-Win11-Lab --get "C:\lab\evidence\dump.gz" "C:\anywhere\evidence\dump.gz" --timeout 300
```
