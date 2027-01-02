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
- **Timeout & retry safety in `Invoke-ReGuest.py`:** `--timeout N` sets both `guest_exec` `timeout_seconds` (server-side) and the MCP request budget (`N+20s`). Host-side timeouts on `guest_exec` are **not retried** by default because a timed-out guest command may still be running (blind retry creates duplicate target processes/monitors—observed in an earlier lab run when an earlier helper hardcoded a 20s client timeout and retried); transient bridge connection errors still retry within `--retry-seconds`. Use `--retry-timeouts` only on proven idempotent scripts. Verified by `tools/Test-ReGuestHelper.py` (offline).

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

## Outer Bash timeout versus guest self-termination deadlines

Outer host Bash `timeout` (or terminal command deadlines) protects **only the host caller process tree**. Killing host Python mid-experiment (e.g. a `run_e_live.py` experiment controller or `tools/Invoke-ReGuest.py` client) before its `try ... finally` restores the Hyper-V checkpoint and releases VM/lock leases leaves guest child processes running inside the VM, still holding open file/log/dump handles. PS Direct and snapshot restore wedge on open AVHDX/target files while worker locks stall the next run — an **observed** failure mode. Outer Bash deadlines are necessary, never sufficient alone without a guest-internal self-terminating timer.

Aspect of `tools/Invoke-ReGuest.py` (`--timeout N`, verified from CLI source):

- `--timeout N` sets server-side `guest_exec` `timeout_seconds = N` and host MCP request budget `N + 20` seconds. Host timeouts on `guest_exec` are **not retried** by default because a timed-out command may still be running in guest; pass `--retry-timeouts` only on scripts proven idempotent. Do not pass `--no-lock` unless the caller itself already holds the single-owner VM lock.
- An outer `kill` of the host Python client bypasses all client-side `finally` rollback code — so guest cleanup must live in a guest-local timer/watchdog plus a host-owned `finally` rollback and lease-release path.

Formula summary from `python -B tools/ReOuterRunGuard.py plan-budget` (pure offline planner; decimal exact `math.ceil` on `Decimal`, int outputs, booleans/NaN/inf refused):

- Inputs (integer seconds after `ceil`; inputs capped at `604800` seconds = one week): `pre_run_restore_s` (default 45), `pre_run_upload_s` (60), `guest_run_budget_s` (required, `>= 1`), `guest_stop_grace_s` (`>= 10`, default 20), `post_run_dump_s` (60), `post_stop_poll_s` (10), `host_rollback_restore_s` (90), `host_overhead_s` (5), `outer_margin_min_s` (`>= 15`, default 45), `outer_safety_factor` (`1.0..4.0`, 1.25), floats rounded up with `math.ceil` and booleans/NaN/inf refused.
- `restore_plus_upload_s = pre_run_restore_s + pre_run_upload_s`
- `guest_quiesce_confirm_s = restore_plus_upload_s + guest_run_budget_s + guest_stop_grace_s` (guest stop attempted and done marker atomically published by this upper budget point)
- `post_run_allowance_s = post_run_dump_s + post_stop_poll_s + host_rollback_restore_s + host_overhead_s`; `base_work_sum_s = guest_quiesce_confirm_s + post_run_allowance_s`
- `margin_s = max(outer_margin_min_s, ceil(Decimal(base_work_sum_s) * (outer_safety_factor - 1)))` using exact Decimal arithmetic (never float drift); `outer_hard_deadline_s = base_work_sum_s + margin_s`
- Required invariants: `guest_quiesce_confirm_s - guest_stop_grace_s == restore_plus_upload_s + guest_run_budget_s` and `outer_hard_deadline_s >= guest_quiesce_confirm_s + post_run_allowance_s + outer_margin_min_s`. Guest starts stopping its target at the end of `restore_plus_upload_s + guest_run_budget_s`, leaving exact lead `outer_hard_deadline_s - (restore_plus_upload_s + guest_run_budget_s) == guest_stop_grace_s + post_run_allowance_s + margin_s` before outer shell timeout. Set outer Bash timeout to `outer_hard_deadline_s`, and `Invoke-ReGuest.py --timeout` server timeout N strictly between `guest_quiesce_confirm_s` (plus one poll slack) and `outer_hard_deadline_s`.

Inside the generated guest orchestrator (`guard_orchestrator.ps1`):

- Writes `guard_running.flag` (`STATUS=started`) in `guest_work_dir` **before** launching `$proc = Start-Process -FilePath $exeFull ... -WorkingDirectory $workDir -PassThru`, with a containment guard `if (-not $exeFull.StartsWith($workFull + '\')) { exit 3 }` rejecting path escape; verifies `$exeFull` exists and is inside `$workFull`.
- Monotonic loop (`[System.Diagnostics.Stopwatch]::StartNew()`, `Start-Sleep -Milliseconds 250`) polls `$proc.HasExited` and breaks on elapsed budget (`timedOut`), logging `HEARTBEAT` lines to `guard_heartbeat.log` via `[IO.File]::AppendAllText`.
- Enters `try { ... } finally { ... }` on timeout, process exit, exception, or parent natural exit: `Get-ChildPidTree` builds a single-snapshot adjacency hash map of `Win32_Process` by `ParentProcessId` (`BFS` to `MaxDepth = 4`, visited set cycle guard, excludes ID 0, ID 4, and runner $PID), reverses it children-first into `[int[]]$TargetPids`, and calls `Stop-Process -Id` (`-Force -ErrorAction SilentlyContinue`, `$_ -gt 4 -and $_ -ne $PID`) plus a 10 s bounded poll using `Get-Process -Id` and `$_.Id -ne 0 -and $_.Id -ne 4`. Never `Stop-Process -Name` or broad image-name kills so unrelated guest operator processes are untouched.
- Publishes `done` marker atomically by writing `<done_marker_name>.tmp` (`token=<done_token> status=completed|timeout elapsed_s=...`), then `Set-Content -LiteralPath` + `Move-Item -LiteralPath ... -Force` steps isolated into separate inner `try/catch` blocks so stop failures never skip marker publishing, renames `guard_running.flag` to `guard_released.flag` via `Move-Item -Force`, calls `$proc.Dispose()`, and exits numeric `0` (normal completion) or `124` (guest run budget timeout, GNU convention) at script end.

Copy-paste command patterns (substitute concrete values for each `<...>` variable before running; inner flags must be verified against the controller's own `--help`):

```bash
# 1. Compute exact budget on host (single-line JSON on stdout).
python -B tools/ReOuterRunGuard.py plan-budget --guest-run-budget-s 120 --guest-stop-grace-s 20
OUTER_SEC=$(python -B tools/ReOuterRunGuard.py plan-budget --guest-run-budget-s 120 --guest-stop-grace-s 20 | python -c "import sys,json; print(json.load(sys.stdin)['outer_hard_deadline_s'])")

# 2. Render pure ASCII PS scripts; writes guard_orchestrator.ps1 + guard_emergency_stop.ps1 via atomic replace.
python -B tools/ReOuterRunGuard.py render-guest-scripts --guest-work-dir 'C:\lab\run' --program-name-or-relative-exe sample.exe --guest-run-budget-s 120 --guest-stop-grace-s 20 --done-token '<token>' --out ./guard_scripts_out

# 3. Pure Bash outer wrap planner (prints bash_command_text, not executed by ReOuterRunGuard):
python -B tools/ReOuterRunGuard.py wrap-bash --script-path ./run_e_live.py --guest-run-budget-s 120 --inner-arg --mode=run

# 4. Outer shell guard around a controller (all inner args single-token whitelist ^[A-Za-z0-9_./:=,+%-]+$):
timeout --signal=TERM --kill-after=15 "${OUTER_SEC}s" python -B "./run_e_live.py" --mode=run

# 5. Direct guest run with Invoke-ReGuest.py outside run_e_live (choose --timeout N with guest_quiesce_confirm_s < N < outer_hard_deadline_s):
python -B tools/Invoke-ReGuest.py --vm "<vm_name>" --put ./guard_scripts_out/guard_orchestrator.ps1 'C:\lab\run\guard_orchestrator.ps1' --timeout 120
timeout --signal=TERM --kill-after=15 "${OUTER_SEC}s" python -B tools/Invoke-ReGuest.py --vm "<vm_name>" --exec-file ./guard_scripts_out/guard_orchestrator.ps1 --timeout 290
```

Checklist and explicit maturity/lease discipline:

- **Maturity label is `offline_planner_and_static_ps_syntax_only_no_live_vm_execution` (offline syntax planner + PS static parsing only; no live VM guarded run verified here).** Real live guarded runs are `untested` by this planner and still require single-owner checkpoint restoration and rollback inside host `finally` blocks plus post-run lease and lock verification under test/mock harnessing or an explicitly authorized single-operator live session.
- **Before launch:** acquire all VM/case coordination leases explicitly with `<case_dir>`, `<resource_id>`, `<owner_id>` passed by caller (never hardcode a specific `vm:` resource name): `python -B tools/re_memory.py --case <case_dir> acquire --resource <resource_id> --owner <owner_id> --ttl 900` — store only owner token metadata permitted by case policy, capture baseline snapshot before Defender/path policy changes, verify staged guest SHA-256 for each artifact before launch, and pre-record expected `done_token` and `done_marker_name`.
- **After run / watchdog mark:** verify `guard_done.flag` matches `token=<done_token>` and `status=completed` or `status=timeout`, verify no root/descendant PIDs remain in `Get-Process -Id` probes, pull logs/dumps/evidence (`--get`, compress big dumps in guest first) and verify SHA-256 into host receipts **before** screenshots or restore. Run cleanup and recovery assertions via test/mock runner fixtures offline where live access is not authorized, never unlogged ad-hoc live drifts.
- **Rollback & release in host `finally`:** if outer wrapper or transport failed or guest state is unverified, retain uncommitted/suspect snapshots and return `status=fail` with exact retained checkpoint IDs/snapshot_id (never delete unknown checkpoints or blind un-exclude Defender manually); otherwise roll back via checkpoint restore (and verify guest cleanup booleans per `Test-ReGuestCleanupPolicy` patterns where applicable). Release your specific resource lease last in `finally` with exact `--resource`, `--owner`, and `--token` (never a generic public VM resource release snippet): `python -B tools/re_memory.py --case <case_dir> release --resource <resource_id> --owner <owner_id> --token <lease_token>`.
- **Operator escalate fallback (explicit PIDs only):** if `Invoke-ReGuest` bridge still responds on a short `--timeout 20` probe and still never blind-retries timeouts, escalate with `[int[]]$TargetPids` up to 16 PIDs (`1..2147483647`, excluding `0`/`4`), or pre-bind default PIDs when rendering `ReOuterRunGuard.py render-guest-scripts --target-pid <pid>`; script stops only those roots + depth-4 BFS children and exits `2` without killing any process if no explicit PIDs are provided.

Bounded local reads (`read` selector discipline) to avoid context collapse and token waste:

- For byte-exact anchors or line-layout checks use explicit raw line ranges (`read` selector `path:40-90:raw` — always put range then `:raw`): non-raw single-line selectors or bare paths auto-append open/close block lines and adjacent-context rows, shifting positions and adding rows you did not ask to verify.
- On `.blood` sources over 50 KB (and large `replica.log`/controller `.py` files), read only small explicit ranges (30–100 lines), never full-file `read` or `read_text()`: huge `.blood` reads blow context, trigger stop-loss `read_elided` nudges and repeated re-reads costing several folds of turns/tokens. Search with narrow `grep` patterns or streaming `for line in open(p, encoding='utf-8', errors='replace'):` line-by-line loops (O(1) per-line memory, max 20 hits, skip lines > 1200 chars) inside `< 2 MB` size-gated files via `os.stat`; never scan dumps/images/lab VHDXs.

## Offline VHDX provisioning, PS Direct login and test-signing reliability lessons (live verified 2027-01-02)

- **Outer/inner timeout nesting:** `guest_ps_direct_ready_probe` inner PowerShell loop runs up to `boot_wait_s` (`$limitS`), so outer Python `Popen` timeout must exceed it (`min(660.0, boot_wait_s + 60.0)`). A former `min(180.0, boot_wait_s + 90.0)` cut a 300s inner budget off at 180s. First offline `DISM /Apply-Image` Win11 Pro first boot (`specialize` + `oobeSystem`) took ~442s before PS Direct authenticated on a loaded host with 4 GB RAM / 2 vCPU — pass `--boot-wait-s 480`–`600` for first boots (`boot_wait_s` max is 600). Subsequent boots after OOBE complete are much faster. Host budget outer timeout for `action_run` must also cover it (pass `--stage-timeout-s 600` when `boot_wait_s` is large).
- **Credential username forms and diagnostics:** `guest_ps_direct_ready_probe` tries both `<user>` and `.\<user>` (`PSCredential` sharing the same `SecureString` in memory, never plaintext) and records `last_error` exception text (`authenticated_as` and `last_error` fields) so failures distinguish wrong username/password vs access denied vs transport/service timeouts.
- **Capture failed-boot guest logs before snapshot restore:** on live profile failure `ReDisposableLiveLab` stops owned VM and runs `collect_own_guest_offline_logs` **before** `restore_named_snapshot`/`Remove-VM` (which would destroy differencing VHD evidence). It mounts only the owned `child_vhd_path` inside private dir with `Mount-VHD -ReadOnly -PassThru`, verifies DiskNumber absent pre-mount and `IsSystem`/`IsBoot` false, reads via partition `\\?\Volume{GUID}\` `AccessPaths` (avoids `Set-Partition` drive-letter writes which fail on write-protected read-only media), extracts bounded tails of `Panther`/`Sysprep` `setuperr.log` and `setupact.log` with `<Value>`/`<Password>` regex redaction, lists `Users` directories and queries `CurrentVersion` build + `OOBE\BypassNRO` via `reg.exe load/query/unload` in `finally`, then `Dismount-VHD -Confirm:$false` with `.Attached` polling.
- **Audit cmdlet parameter names with `Get-Command` before generating scripts:** on Windows 11 Hyper-V 2.0 `Dismount-VHD` has **no `-Force` switch** (use `-Confirm:$false` and poll `Get-VHD.Attached` — `ParameterBindingException` inside `try/catch` otherwise leaves VHD attached even though `Get-VHD` check runs); `Get-Partition` has **no `-GptType` parameter** (filter `.GptType` property with `Where-Object`; `New-Partition` does have `-GptType`); `Mount-VHD` uses `-ReadOnly` (not `-Access`). PowerShell `$v.DriveLetter` is `System.Char` (no `.ToUpper()` method — use `([string]$v.DriveLetter).ToUpperInvariant()`).
- **Offline VHD registry hive unload hygiene:** run registry edits via `reg.exe add` child processes rather than PowerShell `Registry::` provider objects (which can hold open handles preventing `reg.exe unload`). Always `reg.exe unload` in `finally` and check `$LASTEXITCODE -eq 0`. Explicit drive colon required on hive paths (`S:\Windows\...`, not `S\Windows\...` — a missing colon made `reg load` fail with "unable to find the specified registry key or value" after DISM and bcdboot had already succeeded).
- **Offline BCD/UEFI isolation:** `bcdboot` must use `/s <efi>: /f UEFI /nofirmwaresync` (prevents host UEFI NVRAM `BootOrder` modification — `/nofirmwaresync` verified in local `bcdboot.exe /?` on Windows 11 build 26300). All `bcdedit` edits must pass `/store <efi>:\EFI\Microsoft\Boot\BCD` explicitly. Set `hypervisorlaunchtype off` in guest offline BCD and VBS/HVCI `0` offline registry keys so the guest's own Hyper-V never claims VMX before a custom VMM loads.
- **`unattend.xml` strict XSD order:** Windows Setup validates element sequence. In `oobeSystem` Shell-Setup use `AutoLogon` -> `FirstLogonCommands` -> `OOBE` -> `UserAccounts`; `AutoLogon` `Password` first then `Enabled`, `LogonCount`, `Username`; `LocalAccount` `Password` then `Group`, `Name`; `wcm:action="add"` uses namespace URI `http://schemas.microsoft.com/WMIConfig/2002/State` (not literal Python attribute `wcm_action`). Never emit removed `SkipMachineOOBE`/`SkipUserOOBE` (HTTP 404 docs; omitted from modern `OOBE` schema) — combine `UserAccounts` + `AutoLogon` + `BypassNRO=1` + `HideOnlineAccountScreens`/`HideEULAPage`.
- **CPUID hypervisor-present vs guest `hvix64`:** with `ExposeVirtualizationExtensions=True`, guest `Win32_ComputerSystem.HypervisorPresent` is `True` because **L0 Hyper-V** exposes CPUID leaf-1 hypervisor bit 31 and `Microsoft Hv` leaves to L1 — this does **not** mean guest's own `hvix64` hypervisor is running (guest `hypervisorlaunchtype Off` keeps L1 hypervisor unloaded while VMX instructions remain exposed).
- **Test-signing does not allow unsigned drivers:** guest `testsigning on` + Secure Boot Off still requires an embedded Authenticode signature trusted in guest `LocalMachine\Root` (unsigned `.sys` fails with `577` `ERROR_INVALID_IMAGE_HASH`). Sign a copy via `signtool sign /sha1 <thumb>` from a non-exportable `CurrentUser\My` test cert (never import into host `Root`), import public `.cer` into guest `Root` + `TrustedPublisher`, and **reboot guest before `sc start`** so Code Integrity reloads root trust. Official HyperDbg `hyperkd.sys` ships `WDKTestCert runneradmin` (untrusted chain) and `!syscall` hooks are explicitly **not PatchGuard-compatible** per official HyperDbg docs (disabling DSE or test-signing does not disable PatchGuard).
- **Host memory commit deferral and hermetic unit tests:** heavy wrapper spawns (`ReTtdTrace`, `ReFridaRun`, lane native tools) defer with `host_commit_pressure_deferred_run` when `AvailPageFile < 2.2 GB` or `AvailPhys < 1.5 GB` (e.g. while a 4 GB disposable VM is running and host avail commit drops to ~1.3–2.0 GB). That is intended non-starvation behavior — never bypass it on live hosts to force a test green. Instead unit tests must mock/inject deterministic memory-ready readers and isolated per-test heavy lock directories so offline suites pass regardless of concurrent VM memory pressure. `PID` liveness in cross-process locks must use `WaitForSingleObject` on `SYNCHRONIZE` (`0x00100000`) handles (`GetExitCodeProcess` requires `PROCESS_QUERY_LIMITED_INFORMATION` `0x1000` and fails on `SYNCHRONIZE`-only handles).
- **Heavy-lock portability:** never hardcode machine-specific paths like `F:\...` as default heavy lock directories in shipped tools — use `MRED_HEAVY_LOCK_DIR` override or `%TEMP%\mred_heavy_tool_step.lock` (`Path(tempfile.gettempdir())`) and protect actual repo root dynamically via `Path(__file__).resolve().parents[1]` so tools work on any GitHub clone path.

## Cross-session VMMS serialization and guest driver-test lessons (live verified 2027-01-02)

- **Cross-session Hyper-V serialization (`ReHostHypervGate.py`):** when two agent sessions share a host's `vmms` and VM VHD disk drive, concurrent VM create/teardown (`Msvm_ConcreteJob` `Destroying`) and `.avhdx` merges cause `Restore-VMSnapshot` timeouts and VMMS `20790` (`0x80070005` security info access denied) even when neither script touches ACLs. Both sessions wrap each entire VM lifecycle in one `ReHostHypervGate.py wrap --owner <label> --timeout-s 1800 -- <cmd...>` (crash-safe byte-0 `msvcrt.locking` held in wrapper process before child spawn). Never block on idle `Running` (running-state baseline snapshots stay Running when idle); defer without holding OS lock on `vm:RE-Win11-Lab` lease, live-PID `holder.json`, and `Restoring`/`Saving`/`Paused` transients. Never use `os.execv` on Windows in a lock-holding parent (`_execv` is `_P_NOWAIT` -> parent exits 0 immediately while child still runs). Never run `icacls`/`Set-Acl` on other VMs' VHD folders or parent ACLs, and never touch `lab/` (`RE-Win11-Lab` VHDs).
- **`Invoke-Command -VMName` parameter set:** does NOT support `-SessionOption` (`VMName` set accepts only `-Credential`, `-ConfigurationName`, `-VMName` plus common parameters — passing `-SessionOption` throws `Parameter set cannot be resolved` on every call). Probe loops MUST fail immediately on `ParameterBindingException` instead of sleeping/retrying to deadline, and bound duration via outer Python subprocess timeouts plus inner guest child process `WaitForExit(ms)`. Invoke `.ps1` controllers with `powershell -OutputFormat Text -File` (never `-EncodedCommand "& script.ps1; exit $LASTEXITCODE"` which can return exit 0 on script-terminating parameter errors and emit CLIXML stderr). `New-VM` lacks `-Notes` (use `Set-VM -Notes`). Decode PS 5.1 `Set-Content -Encoding UTF8` JSON manifests with `utf-8-sig` (BOM).
- **Non-RID-500 local admin token filtering (`LocalAccountTokenFilterPolicy`):** local admins like `mredlab` over PS Direct get filtered tokens unless `LocalAccountTokenFilterPolicy=1`. Apply offline on the private child VHD `SOFTWARE` hive in `create_vm` and dismount cleanly BEFORE `New-VM` (verified detached before VM creation/start). `run_guest_script` runs guest scripts in a guest child `powershell.exe` so `exit N` and unhandled exceptions return stdout/stderr (decode `<S S="Error">` CLIXML blocks; silence `$ProgressPreference` to avoid `<Objs>` progress spam) without aborting remoting transport.
- **Test-signing store and active BCD:** kernel test-signing CI trust requires the test CA in `LocalMachine\Root` (`Root` import + thumbprint verified); `TrustedPublisher` is for PnP publisher prompts — `Import-Certificate` to `TrustedPublisher` can fail `0x80070005` while `certutil -addstore -f TrustedPublisher` succeeds (record `publisher_import_ok` honestly). Offline `bcdedit /store` `hypervisorlaunchtype off` can become `Auto` on active `{current}` after `specialize`: set `bcdedit /set '{current}' hypervisorlaunchtype off` + `testsigning on` before the graceful guest reboot and verify `Off` in `{current}`.
- **Post-OOBE base VHDX promotion (`RePromotePostOobeVhdx.py`):** promote a specialized guest once instead of repeating 7–10 min `specialize` on every test. Never take `Checkpoint-VM` on the promotion child before booting (`child.vhdx` becomes a 4 MB pre-checkpoint parent while boot writes go to `child_*.avhdx`); boot directly on `child.vhdx`, shut guest down gracefully, `Convert-VHD` without `DeleteSource`, verify `ParentPath` empty and offline registry `SystemRoot=C:\Windows`/`InstallDate!=0`/`PendingInstall=0`/user dir present. Promotion RAM `4096` MB is fine while host commit is healthy; disposable `custom_vmm`/ETW VMs at `2048` MB keep post-start host available commit ~3.6 GB above the 1.2 GB non-starvation guard.
- **Custom VMM hard-reset (`sc start`) evidence harvest:** upstream `jonomango/hv` test build caused instantaneous triple-fault reset (`Kernel-Power` Event 41, zero bugcheck Event 1001, zero minidump, PS Direct `PSSessionStateBroken`, service `1060` missing after reboot from unflushed SCM hive). Harvest via bounded PS Direct reprobe + live diagnostics + SHA-verified minidump pull (into `work_root` evidence dir outside `private_dir`) OR offline read-only child VHD minidump + `System.evtx` (`Get-WinEvent -Path`) collection before snapshot rollback. Label only verified sub-milestones `proven` (`compute_live_maturity_labels`); keep exact faulting instruction `unproven` absent `kd` trace. Test ping clients with `--self-layout-only` on host (`vmcall_attempts=0`) — ping client `argc` parity is now pair-aligned (`argv[1]` lone flag + pairs at even indices `2,4,...` -> even `argc`).
- **Immutable shared post-OOBE parent via `--vhd-mode differencing_child` (measured live on a pinned post-OOBE base VHDX):** `create_vm` dropped from `177.66 s` (`parent_vhdx_copy`, copying the 11.38 GB parent into `private_dir`) to `20.16 s` (8.8x faster, no 11 GB parent copy/delete per run; child differencing VHD stays inside `private_dir` at `55.57 MB` on disk). Parent is never copied and never attached directly (`New-VHD -Differencing` + `Get-VHD` `ParentPath` verification), full streaming SHA-256 is computed before lease/VM creation and after cleanup (`--parent-vhdx-sha256` pin refuses mismatch before any action/lease), and cleanup explicitly excludes the parent path. Budget for two full parent SHA-256 passes (~82–130 s each depending on disk load) when pinning; total lifecycle also fluctuates with guest boot/PS Direct readiness (55–105 s), so compare `create_vm` action time and private-disk footprint rather than raw end-to-end wall time alone.
