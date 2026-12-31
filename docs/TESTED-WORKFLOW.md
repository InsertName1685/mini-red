# Tested workflow and headless tools

The repeatable smoke runner tests real tool interfaces on a harmless Windows PE (`C:\Windows\System32\where.exe`). It does not execute the fixture for static tests. The x64dbg test starts and detaches from that harmless process in isolated headless mode.

## Run the suite

From the project root:

```powershell
# Local static, MCP, headless debugger, and readiness tests
python .\tools\Test-ReWorkflow.py

# Include a real Firecrawl scrape and ReClass.NET GUI startup/close
python .\tools\Test-ReWorkflow.py --network --gui

# Strict mode, including the real Hyper-V guest acceptance test
python .\tools\Test-ReWorkflow.py --network --gui --live-vm --require-all
```

The manifest is written to:

```text
cases/.scratch/workflow-smoke/workflow-smoke.json
```

Statuses are `pass`, `warning`, `blocked`, `skip`, and `fail`. A protocol/tool-list test is not a live VM execution test. `--live-vm` explicitly runs the disposable Hyper-V guest acceptance test, including checkpoint restoration and cleanup verification; it is never selected implicitly.

The release excludes `third_party/`; installed dependencies can be supplied with `RE_IDA_PATH`, `IDADIR`, `RE_RIZIN_PATH`, `RE_X64DBG_HEADLESS`, `RE_VMWARE_MCP`, and `RE_RECLASS`, or through `PATH`. Missing optional dependencies are reported as `skip`, not as successful tests.

## Latest local result

The full `--network --gui` run completed with:

| Result | Count | Meaning |
|---|---:|---|
| PASS | 19 | Real interface/analysis/knowledge/orchestration/reliability/live-guest tests passed (16 base (base suite = 16) + `--live-vm` + `--network` + `--gui`) |
| FAIL | 0 | No failed selected test |
| BLOCKED | 0 | Hyper-V and live guest acceptance passed |
| WARNING | 0 | No warning in the final run |

Passed tests:

- PE triage: bounded hash/section/import/indicator JSON validated against the fixture hash.
- IDA `idat.exe -A` batch analysis and bounded JSON export.
- IDA MCP stdio `idalib_open` → `list_funcs` → `analyze_function` → `idalib_close`.
- Rizin headless PE inspection.
- capa JSON analysis.
- FLOSS JSON string analysis.
- Firecrawl MCP search/scrape tool registration.
- x64dbg `headless.exe -testing` start/assert/detach with `FINAL status=pass`.
- VMware MCP tool surface for VM, guest, and debugger operations.
- Firecrawl live scrape of Microsoft WinDbg MCP documentation.
- ReClass.NET GUI startup, responsiveness, and clean close.
- Case memory: concurrent writers, FTS recall, stale handoffs, checkpoint hashes, leases, MCP calls, and recovery.
- Knowledge catalog: schema/duplicate checks, 262 entries (including niche primary-source packs), FTS search, fallback queries, full-entry retrieval, and deterministic index rebuild.
- Orchestration policy: model-neutral role routing (`@smol`/`@slow` role aliases with no hardcoded provider models in shipped config/agents), scoped MCP access, concurrency 4, recursion depth 1, and no redundant report-writer agent.
- VM lock and timeout regressions: single-owner VM lease with stale-PID detection, forged-token rejection, process-tree shutdown on `Client.close()` (`taskkill /T /F`), and per-request `timeout=` override on the MCP client.
- Targeted decompilation and minidump carving: `.pdata`-guided targeted decompile of `where.exe` with autoanalysis disabled, plus synthetic two-page discontinuous minidump carving and string search.
- Hyper-V MCP: VM control, PowerShell Direct, console input, checkpoints, and kernel-debug tool surface.
- Live Hyper-V guest: single-owner VM lease, identity, checkpoint, guest command execution, hash-verified transfer, synthetic console input, Notepad process observation, guest-side CDB module debugging, checkpoint restoration, temporary checkpoint deletion (so AVHDX chains do not accumulate), and post-restore cleanup verification.
- PE triage dependency is pinned in `tools/requirements-lab.txt` (`pefile==2024.8.26`).

The standalone continuity gate is:

```powershell
python .\tools\Test-ReMemory.py
python .\tools\Test-ReMcp.py --require case_init --require case_append --require case_recall --require case_handoff --require case_resume --require case_checkpoint --require case_acquire --require case_release --require case_status -- python .\tools\re_memory_mcp.py
```

Both pass. The case store is `tools/re_memory.py`; OMP newline and Content-Length MCP transports are supported. See `docs/MEMORY.md`.

One earlier x64dbg run returned a settings-save warning after a successful `FINAL status=pass`; the runner checks both the functional marker and process exit code and reports a warning if that recurs.

## Headless entry points

### IDA batch analysis

The installed IDA 9.1 runtime is external licensed software; the project supplies the launcher and IDAPython script.

```powershell
python .\tools\Invoke-ReIdaHeadless.py `
  C:\path\to\sample.exe `
  --output .\cases\.scratch\ida-sample
```

The launcher copies the input, runs `idat.exe -A -S<script> -L<log>`, applies a timeout, and writes `ida-export.json`, `manifest.json`, and logs. Set `RE_IDA_PATH` or pass `--ida` for another installation.

### IDA MCP

IDA 9.1's IDALIB Python module needs these environment values on this machine:

```powershell
$env:IDADIR = 'C:\Program Files\IDA Professional 9.1'
$env:PYTHONPATH = "$env:IDADIR\idalib\python"
python .\tools\Test-ReMcp.py -- idalib-mcp --stdio
```

The project-local `.omp/mcp.json` registers this server as `ida`. `config/mcp.idalib.example.json` is the portable example. The default `idalib-mcp` HTTP mode is not interchangeable with stdio; use `--stdio` for the project configuration.

### Rizin

The downloaded portable binary is under `third_party/rizin/`. Example:

```powershell
$rizin = Get-ChildItem .\third_party\rizin -Recurse -Filter rizin.exe | Select-Object -First 1
& $rizin.FullName -2 -q -c 'iI; q' C:\path\to\sample.exe
```

### x64dbg headless

The current x64dbg snapshot includes `headless.exe`:

```powershell
$headless = Resolve-Path .\third_party\x64dbg\release\x64\headless.exe
$userdir = Resolve-Path .\cases\.scratch\x64dbg-smoke\userdir
& $headless -testing -userdir $userdir -cf .\tools\x64dbg-smoke.txt
```

Use an isolated user directory and a script with assertions and `detach`. The supplied smoke script starts `where.exe`, checks `$pid`, detaches, and requires the official `FINAL status=pass` marker. The normal x64dbg GUI/MCP route is separate; the project also registers `x64dbg-mcp-server` locally.

### ReClass.NET

ReClass.NET is GUI-oriented, not a headless analysis API. The extracted x64 executable is under `third_party/reclass/extracted/x64/`. Use `--gui` in the smoke runner to verify startup/responsiveness/close. For automated structure recovery, use IDA/IDAPython, RTTI/PDB parsing, or a purpose-built parser and use ReClass for interactive corroboration.

### Firecrawl

Firecrawl is the research integration for source discovery, scraping, and research evidence. The MCP protocol test checks search/scrape registration without running a target:

```powershell
python .\tools\Test-ReMcp.py --require firecrawl_search --require firecrawl_scrape -- npx.cmd -y firecrawl-mcp@3.47.0
```

The live research CLI package is `firecrawl-cli@latest`:

```powershell
npx -y firecrawl-cli@latest scrape `
  https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/windbg-mcp-overview `
  --only-main-content
```

The project-local MCP uses the installed `firecrawl-mcp@3.47.0` dependency. Use `tools/Invoke-ReResearch.ps1` when the result must be stored as a hashed case Evidence snapshot.

## VM boundary

VMware MCP protocol/tool discovery passes. Live VMware guest execution is optional and requires a locally configured test VM (`tools/Configure-ReVmware.ps1`). Live guest execution, GUI interaction, debugging, and checkpoint restoration must pass the acceptance sequence in `docs/VM-EXECUTION.md` before being marked verified.

Hyper-V feature staging completed through `tools/Enable-ReHyperV.ps1`; the authorized reboot completed and `tools/Test-ReHyperV.ps1 -RequireHyperV` now passes. `RE-Win11-Lab` was provisioned from the local Windows 11 ISO. `tools/Test-ReHyperVGuest.py` passed with real guest output, debugger evidence, and verified cleanup. The final full gate is `python tools/Test-ReWorkflow.py --network --gui --live-vm --require-all` (19 selected tests). The gate runner kills the full child process tree on timeout and on MCP close so orphaned PowerShell bridges never leak between tests. The guest harness acquires the single-owner `ReVmLock`, uses per-attempt ≤20s MCP request timeouts for exec tools (90s for checkpoint/transfer), retries explicit PowerShell Direct bridge failures within a bounded deadline, and deletes its temporary checkpoint after restore. Live kernel attachment (KDNET) is a separate optional kernel-lab test.

## Fast targeted unpacking tools

When a packed binary unpacks in memory but full IDA auto-analysis is too slow (huge Rust/C++ images), use the targeted chain:

```powershell
# 1) Carve unpacked module from a live minidump and search strings by module+RVA
python .\tools\ReMinidumpScan.py .\dump.dmp carve-module --module target.exe --output .\carved.exe
python .\tools\ReMinidumpScan.py .\dump.dmp search --pattern "https?://" --max 80

# 2) Decompile only target seed RVAs (found from RIP-relative LEA xrefs) plus call neighbors
python .\tools\ReIdaTargeted.py .\carved.exe --rvas 0x1010,0x2050 --depth 1 --out .\out-c

# 3) Non-interactive single-owner Hyper-V guest command (no GUI credential prompts)
python .\tools\Invoke-ReGuest.py --vm RE-Win11-Lab --exec "whoami"
```

See `docs/LIVE-LAB-RELIABILITY.md` for verified bridge-error/timeout/Defender-exclusion rules and `.omp/skills/investigate-binary/references/protection-and-unpacking.md` for the full unpack loop.
