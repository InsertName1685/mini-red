# Mini Red

**Mini Red** is a Windows x64-focused AI reverse-engineering workflow and OMP plugin for games, engines, DLLs, protected components, and complex crackmes. It is designed around a REA + IDA Pro MCP + x64dbg MCP + Tern/OMP stack (and adapts to your local tool paths via `mcp.json`).

**Status:** tested reusable workbench with durable case memory, bounded multi-agent routing, a searchable reverse-engineering knowledge catalog, and checkpointed Hyper-V guest execution/debugging. The full gate `python tools/Test-ReWorkflow.py --network --gui --live-vm --require-all` selects 19 real tests (static/IDA/Rizin/capa/FLOSS/PE-triage, Firecrawl MCP + live scrape, x64dbg headless, VMware MCP, case memory, knowledge catalog, orchestration, VM-lock/timeout/reliability/cleanup-policy tests, targeted decompile/minidump, live Hyper-V execute/interact/CDB-debug/restore, and ReClass GUI). Linking the plugin makes skills, agents, and rules available globally in OMP; MCP servers stay project-scoped (`.omp/mcp.json`) unless you also register them in `~/.omp/agent/mcp.json` (see `docs/PACKAGING.md`).

## The short version

Use **REA as the evidence/orchestration layer**, **IDA as the static source of truth**, and **x64dbg as a single-owner experiment tool**. Add **WinDbg/TTD** for short replayable user-mode traces and **KDNET** for kernel work. Add format-specific recovery tools before asking a model to reason about a whole game.

```mermaid
flowchart LR
    Q[Question + case scope] --> I[Hash + intake]
    I --> S[REA summary / IDA static analysis]
    S --> M[Symbols + libraries + engine metadata]
    M --> H[Focused hypotheses]
    H --> R{Static evidence enough?}
    R -->|yes| L[Finding ledger + review]
    R -->|no| E[Bounded VM experiment]
    E --> T[x64dbg / WinDbg trace or dump]
    T --> C[Normalize module+RVA + correlate]
    C --> L
    L --> U[Update IDA / export Evidence / unresolved queue]
    U --> H
```

## What is included

- `AGENTS.md`: short standing workflow for the main OMP session.
- `.omp/RULES.md`: non-negotiable rules inherited by subagents.
- `.omp/agents/`: nine bounded agent profiles for static analysis, structure recovery, evidence review, offline traces, unpacking, kernel drivers, Firecrawl research, VM operation, and knowledge curation.
- `.omp/skills/`: nine playbooks for binary analysis, games, anti-cheat reports, coding, kernel drivers, system-VM labs, online research, case memory, and knowledge discovery.
- `knowledge/`: 262-entry curated discovery catalog for niche RE methods, Windows internals, Luau internals, obfuscation, injection, kernel, auth, crypto formats, anti-debug semantics, and dynamic analysis, plus `tools/Merge-ReKnowledge.py` for validated batch additions.
- `docs/LIVE-LAB-RELIABILITY.md`: verified failure matrix and fixes for Hyper-V PowerShell Direct bridges, single-owner VM leases, process-tree cleanup, Defender exclusions in guests, and crash-safe evidence retrieval.
- `docs/MULTI-AGENT.md`: routing, context budgets, ownership, review, and measurement policy for parallel agents.
- `docs/SETUP.md`: phased installation and IDA-version-specific integration.
- `docs/OPERATING.md`: case lifecycle, context discipline, parallelism, identity, and privacy.
- `docs/CODING-WORKFLOW.md`: evidence-to-code gates and implementation/test loops.
- `docs/VM-LABS.md`: Hyper-V/VMware/VirtualBox/QEMU/PANDA system-VM choices.
- `docs/VM-MCP.md`: MCP host→hypervisor→guest→debugger integration and acceptance tests.
- `docs/VM-EXECUTION.md`: concrete guest program execution, interaction, debugging, export, and cleanup contract.
- `docs/MEMORY.md`: durable case evidence, checkpoints, handoffs, and parallel-agent coordination.
- `docs/HYPERV-SETUP.md`: Hyper-V MCP registration, readiness checks, KDNET, and guest-debug acceptance.
- `docs/ONLINE-RESEARCH.md`: Firecrawl research, source snapshots, and knowledge-gap coverage.
- `docs/TESTED-WORKFLOW.md`: real headless/static/MCP/GUI smoke tests, commands, and current results.
- `docs/TOOL-ECOSYSTEM.md`: researched MCP servers, plugins, extensions, and specialist tools.
- `docs/PACKAGING.md`: project and installable OMP plugin packaging.
- `docs/RESEARCH.md`: primary sources and local observations.
- `evals/README.md`: ground-truth model/tool evaluation protocol.
- `templates/`: finding ledger, experiment card, implementation spec, patch manifest, anti-cheat report, research ledger, and VM target manifest.
- `tools/New-ReCase.ps1`: non-executing case and artifact-manifest initializer.
- `tools/Stage-ReCaseInput.ps1`: collision-safe case input staging that preserves relative paths and verifies manifest hashes.
- `tools/RePeTriage.py`: bounded PE triage with hashes, sections, imports, entropy, resources, and protection indicators.
- `tools/ReKnowledge.py` and `tools/Test-ReKnowledge.py`: compact FTS discovery over the curated catalog plus schema/search tests.
- `tools/Build-ReWorkbenchBundle.ps1`: reproducible release/archive builder.
- `tools/Invoke-ReResearch.ps1`: Firecrawl source snapshot and hash capture.
- `tools/Test-ReMcp.py`: direct stdio MCP initialize/tools-list smoke test.
- `tools/Test-ReHyperV.ps1`: read-only Hyper-V host/VM readiness and inventory.
- `tools/Enable-ReHyperV.ps1`: elevated Hyper-V staging with an explicit no-reboot status record.
- `tools/re_memory.py` and `tools/re_memory_mcp.py`: canonical case-memory CLI and nine-tool MCP server.
- `tools/Test-ReMemory.py`: concurrent writers, handoffs, checkpoints, leases, and MCP continuity tests.
- `tools/Test-ReWorkflow.py`: repeatable real-tool workflow smoke suite with JSON results, including opt-in live Hyper-V acceptance.
- `tools/New-ReHyperVLab.ps1`, `tools/Start-ReHyperVMcp.ps1`, and `tools/Test-ReHyperVGuest.py`: unattended Hyper-V lab provisioning, secret-free MCP launch, and live guest acceptance.
- `tools/Invoke-ReIdaHeadless.py`: timeout-bounded IDA batch analysis on a copied input.
- `tools/ReMinidumpScan.py`: stdlib minidump string search and module carving across discontinuous memory ranges.
- `tools/ReIdaTargeted.py` and `tools/ida_targeted_export.py`: `.pdata`-guided targeted decompilation with autoanalysis disabled for huge Rust/C++ images.
- `tools/Invoke-ReGuest.py` and `tools/re_vm_lock.py`: non-interactive single-owner Hyper-V guest execution (no credential popups) and exclusive VM lease locking.
- `tools/Invoke-ReMcp.py`: stdio MCP client with per-request `timeout` overrides and canonical bridge-aware retry (`call_tool_retry`).
- `third_party/`: local tool/source checkouts and portable analysis/debugger dependencies.
- `research/`: raw source snapshots and research captures; excluded from release archives.

## GitHub quick start (fresh machine)

`third_party/` binaries, `lab/` VM disks, `cases/`, and `.venv/` are intentionally excluded from git and release zips. What ships are skills, agent profiles, rules, tools, Python deps manifest, patches, templates, knowledge catalog, and config templates.

1. **Python dependencies and Hyper-V MCP patch** (Python 3.11+ recommended on Windows x64):
   ```powershell
   .\tools\Install-RePythonDeps.ps1
   ```
   Creates `.venv`, installs `requirements.txt` and `hyperv-console-mcp` (editable from `third_party/` if present, otherwise from PyPI), and applies the checkpoint-timeout patch idempotently.
2. **Install external analysis tools** you want to use: IDA Pro (with `idalib` Python bindings on `PATH` as `idalib-mcp`, or Hex-Rays `ida-pro-mcp` GUI plugin), REA (`rea-agents`), Node.js (`node`, `npx`), WinDbg (`cdb.exe` + `WinDbgMCP.Server.dll` if using `windbg-vmware`), x64dbg (`x64dbg-mcp-server` or x64dbg plugin), ReClass.NET, capa, FLOSS, rizin. See `docs/SETUP.md` and `docs/TOOL-ECOSYSTEM.md`.
3. **Configure MCP servers**: edit `.omp/mcp.json` (project-scoped, gitignored) or start from `config/*.example.json`. Adjust absolute `command`/`args`/`env` paths to your installation (`IDADIR`, `PYTHONPATH` to IDA's `idalib/python`, REA `rea.mjs` path, WinDbg DLL path, etc.). For global availability in every directory, copy those `mcpServers` entries into `~/.omp/agent/mcp.json` (`docs/PACKAGING.md`).
4. **Online research**: set environment variable `FIRECRAWL_API_KEY` for Firecrawl cloud search/scrape, or run a self-hosted Firecrawl instance and set `FIRECRAWL_API_URL`. URL scraping also works via `tools/Invoke-ReResearch.ps1` with the Firecrawl CLI.
5. **Model choice (up to you)**: shipped agent profiles use OMP role aliases (`@smol` for fast scouts, `@slow` for specialists/reviewers) and `.omp/config.yml` sets no `modelRoles`, so agents resolve to whatever models you configure in `modelRoles` in your OMP config (any provider OMP supports). To override locally without git diffs, use gitignored `.omp/config.local.yml`; to use our tested Fireworks Nexus preset, copy `config/model-roles.fireworks.example.yml` to `.omp/config.local.yml`.
6. **Link into OMP** (either the cloned repo folder after building, or an extracted release folder):
   ```powershell
   .\tools\Build-ReWorkbenchBundle.ps1            # if using a git clone/source tree
   omp plugin link --local .\dist\mini-red-<version>   # or path to extracted mini-red-<version> folder from the release zip
   omp plugin doctor
   ```
7. **Smoke tests**:
   - Non-VM subset: `python tools/Test-ReWorkflow.py` (16 base tests).
   - Full 19-test gate (requires enabled Hyper-V, network, and GUI): `python tools/Test-ReWorkflow.py --network --gui --live-vm --require-all`.
   - Provision the test VM `RE-Win11-Lab` first if you don't have it (elevated PowerShell; add `-NoStart` if your MCP harness attaches before boot):
     `.\tools\New-ReHyperVLab.ps1 -VmName RE-Win11-Lab -IsoPath "C:\path\to\Win11.iso"` (or set `RE_HYPERV_ISO_PATH`).

## Start here

1. Read `docs/SETUP.md` and choose the IDA integration that matches your installed version.
2. Keep your existing working REA registration; otherwise adapt `config/mcp.rea.example.json` into `.omp/mcp.json`.
3. Create a separate dynamic OMP profile using `config/mcp.x64dbg.example.json` as a starting point. Do not register x64dbg in the static profile.
4. Start OMP from this directory so the workbench instructions and skills are discovered.
5. Initialize a case without running the target:

```powershell
.\tools\New-ReCase.ps1 `
  -Name "sample-001" `
  -Artifact "D:\samples\sample.exe" `
  -Question "Which function validates the input, and what are its exact success conditions?"
```

For a game, pass the executable plus its matching engine/metadata files, or pass a deliberately selected installation directory. Directory intake hashes every file recursively; use a selected subset for very large installations.

6. Copy `templates/findings/README.md` and `templates/experiments/README.md` into the case notes when needed. The initializer creates a starting findings file and question file.

## Target routing

| Target | First route | High-value additions |
|---|---|---|
| Native x64 EXE/DLL | REA + IDA; PE/unwind/import/export inventory | FLIRT/Lumina policy, capa/FLOSS, ReClass.NET |
| Unity Mono | managed assembly inventory + ILSpy | dnSpyEx for managed debugging |
| Unity IL2CPP | matching `GameAssembly` + `global-metadata.dat` | REA IL2CPP inspection, Cpp2IL, native verification |
| Unreal | engine/build identification + reflection metadata | UE4SS/Dumper-7, FModel, retoc |
| Godot | PCK/embedded project identification | GDRE Tools; native analysis for GDExtension |
| Anti-cheat user mode | `investigate-binary` + `anti-cheat-report` | x64dbg/Procmon/TTD detection and bypass experiments |
| Anti-cheat kernel | static driver/service map | dedicated WinDbg/KDNET VM; never x64dbg for kernel |
| Large crackme | `investigate-binary` input-to-decision path | staged deobfuscation, bounded traces, Triton/Z3/angr on slices |
| Custom unpacker | `investigate-binary` loader/OEP/import contract | PE-sieve/Scylla, libpeconv, Qiling/Speakeasy/Unipacker |
| Kernel driver | device/IOCTL/IRQL contract | WDK samples, CodeQL, KMDF Verifier, KDNET VM |
| Comprehensive report | evidence ledger + coverage matrix | `anti-cheat-report` skill and report template |
| VM guest debugging | `vm-lab` + selected VM/debugger MCP | `docs/VM-MCP.md`, Hyper-V/VMware/VirtualBox/Proxmox routes |
| Knowledge gap | `re-knowledge` catalog, then `online-research` + research ledger | Curated discovery first; Firecrawl Developer/Research Index and primary docs for gaps |

## Recommended rollout

### Phase 1 — make the current stack reliable
- Pin MCP/plugin versions and record them per case.
- Verify two known functions through the selected IDA/REA route.
- Use summary-first Evidence and module+RVA addresses everywhere.
- Separate static and dynamic OMP profiles.
- Start the finding and experiment ledgers.

### Phase 2 — remove repetitive work
- Add WinDbg/TTD, ReClass.NET, managed and game-format tools.
- Apply library/symbol recognition before model analysis.
- Use bounded specialists only for independent questions.
- Build a small local model benchmark from known binaries.

### Phase 3 — automate only proven loops
- Add offline trace parsers and build-diff pipelines after you have representative cases.
- Add symbolic execution for a measured checker/VM slice, not as a whole-binary button.
- Consider a local retrieval index only when exact graph/search queries are demonstrably insufficient.

## Non-negotiables

- Never execute a target for initial triage.
- Never treat decompiler output, recovered IL, a dump, or a model summary as ground truth without coverage and corroboration.
- Never let two agents control one live debugger or edit one IDB concurrently.
- Never upload proprietary samples, traces, credentials, or metadata to an unapproved service.
- For live-service experiments, record account/build/time window and keep a rollback; server-side behavior is separate evidence from local behavior.
- Bypass, hook, patch, and anti-debug experiments are first-class workflow items; record their scope, side effects, and restoration.

## Package or install

Build a clean release without changing your current profile:

```powershell
.\tools\Build-ReWorkbenchBundle.ps1
omp plugin link --local --dry-run .\dist\mini-red-2.10.1
omp plugin link --local .\dist\mini-red-2.10.1
```

Use the project folder directly for development, or link the generated release as an OMP plugin. See `docs/PACKAGING.md`.

See `docs/RESEARCH.md` for the primary documentation behind the tool choices and the limits of this local assessment.
