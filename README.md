# Mini Red

**Mini Red** is a Windows x64-focused AI reverse-engineering workflow and OMP plugin for games, engines, DLLs, protected components, and complex crackmes. It is designed around a REA + IDA Pro MCP + x64dbg MCP + Tern/OMP stack (and adapts to your local tool paths via `mcp.json`).

**Status:** tested reusable workbench with durable case memory, bounded multi-agent routing, a searchable reverse-engineering knowledge catalog (336 entries), adaptive milestone & bounded-reflection progress state, offline private-IAT map auditing, a `/mred:` OMP extension, and checkpointed Hyper-V guest execution/debugging. The full gate `python tools/Test-ReWorkflow.py --network --gui --live-vm --require-all` selects 32 real test functions (static/IDA/Rizin/capa/FLOSS/PE-triage, Firecrawl MCP + live scrape, x64dbg headless, VMware MCP, case memory, knowledge catalog, minidump inspector, ReProgress/IAT-audit/OMP extension/prompt-consolidation unit checks, orchestration, VM-lock/timeout/reliability/cleanup-policy tests, targeted decompile/minidump, live Hyper-V execute/interact/CDB-debug/restore, and ReClass GUI). Linking the plugin makes skills, agents, rules, and the Mini Red extension available globally in OMP; MCP servers stay project-scoped (`.omp/mcp.json`) unless you also register them in `~/.omp/agent/mcp.json` (see `docs/PACKAGING.md`).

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
- `extensions/mred.js` and `.omp/extensions/mred.js`: Mini Red JS extension (plain ESM `.js`, no TypeScript build step) plus native project-local discovery bridge — registers `mred:<skill>` commands, `/showprogress` & `/mred:showprogress`, `/mred:reflect`, and the LLM-callable `mred_progress` tool.
- `knowledge/`: 336-entry curated discovery catalog for niche RE methods, Windows internals, Luau internals, obfuscation, injection, kernel, auth, crypto formats, anti-debug semantics, and dynamic analysis, plus `tools/Merge-ReKnowledge.py` for validated batch additions.
- `docs/LIVE-LAB-RELIABILITY.md`: verified failure matrix and fixes for Hyper-V PowerShell Direct bridges, single-owner VM leases, process-tree cleanup, Defender exclusions in guests, and crash-safe evidence retrieval.
- `docs/MULTI-AGENT.md`: routing, context budgets, ownership, review, and measurement policy for parallel agents.
- `docs/SUBAGENT_SUPERVISION_PROTOCOL.md` and `docs/CHANGELOG.md`: turn-1 `ROLLUP.md`/`partials.json` partial-synthesis contract, simulator failure-fingerprint routing table, Main hard-cancel allowlist, and release/protocol changelog.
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
- `docs/HEADLESS-TOOLCHAINS.md`: verified CLI commands and provenance rules for headless instrumentation, patch/rebuild, .NET/IL2CPP, non-VMware TTD, pcap, Volatility, custom VMM builds, and isolated disposable VM orchestration.
- `tools/ReCustomVmmLab.py` and `tools/Test-ReCustomVmmLab.py`: custom VMM dual `hypercall_key` audit, staged reversible source patching with CAS backups, offline MSVC `hv.sys` compilation (never loads on host), headless VMCALL ping client build tested with `--self-layout-only` (`vmcall_attempts=0`), and guest SCM load/unload flow plans.
- `tools/ReDisposableLiveLab.py` and `tools/Test-ReDisposableLiveLab.py`: isolated disposable Hyper-V VM orchestration (`MredDisp-*` ownership-token Notes + immutable GUID binding, NIC stripping, pre-GUID timeout orphan adoption, non-recursive ledger cleanup, lease-last release), mandatory host commit/RAM non-starvation preflight, and explicit simulation vs live labels.
- `tools/ReHostHypervGate.py` and `tools/Test-ReHostHypervGate.py`: cross-session host Hyper-V serialization (`msvcrt.locking` byte-0 OS lock held in `wrap` wrapper process across child lifetime + atomic `holder.json` with PID liveness; defers on `vm:RE-Win11-Lab` lease and `Restoring`/`Saving`/`Paused` transients without holding lock — never on idle `Running`; crash-safe release on process death).
- `tools/RePromotePostOobeVhdx.py` and `tools/Test-RePromotePostOobeVhdx.py`: one-time post-OOBE standalone base VHDX promotion (`Convert-VHD` flatten without checkpoint overlays, live post-specialize markers + offline read-only VHD/registry verify, source VHDX SHA unchanged, owned VM removed before private VHD cleanup).
- `config/mcp.windbg-tool.example.json`: native OMP `mcpServers` example for `windbg-tool` MCP stdio (`windbg-tool mcp`) persistent WinDbg TTD replay (`ttd_open`, `debug_snapshot`); merge into your `mcpServers` config after setting `command` path. See `docs/HEADLESS-TOOLCHAINS.md` for daemon vs `WINDBG_TOOL_MCP_IN_PROCESS=1` isolation tradeoffs.
- `tools/Build-ReWorkbenchBundle.ps1`: reproducible release/archive builder.
- `tools/Invoke-ReResearch.ps1`: Firecrawl source snapshot and hash capture.
- `tools/Test-ReMcp.py`: direct stdio MCP initialize/tools-list smoke test.
- `tools/Test-ReHyperV.ps1`: read-only Hyper-V host/VM readiness and inventory.
- `tools/Enable-ReHyperV.ps1`: elevated Hyper-V staging with an explicit no-reboot status record.
- `tools/re_memory.py` and `tools/re_memory_mcp.py`: canonical case-memory CLI and nine-tool MCP server.
- `tools/Test-ReMemory.py`: concurrent writers, handoffs, checkpoints, leases, and MCP continuity tests.
- `tools/ReSyscallTrace.py` and `tools/ReHypervisorLab.py`: stdlib-only offline planners and trace verifiers (`dry_run_only` planners never run subprocesses themselves). Adds modes `procmon` (guest Procmon CSV capture/export plans and streaming filter/bucket verify), `ttd` (WinDbg TTD launch/attach and bounded `!tt` replay query scripts; requires a VMware guest plus WinDbg TTD runtime, never assumed for Hyper-V), and `hyperdbg-syscall` (`experimental_unvalidated_in_this_lab` scripts, explicit PatchGuard compatibility warning). Also adds fingerprint before/after audit comparison (`plan-fingerprint-audit` and `verify-fingerprint`), VMware `.vmx` option plans (`plan-vmware-vmx-fp`), custom VMM source/build reversible-stage cards (`plan-vmm-source-card`, `requires_lab_validation_custom_vmm`), and explicit refusal of closed-source Microsoft `hvix64`/`hvax64` source modification (`refuse-hvix64`). See the `vm-lab` skill and `docs/VM-LABS.md`.
- `tools/ReJccBranchSafety.py` and `tools/ReMinidumpInspect.py`: post-CC linear Capstone chain exact instruction boundary proof (`TARGET_INSIDE_INSTRUCTION_CHAIN` for enclosed interior targets vs `TARGET_CHAIN_GAP_OR_UNDECODABLE` when chain stops before target), physical CC run width awareness, and piecewise non-overlapping `Memory64List` + `ThreadList` stack span coverage helpers (`read(..., strict=True)` raising `MinidumpReadError` for unmapped spans and `read_span` returning exact `present_fragments` and `missing_byte_ranges` without zero-fabricating missing bytes).
- `tools/ReShellCapture.py` and `ReProgress.py`: MSYS `$()` CRLF command-substitution guard (`clean-path` guarantees zero stdout bytes on failure with JSON error on stderr) and read-only `/showprogress` & `/mred:showprogress` workspace-child discovery (local tracker and explicit `--path` always win including quoted paths with spaces; write commands never redirect to inferred child files; when multiple child trackers exist selection emits a multi-candidate warning listing all other paths). Also renders coherent ASCII board `mred_progress`.
- `tools/ReSnapshotPin.py`: streaming pre-registration input SHA-256 pinning and verification manifests (1 MiB chunks, atomic JSON writes with LF newlines, out-of-band manifest digest checks, optional before-and-after race-drift checks, plus LF-normalized text digests kept separate from raw byte digests). Also label-anchored fixed-16-hex Blood `log_vals` extraction and positional-sensitive tuple parsers rather than `.split()[1]` assumptions (detects real tags where the label has spaces, such as parenthesized or multiword labels carrying different tuple meanings than tags named `'i3'`). Receipt-uniform offline IAT map audits and merges use `tools/ReIatMapAudit.py` (additive `mini-red-iat-receipt/1` contract on both audit and merge JSON outputs, atomic `--merge-output` writes and CRLF base byte-preservation retained).
- `tools/ReOuterRunGuard.py`: offline outer host deadline vs guest-internal self-terminating watchdog receipt budget planner (`Decimal` exact ceiling arithmetic with explicit invariants), outer shell wrapper command composer, and ASCII PowerShell generator for bounded guest child-process-tree stopping (`Win32_Process` `ParentProcessId` BFS, explicit PID 0/PID 4 exclusion, `try/finally`, atomic `.tmp` plus `Move-Item` completion marker). Carries maturity label `offline_planner_and_static_ps_syntax_only_no_live_vm_execution` (`PS static parse 8/8 zero errors`; live guest watchdog actuation untested). Usage/budget formula documented in `docs/LIVE-LAB-RELIABILITY.md` under `## Outer Bash timeout versus guest self-termination deadlines`; reusable Blood AST generation, `blood_ast` vs native compiler, CRLF hash receipts and packed-table differential rules documented in `blood-language` reference.

- `tools/Test-ReWorkflow.py`: repeatable real-tool workflow smoke suite with JSON results, including opt-in live Hyper-V acceptance.
- `tools/New-ReHyperVLab.ps1`, `tools/Start-ReHyperVMcp.ps1`, and `tools/Test-ReHyperVGuest.py`: unattended Hyper-V lab provisioning, secret-free MCP launch, and live guest acceptance.
- `tools/Invoke-ReIdaHeadless.py`: timeout-bounded IDA batch analysis on a copied input.
- `tools/ReMinidumpScan.py`: stdlib minidump string search and module carving across discontinuous memory ranges.
- `tools/ReIdaTargeted.py` and `tools/ida_targeted_export.py`: `.pdata`-guided targeted decompilation with autoanalysis disabled for huge Rust/C++ images (plus recursive-descent `recdesc` fallback when `.pdata` is absent).
- `tools/ReOpaqueCfg.py` and `tools/Test-ReOpaqueCfg.py`: known-bits (`val`+`km`) and EFLAGS opaque-predicate CFG disassembler for obfuscated/overlapping-junk code (non-overlapping instruction ownership, RIP `lea`/`mul` tracking, `--init-reg` constant seeding, 8 soundness tests).
- `tools/RePeFromDump.py` and `tools/Test-RePeFromDump.py`: rebuild a PE with runtime-decrypted section bytes from a full-memory minidump over an on-disk template (preserves headers/ImageBase/overlay, explicit absent-page coverage accounting, hermetic tests).
- `tools/ReProgress.py` and `tools/Test-ReProgress.py`: stdlib-locked, atomic `.mred/progress.json` weighted milestone state and bounded session-local milestone reflections (cross-language formula parity tested).
- `tools/ReAgentRollup.py`: turn-1 atomic partial rollups with 5-class confidence labels, simulator stop fingerprint classification, cross-seed invariance, verified zero-progress and parent cancel allowlist helpers (tests in `tools/Test-ReSupervisionProtocol.py`).
- `tools/ReIatMapAudit.py` and `tools/Test-ReIatMapAudit.py`: offline private-IAT map auditor (stdlib `struct` PE EAT parser plus optional `pefile` fallback, mock EAT overrides, group ranges and zero-terminator slots, call-site access-mask immediates/handle pairing/lock-layout & CV context rules, advisory high-risk factory/close/free metadata).
- `tools/Invoke-ReGuest.py` and `tools/re_vm_lock.py`: non-interactive single-owner Hyper-V guest execution (no credential popups) and exclusive VM lease locking.
- `tools/Invoke-ReMcp.py`: stdio MCP client with per-request `timeout` overrides and canonical bridge-aware retry (`call_tool_retry`).
- `third_party/`: local tool/source checkouts and portable analysis/debugger dependencies.
- `research/`: raw source snapshots and research captures; excluded from release archives.

## Adaptive milestones and Mini Red commands (`/mred:...`)

**State file and encoding:** `.mred/progress.json` under the current project/case working directory (CLI: process cwd; extension handlers/tool: `ctx.cwd`), never a hardcoded user path. Override with `--path <file>` on any `ReProgress.py` subcommand (accepted before or after subcommand) or `params.path` on `mred_progress`. `/skill:<name>` stays OMP's built-in native skill command (`skills.enableSkillCommands`, default `true`, always enabled here) and cannot be renamed in OMP settings; `/mred:...` is Mini Red's own canonical branded namespace provided by the JS extension (`pi.registerCommand`), with plain filenames so Windows NTFS never encounters colon filenames. Both namespaces coexist.

**Statuses, math and labels:**
- Milestones are `{id, title, weight, status, evidence}`; `status` values are `done` (accepts `completed` alias normalized to `done`), `active`, `pending`, `blocked`. Root state also stores `goal`, `created_at`, `updated_at`, bounded `reflections`, and bounded `lessons`.
- Percentage formula (identical in Python and JS, cross-tested byte-for-byte): only **positive** weights participate; `percent = clamp(floor_half_up(100 * sum(done weights > 0) / sum(all positive weights)), 0, 100)`. Non-positive weights remain listed tagged `(unweighted)` and ignored in sums. Zero milestones or sum of positive weights `== 0` -> percent `0` with exact note `no weighted milestones`.
- Render always starts with `Goal progress: [████████████████░░░░] 80% (milestone-weighted estimate)` (20 fixed block cells `█`/`░` — example exact bar for 80%; tested exact strings for 0%, 17%, 40%, 75%, etc. via test assertions) and explicitly labels **milestone-weighted estimate**, never disguising open-ended RE uncertainty. It shows concrete statistics (`done=.. active=.. pending=.. blocked=.. total=.. | weight done=.. of .. | elapsed=...`), full milestone list with markers (`[x]`, `[>]`, `[ ]`, `[!]`), **Remaining deliverables (by weight)** sorted highest weight first with concrete titles (or `(no remaining deliverables)`), and compact session lessons. Extension handlers also show running subagent job `completionPercent` when `ctx.getAsyncJobSnapshot()` exposes it (guarded `try/catch`, labelled `Subagent self-estimate:` — never called when method missing or throws).

**Commands exposed by the extension:**

| Command | Behavior |
|---|---|
| `/mred:<skill-name>` | Registered for all 9 shipped Mini Red skills (`anti-cheat-report`, `case-memory`, `game-engine`, `investigate-binary`, `kernel-driver-engineering`, `online-research`, `re-knowledge`, `reverse-engineering-coding`, `vm-lab` — dynamically matched to shipped skill directories with `SKILL.md`). Handler (only inside handler, never at load) calls `pi.sendUserMessage(message)` with omitted `deliverAs` (start prompt when idle, steer while streaming — `message` text is not slash-expanded anyway) instructing the model to read `skill://<name>` (or live `ctx.skills` namespaced `skill://` URI for that skill's matching directory on collisions) and execute workflow with forwarded user arguments. |
| `/showprogress`, `/mred:showprogress` | Deterministic **pure-JS local renderer** reading `.mred/progress.json` in `ctx.cwd` (one-line local render goes into transcript as display-only card via `pi.sendMessage({..., content, display: true, excludeFromContext: true}, { triggerTurn: false })` so it is drawn immediately, never fed to the model on future turns and never starts an LLM call; TUI mode also gets a 1-line `ctx.ui.notify` toast; without `sendMessage` falls back to `ctx.ui.notify` full text; without both prints locally). Never throws when `ctx.ui` is undefined or `getAsyncJobSnapshot` throws (verified in tests). Accepts optional `--path <file>` and `--strict-state`. |
| `/mred:reflect` | Explicit user-invoked reflection prompt (`pi.sendUserMessage` inside handler) asking model to compute/record structured reflection via `ReProgress.py complete` (or `reflect`) and respect the durable-promotion gate. |
| `mred_progress` tool | `pi.registerTool` ToolDefinition (`name`, `label`, `description`, `parameters` from `pi.zod`, `approval: "write"`, `execute(toolCallId, params, signal, onUpdate, ctx)` returning `{ content: [{ type: "text", text }], details }` and `isError: true` on rejected input without touching state file). Actions: `show`/`render`/`list`/`init`/`add`/`set`/`done`/`block`/`complete`/`reflect`. Restricted sessions never admit extension tools (per OMP docs), so subagent workers can always use `python <trusted-workbench>/tools/ReProgress.py ...` via `bash` (also has OS-level cross-process file locking). |

**Adaptive reflection (Feature A) — session-local vs durable global:**
- Explicit trigger only, **no noisy per-turn hooks**: `ReProgress.py complete <id>` marks mission/milestone done AND records structured reflection `{milestone_id, title, lesson, adjustment, worked, wasted, at}`; `done` only changes status without recording a lesson; `ReProgress.py reflect` records reflexive notes for larger stage blocks without closing a milestone. Deliberately avoids `tool_call` hooks (tax every model call and risk fail-closed 30s timeouts) and avoids compaction/transcript-only hooks (see `omp://compaction.md`).
- Why local state file instead of `todo`: OMP `todo` is parent-owned session transcript/cache state not inherited by `task` subagents (`omp://tools/todo.md`), clears its sticky HUD when every task completes, and after compaction relies on model reshown lists; `AGENTS.md` is not inherited by subagents. `.mred/progress.json` lives on disk in project cwd so post-compaction Main, fresh subagents, and next-session invocations read exact roles & remaining deliverables.
- Bounds enforced in code and unit-tested: carried `state["lessons"]` keeps **last 5 lessons**, `lesson` and `adjustment` each collapsed to single line and **clamped to <=300 chars**; rendered recap block has a **hard total cap `MAX_CARRIED_SUMMARY_CHARS = 2500`** (drops oldest entries first); history `state["reflections"]` keeps last **200** records with fields <=300 chars. State writes create `.mred/` if missing, use OS lock file `progress.json.lock` on Python writes and `tempfile` same-dir `.tmp` + fsync + atomic `os.replace` (JS renderer/transactions run synchronously with atomic temp+rename).
- Corrupt JSON policy (identical in Python and JS): missing file returns clean empty state with `percent=0` and `Note: no weighted milestones` without creating any file; corrupt/non-object JSON moves atomically to `<file>.corrupt` (never overwrites existing backups — chooses `.corrupt.2`, `.corrupt.3`, ... using non-overwrite link+unlink) and starts fresh default state with explicit visible `Warning: Corrupt progress state...` line naming backup (exit `0` on `show`). `--strict-state` CLI / `load_state(..., quarantine=False)` / JS `{quarantine: false}` leaves original file byte-for-byte untouched and raises/exits `2` with a clean error (never silent data loss).
- Separation from durable global generalization: Python CLI and JS extension **never** write to `knowledge/` or global OMP config. Only after a lesson is checked to be a generalizable method: dedup-search catalog with `ReKnowledge.py search`, verify `sources` primary URLs return HTTP 200 (HEAD or small ranged GET with TLS verification on), merge via `python tools/Merge-ReKnowledge.py --apply` then run `ReKnowledge.py check` and `Test-ReKnowledge.py` and sync installed plugin `knowledge/entries.jsonl`.

**Python CLI quick reference** (from trusted workbench/plugin root):
```powershell
python tools/ReProgress.py init --goal "Unpack sample validator"
python tools/ReProgress.py add m1 --title "Recover loader IAT groups" --weight 3
python tools/ReProgress.py set m2 --title "Audit lock/handle typing offline" --weight 1 --status active
python tools/ReProgress.py complete m1 --lesson "Audit EAT offline saved VM spin" --adjustment "Continue static grouping before VM" --worked "group adjacency" --waste "wrong CS size"
python tools/ReProgress.py block m2 --reason "need driver IOCTL trace"
python tools/ReProgress.py show --json --path F:/case/work/.mred/progress.json
```
(`--help` on every subcommand documents exact flags; `--path` works both before and after subcommand.)

**Activation and project-local discovery caveats** (from `omp://extension-loading.md`, `omp://skills.md`, `omp://slash-command-internals.md`):
1. **Session start or explicit reload only — no automatic hot-load into running sessions or already-spawned subagents:** OMP imports extension modules and runs factories at session start or explicit plugin/extension reload (`/reload keep` refreshes slash-command state and rebinds settings-governed plugin/extension sources). Already-running sessions and subagents that already started do NOT automatically see new `/mred:*` commands or `mred_progress`. Start a fresh OMP session (recommended) or run explicit plugin/extension reload and verify in autocomplete. Python CLI tools run fresh each process, so `tools/ReProgress.py` updates work immediately on the next command.
2. **Native manifest & `.js` ESM format:** Extension is plain JavaScript ESM `export default function (pi) { ... }` in `extensions/mred.js` (standard `node:fs` / `node:path` imports, zero TypeScript build step; tested under OMP's embedded Bun 1.5.0 and Node v24.21.0). Plugin `package.json` keeps `"name": "mini-red"` and native `"omp": { "extensions": ["./extensions/mred.js"] }` format (deliberately NOT switching manifest to Claude dialect, which changes plugin agent frontmatter model/tool handling); adjacent root `skills/`, `agents/`, and `rules/` remain discovered as before.
3. **Source clone without plugin install:** `<repo>/.omp/extensions/mred.js` is a small re-export bridge re-exporting `../../extensions/mred.js`. OMP's native project extension discovery auto-scans `<cwd>/.omp/extensions/*.js` from the launch directory only (not ancestor walk-up), so launch OMP with working directory equal to `<repo>` and do not pass `--no-extensions` (remember `--no-extensions` still permits explicit `-e` paths). To load from any other working directory without plugin linking, pass CLI `omp --extension F:/path/to/extensions/mred.js` (`-e` works even under `--no-extensions`) or add `extensions: ["F:/path/to/extensions/mred.js"]` in `config.yml` (caution: settings `extensions` arrays REPLACE lower-layer arrays rather than concatenating — include prior entries when overriding `extensions`).
4. **Bridge + plugin co-existence:** Module de-duplication is by absolute path (not realpath), so if project bridge and linked plugin both load in one session, stateless command/tool handlers register identical behavior into per-name Maps (last command, Map-merged tool `mred_progress`, no cross-session mutable module state — every handler reads `.mred/progress.json` fresh from `ctx.cwd`).
5. **Feedback trigger transparency:** `/mred:<skill>` and `/mred:reflect` intentionally call `pi.sendUserMessage` inside their handlers (invokes model to run skill/reflection); `/showprogress` and `/mred:showprogress` call NO `pi.sendUserMessage` and run zero LLM inference locally. No per-turn event hooks are registered anywhere in `extensions/mred.js`.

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
   - Strict offline unit subset (no Hyper-V PowerShell cmdlets, no Hyper-V MCP, no target execution):
     `python tools/Test-ReWorkflow.py --only test_orchestration,test_prompt_rules,test_knowledge,test_minidump_inspect,test_re_progress,test_re_iat_map_audit,test_mred_extension --require-all --output cases/.scratch/offline-unit`
     (also run `python tools/Test-ReKnowledge.py` and `python tools/ReKnowledge.py check`).
   - Caution on unfiltered `python tools/Test-ReWorkflow.py`: its default function list ALWAYS includes `test_hyperv` (PowerShell `Test-ReHyperV.ps1` runs Hyper-V cmdlets `Get-VMHost`/`Get-VM`) and `test_hyperv_mcp` (spawns the Hyper-V MCP wrapper), plus live MCP probes (`test_firecrawl_mcp`, `test_ida_mcp`, `test_vmware_mcp`) when installed. Omit `--live-vm` alone is NOT a non-Hyper-V isolation guarantee; use `--only <comma-separated function names>` to run a verified non-Hyper-V subset (`test_pe_triage`, `test_memory`, `test_vm_reliability` (offline mock/mutex tests), etc.) and save results to a separate `--output` directory so `cases/.scratch/workflow-smoke/` stays intact.
   - Full 32-function gate (requires enabled Hyper-V, network, and GUI): `python tools/Test-ReWorkflow.py --network --gui --live-vm --require-all`.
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
omp plugin link --local --dry-run .\dist\mini-red-2.12.15
omp plugin link --local .\dist\mini-red-2.12.15
```

Use the project folder directly for development, or link the generated release as an OMP plugin. See `docs/PACKAGING.md`.

See `docs/RESEARCH.md` for the primary documentation behind the tool choices and the limits of this local assessment.
