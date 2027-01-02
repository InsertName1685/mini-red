---
name: case-memory
description: Durable evidence, checkpoints, handoffs, and parallel-agent coordination for long-horizon reverse-engineering cases. Use when resuming a case, delegating work, storing findings, or coordinating shared IDBs, VMs, debuggers, and builds.
---

# Case memory and continuity

Use the case-owned SQLite store for durable project state. It is separate from chat context and OMP conversation-memory backends. Mnemopi is optional and disabled by default in this project; the case database is the authoritative evidence and parallel-coordination ledger.

## Required loop

1. At case start, run `python tools/re_memory.py --case cases/<case> status` and `resume` to recover the latest handoff.
2. Append observations, findings, unknowns, decisions, and experiment outcomes with stable actor IDs and evidence references.
3. Before delegating, write a handoff containing the exact question, completed work, next steps, open questions, and pinned event IDs.
4. Acquire a lease before exclusive access to an IDB, VM, debugger, or shared build directory. Release it in `finally`.
5. Checkpoint after each meaningful phase, before context compaction, and before a risky runtime/configuration change.
6. On resume, re-read stale pinned references and verify artifact SHA-256 before acting on old conclusions.

## MCP interface

The project-local `case-memory` MCP exposes:

- `case_init`, `case_append`, `case_recall`, `case_status`
- `case_handoff`, `case_resume`, `case_checkpoint`
- `case_acquire`, `case_release`

Use the same case name and a unique actor/owner identity in every parallel session. The MCP server confines case paths to the workbench `cases` root.

## CLI equivalents

```powershell
python tools/re_memory.py --case cases/sample-001 status
python tools/re_memory.py --case cases/sample-001 recall --query "module.dll!0x14001230"
python tools/re_memory.py --case cases/sample-001 handoff --actor scout-a --recipient agent-b --summary "Checker located" --next "Trace the indirect handler" --ref ev_<id>
python tools/re_memory.py --case cases/sample-001 resume --recipient agent-b
python tools/re_memory.py --case cases/sample-001 checkpoint --label static-triage
```

## Parallel-agent rules

- Research, read-only static scouts, and offline trace reviewers can run concurrently.
- One writer per IDA database; one owner per live VM/debugger; one integrator per shared source/build tree.
- Agents communicate through handoffs and evidence IDs, not assumptions about another agent's chat context.
- Events are append-only. Correct a claim by appending a superseding event, never by rewriting history.
- `case_recall` / `recall` uses prefix matching and excludes superseded events by default so corrected facts do not compete with stale ones. Pass `include_superseded: true` (`--include-superseded` on CLI) to audit history; items carry `stale` and `superseded_by`. Binary identity hashes in events are still untrusted until cross-checked against the case's `manifest.json`.
- A handoff pins exact event versions. A stale reference is a prompt to re-read, not silently substitute the newest claim.
- SQLite WAL permits concurrent readers/writers; it does not make an IDB or live debugger safe for concurrent mutation.
- Keep large binaries/traces outside the database. Store their paths, hashes, coverage, and evidence references.

## Checkpoint contents

`memory/checkpoints/<label>.db` is a consistent SQLite backup. The adjacent JSON manifest records its SHA-256, event ID, timestamp, and status snapshot. Export large artifacts separately and record their hashes in the case manifest.

## Projects outside the workbench (`RE_CASE_ROOT`)

Both `re_memory.py` and `re_memory_mcp.py` confine cases to `RE_CASE_ROOT` (default `<workbench>/cases`). When the user places a long-horizon project outside the workbench (for example under `D:\re-projects\<project>`, so its `memory/case.db` lives at `<project>/memory/case.db`):

- CLI calls: pass `RE_CASE_ROOT` in the process environment (e.g., `env={"RE_CASE_ROOT": "D:/re-projects"}`) and `--case <project>` (case directory name relative to root, not an absolute path). Verify with `status` and record the returned `database` path in `manifest.json`.
- Session MCP for all subagents: mount/replace session-scoped `case-memory` with that root:
  `o2ctl mcp mount case-memory --replace --env RE_CASE_ROOT=D:/re-projects -- python <workbench>/tools/re_memory_mcp.py`
  Use forward slashes on Windows (backslashes in bash JSON/argv get mangled). Subagents whose frontmatter declares `mcp: case-memory` share the session MCP manager, so they immediately use the remounted `case-memory` root—verify once with a real `case_append` and read-back `case_recall`. Do NOT edit global `mcp.json` for one project; `/mcp reload` in a new shell or removing the session override restores default root.
- Alongside `case.db`, maintain a human-readable `<project>/PROJECT_STATE.md` (goals, verified hashes/paths, working build commands, current phase, completed phases with artifact paths, open blockers/failed attempts never to retry blindly, next concrete steps) and `<project>/WORKFLOW-CHANGELOG.md` (workflow defects found and fixes applied). Update both at every phase boundary and before compaction—they are Main's compaction-proof re-entry point together with `case_resume`.

## Verification

Run `python tools/Test-ReMemory.py` after changing the store, MCP adapter, or coordination rules. It tests concurrent process writers, restart persistence, stale handoffs, checkpoint hashes, lease contention, MCP calls, and path-boundary rejection.

<!-- MRED_SKILL_SUPERVISION_NOTE_V1 -->
## Subagent partial rollups versus `case.db` handoffs

Spec: `docs/SUBAGENT_SUPERVISION_PROTOCOL.md` and `tools/ReAgentRollup.py` (`AGENTS.md` / `.omp/RULES.md` normal parent rules).
`case.db` is the authoritative accepted claims/leases ledger; `partials.json` + `ROLLUP.md` files act as the lost-update-proof,
pre-consolidation buffer on worker disk between long trace experiments and official `case.db` `case_append` synthesis:

- Workers (with `write` or `bash`) write `ReAgentRollup.py init` into their **own** disjoint `out_dir` turn 1 (never `memory/case.db*`
  files and never shared Blood live staging) and `upsert` after each batch with the exact sequence
  `proven` / `observed` / `unproven_partial` / `model_failure` / `untested`. `case.db` records only reviewed, integrity-checked claims:
  lift `proven` records backed by artifacts; label `observed` properly as single observations via type/tag; never upload
  `unproven_partial` or `model_failure` into case findings as verified target truth or Blood `if rva` / IAT map promotions.
- Concurrency safety matters in both layers: `ReAgentRollup.py` needs atomic temp-rename plus lock discipline (because bare
  `os.replace` around an unlocked read-modify-write drops records across simultaneous writers — case.db WAL serializes its own writers
  via leases/transactions, never bypass case leases or open file handles concurrently). Run `validate <out_dir>` before `case_append`.
- Main must NOT hard-kill workers over soft request budget (`soft_request_budget_exceeded`), ignored parent tool-count countdowns
  (`ignored_parent_tool_count_countdown`), slow flex turn latency or continued active microtraces past 200 requests. Default supervision:
  run `ReAgentRollup.py validate <out_dir>`, open `ROLLUP.md` and `partials.json` off disk non-blockingly and consume per class, or send
  at most ONE non-countdown steer ("upsert existing partials before next batch"). Never hold/release another agent's leases from guessing.
- Only hard kill on allowlisted codes from `permitted_parent_cancellation_class`: `safety_boundary_violation`, `shared_resource_conflict`
  (includes concurrent writes into shared VM/Blood/owned file assignments — acquire `owner`+`token` lease in `case.db` first!), `memory_cpu_runaway`,
  `verified_zero_progress_loop` (only after `detect_verified_zero_progress` returns True over >=3 snapshots >=180s real span, ignoring counters),
  and rare `hard_budget_envelope_synthesis_rescue_only` rescue right near OMP `1.5 * task.softRequestBudget` forced cutoff itself.
  Release all leases and close handles in `finally` during normal returns (`case.db` checkpoints + handoffs); cap any summary `<8KB`.
<!-- /MRED_SKILL_SUPERVISION_NOTE_V1 -->
