# AI reverse engineering workbench

## Default loop
1. Bind the case to the original artifact SHA-256. Do not execute a target for triage.
2. Read the relevant skill: `investigate-binary`, `game-engine`, `anti-cheat-report`, `reverse-engineering-coding`, `kernel-driver-engineering`, `vm-lab`, `re-knowledge`, `online-research`, or `case-memory`. For every substantial case, read `case-memory`, then run `python tools/re_memory.py --case <case> status` and `python tools/re_memory.py --case <case> resume --recipient <agent>` before delegating or analyzing.
3. Create a small question queue, not a whole-program decompilation queue. Search `re-knowledge` for unfamiliar mechanisms, then use `online-research`/Firecrawl for primary documentation before guessing at APIs, formats, versions, or tool behavior.
4. Resolve libraries, engine metadata, symbols, and known types before reasoning about business logic.
5. Use REA for retained Evidence; use IDA for authoritative static navigation, names, types, and comments.
6. Dynamic work requires an explicit target, experiment card, observation, stop condition, and rollback plan. Anti-debug/bypass analysis follows `investigate-binary`; anti-cheat deliverables use `anti-cheat-report` and the patch manifest. For a program inside a system VM, delegate one live session to `vm-operator` and follow `docs/VM-EXECUTION.md`; require guest output, hashes, debugger events, and cleanup evidence.
7. End every session with a finding ledger, unresolved questions, an exported Evidence bundle, a case-memory checkpoint, and a handoff. Run `python tools/Test-ReMemory.py` for continuity changes. After setup or tool changes, run `python tools/Test-ReWorkflow.py` (add `--network --gui` when those surfaces are in scope) and preserve `cases/.scratch/workflow-smoke/workflow-smoke.json`; do not claim capabilities marked blocked or skipped.

## Stage reflection and knowledge generalization
At every large stage or section of progress (solved root-cause chain, experiment batch milestone, architecture/tooling change):
- Reflect on performance (what worked, turn/cost waste, wrong hypotheses and their cause, parser/tool defects, delegation friction) and on concrete lessons learned.
- Generalize reusable lessons into categorized techniques (scope, `when_to_use`, steps, caveats, cheapest `probe`) and merge them into `knowledge/` via `tools/Merge-ReKnowledge.py` (verified HTTP 200 primary source URLs), sync the installed plugin `knowledge/entries.jsonl`, and pass `tools/ReKnowledge.py check` and `tools/Test-ReKnowledge.py`.
- Turn repeated manual fixes or parser pitfalls into shared tools with regression tests rather than re-deriving ad-hoc scripts per run; update agent prompts/rules/skills when a workflow step caused avoidable error.
- Record the reflection and workflow deltas in `PROJECT_STATE.md` or the case ledger before starting the next stage.
- Persist session-local milestones and bounded reflections with `python tools/ReProgress.py` (`init --goal ...`, `add <id> --title ... --weight ...`, `complete <id> --lesson ... --adjustment ...`, `show`/`list --json`) in tool-managed `.mred/progress.json` (atomic, lock-protected writes; carried recap keeps only the last 5 lessons, <=300 chars each, hard total char cap). Pair `todo` (transient TUI/session list not inherited by subagents) with `ReProgress.py` for cross-compaction/subagent durable goal state. Treat the bar explicitly as a milestone-weighted estimate and always review remaining deliverables.

## Stop-loss hooks and gate boundaries (Mini Red extension)
- Once the Mini Red extension is loaded, passive stop-loss advisories fire on `tool_result` via
  `additionalContext` (repeated failure signatures, repeated identical `read` output, elided read
  summaries, and 429/rate-limit streaks). They never block tools or abort sessions.
- After compaction, bounded progress/lesson notes and a summary `context` line survive via
  `session.compacting` and one-time-per-compaction `before_agent_start` notices without overriding
  base system prompts or nudging on normal turns.
- Hooks do not claim progress, move gates, acquire or release leases, or touch VM locks. Leases
  (`re_memory.py` / `case_acquire`), exclusive VM locks (`re_vm_lock.py`), and milestone entries
  (`ReProgress.py`) are changed only by explicit orchestrator/API calls with owners and tokens.
- Kill switch: set `MRED_HOOKS_DISABLED=1` before session/extension load (or runtime). Audit any
  recorded event list offline with `python tools/ReProgress.py --hook-events-json events.json`.
  State files read by hooks are read-only (never quarantined, backed up or rewritten).

## Long-horizon and parallel work
- `cases/<case>/memory/case.db` is the canonical case coordination/evidence index; OMP Mnemopi is optional and disabled by default. See `docs/MEMORY.md` and `docs/MULTI-AGENT.md` for routing, token limits, handoffs, and ownership.
- Do simple lookups, sequential chains, and shared-state work in the main session. Delegate only independent, bounded, read-heavy or clean-context tasks; default to at most four workers and no nested delegation.
- Give each worker the case path, target hash, exact `handoff_id`, bounded question, seed addresses, exclusions, stop condition, output schema, and disjoint output paths. Do not rely on shared chat context.
- Main opens/switches/closes IDA sessions. Every IDA call includes an explicit database/session ID; do not let a worker redirect another worker's current database.
- Main appends accepted worker claims. Use `case_status` for counts and `case_resume` once for the exact handoff; do not fetch duplicate resume payloads.
- Acquire `idb:<hash>`, `vm:<name>`, `debugger:<session>`, or `patch:<hash>` leases with a unique session/agent owner and token before exclusive work. One writer per IDB and one live VM/debugger owner; release leases during cleanup.
- Use `re_memory.py handoff` with pinned event IDs. A receiver must inspect stale pins and re-verify previous “done” claims against artifacts/tests.
- Run one evidence review per batch, then one discriminating experiment if needed. Do not loop on model debate or repeat a query because its output was large.

<!-- MRED_SUPERVISION_PROTOCOL_V1 -->
## Subagent partial rollups and supervision (v1)
Spec:
[SUBAGENT_SUPERVISION_PROTOCOL.md](docs/SUBAGENT_SUPERVISION_PROTOCOL.md)

Workers with write/bash (turn-1 duty):
- Batch one before heavy work: run ReAgentRollup.py init OUT
  (via python -B); creates ROLLUP.md and partials.json.
- OUT is the worker's own assigned dir only, never root,
  Blood replica.blood/staging, live maps or shared docs.
- Upsert after every batch (locked atomic writes): set ids,
  claims, enums, coverage done/total, fingerprints and next
  probe.
- Five labels only: proven, observed, unproven_partial,
  model_failure, untested; partial labels show exact gaps.
- Never rewrite report scripts in loops with claims
  unwritten.
- Never inflate partial labels to proven for tidy
  formatting.
- Run classify_simulator_stop to route every failure without
  blind edits: without blind stub edits:
  partial dump -> partial_dump_unmapped_pointer; synthetic
  -> synthetic_assumption_only;
  AVX2 INSN_INVALID -> real CPU or Capstone
  decoded_not_executed;
  RDTSC branch -> real TSC or dirty label (no TSC tuning);
  repeat hashes with zero delta -> fix loop guard, not step
  cap;
  monotonic byte/cursor delta -> ONE bounded rate-scaled
  bump;
  VA < 0x10000 -> missing context not NULL bug; Python bug
  -> harness.
- Ground truth: run assert_ground_truth_invariant on >=2
  distinct
  seed_ids with address_space_independent=True and real
  exits,
  same RIP/RAX/writes (tag -12 passes; tag -10 M2 crash
  fails).
  Non-proven labels never land in Blood if rva or IAT map.
- Return <8KB final summary naming ROLLUP.md and
  partials.json.

Read-only workers (no write and no bash): keep tools:
allowlist
intact; never tell them to write or shell. They include the
same
5 labels with evidence in their final answer; Main upserts
them.

Main supervision and cancellation discipline:
- NEVER kill (proc://<agent>/kill) for soft request budget notices
  (soft_request_budget_exceeded), parent tool-count countdowns
  (ignored_parent_tool_count_countdown), slow flex turns, or
  new traces at >200.
- When needing synthesis: first run `validate <dir>` (exit 0
  only),
  read ROLLUP.md and partials.json on disk without
  interrupting,
  consume by confidence label, and send at most ONE
  non-countdown
  steer (persist to existing partials at next batch
  boundary).
- Hard-kill codes: permitted_parent_cancellation_class(code)
  returns True ONLY for safety_boundary_violation (VM/lease
  abuse,
  exec on host, exfil, openai/anthropic after steer),
  shared_resource_conflict (shared Blood/map/VM writes,
  concurrent
  PROJECT_STATE.md/report edits, git add/commit/reset/push,
  colliding into another worker's leased files or catalog
  lane),
  memory_cpu_runaway (over budget bringing host
  OOM/thrashing),
  verified_zero_progress_loop (verified_zero_progress True
  across
  >=3 checks >=180s span; zero content/coverage/proven
  growth;
  request_count ignored), and only sparingly
  hard_budget_envelope_synthesis_rescue_only (near hard
  cutoff,
  in-context-only gains, failed persist steer, <30 calls
  left).
- OMP (omp://tools/task.md:207): task.softRequestBudget
  default 200
  (project .omp/config.yml sets 80);
  task.softRequestBudgetNotice
  wraps advisory messages; OMP force-yields at 1.5 * soft
  itself.
  task.agentSoftRequestBudget overrides per name (0
  disables);
  scout/sonic cap 100 default; reload affects new spawns
  only.
  Never edit global config.yml (~/.omp/agent/config.yml) or
  tree
  model routing without explicit user request.
- Each milestone: run ReProgress reflection + dedup search
  then
  Merge-ReKnowledge apply plus Test-ReKnowledge and
  knowledge check.
- Single owner lane: while workflow fix owns
  entries.jsonl/version,
  Main stages dedup candidates in case notes and merges
  after release.
<!-- /MRED_SUPERVISION_PROTOCOL_V1 -->
## Context and evidence
- Use summary-first analysis and page retained Evidence. Keep large traces, IDBs, dumps, and modules out of chat.
- One question per specialist. Send artifact identity, exact addresses, and constraints; return bounded findings with citations.
- Treat pseudocode as a hypothesis-producing representation. Confirm consequential claims against assembly, metadata, or an observation.
- Use tools for integer conversion, byte encoding, pointer arithmetic, and cryptographic transformations.
- Canonical addresses are `module.dll!0xRVA`. Keep runtime VA and image base separately for live observations.
- A negative result is bounded by the files, addresses, query, threads, time window, and trace coverage searched.

- VEH CALL/RET tracing: never manually push fake returns below trap RSP in VEH context; use exact byte restore plus TF pass-through and clear TF in `#DB` (`tools/ReNativeLoopHookPlan.py`).
- Secondary crash-report uploads or `0xC000001D` logger aborts can hide a thread frozen at saved `rip == 0`; run `tools/ReNativeLoopHookPlan.py --dump <dmp> --json` offline first.

## Coding
Implementation tasks follow `reverse-engineering-coding`. Prototype in `cases/<case>/projects/`; promote validated tools to `projects/`. Drive implementation from a written contract, use real target/oracle tests, and report compile, runtime, negative, and reconciliation results. Driver code must build against the installed WDK and run in the target VM; unpackers must validate reconstructed PEs and behavior.

## Workspace
- Original artifacts: paths recorded in `cases/<case>/manifest.json`; optional copies in `cases/<case>/input/`. Use `tools/Stage-ReCaseInput.ps1` to preserve relative paths and avoid duplicate-basename collisions.
- Analysis databases: `cases/<case>/analysis/`.
- Runtime captures and traces: `cases/<case>/captures/`.
- Case notes, reports, and patches: `cases/<case>/notes/`, `reports/`, `patches/`.
- Prototype code: `cases/<case>/projects/`.
- Temporary work: `cases/.scratch/`.
- Supporting source checkouts: `third_party/`; raw online research: `research/`.
- `cases/` is intentionally gitignored. Never commit proprietary samples, dumps, secrets, or personal data.

## Tool boundaries
- Static sessions: REA + one selected IDA integration. No debugger MCP. Use `tools/RePeTriage.py` for bounded PE triage and `tools/ReKnowledge.py search --query` for compact knowledge discovery.
- Dynamic sessions: x64dbg/WinDbg only after the experiment card exists; the main agent owns live execution.
- Offline trace review: no live debugger required.
- Kernel components: build with the installed WDK; debug with WinDbg/KDNET in a designated target VM. x64dbg is not a kernel debugger.
- Anti-cheat deliverables use `anti-cheat-report`; component analysis, unpacking, process-VM work, and bypass experiments stay in `investigate-binary`. Record each modification and its enabled/disabled state.
- Never allow two agents to run, patch, trace, or close one target concurrently.
- VM work uses `vm-lab` plus the selected control/guest/debugger MCPs in `docs/VM-MCP.md`; a hypervisor connection alone is not guest debugging. For Hyper-V, read `docs/HYPERV-SETUP.md` and run `tools/Test-ReHyperV.ps1` before selecting a VM.
- Run directly in the source tree for development, or from the packaged release. For packaging and plugin installation see `docs/PACKAGING.md`.
- Web lookup order (full rule in `.omp/RULES.md` which subagents also receive): `re-knowledge` catalog and local artifacts first; `web_search` for generic primary-doc gaps with sanitized queries only; on rate/keyless errors fall back to Firecrawl or `online-research` and report provider unavailable.
- Commands and extension: once the Mini Red extension is loaded, `/mred:<skill>` forwards to `skill://<skill>` and `/showprogress` or `/mred:showprogress` renders local progress; `/mred:reflect` requests an explicit milestone reflection. OMP's built-in `/skill:<name>` (`skills.enableSkillCommands`) remains enabled. Extension commands, tools, agents, and skills load at session start or explicit reload (`/reload keep` / plugin reload) — running sessions and already-spawned subagents do not hot-load them.
- Branch and RET epilogue lint: run `tools/ReJccBranchSafety.py` on candidate branch destinations and modeled `flag_ret` results alongside `tools/ReBloodHookAudit.py` before hooking. Jumping straight into an inner epilogue `ret` while skipping `add rsp` / `pop` lets the CPU pop local frame words into RIP, and raw byte scans can hit `0xC3` bytes stored inside immediates.
- CC-skip polarity and JCC recovery: advancing past unknown `0xCC` padding always forces not-taken fallthrough even when predicates (like null structure guards) require a jump on ZF=1. Reconstruct erased conditional branches using exact CC-width matching, same-global literal sibling opcodes, confirmed homologous post-block layout displacements, and compiler merge-label closure together.
- IAT / sentinel / root attribution discipline: blanket RAX=0 stubs fail on handle-returning initialization APIs and surface as C++ `0xE06D7363` exceptions that cannot unwind on stripped unwinding tables; audit native exports with `tools/ReIatMapAudit.py` and decode throw metadata with bounded pack4 layout in `tools/ReRttiMinidump.py`. Keep negative-tag RAX spoofing configurable per exact tag (`tools/ReVehCrashReport.py`) instead of forcing a uniform 1 everywhere, and separate first VEH exceptions from deliberate `TerminateProcess` exit codes and exit-time logger aborts. In hardware breakpoint handlers, gate on input registers and direct call returns so handler API calls cannot skew error codes.
