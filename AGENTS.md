# AI reverse engineering workbench

## Default loop
1. Bind the case to the original artifact SHA-256. Do not execute a target for triage.
2. Read the relevant skill: `investigate-binary`, `game-engine`, `anti-cheat-report`, `reverse-engineering-coding`, `kernel-driver-engineering`, `vm-lab`, `re-knowledge`, `online-research`, or `case-memory`. For every substantial case, read `case-memory`, then run `python tools/re_memory.py --case <case> status` and `python tools/re_memory.py --case <case> resume --recipient <agent>` before delegating or analyzing.
3. Create a small question queue, not a whole-program decompilation queue. Search `re-knowledge` for unfamiliar mechanisms, then use `online-research`/Firecrawl for primary documentation before guessing at APIs, formats, versions, or tool behavior.
4. Resolve libraries, engine metadata, symbols, and known types before reasoning about business logic.
5. Use REA for retained Evidence; use IDA for authoritative static navigation, names, types, and comments.
6. Dynamic work requires an explicit target, experiment card, observation, stop condition, and rollback plan. Anti-debug/bypass analysis follows `investigate-binary`; anti-cheat deliverables use `anti-cheat-report` and the patch manifest. For a program inside a system VM, delegate one live session to `vm-operator` and follow `docs/VM-EXECUTION.md`; require guest output, hashes, debugger events, and cleanup evidence.
7. End every session with a finding ledger, unresolved questions, an exported Evidence bundle, a case-memory checkpoint, and a handoff. Run `python tools/Test-ReMemory.py` for continuity changes. After setup or tool changes, run `python tools/Test-ReWorkflow.py` (add `--network --gui` when those surfaces are in scope) and preserve `cases/.scratch/workflow-smoke/workflow-smoke.json`; do not claim capabilities marked blocked or skipped.

## Long-horizon and parallel work
- `cases/<case>/memory/case.db` is the canonical case coordination/evidence index; OMP Mnemopi is optional and disabled by default. See `docs/MEMORY.md` and `docs/MULTI-AGENT.md` for routing, token limits, handoffs, and ownership.
- Do simple lookups, sequential chains, and shared-state work in the main session. Delegate only independent, bounded, read-heavy or clean-context tasks; default to at most four workers and no nested delegation.
- Give each worker the case path, target hash, exact `handoff_id`, bounded question, seed addresses, exclusions, stop condition, output schema, and disjoint output paths. Do not rely on shared chat context.
- Main opens/switches/closes IDA sessions. Every IDA call includes an explicit database/session ID; do not let a worker redirect another worker's current database.
- Main appends accepted worker claims. Use `case_status` for counts and `case_resume` once for the exact handoff; do not fetch duplicate resume payloads.
- Acquire `idb:<hash>`, `vm:<name>`, `debugger:<session>`, or `patch:<hash>` leases with a unique session/agent owner and token before exclusive work. One writer per IDB and one live VM/debugger owner; release leases during cleanup.
- Use `re_memory.py handoff` with pinned event IDs. A receiver must inspect stale pins and re-verify previous “done” claims against artifacts/tests.
- Run one evidence review per batch, then one discriminating experiment if needed. Do not loop on model debate or repeat a query because its output was large.

## Context and evidence
- Use summary-first analysis and page retained Evidence. Keep large traces, IDBs, dumps, and modules out of chat.
- One question per specialist. Send artifact identity, exact addresses, and constraints; return bounded findings with citations.
- Treat pseudocode as a hypothesis-producing representation. Confirm consequential claims against assembly, metadata, or an observation.
- Use tools for integer conversion, byte encoding, pointer arithmetic, and cryptographic transformations.
- Canonical addresses are `module.dll!0xRVA`. Keep runtime VA and image base separately for live observations.
- A negative result is bounded by the files, addresses, query, threads, time window, and trace coverage searched.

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
