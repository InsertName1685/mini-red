# Efficient multi-agent reverse engineering

## Decision

The default execution unit is **one main agent with skills**. Subagents are for independent, read-heavy, context-polluting, or clean-context work—not for every task. A subagent is a separate model session with its own context and cost; parallel work is justified only when it improves coverage, correctness, or elapsed time at an acceptable token cost.

The workflow uses **one coordinator, at most four workers, no nested delegation, one writer per shared artifact, and one review pass**. The removed `report-writer` was redundant with the main session and `anti-cheat-report` skill.

## Routing table

| Work | Route | Reason |
|---|---|---|
| One function, xref chain, import, or string lookup | Main | A child would cost more context and coordination than the answer |
| Sequential unpack → OEP → imports → verify | Main or one engineer | Dependencies and shared state make fan-out counterproductive |
| Mechanical extraction over known seeds | `static-scout` | Bounded read-heavy work |
| C++ type/ABI contract across many call sites | `structure-analyst` | Independent type-focused context |
| Large saved trace or dump | `trace-analyst` | Keeps bulky evidence out of the main context |
| Independent external documentation gap | `research-scout` | Firecrawl-only, one question per worker |
| Unpacker implementation with a written contract | `unpacker-engineer` | One project tree and test oracle |
| Driver implementation with a written contract | `kernel-driver-engineer` | One project tree and test matrix |
| Live system VM/debugger | `vm-operator` | Exactly one live owner |
| High-impact claim batch before report/patch | `evidence-reviewer` | Clean-context challenge, once per batch |
| Final synthesis and report | Main + report skill | Full case context and scope decisions stay together |

Do not delegate whole-binary summaries, unresolved shared bugs, IDB writes, or a second agent repeating a query because its output was large. Page the saved artifact instead.

## Assignment contract

Every assignment includes:

```text
case path + artifact SHA-256
exact handoff_id and pinned event IDs
one bounded question and seed module!0xRVA addresses
known facts and exclusions
required database/session ID for IDA calls
stop condition and coverage boundary
output schema and disjoint output path
```

Shared background goes in the batch `context` once. Do not repeat it in every task. A child does not see the coordinator's conversation, so all constraints must be explicit.

Read-only analysts return structured results with `status`, `answer`, `coverage`, `next_probe`, and optional `evidence`/`claims`. Keep results around 1,500 tokens or less; put bulk data in files and pass paths/hashes. Main appends accepted claims to case memory.

## Execution policy

The project `.omp/config.yml` sets:

- `task.maxConcurrency: 4`
- `task.maxRecursionDepth: 1`
- `task.softRequestBudget: 80`
- `task.maxIdleAgents: 8`
- `task.eager: default`
- **Model roles are operator-selected:** agent profiles use `@smol` and `@slow` role aliases (or inherit the session model) and `.omp/config.yml` deliberately does **not** pin any `modelRoles`. Agents use whatever models you set in `modelRoles.smol` / `modelRoles.slow` in `~/.omp/agent/config.yml` (or in gitignored `.omp/config.local.yml`). An optional Fireworks Kimi/DeepSeek preset is provided in `config/model-roles.fireworks.example.yml`—copy it to `.omp/config.local.yml` if you want that mapping.

These are starting limits to calibrate, not universal optima. Do not raise recursion or concurrency without a measured case that needs it.

Note on `task.softRequestBudget`: a soft budget notice is an *advisory wrap-up prompt*, never permission for Main/workers to hard-cancel (`proc://<agent>/kill`) a worker on soft request count, ignored parent tool-count countdowns, slow flex turns, or still-fruitful traces past 200 requests. OMP itself force-stops with partial yield at `1.5 *` resolved soft budget (and project `80` yields a `120` hard cutoff unless `task.agentSoftRequestBudget` overrides). Use turn-1 `ROLLUP.md`/`partials.json` timestamps, hashes, and `ReAgentRollup.py validate` + `detect_verified_zero_progress` to judge progress — see [SUBAGENT_SUPERVISION_PROTOCOL.md](SUBAGENT_SUPERVISION_PROTOCOL.md). Never edit global `~/.omp/agent/config.yml` silently.

### MCP and state ownership

`mcp:` is scoped per agent. `tools:` does not remove MCP tools. Static scouts see only `ida` and `case-memory`; research scouts see only `firecrawl`; the default VM operator sees `case-memory` and `hyperv-console`. Use a separate VMware profile when that backend is needed.

Main opens, switches, and closes IDA sessions. Every IDA call includes an explicit database/session ID. Parallel reasoning is preferred over parallel IDA queries; do not let one worker's `idalib_open`/`idalib_switch` redirect another worker's current binding.

Use `<session>/<agent>` as the lease owner. An active lease requires the same owner **and token** for renewal; two workers with the same display name cannot both acquire it. Release in `finally`.

### Result and review flow

```text
Main question queue
  → independent bounded workers
  → Main validates hashes/RVAs/evidence
  → one evidence-reviewer pass
  → one discriminating experiment if needed
  → Main synthesis, memory checkpoint, and handoff
```

The reviewer receives claims and evidence pointers, not the analyst's reasoning. Group support by origin: IDA pseudocode, a REA summary, and a scout paraphrase of the same bytes are one source, not three independent proofs. A second model agreeing is not an execution oracle.

## Token and latency controls

- Use summary-first REA/IDA views and retained Evidence IDs; never dump whole programs or traces into prompts.
- Use `case_status` for counts and `case_resume` once for the exact handoff. Resume returns each pinned event once.
- Reuse an existing agent for follow-ups instead of spawning a new context.
- Keep `AGENTS.md` short; occasional workflows live in skills. Do not put CLI-only instructions in inherited `RULES.md` for agents without a shell.
- Use your configured fast model (`@smol` role) for extraction and retrieval scouting (`research-scout`, `static-scout` use `@smol`), a stronger reasoning model (`@slow` role) for ambiguous reasoning/synthesis/review (`structure-analyst`, `knowledge-curator`, `unpacker-engineer`, `evidence-reviewer` use `@slow`), and one independent review only for high-impact claims. You choose which provider/model fills each role.
- Check the resolved model in each task result. A host task runner or operator `task.agentModelOverrides` may override agent role aliases; never claim a specific model ran unless the task result names that exact resolved model.
- Do not run setup/doctor commands before every investigation. Run them after installation or a reported integration failure.
- Do not repeat a failed call unchanged. Change the query, page the retained result, or record a blocker.
- Run tests once at the join, not independently in every worker unless a task has a scoped fast check.

### Host memory budgets for parallel workers (hard requirement)

Parallel offline workers share RAM and pagefile commit with the live hypervisor, guest RAM, debuggers, and IDA. An unconstrained worker can OOM the host or starve a VM rollback/monitor even though its write scope is disjoint.

- Budget: **< 1 GB peak RSS per worker Python process** (use `< 800 MB` when a Hyper-V VM is executing). Put this numeric cap explicitly in the batch `context` or task prompt whenever workers run concurrently with VM/debugger jobs — `PROJECT_STATE.md` prose is not visible to fresh subagents.
- Use `mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)` for images, `clean_text` blobs, and `.dmp` files (never `Path.read_bytes()` on >50 MB artifacts); slice small windows (`mm[o:o+64]`) and store int offsets in `array.array('I')`, never multi-million-element `list[tuple]`/`dict` indexes.
- **Capstone 5.x trap:** `Cs.disasm_iter(buf, addr)` with `md.detail = True` over a whole multi-MB `.text` accumulates leaked/retained `cs_insn` detail allocations across millions of instructions (observed **17 GB RSS** on a single 110 MB `.text` sweep). Prefer `mmap.find(b'\xff\x15', pos)` / `mm.find` C-level pattern scans followed by `md.disasm(mm[i:i+256], va, count=80)` on small local windows (reusing one `Cs` instance; keep windows small and bounded), and verify instruction boundaries rather than sweeping `disasm_iter(detail=True)` over full `.text`.
- Pre-flight before heavy jobs via `ctypes` `GlobalMemoryStatusEx`: require `ullAvailPageFile > 3 GB` and `ullAvailPhys > 2 GB`. If host `AvailCommit` drops below 2 GB, Main must immediately identify and terminate the runaway worker child (`os.kill(pid, SIGTERM)` on Windows terminates the process) and message that worker via `agent://<id>` to stop and switch strategy — do not let a live VM run lose its rollback shell.
- Minidump `Memory64List` note for dump-mining workers: `ThreadListStream` (`3`) `Stack.Memory.Rva` is often `0` when stack pages live in `Memory64ListStream` (`9`) — read stack bytes by virtual address (`StartOfMemoryRange` / `CONTEXT.Rsp`) from the stream-9 ranges, and treat stream `4` as `ModuleListStream` and stream `7` as `SystemInfoStream` (not memory lists).

## Bounded milestone progress, stage reflection, and workflow stress points (fixed vs deferred)

Keep all existing hard rules and host-memory budget rules above intact (`AGENTS.md` context files like root `AGENTS.md` are NOT injected into task subagents — subagents receive `RULES.md` sticky rules plus agent frontmatter/prompt and task context; verified from `omp://context-files.md`).

- **Shared rules live in `.omp/RULES.md`:** `web_search` catalog-first/confidential-query/graceful-fallback rules, sloppy-edit `@@:rep` grammar rule and reuse of tested binary tools (`ReMinidumpInspect.py`, `ReIatMapAudit.py`, etc.), and `task.maxRecursionDepth=1` depth/read-selector rules reach subagents through `RULES@project` rather than `AGENTS.md`. All 9 shipped `.omp/agents/*.md` `tools:` allowlists include `web_search` exactly once (tested in `test_orchestration`). Evidence-first / offline roles still prioritize local evidence and catalog first and keep proprietary identifiers out of public search strings.
- **Session-local reflection vs durable global knowledge:** Reflect only after an explicit milestone or large-section boundary (e.g. `tools/ReProgress.py complete <id> --lesson ... --adjustment ...`, or explicit `/mred:reflect`). Keep what worked, wasted turns, parser/tool defects, and concrete strategy adjustments in `.mred/progress.json` with hard caps: last 5 carried lessons, <=300 chars per field, hard 2500-char rendered recap cap. `ReProgress.py` never touches `knowledge/`; durable promotion goes only to generalizable techniques via dedup search (`ReKnowledge.py search`), verified HTTP-200 primary `sources`, `Merge-ReKnowledge.py --apply`, `ReKnowledge.py check` and `Test-ReKnowledge.py`. Noisy per-turn `tool_call` hooks and `AGENTS.md` prose recording both underperform durable on-disk state across compaction in subagents.
- **Progress display (`/showprogress`, `/mred:showprogress`):** Pure-JS deterministic renderer of `.mred/progress.json` (cross-checked byte-for-byte with Python `ReProgress.py`), fixed 20-block bar always explicitly labelled `milestone-weighted estimate` plus counts, elapsed and weight-sorted concrete `Remaining deliverables`. Grounded in subgoal partial-progress ideas (AgentBoard `progress rate` ≠ goal success rate) and long-task reliability limits (METR 50% time horizon, catalog entries `agentboard-progress-rate-partial-subgoal-metric` and `metr-time-horizon-long-task-reliability-limits`).
- **Parallelism overhead grounding:** MAST taxonomy (catalog entry `multi-agent-mast-overhead-and-delegation-gates`) explains recurring subagent failures in system design/spec specialization, inter-agent misalignment at handoffs, and task verification (premature done or unverified claims); Anthropic research fitted fan-out spends ~4x single-agent tokens and ~15x chat tokens on their research workload — do simple lookups/sequential edits in Main, and put exact handoff/address/disjoint paths into `context`/task briefs.

### Observed bottlenecks: fixed vs deferred summary (with measured numbers)

| Bottleneck | Status & concrete fix | Measurement / why |
|---|---|---|
| Edit calls failing from missing `@@:rep` (~6 failed `edit` calls reported) and ad-hoc inline Python minidump parser bugs (~8 debug turns) | **Fixed (rules + tested tools, no forced hook tax)** — explicit grammar rule in `.omp/RULES.md` (sticky and inherited by workers) + tested tools `ReMinidumpInspect.py`, `ReMinidumpScan.py`, `RePeFromDump.py`, `RePeTriage.py` documented in rules and `trace-analyst.md` prompt. All existing `ReMinidumpInspect.py` APIs and tests untouched and passing. | A tool-side extension `tool_call` veto hook on sloppy edit strings was **deferred**: `edit.mode` is configurable (`sloppy`, `hashline`, `apply_patch`, `magic`, etc.), regex rewriting may fail fail-closed on valid ASTs, and each hook runs on every model tool call. Rule + tested CLIs are deterministic and zero per-turn latency cost. |
| Expensive ~3.5-min live VM round trips on mis-mapped IAT procs | **Fixed offline via `tools/ReIatMapAudit.py`** — pure stdlib EAT parser plus optional `pefile`; mock EAT overrides so tests never require DLLs; group ranges/DLL labels (`group_cross_dll` warnings by default / hard error with `--strict-groups`); same-DLL disjoint splits warnings (`dll_split_groups`); duplicate slots/repeated procs preserved (`multi_slot_same_proc`, `duplicate_slot_conflict`); call-site context rules for `0x1F0001` vs `0x1F0003`, `CloseHandle` double-close/use-after-close, `ReleaseSemaphore` on mutex handle, `CloseHandle` vs `ReleaseMutex` confusion, `factory_unmapped_slot` on unmapped/skipped CreateMutexW, SRWLOCK (8B/4B) vs CS (40B/24B) size, CV adjacency note, `InitCS` consumer mismatch, and `HIGH_RISK_APIS` advisory table. | Exited codes documented & tested: `0` clean/warnings, `1` hard findings, `2` input usage error. Bonus early live-VM execution typing check (hypervisor-side inspect before guest memory mutation) deferred to live `vm-operator` policy because offline checks + single-owner schema already avoid wrong-handle guest calls without extending VM lock contention. |
| Subagent depth (`task.maxRecursionDepth=1`) & `read` summarize elisions | **Fixed via concise rules in `.omp/RULES.md` (and inherited Set):** depth-1 workers are told `task` is stripped and to batch own independent tool calls in one turn; readers told to pass explicit selectors `path:40-120` / `:raw`. Docs verified (`omp://task-agent-discovery.md` depth semantics and `omp://tools/read.md` summary guards/selector bypass). | Universal `read-summarize: false` frontmatter across all agents was **deferred**: `omp://tools/read.md` shows structural summaries help small-context scouts explore giant code files (files <100 lines & prose are already unsummarized by default); explicit `:N-M` selectors bypass summaries on the exact code sections agents actually need without disabling exploration overviews everywhere. Adjacent selector-safe shared rules are ~300B in `RULES.md` rather than a doctrine rewrite. |
| `AGENTS.md`, `RULES.md`, skills, and per-agent prompt bloat | **Measured minimal consolidation implemented & tested:** (1) stopping sticky `.omp/RULES.md` double-injection in source repo checkout by `disabledExtensions: ["rule:re-workbench"]` (renamed keys `RULES@project` vs plugin `re-workbench` bypass name-dedup); (2) putting all worker-visible rules solely in `RULES.md` instead of duplicating eight agent prompts. Test `test_prompt_rules` locks in critical phrases and standing reflection rules. | Measured sizes/bytes are recorded under `evidence.file_sizes` of `test_prompt_rules` and fresh `render-system -p` runs from the build script (see `docs/PACKAGING.md`). Skills (`SKILL.md` bundles ~39 KB total) are **not** system-prompt payloads — only one-line name+description listings load (`<skills>` block measured ~2.8 KB). Per-agent output schemas in the 8 sibling files do not sum into a single session (~100B each in its own worker), and body prompts contain domain nuances: trimming them wholesale was **deferred** as high risk for negligible per-request savings. |

## Stop-loss hooks vs orchestrator gates and leases

Mini Red's extension (`extensions/mred.js`) now registers bounded stop-loss and post-compaction context hooks (`tool_result`, `before_agent_start`, `session_compact`, `session_clear`, and `session.compacting`). It deliberately **does not** hook `tool_call` (zero pre-execution veto on tool batches) or `session_stop` (zero continuation loops), which matches upstream `extension-loading`/event semantics and keeps streaming and prompt-cache prefixes safe.

Honest boundary between hook advisories and real gates/state:

| Mechanism | Real owner / lock contract (verified in code) | What extension hooks do (and do NOT do) |
|---|---|---|
| Case-memory leases (`tools/re_memory.py`, `mcp__case_memory_*`) | SQLite `leases` table in `case.db`; `acquire` rejects if unexpired row requires a different owner token (`active lease requires its owner token`), `release` deletes only exact `(resource, owner, token)`. | Only flags `lock_or_lease` error text passively after 3 failed results in last 5 with static owner/status advice. Never touches `case.db`, never calls `acquire`/`release`, never advances claim/evidence statuses. |
| VM single-owner locks (`tools/re_vm_lock.py`) | Atomic create-only `O_CREAT \| O_EXCL` lockfile per VM under `lab/locks/<vm>/<vm>.lock`, recording `owner`, `token`, `pid`, and process creation time; stale locks only reclaimed once owning PID is provably gone or its PID is reused. | Never creates, deletes, or reclaims lockfiles, never kills processes, never starts/checks out VMs or runs Hyper-V cmdlets. |
| Evidence/review gates and claim status | Advanced only by orchestrator/case API calls after reviewed Evidence (`case_append`, `case_checkpoint`, experiment cards in `re_memory.py`). | Never marks milestones `done`, never posts case claims, never injects messages with `sendUserMessage` / `sendMessage`. All tool feedback uses passive `tool_result.additionalContext` (delivered by host even when `event.isError === true`) and stays within per-signature and per-episode nudge caps. |
| Session local milestone lessons | `tools/ReProgress.py` (`complete`, `reflect`): OS advisory `.lock` + `msvcrt.locking`/`flock` + same-dir temp `os.replace`. | Hooks only *read* `.mred/progress.json` with `loadProgressData(..., { quarantine: false })` (missing/invalid file -> `null`, zero throws). Never move or write `.mred/` files. |
| Context across compaction | Verified `omp://compaction.md` and `extension` runner source: `before_agent_start` returned messages become `custom` messages appended after the user batch (prefix unchanged, `display: false`); `custom_message` entries after `firstKeptEntryId` survive rebuild; earlier ones are summarized unless projected. `session.compacting` `context` arrays concatenate across extensions into `<additional-context>` (never replace base summarizer `prompt`). | On `session_compact` (committed boundary, notified entry ID dedup — never on aborted/failed compaction), prepends at most one bounded `<mini-red-context>` message on next `before_agent_start` prompt with `reason === "prompt"` (skips `reason === "revive"`). Pre-compact `session.compacting` adds one bounded string of goal/remaining/lessons recap instead of replacing prompts. Never overrides `systemPrompt` (preventing host base-change retry loops). |

**Cost and isolation properties:**
- **Per-session memory:** `mredWorkflowExtension(pi)` is called once per session context (OMP docs confirm factories rebind for subagents). All counters/cooldown maps live in that session's closure (bounded max 256–512 keys FIFO eviction), so 8 concurrent subagents sharing a workbench never share or corrupt read-repeat or failure counters, and parallel tool batches never race on `.mred/` files.
- **Cost on normal turns:** failure/read bookkeeping is pure in-memory O(1) hashing (read fingerprint hashes byte length + first/last 32 KiB, never re-reading whole files on disk). `before_agent_start` returns `undefined` and performs **zero filesystem I/O** unless a compaction is queued or a prior injection armed state-refresh tracking. `before_agent_start` also skips non-prompt reasons (`revive`, wake). `session_before_compact` is NOT used (it is a 30s cancelable pre-event gate; `session.compacting` / `session_compact` cover default compaction context safely without cancel risk).
- **Security hygiene:** `additionalContext` is trusted-priority context per `omp://hooks.md`, so hooks **never** copy raw error output, command strings, or file text back into `additionalContext` — only handler-authored text is put there. Only static remediation templates, tool names matching `[A-Za-z0-9_.:-]{1,64}`, numeric counts, and a stripped `[A-Za-z0-9_./:\\-]` path summary (max 88 chars) are emitted, each nudge hard-capped at 1300 characters.
- **Disable & pure replay:** set `MRED_HOOKS_DISABLED=1` (or `"true"`) to skip hook registration and disable runtime logic. Replay recorded event JSON/JSONL offline with `python tools/ReProgress.py --hook-events-json events.json` (alias `--hook-events` or `hook-events <file>`): it calls pure `ReHookEvents.evaluate_events`, opens progress state only if explicitly ordered via `--path`/`progress`/`progressPath`, reads it strictly with `quarantine=False`, and exits 2 on invalid JSON or corrupt state without moving or modifying a single byte.

## Measurement

Use `evals/README.md` to compare single-agent and routed execution on the same known-answer questions. Record:

- Correct claims and false “observed” claims.
- Total tokens including children, elapsed time, and model used.
- Duplicate IDA/research queries.
- Lease conflicts and stale handoff references.
- Coverage and unresolved questions.

Keep a route only if it improves correctness or reduces elapsed time at a token cost you accept. Multi-agent agreement alone is not a success metric.

## Sources

- [OMP subagents](https://omp.sh/docs/subagents), [authoring](https://omp.sh/docs/subagent-authoring), [context/compaction](https://omp.sh/docs/context), and [agent discovery/MCP scoping](https://github.com/can1357/oh-my-pi/blob/main/docs/task-agent-discovery.md).
- [Anthropic: when and how to use multi-agent systems](https://claude.com/resources/articles/building-multi-agent-systems-when-and-how-to-use-them) and [folding subagents into the main loop](https://claude.com/resources/articles/building-agents-when-to-fold-subagents-into-your-main-agent-loop): delegation can multiply tokens; skills and one loop are often better.
- [Anthropic: multi-agent research system](https://www.anthropic.com/engineering/multi-agent-research-system): small parallel teams, precise briefs, artifact references.
- [Cognition: multi-agents working](https://cognition.com/blog/multi-agents-working): single-threaded writes and independent review.
- [RARE-Bench](https://arxiv.org/abs/2607.12507): group evidence by binary origin rather than counting repeated representations as independent support.
- [CooperBench](https://arxiv.org/abs/2601.13295): cooperation can underperform a single agent on conflicting coding tasks.
- [Kim et al., scaling agent systems](https://arxiv.org/abs/2512.08296): decomposable versus sequential task tradeoffs; avoid treating a trace metric as a universal failure rate.
- [Reflexion (Shinn et al.)](https://arxiv.org/abs/2303.11366): verbal reflection kept in episodic memory buffer influences subsequent trials (catalog `reflexion-episodic-verbal-feedback-buffer`).
- [AgentBoard](https://arxiv.org/abs/2401.13178): fine-grained subgoal progress rate distinct from final success rate (catalog `agentboard-progress-rate-partial-subgoal-metric`).
- [METR time-horizon methodology](https://arxiv.org/abs/2503.14499): 50%-task-completion time horizon and long-task completion success limits (catalog `metr-time-horizon-long-task-reliability-limits`).
- [MAST — Why Do Multi-Agent LLM Systems Fail?](https://arxiv.org/abs/2503.13657): 14 failure modes in 3 categories across 1600+ traces, alongside [Anthropic multi-agent research](https://www.anthropic.com/engineering/multi-agent-research-system) (4×/15× token multipliers on research tasks; catalog `multi-agent-mast-overhead-and-delegation-gates`).
