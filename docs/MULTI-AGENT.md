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
