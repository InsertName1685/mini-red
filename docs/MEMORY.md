# Long-horizon memory and parallel agents

## Decision

The required memory layer is the **case-owned SQLite store** in `tools/re_memory.py` and `tools/re_memory_mcp.py`. OMP's native Mnemopi is optional and disabled by default: the case store already provides the required evidence, handoff, checkpoint, and coordination semantics without a second transcript-retention system. Mnemopi can be enabled separately for conversational recall, but it is not a substitute for immutable evidence or independent agent coordination.

The design borrows useful patterns from primary-source reviews of [OMP memory](https://omp.sh/docs/memory), [Mnemopi](https://github.com/can1357/oh-my-pi/blob/main/docs/mnemosyne-memory-backend.md), [memdex](https://github.com/ChoYugyeong/memdex), and [agent-handoff-memory](https://github.com/JusticeUA/agent-handoff-memory): local SQLite, WAL concurrency, explicit handoffs, versioned/superseding claims, and resource ownership. No third-party memory daemon is required.

## Storage layout

```text
cases/<case>/
├── manifest.json
├── memory/
│   ├── case.db                 # canonical SQLite/WAL store
│   ├── README.md
│   └── checkpoints/
│       ├── static-triage.db    # consistent online backup
│       └── static-triage.json  # SHA-256 + status manifest
├── analysis/                   # function dossiers, exports, IDB metadata
├── captures/                   # traces, dumps, screenshots, logs
├── research/                   # source snapshots + query manifests
├── notes/findings.md            # human-readable projection
└── vm/                         # guest/run/experiment state
```

The database stores structured events and references, not large binary payloads. Every important event can carry evidence IDs, artifact hashes, tags, confidence, status, and a supersession reference.

## Event model

Events are append-only:

- `observation`: directly observed static/runtime fact.
- `finding`: interpretation linked to observations.
- `unknown`: bounded unresolved question and required next probe.
- `decision`: chosen method, ownership, or implementation contract.
- `experiment`: declared runtime/configuration action and outcome.
- `handoff`: durable transfer to another agent/session.
- `checkpoint`: resumable phase boundary.

To correct a claim, append a new event with `supersedes=<old-event-id>`. A handoff pins exact event IDs. `case_resume` resolves those IDs and marks any that have since been superseded as `stale`; it never silently swaps in a newer interpretation.

## Parallel execution

| Work | Parallel? | Coordination |
|---|---:|---|
| Independent web/source research | Yes | Separate actor IDs and source snapshots |
| Read-only IDA/REA queries | Yes, within provider limits | Same artifact hash; no shared mutable annotations |
| IDB renaming/type/comment writes | No | `idb:<sha256>` lease and one integration owner |
| Offline trace/dump review | Yes | Separate output files and evidence refs |
| Live VM/debugger | No per VM | `vm:<vm-name>` lease and `vm-operator` |
| Independent coding modules | Yes | Disjoint files/worktrees and explicit interfaces |
| Shared build/output directory | No | `build:<path>` lease and one integrator |
| Memory appends/recalls | Yes | SQLite WAL, busy timeout, atomic transactions |

A lease is a coordination signal with an expiry and token, not a security boundary. An agent that finds an expired lease must verify that the previous owner is gone before reclaiming the underlying resource.

## Session and compaction protocol

### Start/resume

```powershell
python tools/re_memory.py --case cases/sample-001 status
python tools/re_memory.py --case cases/sample-001 resume
```

Then verify the artifact hash and read only the events needed for the current question. Do not load the entire event history into the model context.

### During work

Append a compact event after each verified finding, failed hypothesis, decision, or experiment. Include the evidence reference and search boundary. Keep raw logs in `captures/` and source pages in `research/`.

### Delegate

Write a handoff with:

- Exact question and scope.
- Completed work and evidence IDs.
- Next action and stopping condition.
- Open questions and known contradictions.
- Pinned event IDs.
- Required resource lease, if any.

The receiving agent starts with `case_resume`, checks stale references, and appends its own actor-labelled results.

### Checkpoint/compaction

```powershell
python tools/re_memory.py --case cases/sample-001 checkpoint --label static-triage
```

The backup uses SQLite's online backup API, so committed WAL content is included. The adjacent manifest hashes the backup. Keep a separate artifact manifest for large files. A checkpoint is a recovery point, not proof that every open question is resolved.

## MCP usage

The project-local `case-memory` server exposes nine tools: `case_init`, `case_append`, `case_recall`, `case_handoff`, `case_resume`, `case_checkpoint`, `case_acquire`, `case_release`, and `case_status`.

The server derives `cases/` from its own project root. `RE_CASE_ROOT` can override it for a controlled test or another workbench. Case paths outside that root are rejected.

## Retention and recovery

- Keep immutable events and checkpoint manifests for the life of the case.
- Use short, evidence-linked summaries for recall; do not repeatedly inject raw transcripts.
- Export a checkpoint before changing tool versions, artifact builds, or ownership.
- After a crash, open the last checkpoint or live DB, run `status`/`resume`, verify hashes, and inspect active leases before resuming.
- Do not copy only `case.db` while writers are active; use `case_checkpoint` so the WAL is included.
- Memory is background knowledge. Current target bytes, runtime observations, and explicit user instructions take precedence over stale memory.

## Verification

`tools/Test-ReMemory.py` performs real concurrent process writes, restart persistence, FTS recall, stale handoff detection, checkpoint hashing, lease contention/release, MCP protocol calls, and case-root boundary tests. `tools/Test-ReWorkflow.py` includes this suite as a workflow gate.
