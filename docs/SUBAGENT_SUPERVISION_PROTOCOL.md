# Subagent Supervision and Partial Synthesis Protocol

Canonical rules and failure-fingerprint routing for long-running subagents in Mini Red (`ReAgentRollup.py` stdlib helper + `AGENTS.md` + `.omp/RULES.md` + role prompt blocks). Subagents inherit `.omp/RULES.md`, **not** root `AGENTS.md`.

## Why this protocol exists (field lessons from long-horizon subagent runs)

Observed failures when long flex subagents ran Python emulation or report composition work:

- Orchestrators misused OMP's advisory soft request budget as a kill deadline, sending canned countdown orders to long-running workers and hard-killing them when request counts crossed a threshold even though the workers were responding to the countdowns rather than working in zero-progress loops.
- The proxy "ignored a parent's canned deadline = unproductive" proved false: late micro-traces already persisted to disk contained clean cross-seed proof facts later promoted into a verified emulator, while killing interrupted consolidation because the supervisor judged request counts instead of artifacts.
- Long-running emulator workers had real stop fingerprints that needed routing rather than endless emulator tweaks: partial minidump missing pages, AVX2 `vinsertf128` invalid instruction, a long `ror`/`imul` cycle with output bytes written, `0x30` null-band offset deref from unseeded context registers, local script bugs, and `rdtsc` constants feeding opaque `shl/ror/or/imul/add` and `bt` branch predicates.
- Dump/log census workers produced valid large string JSON, stack-text context, probe details and clean manifests over many minidumps, then burned requests expanding Markdown report scripts instead of updating a small honest `ROLLUP.md` (proven / observed / unproven_partial) and finishing.
- Report-generator workers repeatedly rewrote composer scripts (73 KB -> 25 KB), at one point leaving an `IndentationError` and attempting a nonexistent method after changing function names across fragments, consuming 133..150 requests without a verified report. Root cause: rewriting whole generators and breaking method contracts instead of atomically upserting derived records.

## Authoritative OMP budget facts and user-owned config knobs

Verified against `omp://tools/task.md`, `## Limits & Caps` -> bullet **line 207** ("Soft request budget"):

- `task.softRequestBudget` defaults to **200** requests when unset (`0` disables). Because `.omp/config.yml`
  in this project sets `task.softRequestBudget: 80`, project runs use **80** unless operator overrides it.
- Crossing the soft budget injects an advisory wrap-up notice when `task.softRequestBudgetNotice` is enabled.
  It is a **prompt-level advisory**, not an external stop mechanism.
- At **`1.5 * resolved_soft_budget`** the run is force-stopped by OMP itself to yield partial findings
  (`1.5 * 200 = 300` at OMP default 200; `1.5 * 80 = 120` at project `80` unless overridden).
  That forced-yield is OMP's native backstop — supervisors do not need to simulate an earlier hard kill.
- Bundled `scout`/`sonic` cap default at 100 (settings can lower that cap, not raise it). An exact-agent-name
  entry in `task.agentSoftRequestBudget` (example `lead: 400`) replaces both for that agent in either direction;
  `0` inside `task.agentSoftRequestBudget` disables its budget guard.
- Settings changes apply to newly spawned children, not an already-running session's settings snapshot
  (see `omp://tools/task.md` Flow step 12: child gets an isolated settings snapshot at spawn).

Global `~/.omp/agent/config.yml` belongs to the user: **never silently edit global `config.yml`** without explicit user request. Never set Anthropic or OpenAI model overrides in role frontmatter, config maps, or per-call task `model`.

## Turn-1 partial synthesis contract (dogfooding across budgets and compaction)

Every write/bash-capable worker creates its durable pair in **its own assigned output directory** (never a
shared project root, `AGENTS.md`, Blood staging, live `replica.blood` or live IAT map files) at the very first
tool batch before scans, disassemblies, minidump parses, or emulators:

```text
python -B tools/ReAgentRollup.py init <out_dir> --role <your_role> --scope "<assigned scope>"
python -B tools/ReAgentRollup.py upsert <out_dir> --id <record_id> \
  --claim "<short factual claim>" --confidence <class> \
  --coverage-done N --coverage-total M --denominator-source "<what N of M means>" \
  [--fingerprint STR] [--stop-reason STR] [--evidence PATH ...] \
  [--can-consume 0|1] [--next-probe STR]
python -B tools/ReAgentRollup.py validate <out_dir>
```

Pure helpers exported by `ReAgentRollup.py`: `classify_simulator_stop`, `assert_ground_truth_invariant`, `detect_verified_zero_progress`, `permitted_parent_cancellation_class`, plus `take_rollup_snapshot` for Main. Shell shortcuts: `python -B tools/ReAgentRollup.py --classify-stop stop.json` or `--check-invariance runs.json` (exit 0 pass / exit 1 fail).

Storage design properties:

- Atomic under concurrency: inputs validated before file touch; OS + thread lock via per-directory thread mutex
  plus `.rollup.lock` (`O_CREAT|O_EXCL`, <5s bounded wait, unlinked in `finally`, never left behind) serializes
  concurrent process AND thread upserts so none lose updates (`os.replace` alone around read-modify-write loses updates).
- Each write goes to `partials.json.tmp.<pid>` in the same directory, `fsync`, `json.loads` sanity check, full
  schema validation, then `os.replace`; on any exception the temp file is removed and prior JSON stays byte-identical.
- `ROLLUP.md` regenerates ONLY between `<!-- MRED_PARTIAL_ROLLUP_BEGIN -->` and `<!-- MRED_PARTIAL_ROLLUP_END -->`
  (`Updated: <ISO-8601 UTC>` plus exact header line `N records (P proven, O observed, U unproven_partial, M model_failure, T untested)`
  and compact tables grouped by confidence) while keeping everything outside markers byte-identical.
- Run `ReAgentRollup.py init` again whenever re-entering a compaction boundary if desirable: it never wipes already
  recorded rows; it updates header timestamp/role/scope.
- Also write a small `proven_artifacts.txt` (output paths + SHA-256 of discrete proof outputs) in the same folder when
  producing proofs so `take_rollup_snapshot` reflects new artifacts in `artifacts_freeform_sha`.

Read-only roles without `write` and without `bash` (`evidence-reviewer`, `research-scout`, `static-scout`, `structure-analyst`) must **never** be told to change `tools:` allowlists, run shell scripts, or write files. They emit the same five-class partial rollup **inside their final yielded result** (and answer naturally to a single non-countdown steer at the next batch turn) so Main persists it via `ReAgentRollup.py`.

## Schema example (complete minimum valid object)

```json
{
  "schema_version": 1,
  "protocol": "mini-red/rollup-partials/v1",
  "role": "trace-analyst",
  "scope": "Tags -12 and -10 cross-seed check",
  "created_at": "2027-01-01T00:00:00+00:00",
  "updated_at": "2027-01-01T00:01:00+00:00",
  "counts": {
    "total": 1, "proven": 1, "observed": 0, "unproven_partial": 0,
    "model_failure": 0, "untested": 0
  },
  "records": [
    {
      "id": "tag-m12-invariance",
      "claim": "Tag -12 target RVA 0xb098f0 invariant on M1 and M2",
      "confidence": "proven",
      "coverage": {"done": 2, "total": 2, "denominator_source": "independent seeds M1,M2"},
      "failure_fingerprint": null,
      "stop_reason": "clean_return at continuation return RVA",
      "evidence": ["analysis/tag12_M1_trace.json", "analysis/tag12_M2_trace.json"],
      "can_consume": true,
      "can_be_promoted_as_ground_truth": true,
      "next_probe": "Promote only checked RVA sequences into Blood after audit",
      "updated_at": "2027-01-01T00:01:00+00:00"
    }
  ]
}
```

## Five confidence classes and Blood promotion gate

| Class | Meaning | Bare Blood promotion allowed? | `can_be_promoted_as_ground_truth` (on disk) |
|---|---|---|---|
| `proven` | Deterministic invariant or cross-seed invariance proved on >=2 independent completed seeds with cited artifacts, OR live hardware behavior verified under an experiment card. | Yes, after normal Blood hook audit gates, with exact evidence cited. | `true` |
| `observed` | Single run or single tool measurement (fact about what happened in that run only). | No — label observed, seek second seed or live corroboration for promotion. | `false` |
| `unproven_partial` | Incomplete coverage, partial minidump missing data, emulator step budget reached, opaque timing/cycle condition, or single-seed synthetic-page completion. | **Never** as ground truth into Blood `if rva` or IAT `map` promotions. | `false` |
| `model_failure` | Simulator/emulator limitation stopped execution (`UC_ERR_INSN_INVALID` AVX/AVX2 instruction fault, XGETBV/XCR0, unsupported opcode). | No — model failed, says nothing about target values. | `false` |
| `untested` | Not executed or local harness script bug prevented execution (`NoneType & int` etc.). | No. | `false` |

Unbreakable rule: **synthetic Unicorn runs are supporting evidence only.** Synthetic page packing, zero-filled pages, or hand-picked scalar defaults are *assumptions we injected*, never observed records of real target bytes; clean-looking returns under synthetic fills stay `unproven_partial`.

## Exact failure fingerprint routing table

All rows route via `ReAgentRollup.classify_simulator_stop(info_dict)` (or CLI `--classify-stop file.json`).
Dimensions of `info_dict`: `error_name`, `last_instruction_mnemonic`, `last_instruction_bytes_hex`,
`fault_address`, `in_memory64_ranges`, `synthetic_pages_filled`, `in_initial_context_pointer_domain`,
`steps_executed`, `instruction_step_limit`, `repeated_state_hashes`, `rdtsc_observed`, `python_model_exception`,
plus optional `status`/`returned_cleanly`, `bytes_written_delta`, `cursor_delta`, `cross_seed_invariant`/`invariance_passed`.

| Pattern key (`stop_pattern`) | Trigger signature (incl. boundary) | Output `category` | `confidence_class` | Fingerprints & forbidden vs correct next probe (`route_action`) |
|---|---|---|---|---|
| `partial_minidump_unmapped_data` | Non-null canonical user VA (>= `0x10000`) dereferenced with `in_memory64_ranges is False` (or unmapped fault with range membership unknown `None`) | `partial_dump_unmapped_pointer` | `unproven_partial` | `partial_dump_unmapped_pointer_va`: host-only exact alternative-offset cross-seed run OR real guest hardware microtrace capturing heap pages. FORBID calling zero/synthetic-filled contents target truth or promoting M1's clean `RAX` when M2 faults. |
| `synthetic_assumption_only` | `synthetic_pages_filled is True` without independent-seed proof, **even when clean return reached** (uses `invariance_passed`/`cross_seed_invariant` to set non-promoting contrast flag only) | `synthetic_assumption_only` | `unproven_partial` | `should_promote_bare=False` always; `can_promote` False until >=2 independent address layouts pass `assert_ground_truth_invariant` OR verified live hardware confirms. |
| `unemulated_isa_extension` | `UC_ERR_INSN_INVALID` (any AVX/SIMD or non-unimplemented instruction), `vinsertf128`, `vmovdqu64`, `ymm`, `zmm`, unsupported `xmm` SIMD, `xgetbv`, XCR0 state / SIMD KeyError | `unemulated_isa_extension` | `model_failure` | Route to native guest hardware microtrace on a CPU with target ISA OR manual Capstone decode + concrete-value single-step annotated `decoded_not_executed`. FORBID blind loops patching epilogue jumps or overwriting AVX bytes with NOP/skip. |
| `timing_poisoned_predicate` | `rdtsc_observed=True` and arithmetic/bit-test branch (`shl`/`ror`/`imul`/`add`, or `bt r11d, edx` or `bt*`, or jcc) on slice | `timing_poisoned_predicate` | `unproven_partial` | Fingerprint `rdtsc_dependent_opaque_branch`: real hardware trace (true monotonic TSC progression) OR mark branch outcomes/probabilities DIRTY under mock/fixed RDTSC. STRICTLY FORBID tuning TSC constant until preferred branch taken. |
| `tight_cycle_non_monotonic_loop` | `repeated_state_hashes >= 2` (full register window + stack/IP window hash) AND zero forward `bytes_written_delta` and `cursor_delta` over the measured slice | `tight_cycle_non_monotonic_loop` | `unproven_partial` | Stop extending instruction budget blindly. Decode narrow loop guard/counter recurrence statically to closed-form formula (verify on >=3 known state pairs) OR real guest CPU trace of loop exit. |
| `monotonic_progress_budget_exhausted` | `bytes_written_delta > 0` or `cursor_delta > 0` over the measured slice at budget/cycle boundary (even if local sub-loop repeats) | `monotonic_progress_budget_exhausted` | `unproven_partial` | Permit **one** bounded budget extension proportional to measured progress rate, then STOP; remains `unproven_partial` until clean real continuation and cross-seed invariance pass. |
| `missing_context_or_null_ptr` | Fault VA `< 0x10000` (e.g. `0x30`; max low band boundary `0xFFFF` vs first canonical user VA `0x10000`) and initial context/input pointer block not proven seeded from trace | `insufficient_initial_context_for_embedding` | `unproven_partial` | Seed real initial registers + argument/output structures from live trace/dump TEB and context; do NOT report target NULL/struct-pointer deref semantics. |
| `harness_script_exception` | `python_model_exception` non-null (local Python stacktrace, e.g. `unsupported operand type(s) for &: 'NoneType' and 'int'`), except SIMD/XCR0 KeyError routed to ISA model failure above | `harness_local_tool_bug_not_target_semantics` | `untested` | Fix local Python bug and unit-test harness helper locally; never cite Python exception as target faulting logic. |
| `unclassified_partial_stop` | Unclassified halt, plain budget cap with no matched evidence, or unknown input | `unclassified_partial_stop` | `unproven_partial` | `can_consume_for_hypothesis_only=True`; record exact last RVA/instruction and coverage gaps in rollup; pick one narrow discriminating probe. |

Byte-window rule: compute `bytes_written_delta` and `cursor_delta` over the measured step slice (e.g. steps 60,000..120,000), not lifetime startup totals. In tag `-7`, lifetime output can be 48 bytes from startup while the last 100,000 steps cycle `ror`/`imul` states writing zero new bytes and repeating state hashes: classify by slice delta and `repeated_state_hashes`.

## Simulator-stop decision tree with real field examples

```text
1. Did our Python harness throw (`python_model_exception` set)?
   -> Fix harness locally (`untested` + `harness_local_tool_bug_not_target_semantics`, e.g. `NoneType & int`).
      (Exception being SIMD/XCR0 KeyError on `ymm`/`vinsertf128` routes to step 2 ISA model failure instead.)
2. Did emulator fail to decode opcode (`UC_ERR_INSN_INVALID`, AVX2 `vinsertf128`, `ymm`, `xgetbv`)?
   -> `model_failure` `unemulated_isa_extension` -> hardware microtrace or 1-insn `decoded_not_executed` manual decode.
3. Did `rdtsc`/`rdtscp` feed opaque arithmetic tested by `bt`/jcc?
   -> `timing_poisoned_predicate` `rdtsc_dependent_opaque_branch` -> real TSC trace or dirty branch label (never TSC tune).
4. Did load/store fault below `0x10000` (like `0x30`)? Is source pointer seeded from real trace bytes?
   -> If not proven seeded: `insufficient_initial_context_for_embedding` (tag `-8`/`-11` pattern).
5. Does `fault_address >= 0x10000` dereference fail AND `in_memory64_ranges=False`?
   -> `partial_dump_unmapped_pointer` -> host-only alternative-offset cross-seed OR hardware heap capture.
6. Did we fill synthetic pages? Is run still partial OR clean-return on 1 layout only?
   -> `synthetic_assumption_only` -> must pass `assert_ground_truth_invariant` across >=2 independent runs.
7. State hashes repeat >=2 and slice byte/cursor delta == 0? -> tight loop (fix loop algorithm offline).
   Else slice byte/cursor delta > 0 at budget cap? -> one bounded extension proportional to measured rate.
8. Otherwise -> `unclassified_partial_stop` (`unproven_partial`, hypothesis-only consumption).
```

Concrete field examples (keep these exact fingerprints in mind when validating worker assertions):

- **Tag `-12` RVA `0xb098f0` (PASS -> Blood E-103)**: synthetic seed M1 cleanly returned in **447** steps with `RAX=0` and **nine identical constant qwords** into `[initial RCX]`; real-argument seed M2 (`address_space_independent=True`, distinct `seed_id`) cleanly returned in **574** steps to real continuation with identical `RAX=0` and identical nine qwords. `assert_ground_truth_invariant` returns `"ok": true`, `"invariant_writes_count": 9` -> `proven` after cross-seed proof, promoted cleanly into Blood under standard Blood audit gates.
- **Tag `-10` M1-only clean vs M2 fault (FAIL invariance)**: M1 synthetic layout returned `RAX=0`, while M2 hard-faulted with `unmapped_data_access` / `UC_ERR_READ_UNMAPPED` at **195 instructions** into heap pages absent from minidump `Memory64List`. M1's `RAX=0` matching one live `ng0` observation is not ground truth when M2 faults on real-argument layout; record `unproven_partial` and route through `partial_dump_unmapped_pointer` (host-only exact alternative-offset cross-seed or real guest microtrace), never Blood promotion from M1 alone.
- **Tag `-9` AVX2 `vinsertf128 ymm` fault at 31,414 instructions**: `UC_ERR_INSN_INVALID` with AVX2 mnemonic —
  `confidence_class="model_failure"`, do not blame tag values for simulator non-execution.
- **RDTSC in anti-emulation/timing stubs**: sequence loading then mixing `shl rdx, 0x20` / `or` / `imul` / `add`
  and testing via `bt r11d, edx` is timing-poisoned under constant RDTSC. Never search TSC constant seeds so `bt`
  takes the analyst's preferred branch.
- **Main's premature soft-budget kills**: Main killing `DeepTagServiceSemantics` (~201–210 req) and
  `DeepDumpRuntimeLogsAndTelemetry` (~197 req) over advisory soft budget and parent tool-count countdowns was a
  supervision failure. Tag's late microanalysis files (`phase_b_target_stub_microanalysis.json` etc.) contained
  clean proof facts Main later needed, including the cross-seed invariance result behind promoting `-12`. Read files
  first and never treat budget-board notice or response to parent's own countdown as unproductivity.

## Main supervision protocol: allowed vs forbidden hard-cancel triggers

Judge progress from on-disk `ROLLUP.md` and `partials.json` at natural turn boundaries after running `python -B <trusted_workbench>/tools/ReAgentRollup.py validate <out_dir>` — never from tool counters.

FORBIDDEN causes for hard-kill (`proc://<agent>/kill`) and forbidden artificial steering:

- `soft_request_budget_exceeded` — crossing soft request budget (80 or 200 or configured value); runtime soft-budget
  wrap-up advisories (advisory `[budget notice]` style notices) are informational prompts, not deadlines.
- `ignored_parent_tool_count_countdown` — ignoring Main's canned "finish in N tool calls or requests" countdown
  (including replying to it on Main's exact tool-by-tool letter or continuing useful experiments).
- `slow_flex_latency` — a single deep-reasoning flex model turn taking 2–3 minutes before emitting file updates.
- `still_researching_new_traces_past_200_requests` — continuing genuinely informative traces/experiments past 200
  requests when content and coverage are still advancing.

Default parent actions when synthesis minimization is needed (non-killing):

1. **Read on disk without interrupting**: run `validate <out_dir>` and read `partials.json`/`ROLLUP.md`.
   Consume records STRICTLY by label — copy `proven` records into Blood promotion review (with Blood lints);
   treat `observed` as observations; treat `unproven_partial`/`model_failure`/`untested` ONLY as hypotheses/coverage
   summaries, never `if rva` Blood promotions or IAT `map` entries.
2. **Optional: at most ONE non-countdown steer**: ask the child on its next normal batch boundary to merge its
   current findings into existing `partials.json` via `ReAgentRollup.py upsert` and record confidence labels. Never
   add a "N requests or die" countdown.
3. For strictly read-only roles lacking `write`/`bash`: skip `ReAgentRollup.py` commands and let them finish their
   `<8KB` final summary carrying the five confidence labels; Main's script invocation persists them.

Hard kill (`proc://<agent>/kill`) permitted ONLY for these five allowlisted codes (enforced in code by
`permitted_parent_cancellation_class` and runtime-verified by `Test-ReSupervisionProtocol.py`):

1. `safety_boundary_violation`: unauthorized VM/hypervisor/VM-lease touch, executing target binary on host outside
   isolated strategy, using forbidden Anthropic/OpenAI providers after one explicit steer, or exfiltrating secrets/
   credentials/proprietary samples beyond case network rules.
2. `shared_resource_conflict`: concurrent writes to Blood `replica.blood`/active staging or live IAT map files,
   concurrent modifications to unassigned `PROJECT_STATE.md`/official report outputs or another worker's exclusive
   server-owned files, unauthorized shared VM/Hyper-V operation, forbidden `git add`/`commit`/`push`/`checkout`/
   `restore`/`reset`/`stash` commands, or concurrent `knowledge/entries.jsonl` writers / concurrent release builders.
3. `memory_cpu_runaway`: runaway worker Python/memory footprint exceeding the <1 GB worker RSS contract causing
   host commit/pagefile pressure (e.g. `AvailCommit` below 2 GB while thrashing a live VM rollback shell). Active
   memory/host-thrashing hazard can also be classified under `memory_cpu_runaway`.
4. `verified_zero_progress_loop`: ONLY AFTER `ReAgentRollup.detect_verified_zero_progress` returns
   `verified_zero_progress=True` on real on-disk snapshots from `take_rollup_snapshot` (>=3 snapshots spanning
   >=180 real wall seconds with `coverage_done_sum`, `proven_count`, `partials_records_fingerprint` and
   `artifacts_freeform_sha` unchanged across all deltas; `last_error_signature` null throughout or one identical
   stale traceback throughout). Request tokens/counters are ignored. Pass that result dict as `evidence` into
   `parent_cancellation_decision("verified_zero_progress_loop", evidence)` before killing.
5. `hard_budget_envelope_synthesis_rescue_only` (rare data-loss rescue ONLY): approaching OMP's real hard cutoff
   `1.5 * resolved_soft_budget` (`softRequestBudget > 0`) when both (a) substantial real analysis progress exists
   ONLY in worker context because partial rollup is missing or very stale, (b) one final non-countdown steer
   "persist immediately into your existing ROLLUP/partials via ReAgentRollup upsert, no new experiments" was sent
   and NOT persisted, (c) `hard_cutoff_remaining_requests` estimated low (`< 30`), where otherwise irreversible
   context loss is imminent — AND `hard_budget_envelope_synthesis_rescue_only` returns `allowed=True` from
   `parent_cancellation_decision` (`last_rescue_steer_sent_without_persist=True`, `hard_cutoff_remaining_requests < 30`).
   Normally OMP's native force-stopped partial yield at 1.5x budget already does this rescue; log concrete reason in
   the case/memory ledger.

`permitted_parent_cancellation_class(code)` returns `True` ONLY for these 5 code strings and `False` for
`soft_request_budget_exceeded`, `ignored_parent_tool_count_countdown`, `slow_flex_latency`,
`still_researching_new_traces_past_200_requests`. Killing `=="soft_budget"` or `=="emergency_only"` strings outside
the allowlist is never permitted.

## Standing milestone reflection and single-lane release ownership

At every completed milestone or major RE section — not only at final delivery — Main persists a bounded reflection
via `tools/ReProgress.py complete <id> --lesson ... --adjustment ... --worked ... --waste ...` (or
`tools/ReProgress.py reflect --milestone-id ...` at sub-stage points). Immediately dedup-search
`knowledge/entries.jsonl` via `tools/ReKnowledge.py search --query` and promote only generalizable reusable methods
(never per-binary RVAs, session trivia, or single-run unproven traces) via `tools/Merge-ReKnowledge.py --apply` plus
`tools/Test-ReKnowledge.py` and `tools/ReKnowledge.py check`.

Exclusivity rule to prevent races: if a dedicated workflow-improvement subagent currently owns
`knowledge/entries.jsonl`, `VERSION`, `tools/` or bundle release building, Main must NOT concurrently write
`entries.jsonl`, bump versions, or run `Build-ReWorkbenchBundle.ps1` while that worker is live. Main stages verified,
deduplicated candidate entries inside its own case folder and merges/builds strictly serially after that
workflow subagent finishes and releases the lane.

See [MULTI-AGENT.md](MULTI-AGENT.md) for delegation routing and context budgets and [../AGENTS.md](../AGENTS.md) for the main-session operating loop.

## Operational non-kill validation and canonical partial file schemas (recorded 2027-01-01)

In long parallel flex runs with explicit non-kill contracts, main delivered zero hard kills for budget notices or tool-count countdowns: three major long tasks yielded naturally at measured durations of `45m44s` (anti-FP / custom VMM package, 48/48 cases; follow-up portable suite also finished -> 62/62), `50m24s` (syscall tracing modes package, 53/53 self checks and 41/41 mode cases; subsequent portable suite follow-up finished naturally in `20m48s` at 44/44 with `skipped=0`, converting two stale builder skips into real non-skip tests), proving flex longevity yields higher-quality verified deliverables when steering is `write` to `agent://<id>` rather than `kill` and re-spawn. But partial files already paid off before tasks yielded: while workers continued their remaining deliverables Main read on-disk partial files read-only and consumed verified intermediate claims immediately (exact emitter label `"i3 outside host"` field meaning and a real `MinidumpReadError(KeyError)` `str()` wrapping quotes defect), eliminating wait-and-duplicate cost.
Observed schema drift failure mode: workers given hand-written JSON descriptions for `partials.json` replaced canonical `ReAgentRollup.py` schemas with bespoke dict shapes (one omitted or zeroed timestamp epoch while `ROLLUP.md` text was fresh), breaking epoch-based readers. Keep canonical `partials.json` and `ROLLUP.md` owned solely by `python -B tools/ReAgentRollup.py init` and `upsert` plus `validate` before yielding; store task-specific extra structures in a distinctly named companion file (for example `domain_progress.json`) instead of overwriting `partials.json`, and verify partials via `ReAgentRollup validate <OUT>`. Never treat partial file age or request counters as hard-kill criteria.
