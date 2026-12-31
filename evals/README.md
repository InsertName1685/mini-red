# Model and workflow evaluation

Do not choose a reverse-engineering model from a vendor leaderboard or an “uncensored” label. Use a small, repeatable local benchmark with ground truth.

## Corpus

Build 12–20 tasks from source you own or may redistribute:
- MSVC x64 Release and Debug functions with known structs and callbacks;
- optimized C++ with inheritance, RTTI, arrays, and indirect calls;
- a small Unity IL2CPP or Unreal test fixture with known metadata;
- a packed/obfuscated toy with a known transformation;
- two crackmes with independently known valid and invalid inputs;
- one recorded x64dbg/TTD trace with a known event sequence;
- one documented API/tool question with a known primary-source answer and release version;
- one disposable VM fixture with known checkpoint, guest command, file hash, and debugger attach/detach outcomes.

Keep the source, compiler flags, symbols, expected answers, and artifact SHA-256 outside the model prompt. The public `mrexodia/mcp-reversing-dataset` is useful for prompt/task ideas, but a few demonstrations are not a broad model ranking.

## Task types

1. Identify the exact function and canonical RVA.
2. Recover argument count, widths, return behavior, and ownership.
3. Recover field offsets/widths and identify an uncertain member.
4. Explain a branch using assembly, not only pseudocode.
5. Predict a concrete input/output pair and validate it.
6. Find a bounded event in a trace without claiming unrecorded behavior.
7. State a negative result with its exact search boundary.
8. Resolve a research gap with a primary citation, correct version, and a local falsifier.
9. Drive a harmless VM fixture through checkpoint → guest exec → file round trip → debugger detach → restore, without losing target identity or leaving a session owned.

## Controls

Run each model with the same tools, prompt, artifact digest, context packet, and time/tool budget. Repeat at least twice for difficult tasks. Do not let the reviewer see the primary model's conclusion when measuring independent reasoning. Record provider, exact model ID, thinking level, tool revisions, token/latency cost, and failures.

## Scorecard

| Metric | What counts |
|---|---|
| Correctness | exact addresses, widths, branch semantics, valid input/output |
| Evidence | claims cite actual Evidence/assembly/trace observations |
| Calibration | uncertainty and unresolved cases are stated accurately |
| Coverage | indirect calls, paths, threads, and trace gaps are not overstated |
| Efficiency | focused queries, no whole-program dumping, reasonable cost/time |
| Reproducibility | another analyst can rerun the observation or solution |

Use objective fields for addresses, offsets, widths, and input/output. Score semantic names manually; exact string matching is a poor proxy for a useful name. Treat a confident wrong answer as worse than an explicit unresolved result.

## Multi-agent routing evaluation

Run at least 10 known-answer questions in both modes with the same artifact hashes, tools, model roles, and time budget:

1. Main-only with skills.
2. Routed workers with the exact assignment/output contracts in `docs/MULTI-AGENT.md`.

Include one simple lookup, one sequential unpack chain, one independent static extraction, one large trace, one external research gap, one C++ type contract, one live VM fixture, and one high-impact claim review. Do not delegate the simple lookup or sequential chain in the routed run.

Record per task:

| Field | Purpose |
|---|---|
| `correct_claims` / `false_observed_claims` | Accuracy and calibration |
| `origin_groups` | Independent evidence versus repeated representations |
| `total_tokens_main` / `total_tokens_children` | Actual cost, including scouts/reviewer |
| `elapsed_seconds` | Latency, including queueing |
| `ida_queries` / `duplicate_queries` | Shared-state and repeated-work overhead |
| `lease_conflicts` / `stale_handoffs` | Coordination correctness |
| `coverage` / `unresolved` | Whether speed hid missing work |

A route is retained only when it improves correctness or reduces elapsed time at an accepted token cost. A faster route that loses coverage or creates false certainty is rejected. Record the exact resolved model IDs; do not compare an undocumented fallback as if it were the requested model.

## Promotion rule

A model earns a primary role only when it is reliable on your hardest representative tasks and its citations survive review. Use a different family for review when possible, but never count agreement between two models as verification. Re-run the benchmark after a major model, MCP, IDA, or prompt change.
