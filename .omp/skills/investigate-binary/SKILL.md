---
name: investigate-binary
description: Investigate Windows PE EXE/DLLs and native artifacts, including packed/protected programs, crackmes, unpacking, and process-VM behavior with evidence-first static and runtime analysis.
---
# Binary investigation

Use this for stripped or symbol-assisted x64 PE files, large DLLs, mixed native/managed packages, packed programs, protected validation routines, crackmes, and version comparisons.

## 1. Intake without execution
- Record original path, file length, SHA-256, build/version, acquisition source, and case scope. Keep the original unchanged.
- Inventory PE architecture, image base, sections, imports/exports, delay loads, resources, certificates, overlay, TLS callbacks, load configuration, and x64 unwind ranges where available.
- Identify managed CLI, NativeAOT, Go/Rust metadata, bundled archives, embedded scripts, and separate PDB/MAP files. A missing table is not proof of absence.
- Run capa/FLOSS/YARA-X as triage, not verdicts. Packed/obfuscated input makes capability results incomplete or misleading.

## 2. Reduce the search space
- Apply legitimate PDBs, exports, RTTI, FLIRT, and an approved Lumina policy before asking the model to name logic.
- Resolve CRT/STL/Boost/OpenSSL and other known libraries. Mark library regions so specialists do not repeatedly analyze them.
- For a new build, diff against the nearest known build first. Match exact names/bytes where possible; unmatched functions are not automatically new behavior.
- Choose seeds from the question: an export, protocol string, file magic, UI action, error path, callback, engine method, input prompt, or API xref. Do not start with `main` by habit.

## 3. Build a question graph
For each seed, write:
`question -> candidate function(s) -> required evidence -> cheapest next observation -> stop condition`.

Use REA `open_binary`, focused searches, `analyze_function` summaries, retained `parent_evidence_id`, and `inspect_analysis_view` pages. Use IDA for assembly, type propagation, names, comments, and database checkpoints. Do not treat incoming xrefs as proof of direct callers; indirect-call coverage remains explicit.

Delegate at most a few independent questions. Each specialist receives the artifact digest, exact seed addresses, scope, and expected ledger format. One coordinator owns the final interpretation and any IDA writes.

## 4. Recover contracts, not just prose
- For functions: arguments, widths, ownership, return convention, side effects, error paths, and direct/indirect callees.
- For structures: offset, width, alignment, stride, inheritance, vtable/RTTI, and conflicting accesses. Use ReClass.NET or engine metadata for runtime corroboration when useful.
- For algorithms: input/output examples, state transitions, constants, and a small executable oracle or test harness. Do not claim source equivalence from similar pseudocode.

## 5. Packed, protected, and process-VM targets
Read `references/protection-and-unpacking.md` for the detailed workflow and `references/unpacker-contract.md` when producing a reconstructed PE.

- Identify packer/stub layers, OEP candidates, memory-map transitions, import resolution, TLS, and delayed decryption before deeper semantic analysis.
- For an unpacker, define the exact loader/build contract, dump and rebuild the image, validate imports/relocations/resources, and compare behavior in a clean system-VM snapshot.
- For a crackme or checker, follow `input -> normalization -> transformation -> comparison -> result`; test accepted, rejected, boundary, and alternate inputs.
- For VMProtect/Themida-style process VMs, recover the dispatcher, virtual context, bytecode, handler table, and handler semantics for the exact build. Do not call an approximation equivalent without differential tests.
- Unicorn/Qiling/Speakeasy/Unipacker are process/API emulation tools for this skill. They are distinct from Hyper-V/VMware/VirtualBox/QEMU system VMs, which belong to `vm-lab`.
- Reconstructing `0xCC`-erased conditional branches for a loader/VEH `branch_hook` replica: run `python tools/ReBranchConsensus.py --clean-text <clean_text.bin> --byte0-rva 0x1000 --sites <hex_rva:cc_len,...> --emit-blood`, require explicit per-RVA rules ahead of generic byte-shape fallbacks, and isolate per-thread log buffers from `VirtualQuery` MBI pages before interpreting `int3 unknown`. See `references/protection-and-unpacking.md` (`0xCC`-erased branch recovery).

## 6. Headless tool entry points
- Run `python tools/Test-ReWorkflow.py` after setup or tool changes. Use `--network --gui` for the live research and ReClass checks; read the JSON manifest rather than assuming a tool works.
- IDA batch: `python tools/Invoke-ReIdaHeadless.py <input> --output <case>/analysis/ida`. It copies the input, runs `idat.exe -A`, and exports bounded static facts.
- IDA MCP: use `idalib-mcp --stdio` with `IDADIR` and `PYTHONPATH=<IDADIR>/idalib/python`; the project-local `ida` registration is already configured for the installed IDA 9.1 runtime.
- Rizin: use the project `third_party/rizin` binary with `-2 -q -c 'iI; q'` for headless PE inspection.
- x64dbg: use `third_party/x64dbg/release/x64/headless.exe -testing -userdir <isolated-dir> -cf <script>` for scripted start/assert/detach tests; the normal x64dbg MCP remains available for its supported debugger bridge.
- ReClass.NET's own desktop UI remains interactive; headless structure-layout validation (model -> `#pragma pack` C++ `offsetof`/`sizeof` static_asserts + compiler check, and deterministic model XML roundtrip) is via `python tools/ReEngineHeadless.py --help` (plus optional MCP tool calls through `Invoke-ReMcp.py` with explicit `--allow-tool` allowlists). Never claim the GUI was headless-driven from model verification alone.
- General Frida instrumentation runner with script/args guards, bounded timeouts and hashed run receipts: `python tools/ReFridaRun.py --help` (see `docs/HEADLESS-TOOLCHAINS.md` for verified flags).
- Verified binary patching writer (offset/RVA explicit, original-bytes guard, reversible patch manifest with SHA-256 receipts): `python tools/RePatchBin.py --help`.
- Headless dump & IAT rebuild verification (`pe-sieve` on a validated PID; Scylla operator plan plus external-dump intake audit — never claim wrapper captured Scylla GUI dumps): `python tools/ReDumpRebuild.py --help`.
- Offline `.NET` workflow (pure-PE/CLR `BSJB` verifier, `dnlib` metadata inspector built via SDK, `ilspycmd` decompile, `de4dot` with anti-in-place overwrite guard): `python tools/ReDotNetPipeline.py --help`.
- IL2CPP external dumper intake plus headless layout export / ReClass bridge: `python tools/ReEngineHeadless.py --help`. Invalid/malformed metadata or missing dump outputs must return `status=fail`, never recovered engine ground truth.
- Non-VMware WinDbg TTD standalone record/replay (`TTD.exe` + optional `windbg-tool` CLI/MCP wrapper): `python tools/ReTtdTrace.py --help` — distinct from VMware-specific `windbg-vmware` MCP `umd_ttd`; TTD records user-mode only, slows targets 5x–20x+, cannot detach cleanly without process close or snapshot restore, and traces contain memory secrets.
- Offline pcap field extraction with `tshark` (`-r` pcap read only, `-n`, validated fields/display filter, streaming CSV->JSONL and hashed receipts): `python tools/ReTsharkExtract.py --help`.
- Volatility 3 adapter (`windows.pslist`, `windows.malfind`, etc. with streaming JSON parser and strict plugin allowlist): `python tools/ReMemoryForensics.py --help`. Zero rows from `windows.malfind` is a valid render and **never** proves a memory image clean; bogus non-physical files prove negative input handling only, never forensic findings.
- Read `docs/HEADLESS-TOOLCHAINS.md` for verified CLI flags, dependency install commands, receipt `verify` calls and provenance labels.

## 7. Add runtime evidence only when it answers a question
Use the experiment card. Prefer the least intrusive method that can answer:
1. existing logs/dumps/captures;
2. a bounded x64dbg breakpoint/trace;
3. WinDbg TTD for a short reproducible user-mode path;
4. Frida/Pin/DynamoRIO for a specifically justified instrumentation problem;
5. process emulation or angr/Triton/Z3 only on a bounded slice with explicit state and time limits.

Record module load bases, thread IDs, trace indices, dropped events, environment changes, and cleanup. A missed breakpoint is not proof that a function is never called.

## 8. Close the loop
Update the finding ledger with observed/derived/inferred status, Evidence IDs, coverage, and unresolved alternatives. Have `evidence-reviewer` challenge consequential claims. Export REA Evidence before closing the session; save IDA analysis separately. A report is complete only when every original question is answered, partially answered, or explicitly unresolved.

<!-- MRED_SKILL_SUPERVISION_NOTE_V1 -->
## Subagent partial rollups and emulator stop-fingerprint routing

Ref: `docs/SUBAGENT_SUPERVISION_PROTOCOL.md` and stdlib `tools/ReAgentRollup.py`; parent coordination rules in `AGENTS.md` and `.omp/RULES.md`.
Runners doing long static sweeps, unpacking or Unicorn/tag emulation must write upsertable partials, never whole-script rewrites on every turn:

- Roles with `write` or `bash` run `python -B tools/ReAgentRollup.py init <own_out_dir> --role R --scope S` in their OWN disjoint directory
  BEFORE first heavy run; after each batch run `upsert` (`proven`/`observed`/`unproven_partial`/`model_failure`/`untested` with exact
  coverage denominator, failure fingerprint, stop reason, evidence paths). `init` never wipes rows and `ROLLUP.md` outside markers persists.
- Pre-promotion ground-truth gate (`assert_ground_truth_invariant`): synthetic Unicorn traces are supporting evidence ONLY. At least
  2 completed runs (`clean_return` or `reached_target_exit` with `completed_to_real_continuation=True`) on distinct `seed_id` values with
  `address_space_independent=True` and matching `return_rip_rva`/RAX/overlapping `written_outputs` are required (or live proof).
  Tag `-12` target `0xb098f0` M1 (447 steps) + M2 (574 steps) shared `RAX=0` and 9 qwords into `[initial RCX]` and passed (E-103). Tag `-10`
  M1 `RAX=0` with M2 faulting at step 195 FAILS invariance and is only hypothesis.
- Use `classify_simulator_stop` (CLI `--classify-stop file.json`) instead of endless patch stubs:
  `partial_minidump_unmapped_data` -> `partial_dump_unmapped_pointer` (VA >= 0x10000 missing from Memory64List -> host-only exact
  alternative-offset cross-seed or real hardware microtrace); synthetic_pages_filled without invariance even on clean return ->
  `synthetic_assumption_only` (`unproven_partial`); AVX2 `vinsertf128`/`ymm`/`xmm`/`xgetbv` or `UC_ERR_INSN_INVALID` with SIMD ->
  `unemulated_isa_extension` (`model_failure`, route native microtrace or Capstone step marked `decoded_not_executed`; never random epilogue edits);
  RDTSC feeding shift/rotate/imul/`bt` (`bt r11d, edx`) -> `timing_poisoned_predicate` (`rdtsc_dependent_opaque_branch` — real hardware
  trace or dirty branch probabilities; strictly forbid tuning RDTSC constant until preferred branch taken);
  `repeated_state_hashes >= 2` with zero slice byte/cursor delta -> `tight_cycle_non_monotonic_loop` (solve loop guard offline, stop
  budget inflation), while positive slice byte/cursor delta allows one bounded budget extension proportional to measured rate;
  low VA `< 0x10000` (`0x30`, `0xFFFF` vs `0x10000`) without trace-seeded context -> `insufficient_initial_context_for_embedding`
  (never report target NULL deref); `python_model_exception` (e.g. `NoneType & int`) -> `harness_script_exception` /
  `harness_local_tool_bug_not_target_semantics` (`untested` script fix, never target exception behavior).
- Parent supervision never hard-kills on soft request budget notices, parent tool-count countdowns, slow flex model latency or productive
  traces past 200 requests: read `partials.json`/`ROLLUP.md` after running `ReAgentRollup.py validate` or send one non-countdown steer.
  Read-only workers keep `tools:` allowlist intact and put labelled rollups in their yielded result for Main to persist.
<!-- /MRED_SKILL_SUPERVISION_NOTE_V1 -->
