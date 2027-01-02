---
name: anti-cheat-report
description: Produce a comprehensive anti-cheat architecture, detection, telemetry, and bypass research report from binary-analysis evidence.
---
# Comprehensive anti-cheat report

This is the reporting and deliverable skill, not a separate protection-audit methodology. Use `investigate-binary` for component analysis, unpacking, process-VM behavior, and runtime experiments; use `vm-lab` for hypervisor/system-VM setup.

Read `references/report-template.md` and use it as the section skeleton. Write to `cases/<case>/reports/anti-cheat-report.md` unless the user supplies another path.

## Evidence rules
- Every material statement links to an Evidence ID, trace index, module+RVA, file hash, log line, or test command.
- Use separate columns for static observation, runtime observation, inference, and unknown. Confidence is about evidence, not prose certainty.
- Include packed/protected component identity, unpacking/devirtualization coverage, and process-VM limitations where relevant.
- Include the artifact/build manifest and test system-VM baseline. Reports about different builds cannot be mixed.
- Report failed experiments and cleanup state. "Check did not fire" is bounded by the instrumented path, thread, time window, and trace coverage.

## Required sections
1. Executive summary with scope and top findings.
2. Target/build manifest and test environment.
3. System architecture and process/module/driver/service map.
4. Privilege and trust boundaries; user/kernel ABI and attack surface.
5. Initialization, update, communication, and lifecycle.
6. Detection matrix: mechanism, location, trigger, output, coverage, evidence.
7. Telemetry/data-flow and network protocol map.
8. Bypass/interoperability experiments: technique, patch manifest, result, side effects, reliability.
9. Kernel/driver assessment: IOCTL contracts, validation, IRQL, lifetime, signing, tests. If the target is a user-mode anti-tamper loader/VM (no `.sys` driver, e.g. page-encryption loaders), state that explicitly in this section and instead map loader DLL exports, at-rest code-page encryption + VEH on-demand decryption, page cookie tables, self-integrity hashing, anti-debug, and anti-injection/module-load checks (keep section numbering unchanged).
10. Security/stability/privacy findings with severity, reproduction, impact, and recommendation if applicable.
11. Coverage, limitations, open questions, and next falsifiers.
12. Reproduction appendix: commands, symbols, hashes, trace/log locations.

## Cross-domain observation tools and anti-overclaim labels
Read `docs/HEADLESS-TOOLCHAINS.md` for verified CLI flags and receipt verification commands.
- **Syscall / file / registry observation:** use `tools/ReSyscallTrace.py` (`plan` + `verify` on `etw-wpr`, `etw-logman`, selective `kd-breakpoints`, `procmon` CSV export verification). State provider filtering limits (ETW is not an all-syscall opcode stream) and `rdtsc` timing perturbation risk on protected targets. `procmon` capture verified via exported CSV counts never equates to kernel-only syscall coverage.
- **Offline network capture analysis:** use `tools/ReTsharkExtract.py` for offline pcap field extraction (`tshark -r`, `-n`, no live capture interface allowed). Save `records.jsonl` + hashed receipts; a zero-match display filter is a valid query result (not tool failure) and never proves absence of traffic outside the capture window.
- **Memory forensics (`tools/ReMemoryForensics.py` / Volatility 3):** distinguish `json_render_valid` (plugin produced complete JSON array with exit 0 and no Traceback) from forensic truth. `windows.malfind` returning `[]` is valid (`status=pass` when `--require-min-rows 0`) but still `forensic_interpretation_label=unproven_for_absence_of_evidence`; testing bogus/random bytes proves negative input handling, never positive memory forensics.
- **Dynamic instrumentation & dump rebuilds:** cite `tools/ReFridaRun.py` and `tools/ReDumpRebuild.py` receipts (`ReDumpRebuild.py` Scylla path labels external dumps `capture_initiated_by_this_wrapper: false` unless pe-sieve run performed capture). Never present wrapper stubs, RAX=0 emulation, or non-VMware TTD user-mode traces (kernel side of syscall is not recorded) as complete kernel behavior coverage.

## Quality gate
Before finalizing, use the evidence reviewer. Check every number with a conversion tool, every patch for original bytes and offsets, every bypass for baseline/restored state, and every positive result against at least one independent signal. Do not write "undetected", "fully bypassed", or "complete" unless the exact tested build, channel, and coverage justify it.

<!-- MRED_SKILL_SUPERVISION_NOTE_V1 -->
## Partial synthesis before report prose (no generator-rewrite spirals)

Reference: `docs/SUBAGENT_SUPERVISION_PROTOCOL.md` and stdlib `tools/ReAgentRollup.py` (`AGENTS.md` and `.omp/RULES.md` hold parent rules).
Report synthesis fails when reports anchor only in context or generator loops eat budget:

- Capture deductions into atomic worker `partials.json`/`ROLLUP.md` via `ReAgentRollup.py upsert` (`python -B tools/ReAgentRollup.py init`
  on turn 1 in own `out_dir`, NEVER into `cases/<case>/reports/` root shared with official writer). Confidence enum is exact:
  `proven`, `observed`, `unproven_partial`, `model_failure`, `untested`, covered by explicit coverage(denominator) and Evidence IDs.
- Freeze report code early on a clean verified renderer. Do NOT rewrite `_audit_clean_composer.py` or fragment scripts endlessly
  (`build_report.py`/`rpt_*.py` hundred-step tinkering, missing `compose_all` method change vs broken imports or line-263 `IndentationError`):
  collect claims first via `upsert`, validate with `ReAgentRollup.py validate <out_dir>`, run at most ONE clean render over frozen schema,
  and never overwrite or race files owned by another writer.
- Report tables MUST correlate each confidence class with static/runtime columns: only `proven` cross-seed (`assert_ground_truth_invariant`)
  or live-hardware verified claims carry strong pass verdicts; `observed` stays single-observation; `unproven_partial` is listed under
  `Coverage / Missing pages / Limitations`, never as proven target semantic promotion into Blood `if rva` or IAT `map`.
  Never swap `unproven_partial` to `proven` just because a section is full of sentences; honest unresolved items are required deliverables.
- When citing dynamic or emulator evidence or failures, tag underlying stop fingerprints via `classify_simulator_stop` instead of
  re-labelling emulator failures as anti-cheat quirks: `unemulated_isa_extension` (AVX2 `UC_ERR_INSN_INVALID` -> `model_failure`),
  `timing_poisoned_predicate` (`rdtsc` opaque `bt` — never tune RDTSC until preferable branch), `synthetic_assumption_only` (single seed
  fills — compare tag `-12` cross-seed pass vs tag `-10` M2 partial-dump fault at step 195 fail invariance), `<0x10000` (`0x30`) unseeded context,
  and Python `NoneType` script bug -> `harness_local_tool_bug_not_target_semantics` (`untested`), never target crash semantics.
- Coordination: Main reads `ROLLUP.md`/`partials.json` after passing `validate` without killing workers on soft request budget notice,
  parent tool-count countdowns or slow model turns; strict read-only reviewers return their labelled `claims` for Main to persist.
<!-- /MRED_SKILL_SUPERVISION_NOTE_V1 -->
