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

## Quality gate
Before finalizing, use the evidence reviewer. Check every number with a conversion tool, every patch for original bytes and offsets, every bypass for baseline/restored state, and every positive result against at least one independent signal. Do not write "undetected", "fully bypassed", or "complete" unless the exact tested build, channel, and coverage justify it.
