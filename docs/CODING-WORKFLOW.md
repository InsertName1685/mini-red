# Coding integrated with reverse engineering

Reverse-engineering results frequently become code: unpackers, dump reconstructors, kernel drivers, hooks, protocol clients, patch tools, and report generators. Treat those as real software projects with a research input.

## Mode 1: prototype
Location: `cases/<case>/projects/<name>/`.
- Owner: main agent plus at most one implementation specialist.
- Input: artifact manifest, finding ledger, experiment card.
- Output: minimal executable, test harness, trace/log of a real run.
- Keep throwaway probes in `scratch/`; promote a validated tool to `projects/`.

## Mode 2: product
Location: `projects/<name>/`.
- Spec with explicit supported builds, ABI, failure behavior, and security constraints.
- `src/`, tests, CMake/vcxproj, pinned dependencies, CI or reproducible local script.
- Build script: Release x64, warnings-as-errors, ASan/PageHeap on user-mode tests; Driver Verifier/CodeQL for kernel.
- Versioned patch manifests and golden fixtures with hashes. No target sample in the product repo unless redistribution is allowed.

## Evidence-to-code gates
| Gate | Requires |
|---|---|
| `research` | question and evidence references |
| `spec` | contract, input/output, failure cases, oracle |
| `prototype` | passes at least one real target case and one negative case |
| `verified` | reproducible build/test logs, no unexplained crashes, patch restoration verified |
| `release` | documented OS/build/arch, rollout, rollback, hashes |

Each gate can fail and be recorded; do not hide failures with fallback values or a skipped branch.

## Agent roles
- **Main:** chooses scope, owns target, integrates findings, runs final checks.
- **static-scout:** bounded facts/ABI/xrefs.
- **unpacker-engineer / kernel-driver-engineer:** implement and run local build/test loops.
- **evidence-reviewer:** attacks assumptions, address math, failure paths, and missing coverage.
- **research-scout:** collects primary-source answers for one external knowledge gap.
- **trace-analyst:** offline captures only.
- **vm-operator:** owns a live system-VM/debugger session; the main session owns other live execution.
- Final synthesis and reports stay in the main session with the report skill; do not add a separate report-writer agent.

## Unpacker-specific code pattern
1. Parse headers and stream/hash input with strict bounds.
2. Run loader in a disposable system VM or a process emulator selected by `investigate-binary`; record OEP signals and memory map.
3. Dump mapped ranges, convert with virtual-to-raw mapping, reconstruct sections/resources/TLS/relocations.
4. Rebuild imports via module exports/IAT snapshot/hook log; resolve forwarders and ordinal-only entries.
5. Write PE with RVA-safe placement, validate with an independent parser, run in clean snapshot, compare.
6. CLI returns structured results; unsupported packer/build is an explicit error.

A target may unpack progressively or use multiple layers; count layers and stop when the entry point/image behaves as an ordinary PE. For a specific program, start with the known packer/loader path, not a generic pattern unpack loop.

## Driver-specific code pattern
1. Choose KMDF/WDM/UMDF/minifilter/NDIS from the actual device/IRP model.
2. Define versioned IOCTL structures, transfer method, caller privilege, bounds and expected NTSTATUS.
3. Use framework-provided queues, lifetime, PnP/power and cleanup where appropriate.
4. Build with matching WDK; run `/analyze` and driver CodeQL.
5. Put input parsing and range checks in testable pure functions where possible; fuzz lengths, counts, offsets, flags and concurrent/cancel cases.
6. Run verifier + KDNET on the target VM; decode each bugcheck to the code path; retest after fixes.

AI-generated driver code must actually compile against the installed WDK and run in the target VM before it is trusted. Do not invent WDF macro names or DDI signatures; copy from the installed WDK headers/Microsoft samples and cite the sample.

## Kernel development checklist
- IRQL at every callback/dispatch; correct pool types/tags; no blocking at DISPATCH_LEVEL.
- Input/output buffer validation for buffered/direct/neither; safe exception handling and user pointer probing.
- Request lifetime/cancellation/race with close/unload/removal; reference counted objects.
- IOCTL privilege checks and bounded kernel operations (read/write ranges, allocation limits).
- Test signing and deployment recorded per VM; Secure Boot/HVCI/testing mode captured.
- Verifier, CodeQL, Code Analysis, WPP/TraceLogging, load/unload, PnP/power, malformed IOCTL, concurrency, crash dump.
- `Static Driver Verifier` is absent from newer WDKs; don't rely on it as the sole gate.

## Patch and bypass code
Keep patches as data + verified application code: target digest, module, original bytes/RVA, replacement, protection change, restore bytes, applied/restored verification. A patch that changes a conditional branch or return value may pass one check and be caught by timing/integrity/telemetry; test the surrounding detection matrix.

## Rollback and reproducibility
A test run is complete only when VM snapshot state, processes, hooks/breakpoints, file/registry changes and network filters are restored or intentionally retained. Report command lines, build IDs, artifact hashes, test outputs and unresolved cases.
