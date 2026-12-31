---
name: reverse-engineering-coding
description: Turn reverse-engineering findings into maintainable tools, unpackers, patches, hooks, drivers, and test harnesses. Use when writing or modifying code based on binary behavior.
---
# Reverse-engineering coding

Use this skill for implementation tasks such as a package dumper, unpacker, loader, patch, hook, protocol client, driver, symbolic solver script, or report generator.

## Contract before code
Write a short spec containing:
- input artifacts and supported builds/architectures;
- observed behavior, invariants, and evidence IDs;
- outputs, side effects, privileges, and failure behavior;
- what is deliberately out of scope;
- a test oracle derived from static evidence or a controlled observation.

Do not invent undocumented structure. If a field or state transition is unknown, keep it named as unknown and add a probe. Separate the research prototype from a reusable release.

## Repository
```text
project/
  src/ include/ tests/ tools/ fixtures/ docs/
  research/        # notes and extracted metadata
  artifacts/       # built binaries, dumps, traces (ignored)
```
Use CMake + MSVC/Clang for native C/C++; Cargo for Rust; Python only when its runtime cost is acceptable. Pin dependencies. Use `vcpkg.json` or a lockfile. Keep small redistributable fixtures in tests; never commit proprietary targets unless allowed.

## Implementation loop
1. Build the smallest end-to-end vertical slice: load input, perform one real transform, emit output, validate output.
2. Put address math, parsing, decoding, and validation in pure functions with tests.
3. Match observed inputs/outputs and error behavior; include rejected and malformed cases.
4. Add diagnostics only where they help reproduce a failure: target hash, module+RVA, size, phase, error code.
5. Run compiler warnings, sanitizers, unit tests, clippy/ruff/asan, and an isolated integration test after the final edit.
6. Record tested OS/build/tool versions and remaining unknowns.

## Ranges, pointers, and binary formats
Use checked size arithmetic (`a > SIZE_MAX - b`) before allocation or pointer addition. Validate every offset/range before indexing. Keep on-disk offsets, RVAs, and VAs distinct. Match natural alignment and integer signedness. Do not rely on unaligned struct overlays or host endianness without explicit packing/byte swapping.

## Native Windows code
Check `GetLastError`/`NTSTATUS` and unwind all allocations, handles, sections, mappings, and devices on every error path. Use explicit width types and ABI-correct prototypes. For process readers, handle partial reads, changing protection, WoW64, module unload, and a target exiting mid-operation. For patches, store original bytes and verify the patch actually landed.

## Verification gates
- static check: build + compiler warnings + type/format/lint checks;
- dynamic check: unit cases plus an isolated run against the original target;
- oracle check: compare with known function output, import resolution, reference dump, or trace;
- negative check: wrong architecture, truncated input, missing DLL, invalid IOCTL, restart;
- handoff: exact command to reproduce, exit codes, artifact SHA-256, known gaps.

A helper that only works when the target is already in one particular state is a probe, not a finished tool.

## Non-default languages (e.g. Blood, Go, Rust)
- Do not guess syntax or ownership rules from another language. Check the installed compiler version (`blood --version`) against the repo's documented version before editing.
- Export language documentation to plain files inside the case directory (`blood guide <topic>`, official `share/<tool>/skill/`, migration notes) so **read-only subagents without `bash`** can read and grep exact syntax with `read`/`grep` instead of hallucinating APIs.
- For Blood specifically, read `references/blood-language.md` (0.0.27 ownership rules, Windows MSVC linker wrapper, `Fs.write` atomic-save traps).
