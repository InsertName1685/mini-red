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

## 6. Headless tool entry points
- Run `python tools/Test-ReWorkflow.py` after setup or tool changes. Use `--network --gui` for the live research and ReClass checks; read the JSON manifest rather than assuming a tool works.
- IDA batch: `python tools/Invoke-ReIdaHeadless.py <input> --output <case>/analysis/ida`. It copies the input, runs `idat.exe -A`, and exports bounded static facts.
- IDA MCP: use `idalib-mcp --stdio` with `IDADIR` and `PYTHONPATH=<IDADIR>/idalib/python`; the project-local `ida` registration is already configured for the installed IDA 9.1 runtime.
- Rizin: use the project `third_party/rizin` binary with `-2 -q -c 'iI; q'` for headless PE inspection.
- x64dbg: use `third_party/x64dbg/release/x64/headless.exe -testing -userdir <isolated-dir> -cf <script>` for scripted start/assert/detach tests; the normal x64dbg MCP remains available for its supported debugger bridge.
- ReClass.NET is GUI-oriented. Use it for interactive structure corroboration, not a claimed headless API; use IDA/IDAPython or a purpose-built parser for automation.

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
