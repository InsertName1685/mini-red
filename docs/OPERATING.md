# Operating workflow

## The five-layer stack

| Layer | Use | Do not use it for |
|---|---|---|
| REA | target routing, retained Evidence, summaries, comparisons, unknowns | replacing every specialist tool or proving runtime behavior statically |
| IDA Pro + Hex-Rays | authoritative static database, assembly, types, names, comments, FLIRT/Lumina | treating pseudocode as original source |
| x64dbg + MCP | focused user-mode breakpoints, memory, threads, traces, controlled experiments | kernel debugging or unattended whole-game tracing |
| WinDbg/TTD/KDNET | repeatable user-mode traces, dumps, kernel/driver analysis | modifying TTD history or tracing kernel execution with TTD |
| Format specialists | Cpp2IL, dnSpyEx/ILSpy, UE4SS/Dumper-7, FModel/retoc, GDRE, ReClass.NET | assuming recovered output is complete or equivalent |

Keep one static source of truth and one dynamic operator. More MCP servers do not automatically improve coverage; they increase tool ambiguity and attack surface.

## Case lifecycle

### Intake
1. Create a case and manifest with `tools/New-ReCase.ps1`.
2. Preserve original artifacts and record every companion file's digest.
3. Write the user's questions, case scope, and experiment constraints in `notes/questions.md`.
4. Select the runtime skill before opening a deep provider.

### Research pass
1. Put unfamiliar APIs, formats, versions, tool errors, and external contracts into the research gap queue.
2. Use `online-research` and Firecrawl Developer/Research Index or primary web sources; save snapshots and hashes with `tools/Invoke-ReResearch.ps1`.
3. Reconcile source claims with local Evidence and record the next local probe. Do not let web text replace target observation.

### Static pass
1. Inventory and triage without execution.
2. Resolve symbols, libraries, metadata, and known engine structures.
3. Choose 1–3 seeds tied to the questions.
4. Produce focused Evidence and a question graph.
5. Apply names/types in IDA only with supporting evidence; checkpoint the database.

### Dynamic pass
1. Fill an experiment card and choose a VM/checkpoint.
2. Record the exact input, target digest, stop condition, and cleanup.
3. Capture the smallest useful interval. Keep raw traces immutable.
4. Normalize addresses to module+RVA and link trace positions to static Evidence.
5. For bypass/anti-debug experiments, compare against the unmodified baseline and inspect timing, integrity, module, thread, and telemetry side effects.
6. Verify process disposition and record negative coverage.

### Implementation pass
1. For a tool, unpacker, patch, hook, or driver, write the contract in `templates/coding/spec.md` and link the supporting findings.
2. Prototype in `cases/<case>/projects/`; keep parsing/range/address logic testable and target-specific behavior evidence-driven.
3. Use `investigate-binary` for PE reconstruction/process-VM analysis and `kernel-driver-engineering` for WDK/IOCTL/IRQL/lifetime work.
4. Run build, static checks, normal/boundary/negative tests, and an isolated target/VM integration test after the final edit.
5. Record artifact hashes, commands, failures, unsupported cases, and restoration before calling the implementation verified.

### Review and handoff
- Update findings with observed/derived/inferred labels.
- Ask `evidence-reviewer` to challenge high-impact claims.
- Export REA Evidence before closing; save IDA state and tool revisions.
- Mark each question answered, partially answered, or unresolved.
- Run `python tools/re_memory.py --case <case> checkpoint --label <phase>` and write a `re_memory.py handoff` with pinned event IDs before yielding.

## Parallelism rules

Good slices: separate functions with a shared contract, independent metadata inventories, offline trace queries, and a reviewer with no write access. Start each worker with `re_memory.py status`/`resume`, give it a unique actor ID, and require evidence-linked appends.

Acquire `idb:<hash>`, `vm:<name>`, `debugger:<session>`, or `build:<path>` leases with `re_memory.py acquire` before exclusive work. Release the token during cleanup. See `docs/MEMORY.md` for checkpoint/recovery semantics and Mnemopi's supplemental role.

Bad slices: two agents renaming the same IDB, two agents controlling x64dbg, whole-program “summarize everything” jobs, and a second agent rerunning the same producer because the first result was large.

OMP subagents do not inherit `AGENTS.md`; the non-negotiable rules live in `.omp/RULES.md`. MCP tools are added on top of a subagent's built-in `tools` allowlist, so a static profile must not register x64dbg at all.

## Context and retrieval

Use exact lexical/graph queries first: names, strings, imports, xrefs, call paths, RTTI, and metadata. Store large outputs as files or retained Evidence and page them. Add embeddings only after exact retrieval fails on a measured workload; a vector database is not a substitute for an analysis graph.

A useful handoff packet is usually:
- artifact digest and build;
- 1–3 focused function dossiers;
- relevant assembly windows and type declarations;
- a short runtime excerpt with trace indices;
- explicit unknowns and the next falsifier.

## Address and identity rules

Use `module.dll!0xRVA` for static and normalized runtime references. Keep `image_base`, runtime `VA`, and file offset as separate fields. For packed or manually mapped images, record the mapping before assigning an RVA. Never silently compare addresses from different builds.

## Windows x64 review checklist

- For the Microsoft x64 ABI, the first four integer/pointer arguments are normally `RCX`, `RDX`, `R8`, and `R9`; floating-point arguments use `XMM0`–`XMM3`. Verify the actual prototype and call sites rather than inferring every argument from register names.
- Account for the caller's 32-byte shadow store and stack alignment. Optimized functions may omit a conventional frame; use unwind data and assembly, not an assumed `push rbp` pattern.
- C++ `this` is normally the first integer argument, but vtable slot numbers, field offsets, and compiler-generated thunks are build-specific evidence, not portable truths.
- Use `.pdata`/`.xdata` unwind ranges as function-start evidence where present. Leaf functions can lack unwind entries; a missing entry is not proof that no function exists.
- Keep file offset, RVA, image-base-relative VA, and runtime VA distinct. Packed/manually mapped images need an explicit mapping before these identifiers can be correlated.

## Privacy and supply chain

Use local/private processing for proprietary binaries. Public Lumina metadata can include function names, prototypes, comments, file names, and hashes; use Private Lumina or disable pushing when that is not acceptable. Treat traces and dumps as potentially sensitive.

Pin MCP packages and plugin builds, review tool schemas, and update between cases rather than mid-investigation. Prefer stdio or loopback with authentication. Do not expose a debugger MCP on a network interface.

For system-VM topology, snapshots, and replay limits, read `docs/VM-LABS.md`. For MCP host→guest→debugger wiring and acceptance tests, read `docs/VM-MCP.md`. For process-VM and unpacking analysis, read `investigate-binary`. For implementation gates and release criteria, read `docs/CODING-WORKFLOW.md`.
