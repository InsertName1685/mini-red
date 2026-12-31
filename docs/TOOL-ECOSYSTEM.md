# Tool, plugin, and extension ecosystem

Scope: tools worth considering around IDA Pro, REA, x64dbg, WinDbg, OMP, and Windows game/protection targets. Do not install overlapping analysis-frontend MCP servers globally. For your stack, **IDA Pro + REA remains primary; everything else is optional or target-specific.**

## Analysis frontends and AI integrations

| Tool | What it adds | Fit |
|---|---|---|
| **Hex-Rays IDA MCP** | official GUI/headless access, multi-database/multi-agent coordination | primary IDA bridge; **IDA 9.4+** |
| **IDA Assist** | agent inside IDA against read-only IDB; included with IDA 9.4 SP1+ per docs; cloud/local backends depend on configuration | useful native agent, but don't duplicate IDA MCP tools in one session without a clear role |
| **REA** | Evidence ledger, format routing, summaries, comparison, runtime tools, IDA providers | primary orchestration/evidence layer |
| **mrexodia/ida-pro-mcp** | idalib supervisor/headless and legacy GUI MCP | your existing 2.0.0 integration; upstream recommends official MCP for new setups |
| **GhidraMCP** | Ghidra plugin + MCP; GUI/headless via PyGhidra, rename/decompile/list APIs | optional second frontend when IDA lacks architecture/decompiler or for independent verification |
| **ReVa** | Ghidra MCP with small tool outputs, plan/work threads, headless and PyGhidra, skill pack | strongest Ghidra-oriented agent workflow if you add one |
| **GhidrAssist / GhidrAssistMCP** | in-Ghidra LLM assistant or MCP | optional if already using Ghidra; avoid multiple Ghidra MCP plugins simultaneously |
| **Binary Ninja official MCP** | first-party binary analysis access from BN 6.0 | optional paid frontend |
| **Binary Ninja Sidekick** | commercial agentic analysis plugin/service over BN | optional if you own BN; review data/cloud handling |
| **radare2-mcp** | official r2 MCP; native C; read-only/sandbox/tool restrictions, HTTP multiplexing, SQL via r2xsql | good for scripting/CLI automation and reproducible pipelines, not needed to replace IDA |
| **r2ai / decai** | in-r2 LLM plugin with ReAct/autocomplete/decompile helpers; local or remote models | optional automated r2 tasks |
| **omp-re** | OMP plugin over radare2: 22 tools, `/re`, evidence store, HMAC audit log, report gate | worth evaluating for evidence-gated reports; requires radare2 6.1+ and OMP ≥17.2.4; no delegatable analyst agent yet |

Practical choice: keep **one** primary IDA bridge. Ghidra adds value for unsupported CPU families, independent decompiler comparison, and headless CI/firmware; radare2 adds value for scripted CLI analysis; Binary Ninja Sidekick is useful only if already in your workflow.

Sources: [Hex-Rays MCP](https://github.com/HexRaysSA/ida-mcp), [IDA Assist](https://docs.hex-rays.com/add-ons/assist/overview), [REA](https://github.com/morluto/rea), [ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp), [GhidraMCP](https://github.com/LaurieWired/GhidraMCP), [ReVa](https://github.com/cyberkaida/reverse-engineering-assistant), [radare2-mcp](https://github.com/radareorg/radare2-mcp), [r2ai](https://github.com/radareorg/r2ai), [omp-re](https://github.com/lancejames221b/omp-re), [Binary Ninja MCP](https://docs.binary.ninja/guide/mcp.html), [Sidekick](https://docs.sidekick.binary.ninja/).

## Static and scripting tools

| Area | Tools | Use |
|---|---|---|
| IDA libraries | FLIRT, Lumina (Public/Private), IDA Domain/IDAPython, `idalib`, IDA Vault/Teams where licensed | library recognition, scripted analysis, shared databases/versioning |
| Diffing | Diaphora, BinDiff, Ghidra Version Tracking | compare builds/functions; validate changed behavior dynamically |
| PE inspection | Detect It Easy, PE-bear, `pefile`, LIEF | format inspection, hashing, section/resource/import edits, quick triage |
| Lift/disassemble | Capstone, Iced, Keystone, Zydis | write custom tracers/unpackers/patchers; avoid parsing disassembly strings |
| FLOSS/capa/YARA-X | Mandiant FLOSS, capa, VirusTotal YARA-X | string extraction, capability triage, pattern rules; not proof of runtime behavior |
| Symbol/data recovery | GoReSym, rustbinsign/RIFT | Go/Rust symbol/type/library recovery when those runtimes appear |

Build tools such as LIEF and `pefile` should be pinned and tested; 32/64-bit PE and malformed-input cases break parsers. Custom Python/C++ tools are often better than fragile IDA-specific scripts because they can run in CI and headless analysis.

## Dynamic, unpacking, and instrumentation

| Goal | Tools | Notes |
|---|---|---|
| User-mode debugger | x64dbg/`headless.exe`, WinDbg, TTD | current x64dbg snapshots include scripted headless testing; use GUI/MCP for interactive sessions and TTD for replayable short windows |
| IAT reconstruction | Scylla, PE-sieve `/imp`, dump output | Scylla remains the standard manual IAT rebuilder; PE-sieve has several import-recovery modes and a DLL API |
| Memory dumps | PE-sieve, Hollows Hunter, MalUnpack | PE-sieve scans one process; Hollows Hunter all processes; MalUnpack deploys a sample and dumps unpacked payload |
| Unpacking framework | libpeconv, Unipacker | libpeconv provides manual PE loading/remapping/import helpers; Unipacker emulates known packers (ASPack, FSG, MEW, MPRESS, PEtite, UPX, YZPack) and needs API stubs for others |
| Windows emulation | Qiling, Speakeasy, Unicorn | Unicorn is CPU-only; Qiling adds PE/loader/Windows APIs and driver support via Demigod; Speakeasy models Win32 APIs, drivers/IRPs and shellcode |
| INSTRUMENTATION | Frida, Intel Pin, DynamoRIO | Frida for JS hooks/Stalker; Pin/DynamoRIO for compiled instrumentation/tracing; measure overhead |
| Anti-debug experiments | ScyllaHide, TitanHide, x64dbg plugins | ScyllaHide hooks user-mode APIs; TitanHide is kernel-mode. Disable/compare to know what each changes |
| Symbolic/IR tooling | Triton, angr, Miasm, Z3 | use on a bounded function/VM handler/solver slice; set explicit models and limits |
| Protocol/syscall observation | Procmon, Wireshark, ETW/WPR, Frida, API Monitor | combine system/network/API evidence; record filters and dropped events |

### Process emulation methods (use `investigate-binary`)
- **Unicorn:** only registers/memory; you implement PEB, loader, imports, exception semantics.
- **Qiling:** PE loader, DLL stubs, Windows registry/filesystem/API layer; still incomplete for protected/complex games.
- **Speakeasy:** Win32 API models and driver/IRP execution; its run report exposes errors when a run stops early.
- **Unipacker:** emulation-based automatic unpacking for a defined packer list; not a substitute for VMProtect/Themida research.
- **Full system VM:** most faithful, slower, allows kernel debugging and snapshots; configure it with `vm-lab`.
- **PANDA:** whole-system record/replay for x86/x86_64/ARM; same-build 64-bit trace compatibility, plugin interface for dynamic analysis.

Sources: [PE-sieve](https://github.com/hasherezade/pe-sieve), [Scylla](https://github.com/NtQuery/Scylla), [libpeconv](https://github.com/hasherezade/libpeconv), [Unipacker](https://github.com/unipacker/unipacker), [Qiling](https://github.com/QilingFramework/qiling), [Speakeasy](https://github.com/mandiant/speakeasy), [PANDA](https://github.com/panda-re/panda), [TTD](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-overview), [ScyllaHide](https://github.com/x64dbg/ScyllaHide), [Triton](https://github.com/JonathanSalwan/Triton), [angr gotchas](https://docs.angr.io/en/latest/advanced-topics/gotchas.html), [Miasm](https://github.com/cea-sec/miasm).

## Game and managed ecosystems

- Unity Mono: ILSpy, dnSpyEx, BepInEx/MelonLoader for runtime injection/mod frameworks, Il2CppInterop for IL2CPP interop.
- Unity IL2CPP: Cpp2IL, Il2CppDumper, Il2CppInspector; compare recovered metadata and native code.
- Unreal: UE4SS, Dumper-7, FModel, retoc, UnrealPak; use reflection/JMAP/USMAP dumps before naming engine classes manually.
- Godot: GDRE Tools; GDExtension remains native.
- Runtime structure recovery: ReClass.NET and Cheat Engine pointer maps/scans; then copy validated declarations to IDA.
- Asset extraction: AssetRipper for Unity; FModel/GDRE; keep extracted asset versions and licenses separate.

## Kernel and Windows development

| Tool | Use |
|---|---|
| Visual Studio + WDK + SDK | driver projects, INF, test-sign deployment, Windows target version |
| Microsoft Windows-driver-samples | nearest KMDF/WDM/filter/NDIS starting point |
| CodeQL driver query suites | `mustfix`/`recommended`/`experimental` suites from Microsoft Supplemental Tools |
| `/analyze` + SAL annotations | compile-time driver analysis; SAL encodes buffer sizes/direction and IRQL assumptions |
| KMDF Verifier + Driver Verifier | runtime framework/DDI/memory/IRQL checks on VM |
| WinDbg + KDNET + symbol server | kernel debugging/bugcheck analysis |
| `InfVerif`, `pnputil`, `signtool`, `makeappx`/`inf2cat` | package verification, install, signing |
| WPR/ETW/TraceLogging, DebugView | driver event recording; avoid timing-sensitive tests without controls |
| SDV | useful on older WDKs; **retired from WDK builds newer than 26017** |

Suggested environment: separate build host and target VM; snapshots; build matrix of at least one clean VM and one with verifier enabled. Use CodeQL + `/analyze` + verifier, not a single tool.

## Evidence and application inventory
Sysinternals accelerates component mapping: Autoruns (startup locations), ListDLLs (loaded modules), Handle (open handles), Sigcheck (versions/signatures), Process Explorer (process tree, handles, modules), Process Monitor (file/registry/process events), DebugView (OutputDebugString/DbgPrint). Wireshark/ETW/WPR cover network and event traces. For a comprehensive anti-cheat report, these map the installation and runtime state; they do not establish server-side behavior.

## Online research and VM MCP additions

- **Firecrawl MCP/CLI:** current web search, page scraping, developer documentation/issues, research papers, and source snapshots. Use `online-research`; do not treat scraped text as target evidence.
- **`windbg-hyperv-mcp`:** integrated Hyper-V VM tasks, SSH/SCP guest access, KDNET, optional Frida/dbgsrv/TTD. Best first route for a Windows Hyper-V guest.
- **`hyperv-console-mcp`:** Hyper-V console, PowerShell Direct, serial/KDNET, and lab receipts; alpha, with per-VM access levels.
- **`hvlab-mcp` + `glslang/windbg-mcp`:** modular Hyper-V control plus live user/kernel debugging and TTD. hvlab alone does not implement live KD.
- **`memoryforensics1/windbg-mcp` / `winvm-mcp`:** integrated VMware debugging from Windows or Linux respectively.
- **`mcp-virtualbox` / `desktop-hypervisor-mcp`:** VirtualBox/VMware lifecycle, guest operations, screenshots, and transfer; pair with a debugger MCP.
- **Proxmox/libvirt MCP:** remote VM control and guest-agent/SSH operations; a guest debugger is still required.

See `docs/VM-MCP.md` for the host→guest→debugger architecture and acceptance tests, and `docs/ONLINE-RESEARCH.md` for the research ledger and Firecrawl setup.

## What not to stack
- Two IDA MCP servers, two x64dbg plugins owning one channel, or multiple debugger MCPs in one profile cause ambiguous tool selection and race conditions.
- Vector databases over raw pseudocode are usually inferior to exact name/string/xref/type queries and focused Evidence pages.
- Unipacker/Qiling/Speakeasy are not general VMProtect/Themida devirtualizers; use them as investigation backends and verify their output.
- Public Lumina/cloud model services may receive names, prototypes, comments, file names, and hashes; use Private Lumina/local models when that matters.

## Adoption order for your setup
1. Keep REA + IDA + one x64dbg MCP; add WinDbg/TTD, PE-sieve/Scylla, ReClass.NET.
2. Add Ghidra/ReVa only if you need unsupported architectures, a second decompiler, or headless CI.
3. Add Unipacker/Qiling/Speakeasy/Triton when `investigate-binary` identifies an unpacker/process-VM problem that requires them.
4. Add r2/omp-re for automation experiments, not as a second primary UI.
5. Add WDK + CodeQL + verifier + VM only when you actually build kernel code.
