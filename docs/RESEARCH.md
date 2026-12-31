# Research notes and primary sources

Research performed for this workbench; tool capabilities and version requirements can change. Recheck the linked documentation before installation.

## Local relocation and Hyper-V readiness

- In a local workbench checkout, project root is the cloned directory; Firecrawl and VMware MCP source (when present in a development checkout) are under `third_party/`, and raw research is under `research/`.
- Hyper-V was subsequently enabled through `tools/Enable-ReHyperV.ps1`; the authorized reboot completed and `tools/Test-ReHyperV.ps1 -RequireHyperV` now passes with `vmms` running.
- Hyper-V integration is provided through `docs/HYPERV-SETUP.md`, `hyperv-console-mcp`, and the guest-debug acceptance sequence. `RE-Win11-Lab` was provisioned from the local Windows 11 ISO and live user-mode execution/debugging passed.
- The project-local `.omp/mcp.json` registers Hyper-V console, case memory, IDA, Firecrawl, x64dbg, and VMware WinDbg MCP for this project only. `docs/VM-EXECUTION.md` and `vm-operator` define real guest execution, file transfer, process interaction, debugging, export, and cleanup.

## Integration and orchestration

- [REA repository](https://github.com/morluto/rea) and [REA IDA provider guide](https://github.com/morluto/rea/blob/main/docs/providers/ida-provider.md): provider profiles, private headless copies, saved-database handling, retained Evidence, and lifecycle limits.
- [Official Hex-Rays IDA MCP](https://github.com/HexRaysSA/ida-mcp) and [getting started](https://docs.hex-rays.com/add-ons/mcp/getting-started): IDA 9.4+, idalib, Python 3.11+, GUI/headless workflows, and OMP installation.
- [mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp): current upstream recommendation to prefer the official server; modern idalib supervisor and prompting limitations.
- [OMP MCP](https://omp.sh/docs/mcp), [context files](https://omp.sh/docs/context-files), [subagent authoring](https://omp.sh/docs/subagent-authoring), and [model roles](https://omp.sh/docs/roles): project configuration, `RULES.md` inheritance, MCP tool behavior, namespaces, and model routing.
- [Fireworks Nexus open models](https://docs.fireworks.ai/nexus/open-models): current model catalog, Auto routing, aliases, and pinned versions.

## Windows static/dynamic analysis

- [WinDbg Time Travel Debugging overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-overview): user-mode-only replay, read-only history, sensitive trace contents, large files, and recording overhead.
- [Microsoft KDNET Hyper-V setup](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/setting-up-network-debugging-of-a-virtual-machine-host): supported kernel-debugging topology and VM configuration.
- [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) and [ProcDump](https://learn.microsoft.com/en-us/sysinternals/downloads/procdump): file/Registry/process observation and dump capture.
- [Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention) and [x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64): register arguments, shadow store, stack/unwind rules, and leaf-function caveats.
- [x64dbg trace format](https://help.x64dbg.com/en/latest/developers/tracefile.html): recorded trace structure.
- [bromoket/x64dbg_mcp](https://github.com/bromoket/x64dbg_mcp): local stdio bridge, loopback/token security, and debugger operations.
- [cipherwire/x64dbg-mcp](https://github.com/cipherwire/x64dbg-mcp): native named-pipe bridge and documented offline trace reader.
- [capa limitations](https://github.com/mandiant/capa/blob/master/doc/limitations.md): packer, wrapper, and loop-scope limitations.
- [YARA-X](https://github.com/VirusTotal/yara-x): current maintained pattern-matching implementation.
- [ReClass.NET](https://github.com/ReClassNET/ReClass.NET): runtime structures, RTTI, vtables, PDB display, and memory analysis.
- [Diaphora](https://github.com/joxeankoret/diaphora): IDA program diffing.

## Game formats

- [Cpp2IL](https://github.com/SamboyCoding/Cpp2IL): IL2CPP recovery, ISIL/CIL pipeline, and explicit work-in-progress limitations.
- [dnSpyEx](https://github.com/dnSpyEx/dnSpy): managed assembly editing/debugging revival.
- [UE4SS dumpers](https://docs.ue4ss.com/dev/feature-overview/dumpers.html): object, C++/UHT, USMAP, and JMAP dumps, including force-load instability and layout caveats.
- [Dumper-7](https://github.com/Encryqed/Dumper-7): Unreal SDK generation.
- [FModel](https://github.com/4sval/FModel): Unreal archive exploration.
- [retoc](https://github.com/trumank/retoc): IoStore `.utoc/.ucas` operations and Zen/Legacy conversion compatibility.
- [GDRE Tools](https://github.com/GDRETools/gdsdecomp): Godot project/PCK/GDScript recovery and GDNative/GDExtension limitation.

## AI reliability and security

- [REBench](https://arxiv.org/html/2604.27319): ground-truth difficulties for stripped-binary type/name recovery and the danger of oversimplified evaluation.
- [mrexodia/mcp-reversing-dataset](https://github.com/mrexodia/mcp-reversing-dataset): example task/prompt/transcript corpus, not a comprehensive leaderboard.
- [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html): least privilege, tool poisoning, supply chain, human approval, and untrusted tool results.
- [Hex-Rays Lumina overview](https://docs.hex-rays.com/add-ons/lumina/overview): public/private metadata sharing, function metadata contents, and private-server option.
- [Triton](https://triton-library.github.io/documentation): dynamic symbolic execution and taint-analysis building blocks.
- [angr optimization](https://docs.angr.io/en/latest/advanced-topics/speed.html) and [gotchas](https://docs.angr.io/en/latest/advanced-topics/gotchas.html): symbolic-execution cost and modeling limitations.

## Local observations

- This session had no registered MCP servers; the workbench does not claim to have audited the user's persistent Tern profile.
- `idalib-mcp` was on PATH and its Python package reported `ida-pro-mcp` 2.0.0.
- `capa` and `floss` were on PATH. `rea`, IDA executables, `x64dbg`, `windbg`, and `frida` were not on this session's PATH; absence from PATH is not proof that they are not installed.
- OMP 19.9.0 is installed locally. Its plugin CLI supports `doctor --local`, `link --local`, and `--dry-run`; the package is tested with those commands rather than installed globally.

## Additional ecosystem research

- [GhidraMCP](https://github.com/LaurieWired/GhidraMCP), [ReVa](https://github.com/cyberkaida/reverse-engineering-assistant), and [GhidrAssistMCP](https://github.com/symgraph/GhidrAssistMCP): alternative Ghidra integrations; choose one frontend rather than stacking bridges.
- [radare2-mcp](https://github.com/radareorg/radare2-mcp), [r2ai](https://github.com/radareorg/r2ai), and [omp-re](https://github.com/lancejames221b/omp-re): scripted radare2 analysis, AI plugins, and an OMP-native evidence/report plugin.
- [Binary Ninja MCP](https://docs.binary.ninja/guide/mcp.html) and [Sidekick](https://docs.sidekick.binary.ninja/): optional commercial frontend/agent ecosystem.
- [PE-sieve](https://github.com/hasherezade/pe-sieve), [Scylla](https://github.com/NtQuery/Scylla), [MalUnpack](https://github.com/hasherezade/mal_unpack), and [libpeconv](https://github.com/hasherezade/libpeconv): dynamic dumping, IAT rebuilding, and custom PE reconstruction.
- [Unipacker](https://github.com/unipacker/unipacker), [Qiling](https://github.com/QilingFramework/qiling), [Speakeasy](https://github.com/mandiant/speakeasy), and [PANDA](https://github.com/panda-re/panda): emulation and replay backends with different fidelity/coverage tradeoffs.
- [ScyllaHide](https://github.com/x64dbg/ScyllaHide) and [TitanHide](https://github.com/mrexodia/TitanHide): user-mode and kernel-mode anti-anti-debug experiment tooling; record exactly what each changes.
- [Microsoft Windows driver samples](https://github.com/microsoft/Windows-driver-samples), [WDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk), [driver CodeQL suites](https://github.com/microsoft/Windows-Driver-Developer-Supplemental-Tools), [KMDF Verifier](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/using-kmdf-verifier), and [Driver Verifier](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/driver-verifier): driver implementation and validation stack.
- [Static Driver Verifier retirement](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/static-driver-verifier): SDV is retired from WDK builds newer than 26017; use Code Analysis, CodeQL, and runtime verifiers accordingly.
- [Hyper-V checkpoints](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/checkpoints), [VirtualBox manual](https://www.virtualbox.org/manual/), [QEMU record/replay](https://www.qemu.org/docs/master/system/replay.html), and [Windows Sandbox configuration](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file): lab/snapshot/replay options.
- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final): assessment planning, evidence, and reporting structure; adapted here for anti-cheat research reports.

## Firecrawl and VM MCP research

- [Firecrawl repository](https://github.com/firecrawl/firecrawl), [official Firecrawl MCP server](https://github.com/firecrawl/firecrawl-mcp-server), [current MCP tool documentation](https://docs.firecrawl.dev/mcp-server/tools), and [Developer Index skill](https://github.com/firecrawl/skills/blob/main/skills/core/firecrawl-developer-index/SKILL.md): local/cloud/self-hosted deployment, search/scrape/map/crawl, developer/research indexes, keyless limits, and current tool-surface changes.
- [Firecrawl Research Index skill](https://github.com/firecrawl/skills/blob/main/skills/core/firecrawl-research-index/SKILL.md): paper search, related-work expansion, and in-body verification; ordinary research-category web search is a different feature.
- [windbg-hyperv-mcp](https://github.com/y637F9QQ2x/windbg-hyperv-mcp) and [hyperv-lpe-lab](https://github.com/y637F9QQ2x/hyperv-lpe-lab): integrated Hyper-V VM tasks, SSH/SCP guest access, KDNET, optional Frida/dbgsrv/TTD, and published-server setup.
- [hyperv-console-mcp](https://github.com/maiconzeraxd/hyperv-console-mcp): Hyper-V console, PowerShell Direct, serial/KDNET, lab receipts, and per-VM access profiles; upstream labels the project alpha and documents its live-test scope.
- [hvlab-mcp](https://github.com/immutex/hvlab-mcp): typed Hyper-V control plane and PowerShell Direct; its README explicitly lists live KD and guest inspection as not implemented.
- [glslang/windbg-mcp](https://github.com/glslang/windbg-mcp), [remote listener](https://github.com/glslang/windbg-mcp/blob/main/docs/remote-listener.md), and [Hyper-V debugging](https://github.com/glslang/windbg-mcp/blob/main/docs/hypervisor-debugging.md): live user/kernel debugging, TTD, SSH-forwarded HTTP, endpoint identity, and experimental hypervisor-debugging limitations.
- [Microsoft WinDbg MCP overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/windbg-mcp-overview): local proxy/named-pipe architecture, one active client per WinDbg session, and official client-support boundaries.
- [memoryforensics1/windbg-mcp](https://github.com/memoryforensics1/windbg-mcp), [winvm-mcp](https://github.com/Gabriel-Lacorte/winvm-mcp), [mcp-virtualbox](https://github.com/Rishaad-AWN/mcp-virtualbox), [desktop-hypervisor-mcp](https://github.com/bryanjbelanger/desktop-hypervisor-mcp), [Proxmox MCP](https://github.com/ry-ops/proxmox-mcp-server), and [libvirt-mcp](https://github.com/rzippert/libvirt-mcp): alternative VM control, guest execution, and debugger integration routes.
- [OMP MCP configuration](https://omp.sh/docs/mcp): project/profile scopes, stdio/HTTP transports, `${VAR}` secret substitution, and per-server instructions/timeouts.

## Firecrawl usage in this research pass

The Firecrawl repository was cloned locally under `third_party/firecrawl`. The official keyless CLI was then used for search, Developer Index search, and scrapes of the current Firecrawl MCP tools, Microsoft WinDbg MCP overview, and Hyper-V integration material. Raw results are saved under the project’s `research/firecrawl/` directory and are not copied into the release package. No target artifact was uploaded.

## Local integration verification

- Firecrawl MCP `3.47.0` completed a direct stdio `initialize`/`tools/list` smoke test: 26 tools, including `firecrawl_search` and `firecrawl_scrape`.
- `memoryforensics1/windbg-mcp` was cloned and built with `dotnet build -c Release`: 0 warnings and 0 errors. After the local snapshot/precondition fixes, its direct MCP smoke test registers 30 tools, including VM lifecycle, KDNET, guest execution, Frida, and state tools.
- The VMware server was extended with `vm_snapshot_create` and its Frida precondition was corrected. The rebuilt suite passes 126 of 126 tests and the direct MCP smoke test registers 30 tools. The source changes are local to `third_party/windbg-mcp`.
- Local host readiness: VMware `vmrun` responds; VirtualBox 7.0.20 is installed but `VBoxSDS` is disabled; Hyper-V PowerShell/VMMS is available after the authorized reboot. .NET SDK 9.0.308 and .NET 8/9/10 runtimes are present. The harmless Windows `where.exe` fixture was used for host and guest debugger tests.
- `firecrawl-local` is not installed as a binary; the official CLI and MCP package were run through `npx`. The reusable `tools/Test-ReMcp.py` script passed against both Firecrawl and the built VMware server.
- The repeatable `tools/Test-ReWorkflow.py --network --gui --live-vm --require-all` suite completed with 14 passes and 0 failures/blocked/skipped: IDA headless export, real IDA MCP open/list/analyze/close, Rizin, capa, FLOSS, Firecrawl MCP, x64dbg headless start/assert/detach, VMware MCP, Hyper-V readiness/MCP, case memory, live Hyper-V guest execution/debugging/cleanup, Firecrawl scrape, and ReClass GUI startup/close. Results are in `cases/.scratch/workflow-smoke/workflow-smoke.json`.
- x64dbg's current snapshot includes `headless.exe -testing`; one earlier run returned a settings-save warning after a functional pass, so the workflow runner checks both the official final marker and process exit code.

## Long-horizon memory research (current pass)

- [OMP memory documentation](https://omp.sh/docs/memory) and the [Mnemopi backend contract](https://github.com/can1357/oh-my-pi/blob/main/docs/mnemosyne-memory-backend.md) establish local project-scoped memory, explicit recall/retain tools, and the limitation that subagents alias the parent's memory rather than maintaining independent retain loops.
- [memdex](https://github.com/ChoYugyeong/memdex), [agent-handoff-memory](https://github.com/JusticeUA/agent-handoff-memory), and [sqlite-memory-mcp](https://github.com/RMANOV/sqlite-memory-mcp) provide useful patterns for SQLite WAL coordination, explicit handoffs, supersession/stale references, token-checked ownership, and consistent backups. The workbench implements the needed subset locally rather than adding another daemon.
- `tools/re_memory.py` is the canonical append-only case store; `tools/re_memory_mcp.py` exposes nine case tools over both OMP newline MCP and Content-Length framing. `.omp/config.yml` leaves optional Mnemopi conversation retention disabled; the case database remains authoritative for evidence and parallel coordination.
- `tools/Test-ReMemory.py` passed case initialization, FTS/punctuation queries, stale handoff detection, checkpoint SHA-256, lease contention/token release, 20 concurrent process writes, real MCP calls, path-boundary rejection, and invalid-supersession rejection. `tools/Test-ReMcp.py` also passed all nine tools through OMP's newline transport.
- Firecrawl was used for the memory-system research pass, including source discovery and primary-page snapshots for OMP memory, memdex, agent-handoff-memory, and sqlite-memory-mcp. Results are retained in `research/firecrawl/`; Firecrawl is the workflow's web research dependency.

## Current live-lab findings

- `tools/Enable-ReHyperV.ps1` completed elevated staging of Hyper-V and its PowerShell management feature, set `hypervisorlaunchtype auto`, and the authorized reboot activated it. `tools/Test-ReHyperV.ps1 -RequireHyperV` passes.
- `RE-Win11-Lab` was provisioned with `tools/New-ReHyperVLab.ps1` from the local Windows 11 Pro ISO. `tools/Test-ReHyperVGuest.py` passed checkpoint creation, PowerShell Direct identity, hash-verified transfer, synthetic console input, Notepad observation, guest-side CDB debugging, checkpoint restoration, and post-restore cleanup verification. Evidence is in `cases/.scratch/hyperv-guest-acceptance/result.json`.
- VMware MCP protocol and tool discovery pass. Live VMware guest execution is optional until a user-owned test VM is configured locally with VMware encryption and guest credentials via `tools/Configure-ReVmware.ps1` (stored only in local `third_party/windbg-mcp/publish/appsettings.json`, excluded from git). No local VM paths or guest credentials are included in this repository.
