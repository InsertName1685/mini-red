# Setup guide

This is a workbench template, not an installer. It does not alter the existing Tern/OMP profile or install IDA, debugger plugins, drivers, or models.

## 0. Python dependencies (and Hyper-V checkpoint-timeout patch)

### Model choice (optional)
Shipped agent profiles do not hardcode model vendors: scouts use the `@smol` role and specialists/reviewers use `@slow`, resolved through your own OMP `modelRoles` (e.g. `~/.omp/agent/config.yml`). Agents without an explicit role inherit your session/default model. To override models locally in a Mini Red checkout without tracking changes in git, create `.omp/config.local.yml` (`gitignore`d) with your own `modelRoles:` map. For Mini Red's tested Fireworks Nexus Kimi/DeepSeek preset, copy `config/model-roles.fireworks.example.yml` into `.omp/config.local.yml`.

Run the Python dependency installer (creates `<workbench>/.venv` by default; `-SystemPython` uses the system interpreter):

```powershell
.\tools\Install-RePythonDeps.ps1
```

It installs `requirements.txt` (`capstone`, `pefile`, `pycdlib`, `Pillow`, `mcp`, `pywin32`) and `hyperv-console-mcp`:
- If `third_party/hyperv-console-mcp` is present (source workspace), it installs it editable (`pip install -e ...`).
- In a release bundle without `third_party/`, it installs `hyperv-console-mcp` from PyPI.

It then runs `tools/Apply-ReHypervPatch.py` (idempotent, verified by `Test-ReHypervPatch.py` in the gate). The patch (`patches/hyperv-console-mcp-checkpoint-timeouts.patch` and its `.manifest.json`) fixes a verified `hyperv-console-mcp` 0.3.0 defect where `WmiBackend.invoke` dropped `timeout` so checkpoint jobs used a hard-coded 60s timeout and `checkpoint_create` abandoned snapshots on timeout before renaming them, leaving unnameable orphan checkpoints. On a full 4 GB lab VM, one real checkpoint committed in ~60.9s (0.9s past that 60s limit), failing the workflow gate. The patch forwards timeout budgets, serializes `WmiBackend` host calls with a lock (thread-local COM connections preserved), and recovers/renames late-committing snapshots. Restore instructions are in `patches/hyperv-console-mcp-checkpoint-timeouts.manifest.json`.

IDA Python modules (`idaapi`, `idc`, `idautils`) come from IDA itself—never pip-install them.

## 1. Hardware and isolation

For large game targets, a practical starting point is 64 GB RAM, an NVMe drive with substantial free space, and a separate disposable Windows VM. This is a capacity recommendation, not a vendor minimum. Keep trace storage separate from the system drive when possible.

Use two VM profiles:
- **user-mode:** x64dbg, Procmon/ProcDump, WinDbg/TTD, managed/game tooling; checkpoint before each experiment.
- **kernel:** a dedicated target VM and a separate WinDbg host using Microsoft's KDNET instructions. Use dedicated test accounts and explicit host-share/network settings; record them in the case baseline.

Windows Sandbox is useful for small disposable user-mode checks, not a substitute for a controlled kernel lab. A VM is not proof that a malicious or privileged target is harmless.

## 2. Keep or add

For Hyper-V integration, read `docs/HYPERV-SETUP.md` and run `tools/Test-ReHyperV.ps1` before selecting a VM. The readiness check is read-only; `tools/Enable-ReHyperV.ps1` performs elevated feature staging without rebooting, and checkpoints/KDNET remain separate explicit setup steps.

For long-horizon work, read `docs/MEMORY.md` and `.omp/skills/case-memory/SKILL.md`. New cases initialize `memory/case.db`; the project-local `case-memory` MCP exposes recall, handoffs, checkpoints, and resource leases. `.omp/config.yml` keeps Mnemopi disabled by default; the case database is the authoritative evidence and coordination store. Run `python tools/Test-ReMemory.py` after changing this layer.

| Priority | Tool | Reason |
|---|---|---|
| Keep | REA | evidence ledger, format routing, summaries, comparisons |
| Keep | IDA Pro/Hex-Rays | best primary static workspace for this workload |
| Keep | x64dbg + one MCP | focused Windows user-mode experiments |
| Add | WinDbg + TTD | replayable user-mode evidence and dump analysis |
| Add | ReClass.NET | C++ layout, RTTI, vtables, runtime field validation |
| Add | ILSpy + dnSpyEx | Mono/.NET reading and authorized managed debugging |
| Add | Cpp2IL | Unity IL2CPP metadata/native recovery; verify output |
| Add | UE4SS + Dumper-7 | Unreal reflection/SDK/property recovery in owned instances |
| Add | FModel + retoc | Unreal archive browsing and supported IoStore conversion |
| Add | GDRE Tools | Godot PCK/GDScript recovery |
| Add | capa + FLOSS + YARA-X | triage and pattern evidence, not verdicts |
| Optional | Diaphora | build-to-build function diffing |
| Optional | Triton/Z3 or angr | bounded crackme predicates and VM slices |
| Optional | Frida/Pin/DynamoRIO | instrumentation only when a debugger cannot answer efficiently |
| Add for unpacking | PE-sieve + Scylla + libpeconv | memory dumping, IAT reconstruction, and custom PE rebuilding |
| Add for process emulation | Qiling or Speakeasy; Unicorn for slices | API/driver emulation and handler-level experiments under `investigate-binary` |
| Add for kernel coding | Visual Studio + WDK + SDK | real driver projects, deployment, signing, and static analysis |
| Add for kernel testing | CodeQL driver suites + KMDF Verifier + Driver Verifier | compile-time and runtime driver validation |
| Optional | Hyper-V/VMware/VirtualBox/QEMU/PANDA | system VMs, snapshots, full-system execution, replay, and lab automation |
| Add for Hyper-V | `windbg-hyperv-mcp` or `hyperv-console-mcp` + WinDbg MCP | VM lifecycle, guest access, KDNET, and debugger control through MCP |

Do not install every optional tool on day one. Add a tool when a case demonstrates the missing capability.

## 3. IDA/REA integration choice

### IDA 9.4 or newer
Prefer the official Hex-Rays IDA MCP. Prerequisites documented by Hex-Rays: IDA 9.4+, idalib, Python 3.11+, Git, and uv. Install through HCLI after reviewing the plan:

```powershell
uvx ida-hcli mcp install
```

The official server supports GUI collaboration and headless workers. For REA's `hexrays` profile, use `config/ida-hexrays.example.json` as the starting point and follow the REA provider guide. REA headless analysis uses a private copy; it does not make your live GUI database a shared read/write session. The official profile can start from a saved `.i64`/`.idb` copy, preserving saved annotations.

### IDA 9.0–9.3 / existing idalib setup
Your existing `idalib-mcp` is the practical REA headless route. The local machine currently exposes `ida-pro-mcp` package version 2.0.0; the live tool catalog still needs to be checked after connection. `config/ida-headless.json` uses one worker and a private scratch directory.

The upstream mrexodia project now recommends the official Hex-Rays server for new installations. Do not register several IDA servers with overlapping names/tools. REA's attached native GUI profile is a separate, limited integration; it is not the same as the official Hex-Rays GUI workflow.

### REA registration
If REA is already managed by your Tern/OMP setup, keep that registration and only set the provider configuration. Otherwise, adapt `config/mcp.rea.example.json` into `.omp/mcp.json` and set the absolute paths for this workbench. The example pins the REA package version from the installed workflow documentation; check for a newer reviewed release before adopting it.

Create the scratch directory before starting REA:

```powershell
New-Item -ItemType Directory -Force .\cases\.scratch
```

Use `/mcp reload`, then `/mcp list` and `/mcp test rea`. A successful registration/doctor check does not prove target binding, function switching, or complete analysis. Test two known functions and compare their addresses and pseudocode.

## 4. x64dbg profile

Keep the debugger out of the static profile. Adapt `config/mcp.x64dbg.example.json` into a separate OMP profile's `mcp.json`, or mount it only for a dynamic session. The example uses the bromoket server's documented stdio bridge and a pinned package version; use the plugin from the same reviewed release.

If your existing server is cipherwire/x64dbg-mcp instead, keep it if it is stable. Its documented offline `.trace32`/`.trace64` reader is useful for the trace-analyst role. Do not run two plugins that both try to own the same debugger control channel.

Use loopback and an authentication token where supported. Require explicit approval for memory writes, patches, scripts, process launch/attach, and cleanup. Never expose the debugger endpoint beyond localhost.

## 5. OMP model roles

Start with explicit roles rather than allowing a router to change models unpredictably during a long investigation:

| Role | Starting choice | Job |
|---|---|---|
| `default` / `slow` | strongest reasoning model available in your configured provider(s) (any OMP-supported model works) | synthesis, ambiguous control flow, final interpretation |
| `smol` / `task` | a faster, cheaper model in your configured provider(s) | bounded retrieval, inventory, formatting |
| `advisor` | a different model family from the primary (optional) | independent evidence challenge |
| custom / local endpoint | any model or local server you configure in OMP | optional alternate hypotheses, not ground truth |

These are starting assignments, not benchmark winners. Pin exact provider/model IDs after running `omp models find <name>`; Nexus aliases and Auto can change. Record the model actually used in each case. Use the evaluation protocol in `evals/README.md` before trusting a model with types, addresses, or solver output.

## 6. First-run acceptance checks

- [ ] Original file digest is unchanged after intake.
- [ ] REA opens the intended artifact and reports the selected provider.
- [ ] Two known functions return distinct, correct addresses and pseudocode.
- [ ] Large pseudocode is paged through retained Evidence rather than pasted wholesale.
- [ ] Static profile has no x64dbg server.
- [ ] Dynamic profile has a VM/checkpoint and an experiment card.
- [ ] A harmless test binary produces a trace with module bases and a verified stop/detach.
- [ ] Findings contain evidence citations and unresolved questions.
- [ ] No sample, trace, credential, or proprietary metadata is sent to an unapproved external service.
- [ ] A coding task has a written contract, oracle, negative cases, and a reproducible build/test command.
- [ ] A driver task names the WDK/target VM and records signing, verifier, and KDNET settings.
- [ ] An unpacker task records OEP evidence, import reconstruction, output PE validation, and a clean-snapshot behavior test.
- [ ] A bypass experiment has a patch/environment manifest, baseline comparison, side-effect checks, and restoration result.
- [ ] `tools/Test-ReMcp.py` confirms the selected research/debugger server's actual tool surface.
- [ ] `python tools/Test-ReWorkflow.py --network --gui` has a saved result manifest; investigate every `fail` and treat `blocked`/`skip` as unverified.
- [ ] A Firecrawl research snapshot and SHA-256 manifest are saved under the case's `research/` directory.

## 7. Research and VM MCP setup

For online knowledge-gap coverage, use `online-research` and choose one Firecrawl route from `docs/ONLINE-RESEARCH.md`. The stdio example uses `firecrawl-mcp@3.47.0`; `mcp.firecrawl-local.example.json` uses the downloaded Firecrawl Local binary with public-only fetching; the hosted example uses the keyless search/scrape/parse endpoint. Keep API keys in `${FIRECRAWL_API_KEY}` environment substitution.

For guest debugging, do not register every VM server. Choose one route from `docs/VM-MCP.md`:
- **Hyper-V integrated:** `windbg-hyperv-mcp` + `hyperv-lpe-lab` for VM tasks, SSH/SCP, KDNET, optional Frida/dbgsrv/TTD.
- **Hyper-V modular:** `hvlab-mcp` for control/guest execution plus `glslang/windbg-mcp` for live debugging/TTD.
- **Hyper-V console/lab:** `hyperv-console-mcp` for console, guest, serial/KDNET, and receipt-producing lab cycles; it is alpha.
- **VMware:** `memoryforensics1/windbg-mcp` on Windows or `winvm-mcp` on Linux.
- **VirtualBox:** `mcp-virtualbox` plus a separate WinDbg/x64dbg guest channel.
- **Proxmox/KVM:** Proxmox/libvirt MCP for control plus a guest debugger channel.

Start read-only. Run the VM acceptance tests in `docs/VM-MCP.md` with a harmless fixture before enabling mutations or kernel debugging. Record the VM target manifest and one owner per live debugger.

## 8. Install the workbench as a plugin

The source folder works directly as a project workbench. To package it without changing the active profile:

```powershell
.\tools\Build-ReWorkbenchBundle.ps1
omp plugin link --local --dry-run .\dist\re-workbench-2.9.0
omp plugin link --local .\dist\re-workbench-2.9.0
```

After reviewing the dry run, link the release or copy it to a stable location and run `omp plugin link --local <path>`. Restart OMP or `/reload keep`. Verify discovery from the release directory with `omp render-system`; the output should list the workbench skills. `omp plugin doctor` checks the global plugin installation, not a standalone folder. The plugin intentionally does not auto-register MCP servers; choose static or dynamic configuration per profile. See `docs/PACKAGING.md`.
