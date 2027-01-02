---
name: game-engine
description: Analyze Windows game and engine binaries, managed runtimes, IL2CPP, Unreal, Godot, assets, and version-specific metadata.
---
# Game and engine investigation

Identify the runtime before selecting a decompiler. Preserve the game build, engine version, platform, architecture, and matching metadata as one unit.

## Runtime routing
- **Managed/.NET decompilation & obfuscation triage (`tools/ReDotNetPipeline.py`):** run `verify-pe-clr` equivalent static CLR `BSJB` checks (`--help` for exact subcommand names) before trusting recovered IL; use the `dnlib` metadata counter/inspector and `ilspycmd` whole-project or `-t` type decompile receipts. Recovered C# is never native parity proof; verify key routines in assembly.
- **IL2CPP external dumper & headless layout (`tools/ReEngineHeadless.py`):** wrap IL2CppDumper externally with fresh per-run output dirs, input SHA before/after invariance, `script.json`/`stringliteral.json`/`dump.cs`/`DummyDll` checks and explicit `status=fail` on bad inputs. Pair struct offsets with `export-cpp`/`compile-cpp-verify` (`#pragma pack(push,1)` + `offsetof` static_asserts) and label ReClass GUI exports vs model-verified headers separately. Full CLI details: `docs/HEADLESS-TOOLCHAINS.md`.
- **Unity Mono/.NET:** inventory managed assemblies and resources; use ILSpy for reading and dnSpyEx for an authorized managed debugging scenario. Keep original assemblies and recovered outputs separate.
- **Unity IL2CPP:** pair `GameAssembly.dll` with the exact `global-metadata.dat`; use REA metadata inspection and Cpp2IL/Il2CppDumper as appropriate. Recovered C#/IL is incomplete and can be invalid; verify important methods in native assembly. Record metadata version, Unity version, and tool commit.
- **Unreal:** identify engine version and reflection layout. Use UE4SS object/property/JMAP/USMAP dumps or Dumper-7 in an owned test instance; use FModel for archive browsing and retoc for supported IoStore/Zen conversion. Do not force-load all assets merely to improve coverage; UE4SS documents instability and high memory use.
- **Godot:** use GDRE Tools for PCK/embedded projects and GDScript. GDNative/GDExtension code remains native analysis. Match the tool and bytecode revision to the game.
- **Custom/native C++:** prioritize RTTI, vtables, exception/unwind ranges, exports, compiler/library signatures, and object construction sites. Reconstruct a small object graph rather than naming every function.

## Workflow
1. Hash the executable, engine DLLs, metadata, relevant assets, and any symbols. Record which files belong to the same build.
2. Inventory modules and runtime entry points: launcher, engine, game logic, rendering, networking, scripting, plugin, and anti-cheat components. Do not infer behavior from a filename alone.
3. Recover authoritative names/types from symbols, managed metadata, reflection, RTTI, and SDK/source references. Keep source-version assumptions explicit.
4. Select one feature or subsystem. Trace input/event -> engine dispatch -> game callback -> state/output. Use exact reflection names and module+RVA anchors.
5. Use runtime observation for object lifetimes, callback order, field values, and version-dependent layouts. Capture only the required window; games and TTD can produce very large traces.
6. Diff updates using matching engine/build metadata and function evidence. Separate engine changes, generated-code changes, and game-logic changes.

## Deliverables
- runtime/build map and artifact manifest;
- recovered type/metadata bundle with tool revisions and limitations;
- one feature trace with static and runtime citations;
- structure declarations with per-field confidence;
- unresolved version, obfuscation, asset, and coverage questions.

Do not turn a modding tool's successful dump into a claim that the whole game was recovered. Do not use an online protected session as a laboratory.
