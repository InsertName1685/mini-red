# Packed programs, process VMs, and protected checkers

This reference is part of `investigate-binary`. It covers process-level virtualization and API emulation, not hypervisor/system-VM setup. Use `vm-lab` for Hyper-V, VMware, VirtualBox, QEMU, PANDA, and Windows Sandbox.

## Packer and loader characterization
1. Hash the original and record PE headers, sections, entropy, overlay, resources, imports, TLS callbacks, exception directory, and runtime markers.
2. Check whether a native packer tool, PE-sieve/MalUnpack, Scylla, or Unipacker already handles the identified format. Keep original, dumped, repaired, and rebuilt artifacts as separate identities.
3. In a controlled run, record entry stubs, loader threads, memory-map changes, protection transitions, section-hop transfers, import resolution, delayed decryption, and the final tail jump.
4. Define OEP evidence from at least two signals where possible: loader-section hop, transition into a buffer with the original image size, `VirtualProtect` to executable, tail jump from the stub, or a breakpoint on known original code.

## Unpacking implementation route
Choose the backend that preserves the required behavior:
- **Observed Windows process:** launch/attach, let the stub run, pause at OEP, dump committed image ranges, rebuild imports/relocations, write and validate a PE.
- **Unicorn:** CPU/register/memory only; supply PEB/TEB, loader state, heap, stack, exception dispatch, and API stubs yourself.
- **Qiling:** PE loading, relocations, DLL/API stubs, and Windows-like state; inspect missing or inaccurate API models.
- **Speakeasy:** modeled Win32 APIs, shellcode, and driver/IRP resources; inspect run errors and coverage limits.
- **Unipacker:** emulation-based unpacking for its supported packer formats; not a general VMProtect/Themida solution.
- **Full system VM:** use when real Windows loader semantics, threads, TLS, exceptions, anti-debug behavior, or kernel components matter.

For a custom tool, separate PE parsing, RVA/raw conversion, loader observation, import rebuilding, optional emulation hooks, orchestration, and tests. Use libpeconv/LIEF/pefile where appropriate, but validate output independently. The output contract is in `unpacker-contract.md`.

## Process-VM/devirtualization route
For VMProtect/Themida-style process virtualization:
1. Identify VM entry, dispatcher, virtual PC/context, handler table, and the transition between native and virtualized code.
2. Recover a few handler semantics from concrete traces before generating a lifter or IR.
3. Model bytecode operands, implicit state, native calls, exceptions, and memory effects for the exact protected build.
4. Validate recovered semantics against native execution on accepted, rejected, boundary, and alternate inputs.
5. Keep a versioned record of handlers, offsets, patches, and unsupported instructions. A devirtualized approximation is not equivalent without differential testing.

## Crackme/checker route
Follow the decision path rather than guessing a password or patching the accept branch:
`input -> normalization -> transformation -> comparison -> result`.

- Use prompts, success/failure strings, UI events, file/registry/network inputs, and API xrefs as seeds.
- Resolve imports, decode strings, repair function boundaries, and identify library code before deeper transformations.
- Extract a bounded predicate or state transition into Triton/angr/Z3 only after modeling widths, signedness, overflow, memory, and external calls.
- Cap states, path depth, solver time, and input length. Treat solver output as a candidate until checked against the original logic.
- Test accepted/rejected inputs, empty/null cases, boundary lengths, non-ASCII bytes, integer overflow, and alternate valid inputs.

## Selective virtualization + live memory dump fast route (verified on a 64 MB Rust protector target)
When on-disk EXE has virtual-only `.text`/`.rdata` (raw size 0) and a high-entropy stub/payload section, full IDA auto-analysis fails or takes >15 minutes even after unpacking. Use this loop:

1. **Checkpointed VM run** with a guest-only Defender exclusion created AFTER a clean checkpoint (see `docs/LIVE-LAB-RELIABILITY.md`). Launch the target non-elevated (or PowerShell Direct elevated token), record process PID, bound ports (`netstat -ano` or `Get-NetTCPConnection` on short timeout), outbound connections, and local files.
2. **Dump running process memory without external tools** (PowerShell Direct runs elevated):
   `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <pid> C:\lab\dump-<pid>.dmp full`
   Compress in guest with `GZipStream` opened via `FileStream` (`FileShare.ReadWrite` — `File.OpenRead` fails if file handle still open), retrieve via `guest_get_file` into the MCP's configured `HYPERV_MCP_EVIDENCE_ROOT` (not arbitrary case paths), then move host-side and verify SHA-256 before restoring snapshot.
3. **Carve module from minidump:** `python tools/ReMinidumpScan.py <dmp> carve-module --module <exe> --output <carved.exe>` and `search --pattern '<regex>'`. Carver fills `SizeOfImage` across discontinuous memory ranges (zero-filling unmapped gaps) and sets `PointerToRawData = VirtualAddress`. Selective protectors often leave main `.text`/`.rdata` fully unpacked while keeping specific VM sections protected—those packed sections stay unanalyzable statically until devirtualized, so report that split explicitly.
4. **Targeted decompilation instead of full auto-analysis:** find string RVAs (use Rust `&str` fat-pointer `(ptr,len)` pairs to split concatenated NUL-free string pools), compute code `LEA` xrefs (`48/4C 8D`, ModRM mod=00 rm=101, `rva = next_rip + disp32`), and run `python tools/ReIdaTargeted.py <carved.exe> --rvas <comma-sep-seed-rvas> --depth 1 --out <dir>` (uses `.pdata` `RUNTIME_FUNCTION` ranges + `ida_targeted_export.py` with autoanalysis disabled; converts RVA to VA using PE `ImageBase`). Verify `.c` files contain real bodies, not one-line `JUMPOUT` stubs (Tokio/Rust async state-dispatch stubs often need decompiling their jumped-to shared blocks separately).

## Evidence and handoff
Retain original hash, dumped ranges, OEP signals, IAT logs, patches/original bytes, trace indices, emulator/API stubs, output PE validation, and behavior comparisons. If the result becomes a tool, hand the contract and evidence to `reverse-engineering-coding`; do not hide unsupported packer/build cases behind a generic success result.
