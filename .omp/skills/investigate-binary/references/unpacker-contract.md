# Unpacker contract and validation

## Inputs
Original PE SHA-256, architecture, expected packer/build, required OS, privileges, and whether network access is needed.

## Output contract
- Output file is a structurally valid PE32/PE32+ with correct machine and optional-header consistency.
- Every section's raw/virtual ranges lie within bounds; overlapping intentional mappings are documented.
- Entry point lies in executable, committed image bytes (not an unmapped RVA).
- Imports resolve to named/ordinal targets or explicitly recorded unresolved entries; forwarded exports are handled.
- Relocations are valid if the image can be rebased; original preferred base is recorded.
- TLS callbacks, resources, load config, CFG/exception directory, manifest, and overlay are preserved or explicitly missing.
- Output SHA-256 and mapping from original input build are recorded.

## Behavior validation
Run the output in a fresh VM snapshot with the same inputs as the original. Compare output text/files/network/registry and check for crashes. Run a second protected build of the same packer and a non-packed control.

## Required negative cases
Truncated/corrupt headers, invalid RVA, missing DLL, zero-size section, ASLR/relocated base, TLS callback, worker thread decrypting later, suspending/terminating target during dump, and target already unpacked.

## Evidence to retain
Original hash, every memory range dumped, dump timestamp, OEP signal(s), IAT reconstruction log, injected patches and original bytes, output PE validation report, command line, tool versions, and test results.
