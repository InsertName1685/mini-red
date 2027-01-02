# Blood language workflow (compiler-verified on Blood 0.0.27, Windows x64)

Use when building, porting, or writing `.blood` code. Blood is pre-1.0 with no backward compatibility; always run `blood --version` and read the repo's README/manifest version first.

## Build environment (Windows x64)
- If `C:\msys64\ucrt64\bin` or `C:\Program Files\Git\usr\bin` precede MSVC/LLVM on `PATH`, `blood build` fails at native link with `clang: error: unable to execute command: program not executable` (MSYS2 `clang.exe` / Git GNU `link.exe` picked up).
- Fix without changing global PATH: invoke `blood build` from a batch file that first runs:
  `call "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat" -arch=amd64`
  (adjust path to installed VS 2022 edition). Non-linking commands (`blood check`, `blood test` may link!, `blood map`, `blood show`, `blood guide`) work directly—note `blood test` builds and runs tests so run `blood test` through the VS wrapper too.
- Avoid `cmd /c "call \"...\""` nested quote mangling from Python `subprocess.run`: write a small `.bat` wrapper file and run `cmd.exe /d /c <bat>`. Batch arguments containing `&` or quotes are safest via a small `.bat` per build command rather than re-parsing `%*` strings with embedded quotes.

## Language rules verified on Blood 0.0.27
- `let mut` was removed (`rejected old_syntax: let mut was removed; write let instead`). Locals are mutable until borrowed.
- `str` is an owned 24-byte string; `view str` is a borrowed view. Plain read parameters `x: str` borrow; `mut x: str` exclusive-borrows; `move x` consumes.
- Slices `s[a..b]` have type `str` unless expected context is `view str`. String literals `"..."` with no expected `view str` also type as `str`.
- Reassigning a string local from mixed borrowed/interpolated values: initialize with `.clone()` (`let r9 = "X".clone()`) so the local is owned, and slice-reassign with `r9 = r9[1..].clone()`. Do NOT write `.to_owned()` on a value already typed `str` (compiler rejects `no method .to_owned on str`). Do NOT add `: str` if a branch assigns a borrowed slice without `.clone()`.
- `UPGRADE.md` rule: a local initialized from a borrowed `str` and later reassigned `"${...}"` requires `let cur = s.clone()`.

## `Fs.write` and exit-code traps
- `std.sys.Fs.write` delegates to `std.os.save_atomic` → `std.os.replace_file(..., Durability.Synced)`: writes a sibling temp file, fsyncs, atomically renames over target, syncs parent. Relative subdirectory paths like `sub/out.bin` failed `IoError` in tests on Windows; absolute paths or bare filenames in an existing working directory succeeded.
- User `main()` handlers frequently wrap calls in `try { ... } catch { std.sys.IoError { .. } => 0 }` and print `0 bytes` while still exiting 0. Always assert expected byte count > 0 AND output file exists with expected size/hash—never trust exit code alone.
- `hyperion verify` exits 1 when `bad != 0`; on build `dad5a61e875c45b3` `bad 1` is the expected last-page zero disk padding (`verify: ok 24957 cc 1981 bad 1 of 26939`).

## Tooling references for agents
- `blood map` (outline/module deps), `blood show <sym> --sig` / `blood show <sym>` (source & signature) — run inside the package directory (`cwd` containing `package.blood`), otherwise `no Blood workspace or package found`.
- Export docs once to the case dir for read-only agents:
  - `blood guide overview|language|ownership|effects|bytes|packages|concurrency|testing|ffi|style|traps|perf|std` → `.md` files.
  - Copy `C:\Users\<user>\AppData\Local\Programs\Blood\share\blood\skill\` (official Blood skill) and `share\blood\migrations\` (`UPGRADE.md`, `api-diff.txt`, `to-*.blood`).
- On Windows, `blood rewrite --apply` exits 2 (POSIX-only per `guide upgrading`); port pre-1.0 upgrades manually on a git branch using `UPGRADE.md` + `api-diff.txt` and iterate `blood check --all-errors` (typically seconds per pass).

## Off-mainline AST generation, native compiler, and externalized-table differential checks

Use these rules when generating `.blood` hook code (for example loop/branch rule externalization), testing it with `blood_ast` / `blood_interp`, and validating an externalized binary lookup pack before live VM trials. Native Blood compiler output remains ground truth; Python round-trips and AST interpreters are necessary components, never standalone target truth.

### Statement separators, round-trip AST, and native compiler gates

- **Whitespace-only joins look valid in Python and fail native compilation.** `blood_ast.tokenize` skips whitespace, so a helper `render_stmt` that joins child statements with `" "` round-trips cleanly through the Python tokenizer and executes bytewise through `blood_interp` AST evaluation, while native `blood check` rejects the flattened `let a = ... let b = ...` block with `expected a newline or ';' (replica.blood)`. Generate one statement per line with explicit `\n` or `;` separators (`render_stmts_block` newline-joining each clause definition), and end blocks with an explicit trailing bare literal `0` on its own final line. Do not emit `let ...` and a bare value on the same flattened run-on line.
- **Dual gate before anything runs.** Verify both (1) structural round-trip equality of `blood_ast` `Parser.parse_block` (type AST parser class exposed by your `blood_ast` module; confirm its signature on the installed version) against the target AST (`parsed_ast == target_ast`), and (2) actual native compilation in an isolated staging folder: `blood check` (use `blood check --all-errors` when porting to collect all diagnostics per pass) plus `blood build --emit cdylib` through a small `.bat` repeatedly invoking `VsDevCmd.bat -arch=amd64` on Windows (avoids MSYS2/Git `clang.exe` or `link.exe` shadowing MSVC links per Build environment above) and `blood lint`. Runs that call `blood check` without native linking skip `.bat` MSVC dependency, but `blood test` includes native linking and must run through the VS wrapper too.
- **Work in a clean staging package; never overwrite production artifacts to test codegen.** Remember Blood tooling looks for `package.blood` in `cwd`, so run `blood map`, `blood show`, `blood lint`, `blood check`, and `blood build` with `cwd` set to an isolated staging copy of the package. Copy untouched binaries and pristine sources with `shutil.copyfile`; do not edit `replica.blood` or replace release DLLs in place during generator experiments.

### CRLF `write_text` hash drift breaks receipts

- `hashlib.sha256(text.encode("utf-8")).hexdigest()` computed in memory followed by `Path(path).write_text(text)` produces **CRLF** line endings on Windows (`newline=None` default translates `\n` to `\r\n`), so the hash computed before writing mismatches the on-disk bytes even though both files decode to equal text (`read_text` normalizes `\r\n` back to `\n`). Observed receipt drift guard failures traced directly to this OS newline difference.
- Write exact UTF-8 bytes with `Path(out_path).write_bytes(text.encode("utf-8"))` (or open binary `"wb"` mode with explicit bytes), never platform-default text write for hash-pinned generated files. Copy untouched inputs with `shutil.copyfile(src, dst)` instead of `Path(src).read_text().write_text()` round-trips that rewrite CRLF/LF and encoding.
- Compute published byte SHA-256 from the **on-disk bytes after writing**: `hashlib.sha256(path.read_bytes()).hexdigest()` for small scripts or 1 MiB streaming chunk hashing (`hashlib.sha256(); for chunk in iter(lambda: fh.read(1048576), b""): h.update(chunk)`) for large files. Record both byte size (`stat().st_size`) and disk-byte SHA-256 so any newline, BOM, or encoding change fails comparison immediately. If you also track logical content equivalence across line-ending styles, publish a separate labeled `lf_normalized_sha256` alongside raw byte SHA rather than mixing the two dimensions in one receipt field.

### `blood_ast` grammar subset versus native Blood dialect

- Keep awareness of the **parser boundary difference** before feeding generated text to either parser:
  - `blood_ast` handles flat `if`/`else`, `return`, `let name = expr` bindings (its narrow grammar often expects no `: u64` annotation on `let` or treats annotations differently — check your local parser branch directly), trailing bare `0` or expression body, single-line or brace bodies, and builtin calls such as `rd8`/`rd32`/`jcc_take` exposed via `blood_interp` helper maps. Native Blood uses typed local syntax such as `let x: u64 = ...`, which native `blood check` requires/accepts per package version while narrower AST adapters may reject or annotate differently: **test a 3-line local declaration through both `blood_ast` and `blood check` before assuming grammar parity** and bridge at AST or translation layer instead of hoping one string works unchecked.
  - `blood_ast` does **not** reliably support `while` loops, bare assignment statements (`target = expr`), compound unary `~` (bitwise NOT), `-> repo` implicit-pattern shorthand (`-> repo` placement errors against Python parser grammar), or method-call `.to_u64()` calls because the tokenizer/parser does not handle `.` method-access syntax on u8 expressions in that helper path (full native Blood `str`/method syntax such as `.clone()` is separate and compiler-checked).

- **Working recipe for both native compilation and `branch_hook` interpreter tests:**
  - Put `while` loops and `target = expr` mutable updates **inside explicit helper `fn` definitions** with native typed returns (for example `fn find_jcc_rec(...) -> u64 { ... }`) and test those helper `fn` bodies with the **real native Blood compiler** (`blood check` / `blood test` through VS batch wrapper on isolated staging) plus explicit native tests covering hit, miss, and boundary keys.
  - For pure inner helpers evaluated inside `branch_hook`, register deterministic pure contract test doubles in the test model's `builtins` map in `blood_interp` for helper-function tests. Never test only with the test double (a test double proves caller-to-helper logic wiring, not the algorithm's implementation).
  - Independently prove the binary-search / lookup algorithm exhaustively against brute-force linear scan over **all indexed keys and inter-key gaps and out-of-range bounds**: at least `2*N + 30000` probes on a table of `N` keys (every true key once, random + deterministic neighboring keys plus all interval midpoints/gaps and `>= 30000` negative/boundary probes), requiring **zero false hits and zero false misses**.
  - Keep `branch_hook` itself free of `while`, assignment statements, `.to_u64()`, and compound `~`: use flat `if` / `else`, `let`, `return`, and `rd32` / `&` / `>>` field extraction.
  - In `blood_interp` test `builtins`, explicitly register `rd64`: stock `_make_memory_helpers` in `blood_interp` omits `rd64` even though native Blood replica scripts define `rd64`. Test suites that inject rules using `rd64` otherwise crash with missing-builtin failures that never occur in native Blood builds (false-positive rejection in test harness only).

- Avoid `.to_u64()` on `u8` values from `rd8`: read 4 packed bytes once into a `u64` word and unpack byte fields with masks and logical shifts, keeping arithmetic natively `u64` typed. Example field convention: `let w: u64 = rd32(rec + 8)`, `let code_byte = w & 255`, `let run_len = (w >> 8) & 255`, `let mode = (w >> 16) & 255` (byte `+8` is index/code byte, byte `+9` is run-length byte). In native compilation runs confirm explicit typed `let` annotation format (`let w: u64 = rd32(rec + 8)`); in pure `blood_ast` subset tests write `let` bindings in the exact dialect verified by the grammar probe above.

### Exhaustive differential Jcc vector space (64 basis combinations, not 8)

- **Exact EFlags dependency set.** x86 Jcc conditions depend on exactly six status flags, with these architectural bit positions:
  `CF` bit `0`, `PF` bit `2`, `AF` bit `4`, `ZF` bit `6`, `SF` bit `7`, `OF` bit `11`.
  So `status_bits = [0, 2, 4, 6, 7, 11]`. Never mix up positional confusion bits: `OF` is bit `11` (**not** bit `10`), bit `10` is `DF`, bit `9` is `IF`, bit `8` is `TF`.
- **`2^6 = 64` combinations are mathematically exhaustive** for all 16 Jcc condition nibble codes (`0..15`) through `jcc_take(nib, flags)`: every Jcc predicate is a boolean function of only those six bits, so enumerating all 64 assignments covers all outcomes for every nibble.
- **Pin test asserting `flag_suite[:64]` equals canonical `status_bits` expansion.** Real observed defect: slicing `flag_suite[:8]` tested only CF/PF/AF bits while leaving `ZF`, `SF`, and `OF` fixed 0, making an 8-vector suite look like flag coverage when most Jcc predicates were never tested. Add an explicit unit test equivalent to:

```python
status_bits = (0, 2, 4, 6, 7, 11)
canonical_64 = [
    sum(1 << b for i, b in enumerate(status_bits) if (m >> i) & 1)
    for m in range(64)
]
assert len(set(canonical_64)) == 64
assert first_64_vectors == canonical_64, "first 64 vectors must be exhaustive CF/PF/AF/ZF/SF/OF basis"
```

- **Non-condition and high-bit perturbations.** Append vectors that toggle one irrelevant or high EFlags bit (`1 << 1`, `TF` bit `8` (`0x100`), `IF` bit `9` (`0x200`), `DF` bit `10` (`0x400`), `1 << 18`, `1 << 21`, `0x80000000`) on top of base status combinations and assert `jcc_take(nib, flags_with_extra) == jcc_take(nib, flags)` for every one of the 16 Jcc nibble values (`nib` in `0..15`). These catch native handlers that mistakenly test raw `flags & constant` bits, test bit 10 thinking it is OF, or test condition flags by integer tag values instead of calling `jcc_take`.

### Non-target control subtraction and negative-testing the verifier itself

- **Subtraction rule for non-target sets.** A random sample or "non-target" candidate table drawn blindly often contains converted keys. Whenever pack-loaded vs pack-missing vs baseline behavior is compared, build the non-target sample explicitly by set difference `non_target_keys = sample_keys - target_keys` (using integer RVA sets for pack keys `pack_keys`, `set` intersection/subtraction on large integer sets, never string-formatted RVA set math).
- **Why removal of overlap matters:** for a converted key `k` present in the externalized pack, evaluating `cand_missing` (lookup run against dataset/environment where the pack is not loaded) intentionally falls back to legacy lookup and may differ in unknown-side effects from a loaded evaluation. Testing `cand_missing(k)` inside the negative-control loop conflates intentional missing-pack signal with topology/output invariance (`cand_loaded(k) != base(k)` false attribution). Observed batches produced ~20 false "non-target" mismatches where `cand_loaded == base` matched byte-for-byte and only `cand_missing` diverged; subtracting `target_keys` from the negative sample removed 100% of false attributions without relaxing the invariant.
- **Negative control on the verifier itself before trusting any green result:**
  1. Run verifier on untouched inline baseline (no pack / baseline self-run): assert baseline-parity predicates return `pass` AND pack-presence / missing-pack predicates return `fail`.
  2. Run verifier on an explicitly sabotaged mutant fixture (single flipped expectation entry, one forced pack key in `int3 unknown` list, or one corrupted table record parsed into memory): assert overall verdict is `fail` and the exact offending invariant name and offending RVA appear in the report.
  3. Only then present verifier `pass` as positive evidence, citing what negative/sabotage test proved it capable of `fail` (anti-Goodhart proof against "always pass" checker stubs).

### Externalized binary lookup packs: pre-registration and live `int3 unknown` disjointness

Externalizing hundreds/thousands of patch rules into a binary file read at runtime changes failure modes: interpreter unit tests pass, but a bad pointer offset, binary-search midpoint step, or endianness misread makes bundle lookups miss live sites and surface as new `int3 unknown` log records. Use a sharp two-stage gate.

- **Audit the exact binary format first; never guess header word positions.** For little-endian packed JCC search tables (example format magic `0x43434a4a`, four-byte signature `JJCC` in `struct.pack('<I', 0x43434a4a)`):
  - Header: `<II` (`magic` u32 == `0x43434a4a`, `entry_count` u32) = 8 bytes.
  - Records: exactly `entry_count` fixed **12-byte `<III`** records -> expected file size exactly `8 + 12 * entry_count` bytes; reject extra truncated tail bytes and assert `file_len == 8 + 12 * entry_count` before parsing any row. Use generic column labels `(col0, col1, col2)` until field roles are confirmed from producer source (commonly key/site RVA, outcome destination RVA, extra packed metadata), and audit uniqueness and key-column sorting (`all(k[i] < k[i+1] ...)`) before trusting binary-search preconditions.
  - Packed third field at byte offset `+8` (u32 little-endian `col2`): its **byte `+8`** (low byte) is rule/mnemonic code metadata while packed byte-length run-length is in **byte `+9`**. Extract explicitly via:
    `run_len = (rd32(rec + 8) >> 8) & 0xff` (equivalently `(word_at_plus_8 >> 8) & 0xff` where `word_at_plus_8` holds `rd32(rec + 8)`), and low-byte code index `code_idx = rd32(rec + 8) & 0xff`. Never apply `run_len` from `rd32(rec + 8) & 0xff` and never infer byte lengths by assuming `rip + 2`.
  - **Never hardcode `rip + 2` fallthrough / post-run landing.** Advancing always by fixed 2 bytes after `int3` assumes every CC trampoline region is a single 2-byte escape, which breaks whenever CC run lengths vary. Step using verified CC-run / `run_len` semantics derived from the actual decoded metadata and proven branch landing boundary.
  - **`run_len == 0` fallback discipline:** apply a `run_len == 0` fallback path only if `0` is a documented sentinel in the producer format or a legitimately possible run length in real producer output. If producer contract guarantees `run_len >= 1` (verified on audited pack records), treat `run_len == 0` as straight corruption: fail pre-registration validation and reject the pack instead of silently substituting a default run length that hides endian/offset bugs.

- **Freeze a pre-registration file on disk before launching any VM run.** Include:
  - hashes of candidate `branch_hook` source/pack-backed `.blood`, candidate binary, binary pack (`.bin`) file SHA-256, clean memory/image map SHA-256, IAT map file SHA-256, and configuration digest;
  - `pack_keys` exact integer set of indexed site/key RVAs (store sorted hex list `["0x...", ...]`, convert via `{int(s, 16) for s in ...}` when comparing);
  - historical/baseline `int3 unknown` log record count, distinct unknown RVA count, and full recorded unknown RVA list from frozen baseline run on the untouched inline implementation;
  - declared sharp pass predicates and failure action (single-variable rollback, stop run, retain receipts).

- **Live post-run sharp pass criterion (`int3 unknown` disjointness):**
  ```python
  observed_unknown_set = set(int3_unknown_rvas_observed)
  overlap_unknown_with_pack = set(logged_int3_unknown_rvas) & set(pack_keys)
  assert overlap_unknown_with_pack == set(), (
      f"known pack sites appeared in int3 unknown logs: {sorted(overlap_unknown_with_pack)[:16]}"
  )
  ```
  Equivalently require exact set form `set(int3_unknown_rvas) & set(pack_keys) == set()` (both must hold along with `set(int3_unknown_rvas_observed).isdisjoint(pack_keys)`). A wrong base pointer (`+8`/`-4` offset error), broken binary-search `(lo + hi) // 2` update step, missed `lo = mid + 1` / `hi = mid - 1` detail, or wrong endian field offset immediately makes lookup fail on keys that exist in `pack_keys`, producing `overlap_unknown_with_pack` non-empty. Because site RVAs in `int3 unknown` log records are exact, they **pinpoint failure to one variable and exact offending RVAs**, turning hours of trace reading into a direct table-pointer/binary-search diagnostic.
  - Also require **baseline parity metrics on unchanged maps**: compare logged unknown line count (`len(unknown_lines)`), distinct-address count (`len(observed_unknown_set)`), and non-target set parity `observed_non_target_unknowns == expected_non_target_unknowns` on unchanged IAT map / CFG map / emulator configuration. Compare counts explicitly with labels (line multiplicity vs distinct counts are different measures; report both). Hand-back evidence class (`observed` provenance in hand-back notes): an earlier externalization run achieved 0 key overlaps out of 1,452 pack keys with matching baseline unknown-line parity (reported 49-line / 32-distinct parity on the inline baseline for that run's rule set). Treat those numbers as that experiment's logged baseline receipt, not universal constants — yours must come from your frozen pre-registered baseline.

### Anti-Goodhart provenance: dual equivalence before one single-variable run

- **Stage 1 — AST parity + record-evaluation equivalence on exhaustive Jcc space plus boundary vectors (offline, before native compile or VM run):**
  1. Parse original `branch_hook` and pack-backed `branch_hook` bodies with `blood_ast` (`Parser.parse_block`); compare AST where only lookup function call replaces inlined literal dispatch, and compare **branch-by-branch record-evaluation semantics**: run both implementations over tables of synthetic + real-schema rule records, asserting exact return choice (`return` value / selected rule record index) and exact side-effect contract on non-hit probes for every `0..15` `nib` and across the full 64-vector Jcc `status_bits` basis.
  2. Add boundary delta vectors around every key/domain boundary: `site - 1`, `site`, `site + 1`, key `u64` address arithmetic wrap boundaries (refuse wrap values below image minimum cleanly), CC-run boundaries `site + cc_run - 1`, `site + cc_run`, `site + cc_run + 1`, and `pack_keys` min/max outer neighbors. On all non-target negative vectors verify `sample_keys - target_keys` domain probes do not accidentally hit a neighboring conversion record.
- **Stage 2 — Native compiler gate on frozen AST:** run `blood check`, `blood lint`, and `blood build --emit cdylib` (VS batch wrapper on clean staging copy; hash produced binary to receipt and copy unchanged via `shutil.copyfile`).
- **Stage 3 — One single-variable live experiment (only executed by authorized VM operator, never by this offline tooling):** keep target binary SHA-256, clean memory image SHA-256, IAT map SHA-256, emulator cfg JSON SHA-256, checkpoint before/after ID, guest build, and outer runtime configuration **byte-identical** between baseline-inline and pack-externalized records, changing **only** the rule table source (inline AST vs externalized binary lookup). Pin pre-registration JSON SHA and evaluate the pre-declared `int3 unknown` overlap predicate plus natural parity metrics without tuning pass thresholds after seeing results. Label post-excerpt runtime outcomes `observed` (measured in run) or `proven` only where tested scope covers exhaustive domain offline proof plus verified live receipts; leave unmeasured dimensions explicitly `untested`.
