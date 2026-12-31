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
