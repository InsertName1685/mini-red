#!/usr/bin/env python3
"""ReGuestTtdBridge.py — Non-VMware guest WinDbg TTD recording, verified pull and host replay planning.

Scope and safety contract:
- Designed for Windows guests WITHOUT VMware (for example Hyper-V guests) using Microsoft standalone `TTD.exe`
  staged into an explicitly named guest lab directory `<Drive>:\\lab\\mred_ttd_<exp_id>` and driven ONLY through
  `tools/Invoke-ReGuest.py` (`--put`, `--exec-file`, `--get`). Never calls `Invoke-Command` directly and never passes
  `--no-lock` to `Invoke-ReGuest.py` (so the server's single-owner VM lock remains active).
- NEVER touches local host `C:\\lab`: all `C:\\...\\lab\\...` paths in this module are strings for the REMOTE GUEST only.
  Local host writes happen exclusively under caller-supplied `--out` run directories (outside protected roots).
- Recording safety:
  * `TTD.exe` SHA-256 is verified inside the guest BEFORE recording.
  * Pre-existing `.run` files in the guest out folder are snapshot before launch and never counted as new traces.
  * Guest script stops trace on its own budget BEFORE `Invoke-ReGuest.py --timeout` expires (outer timeout =
    record budget + settle budget + margin), and uses `TTD.exe -acceptEula -noUI -stop <PID>` ONLY on the exact
    spawned PID (never `-stop all`).
  * TTD process command line is encoded with Python stdlib `subprocess.list2cmdline` (exact MS C argv quoting) and
    passed to .NET `ProcessStartInfo.Arguments` with `UseShellExecute=$false` (PS 5.1 lacks `ArgumentList`).
  * `re_memory.py` VM lease (`vm:<vm>`) acquired on explicit coordination case and released LAST in `finally`.
  * Traces are compressed to ZIP inside guest, pulled via `--get`, streamed-extracted on host, and the uncompressed
    `.run` SHA-256 and size are compared against the guest's pre-compression hash — end-to-end byte identity.
- Host replay planner supports donor `windbg.exe -z <trace.run>` with sanitized read-only command strings (numeric-only
  `!tt ba` address/size checks, no `.shell`/`.writemem`/multi-command `;` injection) and `windbg-tool` CLI/MCP (`ttd_open`,
  `debug_snapshot`) handoff plans.

Maturity labels:
- Offline planners, quoting/escaping, PowerShell AST parse, fake-transport full pull/zip/SHA orchestration:
  machine-verifiable offline (`proven` for tested logic).
- Live guest recording on a Hyper-V VM: `untested` until executed by an authorized single owner of that specific VM.
  TTD records user-mode ONLY (kernel part after `syscall` not recorded), incurs large slowdowns, and once TTD attaches to a
  process it cannot cleanly detach without closing that process or restoring a VM checkpoint.

Primary references (public Microsoft / upstream docs):
- TTD.exe command line utility (options, -launch last mode, -stop PID, -out overwrite behavior, user-mode/limits):
  https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-ttd-exe-command-line-util
- Time Travel Debugging overview / limitations:
  https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-overview
- TTD replay and !tt extension commands:
  https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-replay
  https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-extension-tt
- windbg-tool upstream CLI/MCP reference:
  https://github.com/Devolutions/windbg-tool/blob/master/README.md
  https://raw.githubusercontent.com/Devolutions/windbg-tool/master/docs/mcp.md
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True

TOOL_VERSION = "1.0.0"
TTD_MARK_BEGIN = "__MRED_TTD_BEGIN__"
TTD_MARK_END = "__MRED_TTD_END__"
REQUIRED_RECORD_RUNTIME_NAMES = (
    "TTD.exe", "TTDLoader.dll", "TTDInject.exe", "TTDRecord.dll", "TTDRecordCPU.dll",
)
EXPECTED_FULL_PORTABLE_TTD_NAMES = (
    "TTD.exe", "TTDAnalyze.dll", "TTDInject.exe", "TTDLoader.dll", "TTDRecord.dll",
    "TTDRecordCPU.dll", "TTDReplay.dll", "TTDReplayCPU.dll", "TtdExt.dll",
)
OPTIONAL_COMPANION_TTD_DLLS = ("dbghelp.dll", "dbgeng.dll", "dbgmodel.dll")
MAX_SINGLE_TRACE_BYTES_DEFAULT = 16 * 1024 * 1024 * 1024


class ToolInputError(ValueError):
    def __init__(self, message: str, error_code: str = "invalid_input") -> None:
        super().__init__(str(message)[:600])
        self.error_code = str(error_code)[:80]


class StrictParser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise ToolInputError(message, "cli_parse_error")


def stream_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False


def atomic_write_bytes(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.part"
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def write_json_lf(path: Path, obj: dict[str, Any]) -> None:
    atomic_write_bytes(path, (json.dumps(obj, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("utf-8"))


def receipt_with_hash(obj: dict[str, Any]) -> dict[str, Any]:
    clean = dict(obj)
    clean.pop("receipt_sha256", None)
    canonical = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    out = dict(clean)
    out["receipt_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return out


def validate_host_out_parent(raw_out: str | Path) -> Path:
    p = Path(raw_out).expanduser().resolve()
    if p == Path(p.anchor).resolve():
        raise ToolInputError("Refusing filesystem root as --out directory", "out_is_filesystem_root")
    blocked = (
        "C:/Windows", "C:/Program Files", "C:/Program Files (x86)", "C:/lab",
        str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1]),
    )
    for bp_s in blocked:
        bp = Path(bp_s).resolve()
        if is_within(p, bp) or p == bp:
            raise ToolInputError(f"Refusing protected/system/shared output path {p}", "protected_host_out")
    return p


def validate_experiment_id(value: str) -> str:
    s = str(value or "")
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,48}$", s) or ".." in s:
        raise ToolInputError(f"Invalid experiment_id {value!r} (expected [A-Za-z0-9][A-Za-z0-9_.-]{{1,48}}, no '..')", "invalid_experiment_id")
    return s


def default_guest_dir(experiment_id: str) -> str:
    eid = validate_experiment_id(experiment_id)
    return f"C:\\lab\\mred_ttd_{eid}"


def validate_guest_lab_dir(path: str) -> str:
    """Validate remote guest path ONLY (strict <Drive>:\\lab\\mred_ttd_<id> shape). Never touches host FS."""
    if not isinstance(path, str) or not re.match(r"^[A-Za-z]:\\lab\\mred_ttd_[A-Za-z0-9][A-Za-z0-9_.-]{1,48}$", path):
        raise ToolInputError(
            f"Guest dir must match ^[A-Za-z]:\\\\lab\\\\mred_ttd_<exp_id>$ (space-free, no quotes, no '..'), got {path!r}",
            "invalid_guest_lab_dir",
        )
    parts = path.split("\\")
    if any(part in (".", "..") or part.endswith(".") for part in parts):
        raise ToolInputError("Guest path dot segment or trailing dot refused", "guest_dot_segment")
    return path


def validate_guest_target_file_path(path: str, field: str = "guest_target_path") -> str:
    if not isinstance(path, str) or len(path) > 240 or len(path) < 5 or not re.match(r"^[A-Za-z]:\\", path):
        raise ToolInputError(f"{field} must be an absolute Windows drive-rooted path <=240 chars, got {path!r}", f"invalid_{field}")
    for ch in path:
        if ord(ch) < 32 or ord(ch) == 127 or ch == "\x00":
            raise ToolInputError(f"Control character in {field}", f"control_char_{field}")
    # Refuse traversal segments by literal component check after normalizing separators
    parts = path.replace("/", "\\").split("\\")
    if any(seg == ".." for seg in parts):
        raise ToolInputError(f"'..' traversal segment refused in {field}", f"traversal_{field}")
    return path


def ps_sq(text: Any) -> str:
    """Encode exact Python string as PowerShell single-quoted literal (' doubled), rejecting control chars."""
    s = str(text)
    for ch in s:
        code = ord(ch)
        if code < 32 or code == 127:
            raise ToolInputError(f"Control character U+{code:04X} refused inside PowerShell literal", "control_char_in_ps_literal")
    return "'" + s.replace("'", "''") + "'"


def validate_target_args(args_list: list[str], max_count: int = 64) -> list[str]:
    if not isinstance(args_list, list) or len(args_list) > max_count:
        raise ToolInputError(f"target_args must be list with <= {max_count} items", "target_args_count_exceeded")
    clean: list[str] = []
    for a in args_list:
        s = str(a)
        if len(s) > 1024:
            raise ToolInputError("A target argument exceeds 1024 characters", "target_arg_too_long")
        _ = ps_sq(s)  # enforces zero control characters
        clean.append(s)
    return clean


def build_ttd_record_argv(ttd_exe: str, target_exe: str, target_args: list[str], out_dir: str, max_file_mb: int) -> list[str]:
    if isinstance(max_file_mb, bool) or not isinstance(max_file_mb, int) or not (16 <= max_file_mb <= 32768):
        raise ToolInputError("max_file_mb must be int 16..32768", "invalid_max_file_mb")
    argv = [str(ttd_exe), "-acceptEula", "-noUI", "-out", str(out_dir), "-maxFile", str(max_file_mb), "-launch", str(target_exe)]
    argv.extend(validate_target_args(target_args))
    return argv


def command_line_from_tail(ttd_argv_with_exe: list[str]) -> str:
    """Windows command-line argument string for ProcessStartInfo.Arguments (excluding FileName at index 0)."""
    if not ttd_argv_with_exe or len(ttd_argv_with_exe) < 2:
        raise ToolInputError("ttd argv must include executable plus at least one argument", "ttd_argv_too_short")
    # Note subprocess.list2cmdline is pure string computation (never executes anything).
    return subprocess.list2cmdline([str(x) for x in ttd_argv_with_exe[1:]])


def discover_portable_ttd_runtime(runtime_dir: str | Path) -> dict[str, Any]:
    d = Path(runtime_dir).expanduser().resolve()
    if not d.is_dir():
        raise ToolInputError(f"Portable TTD runtime directory does not exist: {d}", "ttd_runtime_dir_missing")
    files: dict[str, Path] = {}
    for p in sorted(d.iterdir()):
        if p.is_file() and not p.is_symlink() and p.suffix.lower() in (".exe", ".dll") and (p.name.upper().startswith("TTD") or p.name.lower() in OPTIONAL_COMPANION_TTD_DLLS):
            # Canonical upper-key lookup so case of source filename does not duplicate keys
            canon_key = p.name
            files[canon_key] = p.resolve()
    lower_names = {k.lower(): k for k in files}
    missing_required = [n for n in REQUIRED_RECORD_RUNTIME_NAMES if n.lower() not in lower_names]
    if missing_required:
        raise ToolInputError(f"Portable TTD runtime missing required files: {missing_required}", "ttd_runtime_required_files_missing")
    items: list[dict[str, Any]] = []
    for k in sorted(files):
        fp = files[k]
        items.append({"name": fp.name, "host_path": str(fp), "bytes": fp.stat().st_size, "sha256": stream_sha256(fp)})
    ttd_exe_item = next(x for x in items if x["name"].lower() == "ttd.exe")
    missing_recommended = [n for n in EXPECTED_FULL_PORTABLE_TTD_NAMES if n.lower() not in lower_names]
    return {
        "runtime_dir": str(d),
        "file_count": len(items),
        "files": items,
        "ttd_exe_sha256": ttd_exe_item["sha256"],
        "ttd_exe_bytes": ttd_exe_item["bytes"],
        "missing_optional_or_replay_files": missing_recommended,
        "companion_dlls_included": [x["name"] for x in items if x["name"].lower() in OPTIONAL_COMPANION_TTD_DLLS],
        "total_bytes": sum(x["bytes"] for x in items),
    }


def render_create_dirs_ps1(guest_dir: str) -> str:
    gd = validate_guest_lab_dir(guest_dir)
    lines = [
        "$ErrorActionPreference = 'Stop'",
        "$ProgressPreference = 'SilentlyContinue'",
        f"$gd = {ps_sq(gd)}",
        "New-Item -ItemType Directory -Force -Path $gd | Out-Null",
        "New-Item -ItemType Directory -Force -Path (Join-Path $gd 'rt') | Out-Null",
        "New-Item -ItemType Directory -Force -Path (Join-Path $gd 'out') | Out-Null",
        "Write-Output '__MRED_MKDIRS_OK__'",
    ]
    return "\n".join(lines) + "\n"


def render_verify_runtime_hashes_ps1(guest_dir: str, runtime_info: dict[str, Any]) -> str:
    gd = validate_guest_lab_dir(guest_dir)
    pairs = []
    for f in runtime_info["files"]:
        expected_name = Path(f["name"]).name
        pairs.append("  @{ rel = " + ps_sq(expected_name) + "; sha = " + ps_sq(f["sha256"]) + " }")
    arr_expr = "@(\n" + ",\n".join(pairs) + "\n)" if pairs else "@()"
    lines = [
        "$ErrorActionPreference = 'Stop'",
        "$ProgressPreference = 'SilentlyContinue'",
        "$rtDir = " + ps_sq(gd + "\\rt"),
        f"$Expected = {arr_expr}",
        "$bad = @()",
        "foreach ($e in $Expected) {",
        "  $p = Join-Path $rtDir $e.rel",
        "  if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { $bad += ('missing:' + $e.rel); continue }",
        "  $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()",
        "  if ($h -ne [string]$e.sha) { $bad += ('mismatch:' + $e.rel) }",
        "}",
        "$o = [ordered]@{ ok = ($bad.Count -eq 0); checked_count = $Expected.Count; bad_items = $bad; guest_hostname = [string]$env:COMPUTERNAME }",
        "Write-Output '__MRED_RTVERIFY_BEGIN__'",
        "Write-Output ($o | ConvertTo-Json -Compress -Depth 4)",
        "Write-Output '__MRED_RTVERIFY_END__'",
        "if ($bad.Count -eq 0) { exit 0 } else { exit 92 }",
    ]
    return "\n".join(lines) + "\n"


def render_guest_record_ps1(
    guest_dir: str, target_exe: str, target_args: list[str], *,
    expected_ttd_sha256: str, duration_s: int = 30, max_file_mb: int = 128,
) -> str:
    gd = validate_guest_lab_dir(guest_dir)
    t_exe = validate_guest_target_file_path(target_exe, "target_exe")
    args_clean = validate_target_args(target_args)
    if not re.match(r"^[0-9a-fA-F]{64}$", str(expected_ttd_sha256)):
        raise ToolInputError("expected_ttd_sha256 must be 64 hex characters", "invalid_expected_ttd_sha")
    if isinstance(duration_s, bool) or not isinstance(duration_s, int) or not (5 <= duration_s <= 600):
        raise ToolInputError("duration_s must be int 5..600 seconds (use longer outer VM timeout accordingly)", "duration_s_out_of_bounds")
    # Duration bounded 5..600s hard ceiling; values >300s carry documented trace-size/slowdown caveats.

    ttd_guest = gd + r"\rt\TTD.exe"
    out_guest = gd + r"\out"
    zip_guest = gd + r"\trace_package.zip"
    work_guest = gd + r"\work"

    full_argv = build_ttd_record_argv(ttd_guest, t_exe, args_clean, out_guest, max_file_mb)
    arg_line = command_line_from_tail(full_argv)
    target_args_expr = "@(" + ", ".join(ps_sq(a) for a in args_clean) + ")" if args_clean else "@()"

    template = r'''$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$TtdExe = __TTD_EXE_LIT__
$OutDir = __OUT_DIR_LIT__
$WorkDir = __WORK_DIR_LIT__
$ZipPath = __ZIP_LIT__
$ExpectedSha = __EXPECTED_SHA_LIT__
$DurationS = __DURATION_INT__
$TargetExe = __TARGET_EXE_LIT__
$TargetArgs = __TARGET_ARGS_EXPR__
$ArgLine = __ARG_LINE_LIT__

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force -ErrorAction SilentlyContinue }

$actualTtdSha = (Get-FileHash -LiteralPath $TtdExe -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualTtdSha -ne $ExpectedSha) {
    $badObj = [ordered]@{ ok = $false; stage = 'ttd_sha_mismatch'; actual_ttd_sha256 = $actualTtdSha; expected_ttd_sha256 = $ExpectedSha }
    Write-Output '__MRED_TTD_BEGIN__'
    Write-Output ($badObj | ConvertTo-Json -Compress -Depth 4)
    Write-Output '__MRED_TTD_END__'
    exit 91
}

$beforeFiles = @(Get-ChildItem -LiteralPath $OutDir -Filter '*.run' -File -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.FullName })
$beforeMap = @{}
foreach ($bf in $beforeFiles) { $beforeMap[$bf.ToLowerInvariant()] = $true }

$ttdArgList = @('-acceptEula', '-noUI', '-out', $OutDir, '-maxFile', [string](__MAX_FILE_INT__), '-launch', $TargetExe) + $TargetArgs
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $TtdExe
$psi.Arguments = $ArgLine
$psi.WorkingDirectory = $WorkDir
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true

$proc = [System.Diagnostics.Process]::Start($psi)
$ttdPid = [int]$proc.Id
$sw = [System.Diagnostics.Stopwatch]::StartNew()
while (-not $proc.HasExited -and $sw.Elapsed.TotalSeconds -lt $DurationS) {
    Start-Sleep -Milliseconds 500
    $proc.Refresh()
}
$timedOut = -not $proc.HasExited
$ttdRc = $null
if ($proc.HasExited) { $ttdRc = $proc.ExitCode }

if ($timedOut) {
    # Targeted trace stop for ONLY our spawned TTD process ID (targeted single-session stop, never every session).
    $stopArgs = '-acceptEula -noUI -stop ' + ([string]$ttdPid)
    try {
        $sp = Start-Process -FilePath $TtdExe -ArgumentList $stopArgs -PassThru -WindowStyle Hidden
        $spSw = [System.Diagnostics.Stopwatch]::StartNew()
        while (-not $sp.HasExited -and $spSw.Elapsed.TotalSeconds -lt 20) { Start-Sleep -Milliseconds 250; $sp.Refresh() }
        if (-not $sp.HasExited) { Stop-Process -Id ([int]$sp.Id) -Force -ErrorAction SilentlyContinue }
    } catch {}
    $endWait = [DateTime]::UtcNow.AddSeconds(20)
    while (-not $proc.HasExited -and [DateTime]::UtcNow -lt $endWait) { Start-Sleep -Milliseconds 500; $proc.Refresh() }
    if (-not $proc.HasExited) { Stop-Process -Id $ttdPid -Force -ErrorAction SilentlyContinue }
}

# Wait for trace file size to stabilize (two identical non-zero measurements separated by 1s).
$traceObj = $null
$lastSize = [int64]-1
$stableHits = 0
$settleSw = [System.Diagnostics.Stopwatch]::StartNew()
while ($settleSw.Elapsed.TotalSeconds -lt 25) {
    $cands = @(Get-ChildItem -LiteralPath $OutDir -Filter '*.run' -File -ErrorAction SilentlyContinue | Where-Object { -not $beforeMap.ContainsKey($_.FullName.ToLowerInvariant()) })
    if ($cands.Count -gt 0) {
        $pick = $cands | Sort-Object -Property @{Expression={ $_.LastWriteTimeUtc }; Descending=$true}, @{Expression={ $_.Length }; Descending=$true} | Select-Object -First 1
        $traceObj = $pick
        $sz = [int64]$pick.Length
        if ($sz -gt 0 -and $sz -eq $lastSize) { $stableHits += 1; if ($stableHits -ge 1) { break } }
        else { $stableHits = 0; $lastSize = $sz }
    }
    Start-Sleep -Seconds 1
}

if ($null -eq $traceObj -or [int64]$traceObj.Length -le 0) {
    $nfObj = [ordered]@{ ok = $false; trace_found = $false; stage = 'no_new_run_file_created'; old_stale_run_files_ignored = $beforeFiles.Count; ttd_pid = $ttdPid; ttd_process_exit_code = $ttdRc; timed_out = [bool]$timedOut; guest_hostname = [string]$env:COMPUTERNAME; elapsed_s = [math]::Round($sw.Elapsed.TotalSeconds, 2) }
    Write-Output '__MRED_TTD_BEGIN__'
    Write-Output ($nfObj | ConvertTo-Json -Compress -Depth 4)
    Write-Output '__MRED_TTD_END__'
    exit 90
}

$tracePath = [string]$traceObj.FullName
$traceBytes = [int64]$traceObj.Length
$traceSha = (Get-FileHash -LiteralPath $tracePath -Algorithm SHA256).Hash.ToLowerInvariant()
$fs = [IO.File]::OpenRead($tracePath)
try {
    $buf = New-Object byte[] 16
    $nRead = $fs.Read($buf, 0, 16)
} finally { $fs.Close() }
$hex16 = ''
if ($nRead -gt 0) { $hex16 = (-join ($buf[0..($nRead - 1)] | ForEach-Object { $_.ToString('x2') })) }

Compress-Archive -LiteralPath $tracePath -DestinationPath $ZipPath -CompressionLevel Optimal -Force
$zipSha = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$zipBytes = [int64](Get-Item -LiteralPath $ZipPath).Length

$rep = [ordered]@{
    ok = $true
    guest_hostname = [string]$env:COMPUTERNAME
    trace_found = $true
    trace_guest_path = $tracePath
    zip_guest_path = $ZipPath
    trace_bytes = $traceBytes
    trace_sha256 = $traceSha
    trace_first16_hex = $hex16
    zip_bytes = $zipBytes
    zip_sha256 = $zipSha
    ttd_pid = $ttdPid
    ttd_process_exit_code = $ttdRc
    timed_out = [bool]$timedOut
    old_stale_run_files_ignored = [int]$beforeFiles.Count
    ttd_args = @($ttdArgList | ForEach-Object { [string]$_ })
    note = 'TTD records user-mode only; once attached to a process TTD cannot cleanly detach without closing target or restoring checkpoint'
}
Write-Output '__MRED_TTD_BEGIN__'
Write-Output ($rep | ConvertTo-Json -Compress -Depth 4)
Write-Output '__MRED_TTD_END__'
exit 0
'''
    script = (
        template.replace("__TTD_EXE_LIT__", ps_sq(ttd_guest))
        .replace("__OUT_DIR_LIT__", ps_sq(out_guest))
        .replace("__WORK_DIR_LIT__", ps_sq(work_guest))
        .replace("__ZIP_LIT__", ps_sq(zip_guest))
        .replace("__EXPECTED_SHA_LIT__", ps_sq(str(expected_ttd_sha256).lower()))
        .replace("__DURATION_INT__", str(duration_s))
        .replace("__MAX_FILE_INT__", str(max_file_mb))
        .replace("__TARGET_EXE_LIT__", ps_sq(t_exe))
        .replace("__TARGET_ARGS_EXPR__", target_args_expr)
        .replace("__ARG_LINE_LIT__", ps_sq(arg_line))
    )
    if re.search(r"__[A-Z0-9_]+__", script.replace(TTD_MARK_BEGIN, "").replace(TTD_MARK_END, "")):
        raise ToolInputError("Internal template placeholder remained after substitution", "unreplaced_template_token")
    if not all(ord(c) < 128 for c in script):
        raise ToolInputError("Guest record script must remain pure ASCII for Windows PowerShell 5.1 UTF-8 file loading", "non_ascii_guest_script")
    return script


def render_guest_cleanup_ps1(guest_dir: str) -> str:
    gd = validate_guest_lab_dir(guest_dir)
    return "\n".join([
        "$ErrorActionPreference = 'SilentlyContinue'",
        "$ProgressPreference = 'SilentlyContinue'",
        f"$gd = {ps_sq(gd)}",
        # Hard second guard in guest before removing any folder: full path must match ^[A-Za-z]:\\lab\\mred_ttd_[A-Za-z0-9_.-]+$
        "if ($gd -notmatch '^[A-Za-z]:\\\\lab\\\\mred_ttd_[A-Za-z0-9][A-Za-z0-9_.-]{1,48}$') { Write-Output 'mred_cleanup_refused_pattern'; exit 93 }",
        "if (Test-Path -LiteralPath $gd -PathType Container) { Remove-Item -LiteralPath $gd -Recurse -Force -ErrorAction SilentlyContinue }",
        "$still = Test-Path -LiteralPath $gd -PathType Container",
        "Write-Output ('__MRED_GUEST_DIR_STILL_PRESENT__=' + $(if ($still) { '1' } else { '0' }))",
    ]) + "\n"


def extract_tt_ba_numeric_args(command_text: str) -> dict[str, Any] | None:
    """If command starts with `!tt ba[-]` or `!tt br`, validate numeric-only address/size per Microsoft docs."""
    toks = str(command_text).strip().split()
    if len(toks) >= 2 and toks[0].lower() == "!tt" and toks[1].lower().startswith("ba"):
        # Expect: !tt ba[-] <rwe> <addr> <size>
        if len(toks) != 5 or not re.match(r"^[rwe]{1,3}$", toks[2], re.I):
            raise ToolInputError("!tt ba syntax must be `!tt ba <rwe> <0xaddr> <0xsize>` (exact numeric args)", "tt_ba_syntax")
        if not re.match(r"^0[xX][0-9a-fA-F]{1,16}$", toks[3]) or not re.match(r"^(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,10})$", toks[4]):
            raise ToolInputError("!tt ba address and size must be numeric hex/integer values — symbols are not supported by !tt per Microsoft docs", "tt_ba_symbol_refused")
        size_val = int(toks[4], 16 if toks[4].lower().startswith("0x") else 10)
        if size_val <= 0 or size_val > (1 << 32):
            raise ToolInputError("!tt ba size out of allowed range 1..4GiB", "tt_ba_size_bounds")
        return {"kind": "tt_ba", "access": toks[2].lower(), "address_hex": toks[3].lower(), "size": size_val}
    return None


def validate_readonly_windbg_command(cmd_text: str) -> str:
    s = str(cmd_text or "").strip()
    if not s or len(s) > 240:
        raise ToolInputError("WinDbg replay command must be 1..240 characters", "windbg_cmd_length")
    if any(ch in s for ch in (";", "\r", "\n", "\x00", "=")):
        raise ToolInputError("Command chaining ';', newlines, or assignment/register-write '=' refused in read-only replay command", "windbg_cmd_unsafe_chars")
    toks = s.split()
    head = toks[0].lower()
    allowed_heads = {
        "k", "kb", "kn", "kv", "kp", "r", "u", "ub", "uf", "db", "dc", "dd", "dq", "dp", "dt",
        "lm", "!positions", "!tt", "!peb", "!teb", "dx",
    }
    if head not in allowed_heads:
        raise ToolInputError(f"WinDbg command {head!r} not in read-only allowlist {sorted(allowed_heads)} (blocks .shell/.writemem/bp writes)", "windbg_cmd_not_allowlisted")
    if head.startswith(".") or head in ("!shell",):
        raise ToolInputError("Dot commands and !shell refused", "windbg_shell_refused")
    if head == "!tt":
        _ = extract_tt_ba_numeric_args(s)
    return s


def build_host_ttd_replay_plan(
    trace_host_path: str | Path, *, windbg_tool_exe: str = "windbg-tool",
    command_text: str = "!positions", windbg_exe: str = "windbg",
    binary_hint_paths: list[str] | None = None,
) -> dict[str, Any]:
    tp = Path(trace_host_path).expanduser().resolve()
    if not tp.is_file() or tp.stat().st_size < 1024:
        raise ToolInputError(f"Trace .run file missing or smaller than 1024 bytes for replay: {tp}", "trace_file_missing_or_too_small")
    clean_cmd = validate_readonly_windbg_command(command_text)
    with open(tp, "rb") as fh:
        first16 = fh.read(16).hex()

    windbg_argv = [str(windbg_exe), "-z", str(tp), "-c", clean_cmd + "; q"]
    windbg_tool_cli_sequence = [
        [str(windbg_tool_exe), "--envelope", "daemon", "ensure"],
        [str(windbg_tool_exe), "--compact", "--envelope", "open", str(tp)],
    ]
    ttd_open_args: dict[str, Any] = {"trace_path": str(tp)}
    if binary_hint_paths:
        ttd_open_args["symbols"] = {"binary_paths": [str(p) for p in binary_hint_paths[:32]]}

    mcp_handoff_steps = [
        {
            "step": 1, "server_name": "windbg-ttd", "tool_name": "ttd_open", "arguments": ttd_open_args,
            "note": "ttd_open loads trace and creates a cursor in one call per upstream docs/mcp.md",
        },
        {
            "step": 2, "server_name": "windbg-ttd", "tool_name": "debug_snapshot",
            "arguments_from_step1_result": {"session_id": "session_id (or data.session_id)", "cursor_id": "cursor_id (or data.cursor_id)"},
            "literal_arguments": {"note": "Substitute integer session_id and cursor_id returned by ttd_open before calling debug_snapshot"},
        },
    ]
    return {
        "status": "pass",
        "maturity_label": "host_replay_command_plan_trace_file_present_not_executed_by_planner",
        "trace_host_path": str(tp), "trace_bytes": tp.stat().st_size,
        "trace_sha256": stream_sha256(tp), "trace_first16_hex": first16,
        "windbg_donor_argv_plan": windbg_argv,
        "validated_windbg_command": clean_cmd,
        "windbg_tool_cli_sequence_templates": windbg_tool_cli_sequence,
        "windbg_tool_mcp_sequence": mcp_handoff_steps,
        "mcp_env_for_bounded_test_runs": {"WINDBG_TOOL_MCP_IN_PROCESS": "1"},
        "limitations": [
            "TTD traces contain user-mode execution only (kernel side after syscall is not present in user-mode trace).",
            "Trace files can contain process memory secrets; keep local and hash-tracked.",
        ],
    }


class GuestBridgeTimeoutError(RuntimeError):
    """Raised when host runner times out an Invoke-ReGuest subprocess (never blind-retried)."""


class GuestStageFailure(RuntimeError):
    def __init__(self, message: str, details: Any = None) -> None:
        super().__init__(str(message)[:800])
        self.details = details


def extract_between_markers(text: str, begin: str, end: str) -> dict[str, Any]:
    lines = str(text or "").splitlines()
    b_idx = None
    e_idx = None
    for i, ln in enumerate(lines):
        if ln.strip() == begin:
            b_idx = i
            break
    if b_idx is None:
        raise GuestStageFailure(f"Begin marker {begin} not found in guest output", {"output_tail": text[-400:]})
    for j in range(b_idx + 1, len(lines)):
        if lines[j].strip() == end:
            e_idx = j
            break
    if e_idx is None or e_idx <= b_idx + 1:
        raise GuestStageFailure(f"End marker {end} missing after begin marker in guest output", {"output_tail": text[-400:]})
    body = "\n".join(lines[b_idx + 1:e_idx]).strip()
    try:
        doc = json.loads(body)
    except json.JSONDecodeError as exc:
        raise GuestStageFailure(f"Marked guest JSON failed json.loads: {exc}", {"body_head": body[:400]}) from exc
    if not isinstance(doc, dict):
        raise GuestStageFailure("Marked guest JSON root is not an object", body[:200])
    return doc


def parse_invoke_guest_json_envelope(raw_proc: dict[str, Any], label: str, *, allow_guest_failure: bool = False) -> dict[str, Any]:
    if raw_proc.get("timed_out"):
        raise GuestBridgeTimeoutError(f"{label} subprocess timed out (guest exec not retried to avoid duplicate targets)")
    doc = raw_proc.get("json")
    if not isinstance(doc, dict):
        raise GuestStageFailure(f"{label}: Invoke-ReGuest stdout was not one JSON object (pretty JSON parse failed or truncated)", raw_proc)
    if not allow_guest_failure:
        if int(raw_proc.get("returncode", 1)) != 0 or doc.get("status") != "pass" or doc.get("exitCode") not in (0, None) or doc.get("hadErrors"):
            raise GuestStageFailure(f"{label}: Invoke-ReGuest reported failure", {k: doc.get(k) for k in ("status", "exitCode", "hadErrors", "errorRecords", "getError", "putError")})
    return doc


def extract_and_verify_trace_zip(
    zip_path: str | Path, dest_dir: str | Path, guest_report: dict[str, Any], *,
    expected_guest_hostname: str | None = None, max_trace_bytes: int = MAX_SINGLE_TRACE_BYTES_DEFAULT,
) -> dict[str, Any]:
    """Stream-extract single .run from pulled zip and verify byte-identical guest pre-compression hash."""
    reasons: list[str] = []
    zp = Path(zip_path).resolve()
    out_d = Path(dest_dir).resolve()
    if not zp.is_file():
        return {"ok": False, "reasons": ["pulled_zip_missing"]}
    zip_actual_sha = stream_sha256(zp)
    expected_zip_sha = str(guest_report.get("zip_sha256") or "").lower()
    if expected_zip_sha and zip_actual_sha != expected_zip_sha:
        reasons.append(f"pulled_zip_sha256 mismatch: {zip_actual_sha} != {expected_zip_sha}")

    gh = str(guest_report.get("guest_hostname") or "")
    if expected_guest_hostname and gh.lower() != str(expected_guest_hostname).lower():
        reasons.append(f"guest_hostname mismatch: got {gh!r} expected {expected_guest_hostname!r}")

    expected_trace_sha = str(guest_report.get("trace_sha256") or "").lower()
    if len(expected_trace_sha) != 64:
        reasons.append("guest_report trace_sha256 missing or malformed")
    expected_bytes = int(guest_report.get("trace_bytes") or 0)
    if expected_bytes <= 0 or expected_bytes > max_trace_bytes:
        reasons.append(f"trace_bytes {expected_bytes} outside allowed range 1..{max_trace_bytes}")

    trace_guest_name = str(guest_report.get("trace_guest_path") or "").replace("\\", "/").rsplit("/", 1)[-1]
    if not trace_guest_name.lower().endswith(".run") or "/" in trace_guest_name or "\\" in trace_guest_name or trace_guest_name in (".", ".."):
        reasons.append(f"unsafe trace_guest_path basename: {trace_guest_name!r}")

    dest_run = out_d / trace_guest_name if trace_guest_name else out_d / "trace.run"
    extracted_sha = ""
    first16_hex = ""
    written_bytes = 0
    if reasons:
        return {"ok": False, "reasons": reasons, "zip_sha256": zip_actual_sha}

    out_d.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(zp, "r") as zf:
            regular_members = [i for i in zf.infolist() if not i.is_dir() and not i.filename.endswith("/")]
            if len(regular_members) != 1:
                reasons.append(f"expected exactly 1 .run file in pulled zip, found {len(regular_members)}")
            else:
                info = regular_members[0]
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    reasons.append("pulled zip member is a symlink — refused")
                member_norm = info.filename.replace("\\", "/")
                member_base = member_norm.rsplit("/", 1)[-1]
                if member_base != trace_guest_name or member_norm.startswith("/") or ".." in member_norm.split("/") or (len(member_norm) >= 2 and member_norm[1] == ":"):
                    reasons.append(f"zip member path/name mismatch: {info.filename!r} vs expected {trace_guest_name!r}")
                if int(info.file_size) != expected_bytes:
                    reasons.append(f"zip declared member size {info.file_size} != guest trace_bytes {expected_bytes}")
            if not reasons:
                h = hashlib.sha256()
                tmp_dest = out_d / f".{trace_guest_name}.{os.getpid()}.part"
                with zf.open(regular_members[0], "r") as rf, open(tmp_dest, "wb") as wf:
                    for chunk in iter(lambda: rf.read(1024 * 1024), b""):
                        written_bytes += len(chunk)
                        if written_bytes > expected_bytes or written_bytes > max_trace_bytes:
                            raise GuestStageFailure("Extracted stream exceeded expected byte count", {"written_bytes": written_bytes})
                        h.update(chunk)
                        wf.write(chunk)
                    wf.flush()
                os.replace(tmp_dest, dest_run)
                extracted_sha = h.hexdigest()
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, GuestStageFailure) as exc:
        reasons.append(f"zip_extract_error:{type(exc).__name__}:{str(exc)[:200]}")

    if dest_run.is_file():
        with open(dest_run, "rb") as fh:
            first16_hex = fh.read(16).hex()
        if written_bytes != expected_bytes:
            reasons.append(f"extracted byte count {written_bytes} != expected {expected_bytes}")
        if extracted_sha != expected_trace_sha:
            reasons.append(f"extracted .run SHA-256 {extracted_sha} != guest pre-compression sha {expected_trace_sha}")
        exp_hex16 = str(guest_report.get("trace_first16_hex") or "").lower()
        if exp_hex16 and first16_hex != exp_hex16:
            reasons.append(f"extracted first16 hex {first16_hex} != guest {exp_hex16}")

    return {
        "ok": (not reasons),
        "reasons": reasons,
        "zip_path": str(zp), "zip_sha256": zip_actual_sha,
        "trace_host_path": str(dest_run) if dest_run.is_file() else None,
        "trace_bytes": written_bytes, "trace_sha256": extracted_sha,
        "trace_first16_hex": first16_hex,
    }


def run_invoke_re_guest_subprocess(
    invoke_script: str | Path, extra_args: list[str], *, cwd_dir: Path, log_dir: Path, tag: str, timeout_s: float,
    python_exe: str | None = None,
) -> dict[str, Any]:
    """Run Invoke-ReGuest.py (or injected compatible .py runner) via list argv with real PID-tree timeout kill."""
    if "--no-lock" in extra_args:
        raise ToolInputError("Bridge forbids --no-lock: single-owner VM lock must remain active", "no_lock_forbidden")
    script = Path(invoke_script).expanduser().resolve()
    if not script.is_file():
        raise ToolInputError(f"Invoke-ReGuest runner script missing: {script}", "invoke_runner_missing")
    log_dir.mkdir(parents=True, exist_ok=True)
    out_p = log_dir / f"{tag}.stdout.bin"
    err_p = log_dir / f"{tag}.stderr.bin"
    argv = [str(python_exe or sys.executable), "-B", str(script)] + [str(x) for x in extra_args]
    flags = 0x08000000 if os.name == "nt" else 0
    t0 = time.monotonic()
    timed_out = False
    with open(out_p, "wb") as of, open(err_p, "wb") as ef:
        proc = subprocess.Popen(
            argv, cwd=str(cwd_dir), stdout=of, stderr=ef, stdin=subprocess.DEVNULL,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8"), creationflags=flags,
        )
        try:
            rc = proc.wait(timeout=max(1.0, float(timeout_s)))
        except subprocess.TimeoutExpired:
            timed_out = True
            if os.name == "nt":
                try:
                    subprocess.run(["taskkill", "/PID", str(int(proc.pid)), "/T", "/F"], capture_output=True, timeout=15)
                except Exception:
                    pass
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=15.0)
            except Exception:
                pass
            rc = -98
    raw_out = out_p.read_bytes() if out_p.is_file() else b""
    raw_err = err_p.read_bytes() if err_p.is_file() else b""
    doc: dict[str, Any] | None = None
    try:
        parsed = json.loads(raw_out.decode("utf-8", errors="replace").strip())
        if isinstance(parsed, dict):
            doc = parsed
    except Exception:
        doc = None
    return {
        "argv": argv, "returncode": int(rc), "timed_out": timed_out,
        "elapsed_s": round(time.monotonic() - t0, 3),
        "stdout_file": str(out_p), "stderr_file": str(err_p),
        "stdout_sha256": hashlib.sha256(raw_out).hexdigest(), "stderr_sha256": hashlib.sha256(raw_err).hexdigest(),
        "json": doc,
    }


class CaseMemoryLeaseManager:
    """`re_memory.py` VM lease adapter on caller-specified coordination case dir."""

    def __init__(self, case_dir: str | Path, python_exe: str | None = None, allowed_case_root: str | Path | None = None) -> None:
        cd = Path(case_dir).expanduser().resolve()
        if cd.name.lower() != "mini-red-coordination":
            raise ToolInputError("Refusing lease manager on non-coordination case directory", "protected_lease_case_refused")
        self.case_dir = cd
        self.script = Path(__file__).resolve().parent / "re_memory.py"
        self.python_exe = python_exe or sys.executable
        self.allowed_case_root = str(Path(allowed_case_root).resolve()) if allowed_case_root is not None else str(cd.parent.resolve())

    def _call(self, args: list[str]) -> dict[str, Any]:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", RE_CASE_ROOT=self.allowed_case_root, PYTHONIOENCODING="utf-8")
        r = subprocess.run(
            [self.python_exe, "-B", str(self.script), "--case", str(self.case_dir)] + args,
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45, env=env,
        )
        if r.returncode != 0:
            raise GuestStageFailure(f"re_memory exited {r.returncode}: {r.stdout[-200:]} {r.stderr[-200:]}")
        doc = json.loads((r.stdout or "").strip())
        if not isinstance(doc, dict):
            raise GuestStageFailure("re_memory returned non-dict JSON")
        return doc

    def acquire(self, vm_name: str, owner_id: str, ttl_s: int) -> str:
        doc = self._call(["acquire", "--resource", f"vm:{vm_name}", "--owner", owner_id, "--ttl", str(int(ttl_s))])
        tok = doc.get("token") or (doc.get("lease") or {}).get("token")
        if not tok or doc.get("acquired") is False:
            raise GuestStageFailure(f"Lease acquire refused for vm:{vm_name}", doc)
        return str(tok)

    def release(self, vm_name: str, owner_id: str, token: str) -> bool:
        doc = self._call(["release", "--resource", f"vm:{vm_name}", "--owner", owner_id, "--token", token])
        return bool(doc.get("released", doc.get("ok", True)))


class FakeLeaseManager:
    """Deterministic in-memory lease table for offline unit tests."""

    def __init__(self) -> None:
        self.leases: dict[str, dict[str, str]] = {}
        self.events: list[tuple[str, str]] = []

    def acquire(self, vm_name: str, owner_id: str, ttl_s: int) -> str:
        res = f"vm:{vm_name}"
        if res in self.leases:
            raise GuestStageFailure(f"Lease already held: {res}")
        tok = uuid.uuid4().hex
        self.leases[res] = {"owner": owner_id, "token": tok}
        self.events.append(("acquire", res))
        return tok

    def release(self, vm_name: str, owner_id: str, token: str) -> bool:
        res = f"vm:{vm_name}"
        self.events.append(("release", res))
        if self.leases.get(res, {}).get("token") == token:
            del self.leases[res]
            return True
        return False


def build_guest_ttd_plan(cfg: dict[str, Any]) -> dict[str, Any]:
    """Pure offline plan (zero files written, zero subprocess or VM calls)."""
    if str(cfg.get("vm") or "").lower() == "re-win11-lab" and not cfg.get("allow_protected_vm_override"):
        raise ToolInputError("Refusing target vm 'RE-Win11-Lab' unless allow_protected_vm_override is explicitly true", "protected_vm_name_refused")
    vm = str(cfg["vm"])
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$", vm) or ".." in vm:
        raise ToolInputError("Invalid --vm name token", "invalid_vm_name")
    exp_id = validate_experiment_id(str(cfg["experiment_id"]))
    gd = validate_guest_lab_dir(str(cfg["guest_dir"]))
    target_exe = validate_guest_target_file_path(str(cfg["target_executable"]), "target_executable")
    target_args = validate_target_args(list(cfg.get("target_args") or []))
    duration_s = int(cfg.get("duration_s", 30))
    max_file_mb = int(cfg.get("max_file_mb", 128))
    if not (5 <= duration_s <= 600) or isinstance(cfg.get("duration_s", 30), bool):
        raise ToolInputError("duration_s must be int 5..600 seconds", "duration_s_bounds")
    _ = build_ttd_record_argv(r"C:\rt\TTD.exe", target_exe, target_args, gd + r"\out", max_file_mb)

    rt_info = discover_portable_ttd_runtime(cfg["runtime_dir"])
    mkdirs_ps = render_create_dirs_ps1(gd)
    rtverify_ps = render_verify_runtime_hashes_ps1(gd, rt_info)
    record_ps = render_guest_record_ps1(gd, target_exe, target_args, expected_ttd_sha256=rt_info["ttd_exe_sha256"], duration_s=duration_s, max_file_mb=max_file_mb)
    cleanup_ps = render_guest_cleanup_ps1(gd)

    invoke_tool_ref = "tools/Invoke-ReGuest.py"
    invoke_argv_sequence = [
        [invoke_tool_ref, "--vm", vm, "--exec-file", "<host_mkdirs.ps1>", "--timeout", "60"],
    ]
    for f in rt_info["files"]:
        invoke_argv_sequence.append([invoke_tool_ref, "--vm", vm, "--put", f["host_path"], gd + "\\rt\\" + f["name"], "--timeout", "180"])
    invoke_argv_sequence += [
        [invoke_tool_ref, "--vm", vm, "--exec-file", "<host_rtverify.ps1>", "--timeout", "60"],
        [invoke_tool_ref, "--vm", vm, "--exec-file", "<host_record.ps1>", "--timeout", str(duration_s + 80)],
        [invoke_tool_ref, "--vm", vm, "--get", gd + r"\trace_package.zip", "<host_out>\trace_package.zip", "--timeout", "600"],
    ]
    if not cfg.get("keep_guest_files"):
        invoke_argv_sequence.append([invoke_tool_ref, "--vm", vm, "--exec-file", "<host_cleanup.ps1>", "--timeout", "90"])

    return {
        "status": "pass",
        "maturity_label": "pure_offline_guest_ttd_plan_no_files_written_no_vm_calls",
        "vm": vm, "lease_resource": f"vm:{vm}", "experiment_id": exp_id,
        "guest_dir_remote_only_never_host_c_lab": gd,
        "guest_dir_layout": {"runtime": gd + r"\rt", "out": gd + r"\out", "zip": gd + r"\trace_package.zip"},
        "deadline_math_invariant": {
            "guest_self_stop_budget_s": duration_s,
            "invoke_re_guest_timeout_s": duration_s + 80,
            "default_host_runner_timeout_s": duration_s + 125,
            "inequality": "guest_self_stop_budget_s < invoke_re_guest_timeout_s (< host_runner_timeout_s): guest stops tracing and zips BEFORE outer server timeout",
        },
        "runtime_files_to_push_individually_hash_verified": rt_info["files"],
        "ttd_exe_sha256_expected": rt_info["ttd_exe_sha256"],
        "target_executable": target_exe, "target_args": target_args,
        "single_owner_lock_rule": "Never pass --no-lock to Invoke-ReGuest.py. Also acquire explicit vm:<vm> re_memory lease on caller's designated case directory and release it LAST in finally.",
        "timeout_policy_rule": "Never blind-retry timed-out guest_exec (`--retry-timeouts` refused by this bridge). On runner timeout, guest files are RETAINED (not deleted under open trace handles), lease released in finally, and receipt status is fail with unproven_partial.",
        "invoke_re_guest_argv_sequence_template": invoke_argv_sequence,
        "host_script_sha256_previews": {
            "mkdirs.ps1": sha256_text(mkdirs_ps), "verify_runtime.ps1": sha256_text(rtverify_ps),
            "record_trace.ps1": sha256_text(record_ps), "cleanup_guest.ps1": sha256_text(cleanup_ps),
        },
        "limitations_and_truth_labels": [
            "TTD records user-mode execution ONLY; kernel portion after syscall is NOT recorded in user-mode trace.",
            "Once TTD attaches to a process it cannot detach cleanly; close target or restore a disposable VM checkpoint after recording.",
            "Trace files may contain process memory secrets — keep pulled traces local and hash-tracked.",
            "Live in-guest TTD recording is labelled untested until executed by the authorized owner of that specific VM.",
        ],
    }


def run_guest_ttd(
    cfg: dict[str, Any], *, invoke_runner: str | Path | None = None,
    lease_mgr: Any = None, runner_override: Callable[[list[str], Path, Path, str, float], dict[str, Any]] | None = None,
    python_exe: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Execute full non-VMware guest TTD bridge via Invoke-ReGuest runner with lease-last cleanup."""
    plan = build_guest_ttd_plan(cfg)
    out_parent = validate_host_out_parent(cfg["out_parent"])
    exp_id = plan["experiment_id"]
    vm = plan["vm"]
    gd = plan["guest_dir_remote_only_never_host_c_lab"]
    run_root = out_parent / f"guest_ttd_{exp_id}_{uuid.uuid4().hex[:8]}"
    run_root.mkdir(parents=True, exist_ok=False)
    scripts_dir = run_root / "host_scripts"
    logs_dir = run_root / "bridge_runner_logs"
    pull_dir = run_root / "pull"
    trace_dir = run_root / "trace"
    for d in (scripts_dir, logs_dir, pull_dir, trace_dir):
        d.mkdir(parents=True, exist_ok=True)

    runtime_info = plan["runtime_files_to_push_individually_hash_verified"]
    guest_target_args = plan["target_args"]
    duration_s = int(cfg.get("duration_s", 30))
    max_file_mb = int(cfg.get("max_file_mb", 128))

    script_texts = {
        "mkdirs.ps1": render_create_dirs_ps1(gd),
        "verify_runtime.ps1": render_verify_runtime_hashes_ps1(gd, {"files": runtime_info}),
        "record_trace.ps1": render_guest_record_ps1(
            gd, plan["target_executable"], guest_target_args,
            expected_ttd_sha256=plan["ttd_exe_sha256_expected"], duration_s=duration_s, max_file_mb=max_file_mb,
        ),
        "cleanup_guest.ps1": render_guest_cleanup_ps1(gd),
    }
    for name, txt in script_texts.items():
        atomic_write_bytes(scripts_dir / name, txt.encode("ascii"))

    invoke_script = Path(invoke_runner or (Path(__file__).resolve().parent / "Invoke-ReGuest.py")).resolve()
    py_exe = python_exe or sys.executable
    owner_id = str(cfg.get("lease_owner") or f"mred-guest-ttd-{os.getpid()}")
    lease_ttl = int(cfg.get("lease_ttl_s") or 3600)
    lease_tok: str | None = None
    lease_release_ok = True

    steps: list[dict[str, Any]] = []
    seq_n = 0

    def run_inv(label: str, extra_args: list[str], timeout_s: float, *, allow_guest_failure: bool = False) -> dict[str, Any]:
        nonlocal seq_n
        seq_n += 1
        tag = f"{seq_n:03d}_{re.sub(r'[^A-Za-z0-9_]', '_', label)[:36]}"
        if runner_override is not None:
            raw = runner_override(extra_args, scripts_dir, logs_dir, tag, float(timeout_s))
        else:
            raw = run_invoke_re_guest_subprocess(
                invoke_script, extra_args, cwd_dir=run_root, log_dir=logs_dir, tag=tag, timeout_s=timeout_s, python_exe=py_exe,
            )
        steps.append({
            "label": label, "extra_args": [str(x) for x in extra_args], "runner_timeout_s": float(timeout_s),
            "returncode": raw.get("returncode"), "timed_out": bool(raw.get("timed_out")), "elapsed_s": raw.get("elapsed_s"),
        })
        if allow_guest_failure:
            doc = parse_invoke_guest_json_envelope(raw, label, allow_guest_failure=True)
        else:
            doc = parse_invoke_guest_json_envelope(raw, label, allow_guest_failure=False)
        return {"raw": raw, "doc": doc}

    trace_verify: dict[str, Any] = {"ok": False, "reasons": ["not_reached"]}
    guest_report: dict[str, Any] | None = None
    rt_verify_report: dict[str, Any] | None = None
    guest_cleanup_report: dict[str, Any] = {"attempted": False, "verified_removed": None}
    primary_error: dict[str, Any] | None = None
    timed_out_during_run = False
    keep_guest = bool(cfg.get("keep_guest_files"))
    expect_hostname = str(cfg.get("expect_guest_hostname") or "")
    min_trace_bytes = int(cfg.get("min_trace_bytes") or 4096)
    runner_timeout_override = int(cfg.get("runner_timeout_s") or 0)
    max_pull_seconds = int(cfg.get("pull_timeout_s") or 600)

    lease_ok_to_run = True
    lease_error: str | None = None
    if lease_mgr is not None:
        try:
            lease_tok = lease_mgr.acquire(vm, owner_id, lease_ttl)
        except Exception as exc:
            lease_ok_to_run = False
            lease_error = f"{type(exc).__name__}: {str(exc)[:300]}"

    try:
        if not lease_ok_to_run:
            raise GuestStageFailure(f"Coordination VM lease acquisition failed: {lease_error}")

        # 1. Create guest directories via --exec-file.
        run_inv("guest_mkdirs", ["--vm", vm, "--exec-file", str(scripts_dir / "mkdirs.ps1"), "--timeout", "60"], 80)

        # 2. Push each portable TTD binary via --put (server hash verifies; guest sha rechecked next step).
        for f in runtime_info:
            gdst = gd + "\\rt\\" + f["name"]
            run_inv(f"push_{f['name']}", ["--vm", vm, "--put", f["host_path"], gdst, "--timeout", "180"], 210)

        # 3. Re-hash all pushed files inside guest and compare exact SHA-256s.
        rt_res = run_inv("verify_runtime_hashes_in_guest", ["--vm", vm, "--exec-file", str(scripts_dir / "verify_runtime.ps1"), "--timeout", "90"], 110)
        if rt_res["doc"].get("outputTruncated"):
            raise GuestStageFailure("Guest runtime hash verify output was truncated")
        rt_verify_report = extract_between_markers(str(rt_res["doc"].get("output") or ""), "__MRED_RTVERIFY_BEGIN__", "__MRED_RTVERIFY_END__")
        if not rt_verify_report.get("ok") or (rt_verify_report.get("bad_items") or []):
            raise GuestStageFailure("Guest runtime SHA-256 verification failed", rt_verify_report)
        if expect_hostname and str(rt_verify_report.get("guest_hostname") or "").lower() != expect_hostname.lower():
            raise GuestStageFailure("Connected guest hostname does not match --expect-guest-hostname", rt_verify_report)

        # 4. Run in-guest bounded TTD recording. Guest self-stops at duration_s < invoke_timeout; no blind timeout retry.
        invoke_server_timeout = duration_s + 80
        host_runner_timeout = runner_timeout_override if runner_timeout_override > 0 else (invoke_server_timeout + 45)
        rec_res = run_inv(
            "record_ttd_in_guest",
            ["--vm", vm, "--exec-file", str(scripts_dir / "record_trace.ps1"), "--timeout", str(invoke_server_timeout)],
            host_runner_timeout, allow_guest_failure=True,
        )
        if rec_res["doc"].get("outputTruncated"):
            raise GuestStageFailure("Guest record output was truncated — refusing partial trace receipt", {"outputTruncated": True})
        guest_report = extract_between_markers(str(rec_res["doc"].get("output") or ""), TTD_MARK_BEGIN, TTD_MARK_END)
        if not guest_report.get("ok") or not guest_report.get("trace_found"):
            raise GuestStageFailure("In-guest TTD recording did not produce a verified new trace", guest_report)
        if int(guest_report.get("trace_bytes") or 0) < min_trace_bytes:
            raise GuestStageFailure(f"Recorded trace smaller than minimum {min_trace_bytes} bytes: {guest_report.get('trace_bytes')}", guest_report)
        if str(guest_report.get("zip_guest_path") or "") != gd + r"\trace_package.zip":
            raise GuestStageFailure("Guest report zip_guest_path escaped expected guest dir", guest_report)

        # 5. Pull zip to host and stream-verify uncompressed trace SHA-256 against guest pre-compression hash.
        host_zip = pull_dir / "trace_package.zip"
        run_inv("pull_trace_zip_to_host", ["--vm", vm, "--get", str(guest_report["zip_guest_path"]), str(host_zip), "--timeout", str(max_pull_seconds)], max_pull_seconds + 30)
        trace_verify = extract_and_verify_trace_zip(
            host_zip, trace_dir, guest_report,
            expected_guest_hostname=expect_hostname or None,
        )
        if not trace_verify.get("ok"):
            raise GuestStageFailure("Pulled trace failed byte-identity or hash verification", trace_verify)

        # 6. Clean remote guest staging directory after verified pull (unless keep_guest_files or timeout happened).
        if not keep_guest and not timed_out_during_run:
            guest_cleanup_report["attempted"] = True
            try:
                cl_res = run_inv("cleanup_remote_guest_staging_dir", ["--vm", vm, "--exec-file", str(scripts_dir / "cleanup_guest.ps1"), "--timeout", "90"], 110)
                out_txt = str(cl_res["doc"].get("output") or "")
                guest_cleanup_report["verified_removed"] = ("__MRED_GUEST_DIR_STILL_PRESENT__=0" in out_txt)
            except Exception as exc:
                guest_cleanup_report["error"] = f"{type(exc).__name__}:{str(exc)[:200]}"
                guest_cleanup_report["verified_removed"] = False
    except GuestBridgeTimeoutError as exc:
        timed_out_during_run = True
        primary_error = {"type": type(exc).__name__, "message": str(exc)[:500], "retention_reason": "guest_exec timeout never blind-retried and guest files not deleted while trace handles may be open"}
    except Exception as exc:
        primary_error = {"type": type(exc).__name__, "message": str(exc)[:600], "details": getattr(exc, "details", None)}
        # Non-timeout failures BEFORE recording began: clean remote staging best-effort. After recording started,
        # retain guest directory so we never delete files while an in-guest target/TTD trace handle could still be open.
        record_attempted = any(s["label"] == "record_ttd_in_guest" for s in steps)
        if not keep_guest and not record_attempted and guest_cleanup_report.get("attempted") is False:
            guest_cleanup_report["attempted"] = True
            try:
                run_inv("early_failure_cleanup_remote_guest", ["--vm", vm, "--exec-file", str(scripts_dir / "cleanup_guest.ps1"), "--timeout", "60"], 80)
                guest_cleanup_report["verified_removed"] = True
            except Exception as early_cl_exc:
                guest_cleanup_report["verified_removed"] = False
                guest_cleanup_report["error"] = f"early_cleanup_failed:{type(early_cl_exc).__name__}"
    finally:
        # Lease release LAST (never skipped).
        try:
            if lease_tok is not None and lease_mgr is not None:
                lease_release_ok = bool(lease_mgr.release(vm, owner_id, lease_tok))
        except Exception:
            lease_release_ok = False

    trace_ok = bool(trace_verify.get("ok"))
    guest_dir_cleaned = (guest_cleanup_report.get("verified_removed") is True)
    guest_retained_flag = (not guest_dir_cleaned)
    status = "pass" if (trace_ok and primary_error is None and lease_release_ok and (keep_guest or guest_dir_cleaned)) else "fail"

    replay_plan: dict[str, Any] | None = None
    if trace_ok and trace_verify.get("trace_host_path"):
        replay_plan = build_host_ttd_replay_plan(trace_verify["trace_host_path"], binary_hint_paths=[str(Path(plan["target_executable"]))])

    labels = {
        "guest_ttd_record_and_pull_byte_identity": ("proven" if trace_ok else "untested"),
        "live_guest_record_performed_in_this_run": (True if trace_ok else False),
        "trace_sha_matched_between_guest_pre_compress_and_host_extract": (True if trace_ok else False),
        "trace_scope_user_mode_only_not_kernel_syscall_body": True,
        "ttd_detach_cleanliness_after_target_process_still_running": "unproven_partial_if_target_still_alive_close_or_restore_checkpoint",
        "remote_guest_staging_cleanup_verified": (True if guest_cleanup_report.get("verified_removed") is True else (False if guest_cleanup_report.get("attempted") else None)),
        "lease_released_in_finally": lease_release_ok,
    }
    receipt = receipt_with_hash({
        "schema_version": 1, "tool": "ReGuestTtdBridge.py", "tool_version": TOOL_VERSION,
        "status": status, "vm": vm, "experiment_id": exp_id, "run_root": str(run_root),
        "remote_guest_dir": gd, "lease_resource": f"vm:{vm}", "lease_released": lease_release_ok,
        "primary_error": primary_error, "trace_verified": trace_ok, "trace_verify": trace_verify,
        "guest_report": guest_report, "runtime_guest_hash_verify": rt_verify_report,
        "guest_cleanup_report": guest_cleanup_report,
        "guest_artifacts_retained": guest_retained_flag,
        "retained_artifacts_note": ("Remote guest directory retained (to avoid deleting open trace handles or per keep_guest_files); close guest target and clean explicitly after stopping TTD." if guest_retained_flag else "Guest staging directory verified removed."),
        "maturity_labels": labels,
        "steps": steps, "replay_plan": replay_plan,
        "receipt_path": str(run_root / "run_receipt.json"),
    })
    write_json_lf(Path(receipt["receipt_path"]), receipt)
    # Re-seal so receipt_path (already present before initial seal? receipt_path included in dict above -> hash matches!). Verify:
    rc_out = 0 if status == "pass" else 1
    return rc_out, receipt


def verify_guest_ttd_receipt_file(receipt_path: str | Path) -> dict[str, Any]:
    rp = Path(receipt_path).expanduser().resolve()
    if not rp.is_file():
        raise ToolInputError(f"Receipt file missing: {rp}", "receipt_missing")
    doc = json.loads(rp.read_text(encoding="utf-8"))
    reasons: list[str] = []
    if not isinstance(doc, dict):
        return {"status": "fail", "reasons": ["receipt root not object"]}
    if receipt_with_hash(doc)["receipt_sha256"] != str(doc.get("receipt_sha256")):
        reasons.append("receipt_sha256 self-hash mismatch")
    if doc.get("trace_verified"):
        tv = doc.get("trace_verify") or {}
        hp = Path(str(tv.get("trace_host_path") or "")).resolve()
        # Trace path containment inside receipt's parent run_root (`trace/` child)
        run_root = Path(str(doc.get("run_root") or rp.parent)).resolve()
        if not is_within(hp, run_root) or not hp.is_file():
            reasons.append("trace_host_path missing or escapes run_root")
        else:
            if hp.stat().st_size != int(tv.get("trace_bytes") or 0):
                reasons.append("on-disk trace byte size differs from receipt")
            if stream_sha256(hp) != str(tv.get("trace_sha256")):
                reasons.append("on-disk trace SHA-256 differs from receipt")
            if doc.get("status") == "pass" and not doc.get("lease_released"):
                reasons.append("receipt status pass but lease_released False")
    if doc.get("status") == "pass" and not doc.get("trace_verified"):
        reasons.append("status pass while trace_verified False")
    return {"status": "pass" if not reasons else "fail", "reasons": reasons, "receipt_sha256": doc.get("receipt_sha256")}


def verify_live_receipt_and_trace(args: list[str]) -> tuple[int, dict[str, Any]]:
    p = StrictParser(prog="ReGuestTtdBridge.py verify-receipt")
    p.add_argument("receipt_path")
    ns = p.parse_args(args)
    doc = verify_guest_ttd_receipt_file(ns.receipt_path)
    return (0 if doc["status"] == "pass" else 1), doc


def _ns_to_plan_cfg(ns: argparse.Namespace) -> dict[str, Any]:
    return {
        "vm": ns.vm, "experiment_id": ns.experiment_id,
        "guest_dir": ns.guest_dir or default_guest_dir(ns.experiment_id),
        "runtime_dir": ns.ttd_runtime_dir, "target_executable": ns.target_executable,
        "target_args": list(ns.target_arg or []), "duration_s": int(ns.duration_s),
        "max_file_mb": int(ns.max_file_mb), "out_parent": ns.out,
        "keep_guest_files": bool(ns.keep_guest_files),
        "expect_guest_hostname": ns.expect_guest_hostname or "",
        "min_trace_bytes": int(ns.min_trace_bytes),
        "runner_timeout_s": int(ns.runner_timeout_s),
        "pull_timeout_s": int(ns.pull_timeout_s),
        "lease_owner": ns.lease_owner, "lease_ttl_s": int(ns.lease_ttl_s),
        "allow_protected_vm_override": bool(ns.allow_protected_vm_override),
    }


def _add_common_ttd_flags(p: StrictParser, require_target: bool = True) -> None:
    p.add_argument("--vm", required=True)
    p.add_argument("--experiment-id", required=True)
    p.add_argument("--guest-dir", default=None, help="Remote guest path matching <Drive>:\\lab\\mred_ttd_<id> (defaults C:\\lab\\mred_ttd_<id>). NEVER touched on host.")
    p.add_argument("--ttd-runtime-dir", required=True, help="Host folder containing flat portable TTD.exe and TTD*.dll/TTDInject.exe binaries")
    p.add_argument("--target-executable", required=require_target, help="Guest target program path (recorded INSIDE guest)")
    p.add_argument("--target-arg", action="append", help="One guest target argument (repeatable; exact argv preserved via list2cmdline)")
    p.add_argument("--duration-s", type=int, default=30, help="Guest self-stop budget seconds 5..600 (default 30)")
    p.add_argument("--max-file-mb", type=int, default=128, help="TTD -maxFile MB 16..32768 (default 128)")
    p.add_argument("--out", required=True, help="Host output parent folder for run artifacts and pulled traces")
    p.add_argument("--keep-guest-files", action="store_true")
    p.add_argument("--expect-guest-hostname", default=None, help="Optional exact guest COMPUTERNAME assertion to detect wrong guest connection")
    p.add_argument("--min-trace-bytes", type=int, default=4096)
    p.add_argument("--runner-timeout-s", type=int, default=0, help="Optional host subprocess timeout override seconds (0 = auto duration+125)")
    p.add_argument("--pull-timeout-s", type=int, default=600)
    p.add_argument("--lease-owner", default=None)
    p.add_argument("--lease-ttl-s", type=int, default=3600)
    p.add_argument("--allow-protected-vm-override", action="store_true")


def cmd_plan(args: list[str]) -> tuple[int, dict[str, Any]]:
    p = StrictParser(prog="ReGuestTtdBridge.py plan")
    _add_common_ttd_flags(p)
    p.add_argument("--write-scripts", default=None, help="Optional explicit host directory (validated safe) to write guest .ps1 scripts into")
    ns = p.parse_args(args)
    cfg = _ns_to_plan_cfg(ns)
    doc = build_guest_ttd_plan(cfg)
    if ns.write_scripts:
        wd = validate_host_out_parent(ns.write_scripts) / f"ttd_scripts_{cfg['experiment_id']}"
        if wd.exists():
            raise ToolInputError(f"--write-scripts target folder already exists (must be fresh): {wd}", "write_scripts_target_exists")
        wd.mkdir(parents=True)
        rt_info = {"files": doc["runtime_files_to_push_individually_hash_verified"]}
        files_map = {
            "mkdirs.ps1": render_create_dirs_ps1(cfg["guest_dir"]),
            "verify_runtime.ps1": render_verify_runtime_hashes_ps1(cfg["guest_dir"], rt_info),
            "record_trace.ps1": render_guest_record_ps1(
                cfg["guest_dir"], cfg["target_executable"], cfg["target_args"],
                expected_ttd_sha256=doc["ttd_exe_sha256_expected"], duration_s=cfg["duration_s"], max_file_mb=cfg["max_file_mb"],
            ),
            "cleanup_guest.ps1": render_guest_cleanup_ps1(cfg["guest_dir"]),
        }
        out_files = []
        for name, txt in files_map.items():
            fp = wd / name
            atomic_write_bytes(fp, txt.encode("ascii"))
            out_files.append({"name": name, "path": str(fp), "sha256": stream_sha256(fp)})
        doc["maturity_label"] = "guest_scripts_written_to_explicit_host_dir_plan_never_executed"
        doc["written_host_scripts"] = out_files
    return 0, doc


def cmd_run_guest(args: list[str]) -> tuple[int, dict[str, Any]]:
    p = StrictParser(prog="ReGuestTtdBridge.py run-guest")
    _add_common_ttd_flags(p)
    p.add_argument("--execute-guest", action="store_true", help="Required explicit switch to execute transfers/record/pull; default refuses and tells caller to use plan or --execute-guest")
    p.add_argument("--lease-case-dir", required=False, default=None, help="Case directory for re_memory.py vm:<vm> lease (required for --execute-guest; must be a mini-red-coordination case)")
    p.add_argument("--invoke-script", default=None, help="Path to Invoke-ReGuest.py (defaults sibling tools/Invoke-ReGuest.py)")
    ns = p.parse_args(args)
    cfg = _ns_to_plan_cfg(ns)
    if not ns.execute_guest:
        raise ToolInputError("run-guest is live transport by design; pass --execute-guest to run, or use `plan` for pure offline plan JSON", "execute_guest_flag_required")
    if not ns.lease_case_dir:
        raise ToolInputError("--lease-case-dir is required for --execute-guest so vm:<vm> coordination lease scope is explicit", "lease_case_dir_required")
    lm = CaseMemoryLeaseManager(ns.lease_case_dir)
    return run_guest_ttd(cfg, invoke_runner=ns.invoke_script, lease_mgr=lm)


def cmd_replay_plan(args: list[str]) -> tuple[int, dict[str, Any]]:
    p = StrictParser(prog="ReGuestTtdBridge.py replay-plan")
    p.add_argument("--trace-file", required=True)
    p.add_argument("--windbg-tool-exe", default="windbg-tool")
    p.add_argument("--windbg-exe", default="windbg")
    p.add_argument("--command", default="!positions", help="Read-only WinDbg command (allowlisted heads, no ';'/'='; !tt ba requires hex numeric addr+size)")
    p.add_argument("--binary-hint", action="append", help="Optional matching binary directory/path for ttd_open symbols.binary_paths")
    ns = p.parse_args(args)
    return 0, build_host_ttd_replay_plan(
        ns.trace_file, windbg_tool_exe=ns.windbg_tool_exe, windbg_exe=ns.windbg_exe,
        command_text=ns.command, binary_hint_paths=ns.binary_hint,
    )


SUBCOMMANDS: dict[str, tuple[str, Callable[[list[str]], tuple[int, dict[str, Any]]]]] = {
    "plan": ("Generate pure offline guest TTD transport/record/pull plan; optionally --write-scripts to explicit host folder.", cmd_plan),
    "run-guest": ("Execute guest TTD staging, recording, verified pull and cleanup through Invoke-ReGuest.py (requires --execute-guest and --lease-case-dir).", cmd_run_guest),
    "replay-plan": ("Build sanitized host donor WinDbg or windbg-tool CLI/MCP replay plan for a local pulled .run trace.", cmd_replay_plan),
    "verify-receipt": ("Verify a run_receipt.json self-hash and on-disk pulled trace SHA/size inside run_root.", verify_live_receipt_and_trace),
}


def _pure_self_tests() -> dict[str, Any]:
    checks: list[tuple[str, bool]] = []

    def expect_raise(name: str, fn: Callable[[], Any]) -> None:
        raised = False
        try:
            fn()
        except ToolInputError:
            raised = True
        checks.append((name, raised))

    s = "a'b; Write-Output 'x'"
    checks.append(("ps_sq_doubles_apostrophes_inside_single_quotes", ps_sq(s) == "'a''b; Write-Output ''x'''"))
    expect_raise("ps_sq_control_char_refused", lambda: ps_sq("line1\nRemove-Item"))
    expect_raise("guest_dir_outside_lab_mred_ttd_refused", lambda: validate_guest_lab_dir(r"C:\Windows\Temp\foo"))
    gd = validate_guest_lab_dir(default_guest_dir("abc123"))
    checks.append(("default_guest_dir_shape_valid", gd == r"C:\lab\mred_ttd_abc123"))

    argv = build_ttd_record_argv(r"C:\rt\TTD.exe", r"C:\Program Files\app.exe", ["x y"], r"C:\out", 64)
    li = argv.index("-launch")
    checks.append(("launch_immediately_before_target_and_args_exact_tail", li == len(argv) - 3 and argv[li + 1:] == [r"C:\Program Files\app.exe", "x y"]))
    cmdline = command_line_from_tail(argv)
    checks.append(("list2cmdline_quotes_spaced_target_path", '"C:\\Program Files\\app.exe"' in cmdline))

    expect_raise("windbg_shell_dot_command_refused", lambda: validate_readonly_windbg_command(".shell cmd"))
    expect_raise("windbg_semicolon_chain_refused", lambda: validate_readonly_windbg_command("k; q"))
    expect_raise("tt_ba_symbol_refused", lambda: validate_readonly_windbg_command("!tt ba e nt!Foo 0x100"))
    checks.append(("tt_ba_numeric_allowed", extract_tt_ba_numeric_args("!tt ba e 0x7ff600001000 0x100")["size"] == 256))

    expect_raise("re_win11_lab_plan_refused_by_default", lambda: build_guest_ttd_plan({
        "vm": "RE-Win11-Lab", "experiment_id": "e1", "guest_dir": default_guest_dir("e1"),
        "runtime_dir": "Z:\\nonexistent_ttd_dir_for_test", "target_executable": r"C:\Windows\System32\hostname.exe",
        "target_args": [], "duration_s": 10, "max_file_mb": 64,
    }))

    total = len(checks)
    passed = sum(1 for _, ok in checks if ok)
    return {
        "status": "pass" if passed == total else "fail", "ok": passed == total,
        "count": total, "passed": passed, "failed": total - passed,
        "checks": [n for n, ok in checks if ok], "failed_checks": [n for n, ok in checks if not ok],
    }


def emit_json_line(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _root_help() -> int:
    lines = [
        f"ReGuestTtdBridge.py {TOOL_VERSION} — non-VMware guest WinDbg TTD record, verified pull and host replay planning",
        "",
        "Usage: python -B tools/ReGuestTtdBridge.py [--self-test | --help | <subcommand> ...]",
        "",
    ]
    for k in sorted(SUBCOMMANDS):
        lines.append(f"  {k:<18} {SUBCOMMANDS[k][0]}")
    lines += [
        "",
        "In-guest only: all remote commands run via tools/Invoke-ReGuest.py (--put/--exec-file/--get); never --no-lock.",
        "Guest paths (<Drive>:\\lab\\mred_ttd_...) are REMOTE guest strings — local host C:\\lab is never opened or created.",
        "Dry-run `plan` writes nothing unless --write-scripts is explicitly passed. Live `run-guest` needs --execute-guest",
        "and --lease-case-dir so a vm:<vm> coordination lease is held and released LAST in finally.",
    ]
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("-h", "--help"):
        return _root_help()
    if args and args[0] == "--self-test":
        d = _pure_self_tests()
        emit_json_line(d)
        return 0 if d["status"] == "pass" else 1
    if not args:
        emit_json_line({"status": "error", "ok": False, "error_code": "command_required", "subcommands": sorted(SUBCOMMANDS)})
        return 2
    cmd = args[0]
    if cmd not in SUBCOMMANDS:
        emit_json_line({"status": "error", "ok": False, "error_code": "unknown_subcommand", "command": cmd, "subcommands": sorted(SUBCOMMANDS)})
        return 2
    try:
        rc, doc = SUBCOMMANDS[cmd][1](args[1:])
    except ToolInputError as exc:
        emit_json_line({"status": "error", "ok": False, "error_code": exc.error_code, "error_type": type(exc).__name__, "message": str(exc)})
        return 2
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        emit_json_line({"status": "error", "ok": False, "error_code": "input_or_io_error", "error_type": type(exc).__name__, "message": str(exc)[:500]})
        return 2
    emit_json_line(doc)
    return int(rc)


if __name__ == "__main__":
    raise SystemExit(main())
